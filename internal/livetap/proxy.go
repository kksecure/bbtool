package livetap

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type connInfoKey struct{}

// connInfo describes the CONNECT tunnel a decrypted connection came out of.
type connInfo struct {
	label  string
	mode   string
	target string // host:port from CONNECT
	scheme string // "https" when TLS was terminated, else "http"
}

// mitmConn is a connection pulled out of a CONNECT tunnel and handed
// to the tap's own http.Server, tagged with where it came from.
type mitmConn struct {
	net.Conn
	info connInfo
}

// bufConn reads through r (which may already hold bytes the
// http.Server buffered before the hijack) and writes to the conn.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// parseProxyAuth extracts the (label, mode) httpproxy.Apply put in the
// proxy URL. Clients that send none (Chrome, external tools without
// credentials) are labelled "external" and decrypted.
func parseProxyAuth(h string) (label, mode string) {
	label, mode = "external", ModeMITM
	const p = "Basic "
	if !strings.HasPrefix(h, p) {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[len(p):]))
	if err != nil {
		return
	}
	user, pass, _ := strings.Cut(string(raw), ":")
	if user != "" {
		label = user
	}
	switch pass {
	case ModeMITM, ModeVerify, ModeTunnel:
		mode = pass
	}
	return
}

// requestLabel is the (label, mode) for a proxy request: from its
// Proxy-Authorization when httpproxy.Apply set one, else the label of
// the dedicated tool listener it arrived on.
func requestLabel(r *http.Request) (label, mode string) {
	if h := r.Header.Get("Proxy-Authorization"); h != "" {
		return parseProxyAuth(h)
	}
	label, mode = parseProxyAuth("")
	if l, ok := r.Context().Value(defaultLabelKey{}).(string); ok {
		label = l
	}
	return label, mode
}

func (t *Tap) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		t.handleConnect(w, r)
		return
	}
	if info, ok := r.Context().Value(connInfoKey{}).(connInfo); ok {
		u := *r.URL
		u.Scheme = info.scheme
		u.Host = info.target
		if info.scheme == "https" && strings.HasSuffix(u.Host, ":443") {
			u.Host = strings.TrimSuffix(u.Host, ":443")
		} else if info.scheme == "http" && strings.HasSuffix(u.Host, ":80") {
			u.Host = strings.TrimSuffix(u.Host, ":80")
		}
		t.forward(w, r, &u, info.label, info.mode)
		return
	}
	if !r.URL.IsAbs() {
		http.Error(w, "bbtool live tap: proxy only", http.StatusBadRequest)
		return
	}
	label, _ := requestLabel(r)
	u := *r.URL
	t.forward(w, r, &u, label, ModeMITM)
}

// forward sends r upstream as-is and streams the answer back, capturing
// both sides. Never synthesizes a response: on an upstream error the
// client connection is aborted, which the client sees as a failed
// request -- the same thing it would have seen without the tap.
func (t *Tap) forward(w http.ResponseWriter, r *http.Request, u *url.URL, label, mode string) {
	start := time.Now()
	e := &Entry{Summary: Summary{
		ID: t.nextID.Add(1), Time: start, Module: label,
		Method: r.Method, URL: u.String(), Host: u.Hostname(),
	}}

	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL = u
	out.Host = r.Host
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")
	reqCap := &capBuf{limit: maxReqBody}
	if r.Body != nil && r.Body != http.NoBody {
		out.Body = &teeBody{rc: r.Body, cap: reqCap}
	}
	e.ReqHeaders = headerText(r.Method+" "+u.RequestURI()+" HTTP/1.1", out.Header, r.Host)

	tr := t.upInsecure
	if mode == ModeVerify && u.Scheme == "https" {
		tr = t.upVerify
	}
	finish := func() {
		e.DurationMs = time.Since(start).Milliseconds()
		e.ReqBody, e.ReqTruncated, e.ReqSize = reqCap.snapshot()
		t.record(e)
	}

	resp, err := tr.RoundTrip(out)
	if err != nil {
		e.Error = err.Error()
		finish()
		panic(http.ErrAbortHandler)
	}
	defer resp.Body.Close()
	e.Status = resp.StatusCode
	e.ContentType = resp.Header.Get("Content-Type")
	e.RespHeaders = headerText(resp.Proto+" "+resp.Status, resp.Header, "")

	if resp.StatusCode == http.StatusSwitchingProtocols {
		t.pipeUpgrade(w, resp, e, finish)
		return
	}

	h := w.Header()
	for k, vv := range resp.Header {
		h[k] = append([]string(nil), vv...)
	}
	// Suppress headers net/http would otherwise ADD (sniffed
	// Content-Type, Date) so the client sees exactly what upstream sent.
	if _, ok := resp.Header["Content-Type"]; !ok {
		h["Content-Type"] = nil
	}
	if _, ok := resp.Header["Date"]; !ok {
		h["Date"] = nil
	}
	if resp.ContentLength >= 0 && len(resp.TransferEncoding) == 0 &&
		resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified && resp.StatusCode >= 200 {
		h.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	w.WriteHeader(resp.StatusCode)

	flusher, _ := w.(http.Flusher)
	respCap := &capBuf{limit: maxRespBody}
	buf := make([]byte, 32<<10)
	var bodyErr error
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			_, _ = respCap.Write(buf[:n])
			if _, werr := w.Write(buf[:n]); werr != nil {
				bodyErr = werr
				break
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			bodyErr = rerr
			break
		}
	}
	e.RespBody, e.RespTruncated, e.RespSize = respCap.snapshot()
	if bodyErr != nil {
		e.Error = "body: " + bodyErr.Error()
		finish()
		panic(http.ErrAbortHandler)
	}
	finish()
}

// pipeUpgrade relays a 101 Switching Protocols (WebSocket) exchange.
func (t *Tap) pipeUpgrade(w http.ResponseWriter, resp *http.Response, e *Entry, finish func()) {
	up, ok := resp.Body.(io.ReadWriteCloser)
	hj, ok2 := w.(http.Hijacker)
	if !ok || !ok2 {
		e.Error = "upgrade not relayable"
		finish()
		panic(http.ErrAbortHandler)
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		e.Error = "hijack: " + err.Error()
		finish()
		return
	}
	finish()
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %s\r\n", resp.Status)
	_ = resp.Header.Write(&b)
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		_ = conn.Close()
		_ = up.Close()
		return
	}
	t.trackTunnel(conn, true)
	defer t.trackTunnel(conn, false)
	pipe(&bufConn{Conn: conn, r: brw.Reader}, up)
}

func (t *Tap) handleConnect(w http.ResponseWriter, r *http.Request) {
	label, mode := requestLabel(r)
	target := r.Host
	if target == "" {
		target = r.URL.Host
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	if mode == ModeTunnel {
		t.blindTunnel(conn, brw.Reader, target, label)
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = conn.Close()
		return
	}
	bc := &bufConn{Conn: conn, r: brw.Reader}
	t.trackTunnel(conn, true)
	first, err := bc.r.Peek(1)
	t.trackTunnel(conn, false)
	if err != nil {
		_ = conn.Close()
		return
	}
	host, _, splitErr := net.SplitHostPort(target)
	if splitErr != nil {
		host = target
	}
	info := connInfo{label: label, mode: mode, target: target, scheme: "http"}
	var c net.Conn = bc
	if first[0] == 0x16 { // TLS handshake record
		info.scheme = "https"
		c = tls.Server(bc, &tls.Config{
			MinVersion: tls.VersionTLS10,
			NextProtos: []string{"http/1.1"},
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				name := hello.ServerName
				if name == "" {
					name = host
				}
				return t.ca.leafFor(name)
			},
		})
	}
	if err := t.mitmLn.push(&mitmConn{Conn: c, info: info}); err != nil {
		_ = conn.Close()
	}
}

// blindTunnel relays a CONNECT without decrypting it, recording only
// that it happened.
func (t *Tap) blindTunnel(conn net.Conn, br *bufio.Reader, target, label string) {
	start := time.Now()
	e := &Entry{Summary: Summary{
		ID: t.nextID.Add(1), Time: start, Module: label, Method: http.MethodConnect,
		URL: target, Host: hostOnly(target), Tunnel: true,
	}}
	up, err := t.dialTarget(target)
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		_ = conn.Close()
		e.Error = err.Error()
		e.DurationMs = time.Since(start).Milliseconds()
		t.record(e)
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = conn.Close()
		_ = up.Close()
		return
	}
	e.Status = http.StatusOK
	e.DurationMs = time.Since(start).Milliseconds()
	t.record(e)
	t.trackTunnel(conn, true)
	t.trackTunnel(up, true)
	defer t.trackTunnel(conn, false)
	defer t.trackTunnel(up, false)
	pipe(&bufConn{Conn: conn, r: br}, up)
}

// dialTarget opens a raw TCP path to target, via the upstream proxy's
// own CONNECT when one is configured.
func (t *Tap) dialTarget(target string) (net.Conn, error) {
	if t.upstream == nil {
		return net.DialTimeout("tcp", target, 30*time.Second)
	}
	pc, err := net.DialTimeout("tcp", t.upstream.Host, 30*time.Second)
	if err != nil {
		return nil, err
	}
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if u := t.upstream.User; u != nil {
		pw, _ := u.Password()
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+pw)) + "\r\n"
	}
	req += "\r\n"
	_ = pc.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.WriteString(pc, req); err != nil {
		_ = pc.Close()
		return nil, err
	}
	br := bufio.NewReader(pc)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = pc.Close()
		return nil, fmt.Errorf("upstream proxy CONNECT %s: %s", target, resp.Status)
	}
	_ = pc.SetDeadline(time.Time{})
	return &bufConn{Conn: pc, r: br}, nil
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// pipe copies both directions until either side ends, then closes both.
func pipe(a io.ReadWriteCloser, b io.ReadWriteCloser) {
	var once sync.Once
	closeBoth := func() { _ = a.Close(); _ = b.Close() }
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(b, a); once.Do(closeBoth); done <- struct{}{} }()
	go func() { _, _ = io.Copy(a, b); once.Do(closeBoth); done <- struct{}{} }()
	<-done
	<-done
}

// capBuf keeps the first limit bytes written and counts the rest. Safe
// for concurrent use: net/http writes a request body from its own
// goroutine, which can still be running when the response is recorded.
type capBuf struct {
	mu    sync.Mutex
	limit int
	buf   []byte
	total int64
}

func (c *capBuf) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.total += int64(len(p))
	if room := c.limit - len(c.buf); room > 0 {
		if room > len(p) {
			room = len(p)
		}
		c.buf = append(c.buf, p[:room]...)
	}
	c.mu.Unlock()
	return len(p), nil
}

func (c *capBuf) snapshot() (data []byte, truncated bool, total int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf...), c.total > int64(len(c.buf)), c.total
}

type teeBody struct {
	rc  io.ReadCloser
	cap *capBuf
}

func (b *teeBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if n > 0 {
		_, _ = b.cap.Write(p[:n])
	}
	return n, err
}

func (b *teeBody) Close() error { return b.rc.Close() }
