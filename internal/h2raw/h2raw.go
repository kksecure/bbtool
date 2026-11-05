// Package h2raw is a minimal, low-level HTTP/2 client used by the
// checks that need control the standard net/http client deliberately
// denies -- sending a single request on stream 1 with a header block the
// caller hpack-encodes itself (so a header value can carry raw bytes the
// high-level client would reject or sanitise, e.g. an embedded CRLF for
// HTTP/2 request-smuggling testing) and reading the raw response frames
// (so a gRPC trailer like grpc-status can be read). It is NOT a general
// HTTP/2 stack: one stream, one request, one response, then the
// connection is done.
package h2raw

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Request is one HTTP/2 request on a fresh connection's stream 1.
type Request struct {
	Method    string
	Scheme    string // "https" or "http"
	Authority string // host[:port]
	Path      string
	// Headers are extra regular (non-pseudo) header fields, appended after
	// the four pseudo-headers. Values are hpack-encoded verbatim, so a
	// caller may place raw octets (including CR/LF) here on purpose.
	Headers []hpack.HeaderField
	Body    []byte // optional request body (sent as a single DATA frame)
}

// Response is the parsed result of one request.
type Response struct {
	Status   int
	Headers  map[string][]string // includes any trailer fields, merged
	Body     []byte
	Reset    bool          // the server sent RST_STREAM (rejected the request)
	ErrCode  http2.ErrCode // RST_STREAM / GOAWAY error code, when Reset
	GoAway   bool
	Trailers map[string][]string // header fields received AFTER the DATA (e.g. gRPC grpc-status)
}

// DialTLSH2 opens a TLS connection negotiating ALPN "h2". It returns the
// connection and the ALPN protocol the server actually selected -- the
// caller should treat anything other than "h2" as "this server does not
// speak HTTP/2 over TLS" and give up (no finding), never force h2 on a
// server that didn't agree to it.
func DialTLSH2(ctx context.Context, hostPort string, insecure bool) (net.Conn, string, error) {
	d := &tls.Dialer{Config: &tls.Config{
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: insecure,
	}}
	conn, err := d.DialContext(ctx, "tcp", hostPort)
	if err != nil {
		return nil, "", err
	}
	tc, ok := conn.(*tls.Conn)
	if !ok {
		conn.Close()
		return nil, "", fmt.Errorf("not a TLS connection")
	}
	alpn := tc.ConnectionState().NegotiatedProtocol
	return conn, alpn, nil
}

// RoundTrip sends req on a brand-new stream over conn (which must already
// be an established HTTP/2-capable connection -- see DialTLSH2) and reads
// the full response. It performs the client preface + SETTINGS exchange
// itself, so conn must be a fresh connection no other RoundTrip has used.
func RoundTrip(ctx context.Context, conn net.Conn, req Request) (*Response, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	}

	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		return nil, err
	}
	fr := http2.NewFramer(conn, conn)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if err := fr.WriteSettings(); err != nil {
		return nil, err
	}

	// Encode the request header block ourselves so raw values pass through.
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	writeField := func(name, value string) { _ = enc.WriteField(hpack.HeaderField{Name: name, Value: value}) }
	writeField(":method", req.Method)
	writeField(":scheme", req.Scheme)
	writeField(":authority", req.Authority)
	writeField(":path", req.Path)
	for _, h := range req.Headers {
		_ = enc.WriteField(h)
	}

	endStream := len(req.Body) == 0
	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      1,
		BlockFragment: hbuf.Bytes(),
		EndStream:     endStream,
		EndHeaders:    true,
	}); err != nil {
		return nil, err
	}
	if len(req.Body) > 0 {
		if err := fr.WriteData(1, true, req.Body); err != nil {
			return nil, err
		}
	}

	resp := &Response{Headers: map[string][]string{}, Trailers: map[string][]string{}}
	sawData := false
	for {
		if ctx.Err() != nil {
			return resp, ctx.Err()
		}
		f, err := fr.ReadFrame()
		if err != nil {
			if resp.Status != 0 || resp.Reset || resp.GoAway {
				return resp, nil // we already have a usable answer; a trailing read error is fine
			}
			return nil, err
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				_ = fr.WritePing(true, f.Data)
			}
		case *http2.WindowUpdateFrame:
			// ignore
		case *http2.MetaHeadersFrame:
			dst := resp.Headers
			if sawData {
				dst = resp.Trailers // header block arriving after DATA = trailers
			}
			for _, hf := range f.Fields {
				if hf.Name == ":status" && resp.Status == 0 {
					resp.Status = statusToInt(hf.Value)
				}
				dst[hf.Name] = append(dst[hf.Name], hf.Value)
			}
			if f.StreamEnded() {
				return resp, nil
			}
		case *http2.DataFrame:
			sawData = true
			resp.Body = append(resp.Body, f.Data()...)
			if len(resp.Body) < 1<<20 { // keep the window open for small bodies
				_ = fr.WriteWindowUpdate(0, uint32(len(f.Data())))
				_ = fr.WriteWindowUpdate(f.StreamID, uint32(len(f.Data())))
			}
			if f.StreamEnded() {
				return resp, nil
			}
		case *http2.RSTStreamFrame:
			resp.Reset = true
			resp.ErrCode = f.ErrCode
			return resp, nil
		case *http2.GoAwayFrame:
			resp.GoAway = true
			resp.ErrCode = f.ErrCode
			if resp.Status != 0 {
				return resp, nil
			}
			return resp, nil
		}
	}
}

func statusToInt(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// MergedHeader returns the first value for name from either the main
// headers or the trailers (case-sensitive; HTTP/2 header names are
// lowercase), or "".
func (r *Response) MergedHeader(name string) string {
	if vs, ok := r.Headers[name]; ok && len(vs) > 0 {
		return vs[0]
	}
	if vs, ok := r.Trailers[name]; ok && len(vs) > 0 {
		return vs[0]
	}
	return ""
}
