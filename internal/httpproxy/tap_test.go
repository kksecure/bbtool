package httpproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"bbtool/internal/livetap"
)

func startTap(t *testing.T) (*livetap.Tap, context.Context) {
	t.Helper()
	tap, err := livetap.Start("test-"+t.Name(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tap.Stop)
	return tap, WithTap(context.Background(), tap)
}

func clientFor(ctx context.Context, insecure bool) *http.Client {
	tr := &http.Transport{}
	if insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	Apply(ctx, tr)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// waitEntries polls until the tap recorded at least n requests.
func waitEntries(t *testing.T, tap *livetap.Tap, n int64) []livetap.Summary {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if tap.Stats().Total >= n {
			snap, _, cancel := tap.Subscribe()
			cancel()
			return snap
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("tap recorded %d requests, want >= %d", tap.Stats().Total, n)
	return nil
}

// The response a check sees through the tap must be exactly what the
// server sent: no sniffed Content-Type, no added Date, Host header
// override intact, encoded path intact, POST body intact.
func TestTap_ResponseFidelityHTTPS(t *testing.T) {
	var gotHost, gotBody, gotURI string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		gotURI = r.RequestURI
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header()["Date"] = nil
		w.Header()["Content-Type"] = nil
		w.Header().Set("X-Marker", "1")
		w.WriteHeader(201)
		_, _ = io.WriteString(w, "<script>alert(1)</script>")
	}))
	defer srv.Close()
	tap, ctx := startTap(t)
	c := clientFor(ctx, true)

	req, _ := http.NewRequest("POST", srv.URL+"/a/..%2f/b?q=%27%22", strings.NewReader("user=x'--"))
	req.Host = "evil.example"
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 201 || string(body) != "<script>alert(1)</script>" || resp.Header.Get("X-Marker") != "1" {
		t.Fatalf("response altered: %d %q %v", resp.StatusCode, body, resp.Header)
	}
	if _, ok := resp.Header["Content-Type"]; ok {
		t.Errorf("tap added a Content-Type the server never sent: %v", resp.Header)
	}
	if _, ok := resp.Header["Date"]; ok {
		t.Errorf("tap added a Date the server never sent")
	}
	if gotHost != "evil.example" || gotBody != "user=x'--" || gotURI != "/a/..%2f/b?q=%27%22" {
		t.Errorf("request altered upstream: host=%q body=%q uri=%q", gotHost, gotBody, gotURI)
	}
	snap := waitEntries(t, tap, 1)
	e, ok := tap.Get(snap[len(snap)-1].ID)
	if !ok || e.Method != "POST" || !strings.Contains(e.URL, "..%2f") || string(e.ReqBody) != "user=x'--" ||
		string(e.RespBody) != "<script>alert(1)</script>" || e.Status != 201 || e.Module != "other" {
		t.Errorf("capture wrong: %+v", e)
	}
}

// A client that verifies TLS must still FAIL against an untrusted real
// cert -- the tap may not launder an invalid certificate into a valid one.
func TestTap_VerifyingClientStillRejectsBadUpstreamCert(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	_, ctx := startTap(t)
	c := clientFor(ctx, false)
	if resp, err := c.Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatalf("verifying client accepted a self-signed upstream through the tap (status %d)", resp.StatusCode)
	}
}

// A module with its own RootCAs is blind-tunnelled: it still verifies
// the REAL server cert itself, and succeeds when that cert is trusted.
func TestTap_CustomRootCAsAreTunnelled(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	tap, ctx := startTap(t)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	Apply(ctx, tr)
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.TLS == nil || !resp.TLS.PeerCertificates[0].Equal(srv.Certificate()) {
		t.Error("tunnelled client should see the real server certificate")
	}
	snap := waitEntries(t, tap, 1)
	if !snap[len(snap)-1].Tunnel {
		t.Errorf("expected a tunnel entry, got %+v", snap[len(snap)-1])
	}
}

// Upstream down -> the client gets an error, never a synthesized page.
func TestTap_UpstreamFailureIsAnErrorNotAPage(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	_, ctx := startTap(t)
	c := clientFor(ctx, true)
	for _, u := range []string{"http://" + addr + "/", "https://" + addr + "/"} {
		if resp, err := c.Get(u); err == nil {
			resp.Body.Close()
			t.Errorf("%s: got a %d response for a dead upstream, want an error", u, resp.StatusCode)
		}
	}
}

// Responses stream through: a timing check must see the first bytes
// as soon as the server sends them, not after the whole body.
func TestTap_StreamsWithoutBuffering(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		time.Sleep(700 * time.Millisecond)
		_, _ = io.WriteString(w, "second\n")
	}))
	defer srv.Close()
	_, ctx := startTap(t)
	start := time.Now()
	resp, err := clientFor(ctx, true).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	line, _ := bufio.NewReader(resp.Body).ReadString('\n')
	if line != "first\n" || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("first chunk %q arrived after %v -- tap is buffering", line, time.Since(start))
	}
}

// Plain-HTTP requests and protocol upgrades (WebSocket) relay too.
func TestTap_PlainHTTPAndUpgrade(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			_, _ = io.WriteString(w, "plain")
			return
		}
		conn, brw, _ := w.(http.Hijacker).Hijack()
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n")
		buf := make([]byte, 4)
		n, _ := io.ReadFull(brw, buf)
		_, _ = conn.Write(buf[:n])
	}))
	defer srv.Close()
	tap, ctx := startTap(t)
	c := clientFor(ctx, true)
	resp, err := c.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "plain" {
		t.Fatalf("plain body %q", b)
	}
	req, _ := http.NewRequest("GET", srv.URL, nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "echo")
	// Client.Timeout wraps the body (net/http behaviour, tap or not), so
	// the upgrade goes through the bare transport.
	resp, err = (&http.Client{Transport: c.Transport}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rw, ok := resp.Body.(io.ReadWriteCloser)
	if resp.StatusCode != 101 || !ok {
		t.Fatalf("upgrade not relayed: %d %T %v", resp.StatusCode, resp.Body, resp.Header)
	}
	defer rw.Close()
	_, _ = rw.Write([]byte("ping"))
	got := make([]byte, 4)
	if _, err := io.ReadFull(rw, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo over upgraded conn: %q %v", got, err)
	}
	waitEntries(t, tap, 2)
}

// After the tap stops, transports built with it fall back to direct.
func TestTap_StoppedTapFallsBackToDirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	tap, ctx := startTap(t)
	c := clientFor(ctx, true)
	tap.Stop()
	resp, err := c.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestModuleOfFunc(t *testing.T) {
	for fn, want := range map[string]string{
		"bbtool/internal/modules/ssti.Test":                  "ssti",
		"bbtool/internal/modules/reflectedxss.Test.func1":    "reflectedxss",
		"bbtool/internal/modules/authcrawl.(*Browser).Crawl": "authcrawl",
		"bbtool/internal/modules/webenum/sub.Fn":             "webenum",
		"bbtool/internal/scan.(*Orchestrator).runPhases":     "",
		"net/http.(*Client).Do":                              "",
	} {
		if got := moduleOfFunc(fn); got != want {
			t.Errorf("moduleOfFunc(%q) = %q, want %q", fn, got, want)
		}
	}
}

// External tools get a credential-free proxy URL on a listener
// dedicated to their label (nuclei forwards -proxy to its own headless
// Chrome, which can't carry proxy credentials).
func TestTap_ToolProxyURLLabelsByPort(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	tap, ctx := startTap(t)
	raw := NucleiArgs(ctx)[1]
	if strings.Contains(raw, "@") {
		t.Fatalf("tool proxy URL must not carry credentials: %s", raw)
	}
	if again := NucleiArgs(ctx)[1]; again != raw {
		t.Errorf("listener not reused: %s vs %s", raw, again)
	}
	pu, _ := url.Parse(raw)
	tr := &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	waitEntries(t, tap, 1)
	if n := tap.Stats().ByModule["nuclei"]; n != 1 {
		t.Fatalf("want 1 nuclei-labelled request, got %+v", tap.Stats())
	}
	if ToolProxyURL(ctx, "sqlmap") == raw {
		t.Error("sqlmap and nuclei must get different listeners")
	}
	tap.Stop()
	if NucleiArgs(ctx) != nil {
		t.Error("stopped tap (and no BBTOOL_PROXY) should give nuclei no proxy")
	}
}
