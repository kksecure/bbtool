package openredirect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// vulnerablePathReflector is a REAL vulnerable server: it takes the
// decoded request path and writes it straight into the Location header
// of a 302 using raw socket bytes (via Hijack), so a CRLF in the path
// genuinely splits the response on the wire. net/http's own Response
// Writer sanitizes header values, so a hijack is the only way to
// reproduce a truly split response -- which is exactly the real bug.
func vulnerablePathReflector(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", 500)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	// r.URL.Path is percent-decoded by Go: a "%0d%0a" in the request
	// target is now a literal CR LF here. A vulnerable app reflects it
	// into Location without stripping.
	resp := "HTTP/1.1 302 Found\r\n" +
		"Location: /app" + r.URL.Path + "\r\n" +
		"Content-Length: 0\r\n" +
		"Connection: close\r\n\r\n"
	_, _ = buf.WriteString(resp)
	_ = buf.Flush()
}

func TestCRLFInjectionPath_ConfirmsRealSplit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(vulnerablePathReflector))
	defer srv.Close()

	u, _ := url.Parse(srv.URL + "/some/page")
	client := newClient(context.Background())
	f := testCRLFInjectionPath(context.Background(), client, u, nil)
	if f == nil {
		t.Fatal("expected a path-based CRLF finding against a server that splits the response, got nil")
	}
	if !f.Exploited || f.Severity != SeverityHigh {
		t.Fatalf("expected Exploited High finding, got Exploited=%v Severity=%s", f.Exploited, f.Severity)
	}
	if !strings.Contains(f.Evidence, "X-Bbtool-Crlf-Test") {
		t.Fatalf("evidence missing injected header: %q", f.Evidence)
	}
}

// safeServer reflects the path into Location via the STANDARD
// ResponseWriter, which sanitizes CR/LF -> no split, no finding.
func TestCRLFInjectionPath_NoFPOnSafeServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Standard API: net/http replaces CR/LF in the value with spaces.
		w.Header().Set("Location", "/app"+r.URL.Path)
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL + "/some/page")
	client := newClient(context.Background())
	if f := testCRLFInjectionPath(context.Background(), client, u, nil); f != nil {
		t.Fatalf("false positive: safe server (CR/LF sanitized) must not yield a finding, got %q", f.Title)
	}
}

// echoServer that reflects the path into the BODY (not a header) must
// not fire either -- only a real split (parsed header) counts.
func TestCRLFInjectionPath_NoFPOnBodyReflection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("you requested: " + r.URL.Path))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL + "/some/page")
	client := newClient(context.Background())
	if f := testCRLFInjectionPath(context.Background(), client, u, nil); f != nil {
		t.Fatalf("false positive: body reflection is not a split, got %q", f.Title)
	}
}
