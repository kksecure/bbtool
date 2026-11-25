package h2smuggling

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func TestHostPort(t *testing.T) {
	cases := map[string]string{
		"https://x.com/":      "x.com:443",
		"http://x.com/":       "x.com:80",
		"https://x.com:8443/": "x.com:8443",
	}
	for in, want := range cases {
		u, _ := url.Parse(in)
		if got := hostPort(u); got != want {
			t.Errorf("hostPort(%q)=%q want %q", in, got, want)
		}
	}
}

func TestItoa(t *testing.T) {
	cases := map[int]string{0: "0", 200: "200", 404: "404", -5: "-5"}
	for in, want := range cases {
		if got := itoa(in); got != want {
			t.Errorf("itoa(%d)=%q want %q", in, got, want)
		}
	}
}

func TestMarkerUnique(t *testing.T) {
	if marker() == marker() {
		t.Error("marker() must produce a unique value each call")
	}
}

// TestCheckH2CPriorKnowledge_RedirectOnlyIsNotReported stands up a REAL
// cleartext h2c server (so prior-knowledge HTTP/2 genuinely works) and
// proves:
//   - an h2c listener that only 301/302-redirects (the "force HTTPS" edge
//     shape confirmed live against boursobank.com) is NOT reported -- it is
//     not a demonstrated smuggling vector;
//   - an h2c listener that actually serves content (2xx) but has NO
//     reachable HTTP/1.1-only front end to smuggle past is ALSO not
//     reported -- h2c alone is a precondition, not a vector (boursobank,
//     2026-11-17: cleartext ports genuinely spoke h2c with nothing to
//     tunnel through).
func TestCheckH2CPriorKnowledge_RedirectOnlyIsNotReported(t *testing.T) {
	newH2CServer := func(h http.HandlerFunc) *httptest.Server {
		return httptest.NewServer(h2c.NewHandler(h, &http2.Server{}))
	}

	// 1) Redirect-only h2c listener -> must NOT be reported.
	redir := newH2CServer(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+r.Host+"/", http.StatusFound) // 302
	})
	defer redir.Close()
	u, _ := url.Parse(redir.URL)
	if f := checkH2CPriorKnowledge(context.Background(), u, "/", nil); f != nil {
		t.Errorf("redirect-only h2c listener was reported (false positive): %+v", f)
	}

	// 2) Content-serving h2c listener with no HTTP/1.1 front end (the test
	// host has nothing on :443) -> must NOT be reported anymore: h2c being
	// reachable is a precondition, not a smuggling vector, without an
	// HTTP/1.1-only edge to bypass.
	content := newH2CServer(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("real app content over h2c"))
	})
	defer content.Close()
	u2, _ := url.Parse(content.URL)
	if f := checkH2CPriorKnowledge(context.Background(), u2, "/", nil); f != nil {
		t.Errorf("h2c with no HTTP/1.1 front end to smuggle past must not be reported (precondition only): %+v", f)
	}
}

// TestHTTP1FrontEndEvidence exercises the new HTTP/1.1-front-end gate
// directly: a TLS edge that negotiates http/1.1 via ALPN is evidence of a
// front end to smuggle past; one that negotiates h2 (speaks HTTP/2 too) is
// not; and an unreachable edge is not.
func TestHTTP1FrontEndEvidence(t *testing.T) {
	// Default httptest TLS server negotiates http/1.1 via ALPN -> evidence.
	h1 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer h1.Close()
	u1, _ := url.Parse(h1.URL)
	if ok, ev := http1FrontEndEvidence(context.Background(), u1, nil); !ok || ev == "" {
		t.Errorf("an http/1.1-negotiating TLS edge should be HTTP/1.1 front-end evidence, got ok=%v ev=%q", ok, ev)
	}

	// An HTTP/2-capable TLS edge negotiates h2 -> NOT an HTTP/1.1 boundary.
	h2srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	h2srv.EnableHTTP2 = true
	h2srv.StartTLS()
	defer h2srv.Close()
	u2, _ := url.Parse(h2srv.URL)
	if ok, _ := http1FrontEndEvidence(context.Background(), u2, nil); ok {
		t.Error("an h2-negotiating TLS edge must not count as an HTTP/1.1 front end")
	}

	// No TLS edge reachable at all (port 1 is essentially never bound) -> no evidence.
	u3, _ := url.Parse("https://127.0.0.1:1/")
	if ok, _ := http1FrontEndEvidence(context.Background(), u3, nil); ok {
		t.Error("an unreachable TLS edge must not count as an HTTP/1.1 front end")
	}
}
