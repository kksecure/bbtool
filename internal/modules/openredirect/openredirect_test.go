package openredirect

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"bbtool/internal/htmlform"
)

func newVulnerableRedirectServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("redirect")
		if target == "" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, target, http.StatusFound)
	})
	return httptest.NewServer(mux)
}

func newSafeRedirectServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("redirect")
		// A properly-written app: only ever redirects to a fixed,
		// known-safe internal path, regardless of what was requested.
		_ = target
		http.Redirect(w, r, "/dashboard", http.StatusFound)
	})
	return httptest.NewServer(mux)
}

func TestTest_FindsOpenRedirect(t *testing.T) {
	srv := newVulnerableRedirectServer(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/go?redirect=/home", nil)
	found := false
	for _, f := range findings {
		if strings.Contains(f.Title, "Open redirect") {
			found = true
			if !f.Exploited {
				t.Error("expected Exploited=true for a confirmed open redirect")
			}
			if !strings.Contains(f.Evidence, "Location:") {
				t.Errorf("expected the Location header in evidence, got %q", f.Evidence)
			}
		}
	}
	if !found {
		t.Fatalf("expected an open-redirect finding, got: %+v", findings)
	}
}

func TestTest_NoFindingWhenRedirectIsFixed(t *testing.T) {
	srv := newSafeRedirectServer(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/go?redirect=/home", nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "Open redirect") {
			t.Errorf("expected no open-redirect finding against an app that always redirects to a fixed path, got %+v", f)
		}
	}
}

// newWeakAllowlistRedirectServer simulates the real, generic "Outdated
// Allowlist" bug class: the server DOES try to validate the redirect
// target against a trusted host, but with a naive strings.HasPrefix
// check instead of a real parsed-hostname comparison -- bypassable by
// any payload that makes the trusted host appear as a string PREFIX
// while actually resolving somewhere else. trustedPrefix is set to this
// server's own address right after it starts (closure captured by
// reference), mirroring the real-world pattern this fixture stands in
// for: an app trusting its OWN domain name as a prefix/substring check.
func newWeakAllowlistRedirectServer(t *testing.T) *httptest.Server {
	t.Helper()
	var trustedPrefix string
	mux := http.NewServeMux()
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("redirect")
		if target == "" || !strings.HasPrefix(target, trustedPrefix) {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, target, http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	if u, err := url.Parse(srv.URL); err == nil {
		trustedPrefix = "https://" + u.Hostname()
	}
	return srv
}

// newProperlyValidatedRedirectServer validates the redirect target with
// a REAL parsed-hostname comparison (not a substring/prefix check) --
// every allowlist-bypass payload must fail against this fixture, the
// same way a plain external URL already fails against
// newSafeRedirectServer above. Proves tryRedirectPayloads' own
// confirmation gate (an independently url.Parse'd Location hostname,
// never a raw string match) can't be fooled by the new payloads either.
func newProperlyValidatedRedirectServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("redirect")
		u, err := url.Parse(target)
		hostOnly := r.Host
		if h, _, splitErr := net.SplitHostPort(r.Host); splitErr == nil {
			hostOnly = h
		}
		if err != nil || u.Hostname() == "" || u.Hostname() != hostOnly {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, target, http.StatusFound)
	})
	return httptest.NewServer(mux)
}

func TestTest_FindsOpenRedirectViaAllowlistBypass(t *testing.T) {
	srv := newWeakAllowlistRedirectServer(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/go?redirect=/home", nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "Open redirect") {
			found = &findings[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("expected an open-redirect finding via allowlist bypass against a prefix-only validator, got: %+v", findings)
	}
	if !found.Exploited {
		t.Error("expected Exploited=true")
	}
	// The plain "no validation" payloads ("https://evilHost/", "//evilHost/")
	// do NOT start with "https://<this server's own host>", so this
	// fixture correctly rejects them -- only an allowlist-bypass
	// technique could have produced this finding.
	if !strings.Contains(found.Title, "allowlist bypass") {
		t.Errorf("expected the finding to identify an allowlist-bypass technique (proving the plain payloads alone did not work), got title %q", found.Title)
	}
}

func TestTest_NoFindingAgainstProperlyValidatedAllowlist(t *testing.T) {
	srv := newProperlyValidatedRedirectServer(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/go?redirect=/home", nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "Open redirect") {
			t.Errorf("expected no open-redirect finding (including via allowlist-bypass payloads) against a real parsed-hostname validator, got %+v", f)
		}
	}
}

// newRawCRLFInjectionListener starts a bare TCP listener that hand-
// parses just enough of the request line to extract a query
// parameter and writes it DIRECTLY into the raw response header
// block, with no sanitization -- reproducing a genuinely vulnerable
// server the way Go's own net/http package (which strips CR/LF from
// header values by design) cannot. This is deliberately raw sockets,
// not httptest, so the test proves testCRLFInjection detects a REAL
// CRLF-split response, not just an assumption about what one looks
// like.
func newRawCRLFInjectionListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				requestLine, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				// Drain the rest of the request headers.
				for {
					line, err := reader.ReadString('\n')
					if err != nil || strings.TrimRight(line, "\r\n") == "" {
						break
					}
				}
				parts := strings.Fields(requestLine)
				path := "/"
				if len(parts) >= 2 {
					path = parts[1]
				}
				// Extract the raw (still percent-encoded) value of
				// ?redirect=... and decode ONLY %0d%0a into real CR LF --
				// the exact naive behavior that makes this vulnerable.
				value := ""
				if i := strings.Index(path, "redirect="); i >= 0 {
					value = path[i+len("redirect="):]
					if amp := strings.IndexByte(value, '&'); amp >= 0 {
						value = value[:amp]
					}
				}
				// A real vulnerable framework fully URL-decodes the query
				// parameter before using it -- it's that generic decode,
				// not anything CRLF-specific, that turns "%0d%0a" into a
				// real CR LF and splits the response.
				if decoded, err := url.QueryUnescape(value); err == nil {
					value = decoded
				}

				resp := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Echo: " + value + "\r\n\r\nOK"
				conn.Write([]byte(resp))
			}()
		}
	}()
	return ln.Addr().String()
}

func TestTest_FindsCRLFInjection(t *testing.T) {
	addr := newRawCRLFInjectionListener(t)
	findings := Test(context.Background(), nil, "http://"+addr+"/go?redirect=/home", nil)

	found := false
	for _, f := range findings {
		if strings.Contains(f.Title, "CRLF injection") {
			found = true
			if !f.Exploited {
				t.Error("expected Exploited=true for a confirmed CRLF injection")
			}
		}
	}
	if !found {
		t.Fatalf("expected a CRLF-injection finding against a genuinely vulnerable raw server, got: %+v", findings)
	}
}

func TestTest_NoFindingWhenServerStripsNewlines(t *testing.T) {
	srv := newVulnerableRedirectServer(t) // net/http itself sanitizes header values
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/go?redirect=/home", nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "CRLF") {
			t.Errorf("expected no CRLF finding against a server whose HTTP library strips newlines, got %+v", f)
		}
	}
}

// newVulnerablePOSTRedirectServer is newVulnerableRedirectServer's own
// POST-form sibling -- the exact real-world case (a post-login
// "returnUrl" hidden field) TestForm exists to catch, found live
// (2026-09-28): this package had no form-field testing path at all.
func newVulnerablePOSTRedirectServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		target := r.PostFormValue("returnUrl")
		if target == "" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, target, http.StatusFound)
	})
	return httptest.NewServer(mux)
}

func TestTestForm_FindsOpenRedirectViaPOSTField(t *testing.T) {
	srv := newVulnerablePOSTRedirectServer(t)
	defer srv.Close()

	form := htmlform.Form{Action: "/go", Method: "POST", Inputs: []htmlform.Input{
		{Name: "returnUrl", Type: "hidden", Value: "/home"},
	}}
	findings := TestForm(context.Background(), srv.Client(), srv.URL+"/go", form, nil)
	found := false
	for _, f := range findings {
		if strings.Contains(f.Title, "Open redirect") {
			found = true
			if !f.Exploited {
				t.Error("expected Exploited=true for a confirmed open redirect")
			}
		}
	}
	if !found {
		t.Fatalf("expected an open-redirect finding via the POST form field, got: %+v", findings)
	}
}

func TestTestForm_NoFindingAgainstSafePOSTRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		_ = r.PostFormValue("returnUrl")
		http.Redirect(w, r, "/dashboard", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := htmlform.Form{Action: "/go", Method: "POST", Inputs: []htmlform.Input{
		{Name: "returnUrl", Type: "hidden", Value: "/home"},
	}}
	findings := TestForm(context.Background(), srv.Client(), srv.URL+"/go", form, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "Open redirect") {
			t.Errorf("expected no open-redirect finding against a server that always redirects to a fixed path, got %+v", f)
		}
	}
}
