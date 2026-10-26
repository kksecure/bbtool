package ssrf

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newFakeFilteredFetcher simulates an app with a real (but naive)
// SSRF blacklist: it rejects the plain form of a blocked host with
// filter-rejection wording, but a filterBypass (deliberately not
// equal, string-wise, to the plain form) sails through and "fetches"
// successfully.
func newFakeFilteredFetcher(t *testing.T, blockedPlainHost, filterBypassForm string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		switch {
		case strings.Contains(target, blockedPlainHost):
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "blocked: internal IP not allowed")
		case strings.Contains(target, filterBypassForm):
			fmt.Fprint(w, "<html><body>fetched OK, here is the content</body></html>")
		default:
			fmt.Fprint(w, "<html><body>generic external content</body></html>")
		}
	}))
}

func TestTest_ConfirmsBlacklistBypassViaDecimalIP(t *testing.T) {
	srv := newFakeFilteredFetcher(t, "127.0.0.1", "2130706433")
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "filter bypassed") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a filter-bypass finding, got %+v", findings)
	}
	// Exploited is deliberately false: a bypassed filter's own rejection
	// wording not reappearing is real evidence, but not automatic proof
	// the request actually reached an internal service -- the finding's
	// own description says to verify that manually.
	if found.Exploited || found.Severity != SeverityHigh {
		t.Errorf("expected Exploited=false, High severity, got %+v", found)
	}
	if !strings.Contains(found.Evidence, "2130706433") {
		t.Errorf("expected the decimal-encoded bypass URL in evidence, got %q", found.Evidence)
	}
}

func TestTest_NoBypassFindingWhenNoFilterExists(t *testing.T) {
	// The plain form is never rejected at all (no filter to bypass) --
	// so even though it "succeeds", that's not a bypass finding.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>generic content for any URL</body></html>")
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "filter bypassed") {
			t.Errorf("expected no bypass finding when there's no evidence of a filter at all, got %+v", f)
		}
	}
}

// TestTest_NoBypassFindingWhenPlainFormOnlyHitsAWAFNotTheApp reproduces
// the exact live false positive found (raincards.xyz, 2026-10-19,
// finding id 189200): a generic WAF/edge rule has a literal-string
// signature for the well-known internal IP and blocks the PLAIN form
// with its own generic interstitial -- no app-specific rejection
// wording at all, and the request never reaches the application. The
// encoded form isn't covered by that WAF signature and sails through
// to the app, which has (and never had) its own real SSRF filter. This
// must not be reported as a bypassed application filter.
func TestTest_NoBypassFindingWhenPlainFormOnlyHitsAWAFNotTheApp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		if strings.Contains(target, "127.0.0.1") {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "<html><head><title>Attention Required! | Cloudflare</title></head><body>"+
				"Sorry, you have been blocked</body></html>")
			return
		}
		fmt.Fprint(w, "<html><body>fetched OK, here is the content</body></html>")
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "filter bypassed") {
			t.Errorf("a WAF block page for the plain form must never be mistaken for a real application-level SSRF filter, got %+v", f)
		}
	}
}

// TestTest_NoBypassFindingWhenPlainFormOnlyHitsAConnectionDesyncNoisePage
// locks in a real live false positive (2026-10-19, the real Intigriti
// "Halloween Store" challenge): under this project's own concurrent
// request load, a connection-reuse desync on the target's backend
// produced a one-off 501 "Unsupported method" protocol-error page for
// the plain-loopback baseline probe -- a pure transport-layer accident
// wrongly read as "the application's own SSRF filter rejected this",
// which then made ANY differently-encoded variant that happened to NOT
// hit the same noise look like a successful filter bypass.
func TestTest_NoBypassFindingWhenPlainFormOnlyHitsAConnectionDesyncNoisePage(t *testing.T) {
	const desyncErrorPage = `<!DOCTYPE HTML>
<html lang="en">
    <head><title>Error response</title></head>
    <body>
        <h1>Error response</h1>
        <p>Error code: 501</p>
        <p>Message: Unsupported method ('{"email":"test1@test.com"}GET').</p>
        <p>Error code explanation: 501 - Server does not support this operation.</p>
    </body>
</html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		if target == "http://127.0.0.1/" {
			w.WriteHeader(http.StatusNotImplemented)
			fmt.Fprint(w, desyncErrorPage)
			return
		}
		fmt.Fprint(w, "<html><body>fetched OK, here is the content</body></html>")
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "filter bypassed") {
			t.Errorf("a connection-desync noise page for the plain form must never be mistaken for a real application-level SSRF filter, got %+v", f)
		}
	}
}

func TestTest_NoBypassFindingWhenFilterCatchesEverything(t *testing.T) {
	// A properly-implemented filter that also catches every encoded
	// variant (resolves the hostname/IP before checking, the correct
	// way to defend against this).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "blocked: internal IP not allowed")
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "filter bypassed") {
			t.Errorf("expected no bypass finding when the filter catches every encoding too, got %+v", f)
		}
	}
}
