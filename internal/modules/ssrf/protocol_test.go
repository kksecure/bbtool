package ssrf

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// stubConfirmer is a fake OOB provider: Confirm always issues the send
// (so the real outbound request is made against the test server) and
// then reports confirmed == its configured value, letting a test drive
// both the "callback arrived" and "no callback" branches deterministically.
type stubConfirmer struct{ confirm bool }

func (s stubConfirmer) Confirm(ctx context.Context, send func(host string) error) (bool, string, error) {
	if err := send("oob.test.invalid"); err != nil {
		return false, "", err
	}
	if s.confirm {
		return true, "stub OOB interaction observed", nil
	}
	return false, "", nil
}

// gopherSchemeServer returns a server that treats gopher:// differently
// from an obviously-invalid scheme -- i.e. the protocol-scheme
// PRECONDITION matches -- but never actually reaches any internal
// service. This is exactly the shape that used to flood tracking params
// with unproven "may accept gopher://" findings.
func gopherSchemeServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		switch {
		case strings.HasPrefix(target, "bbtoolinvalidscheme://"):
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, "unsupported scheme")
		case strings.HasPrefix(target, "gopher://"):
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprint(w, "connection failed")
		default:
			fmt.Fprint(w, "ok")
		}
	}))
}

// A protocol-scheme acceptance is a precondition, not proof. Without an
// OOB confirmation it must NOT be reported at all -- this locks in the
// zero-FP fix for the live boursobank flood (2026-11-18) where ~34 pure
// tracking parameters were each flagged "may accept gopher://".
func TestTest_ProtocolSchemeDroppedWithoutOOBConfirmation(t *testing.T) {
	srv := gopherSchemeServer()
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	for i := range findings {
		if strings.Contains(findings[i].Title, "gopher") || strings.Contains(findings[i].Title, "protocol") {
			t.Fatalf("protocol-scheme precondition must be dropped without OOB confirmation, but got: %+v", findings[i])
		}
	}
}

// With a real OOB callback observed, the same precondition becomes a
// confirmed blind SSRF -- reported Critical/Exploited:true.
func TestTest_ProtocolSchemeReportedWhenOOBConfirms(t *testing.T) {
	srv := gopherSchemeServer()
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, stubConfirmer{confirm: true}, nil)
	var found *Finding
	for i := range findings {
		if findings[i].Exploited && strings.Contains(strings.ToLower(findings[i].Title), "blind ssrf") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a confirmed blind-SSRF finding when the OOB callback is observed, got %+v", findings)
	}
}

// A confirmer that observes NO callback must still report nothing -- a
// precondition plus a failed OOB check is not a finding.
func TestTest_ProtocolSchemeDroppedWhenOOBDoesNotConfirm(t *testing.T) {
	srv := gopherSchemeServer()
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, stubConfirmer{confirm: false}, nil)
	for i := range findings {
		if strings.Contains(strings.ToLower(findings[i].Title), "ssrf") || strings.Contains(findings[i].Title, "gopher") {
			t.Fatalf("no finding expected when OOB does not confirm, got: %+v", findings[i])
		}
	}
}

// TestTest_NoProtocolFindingWhenPageMerelyReflectsQueryString locks in a
// real false positive found live (2026-09-08, cpanel.viezu.com): a
// cPanel login page that reflects the current request's own query
// string somewhere on the page (a "return to" field, here) for EVERY
// request, regardless of parameter name or scheme -- so a bogus-scheme
// baseline and a gopher:// probe naturally produce byte-different
// bodies (their own differing reflected text) even though the backend
// never treated either scheme differently at all. Six unrelated guessed
// parameter names all flagged identically in production, the signature
// of this bug.
func TestTest_NoProtocolFindingWhenPageMerelyReflectsQueryString(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `<html><input type="hidden" name="return_to" value=%q></html>`, r.URL.RawQuery)
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "protocol smuggling") {
			t.Errorf("expected no protocol finding when the only body difference is each payload's own reflected query string, got %+v", f)
		}
	}
}

// TestTest_NoProtocolFindingWhenBaselineItselfIsVolatile locks in the
// fix for a real false positive found live (2026-09-10): a page whose
// body embeds something that changes on every single request
// regardless of any parameter (a CAPTCHA token, a Cloudflare bot-
// challenge nonce) makes the OLD single-baseline-sample logic flag
// EVERY scheme, every time, since no two response bodies ever matched
// to begin with -- not because the fetcher treated the scheme
// specially. Sampling the baseline twice and requiring them to agree
// catches this before any scheme is even compared.
func TestTest_NoProtocolFindingWhenBaselineItselfIsVolatile(t *testing.T) {
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `<html><input type="hidden" name="token" value="tok-%d"></html>`, n)
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "protocol smuggling") {
			t.Errorf("expected no protocol finding when the baseline itself isn't reproducible (a per-request token, unrelated to any scheme), got %+v", f)
		}
	}
}

// TestTest_NoProtocolFindingWhenBaselineDriftsAfterInitialCheck locks in
// a real false positive found live (2026-09-24, viezu-master-files.com):
// six "gopher scheme" findings fired with baseline status 404 and
// candidate status 404 -- IDENTICAL -- purely off a body difference,
// because the ONLY baseline ever sampled was taken once, up front,
// before the scheme-probe loop started. This mock reproduces the exact
// shape: the first two calls (testProtocolSchemeParam's own top-level
// stability check) get an IDENTICAL body, so that check alone can't
// catch it -- but every call from the third onward returns a
// permanently DIFFERENT body (simulating a page with something
// time-sensitive in it -- a rotating request-ID, a cache-generation
// timestamp -- that happened to coincidentally match across those first
// two close-together samples, then moved on for real by the time the
// scheme-probe loop actually ran). The status never changes at all.
// Requires testOneScheme's fresh, tightly-bracketed baseline (sampled
// immediately around each individual scheme attempt, not reused from
// the far-earlier top-level check) to correctly see that the "before"
// and "after" bracket around the candidate agree with EACH OTHER (both
// land in the same drifted state) and therefore never differ from the
// candidate either -- suppressing the finding instead of comparing
// against the now-stale original baseline.
func TestTest_NoProtocolFindingWhenBaselineDriftsAfterInitialCheck(t *testing.T) {
	// Only bogus-scheme (baseline) requests are counted -- Test also
	// runs OTHER SSRF sub-checks (metadata/file-read/blacklist-bypass)
	// against this same mock first, each sending their own unrelated
	// payload shapes, so a raw "every request increments" counter would
	// be thrown off by however many of THOSE run first. Every non-
	// baseline scheme probe (gopher/dict/ftp/ldap) always gets the
	// already-drifted "state B" body -- simulating that the page's real
	// state had already moved on for real, by the time ANY scheme is
	// actually tried, regardless of exactly when that happens to be.
	var mu sync.Mutex
	var baselineCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		w.WriteHeader(http.StatusNotFound)
		if strings.HasPrefix(target, "bbtoolinvalidscheme://") {
			mu.Lock()
			baselineCalls++
			call := baselineCalls
			mu.Unlock()
			if call <= 2 {
				fmt.Fprint(w, "<html>not found (state A)</html>")
				return
			}
		}
		fmt.Fprint(w, "<html>not found (state B)</html>")
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "protocol smuggling") {
			t.Errorf("expected no protocol finding when the page's own state simply moved on between the top-level baseline check and the actual scheme comparison (same status throughout), got %+v", f)
		}
	}
}

// TestTest_NoProtocolFindingWhenPageHasIncidentalDynamicContent locks in
// a real false positive found live (2026-10-02,
// admin-aaa-comet-gas-pwatemp.24livehost.com): a data-rich authenticated
// dashboard page (a Next.js admin "jobs" view) that embeds a small
// incidental counter -- unrelated to any parameter or scheme, just
// ordinary live dashboard content -- in an otherwise large, mostly-
// static body. The OLD exact-string-equality comparison treated that
// single incidental byte difference as "the fetcher behaved
// differently", firing a reproducible (two-trial) false "may accept the
// X:// scheme" finding on every guessed parameter tried, purely because
// no two fetches of the page were ever byte-identical to begin with --
// never because any scheme was actually treated differently. The body
// here is deliberately large (hundreds of bytes of unrelated static
// content) with only a tiny varying counter, so clearing
// sharedTemplateCoverage/minDistinctMiddleBytes requires genuinely
// reusing httpcheck.GroupSimilarCounts' tolerance, not a coincidence of
// this specific test's numbers.
func TestTest_NoProtocolFindingWhenPageHasIncidentalDynamicContent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		// A small, deterministic (not time-based) quirk completely
		// unrelated to the vulnerability being tested: every REAL scheme
		// gets a "1" here and the bogus-scheme baseline always gets a
		// "0" -- reproducing identically on every independent trial,
		// exactly the shape that defeated the OLD bracket+reproduction
		// discipline (which only guarded against TIME-based drift, never
		// against a page that's consistently-but-incidentally different
		// by a few bytes for reasons that have nothing to do with
		// whether the fetcher treated any scheme specially).
		badge := "0"
		if !strings.HasPrefix(target, "bbtoolinvalidscheme://") {
			badge = "1"
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `<html><body><div class="dashboard">%s<span class="notif-count">%s</span>%s</div></body></html>`,
			strings.Repeat("static dashboard chrome content not related to any parameter ", 20),
			badge,
			strings.Repeat("more static footer content shared across every single page view ", 20))
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "protocol smuggling") {
			t.Errorf("expected no protocol finding when the only body difference is a small, incidental badge unrelated to the actual scheme/fetch behavior, got %+v", f)
		}
	}
}

// TestTest_NoProtocolFindingWhenWAFBlocksSchemeHostWide locks in a real
// false positive found live (2026-10-06, app-api.8slp.net): an AWS ALB/
// WAF in front of the application blocks ANY request whose raw query
// string contains the literal substring "gopher://" (or "dict://") with
// its own generic, content-free "403 Forbidden" page -- completely
// independent of which parameter carries it, and before the request
// ever reaches the application at all. Every other scheme (including a
// genuine https:// URL) gets the exact same status as the invalid-
// scheme baseline. The OLD logic trusted ANY status-code shift
// unconditionally, so this fired a "may accept the gopher:// scheme"
// finding on EVERY SINGLE parameter on the page -- including fields
// (a CSRF token, an OTP field) that could never plausibly drive an
// outbound fetch at all, the unmistakable signature of a host-wide
// block rather than a real per-parameter signal. This mock reproduces
// the exact mechanism: the handler checks the RAW QUERY STRING for the
// scheme substring, never a specific named parameter, exactly like a
// WAF rule would.
func TestTest_NoProtocolFindingWhenWAFBlocksSchemeHostWide(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.RawQuery
		if strings.Contains(raw, "gopher%3A%2F%2F") || strings.Contains(raw, "dict%3A%2F%2F") {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "<html><head><title>403 Forbidden</title></head><body><center><h1>403 Forbidden</h1></center></body></html>")
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":"unauthorized"}`)
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "protocol smuggling") {
			t.Errorf("expected no protocol finding when a host-wide WAF blocks the scheme regardless of which parameter carries it, got %+v", f)
		}
	}
}

// TestTest_NoProtocolFindingWhenStatusChangeIsAConnectionDesyncNoisePage
// locks in a real live false positive (2026-10-19, the real Intigriti
// "Halloween Store" challenge): under this project's own concurrent
// request load, a connection-reuse desync on the target's backend
// produced a one-off 501 "Unsupported method" protocol-error page for
// an otherwise perfectly ordinary gopher:// probe -- a pure transport-
// layer accident with nothing to do with the scheme under test, but
// still a genuine status-code CHANGE from the 200 baseline that
// candidateDiffers' own "a status-code change is always trusted" fast
// path would otherwise accept immediately.
func TestTest_NoProtocolFindingWhenStatusChangeIsAConnectionDesyncNoisePage(t *testing.T) {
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
	// Triggers ONLY for the real "url" parameter carrying the gopher
	// scheme -- NEVER for the decoy's own (randomly-named, different)
	// parameter -- so looksLikeHostWideBlock's own decoy probe does NOT
	// independently also see a shift and suppress the finding through
	// THAT path instead. This isolates the fix actually under test: a
	// per-request connection-desync accident, unrelated to which
	// parameter or literal scheme string triggered it, is exactly what
	// a host-wide-WAF-block check can never catch.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Query().Get("url"), "gopher://") {
			w.WriteHeader(http.StatusNotImplemented)
			fmt.Fprint(w, desyncErrorPage)
			return
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "protocol smuggling") {
			t.Errorf("expected no protocol finding when the status-code change is just a connection-desync noise page, got %+v", f)
		}
	}
}

func TestTest_NoProtocolFindingWhenSchemesUniformlyRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, "unsupported scheme")
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "protocol smuggling") {
			t.Errorf("expected no protocol finding when every scheme is rejected identically, got %+v", f)
		}
	}
}
