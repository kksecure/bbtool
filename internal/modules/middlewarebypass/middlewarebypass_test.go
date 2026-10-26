package middlewarebypass

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// vulnerableServer reproduces the real CVE-2025-29927 pattern: a
// request with no x-middleware-subrequest header gets redirected to
// /login (the app's own auth-gating middleware "running"), but a
// request carrying one of the known bypass header values skips that
// check entirely and reaches the protected page directly.
func vulnerableServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			w.Write([]byte("login page"))
			return
		}
		sub := r.Header.Get("x-middleware-subrequest")
		for _, v := range candidateHeaderValues {
			if sub == v {
				w.Write([]byte("super secret admin dashboard content"))
				return
			}
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
}

// clientRedirectServer reproduces a real false-positive class: the
// bypass header does make the gated response come back 200 with
// distinct-looking content, but that content is only a meta-refresh
// interstitial -- a real browser opening the URL gets bounced straight
// back to /login before ever seeing anything, so this isn't a genuine
// bypass even though the raw HTTP layer looks unblocked.
func clientRedirectServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			w.Write([]byte("login page"))
			return
		}
		sub := r.Header.Get("x-middleware-subrequest")
		for _, v := range candidateHeaderValues {
			if sub == v {
				w.WriteHeader(http.StatusOK)
				w.Write([]byte(`<html><head><meta http-equiv="refresh" content="0;url=/login"></head><body>redirecting...</body></html>`))
				return
			}
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
}

func TestConfirm_DoesNotFalsePositiveOnClientRedirectInterstitial(t *testing.T) {
	srv := clientRedirectServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/admin")
	if f.Title != "" {
		t.Fatalf("expected an empty Finding (a meta-refresh interstitial back to /login is not a real bypass), got: %+v", f)
	}
}

func patchedServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			w.Write([]byte("login page"))
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
}

func unprotectedServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("public page, nothing gated here"))
	}))
}

// dataModeOnlyVulnerableServer reproduces a real Next.js app where a
// plain page request to "/" is just the public homepage (200, nothing
// visibly gated) -- exactly the shape that made the first version of
// Confirm miss a real, deliberately-vulnerable fixture during
// development -- but Next.js's own internal data-fetch protocol
// (X-Nextjs-Data: 1) reveals middleware redirecting/rewriting the
// request, and the bypass header still works on that channel. This is
// also the exact request shape nuclei's own official
// CVE-2025-29927.yaml template checks.
func dataModeOnlyVulnerableServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Nextjs-Data") != "1" {
			w.Write([]byte(`<html><body>public homepage</body></html>`))
			return
		}
		if r.Header.Get("X-Middleware-Subrequest") != "" {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("protected admin dashboard content, middleware skipped"))
			return
		}
		w.Header().Set("X-Middleware-Rewrite", "/login")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
}

// selfClearingBlockServer simulates a WAF/rate-limiter with time-based
// state: the very first request is blocked (redirected to /login,
// looking exactly like real middleware gating), but the block clears
// on its own after that -- EVERY subsequent request succeeds with 200,
// completely independent of whether it carries a bypass header. A
// candidate bypass header value tried after the block cleared would
// coincidentally "succeed" for reasons that have nothing to do with
// that header actually skipping Next.js middleware.
func selfClearingBlockServer(t *testing.T) *httptest.Server {
	t.Helper()
	var requestCount int
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			w.Write([]byte("login page"))
			return
		}
		requestCount++
		if requestCount == 1 {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		w.Write([]byte("public page content, block already cleared, nothing to do with any header"))
	}))
}

// TestConfirm_DoesNotAttributeATimeBasedUnblockToTheBypassHeader locks
// in the fix for a real gap: Confirm must re-verify the baseline is
// STILL blocked immediately before trusting a candidate header value as
// a genuine bypass, since a temporary block that simply self-clears
// over the lifetime of the ~30-candidate loop would otherwise be
// misattributed to whichever header value happened to be tried first
// after it cleared.
func TestConfirm_DoesNotAttributeATimeBasedUnblockToTheBypassHeader(t *testing.T) {
	srv := selfClearingBlockServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/admin")
	if f.Title != "" {
		t.Fatalf("expected an empty Finding (block cleared on its own, not because of any bypass header), got: %+v", f)
	}
}

func TestConfirm_ReproducesRealBypass(t *testing.T) {
	srv := vulnerableServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/admin")
	if !f.Exploited {
		t.Fatalf("expected Exploited=true against a real vulnerable server, got: %+v", f)
	}
	if f.Severity != SeverityCritical {
		t.Errorf("expected critical severity, got %q", f.Severity)
	}
	if !strings.Contains(f.Evidence, "x-middleware-subrequest") {
		t.Errorf("expected evidence to name the bypass header, got: %s", f.Evidence)
	}
	if !strings.Contains(strings.ToLower(f.RawRequest), "x-middleware-subrequest") {
		t.Errorf("expected the captured raw request to carry the bypass header, got: %s", f.RawRequest)
	}
}

// TestConfirm_NotReproducedAgainstPatchedServer covers the project's
// listing rule: a gate that couldn't be bypassed must never appear in
// the findings list -- Confirm returns an empty Finding{}, not an
// info-level "tried, nothing found" entry.
func TestConfirm_NotReproducedAgainstPatchedServer(t *testing.T) {
	srv := patchedServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/admin")
	if f.Title != "" {
		t.Fatalf("expected an empty Finding (nothing listed) against a server that always redirects, got: %+v", f)
	}
}

func TestConfirm_ReproducesDataFetchProtocolOnlyBypass(t *testing.T) {
	srv := dataModeOnlyVulnerableServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/dashboard")
	if !f.Exploited {
		t.Fatalf("expected Exploited=true when only the X-Nextjs-Data protocol reveals gating, got: %+v", f)
	}
	if !strings.Contains(f.Description, "data-fetch protocol") {
		t.Errorf("expected description to name which channel showed gating, got: %s", f.Description)
	}
}

// rootOnlyVulnerableServer reproduces the real bug found against an
// actual live scan target: nuclei's own base_check always probes the
// bare domain root via a hardcoded raw request, regardless of which
// page URL it was invoked against -- so a scan can report the SAME
// match against many unrelated page URLs (e.g. /dashboard,
// /settings/profile) when the thing that's actually vulnerable is the
// domain root, not any of those specific pages. Here "/dashboard"
// itself is a normal, ungated 200 page; only "/" is gated and
// bypassable.
func rootOnlyVulnerableServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			w.Write([]byte("ordinary page content, nothing gated here"))
			return
		}
		sub := r.Header.Get("x-middleware-subrequest")
		for _, v := range candidateHeaderValues {
			if sub == v {
				w.Write([]byte("bypassed root middleware"))
				return
			}
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
}

func TestConfirm_FallsBackToDomainRootWhenReportedPageIsntActuallyGated(t *testing.T) {
	srv := rootOnlyVulnerableServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/dashboard")
	if !f.Exploited {
		t.Fatalf("expected Exploited=true by falling back to testing the domain root, got: %+v", f)
	}
	if f.URL != srv.URL+"/" {
		t.Errorf("expected the finding's URL to be the domain root (what actually reproduced), got %q", f.URL)
	}
	if !strings.Contains(f.Description, srv.URL+"/dashboard") {
		t.Errorf("expected the description to note the originally-reported URL for traceability, got: %s", f.Description)
	}
}

// TestConfirm_NoBaselineProtectionReportedHonestly covers the same
// listing rule for the "wasn't even gated in the first place" case --
// also nothing to list.
func TestConfirm_NoBaselineProtectionReportedHonestly(t *testing.T) {
	srv := unprotectedServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/admin")
	if f.Title != "" {
		t.Fatalf("expected an empty Finding (nothing listed) when the baseline itself is already 200, got: %+v", f)
	}
}
