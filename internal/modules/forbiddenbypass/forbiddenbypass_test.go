package forbiddenbypass

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// pathNormalizationServer reproduces a real reverse-proxy access rule
// that matches the exact path "/admin" but not a trailing-slash
// variant "/admin/" -- one of the most common real-world 403-bypass
// classes (the rule and the app disagree on path normalization).
func pathNormalizationServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("Forbidden"))
			return
		}
		if r.URL.Path == "/admin/" {
			w.Write([]byte("<html><body>real admin dashboard, secret content</body></html>"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("not found"))
	}))
}

// headerSpoofServer reproduces an access rule that only checks
// X-Forwarded-For for an allowlisted internal IP -- a genuinely common
// (if weak) real-world access-control pattern.
func headerSpoofServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal-panel" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("X-Forwarded-For") == "127.0.0.1" {
			w.Write([]byte("internal panel: secret ops data"))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("Forbidden"))
	}))
}

// patchedServer always returns 403 for the protected path no matter
// what's tried -- none of the bypass techniques should succeed.
func patchedServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(strings.ToLower(r.URL.Path), "admin") {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("Forbidden"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("not found"))
	}))
}

// softCatchAllServer is a 403 gate in front of an app that otherwise
// returns 200 for literally any path -- a real false-positive trap: a
// naive "did the status become 200" check would wrongly call every
// path-mangled variant a successful bypass.
func softCatchAllServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("Forbidden"))
			return
		}
		w.Write([]byte("<html><body>generic catch-all page for any path</body></html>"))
	}))
}

// extensionSoftCatchAllServer reproduces a real false-positive class
// (the same one already fixed in webenum's CheckSensitivePaths/
// CheckCertificateFiles and fuzz.Fuzz): the target serves a COMPLETELY
// DIFFERENT generic "not found" page for an extension-shaped path (here,
// anything ending in ".zip") than for a plain extensionless one -- and
// several path-normalization bypass variants (dot-segment prefix, double
// leading slash) preserve that ".zip" suffix through to the server.
// Without an extension-matched baseline, this soft page resembles
// neither the plain random-path baseline nor the real homepage, and
// would be misreported as a confirmed bypass.
func extensionSoftCatchAllServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/backup.zip" {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("Forbidden"))
			return
		}
		if r.URL.Path == "/" {
			w.Write([]byte("<html><body>small distinct homepage</body></html>"))
			return
		}
		if strings.HasSuffix(r.URL.Path, ".zip") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("static-asset-not-found-filler ", 800) + "requested: " + r.URL.Path))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>spa shell app content here</body></html>"))
	}))
}

// wafBlockPageServer reproduces a real false-positive class: the WAF
// in front of the app returns HTTP 200 (deliberately, to avoid
// confirming to a prober that it's blocking) with its own "Access
// Denied" page for the protected path, rather than a real 401/403 --
// and that block page is neither the host's generic soft-404 page nor
// its homepage, so without a dedicated check it would slip past both
// existing baseline comparisons and get misreported as a bypass.
func wafBlockPageServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("Forbidden"))
			return
		}
		if r.URL.Path == "/" {
			w.Write([]byte("<html><body>real homepage</body></html>"))
			return
		}
		// Every bypass variant of /admin reaches here and gets a
		// distinct-looking WAF denial page, still at 200.
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("<html><body>Access Denied - your request was blocked by our security policy</body></html>"))
	}))
}

func TestConfirm_DoesNotFalsePositiveOnWAFBlockPageReturning200(t *testing.T) {
	srv := wafBlockPageServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/admin")
	if f.Title != "" {
		t.Fatalf("expected an empty Finding (a 200 WAF denial page is not a real bypass), got: %+v", f)
	}
}

// clientRedirectInterstitialServer reproduces a real false-positive
// class: every bypass variant of /admin reaches a distinct-looking
// 200 page that a raw Go fetch happily accepts as "not soft-404, not
// homepage" -- but the page is actually just a meta-refresh
// interstitial that bounces a real browser straight back to the
// homepage before a person ever sees it.
func clientRedirectInterstitialServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("Forbidden"))
			return
		}
		if r.URL.Path == "/" {
			w.Write([]byte("<html><body>real homepage</body></html>"))
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`<html><head><meta http-equiv="refresh" content="0;url=/"></head><body>Redirecting to home, please wait...</body></html>`))
	}))
}

func TestConfirm_DoesNotFalsePositiveOnClientRedirectInterstitial(t *testing.T) {
	srv := clientRedirectInterstitialServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/admin")
	if f.Title != "" {
		t.Fatalf("expected an empty Finding (a meta-refresh interstitial is not a real bypass), got: %+v", f)
	}
}

func TestConfirm_DoesNotFalsePositiveOnExtensionSpecificSoftPage(t *testing.T) {
	srv := extensionSoftCatchAllServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/admin/backup.zip")
	if f.Title != "" {
		t.Fatalf("expected an empty Finding (extension-specific soft-404 page should be filtered), got: %+v", f)
	}
}

func TestConfirm_ReproducesPathNormalizationBypass(t *testing.T) {
	srv := pathNormalizationServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/admin")
	if !f.Exploited {
		t.Fatalf("expected Exploited=true against a real path-normalization mismatch, got: %+v", f)
	}
	if f.Severity != SeverityHigh {
		t.Errorf("expected high severity, got %q", f.Severity)
	}
	if !strings.Contains(f.Evidence, "trailing slash") {
		t.Errorf("expected evidence to name the winning technique, got: %s", f.Evidence)
	}
	if f.RawRequest == "" {
		t.Error("expected a captured raw request for the winning bypass attempt")
	}
}

func TestConfirm_ReproducesHeaderSpoofBypass(t *testing.T) {
	srv := headerSpoofServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/internal-panel")
	if !f.Exploited {
		t.Fatalf("expected Exploited=true against a real X-Forwarded-For allowlist bypass, got: %+v", f)
	}
	if !strings.Contains(f.Evidence, "X-Forwarded-For") {
		t.Errorf("expected evidence to name the header technique, got: %s", f.Evidence)
	}
}

// TestConfirm_NotReproducedAgainstPatchedServer covers the user's own
// listing rule: a 403/401 that couldn't be bypassed must never appear
// in the findings list at all -- Confirm returns an empty Finding{},
// not an info-level "tried, nothing found" entry.
func TestConfirm_NotReproducedAgainstPatchedServer(t *testing.T) {
	srv := patchedServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/admin")
	if f.Title != "" {
		t.Fatalf("expected an empty Finding (nothing listed) against a server with no real bypass, got: %+v", f)
	}
}

func TestConfirm_DoesNotFalsePositiveOnSoftCatchAll(t *testing.T) {
	srv := softCatchAllServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/admin")
	if f.Title != "" {
		t.Fatalf("expected an empty Finding (nothing listed) when the app returns 200 for any path regardless of the block, got: %+v", f)
	}
}

// blockClearsMidLoopServer reproduces a target whose block state clears
// on its own (a bot-challenge expiring, a rate-limit window resetting)
// partway through Confirm's ~40-attempt loop, with the clearing having
// NOTHING to do with which bypass technique happens to be tried at that
// moment: every request, regardless of path/headers/method, is blocked
// until the request COUNT crosses a threshold, then every request after
// that -- including a plain, un-bypassed retry -- is unconditionally
// allowed with real, distinct content. Before Confirm re-verified the
// plain baseline immediately before trusting a candidate, the first
// attempt to land after the threshold got misreported as "bypassed"
// specifically by whichever technique it happened to be, when in fact a
// plain retry at that same moment would have succeeded too.
func blockClearsMidLoopServer(t *testing.T, blockedRequests int32) *httptest.Server {
	t.Helper()
	var count int32
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&count, 1)
		if n <= blockedRequests {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("Forbidden"))
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("<html><body>the block cleared on its own, this has nothing to do with any bypass technique</body></html>"))
	}))
}

func TestConfirm_DoesNotAttributeStateClearingToABypassTechnique(t *testing.T) {
	// 3 requests blocked covers exactly the plain re-check, the random-
	// path baseline, and the homepage fetch Confirm makes before its
	// technique loop even starts -- so the very FIRST technique attempt
	// in the loop is what lands right after the block clears, the
	// scenario the old single-baseline code got wrong.
	srv := blockClearsMidLoopServer(t, 3)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/admin")
	if f.Title != "" {
		t.Fatalf("expected an empty Finding -- a fresh plain re-check shows the block is gone for EVERY request, not defeated by any specific technique, got: %+v", f)
	}
}

// TestConfirm_NotBlockedOnRecheckIsHonest covers the same listing rule
// for the "wasn't even blocked on re-check" case -- also nothing to
// list, per the user's rule that only a genuine 403/401-then-bypassed
// result belongs in the findings list.
func TestConfirm_NotBlockedOnRecheckIsHonest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("now public"))
	}))
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/admin")
	if f.Title != "" {
		t.Fatalf("expected an empty Finding (nothing listed) when the target isn't blocked at all on re-check, got: %+v", f)
	}
}

// largeSoftCatchAllServer reproduces the live false positive found on
// pos.eightsleep.com (2026-10-05): a real SPA/soft-404 page LARGER than
// httpcheck.FetchBaseline/FetchPath's 16KB read cap (this page is ~19KB)
// gets served identically for the blocked path, a backslash-separator
// bypass attempt, a random nonexistent path, AND the homepage -- real
// behavior, no actual bypass at all. Before this file's fetchOwnBaseline
// fix, the 16KB-capped baseline/homeBaseline bodies compared against
// this file's own 32KB-capped (untruncated, ~19KB) response bodies
// always looked different purely from the truncation mismatch, so
// ResemblesBaseline wrongly said "no, this is distinct content" and
// every one of 5 different "blocked" paths got misreported as a
// confirmed bypass.
func largeSoftCatchAllServer(t *testing.T) *httptest.Server {
	t.Helper()
	// Comfortably over both the 16KB httpcheck cap and in between it and
	// this file's own 32KB cap, matching the live page's real shape.
	page := "<html><body>" + strings.Repeat("x", 19*1024) + "</body></html>"
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.git/HEAD" {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("Forbidden"))
			return
		}
		// Every other path -- including the backslash-separator bypass
		// attempt, the random baseline path, and "/" itself -- serves the
		// exact same large soft-404/SPA page, exactly like a real
		// catch-all route.
		w.Write([]byte(page))
	}))
}

func TestConfirm_DoesNotFalsePositiveOnLargeSoftCatchAll(t *testing.T) {
	srv := largeSoftCatchAllServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/.git/HEAD")
	if f.Title != "" {
		t.Fatalf("expected an empty Finding -- every path (including the bypass attempt) serves the identical >16KB soft-404 page, got: %+v", f)
	}
}

// methodDiscoveryServer reproduces the live false positive found on
// api.eightsleep.com (2026-10-05): a framework's own auto-generated
// OPTIONS/method-discovery handler answers ANY route's OPTIONS request
// with 200 + a short body that's just its own Allow header's method
// list ("GET, HEAD, PUT") -- completely independent of whatever auth
// gates the route's real GET handler. The real resource is never
// reached, so this must never be reported as a bypass.
func methodDiscoveryServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, HEAD, PUT")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("GET, HEAD, PUT"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte("Unauthorized"))
	}))
}

func TestConfirm_DoesNotFalsePositiveOnMethodDiscoveryOptionsResponse(t *testing.T) {
	srv := methodDiscoveryServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/v1/users/1")
	if f.Title != "" {
		t.Fatalf("expected an empty Finding -- OPTIONS' 200 response is just the framework's own Allow-header echo, never the real resource, got: %+v", f)
	}
}

// pathPrefixCatchAllServer reproduces the live false positive that
// motivated techniqueSucceedsAgainstSibling (2026-10-28,
// login.innogames.de): the framework's own routing collapses ANY path
// starting with "/recovery\" (exactly what the backslash-separator
// technique produces) to the same real account-recovery page,
// regardless of what follows the backslash -- a path-prefix-wide
// routing quirk, not a bypass specific to the actually-blocked
// ".env.example" file. The root homepage and a random root-level path
// are both DIFFERENT content from it, so neither baseline nor
// homeBaseline alone would have caught this.
func pathPrefixCatchAllServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/recovery/.env.example" {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("Forbidden"))
			return
		}
		if r.URL.Path == "/" {
			w.Write([]byte("<html><body>real distinct homepage</body></html>"))
			return
		}
		if strings.HasPrefix(r.URL.Path, `/recovery\`) {
			w.Write([]byte("<html><body>InnoGames-style account recovery page, identical for ANY backslash continuation</body></html>"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("<html><body>Not found</body></html>"))
	}))
}

func TestConfirm_DoesNotFalsePositiveOnPathPrefixCatchAll(t *testing.T) {
	srv := pathPrefixCatchAllServer(t)
	defer srv.Close()

	f := Confirm(context.Background(), srv.URL+"/recovery/.env.example")
	if f.Title != "" {
		t.Fatalf("expected an empty Finding -- the backslash technique lands on the same page for ANY path under /recovery, not a real per-resource bypass, got: %+v", f)
	}
}
