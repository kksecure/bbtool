package cachedeception

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newFakeApp builds a real router that serves /account/profile's
// content for ANY path starting with "/account/profile" (mimicking a
// real framework router that ignores a trailing extension-shaped
// segment), requiring a session cookie unless deceivable is true (in
// which case the deceptive-suffixed path skips the auth check
// entirely, the real bug this package tests for).
func newFakeApp(t *testing.T, deceivable bool) *httptest.Server {
	t.Helper()
	const profileHTML = "<html><body><h1>My Profile</h1><p>Secret balance: $1,234.56</p><p>Email: alice@example.com</p></body></html>"
	const loginHTML = `<html><body><form><input type="password" name="pw"></form>Please log in</body></html>`

	handler := func(w http.ResponseWriter, r *http.Request) {
		authed := false
		if c, err := r.Cookie("session"); err == nil && c.Value == "valid" {
			authed = true
		}
		isDeceptivePath := r.URL.Path != "/account/profile"
		if !authed && !(deceivable && isDeceptivePath) {
			fmt.Fprint(w, loginHTML)
			return
		}
		fmt.Fprint(w, profileHTML)
	}
	mux := http.NewServeMux()
	// A real router (e.g. Express/Django-style) commonly matches
	// "/account/profile" AND anything nested under it to the same
	// handler -- registering both an exact and a wildcard pattern here
	// mirrors that, since Go's own ServeMux treats them as genuinely
	// distinct routes otherwise.
	mux.HandleFunc("/account/profile", handler)
	mux.HandleFunc("/account/profile/{rest...}", handler)
	return httptest.NewServer(mux)
}

func authedClient(srv *httptest.Server) *http.Client {
	client := newClient(context.Background())
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	client.Jar.SetCookies(req.URL, []*http.Cookie{{Name: "session", Value: "valid"}})
	return client
}

func TestTest_FindsCacheDeceptionWhenAnonAlsoSucceeds(t *testing.T) {
	srv := newFakeApp(t, true)
	defer srv.Close()

	findings := Test(context.Background(), authedClient(srv), srv.URL+"/account/profile", nil)
	if len(findings) == 0 {
		t.Fatal("expected at least 1 finding")
	}
	foundStrong := false
	for _, f := range findings {
		if strings.Contains(f.Title, "no auth") {
			foundStrong = true
		}
		if !f.Exploited {
			t.Errorf("expected Exploited=true, got %+v", f)
		}
		if f.RawRequest == "" {
			t.Errorf("expected a captured raw request, got none: %+v", f)
		}
		if !strings.Contains(f.RawRequest, "GET ") {
			t.Errorf("expected a real GET request line, got: %q", f.RawRequest)
		}
	}
	if !foundStrong {
		t.Errorf("expected the strong (anon-also-succeeds) finding variant, got %+v", findings)
	}
}

// TestTest_NoFindingWhenDeceptivePathServesWAFChallenge reproduces the
// exact live confound class found in the 2026-10-19 codebase audit
// (this package's own doc comment already documents a related, Juice-
// Shop-incident false positive from two live fetches agreeing by
// coincidence -- this is the SAME risk shape, but from a WAF/edge
// challenge page rather than request timing). No extractable
// personalized token here (genuineBody has no email-shaped string), so
// the check falls back to length-only comparison -- exactly the
// situation where a same-length WAF interstitial served for the
// deceptive-looking path, to BOTH the authenticated and anonymous
// client, would otherwise satisfy every remaining check.
func TestTest_NoFindingWhenDeceptivePathServesWAFChallenge(t *testing.T) {
	const profileHTML = "<html><body><h1>My Profile</h1><p>Secret balance: $1,234.56</p></body></html>"
	// Deliberately close in byte length to profileHTML (within
	// closeEnough's own 20% tolerance) -- the WAF page must be able to
	// pass the EXISTING length check on its own merits, so this test
	// actually exercises the new blockpage guard rather than merely
	// failing on length regardless of it.
	const wafPage = "<html><body>Sorry, you have been blocked. Please try again later ok.</body></html>"

	handler := func(w http.ResponseWriter, r *http.Request) {
		authed := false
		if c, err := r.Cookie("session"); err == nil && c.Value == "valid" {
			authed = true
		}
		if r.URL.Path != "/account/profile" {
			// A WAF in front of the real app challenges the deceptive-
			// looking path regardless of auth -- nothing to do with
			// whether this app itself is actually deceivable.
			fmt.Fprint(w, wafPage)
			return
		}
		if !authed {
			fmt.Fprint(w, `<html><body><form><input type="password" name="pw"></form>Please log in</body></html>`)
			return
		}
		fmt.Fprint(w, profileHTML)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/account/profile", handler)
	mux.HandleFunc("/account/profile/{rest...}", handler)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := Test(context.Background(), authedClient(srv), srv.URL+"/account/profile", nil)
	if len(findings) != 0 {
		t.Errorf("a WAF challenge page must never be reported as confirmed cache deception, got: %+v", findings)
	}
}

// TestTest_NoFindingWhenDeceptivePathServesUnrelatedSimilarLengthPage
// covers a real false-positive risk: the deceptive-suffixed path
// happens to route to a completely different, generic page (a catch-
// all/framework default, say) that coincidentally falls within the 20%
// length tolerance of the real personalized page -- but never actually
// contains the real personalized content, for either an authenticated
// or an anonymous request. A same-length page is not the same page.
func TestTest_NoFindingWhenDeceptivePathServesUnrelatedSimilarLengthPage(t *testing.T) {
	const profileHTML = "<html><body><h1>My Profile</h1><p>Secret balance: $1,234.56</p><p>Email: alice@example.com</p></body></html>"
	// Deliberately similar byte length to profileHTML, but genuinely
	// different, non-personalized content -- served to EVERYONE
	// (authenticated or not) at the deceptive path, same as a real
	// generic catch-all route would.
	genericPage := "<html><body><h1>Not Found</h1><p>The page you requested could not be located on this server, sorry</p></body></html>"

	mux := http.NewServeMux()
	mux.HandleFunc("/account/profile", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("session"); err != nil || c.Value != "valid" {
			fmt.Fprint(w, `<html><body><form><input type="password" name="pw"></form>Please log in</body></html>`)
			return
		}
		fmt.Fprint(w, profileHTML)
	})
	mux.HandleFunc("/account/profile/{rest...}", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, genericPage) // same generic page for anyone, auth or not
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := Test(context.Background(), authedClient(srv), srv.URL+"/account/profile", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the deceptive path serves a generic, non-personalized page of similar length, got %+v", findings)
	}
}

// TestExtractPersonalizedToken_IgnoresGenericSitewideAddress locks in a
// real false-positive gap: a bare email-address regex match alone
// doesn't prove per-user personalization -- a static, sitewide
// "support@"/"contact@"/"info@" address printed on EVERY page (a
// footer, a contact banner) would otherwise satisfy both the SPA-shell
// bail-out check and the deceptive-path confirmation on a page with no
// real per-user content difference at all, since that same string
// naturally appears everywhere.
func TestExtractPersonalizedToken_IgnoresGenericSitewideAddress(t *testing.T) {
	for _, local := range []string{"support", "contact", "info", "admin", "help", "noreply", "SUPPORT"} {
		body := fmt.Sprintf(`<html><body><h1>My Profile</h1><p>Contact us: %s@example.com</p></body></html>`, local)
		if token, ok := extractPersonalizedToken(body); ok {
			t.Errorf("expected the generic sitewide address %q to NOT be treated as a personalization token, got %q", local+"@example.com", token)
		}
	}
}

// TestExtractPersonalizedToken_AcceptsRealLookingUserAddress ensures the
// fix above doesn't over-correct: a genuinely personal-looking email
// (not on the generic-address denylist) must still be accepted as a
// valid personalization token.
func TestExtractPersonalizedToken_AcceptsRealLookingUserAddress(t *testing.T) {
	body := `<html><body><h1>My Profile</h1><p>Logged in as: alice@example.com</p></body></html>`
	token, ok := extractPersonalizedToken(body)
	if !ok || token != "alice@example.com" {
		t.Errorf("expected alice@example.com to be accepted as a real personalization token, got %q ok=%v", token, ok)
	}
}

// TestTest_ConfirmsViaCSRFTokenWhenNoEmail proves the broadened token
// extractor confirms cache deception using a per-session CSRF token (no
// email anywhere on the page) when that same token leaks to an anonymous
// client at the deceptive path.
func TestTest_ConfirmsViaCSRFTokenWhenNoEmail(t *testing.T) {
	// No email on the page -- the ONLY stable per-session identifier is
	// the CSRF token, exactly the broadening this upgrade adds.
	const profileHTML = `<html><head><meta name="csrf-token" content="a1b2c3d4e5f6a7b8c9d0e1f2"></head><body><h1>My Profile</h1><p>Secret balance: $1,234.56</p></body></html>`
	const loginHTML = `<html><body><form><input type="password" name="pw"></form>Please log in</body></html>`
	handler := func(w http.ResponseWriter, r *http.Request) {
		authed := false
		if c, err := r.Cookie("session"); err == nil && c.Value == "valid" {
			authed = true
		}
		isDeceptivePath := r.URL.Path != "/account/profile"
		if !authed && !isDeceptivePath { // deceptive path skips auth -> the bug
			fmt.Fprint(w, loginHTML)
			return
		}
		fmt.Fprint(w, profileHTML)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/account/profile", handler)
	mux.HandleFunc("/account/profile/{rest...}", handler)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := Test(context.Background(), authedClient(srv), srv.URL+"/account/profile", nil)
	if len(findings) == 0 {
		t.Fatal("expected a confirmed finding via a per-session CSRF token")
	}
	for _, f := range findings {
		if !f.Exploited {
			t.Errorf("expected Exploited=true, got %+v", f)
		}
	}
}

// TestTest_NoFindingWhenNoExtractableToken proves the length-only report
// was dropped: a deceptive path that genuinely leaks same-length content
// to an anonymous client but exposes NO stable per-session identifier
// (no email, CSRF, id, or username) must report NOTHING now.
func TestTest_NoFindingWhenNoExtractableToken(t *testing.T) {
	// Personalized-looking but with NO extractable stable token at all.
	const profileHTML = `<html><body><h1>My Profile</h1><p>Secret balance shown here for the account owner only.</p></body></html>`
	const loginHTML = `<html><body><form><input type="password" name="pw"></form>Please log in</body></html>`
	handler := func(w http.ResponseWriter, r *http.Request) {
		authed := false
		if c, err := r.Cookie("session"); err == nil && c.Value == "valid" {
			authed = true
		}
		isDeceptivePath := r.URL.Path != "/account/profile"
		if !authed && !isDeceptivePath {
			fmt.Fprint(w, loginHTML)
			return
		}
		fmt.Fprint(w, profileHTML) // deceptive path leaks the SAME content to anyone
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/account/profile", handler)
	mux.HandleFunc("/account/profile/{rest...}", handler)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := Test(context.Background(), authedClient(srv), srv.URL+"/account/profile", nil)
	if len(findings) != 0 {
		t.Fatalf("expected NO findings when no stable per-session token can be extracted (length-only report dropped), got %+v", findings)
	}
}

// TestExtractPersonalizedToken_AcceptsCSRFAndAccountID locks in the
// broadened extractor: a per-session CSRF token and a per-user account id
// are both accepted; a short/generic value is not.
func TestExtractPersonalizedToken_AcceptsCSRFAndAccountID(t *testing.T) {
	csrfBody := `<meta name="csrf-token" content="Zx9Qb3Kp7LmN2vR5">`
	if tok, ok := extractPersonalizedToken(csrfBody); !ok || tok != "Zx9Qb3Kp7LmN2vR5" {
		t.Errorf("expected the CSRF token to be extracted, got %q ok=%v", tok, ok)
	}
	jsonCSRF := `{"csrfToken":"abcdef0123456789abcdef"}`
	if tok, ok := extractPersonalizedToken(jsonCSRF); !ok || tok != "abcdef0123456789abcdef" {
		t.Errorf("expected the JSON CSRF token to be extracted, got %q ok=%v", tok, ok)
	}
	idBody := `{"userId":"usr_9fK2aLp"}`
	if tok, ok := extractPersonalizedToken(idBody); !ok || tok != "usr_9fK2aLp" {
		t.Errorf("expected the account id to be extracted, got %q ok=%v", tok, ok)
	}
	userBody := `{"username":"alice_01"}`
	if tok, ok := extractPersonalizedToken(userBody); !ok || tok != "alice_01" {
		t.Errorf("expected a real username to be extracted, got %q ok=%v", tok, ok)
	}
	if tok, ok := extractPersonalizedToken(`{"username":"admin"}`); ok {
		t.Errorf("expected a generic username to be rejected, got %q", tok)
	}
	if _, ok := extractPersonalizedToken(`<html><body>No token of any kind here at all.</body></html>`); ok {
		t.Errorf("expected no token from a page with none")
	}
}

func TestTest_NoFindingsWhenRouterRequiresAuthRegardlessOfPath(t *testing.T) {
	srv := newFakeApp(t, false)
	defer srv.Close()

	findings := Test(context.Background(), authedClient(srv), srv.URL+"/account/profile", nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when auth is enforced regardless of path, got %+v", findings)
	}
}

// TestTest_NoFindingForHashFragmentRoute covers a real false positive,
// found live against OWASP Juice Shop (2026-10-08): a single-page
// app's hash-routed page (".../#/contact") has no real server-side
// path of its own -- the fragment never reaches the server (RFC
// 3986), so every request this check could possibly make for it is
// just "GET /", identical to the login page and every other hash
// route. There is no genuine personalized server response to compare
// against here at all, so this must bail out before ever treating a
// coincidental same-length "/" response as proof of anything -- a
// real live run reported 5 Exploited:true findings for exactly this
// page shape under heavy concurrent load, each one's own captured
// RawRequest proving the "deceptive path" fetch was really just
// "GET / HTTP/1.1".
func TestTest_NoFindingForHashFragmentRoute(t *testing.T) {
	srv := newFakeApp(t, true)
	defer srv.Close()

	findings := Test(context.Background(), authedClient(srv), srv.URL+"/#/contact", nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings for a hash-fragment route with no real server path, got %+v", findings)
	}
}

// TestHasNoRealServerPath documents the exact boundary this guard
// draws: bare paths (with or without a hash fragment) have nothing
// real to test; any actual server-side path -- even one that also
// happens to carry a hash fragment, a real app could mix both -- still
// gets tested normally.
func TestHasNoRealServerPath(t *testing.T) {
	cases := []struct {
		url  string
		want bool
	}{
		{"https://example.com/", true},
		{"https://example.com", true},
		{"https://example.com/#/contact", true},
		{"https://example.com/#/login", true},
		{"https://example.com/?foo=bar", false},
		{"https://example.com/account/profile", false},
		{"https://example.com/account/profile#/contact", false},
	}
	for _, c := range cases {
		if got := hasNoRealServerPath(c.url); got != c.want {
			t.Errorf("hasNoRealServerPath(%q) = %v, want %v", c.url, got, c.want)
		}
	}
}
