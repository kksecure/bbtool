package httpcheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

const loginFormBody = `<html><body><form><input type="text" name="u"><input type="password" name="p"></form></body></html>`

// TestLooksLikeUnrelatedLoginRedirect_RedirectedDotfileIsSuppressed
// reproduces the exact live incident (auth.mygreenlab.org, a
// FusionAuth-hosted OAuth2/OIDC portal): an unrelated candidate path
// (.env) silently redirected to a login wall at a completely different
// URL must be recognized as noise, not a genuine "reachable path" hit.
func TestLooksLikeUnrelatedLoginRedirect_RedirectedDotfileIsSuppressed(t *testing.T) {
	requested := "https://auth.example.com/admin/.env"
	final := "https://auth.example.com/oauth2/authorize?state=abc123&code_challenge=xyz789"
	if !LooksLikeUnrelatedLoginRedirect(requested, final, loginFormBody) {
		t.Error("expected an unrelated dotfile candidate redirected to a login form to be flagged as an unrelated login redirect")
	}
}

// TestLooksLikeUnrelatedLoginRedirect_NoRedirectNeverSuppressed proves
// a genuinely distinct page served directly at the requested URL (no
// redirect at all) is never suppressed by this check, even if it
// happens to contain a password field (e.g. a real, exposed static
// login-page mockup).
func TestLooksLikeUnrelatedLoginRedirect_NoRedirectNeverSuppressed(t *testing.T) {
	requested := "https://example.com/old-login-mockup.html"
	if LooksLikeUnrelatedLoginRedirect(requested, requested, loginFormBody) {
		t.Error("expected no suppression when finalURL equals the requested URL (no redirect happened)")
	}
	if LooksLikeUnrelatedLoginRedirect(requested, "", loginFormBody) {
		t.Error("expected no suppression when finalURL is empty (unknown/failed request)")
	}
}

// TestLooksLikeUnrelatedLoginRedirect_CandidateItselfLoginShapedNeverSuppressed
// proves a wordlist candidate that IS itself meant to reach a login
// page (e.g. "login", "wp-login.php") is never suppressed just because
// it lands on a login form -- that's the expected, genuinely
// interesting result.
func TestLooksLikeUnrelatedLoginRedirect_CandidateItselfLoginShapedNeverSuppressed(t *testing.T) {
	cases := []string{
		"https://example.com/login",
		"https://example.com/wp-login.php",
		"https://example.com/admin/login",
		"https://example.com/sso/start",
	}
	for _, requested := range cases {
		final := "https://example.com/some/other/canonical/login/path"
		if LooksLikeUnrelatedLoginRedirect(requested, final, loginFormBody) {
			t.Errorf("expected %q (itself login-shaped) landing on a login form to NOT be suppressed", requested)
		}
	}
}

// TestLooksLikeUnrelatedLoginRedirect_RedirectWithoutPasswordFieldNotSuppressed
// proves this check only fires when the final page genuinely looks like
// a login form -- an unrelated redirect to some other, non-login 200
// page must not be suppressed by this check (other soft-404 logic is
// responsible for that case).
func TestLooksLikeUnrelatedLoginRedirect_RedirectWithoutPasswordFieldNotSuppressed(t *testing.T) {
	requested := "https://example.com/.env"
	final := "https://example.com/some-other-page"
	if LooksLikeUnrelatedLoginRedirect(requested, final, "<html><body>an ordinary page, no login form</body></html>") {
		t.Error("expected no suppression when the final page has no real password field")
	}
}

// TestRedirectedAway covers the generalized catch-all-redirect guard --
// the live amazon.fr case (every path 301'd to www.amazon.fr/<section>)
// and the legitimate redirects that must NOT be flagged.
func TestRedirectedAway(t *testing.T) {
	cases := []struct {
		name      string
		requested string
		final     string
		want      bool
	}{
		// The live amazon.fr catch-all: off-host bounce.
		{"off-host bounce (.env)", "https://yourorders.amazon.fr/.env", "https://www.amazon.fr/yourorders", true},
		{"off-host bounce (random)", "https://cloud.amazon.fr/zzxq-nonexistent", "https://www.amazon.fr/gp/photos", true},
		{"off-host bounce (actuator)", "https://yourorders.amazon.fr/actuator/health", "https://www.amazon.fr/yourorders", true},
		// Same host, different path -> bounced away.
		{"same host different path", "https://ex.com/.env", "https://ex.com/home", true},
		{"redirect to root", "https://ex.com/foo", "https://ex.com/", true},
		// Legitimate, must NOT be flagged.
		{"no redirect", "https://ex.com/.env", "https://ex.com/.env", false},
		{"empty final", "https://ex.com/.env", "", false},
		{"trailing-slash directory redirect", "https://ex.com/admin", "https://ex.com/admin/", false},
		{"http->https scheme upgrade same path", "http://ex.com/.env", "https://ex.com/.env", false},
		{"query added, same path", "https://ex.com/page", "https://ex.com/page?x=1", false},
	}
	for _, c := range cases {
		if got := RedirectedAway(c.requested, c.final); got != c.want {
			t.Errorf("%s: RedirectedAway(%q, %q) = %v, want %v", c.name, c.requested, c.final, got, c.want)
		}
	}
}

// TestPathIsLoginShaped locks in the carve-out used so a candidate that is
// itself login-shaped is not suppressed by RedirectedAway.
func TestPathIsLoginShaped(t *testing.T) {
	login := []string{
		"https://ex.com/login", "https://ex.com/sign-in", "https://ex.com/sso/start",
		"https://ex.com/authentication", "https://ex.com/admin/login",
	}
	for _, u := range login {
		if !PathIsLoginShaped(u) {
			t.Errorf("expected %q to be login-shaped", u)
		}
	}
	notLogin := []string{
		"https://ex.com/.env", "https://ex.com/actuator/health", "https://ex.com/favicon.ico",
	}
	for _, u := range notLogin {
		if PathIsLoginShaped(u) {
			t.Errorf("expected %q NOT to be login-shaped", u)
		}
	}
}

// TestFetchPathDetailed_ReportsFinalURLAfterRedirect proves the new
// helper correctly reports the URL actually landed on, not just the
// originally requested one, when the server issues a redirect.
func TestFetchPathDetailed_ReportsFinalURLAfterRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/.env", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(loginFormBody))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res := FetchPathDetailed(context.Background(), srv.Client(), srv.URL+"/admin/.env")
	if res.Status != 200 {
		t.Fatalf("expected final status 200, got %d", res.Status)
	}
	if res.FinalURL != srv.URL+"/login" {
		t.Errorf("expected FinalURL %q, got %q", srv.URL+"/login", res.FinalURL)
	}
}

// TestFetchPathDetailed_NoRedirectFinalURLEqualsRequested proves a
// direct, non-redirected response reports FinalURL == the requested
// URL, consistent with LooksLikeUnrelatedLoginRedirect's own
// "finalURL == requestedURL means no redirect happened" check.
func TestFetchPathDetailed_NoRedirectFinalURLEqualsRequested(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	res := FetchPathDetailed(context.Background(), srv.Client(), srv.URL+"/page")
	if res.FinalURL != srv.URL+"/page" {
		t.Errorf("expected FinalURL %q, got %q", srv.URL+"/page", res.FinalURL)
	}
}
