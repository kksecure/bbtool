package authcrawl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"bbtool/internal/modules/authharden"
)

func TestLogoutWordRe_MatchesLogoutShapedTextNotUnrelated(t *testing.T) {
	matches := []string{"Log Out", "log out", "Logout", "LOGOUT", "Sign Out", "signout", "Sign-Out", "/logout", "/api/sign_out"}
	for _, s := range matches {
		if !logoutWordRe.MatchString(s) {
			t.Errorf("expected logoutWordRe to match %q", s)
		}
	}
	nonMatches := []string{"Log In", "Delete Account", "Sign Up", "Settings", "/profile", "Checkout"}
	for _, s := range nonMatches {
		if logoutWordRe.MatchString(s) {
			t.Errorf("expected logoutWordRe to NOT match %q", s)
		}
	}
}

// newLogoutFixtureServer builds a real, stateful server simulating a
// session that is (invalidate=true) or is NOT (invalidate=false)
// actually revoked server-side on logout -- a session cookie is just an
// opaque token checked against a server-side "active sessions" set,
// exactly the real-world shape this check is meant to catch.
func newLogoutFixtureServer(t *testing.T, invalidateOnLogout bool) *httptest.Server {
	t.Helper()
	active := map[string]bool{}
	const sessionCookieName = "session_id"
	const sessionToken = "test-session-token-12345"

	mux := http.NewServeMux()
	isAuthed := func(r *http.Request) bool {
		c, err := r.Cookie(sessionCookieName)
		return err == nil && active[c.Value]
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if isAuthed(r) {
			w.Write([]byte(`<html><body><h1>Welcome back</h1><a href="/logout">Log Out</a></body></html>`))
			return
		}
		w.Write([]byte(loginFormHTML))
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if r.FormValue("email") == "tester@example.com" && r.FormValue("password") == "hunter2" {
				active[sessionToken] = true
				http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: sessionToken, Path: "/"})
				w.Write([]byte(`<html><body><h1>Welcome back</h1><a href="/logout">Log Out</a></body></html>`))
				return
			}
		}
		if isAuthed(r) { // GET /login while already authenticated -- same as "/", must also serve authenticated content
			w.Write([]byte(`<html><body><h1>Welcome back</h1><a href="/logout">Log Out</a></body></html>`))
			return
		}
		w.Write([]byte(loginFormHTML))
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		if invalidateOnLogout {
			delete(active, sessionToken) // the safe, correct behavior
		}
		http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "", MaxAge: -1, Path: "/"})
		w.Write([]byte(loginFormHTML))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestTestLogoutInvalidation_ConfirmsRealVulnerability is the end-to-end
// proof: a server that accepts "logout" as a client-side-only action
// (never actually revokes the session token) must be confirmed
// Exploited-worthy when the OLD cookie is replayed afterward.
func TestTestLogoutInvalidation_ConfirmsRealVulnerability(t *testing.T) {
	srv := newLogoutFixtureServer(t, false)

	result := testBrowser.TestLogoutInvalidation(context.Background(), srv.URL, "tester@example.com", "hunter2")
	if !result.Attempted {
		t.Fatalf("expected Attempted=true, got reason: %q", result.Reason)
	}
	if !result.LoggedOut {
		t.Fatal("expected the browser's own live view to look logged out after clicking the logout link")
	}
	if result.SessionCookieName == "" || result.SessionCookieValue == "" {
		t.Fatal("expected a captured session cookie name/value")
	}

	verified, evidence := authharden.VerifyFixationExploitable(context.Background(), result.ProtectedURL, result.SessionCookieName, result.SessionCookieValue)
	if !verified {
		t.Fatalf("expected the pre-logout cookie to still be verified as granting real access against a server that never revokes it, evidence: %q", evidence)
	}
}

// TestTestLogoutInvalidation_SafeServerNotConfirmed is the negative
// control: a server that genuinely revokes the session token on logout
// must NOT have its old cookie verified as still granting access.
func TestTestLogoutInvalidation_SafeServerNotConfirmed(t *testing.T) {
	srv := newLogoutFixtureServer(t, true)

	result := testBrowser.TestLogoutInvalidation(context.Background(), srv.URL, "tester@example.com", "hunter2")
	if !result.Attempted || !result.LoggedOut {
		t.Fatalf("expected a successful attempt and logged-out state, got %+v", result)
	}

	verified, evidence := authharden.VerifyFixationExploitable(context.Background(), result.ProtectedURL, result.SessionCookieName, result.SessionCookieValue)
	if verified {
		t.Errorf("expected the pre-logout cookie to NOT be verified against a server that correctly revokes it, but got evidence: %q", evidence)
	}
}

// TestTestLogoutInvalidation_ChangePasswordSectionNotMisreadAsLoggedOut
// locks in the fix for the exact bug shape already fixed once for
// login-SUCCESS detection: LoggedOut used to be inferred purely from
// whether a password field was present on the protected page after
// clicking logout. A still-logged-in dashboard with its own unrelated
// "Change Password" section (also has a password field, same URL, no
// accompanying username/email field) must NOT be misread as a dead
// session -- this server's /logout never actually invalidates anything,
// so a wrongly-reported LoggedOut=true here would be a straight false
// positive.
func TestTestLogoutInvalidation_ChangePasswordSectionNotMisreadAsLoggedOut(t *testing.T) {
	active := map[string]bool{}
	const sessionCookieName = "session_id"
	const sessionToken = "test-session-token-99999"
	const plainWelcomeHTML = `<html><body><h1>Welcome back</h1><a href="/logout">Log Out</a></body></html>`
	const dashboardWithChangePasswordHTML = `<html><body>
		<h1>Welcome back</h1>
		<a href="/logout">Log Out</a>
		<h2>Change Password</h2>
		<form action="/change-password" method="post">
			<input type="password" name="current_password">
			<input type="password" name="new_password">
			<input type="submit" value="Update Password">
		</form>
	</body></html>`

	// authedPage renders the plain welcome page on its FIRST render --
	// the page login itself lands on, so attemptLogin's own unrelated
	// success signal (password field ABSENT anywhere on the page) isn't
	// confused by the change-password section this test is actually
	// about -- and the change-password-bearing dashboard on every
	// render after that, including the one this test cares about:
	// re-visiting that SAME URL later, after clicking logout.
	var authedPageHits int32
	authedPage := func() []byte {
		if atomic.AddInt32(&authedPageHits, 1) == 1 {
			return []byte(plainWelcomeHTML)
		}
		return []byte(dashboardWithChangePasswordHTML)
	}

	mux := http.NewServeMux()
	isAuthed := func(r *http.Request) bool {
		c, err := r.Cookie(sessionCookieName)
		return err == nil && active[c.Value]
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if isAuthed(r) {
			w.Write(authedPage())
			return
		}
		w.Write([]byte(loginFormHTML))
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if r.FormValue("email") == "tester@example.com" && r.FormValue("password") == "hunter2" {
				active[sessionToken] = true
				http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: sessionToken, Path: "/"})
				w.Write(authedPage())
				return
			}
		}
		if isAuthed(r) { // GET /login while already authenticated
			w.Write(authedPage())
			return
		}
		w.Write([]byte(loginFormHTML))
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		// Deliberately never invalidates the session -- the bug this
		// test guards against is misreporting a session that's still
		// perfectly valid, independent of whether logout itself works.
		w.Write(authedPage())
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	result := testBrowser.TestLogoutInvalidation(context.Background(), srv.URL, "tester@example.com", "hunter2")
	if !result.Attempted {
		t.Fatalf("expected Attempted=true, got reason: %q", result.Reason)
	}
	if result.LoggedOut {
		t.Errorf("expected LoggedOut=false: the password field belongs to an unrelated change-password section on a page the session is still logged into, reason: %q", result.Reason)
	}
}

// TestTestLogoutInvalidation_RedirectSignalStillDetectsRealLogout proves
// the OTHER positive signal (a genuine redirect to a different, login-
// shaped URL) still correctly reports LoggedOut=true even when the
// login page it lands on has no username/email field at all (a
// passwordless-look SSO widget where the username was already
// established by a prior step) -- the fix must not require BOTH
// signals, either one is enough.
func TestTestLogoutInvalidation_RedirectSignalStillDetectsRealLogout(t *testing.T) {
	active := map[string]bool{}
	const sessionCookieName = "session_id"
	const sessionToken = "test-session-token-77777"

	mux := http.NewServeMux()
	isAuthed := func(r *http.Request) bool {
		c, err := r.Cookie(sessionCookieName)
		return err == nil && active[c.Value]
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if r.FormValue("password") == "hunter2" {
				active[sessionToken] = true
				http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: sessionToken, Path: "/"})
				http.Redirect(w, r, "/dashboard", http.StatusFound)
				return
			}
		}
		if isAuthed(r) {
			http.Redirect(w, r, "/dashboard", http.StatusFound)
			return
		}
		w.Write([]byte(`<html><body><form action="/" method="post"><input type="password" name="password"><input type="submit"></form></body></html>`))
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		if isAuthed(r) {
			w.Write([]byte(`<html><body><h1>Welcome back</h1><a href="/logout">Log Out</a></body></html>`))
			return
		}
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		delete(active, sessionToken)
		http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "", MaxAge: -1, Path: "/"})
		http.Redirect(w, r, "/", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	result := testBrowser.TestLogoutInvalidation(context.Background(), srv.URL, "tester@example.com", "hunter2")
	if !result.Attempted {
		t.Fatalf("expected Attempted=true, got reason: %q", result.Reason)
	}
	if !result.LoggedOut {
		t.Errorf("expected LoggedOut=true: logout genuinely redirected to a different, login-shaped URL, reason: %q", result.Reason)
	}
}
