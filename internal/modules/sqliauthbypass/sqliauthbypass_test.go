package sqliauthbypass

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

const loginFormHTML = `<html><body>
<form action="/login" method="POST">
  <input type="text" name="username">
  <input type="password" name="password">
  <input type="submit" value="Log in">
</form>
</body></html>`

const dashboardHTML = `<html><body>Welcome, admin dashboard</body></html>`

// TestTestLoginBypass_SessionCookieOnRedirectIsConfirmed reproduces a
// real, live-caught bug (2026-09-22, dssectrainer.24livehost.com): a
// realistic successful-login flow is POST /login -> 302 + Set-Cookie
// (the new session) -> GET /dashboard, and /dashboard itself checks
// that cookie, redirecting back to the login form for anyone without
// it. Without a cookie jar on the client this package builds, the
// Set-Cookie from the redirect response was silently dropped, so the
// auto-followed GET /dashboard arrived with no session, got bounced
// back to the login form, and a genuinely successful SQL injection
// bypass was wrongly reported as unconfirmed.
func TestTestLoginBypass_SessionCookieOnRedirectIsConfirmed(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("opening sqlite: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE users (username TEXT, password TEXT)`); err != nil {
		t.Fatalf("creating table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (username, password) VALUES ('admin', 'RealAdminPassword!')`); err != nil {
		t.Fatalf("seeding table: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		username := r.Form.Get("username")
		password := r.Form.Get("password")
		// Same genuinely-vulnerable, real-SQLite, raw-string-concatenation
		// query as newRealSQLiVulnerableLoginServer -- only a
		// syntactically valid bypass actually alters the query's logic;
		// the module's own negative-control payload (an unbalanced quote,
		// no valid bypass shape) correctly fails here too, exactly like a
		// real vulnerable app, unlike a naive "contains a quote" stand-in.
		query := fmt.Sprintf(`SELECT username FROM users WHERE username = '%s' AND password = '%s'`, username, password)
		row := db.QueryRow(query)
		var matched string
		if err := row.Scan(&matched); err != nil {
			// Every failed attempt gets its own fresh "anonymous" cookie --
			// TestLoginBypass tries several payloads sequentially reusing
			// the same client/jar, and a stale cookie left over from an
			// earlier attempt must never make a later, genuinely-failed
			// one look successful.
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "anonymous"})
			http.Redirect(w, r, "/dashboard", http.StatusFound)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "valid-session-token"})
		http.Redirect(w, r, "/dashboard", http.StatusFound)
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil || c.Value != "valid-session-token" {
			w.Write([]byte(loginFormHTML)) // anonymous visitor -- bounced back to login
			return
		}
		w.Write([]byte(dashboardHTML))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := LoginForm{PageURL: srv.URL + "/login", ActionURL: srv.URL + "/login", Method: "POST", UsernameField: "username", PasswordField: "password"}
	findings := TestLoginBypass(context.Background(), form, nil)
	if len(findings) == 0 || !findings[0].Exploited {
		t.Fatalf("expected a confirmed login-bypass finding once the redirect's session cookie is preserved, got: %+v", findings)
	}
}

func TestDetectLoginForm(t *testing.T) {
	form, ok := DetectLoginForm("https://example.com/login", loginFormHTML)
	if !ok {
		t.Fatal("expected a login form to be detected")
	}
	if form.UsernameField != "username" || form.PasswordField != "password" {
		t.Errorf("got username=%q password=%q, want username/password", form.UsernameField, form.PasswordField)
	}
}

func TestDetectLoginForm_NoPasswordFieldNotDetected(t *testing.T) {
	_, ok := DetectLoginForm("https://example.com/", `<form><input name="q"></form>`)
	if ok {
		t.Error("expected no login form to be detected without a password field")
	}
}

// newRealSQLiVulnerableLoginServer is a genuinely vulnerable login
// endpoint -- a real SQLite database, and the login check builds its
// query via raw string concatenation (the actual, real-world root
// cause this whole check exists to catch), not a simulated "if
// contains X" stand-in. A classic auth-bypass payload must genuinely
// alter the query's logic to log in, the same as it would against a
// real vulnerable application.
func newRealSQLiVulnerableLoginServer(t *testing.T) *httptest.Server {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("opening sqlite: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE users (username TEXT, password TEXT)`); err != nil {
		t.Fatalf("creating table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (username, password) VALUES ('admin', 'RealAdminPassword!')`); err != nil {
		t.Fatalf("seeding table: %v", err)
	}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		username := r.Form.Get("username")
		password := r.Form.Get("password")
		// Deliberately vulnerable: raw string concatenation, exactly
		// the real-world pattern from the HackTricks "Authentication
		// bypass" section this check targets.
		query := fmt.Sprintf(`SELECT username FROM users WHERE username = '%s' AND password = '%s'`, username, password)
		row := db.QueryRow(query)
		var matched string
		if err := row.Scan(&matched); err != nil {
			w.Write([]byte(loginFormHTML)) // rejected: form re-rendered, same as a real app
			return
		}
		w.Write([]byte(dashboardHTML))
	}))
}

// TestTestLoginBypass_RealSQLiVulnerableServer proves this package's
// payloads genuinely bypass authentication via an actual SQL injection
// against an actual database query -- not a simulated stand-in.
func TestTestLoginBypass_RealSQLiVulnerableServer(t *testing.T) {
	srv := newRealSQLiVulnerableLoginServer(t)
	defer srv.Close()

	form := LoginForm{PageURL: srv.URL + "/login", ActionURL: srv.URL + "/login", Method: "POST", UsernameField: "username", PasswordField: "password"}
	findings := TestLoginBypass(context.Background(), form, nil)

	var exploitedCount int
	for _, f := range findings {
		if f.RawRequest == "" {
			t.Errorf("finding %q has no captured raw request", f.Title)
		}
		if f.Exploited {
			exploitedCount++
			if f.Severity != SeverityHigh {
				t.Errorf("exploited finding severity = %q, want high", f.Severity)
			}
			if !strings.Contains(f.Description, "bypassed") {
				t.Errorf("expected the description to explain the bypass, got %q", f.Description)
			}
		}
	}
	if exploitedCount == 0 {
		t.Fatalf("expected at least one payload to genuinely bypass this real SQLi-vulnerable login, got %d exploited out of %d findings: %+v", exploitedCount, len(findings), findings)
	}
	// A rejected payload (one this real backend's own SQL syntax happens
	// not to bypass, e.g. the MySQL-only "#" comment syntax against
	// SQLite) now produces NO finding at all, so every finding present
	// must be an exploited one -- not len(findings) == len(sqliAuthBypassPayloads).
	if exploitedCount != len(findings) {
		t.Errorf("expected every reported finding to be an exploited bypass (no more 'not exploitable' noise rows), got %d exploited out of %d findings: %+v", exploitedCount, len(findings), findings)
	}
}

// TestTestLoginBypass_WAFBlockingAnyQuoteReportsNoExploit covers a real
// false-positive risk: a WAF (or a naive app that 500s on any raw SQL
// syntax error) blocks/rejects ANY request containing a single quote,
// with a generic page that also happens to lack a password form --
// exactly like a real bypass response, but for every payload, including
// ones that could never be a valid SQL bypass. Without a negative
// control this reports every payload as "confirmed bypass"; with it,
// none should be, since the control payload triggers the identical
// block.
func TestTestLoginBypass_WAFBlockingAnyQuoteReportsNoExploit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if strings.Contains(r.Form.Get("username"), "'") {
			fmt.Fprint(w, "<html><body>Access Denied by WAF</body></html>")
			return
		}
		fmt.Fprint(w, loginFormHTML)
	}))
	defer srv.Close()

	form := LoginForm{PageURL: srv.URL + "/login", ActionURL: srv.URL + "/login", Method: "POST", UsernameField: "username", PasswordField: "password"}
	findings := TestLoginBypass(context.Background(), form, nil)

	for _, f := range findings {
		if f.Exploited {
			t.Errorf("expected no exploited findings when a negative control payload triggers the identical WAF block, got: %+v", f)
		}
	}
	// Only 1 finding now, not one per payload: since the WAF blocks any
	// quote-containing request identically on every attempt
	// (deterministic, not attempt-count-dependent), the fresh
	// per-candidate control recheck (added to fix a real account-
	// lockout false-positive found live) correctly stops testing after
	// the first payload confirms the same block, rather than wasting
	// the remaining attempts re-discovering the identical block.
	if len(findings) != 1 {
		t.Errorf("expected exactly 1 finding (stopped after the first confirmed block), got %d: %+v", len(findings), findings)
	}
}

// TestTestLoginBypass_WAFBlocksAttackShapeButNotControlNoFalseExploit
// reproduces the exact residual gap found in the 2026-10-19 codebase
// audit: a WAF signature keyed on the real ATTACK shape ("OR", a
// classic SQLi tell) blocks every real bypass payload, but controlPayload
// (a bare stray quote + benign text, deliberately NOT attack-shaped)
// sails through untouched -- so the existing control-based mitigation
// (which only catches a GENERIC "blocks any quote" WAF) never detects
// this, and before the fix, this would be misreported as a confirmed
// bypass with the description explicitly (and wrongly) asserting "not
// a WAF block".
func TestTestLoginBypass_WAFBlocksAttackShapeButNotControlNoFalseExploit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if strings.Contains(r.Form.Get("username"), "OR") {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "<html><head><title>Attention Required! | Cloudflare</title></head><body>Sorry, you have been blocked</body></html>")
			return
		}
		fmt.Fprint(w, loginFormHTML)
	}))
	defer srv.Close()

	form := LoginForm{PageURL: srv.URL + "/login", ActionURL: srv.URL + "/login", Method: "POST", UsernameField: "username", PasswordField: "password"}
	findings := TestLoginBypass(context.Background(), form, nil)
	for _, f := range findings {
		if f.Exploited {
			t.Errorf("a WAF block keyed on the attack shape (not caught by the generic quote-only control) must never be mistaken for a confirmed bypass, got: %+v", f)
		}
	}
}

// TestTestLoginBypass_ParameterizedQueryServerReportsNoExploit is the
// regression test for the standing "no false-positive noise" rule: a
// login check using a real parameterized query (the actual fix) is
// never bypassable by these payloads -- they just get treated as
// literal (wrong) username strings, and rejecting every one of the 6
// curated payloads must now produce ZERO findings, not up to 6
// Info-level "tried, not exploitable" noise rows (the bug this package's
// TestLoginBypass used to have, mirroring racecheck.go's own fix for the
// identical noise class).
func TestTestLoginBypass_ParameterizedQueryServerReportsNoExploit(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("opening sqlite: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE users (username TEXT, password TEXT)`); err != nil {
		t.Fatalf("creating table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (username, password) VALUES ('admin', 'RealAdminPassword!')`); err != nil {
		t.Fatalf("seeding table: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		username := r.Form.Get("username")
		password := r.Form.Get("password")
		row := db.QueryRow(`SELECT username FROM users WHERE username = ? AND password = ?`, username, password) // real parameterized query
		var matched string
		if err := row.Scan(&matched); err != nil {
			w.Write([]byte(loginFormHTML))
			return
		}
		w.Write([]byte(dashboardHTML))
	}))
	defer srv.Close()

	form := LoginForm{PageURL: srv.URL + "/login", ActionURL: srv.URL + "/login", Method: "POST", UsernameField: "username", PasswordField: "password"}
	findings := TestLoginBypass(context.Background(), form, nil)

	// Every one of the 6 curated payloads is cleanly rejected by this
	// properly-parameterized server, so the fixed behavior is exactly
	// zero findings -- previously this reported 6 Info-level "tried, not
	// exploitable" rows, one per payload, pure noise for a target that
	// isn't actually vulnerable.
	if len(findings) != 0 {
		t.Errorf("expected zero findings when every SQLi login-bypass payload is cleanly rejected (no more per-payload noise rows), got %d: %+v", len(findings), findings)
	}
}
