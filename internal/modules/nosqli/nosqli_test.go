package nosqli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const loginFormHTML = `<html><body>
<form action="/login" method="POST">
  <input type="text" name="email">
  <input type="password" name="password">
  <input type="submit" value="Log in">
</form>
</body></html>`

func TestDetectLoginForm(t *testing.T) {
	form, ok := DetectLoginForm("https://example.com/login", loginFormHTML)
	if !ok {
		t.Fatal("expected a login form to be detected")
	}
	if form.UsernameField != "email" || form.PasswordField != "password" {
		t.Errorf("got username=%q password=%q, want email/password", form.UsernameField, form.PasswordField)
	}
	if form.ActionURL != "https://example.com/login" {
		t.Errorf("ActionURL = %q", form.ActionURL)
	}
}

func TestDetectLoginForm_NoPasswordFieldNotDetected(t *testing.T) {
	_, ok := DetectLoginForm("https://example.com/", `<form><input name="q"></form>`)
	if ok {
		t.Error("expected no login form to be detected without a password field")
	}
}

// realNoSQLOperators mirrors nosqliOperators (package-private, so a
// literal copy of the operator names here) -- the fixture below only
// treats THESE as genuine MongoDB operators, the same way a real
// MongoDB backend's query semantics would, so the negative control
// (a bracket-notation field name that ISN'T one of these) is correctly
// NOT treated as a bypass by this fixture, same as a real one.
var realNoSQLOperators = []string{"$ne", "$gt", "$regex"}

// TestTestLoginBypass_VulnerableServerAcceptsOperatorInjection
// simulates a backend that (deliberately, to represent the real bug)
// treats a bracket-notation field name as a MongoDB $ne/$gt/$regex
// operator and logs in successfully for any of them, while properly
// rejecting a normal wrong-credentials submission -- and, like a real
// MongoDB backend, does NOT treat an arbitrary/unrecognized
// bracket-notation operator name as anything special.
// TestTestLoginBypass_SessionCookieOnRedirectIsConfirmed reproduces a
// real, live-caught bug (2026-09-22, dssectrainer.24livehost.com; see
// sqliauthbypass's identical test, this package mirrors its exact
// structure): a realistic successful-login flow is POST /login -> 302 +
// Set-Cookie (the new session) -> GET /dashboard, and /dashboard itself
// checks that cookie, redirecting back to the login form for anyone
// without it. Without a cookie jar on the client this package builds,
// the Set-Cookie from the redirect response was silently dropped, so
// the auto-followed GET /dashboard arrived with no session, got
// bounced back to the login form, and a genuinely successful NoSQL
// operator-injection bypass was wrongly reported as unconfirmed.
func TestTestLoginBypass_SessionCookieOnRedirectIsConfirmed(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		bypassed := false
		if r.Form.Get("email") == "" && r.Form.Get("password") == "" {
			for k := range r.Form {
				for _, op := range realNoSQLOperators {
					if strings.Contains(k, "["+op+"]") {
						bypassed = true
					}
				}
			}
		}
		// Every attempt (bypass or not) gets its own fresh, deterministic
		// cookie reflecting THAT attempt's real outcome -- a stale cookie
		// left over from an earlier attempt must never make a later,
		// genuinely-failed one look successful.
		if bypassed {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "valid-session-token"})
		} else {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "anonymous"})
		}
		http.Redirect(w, r, "/dashboard", http.StatusFound)
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil || c.Value != "valid-session-token" {
			w.Write([]byte(loginFormHTML)) // anonymous visitor -- bounced back to login
			return
		}
		w.Write([]byte("<html><body>Welcome, admin dashboard</body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := LoginForm{PageURL: srv.URL + "/login", ActionURL: srv.URL + "/login", Method: "POST", UsernameField: "email", PasswordField: "password"}
	findings := TestLoginBypass(context.Background(), form, nil)

	var exploitedCount int
	for _, f := range findings {
		if f.Exploited {
			exploitedCount++
		}
	}
	if exploitedCount == 0 {
		t.Fatalf("expected at least one confirmed bypass finding once the redirect's session cookie is preserved, got: %+v", findings)
	}
}

func TestTestLoginBypass_VulnerableServerAcceptsOperatorInjection(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		// Real form fields present -> normal (correct or incorrect)
		// credential check; bracket-notation fields present -> treat as
		// "operator injection succeeded" for this test fixture.
		if r.Form.Get("email") != "" || r.Form.Get("password") != "" {
			w.Write([]byte(loginFormHTML)) // wrong credentials: form re-rendered
			return
		}
		for k := range r.Form {
			for _, op := range realNoSQLOperators {
				if strings.Contains(k, "["+op+"]") {
					w.Write([]byte("<html><body>Welcome, admin dashboard</body></html>"))
					return
				}
			}
		}
		w.Write([]byte(loginFormHTML))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := LoginForm{PageURL: srv.URL + "/login", ActionURL: srv.URL + "/login", Method: "POST", UsernameField: "email", PasswordField: "password"}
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
		}
	}
	if exploitedCount != len(nosqliOperators) {
		t.Errorf("expected all %d operators to be reported exploited against this vulnerable fixture, got %d: %+v", len(nosqliOperators), exploitedCount, findings)
	}
}

// TestTestLoginBypass_JSONFallbackConfirmsWhenFormEncodedDoesNot proves
// the actual point of the JSON-body fallback: a backend whose
// form-urlencoded path is safe (or filtered -- indistinguishable from
// outside) but whose JSON-body path has the identical, real NoSQL-
// operator-injection bug must be caught by the fallback even though the
// plain form-urlencoded pass finds nothing.
func TestTestLoginBypass_JSONFallbackConfirmsWhenFormEncodedDoesNot(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
				for _, v := range body {
					if nested, ok := v.(map[string]any); ok {
						for k := range nested {
							for _, op := range realNoSQLOperators {
								if k == op {
									w.Write([]byte("<html><body>Welcome, admin dashboard</body></html>"))
									return
								}
							}
						}
					}
				}
			}
			w.Write([]byte(loginFormHTML))
			return
		}
		// form-urlencoded path: always just re-renders the form, as if a
		// WAF strips/neutralizes the bracket-notation field names before
		// they ever reach the application (or the app itself is safe --
		// indistinguishable from outside, and not the point of this test).
		w.Write([]byte(loginFormHTML))
	}))
	defer srv.Close()

	form := LoginForm{PageURL: srv.URL + "/login", ActionURL: srv.URL + "/login", Method: "POST", UsernameField: "email", PasswordField: "password"}
	findings := TestLoginBypass(context.Background(), form, nil)

	var exploited []Finding
	for _, f := range findings {
		if f.Exploited {
			exploited = append(exploited, f)
		}
	}
	if len(exploited) != len(nosqliOperators) {
		t.Fatalf("expected all %d operators confirmed via the JSON fallback, got %d exploited: %+v", len(nosqliOperators), len(exploited), findings)
	}
	for _, f := range exploited {
		if !strings.Contains(f.Title, "JSON body") {
			t.Errorf("expected the exploited finding to say it came from the JSON body encoding, got title %q", f.Title)
		}
	}
}

// TestTestLoginBypass_JSONFallbackNotAttemptedWhenFormEncodedConfirms
// is the negative control: when the plain form-urlencoded pass already
// confirms a bypass, the JSON fallback must never even be attempted --
// asserted via a real request counter, not just by inspecting findings.
func TestTestLoginBypass_JSONFallbackNotAttemptedWhenFormEncodedConfirms(t *testing.T) {
	var jsonRequests int32
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
			atomic.AddInt32(&jsonRequests, 1)
			w.Write([]byte(loginFormHTML))
			return
		}
		r.ParseForm()
		if r.Form.Get("email") != "" || r.Form.Get("password") != "" {
			w.Write([]byte(loginFormHTML))
			return
		}
		for k := range r.Form {
			for _, op := range realNoSQLOperators {
				if strings.Contains(k, "["+op+"]") {
					w.Write([]byte("<html><body>Welcome, admin dashboard</body></html>"))
					return
				}
			}
		}
		w.Write([]byte(loginFormHTML))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := LoginForm{PageURL: srv.URL + "/login", ActionURL: srv.URL + "/login", Method: "POST", UsernameField: "email", PasswordField: "password"}
	findings := TestLoginBypass(context.Background(), form, nil)

	var exploitedCount int
	for _, f := range findings {
		if f.Exploited {
			exploitedCount++
		}
	}
	if exploitedCount != len(nosqliOperators) {
		t.Fatalf("expected all %d operators confirmed via the form-urlencoded pass, got %d", len(nosqliOperators), exploitedCount)
	}
	if got := atomic.LoadInt32(&jsonRequests); got != 0 {
		t.Errorf("expected the JSON fallback to never be attempted once the form-urlencoded pass confirmed a bypass, got %d JSON request(s)", got)
	}
}

// TestTestLoginBypass_ParserCrashesOnAnyBracketFieldReportsNoExploit
// covers a real false-positive risk: a naive framework whose form
// parser panics/errors on ANY unexpected bracket-notation field name
// (not specifically because it understood $ne/$gt/$regex as a MongoDB
// operator) recovers into a generic error page with no login form --
// indistinguishable from a real bypass unless a negative control
// (a bracket-notation field that ISN'T a real operator) is also tried.
func TestTestLoginBypass_ParserCrashesOnAnyBracketFieldReportsNoExploit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		for k := range r.Form {
			if strings.Contains(k, "[") {
				fmt.Fprint(w, "<html><body>500 Internal Server Error</body></html>")
				return
			}
		}
		fmt.Fprint(w, loginFormHTML)
	}))
	defer srv.Close()

	form := LoginForm{PageURL: srv.URL + "/login", ActionURL: srv.URL + "/login", Method: "POST", UsernameField: "email", PasswordField: "password"}
	findings := TestLoginBypass(context.Background(), form, nil)

	for _, f := range findings {
		if f.Exploited {
			t.Errorf("expected no exploited findings when a negative control also crashes the parser, got: %+v", f)
		}
	}
	// Only 1 finding now, not one per operator: since the parser
	// crashes identically for EVERY bracket-notation field on every
	// request (deterministic, not attempt-count-dependent), the fresh
	// per-candidate control recheck (added to fix a real account-
	// lockout false-positive found live) correctly stops testing after
	// the first operator confirms the same noise, rather than wasting
	// the remaining attempts re-discovering the identical crash.
	if len(findings) != 1 {
		t.Errorf("expected exactly 1 finding (stopped after the first confirmed noise), got %d: %+v", len(findings), findings)
	}
}

// TestTestLoginBypass_SafeServerReportsNoExploit covers the common,
// correct case: the backend never treats bracket-notation fields
// specially, so every attempt (form-urlencoded AND the JSON fallback,
// since nothing was confirmed to stop it early) should just look like
// a normal reject -- and, per this project's standing "only list when
// genuinely bypassed" rule, a plain rejection produces NO finding at
// all, not an Info "tried, not exploitable" row per operator.
func TestTestLoginBypass_SafeServerReportsNoExploit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(loginFormHTML)) // always rejects, form always re-rendered
	}))
	defer srv.Close()

	form := LoginForm{PageURL: srv.URL + "/login", ActionURL: srv.URL + "/login", Method: "POST", UsernameField: "email", PasswordField: "password"}
	findings := TestLoginBypass(context.Background(), form, nil)

	for _, f := range findings {
		if f.Exploited {
			t.Errorf("expected no exploited findings against a safe server, got: %+v", f)
		}
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings against a safe server that plainly rejects every operator (both encoding passes), got %d: %+v", len(findings), findings)
	}
}

// TestRunOperatorPass_PlainRejectionProducesNoFindings proves the fix
// for the generic "tried, not exploitable" noise Finding removed from
// runOperatorPass's final catch-all else branch: a target that rejects
// every NoSQL operator attempt with a plain, unambiguous rejection
// (same as the wrong-credentials baseline, real 2xx/3xx status) must
// now produce ZERO findings, where it previously produced one Info row
// per operator -- matching the identical fix already applied to
// sqliauthbypass.TestLoginBypass and forbiddenbypass.Confirm for this
// project's standing "only list when genuinely bypassed" rule.
func TestRunOperatorPass_PlainRejectionProducesNoFindings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(loginFormHTML))
	}))
	defer srv.Close()

	form := LoginForm{PageURL: srv.URL + "/login", ActionURL: srv.URL + "/login", Method: "POST", UsernameField: "email", PasswordField: "password"}
	client := newClient(context.Background())
	out, anyExploited, lockedOut, err := runOperatorPass(context.Background(), client, form, submitLogin, "form-urlencoded", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if anyExploited || lockedOut {
		t.Errorf("expected no exploited/lockedOut signal for a plain rejection, got anyExploited=%v lockedOut=%v", anyExploited, lockedOut)
	}
	if len(out) != 0 {
		t.Errorf("expected zero findings for a plain rejection of every operator, got %d: %+v", len(out), out)
	}
}

// TestRunOperatorPass_FreshControlRecheckErrorSkipsOperator reproduces
// the second audit bug: when the fresh-control-recheck request itself
// errors, the old code fell back to the STALE pre-loop control value
// (still true/"form present" here) and treated that as a confirmed
// bypass for every operator whose recheck failed -- reintroducing the
// exact false-positive risk (a stale control from before a lockout the
// scanner's own prior attempts could have triggered) the fresh recheck
// was added to close, just gated on request failure instead of design.
// This fixture makes every operator attempt look like a potential
// bypass (the login form disappears, wrong-credentials baseline still
// shows it) and, via an httptest hijack, fails every fresh-control-
// recheck request with a genuine transport-level error rather than an
// HTTP response. Fixed behavior: the operator is skipped as
// inconclusive (no finding either way) and the loop moves on -- zero
// findings overall, not a false "confirmed bypass" for every operator.
func TestRunOperatorPass_FreshControlRecheckErrorSkipsOperator(t *testing.T) {
	var controlRequests int32
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		isControl, isOperatorAttempt := false, false
		for k := range r.Form {
			if strings.Contains(k, "["+nosqliControlOperator+"]") {
				isControl = true
			} else if strings.Contains(k, "[") {
				isOperatorAttempt = true
			}
		}
		if isControl {
			atomic.AddInt32(&controlRequests, 1)
			// t.Fatal must not be called from this handler goroutine (only
			// the test's own goroutine may call it) -- Errorf is safe from
			// any goroutine, so use that plus a plain return on failure.
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("httptest ResponseWriter does not support Hijack")
				return
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Errorf("hijack failed: %v", err)
				return
			}
			conn.Close() // simulate a dropped connection: submit's cerr != nil
			return
		}
		if isOperatorAttempt {
			// Every real operator attempt "succeeds" (form disappears) --
			// representing a case that WOULD look like a confirmed bypass
			// if the fresh control recheck's result could be trusted.
			w.Write([]byte("<html><body>Welcome, admin dashboard</body></html>"))
			return
		}
		w.Write([]byte(loginFormHTML)) // wrong-credentials baseline: normal rejection
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := LoginForm{PageURL: srv.URL + "/login", ActionURL: srv.URL + "/login", Method: "POST", UsernameField: "email", PasswordField: "password"}
	client := newClient(context.Background())
	out, anyExploited, lockedOut, err := runOperatorPass(context.Background(), client, form, submitLogin, "form-urlencoded", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if anyExploited {
		t.Errorf("expected no exploited finding when every fresh control recheck errors (would be trusting a stale value), got: %+v", out)
	}
	if lockedOut {
		t.Errorf("expected lockedOut=false -- a recheck error is inconclusive, not a confirmed lockout")
	}
	if len(out) != 0 {
		t.Errorf("expected zero findings (every operator skipped as inconclusive), got %d: %+v", len(out), out)
	}
	if got := atomic.LoadInt32(&controlRequests); got != int32(len(nosqliOperators)) {
		t.Errorf("expected one fresh control recheck attempt per operator (%d), got %d", len(nosqliOperators), got)
	}
}
