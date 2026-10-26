package authcrawl

import (
	"context"
	"html/template"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

var loginPageTmpl = template.Must(template.New("login").Parse(`<html><body>
<form method="POST" action="/login">
  <input type="email" name="email">
  <input type="password" name="password">
  <input type="submit" value="Log in">
</form>
{{if .Message}}<p>{{.Message}}</p>{{end}}
</body></html>`))

// TestTestBruteForceProtection_LockoutDetected simulates a server that
// locks an account after 3 failed attempts (fewer than the 5 wrong
// passwords this package tries), so the real password should also be
// rejected once locked out -- LockoutObserved must come back true.
func TestTestBruteForceProtection_LockoutDetected(t *testing.T) {
	var mu sync.Mutex
	failedAttempts := 0
	const correctPassword = "correct-horse-battery-staple"

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		locked := failedAttempts >= 3
		mu.Unlock()
		msg := ""
		if locked {
			msg = "Account locked due to too many failed attempts."
		}
		loginPageTmpl.Execute(w, map[string]string{"Message": msg})
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		mu.Lock()
		locked := failedAttempts >= 3
		if !locked && r.FormValue("password") == correctPassword {
			failedAttempts = 0
			mu.Unlock()
			w.Write([]byte("<html><body>Welcome back!</body></html>"))
			return
		}
		failedAttempts++
		mu.Unlock()
		loginPageTmpl.Execute(w, map[string]string{"Message": "Account locked due to too many failed attempts."})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.TestBruteForceProtection(context.Background(), srv.URL, "alice@example.com", correctPassword)
	if !result.Attempted {
		t.Fatal("expected the login page to be found and attempts made")
	}
	if !result.LockoutObserved {
		t.Errorf("expected lockout to be observed after 3+ failed attempts, got: %+v", result)
	}
	if result.CorrectPasswordWorkedAfter {
		t.Error("expected the correct password to NOT work once the account is locked")
	}
}

// TestTestBruteForceProtection_AlreadyLockedAccountSkipsTestHonestly
// locks in the fix for a real gap: if the account is ALREADY
// locked/broken before this test ever runs (e.g. left over from an
// earlier run of this same opt-in test, which can trigger a real
// lockout), the correct password fails from the very first attempt.
// Before this fix, that would still run all 5 wrong-password attempts
// and misreport `LockoutObserved: true` as if THIS run caused it. After
// the fix, a baseline check catches the already-broken account BEFORE
// any wrong attempts are made, and reports an honest "could not
// establish a baseline" result instead.
func TestTestBruteForceProtection_AlreadyLockedAccountSkipsTestHonestly(t *testing.T) {
	const correctPassword = "correct-horse-battery-staple"
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		loginPageTmpl.Execute(w, map[string]string{"Message": "Account locked due to too many failed attempts."})
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		// The account is already locked -- even the correct password is
		// rejected, from the very first attempt.
		loginPageTmpl.Execute(w, map[string]string{"Message": "Account locked due to too many failed attempts."})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.TestBruteForceProtection(context.Background(), srv.URL, "alice@example.com", correctPassword)
	if result.Attempted {
		t.Fatalf("expected Attempted=false when the baseline login check itself fails, got: %+v", result)
	}
	if result.AttemptsTried != 0 {
		t.Errorf("expected zero wrong-password attempts to be made against an already-broken account, got: %+v", result)
	}
	if result.LockoutObserved {
		t.Error("expected LockoutObserved to stay false -- this test never ran the wrong-password loop, so it can't have caused a lockout")
	}
	if result.Reason == "" {
		t.Error("expected an honest, non-empty reason explaining why brute-force testing was skipped")
	}
}

// TestTestBruteForceProtection_NoLockoutMeansCorrectPasswordWorks
// covers a server with no lockout at all: the correct password should
// still work after 5 wrong attempts.
func TestTestBruteForceProtection_NoLockoutMeansCorrectPasswordWorks(t *testing.T) {
	const correctPassword = "correct-horse-battery-staple"
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		loginPageTmpl.Execute(w, map[string]string{})
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.FormValue("password") == correctPassword {
			w.Write([]byte("<html><body>Welcome back!</body></html>"))
			return
		}
		loginPageTmpl.Execute(w, map[string]string{})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.TestBruteForceProtection(context.Background(), srv.URL, "alice@example.com", correctPassword)
	if !result.Attempted || result.AttemptsTried != len(wrongPasswordAttempts) {
		t.Fatalf("expected all %d wrong attempts to be tried, got: %+v", len(wrongPasswordAttempts), result)
	}
	if result.LockoutObserved {
		t.Error("expected no lockout against a server with no rate-limiting at all")
	}
	if !result.CorrectPasswordWorkedAfter {
		t.Error("expected the correct password to still work when there's no lockout")
	}
}

// TestTestBruteForceProtection_TransientFailureOnFinalCheckDoesNotReportLockout
// locks in a real bug: the FINAL correct-password check (after the 5
// wrong attempts) used to conclude LockoutObserved from a single
// attempt, with no retry -- a one-off transient failure there (a slow
// render, a momentary hiccup, nothing to do with real rate-limiting)
// would wrongly report a lockout, silently SUPPRESSING the real "no
// lockout observed" Medium-severity finding this test's own target
// actually deserves. This fixture's server has NO real lockout at all,
// but glitches exactly once on the second submission of the correct
// password (the first final-check attempt, after the baseline check's
// own first correct-password submission) before working normally again.
func TestTestBruteForceProtection_TransientFailureOnFinalCheckDoesNotReportLockout(t *testing.T) {
	const correctPassword = "correct-horse-battery-staple"
	var mu sync.Mutex
	correctPasswordSubmissions := 0

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		loginPageTmpl.Execute(w, map[string]string{})
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.FormValue("password") == correctPassword {
			mu.Lock()
			correctPasswordSubmissions++
			n := correctPasswordSubmissions
			mu.Unlock()
			if n == 2 {
				// Simulate a one-off transient glitch on exactly the
				// first final-check attempt (submission #1 is the
				// baseline check, which must succeed) -- nothing to do
				// with real rate-limiting.
				loginPageTmpl.Execute(w, map[string]string{})
				return
			}
			w.Write([]byte("<html><body>Welcome back!</body></html>"))
			return
		}
		loginPageTmpl.Execute(w, map[string]string{})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.TestBruteForceProtection(context.Background(), srv.URL, "alice@example.com", correctPassword)
	if !result.Attempted {
		t.Fatalf("expected the baseline check to succeed and the test to run, got: %+v", result)
	}
	if result.LockoutObserved {
		t.Error("expected a single transient failure on the final check to be retried, not misreported as a real lockout")
	}
	if !result.CorrectPasswordWorkedAfter {
		t.Error("expected CorrectPasswordWorkedAfter=true once the retry succeeds")
	}
}

// TestTestBruteForceProtectionAt_ExplicitURLSkipsGuessedSearch locks in
// a real, live-confirmed gap (2026-09-28, a real DVWA target): a site
// can have a SEPARATE, independently-reachable login form (DVWA's own
// dedicated "Brute Force" lab page, distinct from its main login.php)
// that the guessed-path search (findLoginPage's short candidate list --
// /wp-login.php, /login, /admin, ...) would never find on its own, since
// it isn't at any of those paths and isn't linked from the host root
// either in this fixture. TestBruteForceProtectionAt takes the exact URL
// directly instead, the same way Login()'s own loginURL parameter does.
func TestTestBruteForceProtectionAt_ExplicitURLSkipsGuessedSearch(t *testing.T) {
	const correctPassword = "correct-horse-battery-staple"
	// Self-submitting (empty action, like DVWA's own real "action=\"#\""
	// brute-force lab page), so this stays reachable ONLY at the one
	// explicit path below -- no dependency on loginPageTmpl's own
	// hardcoded "/login" action.
	selfSubmitTmpl := template.Must(template.New("brute").Parse(`<html><body>
<form method="GET">
  <input type="text" name="username">
  <input type="password" name="password">
  <input type="submit" name="Login" value="Login">
</form>
{{if .Message}}<p>{{.Message}}</p>{{end}}
</body></html>`))

	mux := http.NewServeMux()
	// Deliberately at a path findLoginPage's guessed search would never
	// try, and the host root ("/") has no link to it either -- the ONLY
	// way to reach this form is the explicit URL.
	mux.HandleFunc("/vulnerabilities/brute/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("Login") != "" && r.URL.Query().Get("password") == correctPassword {
			w.Write([]byte("<html><body>Welcome to the password protected area alice</body></html>"))
			return
		}
		selfSubmitTmpl.Execute(w, map[string]string{})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>unrelated homepage, no login link here</body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.TestBruteForceProtectionAt(context.Background(), srv.URL+"/vulnerabilities/brute/", "alice@example.com", correctPassword)
	if !result.Attempted {
		t.Fatalf("expected the explicit login URL to be used directly and attempts made, got: %+v", result)
	}
	if result.LockoutObserved {
		t.Error("expected no lockout against a fixture with no rate-limiting at all")
	}
	if !result.CorrectPasswordWorkedAfter {
		t.Error("expected CorrectPasswordWorkedAfter=true")
	}
}
