package authcrawl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const loginFormHTML = `<html><body>
<form action="/login" method="post">
  <input type="hidden" name="csrf_token" value="abc123">
  <input type="text" name="email" id="email">
  <input type="password" name="password">
  <input type="submit" value="Log in">
</form>
</body></html>`

const dashboardHTML = `<html><body><h1>Welcome back</h1></body></html>`

// TestLogin_SuccessGenericForm covers the generic (non-WordPress) path
// end-to-end in a real browser: navigate to the login page, type into
// the real form fields, submit, and confirm the login form is gone
// afterward.
func TestLogin_SuccessGenericForm(t *testing.T) {
	var loggedIn bool
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>home</body></html>`))
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if r.FormValue("csrf_token") != "abc123" {
				t.Errorf("expected hidden csrf_token to be resubmitted, got %q", r.FormValue("csrf_token"))
			}
			if r.FormValue("email") != "tester@example.com" || r.FormValue("password") != "hunter2" {
				t.Errorf("credentials not submitted correctly: email=%q password=%q", r.FormValue("email"), r.FormValue("password"))
			}
			loggedIn = true
			w.Write([]byte(dashboardHTML))
			return
		}
		if loggedIn {
			w.Write([]byte(dashboardHTML))
			return
		}
		w.Write([]byte(loginFormHTML))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Login(context.Background(), srv.URL, "tester@example.com", "hunter2", "")
	if !result.Attempted {
		t.Fatal("expected Attempted = true, a login page exists")
	}
	if !result.Success {
		t.Fatalf("expected Success = true, got reason: %q", result.Reason)
	}
}

// TestLogin_DiscoversLinksOnLoginPage proves the fix for a real live
// gap (37.27.30.183): a "Signup"/"Register" link that exists ONLY on
// the login page (never reachable from any other crawled page) was
// never discovered anywhere in a whole scan, because Login() is the
// only point that ever loads this page's real, unauthenticated
// content, and it previously never extracted links from it at all.
// Covers both a real <a href> and a JS onclick-driven "opener" link
// (register.php's own real markup used both), and proves a dangerous
// link (logout) on the same page is correctly excluded.
func TestLogin_DiscoversLinksOnLoginPage(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>home</body></html>`))
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.Write([]byte(dashboardHTML))
			return
		}
		w.Write([]byte(`<html><body>
<a href="register.php">Signup</a>
<input type="button" value="Signup" onclick="window.location.href='register.php'">
<a href="/logout">Logout</a>
` + loginFormHTML[strings.Index(loginFormHTML, "<form"):]))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Login(context.Background(), srv.URL, "tester@example.com", "hunter2", "")
	if !result.Success {
		t.Fatalf("expected Success = true, got reason: %q", result.Reason)
	}

	want := srv.URL + "/register.php"
	found := false
	for _, l := range result.DiscoveredLinks {
		if l == want {
			found = true
		}
		if strings.Contains(l, "/logout") {
			t.Errorf("expected the dangerous /logout link to be excluded, got it in DiscoveredLinks: %v", result.DiscoveredLinks)
		}
	}
	if !found {
		t.Errorf("expected DiscoveredLinks to include %q (from both the real href and the onclick button, deduped), got: %v", want, result.DiscoveredLinks)
	}
}

// TestLogin_FailureCaptchaChallengeAfterSubmit ensures a post-submit
// CAPTCHA/lockout/invalid-credentials page -- which removes the
// password field just like a genuine dashboard would, but is NOT a
// successful login -- is reported as a failure, not misread as
// success from the field's absence alone.
func TestLogin_FailureCaptchaChallengeAfterSubmit(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.Write([]byte(`<html><body><h1>Please verify you're human</h1><div class="captcha-widget"></div></body></html>`))
			return
		}
		w.Write([]byte(loginFormHTML))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Login(context.Background(), srv.URL, "tester@example.com", "wrong-password", "")
	if !result.Attempted {
		t.Fatal("expected Attempted = true")
	}
	if result.Success {
		t.Error("expected Success = false when a CAPTCHA challenge appears after submitting, even though the password field is gone")
	}
	if !strings.Contains(strings.ToLower(result.Reason), "captcha") && !strings.Contains(strings.ToLower(result.Reason), "challenge") {
		t.Errorf("expected the failure reason to mention the challenge, got %q", result.Reason)
	}
}

// TestLogin_FailureWrongCredentials ensures a login page that keeps
// showing the password field after submission (as if credentials were
// rejected) is reported as a failure, not silently treated as success.
func TestLogin_FailureWrongCredentials(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(loginFormHTML)) // always shows the form, as if login never succeeds
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Login(context.Background(), srv.URL, "tester@example.com", "wrong-password", "")
	if !result.Attempted {
		t.Fatal("expected Attempted = true")
	}
	if result.Success {
		t.Error("expected Success = false when the login form persists after submission")
	}
	if result.Reason == "" {
		t.Error("expected a human-readable reason for the failure")
	}
}

// TestLogin_NoLoginPageFound ensures a site with no password field
// anywhere in the curated candidates is reported as Attempted = false,
// not as a failed login -- there was nothing to try.
func TestLogin_NoLoginPageFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>just a normal page, no login here</body></html>`))
	}))
	defer srv.Close()

	result := testBrowser.Login(context.Background(), srv.URL, "tester@example.com", "hunter2", "")
	if result.Attempted {
		t.Errorf("expected Attempted = false when no login page exists, got Reason=%q", result.Reason)
	}
}

// spaLoginFormHTML reproduces the exact real-world pattern that broke
// login against a real React/Next.js site: the submit button is
// linked to its form via the HTML5 form="id" attribute rather than
// DOM nesting, and the form's onsubmit handler does its own
// client-side navigation instead of a native submission -- calling
// HTMLFormElement.submit() directly (the old primary path) never
// fires "submit" at all, per the DOM spec, so this handler would
// never run and the browser would just GET the current page with the
// field values tacked on as a query string, still showing the same
// login form. Only an actual click on the button fires it correctly.
const spaLoginFormHTML = `<html><body>
<form id="login-form" onsubmit="event.preventDefault(); window.location.href='/dashboard'; return false;">
  <input type="email" name="email">
  <input type="password" name="password">
</form>
<button type="submit" form="login-form">Sign In</button>
</body></html>`

// TestLogin_SuccessSPAFormWithDetachedSubmitButton locks in the fix
// for that exact bug.
func TestLogin_SuccessSPAFormWithDetachedSubmitButton(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(spaLoginFormHTML)) // always the same, regardless of query string
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(dashboardHTML))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Login(context.Background(), srv.URL, "tester@example.com", "hunter2", "")
	if !result.Attempted {
		t.Fatal("expected Attempted = true")
	}
	if !result.Success {
		t.Fatalf("expected Success = true (the button click should fire the onsubmit handler and navigate to /dashboard), got reason: %q", result.Reason)
	}
}

// TestLogin_SuccessNoFormAtAllGenericButtonText covers a login widget
// with literally no <form> element anywhere (a pure client-side
// component: inputs and a button all standalone, submission wired up
// entirely via onClick) whose button doesn't even say "log in" --
// just "Continue", which is common enough on real sites that it's
// worth a broader, form-less-only fallback match.
func TestLogin_SuccessNoFormAtAllGenericButtonText(t *testing.T) {
	const noFormHTML = `<html><body>
<input type="email" id="email">
<input type="password" id="password">
<button onclick="document.title='clicked'; window.location.href='/dashboard';">Continue</button>
</body></html>`
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(noFormHTML))
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(dashboardHTML))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Login(context.Background(), srv.URL, "tester@example.com", "hunter2", "")
	if !result.Attempted {
		t.Fatal("expected Attempted = true")
	}
	if !result.Success {
		t.Fatalf("expected Success = true (the loose form-less fallback should click 'Continue'), got reason: %q", result.Reason)
	}
}

// TestLogin_WordPressSessionCookie covers the WordPress-specific,
// higher-confidence success signal (its own session cookie), which
// takes priority over the generic "form disappeared" heuristic.
func TestLogin_WordPressSessionCookie(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/wp-login.php", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.SetCookie(w, &http.Cookie{Name: "wordpress_logged_in_abc123", Value: "tester", Path: "/"})
			w.Write([]byte(dashboardHTML))
			return
		}
		w.Write([]byte(`<html><body><form action="wp-login.php" method="post">
			<input type="text" name="log">
			<input type="password" name="pwd">
		</form></body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Login(context.Background(), srv.URL, "admin", "hunter2", "")
	if !result.Attempted || !result.Success {
		t.Fatalf("expected a successful WordPress login, got Attempted=%v Success=%v Reason=%q", result.Attempted, result.Success, result.Reason)
	}
	var sawCookie bool
	for _, c := range result.Cookies {
		if strings.HasPrefix(c.Name, "wordpress_logged_in_") {
			sawCookie = true
		}
	}
	if !sawCookie {
		t.Errorf("expected the WordPress session cookie in result.Cookies, got %+v", result.Cookies)
	}
}

// delayedAsyncLoginFormHTML reproduces a real bug found against a live
// site (a Next.js app whose login button click handler fires an async
// API call, then a second chained call, then several parallel data
// fetches, before finally navigating away -- confirmed end to end
// taking ~2.2s in production): the DOM change that signals success
// happens well after the click returns, not synchronously. A fixed
// short wait after clicking can observe the page mid-flight and
// misreport genuinely correct credentials as rejected.
const delayedAsyncLoginFormHTML = `<html><body>
<form id="login-form">
  <input type="email" name="email">
  <input type="password" name="password">
  <button type="submit" onclick="event.preventDefault(); setTimeout(() => { document.getElementById('login-form').remove(); document.body.innerHTML += '<h1>Welcome</h1>'; }, 1500); return false;">Log In</button>
</form>
</body></html>`

// TestLogin_SuccessDelayedAsyncLoginFlow locks in the fix for that
// exact bug: waitForLoginOutcome must poll for the password field to
// disappear rather than checking once right after a short WaitStable,
// so a slower-but-genuinely-successful async login isn't misreported
// as a rejected one.
func TestLogin_SuccessDelayedAsyncLoginFlow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(delayedAsyncLoginFormHTML))
	}))
	defer srv.Close()

	result := testBrowser.Login(context.Background(), srv.URL, "tester@example.com", "hunter2", "")
	if !result.Attempted {
		t.Fatal("expected Attempted = true")
	}
	if !result.Success {
		t.Fatalf("expected Success = true once the delayed DOM update is polled for, got reason: %q", result.Reason)
	}
}

// fetchBasedLoginFormHTML is a real SPA login: the button click handler
// makes an actual fetch() POST to a JSON login API, and only updates
// the DOM once that resolves -- the exact shape bbtool never had a raw
// request for before (there's no plain form submission to reconstruct,
// only whatever JS actually sent).
const fetchBasedLoginFormHTML = `<html><body>
<input type="email" id="email">
<input type="password" id="password">
<button type="button" onclick="
	fetch('/api/login', {
		method: 'POST',
		headers: {'Content-Type': 'application/json'},
		body: JSON.stringify({email: document.getElementById('email').value, password: document.getElementById('password').value})
	}).then(r => r.json()).then(d => { if (d.ok) { document.body.innerHTML = '<h1>Welcome</h1>'; } });
">Log In</button>
</body></html>`

// TestLogin_CapturesRealSubmissionRequest proves attemptLogin's new
// request-capture actually works end to end: a real fetch()-based SPA
// login produces a RawRequest bbtool can hand to "Send to Repeater",
// containing the real method, path, and submitted body -- not just a
// success/failure verdict with nothing to replay.
func TestLogin_CapturesRealSubmissionRequest(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(fetchBasedLoginFormHTML))
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok": true}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Login(context.Background(), srv.URL, "tester@example.com", "hunter2", "")
	if !result.Attempted || !result.Success {
		t.Fatalf("expected a successful login, got Attempted=%v Success=%v Reason=%q", result.Attempted, result.Success, result.Reason)
	}
	if result.RawRequest == "" {
		t.Fatal("expected a captured raw request for the real login submission")
	}
	if !strings.Contains(result.RawRequest, "POST /api/login") {
		t.Errorf("expected the captured request to be the real POST /api/login call, got:\n%s", result.RawRequest)
	}
	if !strings.Contains(result.RawRequest, `"email":"tester@example.com"`) {
		t.Errorf("expected the captured request body to contain the real submitted credentials, got:\n%s", result.RawRequest)
	}
}

// TestLogin_ExplicitLoginURLBypassesGuessedSearch reproduces the real
// gap that motivated LoginURL: a login form living at a path NOT in
// loginPathCandidates' short guessed list (so the guessed search alone
// finds nothing at all) is still found and logged into when the exact
// URL is given directly.
func TestLogin_ExplicitLoginURLBypassesGuessedSearch(t *testing.T) {
	const customPath = "/portal/access/gateway"
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>public homepage, no login here</body></html>`))
	})
	var loggedIn bool
	mux.HandleFunc(customPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if r.FormValue("email") == "tester@example.com" && r.FormValue("password") == "hunter2" {
				loggedIn = true
			}
			w.Write([]byte(dashboardHTML))
			return
		}
		if loggedIn {
			w.Write([]byte(dashboardHTML))
			return
		}
		w.Write([]byte(loginFormHTML))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	guessed := testBrowser.Login(context.Background(), srv.URL, "tester@example.com", "hunter2", "")
	if guessed.Attempted {
		t.Fatalf("expected the guessed search alone to find nothing (login lives outside loginPathCandidates), got: %+v", guessed)
	}

	result := testBrowser.Login(context.Background(), srv.URL, "tester@example.com", "hunter2", srv.URL+customPath)
	if !result.Attempted || !result.Success {
		t.Fatalf("expected a successful login via the explicit LoginURL, got Attempted=%v Success=%v Reason=%q", result.Attempted, result.Success, result.Reason)
	}
}

// TestLogin_ExplicitLoginURLWithNoPasswordFieldIsHonest ensures a
// wrong/stale explicit LoginURL is reported as a specific, actionable
// failure (Attempted=true, a named reason) rather than silently
// falling back to the generic "no login page found" -- the user
// pointed bbtool at an exact page, so that distinction matters.
func TestLogin_ExplicitLoginURLWithNoPasswordFieldIsHonest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>this page has no login form at all</body></html>`))
	}))
	defer srv.Close()

	result := testBrowser.Login(context.Background(), srv.URL, "tester@example.com", "hunter2", srv.URL+"/wrong-path")
	if !result.Attempted {
		t.Fatal("expected Attempted = true -- an explicit LoginURL was given")
	}
	if result.Success {
		t.Error("expected Success = false, this page has no password field")
	}
	if result.Reason == "" {
		t.Error("expected a specific reason naming the problem")
	}
}

// TestFindLoginPage_RetriesPasswordFieldThatRendersAfterADelay locks in
// the fix for a real gap: findLoginPage's guessed-candidate search used
// to do a single one-shot password-field check per candidate, while its
// sibling (locateLoginPage's explicit-loginURL path) already had a
// retry+sleep for exactly this -- a password field that takes a moment
// to render client-side after the initial page load isn't the same as
// "nothing here", but a single-shot check couldn't tell them apart. The
// first load here has NO password-field-rendering script at all
// (simulating a transient rendering hiccup); every subsequent (retried)
// load renders the field itself via a real client-side setTimeout.
func TestFindLoginPage_RetriesPasswordFieldThatRendersAfterADelay(t *testing.T) {
	var hits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&hits, 1) == 1 {
			w.Write([]byte(`<html><body>loading...</body></html>`))
			return
		}
		w.Write([]byte(`<html><body>
			<form>
				<input type="text" name="user">
			</form>
			<script>
				setTimeout(function () {
					var pw = document.createElement('input');
					pw.type = 'password';
					pw.name = 'password';
					document.querySelector('form').appendChild(pw);
				}, 300);
			</script>
		</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	page, release, err := testBrowser.openPage(context.Background())
	if err != nil {
		t.Fatalf("openPage: %v", err)
	}
	defer release()

	loginURL, found := findLoginPage(context.Background(), page, srv.URL)
	if !found {
		t.Fatalf("expected findLoginPage to find the delayed password field via the retry, hits so far: %d", atomic.LoadInt32(&hits))
	}
	if loginURL == "" {
		t.Error("expected a non-empty loginURL")
	}
	if got := atomic.LoadInt32(&hits); got < 2 {
		t.Errorf("expected at least 2 requests (the initial miss plus the retry's fresh navigation), got %d", got)
	}
}

// TestFindLoginPage_FallsBackToClickingLoginLinkOnHomepage locks in the
// fix for a real gap found live on portswigger.net: its homepage has no
// password field at any of loginPathCandidates' guessed static paths --
// the only way to reach the actual (Auth0-hosted) login page is by
// clicking the homepage's own "Log in" link. Before this fix,
// findLoginPage always reported "no login page found" for any site
// shaped this way, even though a real login page was one click away.
func TestFindLoginPage_FallsBackToClickingLoginLinkOnHomepage(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><p>Welcome</p><a href="/auth/start">Log in</a></body></html>`))
	})
	mux.HandleFunc("/auth/start", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<form>
				<input type="text" name="email">
				<input type="password" name="password">
			</form>
		</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	page, release, err := testBrowser.openPage(context.Background())
	if err != nil {
		t.Fatalf("openPage: %v", err)
	}
	defer release()

	loginURL, found := findLoginPage(context.Background(), page, srv.URL)
	if !found {
		t.Fatal("expected findLoginPage to find the login page by clicking the homepage's \"Log in\" link")
	}
	if !strings.Contains(loginURL, "/auth/start") {
		t.Errorf("expected loginURL to be the clicked-through page (/auth/start), got %q", loginURL)
	}
}

// TestFindLoginPage_DoesNotClickUnrelatedLinkWhenNoLoginLinkExists
// guards the other direction: a homepage with no login-shaped link or
// button anywhere (and no guessable static path with a password field)
// must still report "not found" instead of clicking some unrelated
// control and misreporting whatever page that happens to land on.
func TestFindLoginPage_DoesNotClickUnrelatedLinkWhenNoLoginLinkExists(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><a href="/about">About us</a><button>Subscribe</button></body></html>`))
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><h1>About</h1></body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	page, release, err := testBrowser.openPage(context.Background())
	if err != nil {
		t.Fatalf("openPage: %v", err)
	}
	defer release()

	if _, found := findLoginPage(context.Background(), page, srv.URL); found {
		t.Fatal("expected findLoginPage to report not-found rather than clicking an unrelated link/button")
	}
}

// TestFindLoginPage_ClicksMyAccountLink locks in the actual live fix:
// portswigger.net's own login trigger reads exactly "MY ACCOUNT", not
// "Log in"/"Sign in" -- the first version of the login-link fallback
// (word list without "account") still reported "no login page found"
// against a homepage shaped exactly like this.
func TestFindLoginPage_ClicksMyAccountLink(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><a class="button-orange-small" href="/users/youraccount">MY ACCOUNT</a></body></html>`))
	})
	mux.HandleFunc("/users/youraccount", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<form>
				<input type="email" name="email">
				<input type="password" name="password">
			</form>
		</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	page, release, err := testBrowser.openPage(context.Background())
	if err != nil {
		t.Fatalf("openPage: %v", err)
	}
	defer release()

	loginURL, found := findLoginPage(context.Background(), page, srv.URL)
	if !found {
		t.Fatal("expected findLoginPage to find the login page by clicking the homepage's \"MY ACCOUNT\" link")
	}
	if !strings.Contains(loginURL, "/users/youraccount") {
		t.Errorf("expected loginURL to be the clicked-through page, got %q", loginURL)
	}
}

// TestFindLoginPage_NeverClicksDeleteAccountControl guards the safety
// exclusion loginLinkExcludeWordPattern adds: "account" alone would
// just as happily match a destructive "Delete Account" button as a
// genuine "My Account" login link, and clicking the wrong one could
// trigger an actual account deletion against the real target instead
// of just failing to find a login page.
func TestFindLoginPage_NeverClicksDeleteAccountControl(t *testing.T) {
	var deleteHit int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><button onclick="location.href='/delete-account'">Delete Account</button></body></html>`))
	})
	mux.HandleFunc("/delete-account", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&deleteHit, 1)
		w.Write([]byte(`<html><body>Account deleted</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	page, release, err := testBrowser.openPage(context.Background())
	if err != nil {
		t.Fatalf("openPage: %v", err)
	}
	defer release()

	if _, found := findLoginPage(context.Background(), page, srv.URL); found {
		t.Fatal("expected findLoginPage to report not-found rather than clicking \"Delete Account\"")
	}
	if atomic.LoadInt32(&deleteHit) != 0 {
		t.Fatal("findLoginPage clicked the \"Delete Account\" control -- it must never do this")
	}
}

// TestLogin_UsernameFieldScopedToLoginFormNotUnrelatedInput locks in the
// fix for a real gap: the username-field search used to query the
// WHOLE page, not just the password field's own <form>. An unrelated
// text input elsewhere on the page (here: a newsletter signup box,
// appearing BEFORE the login form in DOM order) whose name merely
// CONTAINS "email" matches input[name*="email" i] just as well as the
// real login form's own field, and document order alone decided which
// one got the typed username -- silently causing the actual login
// field to stay empty. If the login form's own "email" field doesn't
// receive "tester@example.com", the server never sees it submitted.
func TestLogin_UsernameFieldScopedToLoginFormNotUnrelatedInput(t *testing.T) {
	var submittedEmail string
	var submitted bool
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<input type="text" name="newsletter_email" placeholder="Subscribe to our newsletter">
			<form action="/dologin" method="post">
				<input type="text" name="email">
				<input type="password" name="password">
				<input type="submit" value="Log in">
			</form>
		</body></html>`))
	})
	mux.HandleFunc("/dologin", func(w http.ResponseWriter, r *http.Request) {
		submittedEmail = r.FormValue("email")
		submitted = true
		w.Write([]byte(dashboardHTML))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Login(context.Background(), srv.URL, "tester@example.com", "hunter2", "")
	if !result.Attempted {
		t.Fatal("expected Attempted = true")
	}
	if !submitted {
		t.Fatal("expected the login form to be submitted")
	}
	if submittedEmail != "tester@example.com" {
		t.Errorf("expected the username to be typed into the login form's OWN email field (submitted %q), not an unrelated same-page input matching the same selector", submittedEmail)
	}
}

// twoFAEnrollmentHTML reproduces a real false-positive shape: a page
// the session is genuinely still logged into (still shows the
// protected dashboard content), but which also prompts the user to set
// up 2FA -- wording ("verification code") that loginFailureMarkerRe's
// old, unconditional match would have misread as a failed login.
const twoFAEnrollmentHTML = `<html><body><h1>Welcome back</h1><p>Set up a verification code to secure your account.</p></body></html>`

// TestLogin_SuccessPostLogin2FAEnrollmentNotMisreadAsFailure locks in
// the fix for that false positive: "verification code" paired with
// enrollment/setup wording nearby must NOT be read as a failure marker.
func TestLogin_SuccessPostLogin2FAEnrollmentNotMisreadAsFailure(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.Write([]byte(twoFAEnrollmentHTML))
			return
		}
		w.Write([]byte(loginFormHTML))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Login(context.Background(), srv.URL, "tester@example.com", "hunter2", "")
	if !result.Attempted {
		t.Fatal("expected Attempted = true")
	}
	if !result.Success {
		t.Fatalf("expected Success = true for a genuine post-login 2FA-enrollment page, got reason: %q", result.Reason)
	}
}

// TestLogin_FailureWrongPasswordPhraseDetected locks in the other half
// of the fix: loginFailureMarkerRe was missing common real failure
// wording ("wrong password"), meaning the original absence-based false-
// success bug this whole mechanism exists to fix could still recur on
// any real failure page using phrasing outside the old list.
func TestLogin_FailureWrongPasswordPhraseDetected(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.Write([]byte(`<html><body><h1>Wrong password. Please try again.</h1></body></html>`))
			return
		}
		w.Write([]byte(loginFormHTML))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Login(context.Background(), srv.URL, "tester@example.com", "wrong-password", "")
	if !result.Attempted {
		t.Fatal("expected Attempted = true")
	}
	if result.Success {
		t.Error("expected Success = false for a 'wrong password' error page")
	}
	if !strings.Contains(strings.ToLower(result.Reason), "challenge") {
		t.Errorf("expected the failure reason to mention the challenge/error detection, got %q", result.Reason)
	}
}

// TestParseCookieText_SingleLineSemicolonSeparated is the common shape:
// a browser devtools "Cookie:" header value copied as one line.
func TestParseCookieText_SingleLineSemicolonSeparated(t *testing.T) {
	got := ParseCookieText("session=abc123; auth_token=xyz; other=1")
	want := map[string]string{"session": "abc123", "auth_token": "xyz", "other": "1"}
	if len(got) != len(want) {
		t.Fatalf("got %d cookies, want %d: %+v", len(got), len(want), got)
	}
	for _, c := range got {
		if want[c.Name] != c.Value {
			t.Errorf("cookie %s = %q, want %q", c.Name, c.Value, want[c.Name])
		}
	}
}

// TestParseCookieText_OneNamePerLine covers pasting multiple lines
// instead of one semicolon-joined line.
func TestParseCookieText_OneNamePerLine(t *testing.T) {
	got := ParseCookieText("session=abc123\nauth_token=xyz\n")
	if len(got) != 2 || got[0].Name != "session" || got[0].Value != "abc123" || got[1].Name != "auth_token" || got[1].Value != "xyz" {
		t.Fatalf("unexpected parse result: %+v", got)
	}
}

// TestParseCookieText_StripsLeadingCookieLabel covers pasting the
// entire raw header line, "Cookie: name=value", not just its value.
func TestParseCookieText_StripsLeadingCookieLabel(t *testing.T) {
	got := ParseCookieText("Cookie: session=abc123; auth_token=xyz")
	if len(got) != 2 || got[0].Name != "session" || got[1].Name != "auth_token" {
		t.Fatalf("expected the \"Cookie:\" label to be stripped, got: %+v", got)
	}
}

// TestParseCookieText_TolerantOfBase64PaddingInValue proves a value
// containing "=" (base64 padding, common in JWT/session token values)
// isn't mistaken for a second name=value pair -- only the FIRST "=" in
// each token should ever be treated as the name/value separator.
func TestParseCookieText_TolerantOfBase64PaddingInValue(t *testing.T) {
	got := ParseCookieText("token=abc123==")
	if len(got) != 1 || got[0].Name != "token" || got[0].Value != "abc123==" {
		t.Fatalf("unexpected parse result: %+v", got)
	}
}

// TestParseCookieText_SkipsMalformedPairsSilently proves junk (no "="
// at all, or an empty name) is dropped rather than erroring -- this is
// a best-effort parse of whatever a person pastes.
func TestParseCookieText_SkipsMalformedPairsSilently(t *testing.T) {
	got := ParseCookieText("not-a-cookie-pair; =noNameHere; session=abc123")
	if len(got) != 1 || got[0].Name != "session" {
		t.Fatalf("expected only the well-formed pair to survive, got: %+v", got)
	}
}

// TestParseCookieText_EmptyInputReturnsNil covers the "no cookie
// credential configured for this host" case cleanly.
func TestParseCookieText_EmptyInputReturnsNil(t *testing.T) {
	if got := ParseCookieText(""); len(got) != 0 {
		t.Errorf("expected no cookies from empty input, got: %+v", got)
	}
}

// TestParseCookieText_DevToolsHeaderPanelFormat locks in the exact
// shape the user said they will always paste: copied from a browser
// devtools "Headers" panel, where a long header's name ("Cookie") and
// its value render on separate lines, the value line is indented, and
// individual cookie values are themselves percent-encoded (containing
// their own literal "%3D"/"%26"/... sequences, which must NOT be
// decoded or otherwise altered -- these need to reach the server
// byte-for-byte identical to what the real browser sent, or the
// session token stops matching server-side).
// TestParseCookieText_SetCookieResponseHeaderFormat replicates a live
// bug (2026-10-12): pasting from the Response Headers panel's
// "set-cookie" entries instead of the Request Headers panel's "Cookie:"
// line. Each entry carries real Set-Cookie attributes (expires/Max-Age/
// path/SameSite) alongside the actual cookie -- these must NOT become
// fake cookies of their own, which previously corrupted the real
// session cookie's own Cookie header with garbage pairs.
func TestParseCookieText_SetCookieResponseHeaderFormat(t *testing.T) {
	raw := "set-cookie\n\tXSRF-TOKEN=abc123; expires=Mon, 12-Oct-2026 13:59:21 GMT; Max-Age=7200; path=/; samesite=lax\n" +
		"set-cookie\n\tapp_session=xyz789; expires=Mon, 12-Oct-2026 13:59:21 GMT; Max-Age=7200; path=/; httponly; samesite=lax"

	got := ParseCookieText(raw)
	want := map[string]string{"XSRF-TOKEN": "abc123", "app_session": "xyz789"}
	if len(got) != len(want) {
		t.Fatalf("got %d cookies, want %d (expires/Max-Age/path/samesite must NOT become their own cookies): %+v", len(got), len(want), got)
	}
	for _, c := range got {
		if want[c.Name] != c.Value {
			t.Errorf("cookie %s = %q, want %q", c.Name, c.Value, want[c.Name])
		}
	}
}

// TestHTTPClient_AuthHeaderAttachedToEveryRequest proves the real gap
// found live (2026-10-14, OWASP Juice Shop): a client built with a
// non-empty authHeader attaches it to every outgoing request, not just
// carrying cookies.
func TestHTTPClient_AuthHeaderAttachedToEveryRequest(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
	}))
	defer srv.Close()

	client := HTTPClient(context.Background(), nil, srv.URL, "Bearer real-token")
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if gotAuth != "Bearer real-token" {
		t.Errorf("expected the server to see \"Bearer real-token\", got %q", gotAuth)
	}
}

// TestHTTPClient_EmptyAuthHeaderSendsNoAuthorization is the negative
// control: a client built with authHeader=="" (the overwhelmingly
// common case -- most targets don't need this at all) must never send
// a stray/empty Authorization header.
func TestHTTPClient_EmptyAuthHeaderSendsNoAuthorization(t *testing.T) {
	sawHeader := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			sawHeader = true
		}
	}))
	defer srv.Close()

	client := HTTPClient(context.Background(), nil, srv.URL, "")
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if sawHeader {
		t.Error("expected no Authorization header at all when authHeader is empty")
	}
}

// TestHTTPClient_AuthHeaderNeverOverridesAnExplicitOne proves a caller
// that deliberately sets its OWN Authorization header on a specific
// request (a check testing that exact header, were one ever added)
// never gets it silently clobbered by the client's own captured value.
func TestHTTPClient_AuthHeaderNeverOverridesAnExplicitOne(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
	}))
	defer srv.Close()

	client := HTTPClient(context.Background(), nil, srv.URL, "Bearer captured-token")
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req.Header.Set("Authorization", "Bearer explicit-test-value")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if gotAuth != "Bearer explicit-test-value" {
		t.Errorf("expected the explicitly-set header to survive unchanged, got %q", gotAuth)
	}
}

// TestHTTPClient_CookiesAndAuthHeaderBothWorkTogether proves neither
// mechanism excludes the other -- a real target could plausibly use
// both (e.g. a CSRF cookie alongside a Bearer-token API auth header).
func TestHTTPClient_CookiesAndAuthHeaderBothWorkTogether(t *testing.T) {
	var gotAuth, gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if c, err := r.Cookie("session"); err == nil {
			gotCookie = c.Value
		}
	}))
	defer srv.Close()

	cookies := []*http.Cookie{{Name: "session", Value: "abc123"}}
	client := HTTPClient(context.Background(), cookies, srv.URL, "Bearer real-token")
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if gotAuth != "Bearer real-token" || gotCookie != "abc123" {
		t.Errorf("expected both the cookie (%q) and the header (%q) to arrive, got cookie=%q header=%q", "abc123", "Bearer real-token", gotCookie, gotAuth)
	}
}

// TestRefreshAuthHeader_UpdatesInPlace proves a client built with NO
// auth header yet (the real timing this exists for: a client built
// right after Login(), before the subsequent Crawl() has ever had a
// chance to observe one) can have it attached later without rebuilding
// the client -- the identical in-place-refresh capability its own
// cookie jar already has (see scan.go's refreshAuthClientCookies).
func TestRefreshAuthHeader_UpdatesInPlace(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
	}))
	defer srv.Close()

	client := HTTPClient(context.Background(), nil, srv.URL, "")
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("first request failed: %v", err)
	}
	resp.Body.Close()
	if gotAuth != "" {
		t.Fatalf("expected no Authorization header before any refresh, got %q", gotAuth)
	}

	RefreshAuthHeader(client, "Bearer refreshed-token")

	resp2, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("second request failed: %v", err)
	}
	resp2.Body.Close()
	if gotAuth != "Bearer refreshed-token" {
		t.Errorf("expected the refreshed header to apply to a later request, got %q", gotAuth)
	}
}

// TestRefreshAuthHeader_EmptyValueIsANoOp proves calling
// RefreshAuthHeader with an empty string never wipes out an already-
// working header -- mirroring refreshAuthClientCookies' own identical
// "never let a round that found nothing new erase what was already
// known to work" discipline for cookies.
func TestRefreshAuthHeader_EmptyValueIsANoOp(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
	}))
	defer srv.Close()

	client := HTTPClient(context.Background(), nil, srv.URL, "Bearer still-good")
	RefreshAuthHeader(client, "")

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if gotAuth != "Bearer still-good" {
		t.Errorf("expected the original header to survive an empty-string refresh, got %q", gotAuth)
	}
}

func TestParseCookieText_DevToolsHeaderPanelFormat(t *testing.T) {
	raw := "Cookie\n    backend.0754c7b1bc0f49dd97d7c1db2642dffe=id_form%3D0%26ts%3D1789047355686%26lang%3D2; " +
		"session.backend.secure=1724%3a%3aqkJpqwgGAV0KSv8gKsyL5J%2bspCFOodtm; " +
		"_ga=GA1.1.1962759707.1789045324; " +
		"_ga_4Y7WBB7830=GS2.1.s1789045323$o1$g1$t1789045616$j55$l0$h0; " +
		"cookietest_perm=true"

	got := ParseCookieText(raw)
	want := map[string]string{
		"backend.0754c7b1bc0f49dd97d7c1db2642dffe": "id_form%3D0%26ts%3D1789047355686%26lang%3D2",
		"session.backend.secure":                   "1724%3a%3aqkJpqwgGAV0KSv8gKsyL5J%2bspCFOodtm",
		"_ga":                                      "GA1.1.1962759707.1789045324",
		"_ga_4Y7WBB7830":                           "GS2.1.s1789045323$o1$g1$t1789045616$j55$l0$h0",
		"cookietest_perm":                          "true",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d cookies, want %d: %+v", len(got), len(want), got)
	}
	for _, c := range got {
		if want[c.Name] != c.Value {
			t.Errorf("cookie %s = %q, want %q (must be byte-for-byte identical, no decoding)", c.Name, c.Value, want[c.Name])
		}
	}
}
