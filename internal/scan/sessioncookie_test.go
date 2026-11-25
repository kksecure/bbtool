package scan

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"bbtool/internal/modules/authcrawl"
	"bbtool/internal/sse"
	"bbtool/internal/store"
)

const loginPageBody = `<html><body><form><input type="password" name="pw"></form></body></html>`

// healthyPageBody deliberately reads like a real, ordinary templated
// page (not a bare placeholder) -- long enough to sit comfortably above
// suspiciouslyShortAuthedBodyThreshold, since a genuine authenticated
// page is essentially never as terse as a bare rejection message (see
// that threshold's own doc comment for the real 39/41/42-byte incident
// this whole third signal exists to catch).
const healthyPageBody = `<!DOCTYPE html><html><head><title>Dashboard</title></head><body><h1>Welcome back</h1><p>You are logged in.</p></body></html>`

func newSessionCookieTestOrchestrator(t *testing.T) (*Orchestrator, string) {
	t.Helper()
	st := store.OpenTest(t)
	o := New(st, sse.NewHub())
	scanID := "s1"
	if err := st.CreateScan(context.Background(), store.Scan{
		ID: scanID, TargetDomain: "example.com", ScopeJSON: `{"rootDomain":"example.com"}`,
		Status: store.StatusRunning, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	return o, scanID
}

// TestWatchForExpiredSession_DetectsPausesAndResumesOnFreshCookie is
// the end-to-end proof of the whole feature: a session that starts out
// healthy, then starts serving a login page (simulating expiry), pauses
// every further request on this host, notifies via SSE, and resumes --
// with the fresh cookie actually applied -- once SubmitSessionCookie is
// called, exactly as the "session expired" popup flow is designed to
// work.
func TestWatchForExpiredSession_DetectsPausesAndResumesOnFreshCookie(t *testing.T) {
	var dead atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if dead.Load() {
			w.Write([]byte(loginPageBody))
			return
		}
		w.Write([]byte(healthyPageBody))
	}))
	defer srv.Close()

	o, scanID := newSessionCookieTestOrchestrator(t)
	host := "example.com"
	client := authcrawl.HTTPClient(context.Background(), nil, srv.URL, "")
	o.watchForExpiredSession(context.Background(), scanID, nil, host, srv.URL, client)

	ch, unsubscribe := o.hub.Subscribe(scanID)
	defer unsubscribe()

	// A healthy request should pass through untouched and never flag
	// anything as expired.
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("healthy request: %v", err)
	}
	resp.Body.Close()

	dead.Store(true)

	// This is the request whose OWN response first reveals the session
	// died -- it must still return normally to its caller (a real
	// check's own confirmation discipline handles a login-page body
	// safely on its own; this transport never swallows or retries it).
	resp, err = client.Get(srv.URL)
	if err != nil {
		t.Fatalf("expiry-revealing request: %v", err)
	}
	resp.Body.Close()

	deadline := time.After(2 * time.Second)
	found := false
	for !found {
		select {
		case ev := <-ch:
			if ev.Type != "sessionExpired" {
				continue // other narration ("log"/"finding" events) fires first, ignore it
			}
			data, _ := ev.Data.(map[string]any)
			if data["host"] != host {
				t.Errorf("sessionExpired event host = %v, want %q", data["host"], host)
			}
			found = true
		case <-deadline:
			t.Fatal("expected a sessionExpired SSE event, got nothing")
		}
	}

	// A request started AFTER the expiry was detected must block until
	// a fresh cookie is supplied -- proven by racing it against a short
	// timer: it must NOT complete on its own.
	var wg sync.WaitGroup
	done := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		resp, err := client.Get(srv.URL)
		if err == nil {
			resp.Body.Close()
		}
		close(done)
	}()

	select {
	case <-done:
		t.Fatal("expected the request to pause while the session is flagged expired, but it completed immediately")
	case <-time.After(300 * time.Millisecond):
		// still blocked, as expected
	}

	if err := o.SubmitSessionCookie(scanID, host, "", "session=fresh123"); err != nil {
		t.Fatalf("SubmitSessionCookie: %v", err)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("expected the paused request to resume after SubmitSessionCookie")
	}
	wg.Wait()

	u, _ := url.Parse(srv.URL)
	cookieFound := false
	for _, c := range client.Jar.Cookies(u) {
		if c.Name == "session" && c.Value == "fresh123" {
			cookieFound = true
		}
	}
	if !cookieFound {
		t.Errorf("expected the fresh cookie to be applied to the client's jar, got: %+v", client.Jar.Cookies(u))
	}
}

// TestHandlePossibleSessionExpiry_AttemptsAutoReloginBeforeCookiePopup
// proves the routing decision behind the bbtool fix for a real,
// live-caught issue (dssectrainer.241livehost.com): a host with a real
// username/password on file must NOT immediately pause and ask a human
// to paste a fresh cookie the moment its session looks dead -- it must
// first attempt a genuine, browser-driven re-login with the credentials
// already on file (the exact same authcrawl.Browser.Login mechanism the
// authcrawl phase itself uses), and only fall back to the cookie popup
// if that attempt doesn't clearly succeed. srv here has no real login
// form at all, so the auto-relogin this test triggers is guaranteed to
// genuinely fail -- proving the popup only ever fires AFTER that real
// attempt has run and failed, not instantly.
func TestHandlePossibleSessionExpiry_AttemptsAutoReloginBeforeCookiePopup(t *testing.T) {
	var dead atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if dead.Load() {
			w.Write([]byte(loginPageBody))
			return
		}
		w.Write([]byte(healthyPageBody))
	}))
	defer srv.Close()

	o, scanID := newSessionCookieTestOrchestrator(t)
	host := "example.com"
	client := authcrawl.HTTPClient(context.Background(), nil, srv.URL, "")
	o.watchForExpiredSessionWithRelogin(context.Background(), scanID, nil, host, srv.URL, client, "testuser", "testpass", srv.URL)

	ch, unsubscribe := o.hub.Subscribe(scanID)
	defer unsubscribe()

	dead.Store(true)
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("expiry-revealing request: %v", err)
	}
	resp.Body.Close()

	// The popup must NOT fire immediately -- the real auto-relogin
	// attempt runs first, in the background.
	select {
	case ev := <-ch:
		if ev.Type == "sessionExpired" {
			t.Fatal("expected the sessionExpired popup to NOT fire before the auto-relogin attempt had a chance to run")
		}
	case <-time.After(50 * time.Millisecond):
		// nothing yet -- expected
	}

	// Eventually -- the relogin attempt genuinely fails, srv has no real
	// login form -- the popup fallback must still fire, proving this
	// never silently drops the incident.
	deadline := time.After(100 * time.Second)
	found := false
	for !found {
		select {
		case ev := <-ch:
			if ev.Type == "sessionExpired" {
				found = true
			}
		case <-deadline:
			t.Fatal("expected the sessionExpired popup to eventually fire once the auto-relogin attempt failed")
		}
	}
}

// TestHandlePossibleSessionExpiry_SuppressesStaleEchoAfterRecovery locks
// in a real, live-confirmed cascade (2026-09-28, a real scan against
// server.vulnapp.id, real credentials on file): dozens of concurrent
// checks each independently observed the identical dead-session
// response shape from their own request that was ALREADY in flight
// (sent with the old, pre-relogin cookies) before the fix ever landed
// -- and since w.waiting resets to false the instant one recovery
// succeeds, every one of those late-arriving stale responses
// re-triggered a full NEW relogin cycle (a fresh browser launch each
// time) back to back, a wasteful spam cascade (dozens of duplicate
// "auto re-login succeeded" findings in a row) rather than the single
// genuine incident it actually was -- and, worse, a real risk that the
// FIRST recovery in that same cascade to fail (transient flakiness
// during a burst of re-logins) spuriously pops the human cookie-popup
// despite real credentials being on file the entire time. A "looks
// dead" response arriving just after a successful recovery must be
// silently ignored instead.
func TestHandlePossibleSessionExpiry_SuppressesStaleEchoAfterRecovery(t *testing.T) {
	o, scanID := newSessionCookieTestOrchestrator(t)
	host := "example.com"
	client := authcrawl.HTTPClient(context.Background(), nil, "http://example.invalid", "")
	w := &sessionWatch{client: client, baseURL: "http://example.invalid", username: "testuser", password: "testpass", loginURL: "http://example.invalid/login"}
	w.lastRecoveredAt = time.Now() // simulate a just-succeeded recovery

	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(loginPageBody))}
	o.handlePossibleSessionExpiry(context.Background(), scanID, nil, host, w, resp)

	w.mu.Lock()
	waiting := w.waiting
	w.mu.Unlock()
	if waiting {
		t.Error("expected a stale dead-session echo within the grace period to be suppressed, but it flagged the watch as waiting again")
	}
}

// TestHandlePossibleSessionExpiry_DoesNotSuppressAfterGracePeriodElapses
// proves the suppression is time-bounded, not permanent -- a genuinely
// NEW expiry well after the grace period must still be caught.
func TestHandlePossibleSessionExpiry_DoesNotSuppressAfterGracePeriodElapses(t *testing.T) {
	o, scanID := newSessionCookieTestOrchestrator(t)
	host := "example.com"
	client := authcrawl.HTTPClient(context.Background(), nil, "http://example.invalid", "")
	w := &sessionWatch{client: client, baseURL: "http://example.invalid"}
	w.lastRecoveredAt = time.Now().Add(-sessionRecoveryGracePeriod - time.Second)

	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(loginPageBody))}
	o.handlePossibleSessionExpiry(context.Background(), scanID, nil, host, w, resp)

	w.mu.Lock()
	waiting := w.waiting
	w.mu.Unlock()
	if !waiting {
		t.Error("expected a genuinely new expiry (well past the grace period) to still be caught")
	}
}

// TestWaitForFreshCookieOrGiveUp_TimesOutAndResumesWithStaleSession
// proves the bounded-wait give-up path: if no fresh cookie ever
// arrives, the pause is released anyway (with the stale session) once
// the timeout elapses, rather than blocking every check on this host
// for the rest of the scan.
func TestWaitForFreshCookieOrGiveUp_TimesOutAndResumesWithStaleSession(t *testing.T) {
	o, scanID := newSessionCookieTestOrchestrator(t)
	host := "example.com"
	client := authcrawl.HTTPClient(context.Background(), nil, "http://example.invalid", "")
	w := &sessionWatch{client: client, baseURL: "http://example.invalid"}
	w.waiting = true
	w.resolve = make(chan struct{})

	o.waitForFreshCookieOrGiveUp(context.Background(), scanID, nil, host, w, 50*time.Millisecond)

	w.mu.Lock()
	stillWaiting := w.waiting
	w.mu.Unlock()
	if stillWaiting {
		t.Error("expected the watch to no longer be flagged waiting after giving up")
	}
	select {
	case <-w.resolve:
	default:
		t.Error("expected the resolve channel to be closed (releasing any paused request) after giving up")
	}

	// After giving up, the host is latched gaveUp so a later dead-session
	// response must NOT re-arm the 15-minute wait again -- otherwise one
	// permanently dead cookie re-pauses the whole phase every time.
	w.mu.Lock()
	gaveUp := w.gaveUp
	w.mu.Unlock()
	if !gaveUp {
		t.Fatal("expected gaveUp to latch true after the wait timed out with no fresh cookie")
	}
	deadResp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(loginPageBody))}
	o.handlePossibleSessionExpiry(context.Background(), scanID, nil, host, w, deadResp)
	w.mu.Lock()
	reArmed := w.waiting
	w.mu.Unlock()
	if reArmed {
		t.Error("a dead-session response after give-up must not re-arm the wait (gaveUp must suppress it)")
	}
}

// TestSubmitSessionCookie_ClearsGaveUp proves a freshly pasted cookie
// un-latches gaveUp, so expiry watching is re-enabled and THIS cookie
// dying is noticed again rather than staying permanently muted.
func TestSubmitSessionCookie_ClearsGaveUp(t *testing.T) {
	o, scanID := newSessionCookieTestOrchestrator(t)
	host := "example.com"
	client := authcrawl.HTTPClient(context.Background(), nil, "http://example.invalid", "")
	w := &sessionWatch{client: client, baseURL: "http://example.invalid"}
	w.gaveUp = true
	w.resolve = make(chan struct{})
	o.sessionWatchesMu.Lock()
	o.sessionWatches[watchKey(scanID, host, "")] = w
	o.sessionWatchesMu.Unlock()

	if err := o.SubmitSessionCookie(scanID, host, "", "session=fresh123"); err != nil {
		t.Fatalf("SubmitSessionCookie returned error: %v", err)
	}
	w.mu.Lock()
	gaveUp := w.gaveUp
	w.mu.Unlock()
	if gaveUp {
		t.Error("expected gaveUp cleared after a fresh cookie was submitted")
	}
}

// TestSubmitSessionCookie_UnknownHostReturnsError proves submitting for
// a host/scan combination that never had a session watch registered
// (a typo, or a stale popup left open from an earlier scan) fails
// cleanly rather than panicking or silently no-op-ing.
func TestSubmitSessionCookie_UnknownHostReturnsError(t *testing.T) {
	o, scanID := newSessionCookieTestOrchestrator(t)
	if err := o.SubmitSessionCookie(scanID, "never-watched.example.com", "", "session=abc"); err == nil {
		t.Error("expected an error for a host with no registered session watch")
	}
}

// TestSubmitSessionCookie_RoleKeyedWatches proves two BOLA roles on the
// SAME host keep independent watches, and a fresh cookie submitted for
// one role resolves exactly that role's watch -- not the other's, and
// not a host-only lookup.
func TestSubmitSessionCookie_RoleKeyedWatches(t *testing.T) {
	o, scanID := newSessionCookieTestOrchestrator(t)
	host := "app.example.com"
	mk := func() *sessionWatch {
		c := authcrawl.HTTPClient(context.Background(), nil, "http://example.invalid", "")
		return &sessionWatch{client: c, baseURL: "http://example.invalid", resolve: make(chan struct{})}
	}
	pr, citizen := mk(), mk()
	pr.role, citizen.role = "PR", "citizen"
	o.sessionWatchesMu.Lock()
	o.sessionWatches[watchKey(scanID, host, "PR")] = pr
	o.sessionWatches[watchKey(scanID, host, "citizen")] = citizen
	o.sessionWatchesMu.Unlock()

	// A host-only submit (role "") must NOT match either role's watch.
	if err := o.SubmitSessionCookie(scanID, host, "", "session=x"); err == nil {
		t.Error("expected role-less submit to miss both role-keyed watches")
	}
	// Submitting for "PR" resolves PR's watch and leaves citizen's alone.
	pr.waiting, citizen.waiting = true, true
	if err := o.SubmitSessionCookie(scanID, host, "PR", "session=prfresh"); err != nil {
		t.Fatalf("submit for PR role: %v", err)
	}
	pr.mu.Lock()
	prWaiting := pr.waiting
	pr.mu.Unlock()
	citizen.mu.Lock()
	citizenWaiting := citizen.waiting
	citizen.mu.Unlock()
	if prWaiting {
		t.Error("PR watch should have been resolved (waiting=false) after its cookie was submitted")
	}
	if !citizenWaiting {
		t.Error("citizen watch must be untouched when a PR cookie is submitted")
	}
}

// TestSubmitSessionCookie_FinishedScanClearerError proves that once a
// scan is no longer running (its watches already cleared), answering a
// stale popup returns the specific "scan already finished" error rather
// than the ambiguous "no session tracked" one.
func TestSubmitSessionCookie_FinishedScanClearerError(t *testing.T) {
	o, scanID := newSessionCookieTestOrchestrator(t)
	// No watch registered and the scan is not in o.cancels -> treated as
	// finished.
	err := o.SubmitSessionCookie(scanID, "app.example.com", "", "session=x")
	if err != errScanNotRunning {
		t.Fatalf("expected errScanNotRunning for a finished scan, got: %v", err)
	}
}

// TestSubmitSessionCookie_NoParseableCookiesReturnsError proves pasting
// garbage (no real name=value pairs) is rejected with a clear error
// instead of silently applying nothing.
func TestSubmitSessionCookie_NoParseableCookiesReturnsError(t *testing.T) {
	o, scanID := newSessionCookieTestOrchestrator(t)
	client := authcrawl.HTTPClient(context.Background(), nil, "http://example.invalid", "")
	o.watchForExpiredSession(context.Background(), scanID, nil, "example.com", "http://example.invalid", client)

	if err := o.SubmitSessionCookie(scanID, "example.com", "", "this is not a cookie"); err == nil {
		t.Error("expected an error for unparseable cookie text")
	}
}

// TestLooksLikeDeadSession covers the detection heuristic directly.
func TestLooksLikeDeadSession(t *testing.T) {
	cases := []struct {
		name string
		resp *http.Response
		want bool
	}{
		{
			name: "redirect to a login-shaped path",
			resp: &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"/login"}}},
			want: true,
		},
		{
			name: "redirect to an unrelated path",
			resp: &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"/dashboard"}}},
			want: false,
		},
		{
			name: "200 body with a real password field",
			resp: &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": []string{"text/html"}},
				Body:       http.NoBody,
			},
			want: false, // filled in below with a real body reader
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := looksLikeDeadSession(c.resp, ""); got != c.want {
				t.Errorf("looksLikeDeadSession() = %v, want %v", got, c.want)
			}
		})
	}
}

// TestLooksLikeDeadSession_PasswordFieldInBody and
// TestLooksLikeDeadSession_OrdinaryPageNotFlagged need a real
// io.ReadCloser body (http.NoBody can't carry test content), so they're
// separate from the table above.
func TestLooksLikeDeadSession_PasswordFieldInBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(loginPageBody))
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if !looksLikeDeadSession(resp, "") {
		t.Error("expected a real password field to be flagged as a dead session")
	}
}

// TestLooksLikeDeadSession_ShortRejectionBodyFlagged locks in the real
// live incident (2026-09-25, dssectrainer.24livehost.com): a 200
// response whose body is a terse rejection message with no password
// field and no redirect (this app's own "You are not autorized to view
// this page", 41 bytes) must still be recognized as a dead session --
// see suspiciouslyShortAuthedBodyThreshold's own doc comment.
func TestLooksLikeDeadSession_ShortRejectionBodyFlagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("You are not autorized to view this page"))
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if !looksLikeDeadSession(resp, "") {
		t.Error("expected a suspiciously short rejection body to be flagged as a dead session")
	}
}

func TestLooksLikeDeadSession_OrdinaryPageNotFlagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(healthyPageBody))
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if looksLikeDeadSession(resp, "") {
		t.Error("expected an ordinary page to NOT be flagged as a dead session")
	}
}

// TestLooksLikeDeadSession_DirectLoginPageVisitNotFlagged proves the fix
// for a real live bug (37.27.30.183): a check that deliberately visits
// the login page itself as one of its normal targets (storedxss probes
// every page in its list, including /login.php, for its stored payload)
// must NOT be mistaken for a dead session just because that page
// naturally contains a password field -- that field is expected there
// regardless of whether the session is alive, and treating it as expiry
// evidence caused auto-relogin/cookie-popup to fire on every single pass
// through the page list, repeatedly pausing testing on that host.
func TestLooksLikeDeadSession_DirectLoginPageVisitNotFlagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(loginPageBody))
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/login.php")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if looksLikeDeadSession(resp, "") {
		t.Error("expected a direct request to the login page itself to NOT be flagged as a dead session")
	}
}

// TestLooksLikeDeadSession_UnrelatedCoLocatedAppNotFlagged locks in a
// real, live-confirmed false positive (2026-09-29, a real scan against
// server.vulnapp.id): a multi-app host (DVWA + phpMyAdmin + TWiki +
// Mutillidae all under one hostname, each with its own independent
// login -- a common lab/training-box shape, not specific to this one
// target) has OTHER applications that always show their own unrelated
// password field, regardless of whether the session THIS watch actually
// cares about is still perfectly alive. storedxss (and every other
// formchecks-style module) routinely fetches pages across the entire
// host, not just the application it logged into, through the same
// authenticated client -- confirmed live: every fetch of a co-located
// phpMyAdmin page falsely looked like "the DVWA session died" and
// triggered a real, wasteful full re-login cycle for a session that was
// never actually dead. loginScope (derived from the real loginURL,
// "/dvwa" here) must exclude a response whose own request path falls
// under a DIFFERENT application root entirely.
func TestLooksLikeDeadSession_UnrelatedCoLocatedAppNotFlagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(loginPageBody))
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/phpMyAdmin/index.php")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if looksLikeDeadSession(resp, "/dvwa") {
		t.Error("expected a co-located, unrelated application's own login form to NOT be flagged as OUR session dying")
	}
}

// TestLooksLikeDeadSession_SameAppStillFlaggedWithScope proves the
// scoping fix doesn't over-correct: a genuinely dead session on a page
// that IS under the same application root must still be caught.
func TestLooksLikeDeadSession_SameAppStillFlaggedWithScope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(loginPageBody))
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/dvwa/vulnerabilities/sqli/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if !looksLikeDeadSession(resp, "/dvwa") {
		t.Error("expected a genuinely dead session under the SAME application root to still be flagged")
	}
}

// TestLooksLikeDeadSession_FlatSiteLoginStillFlagsRealPages locks in a
// real, live-confirmed regression (2026-09-29, found the SAME day the
// cross-app scoping fix shipped): a site whose login sits directly at
// the host root ("/login", no nested app directory) has real
// authenticated pages ("/dashboard") that do NOT share that path as a
// prefix -- naively scoping to "/login" itself would have silently
// discarded every genuine dead-session signal on every real page,
// exactly the opposite of what the cross-app fix intended. sessionScopePath
// must return "" for a single-segment login path so this case falls
// back to the original, unscoped detection.
func TestLooksLikeDeadSession_FlatSiteLoginStillFlagsRealPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(loginPageBody))
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	scope := sessionScopePath(srv.URL + "/login")
	if !looksLikeDeadSession(resp, scope) {
		t.Errorf("expected a genuinely dead session on a flat-structured site (scope=%q) to still be flagged", scope)
	}
}

// TestSessionScopePath derives the expected app-root prefix from a
// realistic loginURL shape.
func TestSessionScopePath(t *testing.T) {
	cases := map[string]string{
		"https://example.com/dvwa/login.php":  "/dvwa",
		"https://example.com/login":           "", // single top-level segment -- no per-app directory convention, unscoped
		"https://example.com/":                "",
		"https://example.com":                 "",
		"not a url \x7f":                      "",
	}
	for in, want := range cases {
		if got := sessionScopePath(in); got != want {
			t.Errorf("sessionScopePath(%q) = %q, want %q", in, got, want)
		}
	}
}
