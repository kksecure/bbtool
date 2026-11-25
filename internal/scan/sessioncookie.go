package scan

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"bbtool/internal/modules/authcrawl"
	"bbtool/internal/modules/webenum"
	"bbtool/internal/sse"
)

// errNoParseableCookies/errNoSessionForHost are returned by
// SubmitSessionCookie -- surfaced to the API caller (and from there to
// the popup) as a plain error message, not a panic/500; a person
// pasting garbage into the popup, or submitting for a host the scan
// never actually built an authenticated session for, are both
// ordinary, expected outcomes.
var (
	errNoParseableCookies = errors.New("no parseable name=value cookie pairs found in the supplied text")
	errNoSessionForHost   = errors.New("this scan has no authenticated session tracked for that host")
	errScanNotRunning     = errors.New("this scan has already finished -- there is no live session to resume; start a new scan with a fresh session cookie")
)

// sessionExpiryWaitTimeout bounds how long a scan pauses testing a host
// after its session looks dead, waiting for a person to paste a fresh
// cookie via the popup. Long enough for someone to actually go log in
// again (an OTP/2FA round trip isn't instant), short enough that an
// unattended scan doesn't hang for the rest of its run: past this, the
// scan just continues with the stale session -- every check's own
// confirmation discipline already requires an exact marker match, so a
// dead session simply stops producing authenticated findings for this
// host rather than producing wrong ones.
const sessionExpiryWaitTimeout = 15 * time.Minute

// loginRedirectPathRe matches a redirect target that looks like a
// login page -- one signal (alongside a password field appearing in a
// 200 response body) that a previously-authenticated session has died
// mid-scan.
var loginRedirectPathRe = regexp.MustCompile(`(?i)/(log[_-]?in|sign[_-]?in|sso|auth(entication)?)(/|$|\?|\.)`)

// passwordFieldRe matches an HTML password input -- a real browser
// login form, not just any page that happens to mention the word.
var passwordFieldRe = regexp.MustCompile(`(?i)<input[^>]+type=["']?password["']?`)

// sessionWatch tracks one host's authenticated session within one scan
// -- created once, right when that host's authenticated *http.Client
// is built (either from a real login or a supplied CookieCredential),
// and reused by every later check that reaches this host through that
// same client.
type sessionWatch struct {
	client  *http.Client
	baseURL string

	// role names which BOLA/IDOR role this authenticated session belongs
	// to (e.g. "PR", "citizen"), so the "session expired" popup can tell
	// the user WHICH role's fresh session to paste -- several roles share
	// one host, so host alone is ambiguous. Empty for the host's single
	// main/primary authenticated session (a plain login or host-level
	// CookieCredential), where there is no role to disambiguate.
	role string

	// username/password/loginURL are only set when this host's session
	// came from a real scripted username/password login (scope.AuthCredential),
	// never for one supplied as a raw CookieCredential -- a pasted
	// cookie exists specifically for logins bbtool cannot automate
	// (OTP/2FA, SSO, CAPTCHA), so there is no password to retry with,
	// and username stays "" as the signal of that. See
	// handlePossibleSessionExpiry: only a non-empty username attempts
	// an automatic re-login before ever falling back to the human
	// paste-a-fresh-cookie popup.
	username, password, loginURL string

	mu      sync.Mutex
	waiting bool          // true from the moment expiry is first detected until resolved or given up
	resolve chan struct{} // closed to release every request currently paused on this host

	// gaveUp latches true once a cookie-popup wait has timed out with no
	// fresh cookie supplied and no auto-relogin available (a dead
	// CookieCredential session on a login bbtool cannot automate). Once
	// set, handlePossibleSessionExpiry stops re-arming the 15-minute wait
	// for this host: without it, every subsequent authenticated request
	// that still sees the same dead session would start a brand-new expiry
	// incident and pause another full 15 minutes, so a single permanently-
	// dead cookie stalls the whole vuln phase for hours (found live on
	// arken.legal: 9 back-to-back 15-min pauses on one expired cookie). A
	// human-pasted fresh cookie (SubmitSessionCookie) or a successful
	// auto-relogin clears it, so recovery still works.
	gaveUp bool

	// lastRecoveredAt is when this host's session was last successfully
	// fixed (auto-relogin, or a human-pasted fresh cookie) -- zero if
	// never recovered yet. Read by handlePossibleSessionExpiry's own
	// grace-period check (see sessionRecoveryGracePeriod's doc comment
	// for why this exists): a dozen concurrent checks hitting the same
	// host all queue their own requests against the SAME stale,
	// pre-relogin cookie before the fix ever lands, so their responses
	// keep trickling in and looking "dead" for a little while even
	// after the session is genuinely fine again.
	lastRecoveredAt time.Time
}

// sessionRecoveryGracePeriod bounds how long AFTER a successful
// recovery (auto-relogin or a human-pasted cookie) handlePossibleSessionExpiry
// treats a further "looks dead" response as a stale echo of the SAME
// incident rather than a genuinely new one. Found live (2026-09-28, a
// real scan against server.vulnapp.id): dozens of concurrent checks
// (this project runs many checks against one host in parallel) each
// independently observed the identical dead-session response shape
// from their own request that was ALREADY in flight, using the OLD
// cookies, before the auto-relogin even started -- and since
// w.waiting resets to false the instant one recovery succeeds, every
// one of those late-arriving stale responses re-triggered ANOTHER full
// relogin cycle (a fresh browser launch each time) back to back, a
// real, wasteful spam cascade (dozens of duplicate "auto re-login
// succeeded" findings in a row, and -- for a host whose recovery
// eventually fails once in the middle of that cascade -- a spurious
// human cookie-popup despite real credentials being on file the whole
// time) rather than the single genuine incident it actually was. Sized
// generously above this project's own longest ordinary per-request
// HTTP timeout (15s, the client Timeout authcrawl.HTTPClient sets) so
// even a request that was fully stalled right up to that limit when
// the fix landed still finishes and gets suppressed correctly, with
// margin.
const sessionRecoveryGracePeriod = 20 * time.Second

// watchForExpiredSession wraps client's Transport so that a response
// which looks like "this session died" (a redirect to what looks like
// a login page, or a 200 response whose body contains a real password
// field) pauses every further request to this host -- across every
// concurrently-running check, not just the one that noticed -- and
// surfaces a popup (via SSE) asking for a fresh cookie, instead of
// silently letting the rest of the scan run unauthenticated with no
// indication why findings stopped showing up. client is mutated in
// place (its Transport field is replaced), so every caller that
// already holds this same *http.Client pointer (hostAuthClient's map)
// is covered without needing to change how it's looked up.
// watchKey is the sessionWatches map key for one authenticated session:
// scan + host + role. role is "" for a host's single main session, and
// the role name for a BOLA/IDOR per-role session (several of which share
// one host, so host alone would collide). clearSessionWatches still
// matches every key for a scan by the "scanID|" prefix regardless of
// role.
func watchKey(scanID, host, role string) string {
	return scanID + "|" + host + "|" + role
}

// scanIsRunning reports whether scanID's run goroutine is still active
// (its cancel func is registered only for the lifetime of the run -- see
// run()'s deferred delete(o.cancels, ...)). Used to give a clearer
// error when a human answers a session-expired popup that was left open
// after the scan already finished.
func (o *Orchestrator) scanIsRunning(scanID string) bool {
	o.mu.Lock()
	_, ok := o.cancels[scanID]
	o.mu.Unlock()
	return ok
}

func (o *Orchestrator) watchForExpiredSession(ctx context.Context, scanID string, assetID *int64, host, baseURL string, client *http.Client) {
	o.watchForExpiredSessionWithRelogin(ctx, scanID, assetID, host, baseURL, client, "", "", "")
}

// watchForExpiredRoleSession registers an expiry watch for one BOLA/IDOR
// role's authenticated session, tagged with the role name so the popup
// (and the fresh-cookie submission that answers it) can tell this role's
// session apart from every other role on the same host. username/
// password are passed only for a role that logged in with a scripted
// username/password (so a mid-scan expiry can auto-relogin); a cookie-
// supplied role passes "" for both, going straight to the human
// paste-a-fresh-cookie popup, exactly like the main cookie path.
func (o *Orchestrator) watchForExpiredRoleSession(ctx context.Context, scanID string, assetID *int64, host, baseURL, role string, client *http.Client, username, password, loginURL string) {
	o.registerSessionWatch(ctx, scanID, assetID, host, baseURL, role, client, username, password, loginURL)
}

// watchForExpiredSessionWithRelogin is watchForExpiredSession plus the
// real username/password/loginURL that established this session, so a
// later expiry can be resolved by automatically logging in again
// instead of always pausing the whole host and asking a human to paste
// a fresh cookie -- see sessionWatch's own doc comment for exactly when
// each of the two paths applies.
func (o *Orchestrator) watchForExpiredSessionWithRelogin(ctx context.Context, scanID string, assetID *int64, host, baseURL string, client *http.Client, username, password, loginURL string) {
	o.registerSessionWatch(ctx, scanID, assetID, host, baseURL, "", client, username, password, loginURL)
}

// registerSessionWatch is the shared implementation behind
// watchForExpiredSession(WithRelogin) and watchForExpiredRoleSession --
// role is "" for a host's main session, or the BOLA role name.
func (o *Orchestrator) registerSessionWatch(ctx context.Context, scanID string, assetID *int64, host, baseURL, role string, client *http.Client, username, password, loginURL string) {
	w := &sessionWatch{client: client, baseURL: baseURL, role: role, username: username, password: password, loginURL: loginURL}
	key := watchKey(scanID, host, role)
	o.sessionWatchesMu.Lock()
	o.sessionWatches[key] = w
	o.sessionWatchesMu.Unlock()

	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	client.Transport = &expiryAwareTransport{
		next: base,
		onResponse: func(resp *http.Response) {
			o.handlePossibleSessionExpiry(ctx, scanID, assetID, host, w, resp)
		},
		beforeRequest: func() {
			w.awaitResolution(ctx)
		},
	}
}

// expiryAwareTransport is a thin http.RoundTripper wrapper: pause
// before a request if this host's session is currently flagged
// expired-and-waiting, then hand the response to onResponse afterward
// to check whether THIS response is the one that reveals the session
// just died.
type expiryAwareTransport struct {
	next          http.RoundTripper
	beforeRequest func()
	onResponse    func(*http.Response)
}

func (t *expiryAwareTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.beforeRequest()
	resp, err := t.next.RoundTrip(req)
	if err == nil && resp != nil {
		t.onResponse(resp)
	}
	return resp, err
}

// awaitResolution blocks the caller for as long as this host's session
// is flagged expired-and-waiting, releasing the moment it's resolved
// (a fresh cookie arrived, or the wait timed out/gave up) or the scan
// is cancelled.
func (w *sessionWatch) awaitResolution(ctx context.Context) {
	w.mu.Lock()
	if !w.waiting {
		w.mu.Unlock()
		return
	}
	ch := w.resolve
	w.mu.Unlock()
	select {
	case <-ch:
	case <-ctx.Done():
	}
}

// handlePossibleSessionExpiry inspects one response and, the first time
// (per incident) it looks like this host's session has died, flags the
// watch as waiting and resolves the incident one of two ways: a real
// username/password on file (w.username != "") gets an automatic
// re-login attempt FIRST (see resolveExpiredSessionViaRelogin), so a
// scan with real credentials configured never has to sit waiting on a
// human for an ordinary session timeout; only a host with no password
// to retry with (a CookieCredential session -- OTP/2FA/SSO/CAPTCHA
// logins bbtool cannot automate) or a host whose auto-relogin attempt
// didn't clearly succeed ever pauses and asks a human to paste a fresh
// cookie.
func (o *Orchestrator) handlePossibleSessionExpiry(ctx context.Context, scanID string, assetID *int64, host string, w *sessionWatch, resp *http.Response) {
	if !looksLikeDeadSession(resp, sessionScopePath(w.loginURL)) {
		return
	}
	w.mu.Lock()
	if w.waiting {
		w.mu.Unlock()
		return // another concurrent request already caught this same incident
	}
	if w.gaveUp {
		w.mu.Unlock()
		return // already waited the full timeout once with no fresh cookie; don't re-pause the host for every later request (see gaveUp's doc comment)
	}
	// See sessionRecoveryGracePeriod's own doc comment: a "looks dead"
	// response arriving shortly after a successful recovery is
	// overwhelmingly likely a stale echo of the SAME incident (a
	// request sent before the fix landed, using the old cookies), not a
	// genuinely new one -- silently ignored rather than kicking off
	// another full relogin cycle.
	if !w.lastRecoveredAt.IsZero() && time.Since(w.lastRecoveredAt) < sessionRecoveryGracePeriod {
		w.mu.Unlock()
		return
	}
	w.waiting = true
	w.resolve = make(chan struct{})
	w.mu.Unlock()

	o.log(scanID, "authcrawl: "+sessionWatchLabel(host, w.role)+": the authenticated session appears to have died (redirected to a login page)")

	if w.username != "" {
		go o.resolveExpiredSessionViaRelogin(ctx, scanID, assetID, host, w)
		return
	}
	o.beginCookiePopupWait(ctx, scanID, assetID, host, w)
}

// resolveExpiredSessionViaRelogin is handlePossibleSessionExpiry's
// primary resolution path for a host with a real username/password on
// file: try that same login again (see attemptAutoRelogin), and only
// fall back to pausing the host and asking a human for a fresh cookie
// if the attempt doesn't clearly succeed.
func (o *Orchestrator) resolveExpiredSessionViaRelogin(ctx context.Context, scanID string, assetID *int64, host string, w *sessionWatch) {
	o.log(scanID, "authcrawl: "+host+": a real login/password is on file for this host -- attempting an automatic re-login before pausing testing")
	if o.attemptAutoRelogin(ctx, scanID, host, w) {
		w.mu.Lock()
		w.waiting = false
		w.gaveUp = false
		w.lastRecoveredAt = time.Now()
		close(w.resolve)
		w.mu.Unlock()
		o.persistFindingWithRequest(ctx, scanID, assetID, "authcrawl", "Session expired, auto re-login succeeded",
			webenum.SeverityInfo,
			"Testing "+host+" as a logged-in user, but a response looked like the session had died. bbtool automatically "+
				"logged back in with the credentials already on file for this host and resumed testing -- no action needed.",
			"", w.baseURL, false, "")
		return
	}
	o.log(scanID, "authcrawl: "+host+": automatic re-login did not succeed -- falling back to pausing testing and asking for a fresh session cookie")
	o.beginCookiePopupWait(ctx, scanID, assetID, host, w)
}

// triggerCookiePopup fires the "paste a fresh session cookie" popup for
// an already-registered watch right now -- used when a cookie is found
// dead the moment it's applied (VerifyCookieSession saw the app bounce
// to a login page on arrival), rather than waiting for some later
// authenticated request to trip the passive expiry detector. No-ops if
// the watch isn't registered, or is already waiting/gave up.
func (o *Orchestrator) triggerCookiePopup(ctx context.Context, scanID string, assetID *int64, host, role string) {
	o.sessionWatchesMu.Lock()
	w, ok := o.sessionWatches[watchKey(scanID, host, role)]
	o.sessionWatchesMu.Unlock()
	if !ok {
		return
	}
	w.mu.Lock()
	if w.waiting || w.gaveUp {
		w.mu.Unlock()
		return
	}
	w.waiting = true
	w.resolve = make(chan struct{})
	w.mu.Unlock()
	// persistOwnFinding=false: the dead-on-arrival caller
	// (VerifyCookieSession in scan.go) already posts its own, more
	// specific finding, so skip the generic one here to avoid two
	// findings for the same incident.
	o.beginCookiePopupWaitWithFinding(ctx, scanID, assetID, host, w, false)
}

// beginCookiePopupWait persists the "session expired" finding,
// publishes the popup event, and starts the bounded wait for a human to
// paste a fresh cookie -- the ONLY resolution path for a host with no
// password on file (a CookieCredential session), and the fallback for
// one whose automatic re-login attempt didn't succeed.
func (o *Orchestrator) beginCookiePopupWait(ctx context.Context, scanID string, assetID *int64, host string, w *sessionWatch) {
	o.beginCookiePopupWaitWithFinding(ctx, scanID, assetID, host, w, true)
}

// beginCookiePopupWaitWithFinding is beginCookiePopupWait with control
// over whether it persists its own generic "session expired" finding --
// off when the caller already posted a more specific one for the same
// incident (see triggerCookiePopup). It always publishes the popup event
// and starts the wait.
func (o *Orchestrator) beginCookiePopupWaitWithFinding(ctx context.Context, scanID string, assetID *int64, host string, w *sessionWatch, persistOwnFinding bool) {
	who := sessionWatchLabel(host, w.role)
	o.log(scanID, "authcrawl: "+who+": pausing testing and asking for a fresh session cookie")
	if persistOwnFinding {
		roleNote := ""
		if w.role != "" {
			roleNote = " Paste the fresh session cookie for the \"" + w.role + "\" role specifically (not another role on this host)."
		}
		o.persistFindingWithRequest(ctx, scanID, assetID, "authcrawl", "Authenticated session appears to have expired",
			webenum.SeverityInfo,
			"Testing "+who+" as a logged-in user, but a response just now looked like a login page (redirect to a "+
				"login-shaped URL, or a real password field in the body) -- the session is likely dead (expired, or "+
				"invalidated server-side). Testing is paused until a fresh session cookie is supplied."+roleNote,
			"", w.baseURL, false, "")
	}
	o.hub.Publish(scanID, sse.Event{Type: "sessionExpired", Data: map[string]any{"host": host, "role": w.role}})

	go o.waitForFreshCookieOrGiveUp(ctx, scanID, assetID, host, w, sessionExpiryWaitTimeout)
}

// sessionWatchLabel renders a human-readable name for one watched
// session in logs and findings: just the host for a main session, or
// `role "PR" on host` for a BOLA/IDOR per-role session.
func sessionWatchLabel(host, role string) string {
	if role == "" {
		return host
	}
	return "role \"" + role + "\" on " + host
}

// autoReloginTimeout bounds one automatic re-login attempt (a fresh
// browser launch plus driving the real login form) -- generous for a
// real login (sometimes waiting on a redirect/JS framework to settle)
// but short enough that a login page that's itself become unreachable
// doesn't hold up the cookie-popup fallback for long.
const autoReloginTimeout = 90 * time.Second

// attemptAutoRelogin re-runs a real, browser-driven login (the exact
// same authcrawl.Browser.Login mechanism the authcrawl phase itself
// uses, not a second, less-rigorous reimplementation) using the
// username/password that established w's session in the first place,
// and -- on success -- applies the fresh cookies directly to w.client's
// existing cookie jar, the same mechanism SubmitSessionCookie already
// uses for a human-pasted cookie, so every check already holding a
// pointer to that *http.Client picks up the new session immediately.
// Returns false (never touching w.client) for anything short of a
// clear, cookie-bearing success, so the caller can safely fall back to
// the human cookie-popup path.
func (o *Orchestrator) attemptAutoRelogin(ctx context.Context, scanID, host string, w *sessionWatch) bool {
	reloginCtx, cancel := context.WithTimeout(ctx, autoReloginTimeout)
	defer cancel()

	browser, err := authcrawl.Launch(reloginCtx, 1, false)
	if err != nil {
		o.log(scanID, "authcrawl: "+host+": auto-relogin: could not launch a browser ("+err.Error()+")")
		return false
	}
	defer browser.Close()

	result := browser.Login(reloginCtx, w.baseURL, w.username, w.password, w.loginURL)
	if !result.Success {
		reason := result.Reason
		if reason == "" {
			reason = "no reason given"
		}
		o.log(scanID, "authcrawl: "+host+": auto-relogin attempt failed ("+reason+")")
		return false
	}
	if len(result.Cookies) == 0 {
		o.log(scanID, "authcrawl: "+host+": auto-relogin reported success but returned no session cookies")
		return false
	}
	u, err := url.Parse(w.baseURL)
	if err != nil || w.client.Jar == nil {
		return false
	}
	w.client.Jar.SetCookies(u, result.Cookies)
	o.log(scanID, "authcrawl: "+host+": auto-relogin succeeded -- resuming with a fresh session, no human intervention needed")
	return true
}

// waitForFreshCookieOrGiveUp is waitForFreshCookieOrGiveUpWithParams
// wired to the real production timeout; split out purely so tests can
// inject a short timeout instead of waiting 15 real minutes to prove
// the give-up path -- see cmdinjection/timing.go's
// verifyTimingMatchWithParams for the same established pattern.
func (o *Orchestrator) waitForFreshCookieOrGiveUp(ctx context.Context, scanID string, assetID *int64, host string, w *sessionWatch, timeout time.Duration) {
	w.mu.Lock()
	ch := w.resolve
	w.mu.Unlock()

	select {
	case <-ch:
		return // SubmitSessionCookie already resolved this incident
	case <-ctx.Done():
	case <-time.After(timeout):
	}

	w.mu.Lock()
	if !w.waiting {
		w.mu.Unlock()
		return // resolved in the tiny window between the select above and this lock
	}
	w.waiting = false
	w.gaveUp = true
	close(w.resolve)
	w.mu.Unlock()

	o.log(scanID, "authcrawl: "+host+": no fresh session cookie arrived, continuing with the stale session -- authenticated checks on this host will no longer pause to wait (any that need a live session simply find nothing further) unless a fresh cookie is submitted")
	o.persistFindingWithRequest(ctx, scanID, assetID, "authcrawl", "Continuing without a fresh session",
		webenum.SeverityInfo,
		"No fresh session cookie was supplied for "+host+" within "+timeout.String()+
			" of its session appearing to expire. Testing resumed with the stale session -- any check requiring "+
			"authentication may simply find nothing further on this host rather than a false result.",
		"", w.baseURL, false, "")
}

// clearSessionWatches drops every watch this scan registered, once it
// finishes (completed, failed, or cancelled) -- otherwise the map would
// grow forever across a long-running server's whole scan history.
func (o *Orchestrator) clearSessionWatches(scanID string) {
	prefix := scanID + "|"
	o.sessionWatchesMu.Lock()
	defer o.sessionWatchesMu.Unlock()
	for k := range o.sessionWatches {
		if strings.HasPrefix(k, prefix) {
			delete(o.sessionWatches, k)
		}
	}
}

// SubmitSessionCookie applies a freshly-pasted session cookie for host
// in scanID -- called from the New Scan popup's "paste fresh cookie"
// submission. Updates the host's existing authenticated client's
// cookie jar directly (no client is swapped out, so every check
// already holding that *http.Client pointer picks up the new session
// immediately) and, if that host was currently paused waiting for
// exactly this, releases every request blocked on it.
func (o *Orchestrator) SubmitSessionCookie(scanID, host, role, cookieText string) error {
	cookies := authcrawl.ParseCookieText(cookieText)
	if len(cookies) == 0 {
		return errNoParseableCookies
	}

	o.sessionWatchesMu.Lock()
	w, ok := o.sessionWatches[watchKey(scanID, host, role)]
	o.sessionWatchesMu.Unlock()
	if !ok {
		// A finished scan has already had every one of its watches cleared
		// (see clearSessionWatches) -- distinguish "scan is over, nothing to
		// resume" from "wrong host/role on a live scan" so a stale popup
		// left open after the scan completed gives an actionable message
		// instead of a confusing "no session tracked."
		if !o.scanIsRunning(scanID) {
			return errScanNotRunning
		}
		return errNoSessionForHost
	}

	u, err := url.Parse(w.baseURL)
	if err != nil {
		return err
	}
	if w.client.Jar == nil {
		return errNoSessionForHost
	}
	w.client.Jar.SetCookies(u, cookies)

	w.mu.Lock()
	if w.waiting {
		w.waiting = false
		close(w.resolve)
	}
	// Clear a prior give-up so expiry watching is re-enabled for this host
	// -- a freshly pasted cookie means we want to notice and react if THIS
	// one dies too, not stay permanently muted from the earlier timeout.
	w.gaveUp = false
	w.lastRecoveredAt = time.Now()
	w.mu.Unlock()

	o.log(scanID, "authcrawl: "+sessionWatchLabel(host, role)+": a fresh session cookie was supplied -- resuming authenticated testing")
	return nil
}

// suspiciouslyShortAuthedBodyThreshold is the byte-length ceiling
// looksLikeDeadSession's third signal (see its own doc comment) treats
// as "too short to be a real authenticated page." Found live
// (2026-09-25, dssectrainer.24livehost.com): this app's own auth-wall
// response is a terse "You are not autorized to view this page" (41
// bytes, no password field, no redirect) -- neither of this function's
// other two signals ever recognized it as a dead session at all, so
// blindsqli/reflectedxss/ssti/hpp/etc. silently tested against that
// exact rejection page for the REST of the scan (no form found, so no
// finding, and no visibility into why) the moment the real session
// stopped being accepted server-side (root cause never fully pinned
// down -- likely the account-update form's own file-upload testing
// tripping some server-side reset -- but self-healing via a detected-
// and-repaired relogin matters more than knowing the exact PHP-side
// mechanism for a black-box target). Set well above that 39/41/42-byte
// real example but still far below any genuine templated authenticated
// page (even a minimal one carries a few hundred bytes of markup), to
// keep the false-positive risk low: the cost of a wrong trigger is one
// extra relogin attempt, not a wrong finding.
const suspiciouslyShortAuthedBodyThreshold = 64

// sessionScopePath returns the "application root" portion of loginURL's
// own path -- its first real path segment, but ONLY when the login
// script itself sits NESTED one level inside that segment (e.g. "/dvwa"
// from "https://host/dvwa/login.php") -- used by looksLikeDeadSession to
// tell whether some OTHER response on the SAME HOST plausibly belongs to
// the SAME application this session was established against, or is a
// completely unrelated app merely sharing the hostname. Found live
// (2026-09-29, a real scan against server.vulnapp.id): this host runs
// DVWA + phpMyAdmin + TWiki + Mutillidae all under one hostname, each
// with its OWN entirely independent login -- a common shape for a
// multi-app training/lab box, not specific to this one target.
//
// Deliberately returns "" (no scoping at all) when loginURL's path has
// only ONE segment (e.g. "/login", "/signin", "/auth" -- the login
// script sitting directly at the host root, with no per-app directory
// convention at all). Found live (2026-09-29, a second real regression
// caught the same day): naively taking segment[0] unconditionally turned
// a single-segment login path INTO the scope itself (e.g. "/login"), and
// since every OTHER real authenticated page on a flat-structured site
// ("/dashboard", "/account", "/settings", ...) does NOT share that
// prefix, EVERY genuine dead-session signal on EVERY real page got
// silently discarded -- a total, silent regression for what is arguably
// the more common site shape (DVWA's own login-nested-one-level-inside-
// the-app convention is the less common one). A single top-level
// segment gives no real evidence of a per-app directory convention at
// all, so this deliberately falls back to the pre-scoping (unscoped)
// behavior rather than guess wrong.
//
// Also returns "" when loginURL can't be parsed or has no real path
// segment at all (a login page at the bare host root) -- callers treat
// empty string as "can't scope, fall back to the old unscoped
// behavior" uniformly across all three of these cases.
func sessionScopePath(loginURL string) string {
	u, err := url.Parse(loginURL)
	if err != nil {
		return ""
	}
	trimmed := strings.TrimPrefix(u.Path, "/")
	if trimmed == "" {
		return ""
	}
	segments := strings.SplitN(trimmed, "/", 2)
	if len(segments) < 2 || segments[1] == "" {
		return ""
	}
	return "/" + segments[0]
}

// looksLikeDeadSession applies three cheap, reliable signals that a
// previously-authenticated response just turned into an anonymous/
// login/rejected one -- a real password field, a redirect whose target
// is unambiguously login-shaped, or a suspiciously short 200 response
// (see suspiciouslyShortAuthedBodyThreshold's own doc comment) --
// deliberately conservative rather than anything that could fire on an
// ordinary page and pause a perfectly healthy session.
//
// loginScope (see sessionScopePath) additionally guards all three
// signals against a real, live-confirmed false positive: a host running
// SEVERAL independent applications (DVWA + phpMyAdmin + TWiki +
// Mutillidae under one hostname is the real, live case this was found
// against) has other apps that ALWAYS show their own unrelated password
// field, or redirect to their own unrelated "/login"-shaped path, or
// return their own terse rejection body, REGARDLESS of whether the
// session THIS watch actually cares about is still perfectly alive --
// storedxss (and every other formchecks-style module) routinely fetches
// pages across the ENTIRE host, not just the one application it logged
// into, through this SAME authenticated client. Confirmed live: every
// fetch of a co-located phpMyAdmin page falsely looked like "the DVWA
// session died" and triggered a real, wasteful full re-login cycle for a
// session that was never actually dead at all. A response whose own
// request path falls outside loginScope is assumed to belong to a
// different application entirely and is never treated as evidence
// (empty loginScope -- no known login page on file, e.g. a
// CookieCredential session -- skips this guard entirely, preserving the
// original behavior for that case).
func looksLikeDeadSession(resp *http.Response, loginScope string) bool {
	inScope := func() bool {
		if loginScope == "" || resp.Request == nil || resp.Request.URL == nil {
			return true
		}
		return strings.HasPrefix(resp.Request.URL.Path, loginScope)
	}
	if loc := resp.Header.Get("Location"); loc != "" && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if u, err := url.Parse(loc); err == nil && loginRedirectPathRe.MatchString(u.Path) && inScope() {
			return true
		}
	}
	if resp.StatusCode != http.StatusOK {
		return false
	}
	// A request deliberately sent AT the login page itself (a check
	// probing it like any other page in its list -- storedxss visits
	// every page including /login.php looking for its stored payload) is
	// expected to come back with a real password field regardless of
	// whether this host's authenticated session is still alive. That is
	// not evidence the session died elsewhere; treating it as such was a
	// real live bug (relogin/cookie-popup falsely firing on every pass
	// through the page list the moment it reached the login page).
	if resp.Request != nil && resp.Request.URL != nil && loginRedirectPathRe.MatchString(resp.Request.URL.Path) {
		return false
	}
	if !inScope() {
		return false
	}
	ct := resp.Header.Get("Content-Type")
	if ct != "" && !strings.Contains(strings.ToLower(ct), "html") {
		return false
	}
	if resp.Body == nil {
		return false
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if len(body) > 0 && len(body) < suspiciouslyShortAuthedBodyThreshold {
		return true
	}
	return passwordFieldRe.Match(body)
}
