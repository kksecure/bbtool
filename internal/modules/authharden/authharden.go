// Package authharden turns the raw results of authcrawl's login
// mechanics (pre/post-login cookies, brute-force-test outcomes) into
// findings: session fixation (does the pre-authentication session
// identifier survive login unchanged) and account lockout/rate-
// limiting presence or absence. Both need a real login to have
// already happened -- this package only interprets what authcrawl
// already captured, it makes no requests of its own.
package authharden

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"bbtool/internal/httpcheck"
)

const (
	SeverityInfo   = "info"
	SeverityLow    = "low"
	SeverityMedium = "medium"
	SeverityHigh   = "high"
)

// Finding is one observation or confirmed result from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
}

// sessionCookieNeedles are substrings commonly found in a session-
// carrying cookie's name -- used so an unrelated cookie that happens
// to survive login unchanged for a legitimate reason (a locale
// preference, an A/B-test flag) isn't flagged as a fixation risk.
//
// "sess"/"sid"/"token"/"auth" already generalize across most custom
// app cookie names -- but several of the biggest real-world web
// frameworks name their OWN session cookie in a way none of those
// substrings match at all (found live, 2026-09-28): WordPress'
// wordpress_logged_in_*, Laravel's laravel_session, classic ASP.NET's
// ASP.NET_SessionId, and CodeIgniter's ci_session. A real session-
// fixation bug on any of these frameworks was silently never even
// candidate-tested -- not because the fixation check itself is wrong,
// but because it never got a chance to run at all. Safe to broaden:
// this is only ever a CANDIDATE filter (see CheckSessionFixation's own
// Exploited:false and VerifyFixationExploitable's separate real-replay
// confirmation step) -- a wider net here means more candidates get
// checked, never a looser bar for what counts as actually exploited.
var sessionCookieNeedles = []string{
	"sess", "sid", "token", "auth", "phpsessid", "jsessionid", "connect.sid",
	"wordpress_logged_in", "laravel_session", "asp.net_sessionid", "ci_session",
}

func looksSessionLike(name string) bool {
	return LooksSessionLike(name)
}

// LooksSessionLike reports whether name looks like a session-carrying
// cookie's name -- exported so authcrawl's logout-invalidation check can
// reuse the exact same heuristic to pick which pre-logout cookie is
// worth replay-testing, instead of a second, possibly-inconsistent copy.
func LooksSessionLike(name string) bool {
	lower := strings.ToLower(name)
	for _, n := range sessionCookieNeedles {
		if strings.Contains(lower, n) {
			return true
		}
	}
	return false
}

// CheckSessionFixation compares cookies captured right before a login
// attempt (preLogin) against the ones present right after a
// successful login (postLogin). Any session-shaped cookie present in
// both with an unchanged value is a fixation risk: the identifier
// issued to an anonymous visitor is still valid after they
// authenticate, so an attacker who sets that same cookie value in a
// victim's browser before the victim logs in would end up sharing the
// victim's now-authenticated session.
func CheckSessionFixation(preLogin, postLogin []*http.Cookie, loginURL string) []Finding {
	preByName := map[string]string{}
	for _, c := range preLogin {
		preByName[c.Name] = c.Value
	}
	var out []Finding
	for _, c := range postLogin {
		if !looksSessionLike(c.Name) {
			continue
		}
		preVal, hadBefore := preByName[c.Name]
		if !hadBefore || preVal == "" || preVal != c.Value {
			continue // new post-login, or changed -- the common, correct case
		}
		out = append(out, Finding{
			Title: "Session fixation: session cookie unchanged after login",
			// Exploited deliberately false here: a cookie merely NAMED
			// like a session cookie ("xsrf-token", "auth-challenge") --
			// a CSRF token, a "remember me" flag, an anti-automation
			// cookie -- legitimately doesn't rotate on login too, and
			// this naming/unchanged-value heuristic alone can't tell
			// those apart from a real load-bearing session identifier.
			// The caller upgrades this to Exploited:true only after
			// VerifyFixationExploitable below actually replays this
			// exact cookie value alone against a real authenticated
			// endpoint and confirms it grants access on its own.
			Severity: SeverityMedium, Exploited: false,
			Description: "Cookie \"" + c.Name + "\" has the same value before and after logging in -- confirmed by comparing the exact " +
				"cookie value captured right before credentials were submitted against the one present right after a successful login. " +
				"If this cookie is genuinely the session identifier, an anonymous visitor's session ID would still be valid after they " +
				"authenticate, letting an attacker who set it in a victim's browser beforehand share the victim's authenticated session. " +
				"This has NOT yet been confirmed to actually grant access on its own -- verify manually (or via bbtool's own replay check) " +
				"before treating this as more than a naming-shaped indicator.",
			Evidence: c.Name + "=" + c.Value,
			URL:      loginURL,
		})
	}
	return out
}

// VerifyFixationExploitable makes real requests against testURL -- an
// anonymous one with no cookies at all, and one carrying ONLY the
// flagged fixation cookie (name/value, taken from a
// CheckSessionFixation Finding's Evidence) -- and reports whether that
// cookie alone actually grants materially different, very likely
// authenticated access. Without this, a cookie that merely matches the
// naming heuristic (a CSRF token, a "remember me" flag, an anti-
// automation cookie -- none of which are the real load-bearing
// credential) would get called Exploited:true on name/unchanged-value
// alone; exploitguide.go's own guide already tells a human to do
// exactly this replay-and-confirm step manually, so this closes the
// same gap here automatically instead of ever calling it confirmed
// without it.
//
// A "materially different" verdict on the FIRST anon/cookie pair is
// only trusted once it reproduces on a SECOND, independent pair -- the
// same reproduce-twice discipline jwtscan.go's replayAndReproduce
// applies for the identical reason: a single-shot, loose-tolerance
// (>15%/32-byte) comparison against one anonymous baseline can be
// fooled by ordinary per-request variance on that page (a CSRF nonce, a
// timestamp, an ad slot, an A/B bucket) landing outside that window
// once by coincidence, then failing to reproduce on a retry.
func VerifyFixationExploitable(ctx context.Context, testURL, cookieName, cookieValue string) (verified bool, evidence string) {
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	anonStatus, anonLen, anonBody, err := fetchStatusLen(ctx, client, testURL, "")
	if err != nil {
		return false, ""
	}
	cookieStatus, cookieLen, cookieBody, err := fetchStatusLen(ctx, client, testURL, cookieName+"="+cookieValue)
	if err != nil {
		return false, ""
	}
	if cookieStatus < 200 || cookieStatus >= 300 {
		return false, ""
	}
	// A WAF/bot-management rule can legitimately score a request
	// carrying NO cookies at all as more bot-like than one carrying ANY
	// cookie (a common, generic heuristic unrelated to this specific
	// cookie's own value) -- making anonStatus a block/challenge while
	// cookieStatus stays a genuine 2xx, which the asymmetric status
	// check above (only cookieStatus was ever range-validated) would
	// then misread as "this cookie alone grants access", reproducibly,
	// since the WAF behaves consistently. Found in the 2026-10-19
	// codebase audit, same confound class as this evening's live
	// blindsqli/nosqli false positive.
	if httpcheck.LooksLikeBlockPage(anonBody) || httpcheck.LooksLikeClientRedirect(anonBody) ||
		httpcheck.LooksLikeBlockPage(cookieBody) || httpcheck.LooksLikeClientRedirect(cookieBody) {
		return false, ""
	}
	if cookieStatus == anonStatus && closeEnough(cookieLen, anonLen) {
		return false, "" // the cookie alone made no observable difference -- not proven to grant anything
	}

	anonStatus2, anonLen2, anonBody2, err := fetchStatusLen(ctx, client, testURL, "")
	if err != nil {
		return false, "" // couldn't reproduce -- don't trust the one-off result
	}
	cookieStatus2, cookieLen2, cookieBody2, err := fetchStatusLen(ctx, client, testURL, cookieName+"="+cookieValue)
	if err != nil {
		return false, ""
	}
	if cookieStatus2 < 200 || cookieStatus2 >= 300 {
		return false, "" // didn't reproduce on a fresh, independent pair -- treat as unconfirmed, not proven
	}
	if httpcheck.LooksLikeBlockPage(anonBody2) || httpcheck.LooksLikeClientRedirect(anonBody2) ||
		httpcheck.LooksLikeBlockPage(cookieBody2) || httpcheck.LooksLikeClientRedirect(cookieBody2) {
		return false, ""
	}
	if cookieStatus2 == anonStatus2 && closeEnough(cookieLen2, anonLen2) {
		return false, "" // didn't reproduce -- the first pair's difference wasn't real
	}

	return true, fmt.Sprintf("anonymous request: status=%d len=%d; same request carrying ONLY %s=%s: status=%d len=%d -- materially different response, "+
		"reproduced on a second independent request pair (anonymous: status=%d len=%d; cookie: status=%d len=%d)",
		anonStatus, anonLen, cookieName, cookieValue, cookieStatus, cookieLen, anonStatus2, anonLen2, cookieStatus2, cookieLen2)
}

func fetchStatusLen(ctx context.Context, client *http.Client, testURL, cookieHeader string) (status, length int, body string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
	if err != nil {
		return 0, 0, "", err
	}
	if cookieHeader != "" {
		req.Header.Set("Cookie", cookieHeader)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	return resp.StatusCode, len(raw), string(raw), nil
}

// closeEnough reports whether two response lengths are close enough to
// call "the same page" -- a >15% relative difference is treated as
// materially different content. The absolute floor is deliberately
// small (32 bytes, not the ~200 bytes this project's other closeEnough
// helpers use for full page bodies): those compare thousand-byte-scale
// real pages, where 200 bytes is a rounding error, but this one judges
// a plain-text anonymous-vs-cookie comparison that can legitimately be
// this small (confirmed live: a 200-byte floor let a 14-vs-68-byte
// "please log in" vs. real dashboard-content difference read as "no
// difference at all").
func closeEnough(a, b int) bool {
	if a == b {
		return true
	}
	diff := a - b
	if diff < 0 {
		diff = -diff
	}
	if diff <= 32 {
		return true
	}
	larger := a
	if b > larger {
		larger = b
	}
	if larger == 0 {
		return true
	}
	return float64(diff)/float64(larger) < 0.15
}

// LogoutInvalidationFinding converts a real, replay-verified result
// (from VerifyFixationExploitable, called with the PRE-logout session
// cookie against a page known to require authentication, after a real
// logout was performed) into a Finding. Unlike CheckSessionFixation's
// own base signal (a naming/unchanged-value heuristic that can't tell
// a real session identifier from an unrelated cookie that merely LOOKS
// session-shaped), this is only ever called with verified==true --
// VerifyFixationExploitable's own replay IS the proof (materially
// different, real authenticated-looking content came back for a cookie
// that should have stopped working the moment logout completed), so
// Exploited:true is earned here, not asserted.
func LogoutInvalidationFinding(verifyEvidence, loginURL string) Finding {
	return Finding{
		Title:    "Session not invalidated after logout",
		Severity: SeverityHigh, Exploited: true,
		Description: "A real login was performed, the resulting session cookie was captured, a logout control was found and " +
			"clicked, and the browser's own live session was confirmed logged out (revisiting the same protected page afterward " +
			"showed a login form again) -- but replaying the OLD, pre-logout cookie value via a separate, independent request " +
			"still granted materially different, real authenticated-looking access to that same page. The server accepted " +
			"\"logout\" as a client-side action only, without actually revoking the session identifier -- anyone who captured " +
			"this cookie beforehand (a shared/public computer, a stolen cookie, a prior device) stays able to use it " +
			"indefinitely, even after the legitimate user believes they've logged out.",
		Evidence: verifyEvidence,
		URL:      loginURL,
	}
}

// BruteForceFinding converts a brute-force/lockout test's raw outcome
// into a Finding, reported either way (lockout present or absent) so
// the report shows what was actually tried, not just a positive hit.
func BruteForceFinding(attemptsTried int, lockoutObserved bool, loginURL string) Finding {
	if lockoutObserved {
		return Finding{
			Title:    "Account lockout/rate-limiting observed",
			Severity: SeverityInfo,
			Description: fmt.Sprintf("After %d deliberately wrong password attempts, the correct password stopped working -- a lockout or "+
				"rate-limiting control appears to be in place. The test account may need to be unlocked or waited out before it can log in again.",
				attemptsTried),
			URL: loginURL,
		}
	}
	return Finding{
		Title:    "No account lockout/rate-limiting observed",
		Severity: SeverityMedium,
		Description: fmt.Sprintf("After %d deliberately wrong password attempts, the correct password still worked immediately -- no lockout, "+
			"delay, or rate-limiting was observed, which makes online password-guessing attacks against this login easier.",
			attemptsTried),
		URL: loginURL,
	}
}
