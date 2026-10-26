package authcrawl

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"github.com/go-rod/rod"

	"bbtool/internal/modules/authharden"
)

// logoutWordPattern matches logout/sign-out-shaped link text, button
// text, or href values -- deliberately narrower than crawl.go's own
// dangerousActionWordRe/dangerousLinkRe (which also match delete/
// remove/deactivate/etc., irrelevant here): this check's whole point is
// to find and DELIBERATELY click a logout control, the opposite of
// crawl.go's "avoid clicking this so an authenticated crawl doesn't
// accidentally log itself out" use of the same word class. Kept as a
// bare (no inline (?i)) pattern string so the EXACT same text drives
// both the Go-side case-insensitive regexp (for unit testing) and the
// JS regex literal used for the live DOM search (JS has no (?i) inline-
// flag syntax -- it's applied externally as jsRegexLiteral's "i" flag).
const logoutWordPattern = `log[\s_-]?out|sign[\s_-]?out`

var logoutWordRe = regexp.MustCompile(`(?i)` + logoutWordPattern)

// LogoutTestResult describes the outcome of TestLogoutInvalidation.
type LogoutTestResult struct {
	Attempted bool   // a fresh login succeeded and a logout control was found
	Reason    string // human-readable outcome, for logging
	LoggedOut bool   // the browser's own session looks logged-out after clicking it

	// ProtectedURL is a page known to require authentication (the one
	// the browser was on right after logging in, before logout) --
	// worth replaying the pre-logout cookie against afterward.
	ProtectedURL string
	// SessionCookieName/Value is the session-shaped cookie captured
	// right after login, BEFORE logout was ever triggered -- the value
	// a vulnerable target would still incorrectly accept afterward.
	SessionCookieName  string
	SessionCookieValue string
}

// TestLogoutInvalidation logs in fresh (its own page/tab, its own login
// attempt -- mirrors TestBruteForceProtection's own pattern, since
// reusing an already-crawled page risks an inconsistent DOM/URL state),
// captures the resulting session cookie, deliberately finds and clicks
// a logout control, and confirms the browser's own live session looks
// logged out afterward. It does NOT itself confirm the vulnerability --
// the caller is expected to pass SessionCookieName/Value and
// ProtectedURL to authharden.VerifyFixationExploitable afterward: if
// that still-old cookie grants materially different (real,
// authenticated-looking) access to ProtectedURL post-logout, the
// session was never actually invalidated server-side.
func (b *Browser) TestLogoutInvalidation(ctx context.Context, baseURL, username, password string) LogoutTestResult {
	page, release, err := b.openPage(ctx)
	if err != nil {
		return LogoutTestResult{}
	}
	defer release()

	loginURL, found := findLoginPage(ctx, page, baseURL)
	if !found {
		return LogoutTestResult{Reason: "no login page found"}
	}
	ok, reason, _, _ := attemptLogin(page, loginURL, username, password)
	if !ok {
		return LogoutTestResult{Reason: "login attempt failed: " + reason}
	}

	var sessionName, sessionValue string
	for _, c := range httpCookies(page) {
		if authharden.LooksSessionLike(c.Name) {
			sessionName, sessionValue = c.Name, c.Value
			break
		}
	}
	if sessionName == "" {
		return LogoutTestResult{Reason: "logged in, but no session-shaped cookie was found to test"}
	}
	protectedURL := currentURL(page, baseURL)

	clicked, err := page.Timeout(pageTimeout).Eval(fmt.Sprintf(`() => {
		const logoutWordRe = %s;
		const candidates = Array.from(document.querySelectorAll('a, button, input[type="submit"], input[type="button"]'));
		let target = candidates.find(el => logoutWordRe.test(el.innerText || el.value || '') || (el.href && logoutWordRe.test(el.href)));
		if (target) { target.click(); return true; }
		return false;
	}`, jsRegexLiteral()))
	if err != nil || !clicked.Value.Bool() {
		return LogoutTestResult{
			Reason:       "logged in, but no logout link/button could be found on the post-login page",
			ProtectedURL: protectedURL, SessionCookieName: sessionName, SessionCookieValue: sessionValue,
		}
	}

	_ = page.Timeout(pageTimeout).WaitStable(300 * time.Millisecond)
	// Re-navigate to the SAME protected page using the browser's own
	// (now post-logout) live cookie jar -- a real logout should redirect
	// this straight back to a login form, the same success signal
	// waitForLoginOutcome already uses in the opposite direction.
	_ = navigate(page, protectedURL)
	loggedOut, detail := looksLikeLoggedOut(page, protectedURL)

	return LogoutTestResult{
		Attempted: true, LoggedOut: loggedOut,
		Reason:       fmt.Sprintf("clicked a logout control; re-visiting the protected page afterward %s show a login form (%s)", map[bool]string{true: "did", false: "did NOT"}[loggedOut], detail),
		ProtectedURL: protectedURL, SessionCookieName: sessionName, SessionCookieValue: sessionValue,
	}
}

// loginPageUsernameSelectors is a conservative subset of login.go's own
// usernameSelectors, used here as a POSITIVE signal that a page is
// genuinely a login page -- deliberately excluding usernameSelectors'
// broadest catch-all (input[type="text"], last in that list): that one
// is fine as a best-effort field to type a real username into, but
// proves nothing about page IDENTITY on its own, since an ordinary text
// input appears on all sorts of unrelated pages.
var loginPageUsernameSelectors = []string{
	`input[type="email"]`,
	`input[name*="user" i]`,
	`input[name*="email" i]`,
	`input[name*="login" i]`,
}

// looksLikeLoggedOut reports whether protectedURL's page, right after
// navigating back to it post-logout, genuinely looks like a login page
// rather than the still-authenticated protected page itself. Bare
// password-field PRESENCE alone is NOT enough -- this is the exact same
// bug shape already fixed once for login-SUCCESS detection (see
// loginFailureMarkerRe/waitForLoginOutcome in login.go): a still-
// logged-in dashboard can have its own unrelated "change password"
// section, which also has a password field, and would otherwise get a
// session that never actually died wrongly reported as LoggedOut=true.
// This requires one additional positive signal that the page really is
// a login page: either the URL actually changed (a redirect to a
// login-shaped page happened, rather than staying on protectedURL
// itself), or a username/email-shaped field is present in the SAME
// <form> as the password field (a genuine login form shape, not just
// one isolated password input elsewhere on the page).
func looksLikeLoggedOut(page *rod.Page, protectedURL string) (loggedOut bool, detail string) {
	hasPassword, pwEl, err := page.Timeout(5 * time.Second).Has(`input[type="password"]`)
	if err != nil || !hasPassword {
		return false, "no password field present on the protected page after clicking logout"
	}

	if currentURL(page, protectedURL) != protectedURL {
		return true, "redirected to a different URL carrying a password field"
	}

	// this.closest('form') is a single-shot query (go-rod's
	// Element.ElementByJS always uses NotFoundSleeper, never a polling
	// retry), so a password field with no enclosing <form> at all fails
	// this fast and falls back to a whole-page search below.
	formEl, ferr := pwEl.Timeout(2 * time.Second).ElementByJS(rod.Eval(`() => this.closest('form')`))
	hasUsernameField := func(sel string) bool {
		if ferr == nil && formEl != nil {
			has, _, err := formEl.Timeout(2 * time.Second).Has(sel)
			return err == nil && has
		}
		has, _, err := page.Timeout(2 * time.Second).Has(sel)
		return err == nil && has
	}
	for _, sel := range loginPageUsernameSelectors {
		if hasUsernameField(sel) {
			return true, "a username/email field is present alongside the password field in the same login form"
		}
	}
	return false, "a password field is present but with no other login-page signal (same URL, no accompanying username/email field) -- likely an unrelated section (e.g. change-password) on a page the session is still logged into"
}

// jsRegexLiteral renders logoutWordPattern as a case-insensitive JS
// regex literal, so the SAME pattern text drives both the Go-side
// unit-testable logoutWordRe and the live DOM search -- one source of
// truth instead of two hand-kept-in-sync copies.
func jsRegexLiteral() string {
	return "/" + logoutWordPattern + "/i"
}
