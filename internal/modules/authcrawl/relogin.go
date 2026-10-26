// relogin.go recovers from a session that dies mid-scan while a real
// Chrome tab (not a plain net/http.Client) is the thing driving the
// check -- Crawl's own per-page loop, and uploadtest's browser-driven
// file-upload battery (jsupload.go). scan.go's sessioncookie.go already
// solves this for every HTTP-based check by wrapping the shared
// *http.Client's Transport (watchForExpiredSessionWithRelogin), but that
// wrapper only ever sees a net/http round trip -- a real go-rod
// page.Navigate()/Click() call never goes through Go's net/http stack at
// all, so it's structurally invisible to that mechanism. Found live
// (2026-09-28, server.vulnapp.id -- a DVWA target): a file-upload battery
// killed its own session partway through (root cause not pinned down --
// consistent with either a short server-side session timeout or a
// single-session-per-account invalidation, both common on training/lab
// targets), and every remaining payload in that battery, PLUS every page
// the authenticated crawl visited afterward for the rest of the scan,
// silently redirected to /dvwa/login.php with no recovery at all -- the
// crawl kept dutifully "testing" the login page over and over, and
// uploadtest reported 29 honest but misleading "no file input present"
// failures instead of the one true story: the session died.
package authcrawl

import (
	"net/url"
	"strings"

	"github.com/go-rod/rod"
)

// sameLoginTarget reports whether pageURL refers to the same page as
// loginURL (same host+path, query string ignored) -- used by Crawl's own
// dead-session check to skip a page the crawl is visiting BECAUSE it's a
// discovered "Login"/nav link, not because the session died. Comparing
// only host+path (not the full URL) mirrors scan.go's own sameLoginPage,
// for the identical reason: a login page's own link often carries a
// "redirect"/"next" query param that varies per visit without it being a
// genuinely different page.
func sameLoginTarget(loginURL, pageURL string) bool {
	if loginURL == "" {
		return false
	}
	lu, err1 := url.Parse(loginURL)
	pu, err2 := url.Parse(pageURL)
	if err1 != nil || err2 != nil {
		return loginURL == pageURL
	}
	return strings.EqualFold(lu.Host, pu.Host) && lu.Path == pu.Path
}

// ReloginCredentials carries what's needed to recover a dead session
// directly on an already-open tab. Zero value (Username == "") means "no
// scripted username/password login is on file for this host" -- a
// CookieCredential/OTP/2FA/SSO session bbtool never automated a login
// for in the first place, so there is nothing to retry with; every
// caller treats that as "report the failure honestly", the same
// fallback behavior this project had before this file existed.
type ReloginCredentials struct {
	Username, Password, LoginURL string
}

// SessionLooksDead reports whether page, right after navigating to
// expectedURL, is unexpectedly showing a login form instead of the
// intended page -- the exact same shape logout.go's own
// looksLikeLoggedOut already detects for its deliberate logout test,
// reused here for the opposite, UNINTENTIONAL case: a session that
// silently died mid-scan (timeout, single-session-per-account
// invalidation, a crashed backend worker, ...) rather than one bbtool
// itself just clicked "Log out" on. Requires the same two-signal bar
// (a real password field, AND either the URL actually changed or a
// username/email field sits in the same <form>) so an unrelated
// password field elsewhere on a still-live page (a "change password"
// section) is never mistaken for a dead session.
func SessionLooksDead(page *rod.Page, expectedURL string) bool {
	dead, _ := looksLikeLoggedOut(page, expectedURL)
	return dead
}

// Relogin re-authenticates directly on page -- the SAME tab a caller was
// already driving, not a fresh browser/tab launch the way scan.go's
// HTTP-only attemptAutoRelogin affords (that one only ever needs to hand
// fresh cookies to a plain http.Client's jar; this one has to leave the
// live tab itself in a usable, logged-in state, since that tab is what
// the caller resumes clicking/navigating on next). Navigates to
// cred.LoginURL, submits credentials via the exact same attemptLogin
// Login() itself uses, and -- on success -- navigates back to returnURL
// so the caller can simply retry whatever it was doing. Reports a plain,
// honest failure (never attempted) when cred.Username/cred.LoginURL are
// empty, rather than guessing at a login page to search for -- a
// browser-driven recovery has no equivalent of findLoginPage's guessed-
// path search budget to spend mid-battery.
func Relogin(page *rod.Page, cred ReloginCredentials, returnURL string) (ok bool, reason string) {
	if cred.Username == "" || cred.LoginURL == "" {
		return false, "no username/loginURL on file for this host to retry with"
	}
	if err := navigate(page, cred.LoginURL); err != nil {
		return false, "could not load the login page: " + err.Error()
	}
	if !hasPasswordFieldWithRetry(page, cred.LoginURL) {
		return false, "the login page no longer has a password field"
	}
	success, loginReason, _, _ := attemptLogin(page, cred.LoginURL, cred.Username, cred.Password)
	if !success {
		return false, "re-login attempt failed: " + loginReason
	}
	if returnURL != "" {
		if err := navigate(page, returnURL); err != nil {
			return false, "re-logged in, but could not return to " + returnURL + ": " + err.Error()
		}
	}
	return true, "re-logged in successfully"
}
