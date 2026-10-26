package authcrawl

import (
	"context"

	"github.com/go-rod/rod"
)

// wrongPasswordAttempts is a short, fixed list of deliberately wrong
// passwords tried during brute-force/lockout testing. Kept small
// (5 attempts) since every one of these is a REAL login attempt
// against a REAL account on the target -- the point is to see whether
// repeated failures get rate-limited or locked, not to actually guess
// anything.
var wrongPasswordAttempts = []string{
	"bbtool-wrong-1", "bbtoolWrong2!", "wrong-password-3", "IncorrectPass4", "Test-Wrong-5",
}

// BruteForceResult reports what account-lockout/brute-force testing
// found against one login.
type BruteForceResult struct {
	Attempted                  bool
	AttemptsTried              int
	LockoutObserved            bool // the correct password stopped working after the wrong attempts
	CorrectPasswordWorkedAfter bool
	Reason                     string
}

// TestBruteForceProtection submits each of wrongPasswordAttempts
// against baseURL's login page for username, then tries password once
// more, to see whether repeated failures got the account rate-limited
// or locked. Every attempt is a real login attempt against a real
// account -- this is only meant to be called with the user's explicit
// opt-in, since a lockout it triggers is real and the account may need
// to be unlocked or waited out afterward before it can log in again.
func (b *Browser) TestBruteForceProtection(ctx context.Context, baseURL, username, password string) BruteForceResult {
	return b.testBruteForceProtection(ctx, baseURL, "", username, password)
}

// TestBruteForceProtectionAt is TestBruteForceProtection for a login
// page bbtool already knows the exact URL of -- skipping the guessed-
// path search entirely (see Login's own loginURL parameter for the
// identical reasoning). Exists because a real site can have MORE THAN
// ONE login form -- found live (2026-09-28, a real DVWA target): the
// site's main scripted login (baseURL's own login page) is only ever
// tested once per host, but a SEPARATE, independently-reachable login
// form discovered elsewhere during the crawl (DVWA's own dedicated
// "Brute Force" lab page is the textbook example, but any real site
// with an admin login AND a customer login, say, has the identical
// shape) was never brute-force-tested at all -- a real, structural
// coverage gap, not specific to DVWA.
func (b *Browser) TestBruteForceProtectionAt(ctx context.Context, loginURL, username, password string) BruteForceResult {
	return b.testBruteForceProtection(ctx, "", loginURL, username, password)
}

// testBruteForceProtection is the shared implementation: exactly one of
// baseURL (guessed-path search) or loginURL (explicit target) is
// non-empty.
func (b *Browser) testBruteForceProtection(ctx context.Context, baseURL, loginURL, username, password string) BruteForceResult {
	resolveLoginURL := func(p *rod.Page) (string, bool) {
		if loginURL != "" {
			// findLoginPage's own guessed-path search already leaves the
			// page ON the login page it found (navigating there is how it
			// confirms a candidate has a real password field) -- the
			// explicit-URL path has to do that same navigation itself,
			// since attemptLogin assumes the page is already loaded on
			// whatever URL it's given rather than navigating there itself.
			// Found via this file's own test suite (2026-09-28): without
			// this, TestBruteForceProtectionAt's very first attemptLogin
			// call ran against a still-blank tab, with no password field
			// to find at all.
			if err := navigate(p, loginURL); err != nil {
				return "", false
			}
			return loginURL, true
		}
		return findLoginPage(ctx, p, baseURL)
	}

	// Confirm the correct password actually works BEFORE running any
	// wrong-password attempts at all. Without this, a
	// `LockoutObserved: true` result is indistinguishable from an
	// account that was already broken/locked from a PRIOR run of this
	// same opt-in test (which can trigger a real lockout the account
	// "may need to be unlocked or waited out" from, per this file's own
	// package-level warning) -- this test would then misattribute an
	// already-broken account to its own wrong-password attempts. Run
	// this baseline check on a SEPARATE page/tab (a fresh cookie jar,
	// per this project's own documented go-rod tab-isolation behavior)
	// so a successful baseline login doesn't leave the page used for
	// the actual lockout loop below in an already-authenticated state,
	// which would corrupt findLoginPage/attemptLogin for every
	// subsequent wrong-password attempt.
	if !b.correctPasswordCurrentlyWorksAt(ctx, baseURL, loginURL, username, password) {
		return BruteForceResult{Attempted: false,
			Reason: "could not establish a working baseline login with the correct password -- the account may already be " +
				"locked/broken from an earlier run of this test (or for an unrelated reason); skipping brute-force testing " +
				"rather than risk misattributing a pre-existing lockout to this run"}
	}

	page, release, err := b.openPage(ctx)
	if err != nil {
		return BruteForceResult{}
	}
	defer release()

	resolvedLoginURL, found := resolveLoginURL(page)
	if !found {
		return BruteForceResult{Attempted: false, Reason: "no login page found"}
	}
	loginURL = resolvedLoginURL

	var tried int
	for _, wrong := range wrongPasswordAttempts {
		if ctx.Err() != nil {
			break
		}
		ok, _, _, _ := attemptLogin(page, loginURL, username, wrong)
		tried++
		if ok {
			// One of the deliberately-wrong passwords was somehow
			// accepted -- brute-force testing isn't meaningful here,
			// stop rather than continue submitting attempts.
			return BruteForceResult{Attempted: true, AttemptsTried: tried,
				Reason: "a deliberately-wrong password was unexpectedly accepted; stopped early"}
		}
		// Revisit the login page fresh before the next attempt -- some
		// apps change the form (add a CAPTCHA, a delay notice) after a
		// failure, and re-finding it keeps attemptLogin working against
		// whatever's actually on screen now. (For an explicit loginURL --
		// TestBruteForceProtectionAt -- resolveLoginURL just returns the
		// same fixed URL again, same as before.)
		if freshURL, ok := resolveLoginURL(page); ok {
			loginURL = freshURL
		}
	}

	ok, reason, _, _ := attemptLogin(page, loginURL, username, password)
	if !ok {
		// A single failed final attempt is not, on its own, reliable
		// proof of a real lockout -- a transient blip here (a slow
		// render, a one-off network hiccup, attemptLogin's own form-
		// scoping momentarily racing a page still settling) would
		// otherwise SUPPRESS a real, reportable "no lockout observed"
		// finding (Medium severity, per BruteForceFinding) instead of
		// correctly surfacing it, unlike this project's other
		// confirmation checks (jwtscan/blindsqli), which all require
		// reproducing a result before trusting it. Re-find the login
		// page fresh (mirroring the retry loop above) and retry once
		// before concluding a real lockout occurred.
		if freshURL, found := resolveLoginURL(page); found {
			loginURL = freshURL
		}
		ok, reason, _, _ = attemptLogin(page, loginURL, username, password)
	}
	return BruteForceResult{
		Attempted:                  true,
		AttemptsTried:              tried,
		LockoutObserved:            !ok,
		CorrectPasswordWorkedAfter: ok,
		Reason:                     reason,
	}
}

// correctPasswordCurrentlyWorksAt opens its own page (a separate cookie
// jar -- see TestBruteForceProtection's doc comment on why this must
// not share state with the page the actual lockout loop uses) and
// confirms a real login with the correct password succeeds right now,
// before any wrong-password attempts have been made. Exactly one of
// baseURL/loginURL is non-empty, same convention as
// testBruteForceProtection's own resolveLoginURL.
func (b *Browser) correctPasswordCurrentlyWorksAt(ctx context.Context, baseURL, loginURL, username, password string) bool {
	page, release, err := b.openPage(ctx)
	if err != nil {
		return false
	}
	defer release()

	resolvedLoginURL := loginURL
	if resolvedLoginURL == "" {
		found := false
		resolvedLoginURL, found = findLoginPage(ctx, page, baseURL)
		if !found {
			return false
		}
	} else if err := navigate(page, resolvedLoginURL); err != nil {
		// See testBruteForceProtection's own resolveLoginURL doc comment:
		// the explicit-URL path has to navigate itself, unlike
		// findLoginPage's guessed search which already leaves the page on
		// the login page it found.
		return false
	}
	ok, _, _, _ := attemptLogin(page, resolvedLoginURL, username, password)
	return ok
}
