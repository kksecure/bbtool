package scan

import (
	"context"
	"net/http"
	"testing"
)

// TestClientForPage_LoginPageGetsAFreshCookielessClient locks in a
// real, live-caught bug (dssectrainer.241livehost.com): the per-page
// vulnerability battery was testing the host's own login page using the
// live authenticated session's cookie -- dozens of XSS/LFI/XXE/HPP
// requests, each one risking that the login page's own server-side
// logic (common on login pages, especially training/demo apps: any GET
// to the login page resets whatever session already exists) killed the
// real session, with no literal "/logout" link ever clicked, and
// separately tripping the "session expired" detector purely because a
// login page's own normal response always contains a password field.
func TestClientForPage_LoginPageGetsAFreshCookielessClient(t *testing.T) {
	ctx := context.Background()
	authClient := &http.Client{}

	got := clientForPage(ctx, authClient, "https://x.example/login.php", "https://x.example/login.php")
	if got == authClient {
		t.Error("expected a different client for the login page, got the same authenticated client back")
	}
}

func TestClientForPage_OrdinaryPageKeepsTheAuthenticatedClient(t *testing.T) {
	ctx := context.Background()
	authClient := &http.Client{}

	got := clientForPage(ctx, authClient, "https://x.example/login.php", "https://x.example/dashboard.php")
	if got != authClient {
		t.Error("expected the authenticated client to be returned unchanged for a non-login page")
	}
}

func TestClientForPage_NoKnownLoginURLKeepsTheAuthenticatedClient(t *testing.T) {
	ctx := context.Background()
	authClient := &http.Client{}

	got := clientForPage(ctx, authClient, "", "https://x.example/login.php")
	if got != authClient {
		t.Error("expected the authenticated client to be returned unchanged when no login URL is known for this host")
	}
}

// TestClientForPage_LoginPageWithExtraQueryStringStillMatches
// reproduces a real, live-caught bug (2026-09-22, dssectrainer.24livehost.com):
// the discovered page was "login.php?redirect=<value>" (the login
// form's own link already carries a "redirect" query param) -- never
// byte-identical to the bare loginURL a credential's LoginURL field
// holds, so the original exact-string-match version of clientForPage
// never fired at all, and SSRF's own per-payload requests to
// "login.php?redirect=<ssrf-payload>" kept using the live authenticated
// client, killing and auto-relogging-in (a real browser launch every
// time) 113 times in a row on one host before this was caught.
func TestClientForPage_LoginPageWithExtraQueryStringStillMatches(t *testing.T) {
	ctx := context.Background()
	authClient := &http.Client{}

	got := clientForPage(ctx, authClient, "https://x.example/login.php", "https://x.example/login.php?redirect=%2Fdashboard")
	if got == authClient {
		t.Error("expected the login page to be recognized (and given a cookie-less client) even with an extra query string")
	}
}

// TestClientForPage_DifferentPathSameHostIsNotTreatedAsLoginPage proves
// the query-string tolerance above doesn't overreach: a genuinely
// different page on the same host must still use the real authenticated
// client.
func TestClientForPage_DifferentPathSameHostIsNotTreatedAsLoginPage(t *testing.T) {
	ctx := context.Background()
	authClient := &http.Client{}

	got := clientForPage(ctx, authClient, "https://x.example/login.php", "https://x.example/account.php?redirect=%2Fdashboard")
	if got != authClient {
		t.Error("expected a genuinely different path to still use the authenticated client")
	}
}

// TestClientForPage_HashRoutedPageIsNotTreatedAsLoginPage is a real,
// live-caught bug (2026-10-08, OWASP Juice Shop): a single-page app's
// hash-routed pages all share the identical bare server Path "/" (the
// fragment never reaches the server), so the original plain-Path
// comparison treated EVERY hash-routed page as "the login page" and
// silently handed its entire formchecks battery (blindsqli,
// reflectedxss, ssrf, ssti, ...) a fresh, cookie-less client instead of
// the real authenticated session -- for any hash-routed page, not just
// the real login page.
func TestClientForPage_HashRoutedPageIsNotTreatedAsLoginPage(t *testing.T) {
	ctx := context.Background()
	authClient := &http.Client{}

	got := clientForPage(ctx, authClient, "https://x.example/#/login", "https://x.example/#/contact")
	if got != authClient {
		t.Error("expected a different hash route to still use the real authenticated client, not be conflated with the login page")
	}
}

// TestClientForPage_HashRoutedLoginPageStillGetsCookielessClient proves
// the fix above doesn't overreach: the ACTUAL hash-routed login page
// must still correctly get the fresh, cookie-less client.
func TestClientForPage_HashRoutedLoginPageStillGetsCookielessClient(t *testing.T) {
	ctx := context.Background()
	authClient := &http.Client{}

	got := clientForPage(ctx, authClient, "https://x.example/#/login", "https://x.example/#/login")
	if got == authClient {
		t.Error("expected the hash-routed login page itself to still get a cookie-less client")
	}
}

// TestClientForPage_HashRoutedLoginPageWithQueryStillMatches mirrors
// TestClientForPage_LoginPageWithExtraQueryStringStillMatches for a
// hash-routed login page: a query string carried INSIDE the fragment
// (e.g. "#/login?redirect=/dashboard") must still be recognized as the
// same login page.
func TestClientForPage_HashRoutedLoginPageWithQueryStillMatches(t *testing.T) {
	ctx := context.Background()
	authClient := &http.Client{}

	got := clientForPage(ctx, authClient, "https://x.example/#/login", "https://x.example/#/login?redirect=%2Fdashboard")
	if got == authClient {
		t.Error("expected a hash-routed login page with an extra fragment query string to still be recognized")
	}
}
