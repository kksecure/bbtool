package webenum

import "testing"

func TestCheckCSRFProtection_FlagsPOSTFormWithNoToken(t *testing.T) {
	body := `<html><body>
		<form action="/transfer" method="POST">
			<input type="text" name="amount">
			<input type="text" name="to">
			<input type="submit" value="Send">
		</form>
	</body></html>`
	findings := CheckCSRFProtection("https://example.com/account", body, "GET /account HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != SeverityLow {
		t.Errorf("severity = %q, want low (heuristic, not confirmed)", findings[0].Severity)
	}
	if findings[0].RawRequest == "" {
		t.Error("expected the caller-supplied raw request to be threaded onto the finding")
	}
}

func TestCheckCSRFProtection_TokenPresentIsSilent(t *testing.T) {
	body := `<html><body>
		<form action="/transfer" method="POST">
			<input type="hidden" name="csrf_token" value="abc123">
			<input type="text" name="amount">
			<input type="submit" value="Send">
		</form>
	</body></html>`
	findings := CheckCSRFProtection("https://example.com/account", body, "raw-request-placeholder")
	if len(findings) != 0 {
		t.Errorf("expected no findings when a csrf-shaped hidden field is present, got: %+v", findings)
	}
}

func TestCheckCSRFProtection_GETFormIgnored(t *testing.T) {
	body := `<html><body>
		<form action="/search" method="GET">
			<input type="text" name="q">
		</form>
	</body></html>`
	findings := CheckCSRFProtection("https://example.com/", body, "raw-request-placeholder")
	if len(findings) != 0 {
		t.Errorf("expected GET forms to be ignored, got: %+v", findings)
	}
}

// TestCheckCSRFProtection_GETFormWithPasswordFieldFlagged locks in a
// real, live-confirmed gap (2026-09-28, a real DVWA target): DVWA's own
// "CSRF" lab is a password-change form submitted via plain GET with zero
// anti-CSRF token -- confirmed directly from its real PHP source -- the
// textbook example of this well-known, common real vulnerability class
// (a bare `<img src="...">` can exploit it, no JavaScript needed). The
// old blanket "GET forms aren't state-changing" skip missed this whole
// category entirely, not just DVWA's own instance of it.
func TestCheckCSRFProtection_GETFormWithPasswordFieldFlagged(t *testing.T) {
	body := `<html><body>
		<form action="#" method="GET">
			<input type="password" name="password_new">
			<input type="password" name="password_conf">
			<input type="submit" name="Change" value="Change">
		</form>
	</body></html>`
	findings := CheckCSRFProtection("https://example.com/csrf/", body, "raw-request-placeholder")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding for a GET-based password-change form with no CSRF token, got %d: %+v", len(findings), findings)
	}
}

// TestCheckCSRFProtection_GETFormWithStateChangeWordFlagged covers the
// second signal -- a GET form with no password field, but action/field
// names naming a common state-changing verb.
func TestCheckCSRFProtection_GETFormWithStateChangeWordFlagged(t *testing.T) {
	body := `<html><body>
		<form action="/account/delete" method="GET">
			<input type="text" name="accountId" value="123">
			<input type="submit" value="Delete my account">
		</form>
	</body></html>`
	findings := CheckCSRFProtection("https://example.com/settings", body, "raw-request-placeholder")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding for a GET-based account-delete form with no CSRF token, got %d: %+v", len(findings), findings)
	}
}

func TestCheckCSRFProtection_RailsAuthenticityTokenRecognized(t *testing.T) {
	body := `<html><body>
		<form action="/settings" method="post">
			<input type="hidden" name="authenticity_token" value="xyz">
			<input type="text" name="email">
		</form>
	</body></html>`
	findings := CheckCSRFProtection("https://example.com/settings", body, "raw-request-placeholder")
	if len(findings) != 0 {
		t.Errorf("expected Rails' authenticity_token to be recognized, got: %+v", findings)
	}
}

// TestCheckCSRFProtection_UnrelatedTokenSuffixFieldDoesNotSuppressFinding
// locks in the fix for csrfTokenNameRe's old bare `_token\b` alternative,
// which matched ANY hidden field ending in "_token" -- e.g. a
// pagination widget's own "next_token" cursor -- and wrongly treated the
// form as CSRF-protected, silently suppressing a genuine missing-token
// finding.
func TestCheckCSRFProtection_UnrelatedTokenSuffixFieldDoesNotSuppressFinding(t *testing.T) {
	body := `<html><body>
		<form action="/export" method="POST">
			<input type="hidden" name="cancel_token" value="abc123">
			<input type="text" name="amount">
		</form>
	</body></html>`
	findings := CheckCSRFProtection("https://example.com/export", body, "raw-request-placeholder")
	if len(findings) != 1 {
		t.Fatalf("expected the missing-CSRF-token finding to still fire despite the unrelated \"cancel_token\" field, got %d: %+v", len(findings), findings)
	}

	body2 := `<html><body>
		<form action="/report" method="POST">
			<input type="hidden" name="pagination_token" value="xyz789">
			<input type="text" name="page">
		</form>
	</body></html>`
	findings2 := CheckCSRFProtection("https://example.com/report", body2, "raw-request-placeholder")
	if len(findings2) != 1 {
		t.Fatalf("expected the missing-CSRF-token finding to still fire despite the unrelated \"pagination_token\" field, got %d: %+v", len(findings2), findings2)
	}
}

// TestCheckCSRFProtection_GenuineTokenShapedFieldsStillRecognized proves
// the narrowed regex didn't overcorrect: real anti-CSRF field names,
// including Laravel's literal "_token" default, are still recognized.
func TestCheckCSRFProtection_GenuineTokenShapedFieldsStillRecognized(t *testing.T) {
	names := []string{"csrf_token", "_csrf_token", "authenticity_token", "xsrf_token", "_token", "user_token", "session_token", "_wpnonce"}
	for _, name := range names {
		body := `<form action="/x" method="post"><input type="hidden" name="` + name + `" value="abc"><input type="text" name="y"></form>`
		findings := CheckCSRFProtection("https://example.com/x", body, "raw-request-placeholder")
		if len(findings) != 0 {
			t.Errorf("field name %q: expected it to be recognized as a genuine CSRF token, got findings: %+v", name, findings)
		}
	}
}

// TestCheckCSRFProtection_OAuthStyleTokenFieldsStillFlagged proves the
// new "user_token"/"session_token"-style word-list addition didn't
// overcorrect the other direction either: real OAuth/API/pagination
// token field names that are NOT anti-CSRF tokens (none of their
// prefixes are in the curated security-context word list) still
// correctly leave a missing-CSRF finding in place.
func TestCheckCSRFProtection_OAuthStyleTokenFieldsStillFlagged(t *testing.T) {
	names := []string{"access_token", "refresh_token", "bearer_token", "api_token"}
	for _, name := range names {
		body := `<form action="/x" method="post"><input type="hidden" name="` + name + `" value="abc"><input type="text" name="y"></form>`
		findings := CheckCSRFProtection("https://example.com/x", body, "raw-request-placeholder")
		if len(findings) != 1 {
			t.Errorf("field name %q: expected the missing-CSRF-token finding to still fire (this is not an anti-CSRF field), got %d: %+v", name, len(findings), findings)
		}
	}
}

// TestCheckCSRFProtection_DVWAHighShapedTokenRecognized mirrors DVWA's
// own real CSRF-High page exactly (confirmed live, 2026-09-30, from
// http://localhost/dvwa/vulnerabilities/csrf/ while authenticated): a
// GET-method form with real password fields and a genuine, session-
// bound, server-validated hidden field literally named "user_token" --
// found live to be wrongly reported as having no CSRF protection at all
// before this fix, since none of the pre-existing patterns recognized
// that field name.
func TestCheckCSRFProtection_DVWAHighShapedTokenRecognized(t *testing.T) {
	body := `<html><body>
		<form action="#" method="GET">
			New password:<br />
			<input type="password" AUTOCOMPLETE="off" name="password_new"><br />
			Confirm new password:<br />
			<input type="password" AUTOCOMPLETE="off" name="password_conf"><br />
			<input type="submit" value="Change" name="Change">
			<input type='hidden' name='user_token' value='4bea98ea751a0670314750cbffc7aef9' />
		</form>
	</body></html>`
	findings := CheckCSRFProtection("http://localhost/dvwa/vulnerabilities/csrf/", body, "raw-request-placeholder")
	if len(findings) != 0 {
		t.Errorf("expected DVWA's real \"user_token\" field to be recognized as a genuine CSRF token, got findings: %+v", findings)
	}
}

// TestCheckCSRFTokenPresent_FlagsTokenProtectedFormAtInfoSeverity locks
// in CheckCSRFTokenPresent's own contract (see its doc comment): a
// state-changing form WITH a recognized token gets an Info-severity,
// Exploited:false finding -- purely a signal for attackchain's own
// xss-csrf rule to pair against, never itself a vulnerability claim.
// TestCheckCSRFProtection_BearerAuthWithNoCookieIsSilent proves the
// false-positive fix: an API reached with an Authorization: Bearer
// header and NO Cookie header has no ambient credential for a forged
// cross-site request to ride along on, so a "missing CSRF token" here
// would be a false positive regardless of the form's own markup.
func TestCheckCSRFProtection_BearerAuthWithNoCookieIsSilent(t *testing.T) {
	body := `<html><body>
		<form action="/transfer" method="POST">
			<input type="text" name="amount">
			<input type="submit" value="Send">
		</form>
	</body></html>`
	rawReq := "POST /account HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def\r\n\r\n"
	findings := CheckCSRFProtection("https://example.com/account", body, rawReq)
	if len(findings) != 0 {
		t.Errorf("expected no findings for a Bearer-token-only request (no ambient credential to forge), got: %+v", findings)
	}
}

// TestCheckCSRFProtection_BearerAuthWithCookieStillFlagged proves the
// fix is conservative: a target that uses BOTH a session cookie AND a
// Bearer header (a real, common hybrid shape) still gets the normal
// cookie-based CSRF check -- the mere presence of a Bearer header must
// never alone suppress a finding.
func TestCheckCSRFProtection_BearerAuthWithCookieStillFlagged(t *testing.T) {
	body := `<html><body>
		<form action="/transfer" method="POST">
			<input type="text" name="amount">
			<input type="submit" value="Send">
		</form>
	</body></html>`
	rawReq := "POST /account HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def\r\nCookie: session=abc123\r\n\r\n"
	findings := CheckCSRFProtection("https://example.com/account", body, rawReq)
	if len(findings) != 1 {
		t.Fatalf("expected the normal finding when a Cookie header is ALSO present alongside Bearer auth, got %d: %+v", len(findings), findings)
	}
}

// TestCheckCSRFTokenPresent_BearerAuthWithNoCookieIsSilent mirrors the
// CheckCSRFProtection case above for the token-PRESENT side: an
// Info-severity "token present" note about a page with no ambient
// credential at all would misleadingly imply CSRF is a relevant concern
// here.
func TestCheckCSRFTokenPresent_BearerAuthWithNoCookieIsSilent(t *testing.T) {
	body := `<html><body>
		<form action="/settings" method="POST">
			<input type="hidden" name="csrf_token" value="abc123">
			<input type="text" name="email">
		</form>
	</body></html>`
	rawReq := "POST /settings HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def\r\n\r\n"
	findings := CheckCSRFTokenPresent("https://example.com/settings", body, rawReq)
	if len(findings) != 0 {
		t.Errorf("expected no findings for a Bearer-token-only request, got: %+v", findings)
	}
}

func TestCheckCSRFTokenPresent_FlagsTokenProtectedFormAtInfoSeverity(t *testing.T) {
	body := `<html><body>
		<form action="/settings" method="POST">
			<input type="hidden" name="csrf_token" value="abc123">
			<input type="text" name="email">
		</form>
	</body></html>`
	findings := CheckCSRFTokenPresent("https://example.com/settings", body, "raw-request-placeholder")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding for the token-protected form, got %d: %+v", len(findings), findings)
	}
	if findings[0].Title != CSRFTokenPresentTitle {
		t.Errorf("expected Title %q, got %q", CSRFTokenPresentTitle, findings[0].Title)
	}
	if findings[0].Severity != SeverityInfo {
		t.Errorf("expected Info severity, got %q", findings[0].Severity)
	}
	if findings[0].Exploited {
		t.Error("expected Exploited=false: a present token is not itself a vulnerability")
	}
}

// TestCheckCSRFTokenPresent_SilentWhenNoToken proves the two functions
// are true mirror images: CheckCSRFTokenPresent stays silent on exactly
// the forms CheckCSRFProtection flags (no token at all), and vice versa
// -- never both firing for the same form.
func TestCheckCSRFTokenPresent_SilentWhenNoToken(t *testing.T) {
	body := `<html><body>
		<form action="/transfer" method="POST">
			<input type="text" name="amount">
		</form>
	</body></html>`
	findings := CheckCSRFTokenPresent("https://example.com/transfer", body, "raw-request-placeholder")
	if len(findings) != 0 {
		t.Errorf("expected no findings when no token is present, got: %+v", findings)
	}
}

// TestCheckCSRFTokenPresent_DVWAHighShapedTokenFlagged mirrors DVWA's
// own real CSRF-High page exactly (same fixture as
// TestCheckCSRFProtection_DVWAHighShapedTokenRecognized) -- proves the
// "token found" signal fires for the exact real-world shape that feeds
// attackchain's "XSS bypasses CSRF token protection" chain.
func TestCheckCSRFTokenPresent_DVWAHighShapedTokenFlagged(t *testing.T) {
	body := `<html><body>
		<form action="#" method="GET">
			New password:<br />
			<input type="password" AUTOCOMPLETE="off" name="password_new"><br />
			Confirm new password:<br />
			<input type="password" AUTOCOMPLETE="off" name="password_conf"><br />
			<input type="submit" value="Change" name="Change">
			<input type='hidden' name='user_token' value='4bea98ea751a0670314750cbffc7aef9' />
		</form>
	</body></html>`
	findings := CheckCSRFTokenPresent("http://localhost/dvwa/vulnerabilities/csrf/", body, "raw-request-placeholder")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding for DVWA's real user_token-protected form, got %d: %+v", len(findings), findings)
	}
}

func TestHasTokenProtectedForm(t *testing.T) {
	withToken := `<form action="/settings" method="post"><input type="hidden" name="authenticity_token" value="xyz"></form>`
	if !HasTokenProtectedForm(withToken) {
		t.Error("expected a POST form with a token-shaped hidden field to be detected")
	}
	withoutToken := `<form action="/settings" method="post"><input type="text" name="email"></form>`
	if HasTokenProtectedForm(withoutToken) {
		t.Error("expected a POST form with no token field to report false")
	}
	getForm := `<form action="/search" method="get"><input type="hidden" name="authenticity_token" value="xyz"></form>`
	if HasTokenProtectedForm(getForm) {
		t.Error("expected a GET form to be ignored even with a token-shaped field")
	}
}

// TestCheckCSRFTokenNotSessionBound_ReplicatesReport994504 models the
// real bug behind HackerOne report #994504 (Shopify): the token field
// is present and non-empty on every page load, exactly like a real
// per-session token would look from static HTML alone -- the only
// thing that actually distinguishes it is that it never changes
// between two independent (cookie-less) visitors.
func TestCheckCSRFTokenNotSessionBound_ReplicatesReport994504(t *testing.T) {
	staticToken := `<html><body>
		<form action="/partners/business_name" method="post">
			<input type="hidden" name="authenticity_token" value="STATIC-NOT-SESSION-BOUND">
			<input type="text" name="business_name" value="Acme Inc">
		</form>
	</body></html>`
	// Two independent "visitors" (no shared cookies) both see the exact
	// same token value -- the real-world signature of report #994504.
	findings := CheckCSRFTokenNotSessionBound("https://example.com/partners", staticToken, staticToken, "raw-request-placeholder")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding for a token identical across independent visits, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want medium", findings[0].Severity)
	}
	if findings[0].RawRequest == "" {
		t.Error("expected the caller-supplied raw request to be threaded onto the finding")
	}
}

func TestCheckCSRFTokenNotSessionBound_SilentWhenTokenRotates(t *testing.T) {
	bodyA := `<form action="/partners/business_name" method="post"><input type="hidden" name="authenticity_token" value="token-for-visitor-A"><input type="text" name="business_name"></form>`
	bodyB := `<form action="/partners/business_name" method="post"><input type="hidden" name="authenticity_token" value="token-for-visitor-B"><input type="text" name="business_name"></form>`
	findings := CheckCSRFTokenNotSessionBound("https://example.com/partners", bodyA, bodyB, "raw-request-placeholder")
	if len(findings) != 0 {
		t.Errorf("expected no findings when the token differs between independent visitors, got: %+v", findings)
	}
}

func TestCheckCSRFTokenNotSessionBound_SilentWhenNoTokenPresent(t *testing.T) {
	body := `<form action="/partners/business_name" method="post"><input type="text" name="business_name"></form>`
	findings := CheckCSRFTokenNotSessionBound("https://example.com/partners", body, body, "raw-request-placeholder")
	if len(findings) != 0 {
		t.Errorf("expected no findings when there's no token field to compare, got: %+v", findings)
	}
}
