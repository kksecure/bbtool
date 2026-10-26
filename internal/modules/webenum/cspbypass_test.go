package webenum

import (
	"strings"
	"testing"
)

func TestCheckCSPBypass_FlagsUnsafeInline(t *testing.T) {
	findings := CheckCSPBypass([]string{"default-src 'self'; script-src 'self' 'unsafe-inline'"}, "https://example.com/", "")
	var found bool
	for _, f := range findings {
		if strings.Contains(f.Title, "unsafe-inline") {
			found = true
			if f.Severity != SeverityMedium {
				t.Errorf("severity = %q, want %q", f.Severity, SeverityMedium)
			}
		}
	}
	if !found {
		t.Errorf("expected an 'unsafe-inline' finding, got: %+v", findings)
	}
}

func TestCheckCSPBypass_NoUnsafeInlineFindingWhenAbsent(t *testing.T) {
	findings := CheckCSPBypass([]string{"default-src 'self'; script-src 'self'; base-uri 'self'"}, "https://example.com/", "")
	for _, f := range findings {
		if strings.Contains(f.Title, "unsafe-inline") {
			t.Errorf("expected no 'unsafe-inline' finding against a policy that doesn't have it, got: %+v", f)
		}
	}
}

// TestCheckCSPBypass_UnsafeInlineFallsBackToDefaultSrc locks in that the
// check reads default-src as script-src's real fallback (per the CSP
// spec) when script-src itself is absent -- a policy with NO script-src
// directive at all is still governed by default-src for scripts.
func TestCheckCSPBypass_UnsafeInlineFallsBackToDefaultSrc(t *testing.T) {
	findings := CheckCSPBypass([]string{"default-src 'self' 'unsafe-inline'; base-uri 'self'"}, "https://example.com/", "")
	var found bool
	for _, f := range findings {
		if strings.Contains(f.Title, "unsafe-inline") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected the default-src fallback to be checked for unsafe-inline, got: %+v", findings)
	}
}

// TestCheckCSPBypass_NonceNeutralizesUnsafeInline locks in the real
// CSP2/CSP3 spec's own documented backward-compatibility rule: a
// browser that understands nonces IGNORES 'unsafe-inline' entirely when
// the same source list also carries a nonce-source. `script-src
// 'nonce-abc123' 'unsafe-inline'` is a standard, secure, spec-
// documented pattern (the 'unsafe-inline' there is purely a fallback
// for ancient pre-nonce browsers) -- flagging it as "NO protection at
// all" is a false positive this project's own "no false positives by
// design" rule exists to prevent.
func TestCheckCSPBypass_NonceNeutralizesUnsafeInline(t *testing.T) {
	findings := CheckCSPBypass([]string{"script-src 'nonce-abc123' 'unsafe-inline'; base-uri 'self'"}, "https://example.com/", "")
	for _, f := range findings {
		if strings.Contains(f.Title, "unsafe-inline") {
			t.Errorf("expected no 'unsafe-inline' finding when a nonce-source neutralizes it, got: %+v", f)
		}
	}
}

// TestCheckCSPBypass_HashNeutralizesUnsafeInline is the same spec rule
// as TestCheckCSPBypass_NonceNeutralizesUnsafeInline, for a hash-source
// (sha256/384/512) instead of a nonce-source.
func TestCheckCSPBypass_HashNeutralizesUnsafeInline(t *testing.T) {
	findings := CheckCSPBypass([]string{"script-src 'sha256-abc123def456' 'unsafe-inline'; base-uri 'self'"}, "https://example.com/", "")
	for _, f := range findings {
		if strings.Contains(f.Title, "unsafe-inline") {
			t.Errorf("expected no 'unsafe-inline' finding when a hash-source neutralizes it, got: %+v", f)
		}
	}
}

// TestCheckCSPBypass_UnsafeInlineAloneStillFlagged proves the fix for
// the nonce/hash fallback didn't over-correct: a policy with
// 'unsafe-inline' and NO nonce/hash source at all still correctly
// produces the finding, exactly as before.
func TestCheckCSPBypass_UnsafeInlineAloneStillFlagged(t *testing.T) {
	findings := CheckCSPBypass([]string{"script-src 'self' 'unsafe-inline'; base-uri 'self'"}, "https://example.com/", "")
	var found bool
	for _, f := range findings {
		if strings.Contains(f.Title, "unsafe-inline") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected 'unsafe-inline' with no nonce/hash present to still be flagged, got: %+v", findings)
	}
}

func TestCheckCSPBypass_FlagsMissingBaseURI(t *testing.T) {
	findings := CheckCSPBypass([]string{"default-src 'self'; script-src 'self'"}, "https://example.com/", "")
	var found bool
	for _, f := range findings {
		if strings.Contains(f.Title, "base-uri") {
			found = true
			if f.Severity != SeverityMedium {
				t.Errorf("severity = %q, want %q", f.Severity, SeverityMedium)
			}
		}
	}
	if !found {
		t.Errorf("expected a missing-base-uri finding, got: %+v", findings)
	}
}

func TestCheckCSPBypass_NoMissingBaseURIFindingWhenRestricted(t *testing.T) {
	findings := CheckCSPBypass([]string{"default-src 'self'; script-src 'self'; base-uri 'self'"}, "https://example.com/", "")
	for _, f := range findings {
		if strings.Contains(f.Title, "base-uri") {
			t.Errorf("expected no missing-base-uri finding when base-uri is explicitly restricted, got: %+v", f)
		}
	}
}

// TestCheckCSPBypass_BaseURIDoesNotFallBackToDefaultSrc locks in the
// core spec fact this whole check relies on: base-uri is NOT covered by
// a default-src fallback, so even a maximally restrictive default-src
// 'none' policy still leaves base-uri unrestricted unless the policy
// says so explicitly.
func TestCheckCSPBypass_BaseURIDoesNotFallBackToDefaultSrc(t *testing.T) {
	findings := CheckCSPBypass([]string{"default-src 'none'"}, "https://example.com/", "")
	var found bool
	for _, f := range findings {
		if strings.Contains(f.Title, "base-uri") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a missing-base-uri finding even under default-src 'none' (base-uri has no default-src fallback), got: %+v", findings)
	}
}

func TestCheckCSPBypass_NoFindingsForFullyRestrictivePolicy(t *testing.T) {
	findings := CheckCSPBypass([]string{"default-src 'self'; script-src 'self'; base-uri 'self'; object-src 'none'"}, "https://example.com/", "")
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for a fully-restrictive policy, got: %+v", findings)
	}
}

func TestCheckCSPBypass_NoFindingsWhenHeaderAbsent(t *testing.T) {
	if findings := CheckCSPBypass(nil, "https://example.com/", ""); len(findings) != 0 {
		t.Errorf("expected 0 findings for an absent CSP header, got: %+v", findings)
	}
	if findings := CheckCSPBypass([]string{""}, "https://example.com/", ""); len(findings) != 0 {
		t.Errorf("expected 0 findings for an empty CSP header, got: %+v", findings)
	}
}

// TestCheckCSPBypass_RepeatedDirectiveOnlyFirstEnforced locks in that a
// repeated directive name WITHIN ONE header value (illegal to rely on,
// but real servers do sometimes emit this via a misconfigured proxy/
// CDN appending its own directive alongside the origin's) is read the
// same way a real browser reads it -- only the FIRST occurrence of a
// given directive is enforced, per the CSP spec; a later, more
// permissive repeat must never be mistaken for the effective policy.
func TestCheckCSPBypass_RepeatedDirectiveOnlyFirstEnforced(t *testing.T) {
	// First script-src has no unsafe-inline (safe); a second, later
	// script-src DOES -- a real browser only enforces the first, so
	// this must NOT report an unsafe-inline finding.
	findings := CheckCSPBypass([]string{"script-src 'self'; base-uri 'self'; script-src 'unsafe-inline'"}, "https://example.com/", "")
	for _, f := range findings {
		if strings.Contains(f.Title, "unsafe-inline") {
			t.Errorf("expected the repeated, non-enforced second script-src to be ignored, got: %+v", f)
		}
	}
}

// TestCheckCSPBypass_MultipleHeaders_AnyRestrictingBaseURIWins is the
// real bug this fix targets: a response can legally carry MULTIPLE
// separate Content-Security-Policy headers (e.g. an origin app's own
// CSP plus a CDN/WAF-injected one), each independently enforced by a
// real browser (AND semantics -- a resource must be permitted by
// EVERY policy present). Before the fix, only the FIRST header's value
// ever reached this check at all (probe.go's Headers map captured only
// resp.Header.Get's first occurrence), so a second header that DOES
// restrict base-uri was silently invisible, producing a false "no
// base-uri restriction" finding whenever the FIRST header happened to
// omit it.
func TestCheckCSPBypass_MultipleHeaders_AnyRestrictingBaseURIWins(t *testing.T) {
	headers := []string{
		"default-src 'self'; script-src 'self'", // no base-uri
		"base-uri 'self'",                        // the CDN/WAF-injected second header DOES restrict it
	}
	findings := CheckCSPBypass(headers, "https://example.com/", "")
	for _, f := range findings {
		if strings.Contains(f.Title, "base-uri") {
			t.Errorf("expected no missing-base-uri finding when a SECOND CSP header present on the same response restricts it, got: %+v", f)
		}
	}
}

// TestCheckCSPBypass_MultipleHeaders_MissingBaseURIOnlyWhenBothMiss
// proves the fix didn't over-correct: if NEITHER of two present CSP
// headers restricts base-uri, the finding still correctly fires.
func TestCheckCSPBypass_MultipleHeaders_MissingBaseURIOnlyWhenBothMiss(t *testing.T) {
	headers := []string{
		"default-src 'self'; script-src 'self'",
		"x-frame-options-equivalent 'deny'", // present but unrelated -- still no base-uri anywhere
	}
	findings := CheckCSPBypass(headers, "https://example.com/", "")
	var found bool
	for _, f := range findings {
		if strings.Contains(f.Title, "base-uri") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a missing-base-uri finding when NEITHER header present restricts it, got: %+v", findings)
	}
}

// TestCheckCSPBypass_MultipleHeaders_UnsafeInlineBlockedByEitherHeader
// applies the same multi-header AND semantics to the unsafe-inline
// check: if even one of two present headers blocks inline scripts
// outright, a real browser blocks inline execution regardless of what
// the other header allows, so no finding should fire.
func TestCheckCSPBypass_MultipleHeaders_UnsafeInlineBlockedByEitherHeader(t *testing.T) {
	headers := []string{
		"script-src 'self' 'unsafe-inline'", // permissive origin policy
		"script-src 'none'",                 // strict CDN/WAF-injected policy blocks it outright
	}
	findings := CheckCSPBypass(headers, "https://example.com/", "")
	for _, f := range findings {
		if strings.Contains(f.Title, "unsafe-inline") {
			t.Errorf("expected no 'unsafe-inline' finding when a second present header blocks inline scripts outright, got: %+v", f)
		}
	}
}

func TestCheckCSPBypass_NoFindingsWhenHeaderAbsent_EmptySlice(t *testing.T) {
	if findings := CheckCSPBypass([]string{}, "https://example.com/", ""); len(findings) != 0 {
		t.Errorf("expected 0 findings for an empty CSP header slice, got: %+v", findings)
	}
}
