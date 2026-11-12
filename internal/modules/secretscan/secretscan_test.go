package secretscan

import (
	"encoding/base64"
	"strings"
	"testing"
)

func hasTitleContaining(findings []Finding, substr string) bool {
	for _, f := range findings {
		if strings.Contains(f.Title, substr) {
			return true
		}
	}
	return false
}

func TestScan_ConfirmedSharedSecretIsExploited(t *testing.T) {
	content := `const cfg = { stripeKey: "sk_live_51H8xyzABCDEFGHIJKLMNOP" };`
	findings := Scan(content, "https://example.com/app.js", "JS bundle", "")
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Error("expected a confirmed shared-classifier secret to be Exploited=true")
	}
	if f.Severity != SeverityHigh {
		t.Errorf("severity = %q, want %q", f.Severity, SeverityHigh)
	}
}

func TestScan_GoogleAPIKey_MediumNotExploited(t *testing.T) {
	content := `var mapsKey = "AIzaSyABCDEFGHIJKLMNOPQRSTUVWXYZ1234567";`
	findings := Scan(content, "https://example.com/app.js", "JS bundle", "")
	if !hasTitleContaining(findings, "Google API key") {
		t.Fatalf("expected a Google API key finding, got %+v", findings)
	}
	for _, f := range findings {
		if strings.Contains(f.Title, "Google API key") {
			if f.Exploited {
				t.Error("a bare Google API key must never be reported as Exploited=true -- it's often intentionally public")
			}
			if f.Severity != SeverityMedium {
				t.Errorf("severity = %q, want %q", f.Severity, SeverityMedium)
			}
		}
	}
}

func TestScan_HardcodedRealJWT_InfoNotExploited(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1234567890","name":"John Doe","iat":1516239022}`))
	jwt := header + "." + payload + ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	content := `const token = "` + jwt + `";`

	findings := Scan(content, "https://example.com/app.js", "JS bundle", "")
	if !hasTitleContaining(findings, "Hardcoded JWT") {
		t.Fatalf("expected a hardcoded JWT finding, got %+v", findings)
	}
	for _, f := range findings {
		if strings.Contains(f.Title, "Hardcoded JWT") {
			if f.Exploited {
				t.Error("a hardcoded JWT must never be reported as Exploited=true on its own")
			}
			if f.Severity != SeverityInfo {
				t.Errorf("severity = %q, want %q", f.Severity, SeverityInfo)
			}
		}
	}
}

// TestScan_ThreeDotStringIsNotMistakenForJWT is the critical negative
// control for isLikelyJWT: an arbitrary three-dot-separated,
// base64url-alphabet-shaped string (e.g. a minified variable/hash chain)
// that is NOT real JWT header JSON must never be reported.
func TestScan_ThreeDotStringIsNotMistakenForJWT(t *testing.T) {
	content := `var chunkHash = "abcdefghijklmno.pqrstuvwxyzABCDE.FGHIJKLMNOPQRSTU";`
	findings := Scan(content, "https://example.com/app.js", "JS bundle", "")
	if hasTitleContaining(findings, "Hardcoded JWT") {
		t.Errorf("expected no JWT finding for a non-JWT three-dot string, got %+v", findings)
	}
}

// TestScan_GenericSecretNamedVariable_APISecretKey locks in a real gap
// found live (2026-10-01, a real target): its own config.ts source
// (recovered via an exposed sourcemap) declares
// `API_SECRET_KEY = "d1e8f3a9b7c6";` -- NOT on httpcheck's own fixed
// enum of fully-spelled-out names (which has "API_KEY" and "API_SECRET"
// as two separate, different literal strings, neither matching
// "API_SECRET_KEY" character-for-character), silently missed entirely
// before secretNameHintRe's broader, substring-based match existed.
func TestScan_GenericSecretNamedVariable_APISecretKey(t *testing.T) {
	content := `export const API_SECRET_KEY = "d1e8f3a9b7c6";`
	findings := Scan(content, "https://example.com/config.ts", "JS bundle", "")
	if !hasTitleContaining(findings, "API_SECRET_KEY") {
		t.Fatalf("expected a finding naming API_SECRET_KEY, got %+v", findings)
	}
	for _, f := range findings {
		if strings.Contains(f.Title, "API_SECRET_KEY") {
			if f.Exploited {
				t.Error("a name-matched generic secret must never be reported as Exploited=true on its own")
			}
			if f.Severity != SeverityMedium {
				t.Errorf("severity = %q, want %q", f.Severity, SeverityMedium)
			}
			if !strings.Contains(f.Evidence, "d1e8f3a9b7c6") {
				t.Errorf("expected evidence to contain the actual leaked value, got %q", f.Evidence)
			}
		}
	}
}

// TestScan_GenericSecretPattern_RealWorldNamingVariants proves this
// isn't narrowly tailored to the one name found live -- the whole point
// of a word-based match over a fixed enum is covering naming
// conventions no one ever explicitly listed.
func TestScan_GenericSecretPattern_RealWorldNamingVariants(t *testing.T) {
	cases := []struct {
		name    string
		snippet string
	}{
		{"PAYMENT_API_TOKEN", `const PAYMENT_API_TOKEN = "9f8e7d6c5b4a3210";`},
		{"stripeClientSecret", `let stripeClientSecret = "whsec_1a2b3c4d5e6f7g8h9i0j";`},
		{"dbPassword", `var dbPassword = "Tr0ub4dor&3xyz789";`},
		{"signingKey", `signingKey: "4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c",`},
		// Proves the CSRF-token exclusion is narrowly scoped to actual
		// csrf/xsrf-named tokens, not "token" in general -- a session/
		// auth token (unlike a CSRF token) is exactly the kind of value
		// that SHOULDN'T be sitting in a response body.
		{"sessionToken", `var sessionToken = "9f8e7d6c5b4a3210feedfacecafebeef";`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := Scan(tc.snippet, "https://example.com/config.ts", "JS bundle", "")
			if !hasTitleContaining(findings, tc.name) {
				t.Errorf("expected a finding naming %s, got %+v", tc.name, findings)
			}
		})
	}
}

// TestScan_GenericSecretPattern_NoFalsePositiveOnBenignNames proves the
// name-substring match alone isn't enough to fire -- a placeholder
// value, or a value containing whitespace (real secrets never do), must
// stay silent even when the variable's own name matches a hint word.
func TestScan_GenericSecretPattern_NoFalsePositiveOnBenignNames(t *testing.T) {
	cases := []struct {
		name    string
		snippet string
	}{
		{"placeholder value", `const API_SECRET_KEY = "changeme";`},
		{"empty-ish placeholder", `const API_SECRET_KEY = "your-secret-here";`},
		{"env-var passthrough", `const API_SECRET_KEY = process.env.API_SECRET_KEY;`}, // no quotes around the value at all -- doesn't even match the assignment shape
		{"UI label text with whitespace", `const resetPasswordButtonText = "Reset your password now";`},
		// Found live (2026-10-02, slice.bank.in): Bootstrap's own bundled
		// source ships this exact line in every official build --
		// DATA_API_KEY is an internal event-namespacing constant, not a
		// secret, and ".data-api" is a CSS-selector-shaped value.
		{"Bootstrap's own DATA_API_KEY constant", `const DATA_API_KEY = '.data-api'`},
		// Found live (2026-10-02, slice.bank.in): "credentials" is one of
		// secretNameHintRe's hint words, but these are the Fetch API's
		// own closed RequestInit.credentials enum, never a secret.
		{"fetch credentials mode: include", `credentials = "include"`},
		{"fetch credentials mode: same-origin", `credentials = "same-origin"`},
		// Found live (2026-10-02, slice.bank.in): the value is just the
		// identifier's own name echoed back, a self-referential label/
		// lookup entry, never a real secret.
		{"self-referential accesskey label", `accesskey = "accessKey"`},
		// Found live (rain.xyz, 2026-10-19): flagged at
		// https://api.rain.xyz/me/csrfToken -- a dedicated "give the
		// logged-in user their own CSRF token" endpoint. A CSRF token is
		// MEANT to be handed to the authenticated client in cleartext
		// (that's the entire synchronizer-token-pattern mechanism), so
		// this is never a finding, not even the usual honest/unconfirmed
		// class the rest of this check reports.
		{"CSRF token, camelCase", `csrfToken = "csLJ8Nlz-FM_5YPIGdWhdvEm-4UuRtQjmR1Mi2J4JBbQsNIdJkCE"`},
		{"CSRF token, snake_case", `const csrf_token = "csLJ8Nlz-FM_5YPIGdWhdvEm-4UuRtQjmR1Mi2J4JBbQsNIdJkCE";`},
		{"XSRF token (Angular/Axios default header name convention)", `var xsrfToken = "csLJ8Nlz-FM_5YPIGdWhdvEm-4UuRtQjmR1Mi2J4JBbQsNIdJkCE";`},
		// Pagination cursors (nextPageToken, continuationToken, ...) are
		// not auth credentials even though their name contains "token" --
		// dataexposure.go already excludes this exact class; ported here
		// (2026-10-19) since secretscan.go only got the CSRF half fixed
		// earlier the same evening.
		{"nextPageToken", `const nextPageToken = "CtAEAAAAAC0zZDRRalZSU19MVDQwZmxqQ28xdw";`},
		{"continuationToken", `continuationToken: "eyJsYXN0S2V5IjoiaXRlbS0xMjM0In0="`},
		// A WebAuthn/FIDO2 credential ID is a public identifier by the
		// W3C spec itself -- the real secret (the private key) never
		// leaves the authenticator hardware. Same shape as the CSRF-
		// token false positive this session already fixed.
		{"WebAuthn credentialId", `const credentialId = "AVGrdmGYrWW4Hc0AU7XF7wYvPFcAR1Ks2RdcC5eF8g3Yz6j4N1tU2wQ5rT8xM0kP";`},
		// Found live (edutech.zone, 2026-11-05): the value is a JS/TS type
		// keyword a schema field declares as its type, flagged only because
		// the identifier contains "token".
		{"schema field type, number", `const promptTokens = "number"`},
		{"schema field type, string", `tokenKind: "string"`},
		// Found live (edutech.zone, 2026-11-05): the value just restates a
		// fragment of its own identifier's name -- a label constant, not a
		// secret. Generalizes the exact-echo self-referential case.
		{"value is a fragment of its own name", `const SCRIPT_TOKEN_PROP = "scriptToken"`},
		// Found live (arken.legal, 2026-11-12): a JS exception-name constant
		// assigned to a "password"-named field -- a letters-only multi-word
		// CamelCase code identifier, not a credential.
		{"exception-name code identifier", `password = "UserNotFoundException"`},
		{"PascalCase enum constant", `const defaultState = "PendingReviewRequired"`},
		// Found live (arken.legal, 2026-11-12, chargebee.js): an i18n/error
		// message key, flagged only because the identifier contains "token".
		{"dotted i18n/error key", `captchaGenerateTokenMaxRetryOver = "error.captchaGenerateTokenMaxRetryOver"`},
		{"namespaced message key", `const secret = "auth.login.failed"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := Scan(tc.snippet, "https://example.com/config.ts", "JS bundle", "")
			if hasTitleContaining(findings, "Possible hardcoded secret") {
				t.Errorf("%s: expected no generic-secret finding, got %+v", tc.name, findings)
			}
		})
	}
}

// TestScan_GenericSecretPattern_NoFalsePositiveOnMinifiedQuoteBoundaryMismatch
// locks in a real false positive found live (2026-10-01, a real target):
// "Possible hardcoded secret in JS bundle: password", evidence
// `password = ",n),n}}},gQ=["`. This is the EXACT byte span pulled from
// the real bundle, not a synthetic approximation: an ordinary log
// message ending in the word "password:" has its own closing quote
// mistaken for a secret value's opening quote, with the match running
// on to an unrelated later quote (the start of an unrelated array
// literal) as the closing one -- capturing a span of raw JS syntax, not
// an actual string literal's content.
func TestScan_GenericSecretPattern_NoFalsePositiveOnMinifiedQuoteBoundaryMismatch(t *testing.T) {
	content := `catch(n){throw console.error("Error changing password:",n),n}}},gQ=["image/jpeg","image/jpg","image/png"],l2`
	findings := Scan(content, "https://example.com/app.js", "JS bundle", "")
	if hasTitleContaining(findings, "Possible hardcoded secret") {
		t.Errorf("expected no generic-secret finding on a quote-boundary mismatch across unrelated code, got %+v", findings)
	}
}

func TestScan_OrdinaryContentProducesNoFindings(t *testing.T) {
	content := `function greet(name) { return "Hello, " + name + "!"; }`
	if findings := Scan(content, "https://example.com/app.js", "JS bundle", ""); len(findings) != 0 {
		t.Errorf("expected no findings for ordinary JS, got %+v", findings)
	}
}
