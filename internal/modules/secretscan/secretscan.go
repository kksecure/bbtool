// Package secretscan looks for hardcoded credentials/tokens in a page
// or JS bundle's body -- "general secret-scanning in JS/pages", not
// just the AWS-key check cloudstorage.CheckAWSKeyLeakage already does.
//
// The genuinely-secret, never-legitimately-public vendor token shapes
// (Stripe/GitHub/SendGrid/npm/Slack webhook, AWS, private keys, .env-
// style assignments, ...) are NOT reimplemented here -- they live in
// httpcheck.ClassifySensitiveContent, the same trusted, widely-reused
// classifier gitsecrets/dorking/fuzz/sensitivefiles/wpscan already
// depend on, so this package inherits every improvement made there for
// free and never drifts into a second, slightly-different pattern set.
// A match from that classifier is always reported here as a confirmed,
// Exploited:true finding -- see its own doc comment for why every check
// in that list is trustworthy on shape alone.
//
// What IS specific to this package are two shapes that are deliberately
// EXCLUDED from the shared classifier because they are sometimes
// legitimately public, so treating them as a confirmed exploit the same
// way would be a real false positive:
//   - A Google API key (Maps/Firebase/etc.) is routinely embedded in
//     public-facing JS by design -- Google's own model is that these are
//     restricted by HTTP referrer/API allowlist in the Cloud Console,
//     not kept secret. Finding one proves nothing about whether it's
//     actually restricted; reported as a lower-confidence Medium,
//     Exploited:false, asking for manual verification of its
//     restrictions -- never a confirmed leak.
//   - A hardcoded JWT in source (not one generated at runtime) is
//     sometimes a real long-lived credential, but is just as often a
//     public/anonymous auth token, a code example, or test fixture data
//     -- reported as Info, Exploited:false, for manual review of its
//     claims/expiry, never a confirmed exploit.
package secretscan

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"bbtool/internal/httpcheck"
)

const (
	SeverityInfo   = "info"
	SeverityMedium = "medium"
	SeverityHigh   = "high"
)

// Finding is one secret/token observation from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// googleAPIKeyRe matches Google's own fixed key format (AIza + 35 more
// base64url-ish characters, 39 total) -- see the package doc comment
// for why this is handled separately from httpcheck's always-confirmed
// classifier rather than added to it.
var googleAPIKeyRe = regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)

// jwtRe matches the generic three-segment JWT shape (header.payload.
// signature, each base64url) -- validated further in isLikelyJWT below
// before being trusted, since three dot-separated base64url-ish chunks
// alone isn't rare enough on its own.
var jwtRe = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)

// secretNameHintRe matches an identifier CONTAINING (not equal to) a
// secret-suggesting word -- SECRET, TOKEN, APIKEY/API_KEY, PASSWORD,
// CREDENTIAL, PRIVATE_KEY, ACCESS_KEY, CLIENT_SECRET, AUTH_KEY,
// SIGNING_KEY, ENCRYPTION_KEY -- unlike httpcheck.ClassifySensitiveContent's
// own ".env-style assignment" check (an EXACT, fixed enum of common
// names: API_KEY, API_SECRET, SECRET_KEY, ...), this is a substring/
// word-composition match, so a real-world naming VARIANT that fixed
// list was never going to enumerate (API_SECRET_KEY, PAYMENT_API_TOKEN,
// STRIPE_CLIENT_SECRET, dbPassword, ...) is still caught. Found live
// (2026-10-01, a real target): its own config.ts source (recovered via
// an exposed sourcemap -- see sourcemap.OriginalSources' own doc
// comment) declares `API_SECRET_KEY = "d1e8f3a9b7c6";` -- not on
// httpcheck's own fixed-name list (which has API_KEY and API_SECRET as
// separate, different literal strings, neither of which matches
// "API_SECRET_KEY" character-for-character), silently missed entirely
// until this broader, word-based match existed.
var secretNameHintRe = regexp.MustCompile(`(?i)secret|token|api[_-]?key|password|passwd|credential|private[_-]?key|access[_-]?key|client[_-]?secret|auth[_-]?key|signing[_-]?key|encryption[_-]?key`)

// csrfTokenNameRe matches an identifier that's specifically a CSRF
// (or its common alias XSRF) token -- "token" alone is already in
// secretNameHintRe above, so WITHOUT this exclusion this check flags
// literally every CSRF-protected app's own anti-CSRF token as a
// "possible hardcoded secret". Found live (rain.xyz, 2026-10-19):
// "Possible hardcoded secret in page: csrfToken" at
// https://api.rain.xyz/me/csrfToken -- a dedicated "give the logged-in
// user their own CSRF token" endpoint, doing exactly its intended job.
// A CSRF token is structurally different from every other name this
// file's own secretNameHintRe lists (API key, password, session/auth
// token, ...): the synchronizer-token/double-submit-cookie pattern it
// implements REQUIRES the server hand it to the authenticated client
// in cleartext so that client's own JS can echo it back on the next
// state-changing request -- unlike a real secret, there is no
// legitimate "server leaked something it shouldn't have" interpretation
// of a CSRF token appearing in an authenticated response body at all,
// so this isn't even the honest Exploited:false/"verify manually" class
// the rest of this check reports -- it's never a finding.
var csrfTokenNameRe = regexp.MustCompile(`(?i)\b(?:csrf|xsrf)[_-]?token\b|\btoken[_-]?(?:csrf|xsrf)\b`)

// paginationTokenNameRe mirrors dataexposure.go's own identical
// exclusion (classifyField, dataexposure.go) for the same reason:
// a pagination cursor (nextPageToken, continuationToken,
// pageToken, ...) is not an auth credential even though its name
// contains "token" -- only the CSRF half of this project's two known
// "token"-named-but-not-secret classes got ported into THIS file when
// csrfTokenNameRe was added; this is the other half.
var paginationTokenNameRe = regexp.MustCompile(`(?i)page|cursor|continuation|next`)

// credentialIDNameRe matches a WebAuthn/FIDO2 credential ID field --
// "credential" alone is already in secretNameHintRe above, but a
// credentialId/credentialID is, by the W3C WebAuthn spec itself, a
// PUBLIC, non-secret identifier for which credential to use during
// authentication: the actual secret (the private key) never leaves the
// authenticator hardware and is never transmitted to the server or
// client JS at all, so a credential ID appearing in a page/response --
// however opaque/random-looking its base64url encoding is -- is never
// a leaked secret the way an actual password/API-key/session-token
// value is. Same structural shape as the CSRF-token exclusion above
// (name-hints-secret, value-is-public-by-design).
var credentialIDNameRe = regexp.MustCompile(`(?i)\bcredential[_-]?id\b`)

// secretAssignmentRe matches a JS/TS variable declaration OR a plain
// object-literal/config key assigned a quoted string value -- covers
// every common real shape: `const API_SECRET_KEY = "...";`,
// `export const apiSecretKey = "...";`, a bare `apiSecretKey: "...",`
// inside a config object literal, and a .env-style `API_SECRET_KEY=...`
// line (redundant with httpcheck's own narrower check for the handful
// of names THAT one already lists, but this also catches any name
// secretNameHintRe matches that ISN'T on that fixed list, in a real
// .env file too). The identifier itself is captured in group 1, the
// value in group 2.
var secretAssignmentRe = regexp.MustCompile(`(?im)(?:^|[\s;,{])(?:export\s+)?(?:const|let|var)?\s*['"]?([A-Za-z_$][A-Za-z0-9_$]*)['"]?\s*[:=]\s*['"]([^'"]{6,200})['"]`)

// looksLikeRandomSecretValue reports whether value is plausibly a real
// secret (not a placeholder, an obvious non-secret sentence, or a UI
// label) -- deliberately conservative to keep this broader, word-based
// match's own false-positive rate low: real secrets are near-universally
// unspaced, alphanumeric(+a few symbol classes) opaque tokens, never
// containing whitespace the way ordinary prose/UI copy does, and never
// matching a well-known placeholder convention.
// include/same-origin/omit are the Fetch API's own closed enum for
// RequestInit.credentials -- every legitimate value that identifier can
// ever hold, found live (2026-10-02, slice.bank.in) matching as a
// "possible hardcoded secret" purely because "credentials" is one of
// secretNameHintRe's hint words, regardless of what's actually assigned.
var secretPlaceholderRe = regexp.MustCompile(`(?i)^(?:null|none|nil|undefined|false|true|changeme|change[-_\w]*|your[-_\w]*|xxx+|todo|redacted|n/a|na|example|replace[-_\w]*|test|placeholder|insert[-_\w]*|enter[-_\w]*|my[-_\w]*|abc123|foobar|foo|bar|include|same-origin|omit|\$\{[^}]*\}|process\.env\.\w+|import\.meta\.env\.\w+)$`)

// cssSelectorValueRe matches a CSS-selector- or data-attribute-shaped
// string (".foo-bar", "#modal", "[data-x]") -- found live (2026-10-02,
// slice.bank.in, via Bootstrap's own bundled source): Bootstrap ships
// `const DATA_API_KEY = '.data-api'` in literally every one of its
// official builds, an internal event-namespacing constant whose NAME
// happens to contain "KEY" and whose VALUE happens to look like an
// opaque token (no whitespace, no JS punctuation) despite being neither
// secret nor even really a token -- this false-positives on every site
// bundling stock Bootstrap JS, not just this one target.
var cssSelectorValueRe = regexp.MustCompile(`^[.#\[][A-Za-z0-9_.#\[\]="'-]*$`)

// looksSelfReferential reports whether value is just name's own
// identifier echoed back (case/separator-insensitively) -- found live
// (2026-10-02, slice.bank.in): an `accesskey` field whose value was the
// literal string "accessKey", a self-referential label/key-name
// reference (e.g. a lookup-table entry naming itself), never a real
// secret a real secret would never simply restate its own variable
// name.
func looksSelfReferential(name, value string) bool {
	normalize := func(s string) string {
		s = strings.ToLower(s)
		return strings.NewReplacer("_", "", "-", "", "$", "").Replace(s)
	}
	return normalize(name) == normalize(value)
}

// secretValueShapeRe is the real fix for a false-positive class found
// live (2026-10-01, a real target): "Possible hardcoded secret in JS
// bundle: password", evidence `password = ",n),n}}},gQ=["`. Root cause,
// confirmed by fetching the real bundle and finding the exact byte
// span: secretAssignmentRe has no awareness of actual JS string-literal
// boundaries, so it treats ANY quote character as a delimiter. The real
// source was `console.error("Error changing password:",n),n}}},gQ=[` --
// an ordinary log message ending in the word "password:", whose own
// CLOSING quote got mistaken for the opening quote of a "secret value",
// with the match then running on to the next unrelated quote character
// (the start of an unrelated `gQ=["image/jpeg",...]` array) as the
// closing quote -- grabbing a span of raw JS syntax, not a string
// literal's actual content, as the captured "value".
//
// This is a structural gap in any non-tokenizing regex scanning dense,
// minified JS (quotes are extremely frequent there), so the fix is
// general rather than excluding this one phrase: a REAL secret value
// (API key, token, password, credential) is near-universally restricted
// to letters, digits, and a small, well-known set of token-safe symbols
// (- _ . + / = : for base64/hex/JWT/URL-with-port shapes) and NEVER
// contains JS syntax punctuation (){}[],;"'<> -- which is exactly what
// a span of raw code accidentally captured across a quote-boundary
// mismatch will almost always contain. A real secret can legitimately
// hold a wide range of symbol characters (a human-chosen hardcoded
// password like "Tr0ub4dor&3xyz789" is exactly as real a finding as a
// hex/base64 token), so this is deliberately a BLOCKLIST of JS
// structural punctuation -- the characters that end/nest/separate a
// statement and so are near-guaranteed to appear in any span of raw
// code accidentally captured this way -- rather than an allowlist that
// would also reject real, legitimately-punctuated secret values.
var secretCodeSyntaxRe = regexp.MustCompile(`[(){}\[\];,<>]`)

// jsTypeOrSchemaWordRe matches a value that is EXACTLY a JavaScript/
// TypeScript type keyword or a primitive/schema type name -- the kind of
// string literal that appears constantly as a plain field-TYPE descriptor
// in validation/schema/prop code (`promptTokens: "number"`,
// `kind: "string"`, `format: "date-time"`), never a credential. Found
// live (edutech.zone, 2026-11-05): `promptTokens = "number"` flagged as a
// "possible hardcoded secret" purely because the identifier contains
// "token" -- the value "number" is obviously a type label, not a secret.
// Deliberately a closed, well-known enum (not the credential-ish hint
// words), so it can never mask a real token/key/password value.
var jsTypeOrSchemaWordRe = regexp.MustCompile(`(?i)^(?:number|string|boolean|bool|object|function|symbol|bigint|undefined|void|any|unknown|never|array|date|datetime|date-time|timestamp|integer|int|long|float|double|decimal|json|text|email|url|uri|uuid|enum|map|set|list|null|true|false)$`)

// isNameFragment reports whether value, normalized, is a substring of
// name, normalized -- i.e. the value is just a piece of its own
// identifier's name (e.g. `SCRIPT_TOKEN_PROP = "scriptToken"`), a self-
// referential label/key-name reference, never a random secret. Found
// live (edutech.zone, 2026-11-05). This generalizes looksSelfReferential
// (which only catches an EXACT echo) to the common "value restates part
// of its own name" shape. Only the value-in-name direction is checked
// (never name-in-value), so a real secret that legitimately BEGINS with a
// hint word -- e.g. a `sessionToken` holding "token_live_ab12..." -- is
// still reported; a random secret can never itself be a substring of its
// own (short) variable name.
func isNameFragment(name, value string) bool {
	norm := func(s string) string {
		return strings.NewReplacer("_", "", "-", "", "$", "").Replace(strings.ToLower(s))
	}
	nv := norm(value)
	if len(nv) < 4 {
		return false
	}
	return strings.Contains(norm(name), nv)
}

func looksLikeRandomSecretValue(name, value string) bool {
	v := strings.TrimSpace(value)
	if v == "" || strings.ContainsAny(v, " \t\n") {
		return false // real secrets are never whitespace-separated prose
	}
	if secretPlaceholderRe.MatchString(v) {
		return false
	}
	if secretCodeSyntaxRe.MatchString(v) {
		return false // JS structural punctuation -- not a real string literal's content
	}
	if cssSelectorValueRe.MatchString(v) {
		return false // a CSS selector/data-attribute constant, not a token
	}
	if looksSelfReferential(name, v) {
		return false // the value is just the identifier's own name echoed back
	}
	if jsTypeOrSchemaWordRe.MatchString(v) {
		return false // a JS/TS type keyword or schema field-type name (e.g. "number"), not a credential
	}
	if isNameFragment(name, v) {
		return false // the value is just a fragment of its own identifier's name -- a label, not a secret
	}
	if !isLikelyJWT(v) && dottedKeyPathRe.MatchString(v) {
		return false // an i18n/message key or namespaced constant (e.g. "error.captchaGenerateTokenMaxRetryOver"), not a credential
	}
	if codeIdentifierValueRe.MatchString(v) {
		return false // a letters-only multi-word CamelCase code identifier (e.g. "UserNotFoundException"), not a credential
	}
	return true
}

// dottedKeyPathRe matches a dotted identifier path: an i18n/message key,
// an error/constant code, or a namespaced config key (e.g.
// "error.captchaGenerateTokenMaxRetryOver", "auth.login.failed"). These
// are message/constant references the app looks a string up by, never a
// credential. Guarded by !isLikelyJWT at the call site so a real
// three-segment JWT (which this pattern would also match) is never
// suppressed here. Found live (arken.legal, 2026-11-12): a chargebee.js
// constant captchaGenerateTokenMaxRetryOver = "error.captchaGenerate..."
// flagged as a "possible hardcoded secret".
var dottedKeyPathRe = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$-]*(?:\.[A-Za-z_$][A-Za-z0-9_$-]*)+$`)

// codeIdentifierValueRe matches a letters-only, multi-word CamelCase/
// PascalCase code identifier -- a value with no digit and no symbol that
// contains at least one lowercase->uppercase "hump" (e.g.
// "UserNotFoundException", "MaxRetryOver"). That shape is a concatenated-
// word code identifier (an exception/enum/class/constant name), never a
// real credential: a hardcoded API key, token, or password carries entropy
// (digits, symbols, or an opaque blob), and a single word (no hump, like
// "Password") is left alone so a weak-but-real one still surfaces. Found
// live (arken.legal, 2026-11-12): password = "UserNotFoundException" (a JS
// exception-name constant) flagged as a secret.
var codeIdentifierValueRe = regexp.MustCompile(`^[A-Za-z]*[a-z][A-Z][A-Za-z]*$`)

// isLikelyJWT decodes candidate's header segment and requires it to be
// real JSON containing an "alg" field -- a JWT's own mandatory header
// claim -- so an incidental three-dot-separated string that merely
// happens to look base64url-ish (a hash, a minified-JS chunk) isn't
// mistaken for a real token.
func isLikelyJWT(candidate string) bool {
	parts := strings.SplitN(candidate, ".", 3)
	if len(parts) != 3 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var header map[string]any
	if err := json.Unmarshal(decoded, &header); err != nil {
		return false
	}
	_, ok := header["alg"]
	return ok
}

func truncate(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

// Scan inspects content (a page or JS bundle body already fetched by
// the caller) for hardcoded secrets, returning at most one finding per
// category (a confirmed shared-classifier secret, a Google API key, a
// hardcoded JWT) -- the same "report the first real match, don't flood
// with every occurrence" convention httpcheck.ClassifySensitiveContent
// itself uses. sourceLabel is a short human-readable description of
// what content is (e.g. "JS bundle" or "page"), used only in the
// finding's title/description text.
func Scan(content, sourceURL, sourceLabel, rawReq string) []Finding {
	var out []Finding

	if m, ok := httpcheck.ClassifySensitiveContent(content); ok {
		if m.Unconfirmed {
			// See SensitiveContentMatch.Unconfirmed's own doc comment --
			// an ID-only fragment, not a confirmed exploit.
			out = append(out, Finding{
				Title:       "Possible credential fragment in " + sourceLabel + ": " + m.Kind,
				Severity:    SeverityMedium,
				Description: fmt.Sprintf("A %s was found in the %s at %s -- an ID alone, with no paired secret and no way to live-verify it, so this is NOT a confirmed exploit; manual review needed to tell a real leak from a coincidental/decoy match.", m.Kind, sourceLabel, sourceURL),
				Evidence:    m.Snippet,
				URL:         sourceURL,
				Exploited:   false,
				RawRequest:  rawReq,
			})
		} else {
			out = append(out, Finding{
				Title:       "Secret exposed in " + sourceLabel + ": " + m.Kind,
				Severity:    SeverityHigh,
				Description: fmt.Sprintf("A confirmed %s was found hardcoded in the %s at %s -- real credential-shaped content, not a keyword guess.", m.Kind, sourceLabel, sourceURL),
				Evidence:    m.Snippet,
				URL:         sourceURL,
				Exploited:   true,
				RawRequest:  rawReq,
			})
		}
	}

	if loc := googleAPIKeyRe.FindString(content); loc != "" {
		out = append(out, Finding{
			Title:       "Google API key found in " + sourceLabel,
			Severity:    SeverityMedium,
			Description: fmt.Sprintf("A Google API key was found hardcoded in the %s at %s. This is often intentional (e.g. a Maps JavaScript API key, meant to be client-visible) and NOT automatically a vulnerability -- but it must be restricted by HTTP referrer and/or API allowlist in the Google Cloud Console. Verify the key's restrictions manually (e.g. by calling an unrelated Google API with it from an unrelated origin); an unrestricted key can be abused for billing/quota theft or to call APIs the site never intended to expose.", sourceLabel, sourceURL),
			Evidence:    truncate(loc),
			URL:         sourceURL,
			Exploited:   false,
			RawRequest:  rawReq,
		})
	}

	if loc := jwtRe.FindString(content); loc != "" && isLikelyJWT(loc) {
		out = append(out, Finding{
			Title:       "Hardcoded JWT found in " + sourceLabel,
			Severity:    SeverityInfo,
			Description: fmt.Sprintf("A JWT (JSON Web Token) was found hardcoded in the %s at %s, rather than generated at request/login time. This may be a long-lived credential worth reviewing manually (decode it and check its claims/expiry/audience) -- but is just as often an intentionally-public anonymous/test token, so this is not reported as a confirmed exploit on its own.", sourceLabel, sourceURL),
			Evidence:    truncate(loc),
			URL:         sourceURL,
			Exploited:   false,
			RawRequest:  rawReq,
		})
	}

	// General, word-based hardcoded-secret-variable detection -- see
	// secretNameHintRe's own doc comment for why this exists alongside
	// httpcheck's fixed-name-enum check: a real naming VARIANT that
	// enum never listed (API_SECRET_KEY, found live) still gets caught
	// here. Reported at the same honest, lower confidence as the Google
	// API key / JWT checks above (Exploited:false) -- matching an
	// identifier by SUBSTRING is inherently a heuristic, not a vendor-
	// enforced format, so an occasional false match (a UI label like
	// "resetPasswordButtonText") is possible; worth a human glance, never
	// claimed as a confirmed exploit on shape alone the way the narrower,
	// exact-name .env-style check is.
	for _, m := range secretAssignmentRe.FindAllStringSubmatch(content, -1) {
		name, value := m[1], m[2]
		if !secretNameHintRe.MatchString(name) || !looksLikeRandomSecretValue(name, value) {
			continue
		}
		if csrfTokenNameRe.MatchString(name) {
			continue // a CSRF token is MEANT to be handed to the authenticated client -- see csrfTokenNameRe's own doc comment
		}
		if strings.Contains(strings.ToLower(name), "token") && paginationTokenNameRe.MatchString(name) {
			continue // a pagination cursor (nextPageToken, continuationToken, ...) is not an auth credential -- see paginationTokenNameRe's own doc comment
		}
		if credentialIDNameRe.MatchString(name) {
			continue // a WebAuthn credential ID is a public identifier by spec, never a secret -- see credentialIDNameRe's own doc comment
		}
		out = append(out, Finding{
			Title:       "Possible hardcoded secret in " + sourceLabel + ": " + name,
			Severity:    SeverityMedium,
			Description: fmt.Sprintf("A variable/property named %q (its name suggests a secret/credential) was found assigned a hardcoded, non-placeholder-looking string value in the %s at %s. Not reported as a confirmed exploit on name-matching alone -- verify manually that this is a real, live credential (not a test fixture, a UI string, or a public/anonymous value) before treating it as one.", name, sourceLabel, sourceURL),
			Evidence:    truncate(name + " = \"" + value + "\""),
			URL:         sourceURL,
			Exploited:   false,
			RawRequest:  rawReq,
		})
		break
	}

	return out
}
