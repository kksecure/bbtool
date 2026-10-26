package webenum

import (
	"net/http"
	"regexp"
	"strings"

	"bbtool/internal/htmlform"
)

// csrfTokenNameRe matches hidden-input names commonly used to carry an
// anti-CSRF token across the major frameworks (Rails' authenticity_
// token, Django/Spring's csrf*, ASP.NET's __RequestVerificationToken,
// WordPress' _wpnonce, and generic csrf/xsrf/nonce names). The
// "^_token$" alternative is anchored to match ONLY the exact field name
// "_token" (Laravel's real, literal default CSRF field name) rather
// than a bare `_token\b` suffix, which used to match ANY hidden field
// ending in "_token" -- e.g. "cancel_token", "pagination_token",
// "next_token" -- none of which are anti-CSRF tokens, wrongly
// suppressing a genuine missing-CSRF finding for a form that happens to
// carry one of those unrelated fields.
//
// The "^(...)_token$" alternative is the same idea applied to a small,
// deliberately curated list of security/session-context WORDS prefixed
// onto "_token" -- "user_token"/"session_token" most commonly -- rather
// than a blanket "_token" suffix, for exactly the same reason: matching
// every "*_token"-named field would silently re-introduce the very
// false-negative bug the exact "_token" anchor above was already fixed
// for. Found live (2026-09-30, a real DVWA CSRF-High target): its own
// genuine, session-bound, server-validated anti-CSRF field is literally
// named "user_token" -- a real, widely-used naming convention (plenty
// of hand-rolled auth systems beyond this one target name their token
// after WHO/WHAT it's bound to, not the word "csrf" itself), and the
// pre-existing pattern list had no way to recognize it at all, wrongly
// reporting a fully token-protected form as having no CSRF protection
// whatsoever. "cancel_token"/"pagination_token"/"next_token" etc. stay
// correctly unmatched since none of their prefixes appear in this list.
var csrfTokenNameRe = regexp.MustCompile(`(?i)csrf|xsrf|authenticity_token|__requestverificationtoken|_?wpnonce|^_token$|^(user|session|form|security|sync|verification|verify|anti)_token$`)

// getFormStateChangeWordRe matches action-verb words that mark a GET
// form as a real state change rather than an ordinary read/search/
// filter/pagination request -- checked against the form's own resolved
// action path and every field's name, so it works whether the verb
// lives in the URL ("/change-password") or the field name
// ("txtNewPassword"). Not an exhaustive list (nothing here could be) --
// a deliberately common, low-false-positive-risk set of action verbs;
// an ordinary search box or filter form doesn't contain any of these.
var getFormStateChangeWordRe = regexp.MustCompile(`(?i)change|update|delete|remove|transfer|confirm|reset|deactivate|unsubscribe|cancel`)

// getFormLooksStateChanging reports whether a GET-method form is
// nonetheless a real state-changing action worth CSRF-checking. GET-
// based state changes are a well-known, common real vulnerability class
// -- DVWA's own "CSRF" lab (a password-change form submitted via plain
// GET) is the textbook example, precisely because a bare
// `<img src="...">` can exploit it with no JavaScript at all -- so
// blanket-skipping every GET form (this check's own previous behavior)
// missed this whole category entirely. Two independent signals, either
// sufficient: a real password-type field (changing account credentials
// is unambiguously a state change regardless of HTTP method -- checked
// first since it's the strongest, least-false-positive-prone signal),
// or the form's action/field names containing a common state-changing
// verb.
func getFormLooksStateChanging(form htmlform.Form) bool {
	if form.HasInputType("password") {
		return true
	}
	haystack := strings.ToLower(form.Action)
	for _, in := range form.Inputs {
		haystack += " " + strings.ToLower(in.Name)
	}
	return getFormStateChangeWordRe.MatchString(haystack)
}

// looksLikeNonCookieBearerAuth reports whether rawReq -- the captured
// raw HTTP request bbtool itself used to fetch this exact page --
// carries an Authorization: Bearer header but NO Cookie header at all.
// CSRF is fundamentally an ambient-credential attack: a forged cross-
// site request can only ride along on whatever the browser attaches
// automatically, without the attacker's page needing to know a secret
// value -- a session cookie is exactly that, but an Authorization
// header is NOT: a browser never attaches one on its own, so an
// attacker's cross-site form/fetch has nothing to inherit in the first
// place. A JWT-based SPA backend (a token read from localStorage and
// attached by the app's own JS to every request, with no session
// cookie involved in authentication at all) is the common real-world
// shape of this -- found during a 2026-10 generic-coverage pass: this
// package's checks only ever looked at a form's own markup, with no
// awareness that the page carrying that markup might have been reached
// with no ambient credential at all, making "missing CSRF token" a
// false positive regardless of whether one exists, since there is
// nothing for a forged request to automatically carry along.
//
// Deliberately conservative: ANY Cookie header at all (even one
// unrelated to auth) keeps the existing behavior unchanged -- this only
// suppresses the narrow, clearly-safe case of a Bearer header with
// ZERO cookies, never a guess from the Bearer header's mere presence
// alone (a target could easily use both a cookie session AND a
// separate Bearer-protected API, in which case the cookie-based path
// still needs checking).
func looksLikeNonCookieBearerAuth(rawReq string) bool {
	hasBearerAuth := false
	hasCookie := false
	for _, line := range strings.Split(rawReq, "\n") {
		line = strings.ToLower(strings.TrimRight(line, "\r"))
		switch {
		case strings.HasPrefix(line, "authorization:") && strings.Contains(line, "bearer"):
			hasBearerAuth = true
		case strings.HasPrefix(line, "cookie:"):
			hasCookie = true
		}
	}
	return hasBearerAuth && !hasCookie
}

// CSRFTokenPresentTitle is CheckCSRFTokenPresent's own finding's exact
// Title text -- internal/attackchain's own isCSRFTokenPresentFinding
// matches this exact string (hardcoded there, mirroring every other
// exact-Title-match helper already in that file -- see e.g.
// isWPConfigOrDBLeak/isSessionCompromiseAuthharden), so any wording
// change here must be mirrored there too.
const CSRFTokenPresentTitle = "CSRF-protected form present (token found)"

// CheckCSRFTokenPresent is CheckCSRFProtection's mirror image: for every
// state-changing form that DOES carry a recognized anti-CSRF token, it
// reports an Info-severity, Exploited:false finding -- never itself a
// vulnerability claim (a present, session-bound token is the CORRECT
// defense against a blind, cross-site attacker). This exists purely so
// bbtool's attack-chain synthesis (internal/attackchain's own "xss-csrf"
// rule) has a concrete finding to pair against a confirmed XSS on the
// SAME host.
//
// Deep research (PortSwigger's own CSRF documentation: "If the website
// is vulnerable to XSS, this can be used to bypass CSRF defenses, since
// an attacker can use script access to the DOM to extract a valid CSRF
// token from a response and place it in the malicious request") backs
// up a fact this project must never lose sight of: a token, however
// well implemented (session-bound, strictly compared server-side),
// NEVER protects against a same-origin XSS, because an attacker's
// script runs with the exact same DOM access as the page's own
// legitimate code and can simply read the live, valid token value
// directly. Confirmed live (2026-09-30) against a real, non-hypothetical
// target: DVWA's own "CSRF" challenge at its High security level uses a
// genuinely session-bound `user_token`, generated per request and
// checked server-side with a strict `!==` comparison (see checkToken()
// in DVWA's own dvwaPage.inc.php) -- properly implemented, by the book.
// A published technique (github.com/dev-angelist/Writeups-and-
// Walkthroughs, dvwa/csrf.md) nonetheless defeats it end to end using
// DVWA's OWN same-origin reflected-XSS lab: the injected script reads
// `document.getElementsByName("user_token")[0].value` directly out of
// the live DOM, then fires the password-change request with that real
// token attached -- completely bypassing a token this project's own
// missing-token heuristic (CheckCSRFProtection above) correctly finds
// nothing wrong with, since nothing about the token's OWN
// implementation is actually broken. The gap only exists once a
// SEPARATE, confirmed XSS is proven on the same host -- exactly what
// the attack-chain rule this finding feeds is for.
func CheckCSRFTokenPresent(pageURL, body, rawReq string) []Finding {
	if looksLikeNonCookieBearerAuth(rawReq) {
		// No ambient credential for a forged cross-site request to ride
		// on -- see looksLikeNonCookieBearerAuth's own doc comment. A
		// present-token note would misleadingly imply CSRF is a relevant
		// concern for this page at all.
		return nil
	}
	var out []Finding
	for _, form := range htmlform.Parse(body) {
		method := strings.ToUpper(strings.TrimSpace(form.Method))
		if method == "" {
			method = http.MethodGet
		}
		if method == http.MethodGet && !getFormLooksStateChanging(form) {
			continue
		}
		hasToken := false
		for _, in := range form.InputsOfType("hidden") {
			if csrfTokenNameRe.MatchString(in.Name) {
				hasToken = true
				break
			}
		}
		if !hasToken {
			continue
		}
		actionURL, err := form.ResolveAction(pageURL)
		if err != nil {
			actionURL = pageURL
		}
		out = append(out, Finding{
			Title:    CSRFTokenPresentTitle,
			Severity: SeverityInfo,
			Description: "This " + method + " form (action: " + actionURL + ") carries a hidden field shaped like an anti-CSRF token. This is " +
				"the correct defense against a blind, cross-site attacker -- but it does NOT protect against a same-origin XSS anywhere on this " +
				"host: an attacker's script has the same DOM access as the page's own legitimate code, so it can read the CURRENT, valid token " +
				"value directly and submit this form with it. Not itself a vulnerability -- becomes one only if this scan separately confirms " +
				"real script execution on this same host (see this project's own attack-chain synthesis for that combined finding).",
			Evidence: actionURL,
			URL:      pageURL, RawRequest: rawReq,
		})
	}
	return out
}

// CheckCSRFProtection flags a state-changing form with no
// hidden field shaped like an anti-CSRF token. This is a heuristic,
// not proof of an exploitable CSRF: a token could be supplied another
// way this static read can't see (a custom header set by JS, a double-
// submit cookie compared server-side), so results are reported at
// low severity as something to verify manually, never as a confirmed
// exploit -- no actual cross-origin submission is attempted here.
func CheckCSRFProtection(pageURL, body, rawReq string) []Finding {
	if looksLikeNonCookieBearerAuth(rawReq) {
		// No ambient credential for a forged cross-site request to ride
		// on -- see looksLikeNonCookieBearerAuth's own doc comment. This
		// page was reached via a Bearer token alone, so "missing CSRF
		// token" is a false positive here regardless of the form's own
		// markup: there is nothing for a forged request to inherit.
		return nil
	}
	var out []Finding
	for _, form := range htmlform.Parse(body) {
		method := strings.ToUpper(strings.TrimSpace(form.Method))
		if method == "" {
			method = http.MethodGet // HTML spec default when the attribute is omitted
		}
		if method == http.MethodGet && !getFormLooksStateChanging(form) {
			continue // an ordinary GET (search/filter/pagination/...) isn't a CSRF target
		}
		hasToken := false
		for _, in := range form.InputsOfType("hidden") {
			if csrfTokenNameRe.MatchString(in.Name) {
				hasToken = true
				break
			}
		}
		if hasToken {
			continue
		}
		actionURL, err := form.ResolveAction(pageURL)
		if err != nil {
			actionURL = pageURL
		}
		out = append(out, Finding{
			Title:    "Form submits state changes with no visible anti-CSRF token",
			Severity: SeverityLow,
			Description: "This " + method + " form (action: " + actionURL + ") has no hidden field shaped like an anti-CSRF token " +
				"(csrf/xsrf/authenticity_token/__RequestVerificationToken/_token). A token could still be supplied another way " +
				"this check can't see from static HTML alone (a custom JS-set header, a double-submit cookie) -- verify manually " +
				"before treating this as a confirmed CSRF exploit.",
			Evidence: actionURL,
			URL:      pageURL, RawRequest: rawReq,
		})
	}
	return out
}

// HasTokenProtectedForm reports whether body contains at least one
// state-changing form with a hidden field shaped like a CSRF token --
// exactly the forms CheckCSRFProtection considers protected and skips.
// Callers use this to decide whether the extra, independent-fetch
// comparison CheckCSRFTokenNotSessionBound needs is worth the cost for
// a given page.
func HasTokenProtectedForm(body string) bool {
	for _, form := range htmlform.Parse(body) {
		method := strings.ToUpper(strings.TrimSpace(form.Method))
		if method == "" {
			method = http.MethodGet
		}
		if method == http.MethodGet && !getFormLooksStateChanging(form) {
			continue
		}
		for _, in := range form.InputsOfType("hidden") {
			if csrfTokenNameRe.MatchString(in.Name) {
				return true
			}
		}
	}
	return false
}

// csrfTokenValues returns, for each non-GET form in body keyed by its
// resolved action URL, the value of its first non-empty CSRF-token-
// shaped hidden field.
func csrfTokenValues(pageURL, body string) map[string]string {
	out := map[string]string{}
	for _, form := range htmlform.Parse(body) {
		method := strings.ToUpper(strings.TrimSpace(form.Method))
		if method == "" {
			method = http.MethodGet
		}
		if method == http.MethodGet && !getFormLooksStateChanging(form) {
			continue
		}
		for _, in := range form.InputsOfType("hidden") {
			if csrfTokenNameRe.MatchString(in.Name) && in.Value != "" {
				actionURL, err := form.ResolveAction(pageURL)
				if err != nil {
					actionURL = pageURL
				}
				out[actionURL] = in.Value
				break
			}
		}
	}
	return out
}

// CheckCSRFTokenNotSessionBound compares a state-changing form's CSRF
// token value across two independent, cookie-less fetches of the same
// page (bodyA/bodyB), simulating two unrelated anonymous visitors. A
// correctly session-bound token MUST differ between two independent
// visitors -- even a framework that legitimately keeps a token stable
// across page loads *within* one session has to hand out a different
// value to a different session. So an identical value here is a
// concrete signal the token isn't tied to anything session-specific,
// not a guess the way a missing-token check is.
//
// This still doesn't prove the server fails to validate the token --
// that requires actually submitting a forged request, which this
// package deliberately never does (see bbtool's opt-in active-test
// tooling for that). Reported at medium severity as something to
// confirm manually: report #994504 (Shopify, HackerOne) is a real
// example of a token that WAS present and validated-looking in the
// HTML while the server never actually checked it.
func CheckCSRFTokenNotSessionBound(pageURL, bodyA, bodyB, rawReqA string) []Finding {
	tokensA := csrfTokenValues(pageURL, bodyA)
	tokensB := csrfTokenValues(pageURL, bodyB)

	var out []Finding
	for actionURL, tokenA := range tokensA {
		tokenB, ok := tokensB[actionURL]
		if !ok || tokenB != tokenA {
			continue
		}
		out = append(out, Finding{
			Title:    "CSRF token identical across independent anonymous visits",
			Severity: SeverityMedium,
			Description: "This state-changing form (action: " + actionURL + ") carries a CSRF-token-shaped hidden field, " +
				"but the exact same token value was returned to two completely independent, cookie-less requests for " +
				"this page -- meaning it is not tied to any session-specific secret. A correctly implemented per-session " +
				"CSRF token must differ between two unrelated visitors even if it stays stable across page loads within " +
				"one session.\n\nThis does not by itself prove the server fails to validate the token (that requires " +
				"actually submitting a forged request) -- but a token that isn't session-bound can't meaningfully " +
				"protect against CSRF even where validation logic exists. See HackerOne report #994504 (Shopify): a CSRF " +
				"token was present and looked normal in the HTML, but the server never actually validated it, allowing " +
				"a forged cross-site request to change a victim's account data. Verify manually by submitting this " +
				"form cross-origin with the token altered.",
			Evidence: "Token value observed on two independent fetches: " + tokenA,
			URL:      pageURL, RawRequest: rawReqA,
		})
	}
	return out
}
