// This file covers ACTIVE analysis of a PRESENT Content-Security-Policy
// header for specific, well-documented exploitable gaps -- a
// fundamentally different check from analyzeHeaders' own "is a CSP
// header present at all" (headers.go), which never parses a present
// policy's own directives at all. PortSwigger Web Security Academy's
// own "Reflected XSS protected by CSP, with CSP bypass" lab is the
// motivating case: a site that DOES send a CSP header, believing it's
// protected, while that policy has a real, well-known gap.
//
// Deliberately narrow to gaps this project can verify with total
// certainty straight from the header TEXT alone, per the CSP spec --
// never a guess, never a "this domain looks JSONP-capable" heuristic
// that could misfire against a real target this project has never
// actually tested. Every finding here is a PRECONDITION worth manual
// follow-up (the same "flag it, don't fake it" restraint this
// project's GraphQL/OAuth checks already hold themselves to), not a
// claim that a full bypass was demonstrated.
package webenum

import (
	"regexp"
	"strings"
)

// cspDirectives parses a raw Content-Security-Policy header value into
// a directive-name -> source-list map, lowercased. A header can
// legally repeat a directive name (only the FIRST occurrence is
// actually enforced by a real browser per the CSP spec) -- this keeps
// only the first, matching real browser behavior, so a check never
// wrongly reads a LATER, non-enforced repeat as the effective policy.
func cspDirectives(header string) map[string][]string {
	out := map[string][]string{}
	for _, part := range strings.Split(header, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		fields := strings.Fields(part)
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		if _, exists := out[name]; exists {
			continue // only the first occurrence of a repeated directive is enforced
		}
		out[name] = fields[1:]
	}
	return out
}

// cspEffectiveScriptSrc returns the source list that actually governs
// script execution: script-src if present, else default-src (its real
// fallback per the CSP spec), else nil (no script-related directive at
// all -- CheckCSPBypass's own caller already only reaches here when a
// CSP header exists, so nil here specifically means the policy governs
// some OTHER thing -- e.g. only report-uri -- without ever restricting
// scripts at all, which is its own, separate, even more permissive gap
// than any of the ones checked below, and is intentionally left for a
// human to notice from the raw header this finding's own evidence
// already includes).
func cspEffectiveScriptSrc(directives map[string][]string) ([]string, bool) {
	if v, ok := directives["script-src"]; ok {
		return v, true
	}
	if v, ok := directives["default-src"]; ok {
		return v, true
	}
	return nil, false
}

func cspSourceListContains(sources []string, needle string) bool {
	for _, s := range sources {
		if strings.EqualFold(strings.Trim(s, `'`), strings.Trim(needle, `'`)) {
			return true
		}
	}
	return false
}

// cspNonceOrHashRe matches a nonce-source or hash-source token (with its
// surrounding quotes already trimmed) -- 'nonce-abc123', 'sha256-...',
// 'sha384-...', 'sha512-...'.
var cspNonceOrHashRe = regexp.MustCompile(`(?i)^(nonce|sha256|sha384|sha512)-`)

// cspSourceListHasNonceOrHash reports whether sources contains a
// nonce-source or hash-source token. Per the real CSP2/CSP3 spec's own
// documented backward-compatibility rule, a browser that understands
// nonces/hashes IGNORES 'unsafe-inline' entirely when the same source
// list also contains one -- 'unsafe-inline' there is purely a fallback
// for ancient browsers that predate nonces, not a real bypass in any
// modern browser. Found this session: flagging 'unsafe-inline' without
// this check produces a false "provides NO protection at all" claim
// against `script-src 'nonce-abc123' 'unsafe-inline'`, a standard,
// secure, spec-documented pattern -- the exact false positive this
// project's own "no false positives by design" rule exists to prevent.
func cspSourceListHasNonceOrHash(sources []string) bool {
	for _, s := range sources {
		if cspNonceOrHashRe.MatchString(strings.Trim(s, `'`)) {
			return true
		}
	}
	return false
}

// cspHeadersAllowUnsafeInlineScripts reports whether inline script
// execution is actually unrestricted once EVERY present
// Content-Security-Policy header is considered together. Per the CSP
// spec's multi-header semantics, a browser enforces each header
// independently and ANDs the results (a resource must be permitted by
// EVERY policy present, not just one) -- so if even one header's own
// effective script directive blocks inline scripts (no 'unsafe-inline',
// or 'unsafe-inline' offset by a nonce/hash in that same header), that
// header alone blocks inline execution regardless of what any other
// header allows. Only reports "unrestricted" when every header that
// actually governs scripts permits inline execution unconditionally --
// and, matching cspEffectiveScriptSrc's own documented behavior for a
// single header, a header with no script-src/default-src at all is
// left out of the verdict entirely (that's a separate, even more
// permissive gap this check intentionally leaves for a human to notice
// from the raw header).
func cspHeadersAllowUnsafeInlineScripts(allDirectives []map[string][]string) bool {
	sawGoverningHeader := false
	for _, directives := range allDirectives {
		scriptSrc, has := cspEffectiveScriptSrc(directives)
		if !has {
			continue
		}
		sawGoverningHeader = true
		if !cspSourceListContains(scriptSrc, "'unsafe-inline'") || cspSourceListHasNonceOrHash(scriptSrc) {
			return false
		}
	}
	return sawGoverningHeader
}

// cspHeadersHaveBaseURI reports whether ANY present Content-Security-
// Policy header restricts base-uri -- under the same AND semantics as
// above, a base-uri restriction in even one header is enough for a real
// browser to enforce it against every <base> tag, regardless of whether
// any other header present also restricts it.
func cspHeadersHaveBaseURI(allDirectives []map[string][]string) bool {
	for _, directives := range allDirectives {
		if _, ok := directives["base-uri"]; ok {
			return true
		}
	}
	return false
}

// CheckCSPBypass parses every REAL, present Content-Security-Policy
// header value on one response and reports any of a small, deliberately
// conservative set of gaps this project can verify with total certainty
// from the header text alone -- see this file's own doc comment for why
// nothing here is a guess. cspHeaders holds every occurrence of the
// header (a response can legally carry more than one -- e.g. an origin
// app's own CSP plus a CDN/WAF-injected one -- each independently
// enforced by a real browser, never "only the first one counts").
func CheckCSPBypass(cspHeaders []string, pageURL, rawReq string) []Finding {
	var present []string
	for _, h := range cspHeaders {
		if strings.TrimSpace(h) != "" {
			present = append(present, h)
		}
	}
	if len(present) == 0 {
		return nil
	}

	allDirectives := make([]map[string][]string, len(present))
	for i, h := range present {
		allDirectives[i] = cspDirectives(h)
	}
	evidence := "Content-Security-Policy: " + strings.Join(present, "\nContent-Security-Policy: ")

	var out []Finding

	// 'unsafe-inline' in the directive that actually governs scripts
	// means this CSP provides NO protection against inline-script-based
	// XSS at all -- the single most common real-world CSP
	// misconfiguration (a policy added for an unrelated reason, e.g.
	// disabling mixed content or restricting frame embedding, that
	// still carries 'unsafe-inline' from a copy-pasted template or an
	// unremoved legacy allowance) -- UNLESS a nonce/hash source is also
	// present (see cspSourceListHasNonceOrHash) or another present
	// header blocks inline scripts outright (see
	// cspHeadersAllowUnsafeInlineScripts), either of which makes this a
	// standard, secure pattern rather than a real gap.
	if cspHeadersAllowUnsafeInlineScripts(allDirectives) {
		out = append(out, Finding{
			Title:    "Content-Security-Policy allows 'unsafe-inline' scripts",
			Severity: SeverityMedium,
			Description: "This page's Content-Security-Policy includes 'unsafe-inline' in the directive governing " +
				"scripts (script-src, or default-src as its fallback), with no nonce-source/hash-source present to " +
				"neutralize it and no other Content-Security-Policy header present that blocks inline scripts outright. " +
				"A CSP in this shape provides NO protection at all against inline-script-based XSS -- any confirmed or " +
				"suspected reflected/stored XSS on this host should be treated as if no CSP existed, since the policy " +
				"does not block the standard <script>...</script>/on*= attack forms this project's own reflectedxss/" +
				"storedxss checks already test for.",
			Evidence:   evidence,
			URL:        pageURL,
			RawRequest: rawReq,
		})
	}

	// base-uri is one of the CSP directives that does NOT fall back to
	// default-src per the CSP specification (https://www.w3.org/TR/CSP3/
	// #directive-base-uri -- the directives with no default-src fallback
	// are base-uri, form-action, frame-ancestors, plugin-types, sandbox,
	// and a few others) -- so its absence from EVERY present policy
	// always means <base href="..."> injection is unrestricted,
	// REGARDLESS of how strict script-src/object-src are. This is the
	// precondition for a dangling-markup/base-tag-hijack bypass of an
	// otherwise strict policy -- PortSwigger's own "CSP bypass via
	// dangling markup" lab category -- and this project's storedxss
	// package already has a real, working "base-tag injection"
	// technique (sanitizerbypass.go) that becomes exploitable
	// specifically BECAUSE of this exact gap.
	if !cspHeadersHaveBaseURI(allDirectives) {
		out = append(out, Finding{
			Title:    "Content-Security-Policy has no base-uri restriction",
			Severity: SeverityMedium,
			Description: "None of this page's Content-Security-Policy header(s) include a base-uri directive. Unlike " +
				"most CSP directives, base-uri does NOT fall back to default-src -- its absence means <base " +
				"href=\"...\"> injection is completely unrestricted no matter how strict script-src/object-src are. An " +
				"attacker who can inject any unescaped HTML at all (even just a <base> tag, with no script execution " +
				"needed) can rewrite the base URL every subsequent relative script/stylesheet/form-action reference on " +
				"the page resolves against, redirecting them to an attacker-controlled origin -- effectively bypassing " +
				"an otherwise strict script-src. See this scan's own storedxss findings (the \"base-tag injection\" " +
				"technique) for a confirmed instance of this exact primitive on this host, if one was found.",
			Evidence:   evidence,
			URL:        pageURL,
			RawRequest: rawReq,
		})
	}

	return out
}
