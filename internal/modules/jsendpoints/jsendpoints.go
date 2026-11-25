// Package jsendpoints mines candidate API endpoint paths/URLs referenced
// inside a JS bundle's own source -- "hidden API endpoints from a JS
// bundle". These are frequently undocumented routes (an internal admin
// API, a versioned API surface, a debug endpoint) that no amount of
// link-following crawling could ever discover on its own, since they
// only ever exist as string-literal arguments to fetch()/axios/jQuery.
// ajax/XMLHttpRequest calls, or as endpoint-base constants concatenated
// with a relative path at runtime.
//
// This package only ever EXTRACTS candidate paths -- it never claims a
// vulnerability by itself; merely referencing an endpoint in JS is not a
// bug. Whatever real vulnerabilities exist on a mined endpoint are
// caught by bbtool's own normal per-page vulnerability battery once the
// caller adds it to the scan's own target set -- the identical "widen
// the surface, let the existing checks do the finding" pattern this
// project already uses for Wayback Machine URL mining and discovered-
// directory crawling.
package jsendpoints

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// nextQuotedPathRe matches every quoted "/..." path literal in a Next.js
// _buildManifest.js. Those are the app's own page routes: both the
// sortedPages array entries and the top-level route->chunk-map keys are
// quoted "/..." strings, while the chunk FILE paths they map to have no
// leading "/" and so never match. Next.js enumerates every pages/ route in
// this manifest, which makes it the single most reliable source of an
// app's page routes -- more dependable than click-discovering JS-only nav,
// and documented for recon (HackTricks' Next.js page).
var nextQuotedPathRe = regexp.MustCompile(`["'](/[^"']*)["']`)

// nextNonPageRoute matches the Next.js internal/non-navigable route names
// that must never be crawled as real pages.
var nextNonPageRoute = map[string]bool{
	"/_app": true, "/_error": true, "/_document": true, "/_not-found": true,
	"/404": true, "/500": true,
}

// ExtractNextRoutes returns the absolute page-route URLs a Next.js
// _buildManifest.js body enumerates, resolved against base (the app's
// origin). Dynamic routes (anything with a "[param]" segment -- they have
// no single literal URL to visit), API routes, and Next.js internal
// routes (/_app, /_error, /404, ...) are excluded. Returns nil for any
// content that isn't a Next.js build manifest, so it is safe to call on
// every script. This closes the gap where an app's authenticated pages
// (e.g. a dashboard's /clients, /analytics) are reachable ONLY via
// client-side nav the crawler may not click-discover -- the manifest
// lists them directly, no rendering or session required to enumerate.
func ExtractNextRoutes(content string, base *url.URL) []string {
	if base == nil || base.Host == "" {
		return nil
	}
	if !strings.Contains(content, "__BUILD_MANIFEST") && !strings.Contains(content, "sortedPages") {
		return nil
	}
	// Extract every quoted "/..." path from the WHOLE manifest, not just a
	// captured sortedPages substring: a dynamic route like "/clients/[id]"
	// carries a literal "]" that would prematurely end any `[^\]]*` array
	// capture and silently drop every route after it. Scanning the whole
	// body is immune to that -- and safe, because a Next.js chunk path
	// ("static/chunks/pages/home-abc.js") has no leading "/", so only real
	// route paths (sortedPages entries AND route->chunk-map keys) match.
	// Non-page noise (dynamic/api/internal routes, the odd rewrite) is
	// filtered below, the same "widen the surface, let the existing checks
	// do the finding" framing jsendpoints/wayback already use.
	raw := map[string]bool{}
	for _, p := range nextQuotedPathRe.FindAllStringSubmatch(content, -1) {
		raw[p[1]] = true
	}

	origin := base.Scheme + "://" + base.Host
	var out []string
	seen := map[string]bool{}
	for p := range raw {
		p = strings.TrimSpace(p)
		if p == "" || nextNonPageRoute[p] {
			continue
		}
		// A dynamic segment ("[id]", "[...slug]") has no single literal URL
		// to visit; an /api route is not a page.
		if strings.Contains(p, "[") || strings.HasPrefix(p, "/api/") || p == "/api" {
			continue
		}
		u := origin + p
		if !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
		if len(out) >= maxPerScript {
			break
		}
	}
	return out
}

// maxPerScript is a pure safety valve against a pathological/huge
// minified bundle producing an unbounded candidate list -- not a
// coverage limit, the same framing every other "generous cap" in this
// codebase uses.
const maxPerScript = 200

// quoteClass is shared by every pattern below: a JS string literal can
// be single-quoted, double-quoted, or a backtick template literal.
const quoteClass = "'\"`"

// callPatterns matches the first string-literal argument of the most
// common ways JS code issues its own HTTP requests: fetch(), axios'
// (or any similarly-shaped client's) per-verb helpers, jQuery's
// $.get/$.post/$.ajax, and XMLHttpRequest's own .open(method, url).
// Each capture group is the path/URL literal itself.
var callPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\bfetch\(\s*[` + quoteClass + `]([^` + quoteClass + `]+)[` + quoteClass + `]`),
	regexp.MustCompile(`\.(?:get|post|put|delete|patch|head)\(\s*[` + quoteClass + `]([^` + quoteClass + `]+)[` + quoteClass + `]`),
	regexp.MustCompile(`\$\.(?:get|post|getJSON|ajax)\(\s*(?:\{\s*url\s*:\s*)?[` + quoteClass + `]([^` + quoteClass + `]+)[` + quoteClass + `]`),
	regexp.MustCompile(`\.open\(\s*[` + quoteClass + `]\w+[` + quoteClass + `]\s*,\s*[` + quoteClass + `]([^` + quoteClass + `]+)[` + quoteClass + `]`),
}

// bareAPIPathRe additionally catches an endpoint path referenced as a
// plain string literal OUTSIDE any recognizable call shape -- e.g. an
// `API_BASE = "/api/v2"` constant later concatenated with a relative
// path at runtime, which callPatterns can't see since the literal isn't
// itself a direct call argument. Deliberately restricted to a well-
// known API-ish path PREFIX (api, rest, graphql, internal, admin,
// service, v1/v2/...) to stay conservative: a bare "/blog" or "/about"
// literal is exactly what the existing crawler already finds via real
// links, so guessing at every extension-less string literal in a bundle
// would be noise, not new coverage. The character class deliberately
// excludes "{" / "}" so a REST-doc-style templated segment
// ("/api/users/{id}") simply doesn't match at all, rather than being
// tested with the literal, wrong "{id}" path segment.
var bareAPIPathRe = regexp.MustCompile(`[` + quoteClass + `](/(?:api|rest|graphql|internal|admin|service|v[0-9]+)(?:/[a-zA-Z0-9_\-]+)*)[` + quoteClass + `]`)

// clean rejects a raw match that isn't a safe, concrete path/URL to
// ever actually request: a template-literal interpolation
// ("`/api/${id}`", still possible via callPatterns' looser character
// class even though bareAPIPathRe's own class already excludes it), or
// anything containing whitespace/angle-brackets that's clearly not a
// real path.
//
// Also rejects any candidate with NO "/" anywhere in it -- found live
// (2026-10-01, a real target): callPatterns' own generic
// ".get(/.post(/.put(/.delete(/.patch(/.head(" pattern (needed for
// axios-style HTTP clients) is inherently ambiguous, since JS has
// MANY unrelated APIs sharing those exact method names on a
// completely different kind of object -- Headers.get("Content-Type"),
// Headers.get("Location"), URLSearchParams/FormData.get("email"), and
// (the dominant case on this real target) the `idb` IndexedDB
// wrapper's own db.get("jobs")/db.put("users", v)/db.delete("profile",
// k) calls against its own object-store NAMES. None of these pass a
// real URL/path as their argument -- a bare single-word string with no
// slash anywhere, which a genuine HTTP endpoint call essentially never
// is (even a root-relative single-segment endpoint like fetch("/login")
// still has its own leading "/"). This is now a visible, user-facing
// finding (previously just a scan_logs line nobody read closely), so
// this class of noise -- "Content-Type"/"Location"/"jobs"/"users"/"id"
// surfacing as fake "API endpoints" -- is no longer acceptable to leave
// in.
func clean(raw string) string {
	raw = strings.TrimSpace(raw)
	// A LEADING `${...}` interpolation is an extremely common modern
	// JS/TS shape for a base-URL/host prefix -- Angular's own idiomatic
	// `` `${this.hostServer}/rest/2fa/verify` `` HttpClient call (found
	// live, 2026-10-12, in OWASP Juice Shop's real compiled bundle,
	// where it silently dropped the ENTIRE 2FA-verification endpoint --
	// and, since this exact template-literal-prefix pattern is one of
	// the most common ways any Angular/React/Vue app builds an API URL
	// at all, every other endpoint called the same way on any such
	// target too). The part AFTER the interpolation is still a
	// perfectly concrete, real path -- the exact same "endpoint-base
	// constant concatenated with a relative path at runtime" case this
	// package's own doc comment already describes handling for plain
	// string concatenation, just not yet for a template literal. Only
	// an interpolation INSIDE the path itself (a real path SEGMENT
	// whose value isn't known until runtime, e.g. `` `/api/${id}` ``)
	// genuinely can't be resolved and must still be rejected below.
	if strings.HasPrefix(raw, "${") {
		if end := strings.IndexByte(raw, '}'); end >= 0 {
			raw = raw[end+1:]
		}
	}
	if raw == "" || strings.ContainsAny(raw, "${}") || strings.ContainsAny(raw, " \t\n<>") {
		return ""
	}
	if !strings.Contains(raw, "/") {
		return ""
	}
	return raw
}

// Extract mines content (a JS bundle's already-fetched body) for
// candidate endpoint paths/URLs, resolving any relative path against
// scriptURL's own origin. Returns deduplicated, absolute http(s) URLs
// only, capped at maxPerScript -- the caller decides whether each one
// is in-scope before doing anything with it.
// Endpoint is one JS-mined API call this package found enough
// surrounding context for to guess a specific HTTP method and (best-
// effort) JSON request-body field NAMES -- the exact shape
// apischema.Endpoint already uses, so a PUT/PATCH (or JSON-body POST)
// call issued straight from JS with no published OpenAPI/Swagger/
// Postman schema ANYWHERE (the overwhelmingly common case for an
// ordinary app, as opposed to a documented public API) can still get
// the same SQLi/XSS coverage blindsqli.TestAPIEndpoint/reflectedxss.
// TestAPIEndpoint already give a documented one. See ExtractEndpoints'
// own doc comment for why this is a SEPARATE function from Extract
// rather than a change to it.
type Endpoint struct {
	URL        string
	Method     string   // always uppercase; "GET" whenever nothing else could be determined -- fetch()'s own real default, and every call shape here that never specifies otherwise
	BodyFields []string // best-effort flat JSON body field NAMES only, never values -- same discipline apischema.Endpoint.BodyFields already holds to
}

// maxBodyFieldsPerCall bounds how many field names one single call's
// body object contributes -- a pure safety valve against a
// pathological object literal, mirroring maxPerScript's own framing.
const maxBodyFieldsPerCall = 20

// windowAfterMatch bounds how far past a matched call's URL argument
// this package looks for that SAME call's own method/body-object
// properties -- e.g. fetch(url, {method: 'PUT', body: ...}) or
// axios.put(url, {name, email}). This is deliberately a fixed
// character window, not real brace-balanced parsing (this package's
// whole existing design already accepts "best-effort regex over
// source text, never a real JS parser" -- see the package doc comment
// above): a minified bundle's own options object is essentially always
// well under this bound, and looking too far risks attributing a LATER
// unrelated call's own method/body to this one instead.
const windowAfterMatch = 500

var (
	// fetchURLWithOptionsRe requires a trailing comma after the URL
	// argument (a second, options-object argument follows) -- a bare
	// fetch(url) with no options at all has nothing worth mining a
	// window after (its method is unambiguously GET, no body exists),
	// and searching a window there would just risk misattributing
	// whatever unrelated code happens to follow on the page.
	fetchURLWithOptionsRe = regexp.MustCompile(`\bfetch\(\s*[` + quoteClass + `]([^` + quoteClass + `]+)[` + quoteClass + `]\s*,`)
	// fetchURLBareRe is a superset of fetchURLWithOptionsRe (no trailing-
	// comma requirement) -- run as a SEPARATE fallback pass so a bare
	// fetch(url) call with no second argument at all (method
	// unambiguously GET, no body possible) still gets registered rather
	// than silently dropped; ExtractEndpoints itself skips any match
	// here whose start position was already handled by
	// fetchURLWithOptionsRe, so a real fetch(url, {...}) call is never
	// double-counted with a spurious, wrong "GET" alongside its real
	// method.
	fetchURLBareRe = regexp.MustCompile(`\bfetch\(\s*[` + quoteClass + `]([^` + quoteClass + `]+)[` + quoteClass + `]`)
	// verbCallMethodURLRe mirrors callPatterns' own verb-helper pattern,
	// but keeps the method verb itself as a captured group instead of
	// discarding it -- axios.put(url, ...)/client.patch(url, ...) name
	// their own HTTP method directly, no options-object lookup needed.
	verbCallMethodURLRe = regexp.MustCompile(`\.(get|post|put|delete|patch|head)\(\s*[` + quoteClass + `]([^` + quoteClass + `]+)[` + quoteClass + `]`)
	// ajaxCallStartRe just anchors WHERE a $.ajax({...}) call's options
	// object begins -- unlike callPatterns' own $.ajax pattern (which
	// requires url: to be the object's FIRST property, a real but
	// narrower restriction accepted there), the url/method/body fields
	// below are searched for anywhere in the window that follows,
	// regardless of property order.
	ajaxCallStartRe = regexp.MustCompile(`\$\.ajax\(`)
	// openMethodURLRe captures XMLHttpRequest's own .open(method, url)
	// call -- method is always its own explicit first argument, never
	// implicit, unlike fetch()/axios.
	openMethodURLRe = regexp.MustCompile(`\.open\(\s*[` + quoteClass + `](\w+)[` + quoteClass + `]\s*,\s*[` + quoteClass + `]([^` + quoteClass + `]+)[` + quoteClass + `]`)

	// wrappedAPICallRe matches ANY function call (not just a literal
	// "fetch(...)") whose first argument is a quoted string and whose
	// second argument starts an object literal -- covers a real app
	// wrapping fetch in its own helper (apiRequest(url, opts),
	// httpClient(url, opts), or just a single minified letter after a
	// build) rather than calling fetch(...) directly. Found live
	// (2026-10-01, a real target): change_password, submit_driver_
	// location, and most of this app's own POST/PUT endpoints were ALL
	// called this way -- through a minified wrapper function, never
	// "fetch(" literally -- so fetchURLWithOptionsRe alone silently
	// missed every one of their real methods, leaving this package's
	// honest "UNKNOWN" fallback the only thing left to report for the
	// overwhelming majority of this app's own real API calls. Matching
	// ANY call() shape this broadly would ordinarily be noise (plenty
	// of unrelated calls share "string arg, then an object" -- i18n
	// translation calls, event-handler registration, and more), so this
	// is used ONLY as a position anchor; isHTTPMethod below is what
	// actually decides whether a given match is kept, requiring a
	// "method:"/"type:" field in the window naming a REAL HTTP verb
	// (GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS) -- a combination no
	// other common JS call shape produces by coincidence.
	wrappedAPICallRe = regexp.MustCompile(`\(\s*[` + quoteClass + `]([^` + quoteClass + `]+)[` + quoteClass + `]\s*,\s*\{`)

	methodFieldRe   = regexp.MustCompile(`\b(?:method|type)\s*[:=]\s*[` + quoteClass + `](\w+)[` + quoteClass + `]`)
	urlFieldRe      = regexp.MustCompile(`\burl\s*:\s*[` + quoteClass + `]([^` + quoteClass + `]+)[` + quoteClass + `]`)
	stringifyBodyRe = regexp.MustCompile(`JSON\.stringify\(\s*\{([^{}]*)\}`)
	plainBodyRe     = regexp.MustCompile(`\b(?:body|data)\s*:\s*\{([^{}]*)\}`)
	// positionalObjectRe matches an object literal passed as the VERY
	// NEXT argument (anchored at the window's own start, right after the
	// URL argument's closing quote) -- axios's own verb helpers
	// (axios.put(url, data, config)) take the body as a plain positional
	// argument, never wrapped in a "body:"/"data:" key the way fetch's
	// options object or $.ajax's config object both are.
	positionalObjectRe = regexp.MustCompile(`^\s*,\s*\{([^{}]*)\}`)
	objectKeyRe        = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
)

func windowAfter(content string, end int) string {
	stop := end + windowAfterMatch
	if stop > len(content) {
		stop = len(content)
	}
	if end > len(content) {
		return ""
	}
	return content[end:stop]
}

func firstMatch(re *regexp.Regexp, s string) string {
	m := re.FindStringSubmatch(s)
	if m == nil {
		return ""
	}
	return m[1]
}

// isHTTPMethod reports whether s (already matched by methodFieldRe,
// which deliberately also accepts a generic "type:" key for jQuery-
// style $.ajax calls) is actually one of the real HTTP verbs, not some
// unrelated "type:"/"method:" field methodFieldRe's own looser key
// match can pick up outside a confirmed fetch()/$.ajax() call's own
// window -- e.g. a React input's `type: "password"` or `type: "button"`.
// This is the ONLY thing standing between wrappedAPICallRe's own
// deliberately broad call-shape anchor (see its doc comment) and a real
// false positive, so it is intentionally a closed, exact set rather
// than "looks word-shaped."
func isHTTPMethod(s string) bool {
	switch strings.ToUpper(s) {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete,
		http.MethodPatch, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

// fieldsInWindow finds the first JSON.stringify({...}) or plain
// body:{...}/data:{...} object literal in window and returns its own
// flat field names -- both "key: value" and ES6 shorthand ("{name,
// email}") property forms, since real code uses both interchangeably
// and shorthand is if anything the MORE common style for a body object
// built straight from local variables sharing the field's own name.
func fieldsInWindow(window string) []string {
	body := firstMatch(stringifyBodyRe, window)
	if body == "" {
		body = firstMatch(plainBodyRe, window)
	}
	if body == "" {
		return nil
	}
	return splitObjectFields(body)
}

// verbCallFieldsInWindow is fieldsInWindow's counterpart for an axios-
// style verb-helper call, whose window begins right after the URL
// argument -- checks for a plain positional object argument FIRST
// (axios.put(url, {name, email}), the common case), falling back to
// fieldsInWindow's own body:/data:/JSON.stringify() detection for the
// less common wrapped shape.
func verbCallFieldsInWindow(window string) []string {
	if body := firstMatch(positionalObjectRe, window); body != "" {
		return splitObjectFields(body)
	}
	return fieldsInWindow(window)
}

// splitObjectFields splits a flat (non-nested) object literal's inner
// text on top-level commas and extracts each property's key -- the
// part before ":" for "key: value", or the whole token itself for a
// bare ES6 shorthand property. A spread ("...rest") contributes no
// discoverable field name at all and is skipped, same as anything that
// doesn't parse as a plain identifier (a computed ["key"] property, a
// stray trailing comma, ...).
func splitObjectFields(objBody string) []string {
	var parts []string
	var cur strings.Builder
	depth := 0
	for _, r := range objBody {
		switch r {
		case '{', '[', '(':
			depth++
			cur.WriteRune(r)
		case '}', ']', ')':
			depth--
			cur.WriteRune(r)
		case ',':
			if depth == 0 {
				parts = append(parts, cur.String())
				cur.Reset()
				continue
			}
			cur.WriteRune(r)
		default:
			cur.WriteRune(r)
		}
	}
	if strings.TrimSpace(cur.String()) != "" {
		parts = append(parts, cur.String())
	}

	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || strings.HasPrefix(p, "...") {
			continue
		}
		key := p
		if idx := strings.Index(p, ":"); idx >= 0 {
			key = p[:idx]
		}
		key = strings.Trim(strings.TrimSpace(key), quoteClass)
		if key == "" || !objectKeyRe.MatchString(key) {
			continue
		}
		out = append(out, key)
		if len(out) >= maxBodyFieldsPerCall {
			break
		}
	}
	return out
}

// ExtractEndpoints mines content the same way Extract does (candidate
// URLs referenced inside fetch()/axios/jQuery.ajax/XMLHttpRequest
// calls), but ALSO best-effort-recovers each call's own HTTP method and
// JSON request-body field names -- Extract deliberately stays URL-only
// (a stable, narrowly-scoped, already-well-tested contract every
// existing caller relies on for feeding plain page URLs back into the
// normal crawl-and-test loop), so this is a separate function rather
// than a change to it. Deduped by METHOD+URL together (unlike Extract's
// URL-only dedup) -- the same URL called with two different methods is
// two distinct, both-worth-testing endpoints, not a duplicate.
func ExtractEndpoints(content, scriptURL string) []Endpoint {
	base, err := url.Parse(scriptURL)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []Endpoint

	add := func(rawURL, method string, fields []string) {
		if len(out) >= maxPerScript {
			return
		}
		raw := clean(rawURL)
		if raw == "" {
			return
		}
		resolved, err := base.Parse(raw)
		if err != nil {
			return
		}
		if resolved.Scheme != "http" && resolved.Scheme != "https" {
			return
		}
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			method = http.MethodGet
		}
		abs := resolved.String()
		key := method + " " + abs
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, Endpoint{URL: abs, Method: method, BodyFields: fields})
	}

	handledFetchStarts := map[int]bool{}
	for _, m := range fetchURLWithOptionsRe.FindAllStringSubmatchIndex(content, -1) {
		handledFetchStarts[m[0]] = true
		rawURL := content[m[2]:m[3]]
		window := windowAfter(content, m[1])
		add(rawURL, firstMatch(methodFieldRe, window), fieldsInWindow(window))
	}
	for _, m := range fetchURLBareRe.FindAllStringSubmatchIndex(content, -1) {
		if handledFetchStarts[m[0]] {
			continue // already handled above with its real (non-GET) method -- see fetchURLBareRe's own doc comment
		}
		rawURL := content[m[2]:m[3]]
		add(rawURL, "", nil)
	}
	for _, m := range verbCallMethodURLRe.FindAllStringSubmatchIndex(content, -1) {
		method := content[m[2]:m[3]]
		rawURL := content[m[4]:m[5]]
		window := windowAfter(content, m[1])
		add(rawURL, method, verbCallFieldsInWindow(window))
	}
	for _, m := range ajaxCallStartRe.FindAllStringIndex(content, -1) {
		window := windowAfter(content, m[1])
		rawURL := firstMatch(urlFieldRe, window)
		if rawURL == "" {
			continue
		}
		add(rawURL, firstMatch(methodFieldRe, window), fieldsInWindow(window))
	}
	for _, m := range openMethodURLRe.FindAllStringSubmatchIndex(content, -1) {
		method := content[m[2]:m[3]]
		rawURL := content[m[4]:m[5]]
		window := windowAfter(content, m[1])
		add(rawURL, method, fieldsInWindow(window))
	}
	// See wrappedAPICallRe's own doc comment: a call through a wrapper
	// function (not literally "fetch(") still gets its real method
	// recovered here, as long as a genuine HTTP-verb-valued "method:"/
	// "type:" field is actually present in the window -- isHTTPMethod is
	// what keeps this safe against the pattern's own deliberately broad
	// call-shape anchor. A real fetch(...) call matches here too, but
	// add()'s own method+URL dedup (seen[key]) collapses it with
	// whatever fetchURLWithOptionsRe already found, so nothing is
	// double-counted.
	for _, m := range wrappedAPICallRe.FindAllStringSubmatchIndex(content, -1) {
		rawURL := content[m[2]:m[3]]
		window := windowAfter(content, m[1])
		method := firstMatch(methodFieldRe, window)
		if method == "" || !isHTTPMethod(method) {
			continue // no confidently-HTTP method field nearby -- stay conservative, report nothing rather than guess
		}
		add(rawURL, method, fieldsInWindow(window))
	}
	return out
}

// scriptFileRe matches a quoted string literal referencing another JS
// file -- covers every common real shape a JS bundle uses to reference
// a SEPARATE file: an ES module dynamic import (`import("./config-
// a1b2c3.js")`), a webpack/Vite/Rollup code-split chunk-name literal
// (these commonly survive minification as a bare string even when not
// wrapped in a literal `import(...)` call any more -- e.g. a chunk-ID-
// to-filename lookup object/array built at bundle-build time), or a
// plain `<script src>`-equivalent string constant. Deliberately not
// scoped to only string literals inside an `import(...)`/`require(...)`
// call: found live (2026-10-01, a real target) that a code-split
// "config" chunk (compiled from config.ts) was never discoverable via
// crawling or a <script src> tag at all -- the only trace of it was a
// bare filename string inside the entry bundle's own source, feeding a
// build-tool-internal chunk loader. Matching ANY quoted ".js" path
// this broadly is the general fix: this project's own crawl never
// executes the bundle's JS to observe what it ACTUALLY loads at
// runtime, so mining every plausible string-literal reference is the
// only way to find a chunk a real browser would only request lazily,
// on some user interaction this scan's own crawl never triggered.
var scriptFileRe = regexp.MustCompile(`[` + quoteClass + `]([^` + quoteClass + `\s]+\.js)(?:\?[^` + quoteClass + `]*)?[` + quoteClass + `]`)

// ExtractScripts mines content (a JS bundle's already-fetched body) for
// every OTHER JS file it references, resolving each relative path
// against scriptURL's own origin -- see scriptFileRe's own doc comment
// for the real gap this closes. Returns deduplicated, absolute http(s)
// URLs only, capped at maxPerScript, excluding scriptURL itself (a
// bundle referencing its own filename in a comment/string is not a
// NEW file to fetch).
func ExtractScripts(content, scriptURL string) []string {
	base, err := url.Parse(scriptURL)
	if err != nil {
		return nil
	}
	self := base.String()
	seen := map[string]bool{self: true}
	var out []string
	for _, m := range scriptFileRe.FindAllStringSubmatch(content, -1) {
		if len(out) >= maxPerScript {
			break
		}
		raw := clean(m[1])
		if raw == "" {
			continue
		}
		// Next.js build-manifest correction (see nextManifestChunkURL):
		// its chunk paths are relative to /_next/, not to the manifest's
		// own directory, so a plain base.Parse would 404 and lose every
		// code-split chunk the manifest lists (and all the endpoints inside
		// them). Found live (arken.legal, 2026-11-12): bbtool mined 12
		// endpoints from the few directly-linked bundles; the full
		// ~75-endpoint surface only showed up once every _buildManifest
		// chunk was fetched with the correct URL.
		if abs, ok := nextManifestChunkURL(base, raw); ok {
			if !seen[abs] {
				seen[abs] = true
				out = append(out, abs)
			}
			continue
		}
		resolved, err := base.Parse(raw)
		if err != nil {
			continue
		}
		if resolved.Scheme != "http" && resolved.Scheme != "https" {
			continue
		}
		abs := resolved.String()
		if seen[abs] {
			continue
		}
		seen[abs] = true
		out = append(out, abs)
	}
	return out
}

// nextManifestChunkURL corrects the one URL-resolution case a generic
// relative-path resolver gets wrong for Next.js: a chunk path inside a
// build manifest under /_next/static/<buildId>/ (e.g.
// "static/chunks/pages/home-abc.js") is relative to the "/_next/" root,
// NOT to the manifest's own directory. base.Parse would turn it into
// /_next/static/<buildId>/static/chunks/... (a 404); the real file is at
// /_next/static/chunks/.... Only fires for a host-relative "static/..."
// path seen from a script already under /_next/static/, so it never
// touches ordinary bundles or other frameworks.
func nextManifestChunkURL(base *url.URL, raw string) (string, bool) {
	if strings.HasPrefix(raw, "/") || strings.Contains(raw, "://") {
		return "", false
	}
	if !strings.HasPrefix(raw, "static/") {
		return "", false
	}
	if !strings.Contains(base.Path, "/_next/static/") {
		return "", false
	}
	if base.Scheme != "http" && base.Scheme != "https" {
		return "", false
	}
	return base.Scheme + "://" + base.Host + "/_next/" + raw, true
}

func Extract(content, scriptURL string) []string {
	base, err := url.Parse(scriptURL)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		if len(out) >= maxPerScript {
			return
		}
		raw = clean(raw)
		if raw == "" {
			return
		}
		resolved, err := base.Parse(raw)
		if err != nil {
			return
		}
		// Only ever a plain http(s) endpoint -- never a mailto:,
		// data:, javascript:, or some other scheme picked up because
		// it happened to appear as a call argument.
		if resolved.Scheme != "http" && resolved.Scheme != "https" {
			return
		}
		abs := resolved.String()
		if seen[abs] {
			return
		}
		seen[abs] = true
		out = append(out, abs)
	}

	for _, re := range callPatterns {
		for _, m := range re.FindAllStringSubmatch(content, -1) {
			add(m[1])
		}
	}
	for _, m := range bareAPIPathRe.FindAllStringSubmatch(content, -1) {
		add(m[1])
	}
	return out
}
