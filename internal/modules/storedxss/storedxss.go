// Package storedxss tests for stored (second-order) XSS: submitting a
// distinctive, tag-shaped marker into a form's fields, then checking
// whether that exact marker comes back UNESCAPED (as real HTML, not
// entity-encoded text) on the same page or any other already-known
// page for this host -- e.g. a comment that immediately re-renders on
// the same page, or a profile "bio" field that shows up on a public
// profile page.
//
// This is deliberately different from every other injection check in
// this project, which submit a payload and check the SAME response
// for reflection: a stored/second-order bug specifically means the
// payload does NOT show up in the immediate response, only somewhere
// else, later. bbtool's crawl is a single pass, so this can only check
// pages already known BEFORE the injection (not a fresh re-crawl
// afterward) -- a real, honestly-scoped limitation, not a full stored-
// XSS crawler.
//
// The marker is a fake, non-existent HTML tag name
// ("<bbtool-stored-XXXXXX>") rather than a real script payload: seeing
// that exact tag-shaped string verbatim in a later response is already
// unambiguous proof the storage path doesn't HTML-escape user input,
// without needing to actually execute anything.
//
// That proof alone doesn't mean a real browser executes anything
// there, though (a CSP could block an inline script outright; a real
// alert()-based sanitizer-bypass payload could get transformed some
// other way this project's stripping logic doesn't model). Once a
// candidate is confirmed this way, it's re-submitted a second time
// with a real, minimal execution probe (xssverify.ExecutionScript) in
// place of the harmless marker/alert() call, and the check page is
// re-loaded in a real headless browser to see whether it actually
// runs. Only then does this package claim Exploited:true and
// SeverityCritical; otherwise the finding still stands (unescaped
// storage IS a real bug) but at the more conservative SeverityMedium/
// Exploited:false a heuristic-only result deserves.
package storedxss

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"bbtool/internal/htmlform"
	"bbtool/internal/httpproxy"
	"bbtool/internal/modules/xssverify"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const (
	// SeverityCritical/SeverityMedium are for a candidate execution-
	// verification actually applies to (see deriveExecPayload) --
	// Critical when a real headless browser confirmed the injected
	// script ran, Medium when verification was attempted but
	// inconclusive (CSP blocked it, no verifier was available, ...).
	SeverityCritical = "critical"
	SeverityMedium   = "medium"
	// SeverityHigh is the structural-proof floor for a real, unescaped
	// javascript:/vbscript: anchor whose execution could not be
	// independently OBSERVED (see TestDangerousSchemeLink and the
	// entity-encoded-scheme sanitizer-bypass technique): the surviving,
	// one-click-exploitable anchor is strong proof on its own, so the
	// severity stays High, but Exploited is left false until a simulated
	// click actually fires it.
	SeverityHigh = "high"
	// SeverityLow is for a real, unescaped but NON-EXECUTING structural
	// HTML injection -- a stored <base href> tag: a genuine sanitizer gap
	// worth fixing, but it runs no script by itself, so it is never
	// graded as XSS or marked Exploited (see the base-tag-injection
	// sanitizer-bypass technique).
	SeverityLow = "low"

	maxPagesToRecheck = 10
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
		return "bbtool-stored-fallback"
	}
	return "bbtool-stored-" + hex.EncodeToString(b)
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

func fetchBody(ctx context.Context, client *http.Client, u string) (body, contentType, rawReq string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", "", "", err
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
	return string(raw), resp.Header.Get("Content-Type"), rawreq.CaptureWithCookies(req, client.Jar), nil
}

// Same false-positive risk this project's sibling reflectedxss package
// already guards against (see its own doc comment): "the payload shows
// up verbatim somewhere in the raw bytes" isn't proof of stored XSS if
// the response isn't something a browser renders as HTML at all (a
// JSON API response, or a client-side hydration/routing JSON blob a
// framework embeds on every page load -- the exact shape that caused a
// real false positive in this project's cmdinjection/ssti packages),
// or if the marker landed inside a <script>/<style>/<textarea> block
// or an HTML comment, none of which a browser executes as markup.
var (
	scriptBlockRe   = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script\s*>`)
	styleBlockRe    = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style\s*>`)
	textareaBlockRe = regexp.MustCompile(`(?is)<textarea\b[^>]*>.*?</textarea\s*>`)
	htmlCommentRe   = regexp.MustCompile(`(?s)<!--.*?-->`)
)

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

// storedConfirmed reports whether payload's tag appears verbatim,
// unescaped, in a position a browser would actually render as markup --
// NOT merely present somewhere in the raw bytes. Unlike reflectedxss's
// sibling check, this package only ever uses the bare tag (no
// attribute-breakout prefix), so it must always additionally confirm
// the match isn't sitting inert inside a still-open quoted attribute
// value: found live as a real false-positive gap -- a template that
// HTML-escapes the quote character but fails to escape "<"/">" would
// otherwise leave the tag reflecting verbatim (e.g.
// value="<bbtool-xss-abc>") while a browser still reads it as plain
// text, never markup, since it's still inside the quoted value.
func storedConfirmed(body, contentType, payload string) bool {
	if !looksLikeHTML(contentType, body) {
		return false
	}
	stripped := stripNonExecutableRegions(body)
	idx := strings.Index(stripped, payload)
	if idx == -1 {
		return false
	}
	return !insideAttributeValue(stripped, idx)
}

// storedConfirmedSkippingCommentStrip is storedConfirmed for a payload
// whose OWN text legitimately contains "<!--"/"-->" sequences that the
// generic HTML-comment-stripping pass would otherwise mistake for real
// comment content and delete -- along with the payload's own execution-
// relevant part -- before the match check ever runs (see
// sanitizerBypassTechnique.skipCommentStrip's doc comment). <script>/
// <style>/<textarea> stripping is still safe to keep here, since those
// regexes don't overlap with a "<!--"-shaped payload's own text.
func storedConfirmedSkippingCommentStrip(body, contentType, payload string) bool {
	if !looksLikeHTML(contentType, body) {
		return false
	}
	stripped := scriptBlockRe.ReplaceAllString(body, "")
	stripped = styleBlockRe.ReplaceAllString(stripped, "")
	stripped = textareaBlockRe.ReplaceAllString(stripped, "")
	idx := strings.Index(stripped, payload)
	if idx == -1 {
		return false
	}
	return !insideAttributeValue(stripped, idx)
}

// storedConfirmedScriptContextBreakout is storedConfirmed for the
// script-context-breakout technique specifically: unlike every other
// technique, it delegates entirely to scriptContextBreakoutConfirmed
// (see that function's own doc comment for why) rather than the
// generic stripNonExecutableRegions/insideAttributeValue path every
// other confirm function here uses -- this technique's own payload
// contains a literal "</script>" it WANTS consumed as a real tag
// pairing, which the generic path can't reliably tell apart from an
// unrelated one elsewhere on the page.
func storedConfirmedScriptContextBreakout(body, contentType, payload string) bool {
	if !looksLikeHTML(contentType, body) {
		return false
	}
	return scriptContextBreakoutConfirmed(body, payload)
}

// scriptContextBreakoutConfirmed is storedConfirmedScriptContextBreakout's
// (and reflectedxss.reflectedConfirmed's identical sibling's) actual
// pairing check, operating on the RAW, unstripped body rather than
// stripNonExecutableRegions' output: does our own injected "</script>"
// genuinely close the NEAREST preceding real <script> tag -- i.e. is it
// the FIRST "</script" a real browser's own parser would encounter
// after that opening tag -- rather than some OTHER, unrelated
// "</script>"-shaped text elsewhere on the page (this package's own
// MathML-namespace-confusion technique payload embeds a fake, inert
// "<script>...</script>" INSIDE its own JS string, for instance) merely
// happening to sit adjacent to our own tag once several probes have
// accumulated on the same page, or our own injected text sitting
// somewhere that was never inside any <script> tag at all (an ordinary
// attribute value, most commonly).
//
// Found live (2026-09-26) via two DIFFERENT bugs stacked on each other:
// first, the PortSwigger lab "Stored XSS into anchor href attribute
// with double quotes HTML-encoded" false-confirmed this technique
// because generic stripNonExecutableRegions + insideAttributeValue's
// backward "nearest preceding '<'" scan got confused by our own
// injected "</script>"'s own leading "<" (see the historical version of
// this function, and reflectedxss's still-current sibling, for that
// bug's full explanation). Then, fixing that with a naive "does
// '</script>'+justTag still appear as one intact substring" check
// broke TestTest_ConfirmsStoredXSSViaScriptContextBreakout: that
// fixture accumulates EVERY sanitizer-bypass technique's own message on
// one page, and the MathML technique's own embedded fake
// "<script>...</script>" makes stripNonExecutableRegions' non-greedy
// scriptBlockRe pair that block's real opening tag with the FAKE
// embedded closing tag instead of its own true one -- leaving the
// block's real closing "</script>" as ORPHANED, unconsumed leftover
// text that then sits immediately before OUR OWN message's block in the
// stripped output, coincidentally spelling out the exact same
// "</script>"+justTag substring my naive check was looking for, even
// though it has nothing to do with OUR OWN injection at all.
//
// Directly emulating the browser's own <script>...</script> pairing --
// scoped to the ONE occurrence of OUR OWN payload, rather than any
// substring search across the whole (possibly multi-probe-accumulated)
// page -- sidesteps both bugs at once: it can only ever answer "did
// THIS specific occurrence's nearest enclosing <script> tag really get
// closed by THIS specific injected text," which no unrelated technique
// elsewhere on the page can influence.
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
	// idx is where OUR OWN payload (and therefore our own injected
	// "</script>") starts -- true only when that injected text is
	// ITSELF the first closing tag the parser reaches after the
	// nearest preceding real opening tag.
	return lastOpen+firstClose == idx
}

// storedJSConfirmed is a deliberately weak, purely textual pre-filter
// for a JS-context breakout technique (see sanitizerBypassTechnique.
// requireExecProof's own doc comment): does the exact payload text
// appear verbatim, unescaped, ANYWHERE in the raw response body. Never
// trusted to report a finding on its own -- its only job is avoiding a
// real headless-browser re-submission when the payload was never even
// reflected back at all. Mirrors reflectedxss.jsConfirm exactly.
func storedJSConfirmed(body, _, payload string) bool {
	return strings.Contains(body, payload)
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
// is ever created. Same fix as reflectedxss's identical helper (found
// live as a real false-positive gap on templates using unquoted
// attributes).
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

// Test submits form (found at pageURL) once, with every non-hidden,
// non-button text-like field set to the same distinctive tag-shaped
// marker (simulating a real user filling in every visible field the
// same way, e.g. pasting the same text into "name" and "bio"), then
// checks pageURL itself plus otherPages (already-known pages for this
// host, bounded to maxPagesToRecheck) for that exact tag appearing
// unescaped. client should carry whatever session (if any) was used
// to discover otherPages, so a check against an authenticated page
// actually has access to see the stored value.
//
// If this baseline marker comes back clean (the field does escape/strip
// it), that only proves *some* sanitization is happening -- not that
// it's correct. So Test then escalates to sanitizerBypassPayloads: a
// curated set of well-known HTML-sanitizer/mutation-XSS bypass
// techniques (see sanitizerbypass.go), submitted one at a time against
// the same form. HackerOne report #988272 (Basecamp/HEY.com, "stored
// XSS in message content") is a real example of exactly this shape:
// the field clearly had a sanitizer running, but a specific bypass
// construct still made it through.
func Test(ctx context.Context, client *http.Client, pageURL string, form htmlform.Form, otherPages []string, verifier *xssverify.Verifier, onAttempt func(string)) []Finding {
	if client == nil {
		client = newClient(ctx)
	}

	fields := testableFields(form)

	// Baseline marker and every curated sanitizer-bypass technique are
	// tried one field at a time -- see buildSubmissionData's own doc
	// comment for why: a form with more than one visible field (e.g.
	// this project's own live example, PortSwigger's stored-XSS lab
	// comment form -- comment/name/email/website) can have a field the
	// payload must NOT land in for the submission to even be accepted at
	// all (email format, a website URL pattern, ...). Trying every field
	// in turn, with every OTHER field filled realistically, is the only
	// way to actually reach a field's own injection point when the form
	// has any such validated neighbor.
	for _, field := range fields {
		if ctx.Err() != nil {
			break
		}
		marker := randomMarker()
		payload := "<" + marker + ">"

		if out := submitAndCheck(ctx, client, pageURL, form, field, payload, payload, marker, otherPages, verifier, onAttempt, storedConfirmed, false, marker,
			"Stored (second-order) XSS confirmed via form at %s",
			func(actionURL, checkURL, location, execNote string) string {
				return fmt.Sprintf("Submitting %s (a fake, non-existent HTML tag used purely as an unambiguous marker) "+
					"into the %q field of the form at %s (every other field filled with a realistic value), then "+
					"fetching %s, found that exact tag verbatim and unescaped in the response -- %s. The storage/"+
					"rendering path does not HTML-escape this input.%s",
					payload, field, actionURL, checkURL, location, execNote)
			}); len(out) > 0 {
			return out
		}

		for _, technique := range sanitizerBypassPayloads {
			if ctx.Err() != nil {
				break
			}
			bypassMarker := randomMarker()
			bypassPayload := technique.build(bypassMarker)
			confirmFn := storedConfirmed
			switch {
			case technique.skipCommentStrip:
				confirmFn = storedConfirmedSkippingCommentStrip
			case technique.scriptContextBreakout:
				confirmFn = storedConfirmedScriptContextBreakout
			case technique.requireExecProof:
				confirmFn = storedJSConfirmed
			}

			// Two techniques need grading that differs from the ordinary
			// "a surviving dangerous construct is executable markup"
			// default -- both to stay honest about what was actually proven:
			//   - base-tag injection: a real, unescaped but NON-EXECUTING
			//     structural HTML injection -> low-severity "HTML/base-tag
			//     injection", never labeled XSS or Exploited (structuralInjectionOnly).
			//   - entity-encoded javascript: scheme: a real, one-click-
			//     exploitable anchor whose scheme only a browser decodes ->
			//     routed through the ConfirmAnchorClick execution path
			//     (anchorClick), Exploited:false unless a simulated click fires.
			titleFmt := "Stored XSS via HTML sanitizer bypass (" + technique.name + ") at %s"
			descFn := func(actionURL, checkURL, location, execNote string) string {
				return fmt.Sprintf("Submitting a crafted payload using the %q sanitizer-bypass technique (%s) into "+
					"the %q field of the form at %s (every other field filled with a realistic value), then "+
					"fetching %s, found that exact payload verbatim and unescaped in the response -- %s. A plain, "+
					"unadorned marker in the same field was properly escaped/stripped, so this field does run some "+
					"sanitizer -- but this specific construct still passed through it intact. See HackerOne report "+
					"#988272 (Basecamp/HEY.com) for a real-world example of this exact bug shape: a working "+
					"sanitizer with a specific bypass.%s",
					technique.name, technique.reference, field, actionURL, checkURL, location, execNote)
			}
			manualPoC := ""
			anchorClick := false
			structural := false

			switch {
			case technique.baseTagInjection:
				structural = true
				titleFmt = "Stored HTML/base-tag injection at %s"
				descFn = func(actionURL, checkURL, location, execNote string) string {
					return fmt.Sprintf("Submitting a stored <base href> tag (%s) into the %q field of the form at %s "+
						"(every other field filled with a realistic value), then fetching %s, found that exact tag "+
						"verbatim and unescaped in the response -- %s. A plain, unadorned marker in the same field was "+
						"properly escaped/stripped, so this field does run some sanitizer, but it allowlists <base> as "+
						"harmless document metadata. This is a real sanitizer gap worth fixing (a stored <base> can "+
						"silently re-point every later relative link/script/stylesheet on the page at an attacker origin), "+
						"but it executes no script by itself, so it is reported as HTML injection, NOT as XSS, and is not "+
						"marked as an exploited finding without separately demonstrated impact.%s",
						technique.reference, field, actionURL, checkURL, location, execNote)
				}
			case technique.entityEncodedScheme:
				anchorClick = true
				manualPoC = "javascript:alert(document.cookie)"
			}

			if out := submitAndCheckWithManualPoC(ctx, client, pageURL, form, field, bypassPayload, bypassPayload, bypassMarker, otherPages, verifier, onAttempt, confirmFn, technique.requireExecProof, "",
				titleFmt, descFn, manualPoC, anchorClick, structural); len(out) > 0 {
				return out
			}
		}
	}

	for _, field := range fields {
		if ctx.Err() != nil {
			break
		}
		if out := TestDangerousSchemeLink(ctx, client, pageURL, form, field, otherPages, verifier, onAttempt); len(out) > 0 {
			return out
		}
	}
	return nil
}

// deriveExecPayload derives the real, minimal execution-probe variant
// of an already-heuristically-confirmed stored payload, when its shape
// is one this package can actually re-verify execution for:
//   - the plain bare-tag baseline/script-context-breakout shape
//     ("<marker>") -- swapped for xssverify.ExecutionScript, same as
//     reflectedxss.execPayloadFor.
//   - a sanitizer-bypass technique whose payload calls alert(marker)
//     from an event-handler attribute or a real <script> tag that
//     fires WITHOUT needing a click (SVG animate/details/marquee/mXSS/
//     malformed-comment/MathML -- see sanitizerbypass.go) -- swapped
//     for a plain window-flag assignment (safer than alert(): no
//     native dialog blocking further CDP calls, same concern
//     authcrawl's autoDismissDialogs exists for).
//
// Returns verifiable=false for a payload this package has no way to
// auto-verify by a plain page LOAD: the "HTML-entity-encoded javascript:
// scheme" technique and TestDangerousSchemeLink's own link-syntax
// payloads embed an execution flag inside an <a href="javascript:..."> a
// real browser only ever executes on a CLICK, never automatically on
// page load -- so those are routed instead through the anchorClickExecVerify
// path (ConfirmAnchorClick), which keeps the High structural-proof
// severity but leaves Exploited:false until a simulated click actually
// fires. "base-tag injection" has no code-execution mechanism at all and
// is graded as a low-severity, non-executing structural HTML injection
// (structuralInjectionOnly), never as XSS. In every one of these cases a
// plain load-and-check would (correctly) observe no execution, which is
// exactly why they do not use this load-time path.
// deriveExecPayloads returns every candidate execution-probe variant
// worth trying for payload, in order -- reverifyExecution tries each in
// turn (via ConfirmGET) until one confirms, rather than betting
// everything on the FIRST shape happening to survive whatever output
// filter this specific field runs. Most callers only ever get exactly
// one candidate back (the alert()-call and JS-context-breakout shapes
// below are substituting into an already-fixed JS context, where only
// one probe shape even applies) -- only the bare-tag/plain-HTML-markup
// case can have more than one, via xssverify.ExecutionScriptCandidates
// (see its own doc comment for why: a filter commonly targets one
// recognizable dangerous shape, most often "<script", while leaving
// every other equally-dangerous tag/event-handler shape completely
// unchecked -- a real, confirmed-live gap, not a hypothetical one).
func deriveExecPayloads(payload, marker string) (execPayloads []string, verifiable bool) {
	alertCall := "alert('" + marker + "')"
	if strings.Contains(payload, alertCall) && !strings.Contains(strings.ToLower(payload), "script:alert(") {
		return []string{strings.Replace(payload, alertCall, xssverify.ExecutionScriptJS(marker), 1)}, true
	}
	bareTag := "<" + marker + ">"
	if strings.Contains(payload, bareTag) {
		candidates := xssverify.ExecutionScriptCandidates(marker)
		out := make([]string, len(candidates))
		for i, c := range candidates {
			out[i] = strings.Replace(payload, bareTag, c, 1)
		}
		return out, true
	}
	// The JS-context breakout techniques' own harmless marker call (see
	// jsMarker's own doc comment) -- swapped for ExecutionScriptJS, the
	// bare-statement sibling of ExecutionScript, since these payloads
	// are already inside a live JS context (an event-handler attribute
	// body, a <script> string literal, a template-literal
	// interpolation) and wrapping the probe in its own <script> tags
	// here would either do nothing or land somewhere no browser ever
	// parses as markup at all.
	if jsCall := jsMarker(marker); strings.Contains(payload, jsCall) {
		return []string{strings.Replace(payload, jsCall, xssverify.ExecutionScriptJS(marker), 1)}, true
	}
	return nil, false
}

// humanAlertPayload mirrors deriveExecPayload's own three recognized
// marker shapes (alertCall/bareTag/jsMarker), but swaps each for a real,
// classic alert(document.cookie) call instead of bbtool's own internal,
// invisible verification probe -- meant for a HUMAN to resubmit into the
// SAME field with their OWN browser and actually watch fire, since
// bbtool's internal marker/flag never displays anything visible when
// pasted by hand (see reflectedxss.humanAlertPayload's own doc comment
// for the full reasoning, identical here).
func humanAlertPayload(payload, marker string) string {
	alertCall := "alert('" + marker + "')"
	if strings.Contains(payload, alertCall) {
		return strings.Replace(payload, alertCall, "alert(document.cookie)", 1)
	}
	bareTag := "<" + marker + ">"
	if strings.Contains(payload, bareTag) {
		return strings.Replace(payload, bareTag, "<img src=x onerror=alert(document.cookie)>", 1)
	}
	if jsCall := jsMarker(marker); strings.Contains(payload, jsCall) {
		return strings.Replace(payload, jsCall, "alert(document.cookie)", 1)
	}
	return payload
}

// domExecPayload builds the execution probe resubmitted for the Stored
// DOM XSS fallback (see submitAndCheck's own use, below) -- an
// intentionally-broken <img>, not xssverify.ExecutionScript's own
// <script> tag: the fallback's own vulnerable rendering path inserts
// the stored value via a client-side DOM API (typically innerHTML --
// see domTagName's own doc comment), and a real browser deliberately
// NEVER executes a <script> element created that way, regardless of
// whether the underlying bug is genuinely, fully exploitable -- a
// <script>-shaped probe would always silently fail to confirm here,
// wrongly downgrading a real exploit to Medium every time. An onerror
// handler on a deliberately-broken image, in contrast, DOES fire when
// the browser parses and inserts a real <img> element via innerHTML
// (the browser still attempts to load its src and dispatches the error
// event exactly like markup present in the original response), so this
// probe shape stays valid proof of execution across both the raw-HTML
// and DOM-insertion rendering paths.
func domExecPayload(marker string) string {
	return `<img src="bbtool-dom-xss-probe-nonexistent" onerror="` + xssverify.ExecutionScriptJS(marker) + `">`
}

// testableFields returns the name of every field in form that's a
// realistic stored-XSS injection target: not one of submit/button/file/
// hidden/checkbox/radio (structural, never free text a user types), not
// empty, and not a credential field (see htmlform.Input.IsCredentialField's
// own doc comment) -- a form reached during the authenticated crawl is
// routinely the logged-in account's own edit-profile/change-password
// page, and overwriting ITS password/pre-filled email/username with an
// XSS marker would silently change the scan's own login credentials
// mid-scan. Order matches the form's own field order; a duplicate name
// (rare, but the HTML spec allows it) is only listed once.
func testableFields(form htmlform.Form) []string {
	seen := map[string]bool{}
	var out []string
	for _, in := range form.Inputs {
		switch in.Type {
		case "submit", "button", "file", "hidden", "checkbox", "radio":
			continue
		}
		if in.IsCredentialField() {
			continue
		}
		if in.Name == "" || seen[in.Name] {
			continue
		}
		seen[in.Name] = true
		out = append(out, in.Name)
	}
	return out
}

// urlLikeBystanderName reports whether a field's own name suggests it
// holds a URL even though nothing in its parsed Type says so -- common
// for a "website"/"homepage" field declared type="text" with only a
// client-side-only pattern="(http:|https:).+" attribute (htmlform.Input
// doesn't capture pattern at all -- SyntheticValue's own doc comment
// deliberately rules out trying to satisfy an arbitrary regex). Found
// live: PortSwigger's own "Stored XSS into HTML context with nothing
// encoded" lab does exactly this, and its backend enforces that pattern
// SERVER-side too ("Invalid website." / HTTP 400) -- a bystander value
// of the generic "test" text SyntheticValue would otherwise return
// rejects the ENTIRE submission before the real target field (e.g.
// "comment") is ever stored at all. Deliberately narrow/name-based, not
// a general pattern-solver -- same spirit as SyntheticValue's own type-
// based heuristics, just keyed on name instead of type for the one case
// type can't see.
func urlLikeBystanderName(name string) bool {
	lower := strings.ToLower(name)
	for _, kw := range []string{"url", "website", "homepage", "link"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// bystanderValue picks a realistic value for a field NOT under test in
// this submission -- in.SyntheticValue()'s own type-aware guess, upgraded
// for the urlLikeBystanderName case above.
func bystanderValue(in htmlform.Input) string {
	if urlLikeBystanderName(in.Name) && (in.Type == "" || in.Type == "text" || in.Type == "search") {
		v := "https://example.com"
		if in.MaxLength > 0 && len(v) > in.MaxLength {
			v = v[:in.MaxLength]
		}
		return v
	}
	return in.SyntheticValue()
}

// buildSubmissionData maps form's fields to a submittable url.Values:
// targetField gets value (the payload under test), every OTHER visible/
// text-like field gets a realistic bystanderValue (simulating a real
// user filling in the rest of the form normally), and every submit/
// button/file/hidden/checkbox/radio field keeps its own synthesized/
// default value. found is false when targetField isn't actually present
// in form at all.
//
// Testing ONE field at a time like this (rather than the whole form's
// worth of visible fields all set to the payload in a single request, as
// this package used to do) is deliberate: found live on the same
// PortSwigger lab above -- stuffing the payload into name/website/email
// TOGETHER made the backend reject the whole submission on email format
// alone ("Invalid email address", HTTP 400), so the genuinely vulnerable
// "comment" field was NEVER actually tested at all, and the scan
// reported no stored XSS on a lab whose entire point is that exact bug.
// A real attacker fills every OTHER field with something that will pass
// validation and puts the payload in ONLY the one field they're
// targeting -- this now does the same, mirroring how this project's
// sibling reflectedxss package already tests one field at a time.
func buildSubmissionData(form htmlform.Form, targetField, value string) (data url.Values, found bool) {
	data = url.Values{}
	for _, in := range form.Inputs {
		switch in.Type {
		case "submit", "button", "file", "hidden", "checkbox", "radio":
			data.Set(in.Name, in.SyntheticValue())
			continue
		}
		if in.Name == targetField {
			data.Set(in.Name, value)
			found = true
			continue
		}
		// Never invent a synthetic value for a credential field (see
		// htmlform.Input.IsCredentialField) -- testableFields already
		// keeps one from ever being targetField itself, but this is the
		// SEPARATE function that actually builds the submitted request
		// data for every OTHER (bystander) field, and it was found live
		// (2026-09-28 re-audit) to have no guard of its own at all:
		// bystanderValue() falls through to in.SyntheticValue(), whose
		// password case returns a literal test string for an EMPTY
		// password field -- submitting that alongside an unrelated
		// field's XSS payload would silently overwrite the logged-in
		// account's real password on any multi-field edit-profile form.
		if in.IsCredentialField() {
			data.Set(in.Name, in.Value)
			continue
		}
		data.Set(in.Name, bystanderValue(in))
	}
	return data, found
}

// buildSparseSubmissionData is buildSubmissionData's own fallback
// sibling (see submitAndCheckWithManualPoC's own doc comment for why
// both get tried): identical in every way except every bystander
// field -- the ones buildSubmissionData fills with a realistic
// bystanderValue -- is left completely EMPTY instead. A hidden field
// (a CSRF token, an action discriminator) stays at its own real page
// value in both variants, same as a credential field -- blanking it
// changes WHAT is being submitted, not how complete the submission is.
func buildSparseSubmissionData(form htmlform.Form, targetField, value string) (data url.Values, found bool) {
	data = url.Values{}
	for _, in := range form.Inputs {
		switch in.Type {
		case "submit", "button", "file", "hidden", "checkbox", "radio":
			data.Set(in.Name, in.SyntheticValue())
			continue
		}
		if in.Name == targetField {
			data.Set(in.Name, value)
			found = true
			continue
		}
		if in.IsCredentialField() {
			data.Set(in.Name, in.Value)
			continue
		}
		data.Set(in.Name, "")
	}
	return data, found
}

// submitForm performs one real submission of data to actionURL via
// method, discarding the response body but keeping its status code --
// shared by both the initial heuristic submission and
// reverifyExecution's second, real-execution-probe submission below.
// The status code lets a caller notice a server-side validation
// rejection (see submitAndCheck's own use) instead of silently checking
// for a payload that was never actually stored.
func submitForm(ctx context.Context, client *http.Client, actionURL, method string, data url.Values) (statusCode int, err error) {
	var req *http.Request
	if method == http.MethodGet {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, actionURL+"?"+data.Encode(), nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, actionURL, strings.NewReader(data.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	resp.Body.Close()
	return resp.StatusCode, nil
}

// reverifyExecution re-submits form a SECOND time -- this time with
// execPayload (a real, minimal execution probe, not the harmless
// marker/alert() call that only proved unescaped storage) -- then
// loads checkURL in a real headless browser and reports whether the
// probe actually ran. false for any failure along the way (a nil
// verifier, the re-submission itself failing, ...): "not confirmed",
// never a guess.
//
// buildData MUST be whichever of buildSubmissionData/
// buildSparseSubmissionData actually produced the original
// confirmation (passed through from submitAndCheckOnce's own caller) --
// re-submitting with the OTHER bystander-field strategy than the one
// that worked could hit an entirely different code path (e.g. a
// validation-error page this probe was never confirmed against),
// silently failing to re-verify a genuinely confirmed finding.
func reverifyExecution(ctx context.Context, client *http.Client, actionURL, method string, form htmlform.Form, targetField string, execPayloads []string, checkURL string, verifier *xssverify.Verifier, token string, buildData func(form htmlform.Form, targetField, value string) (url.Values, bool)) (bool, []byte) {
	if verifier == nil {
		return false, nil
	}
	for _, execPayload := range execPayloads {
		if ctx.Err() != nil {
			return false, nil
		}
		data, found := buildData(form, targetField, execPayload)
		if !found {
			continue
		}
		if status, err := submitForm(ctx, client, actionURL, method, data); err != nil || status >= 400 {
			continue
		}
		if confirmed, shot := verifier.ConfirmGET(ctx, checkURL, token); confirmed {
			return true, shot
		}
	}
	return false, nil
}

// submitAndCheck submits submitValue into every visible field of form,
// then checks pageURL plus otherPages (bounded to maxPagesToRecheck)
// for checkValue surviving per confirmFn (storedConfirmed for most
// techniques; storedConfirmedSkippingCommentStrip for one whose own
// text would otherwise be deleted by the generic comment-stripping
// pass -- see sanitizerBypassTechnique.skipCommentStrip). submitValue
// and checkValue are the SAME string for every technique that checks
// its own literal payload surviving verbatim; they differ only for a
// technique like TestDangerousSchemeLink, which submits rich-text
// SOURCE SYNTAX (markdown/BBCode) but must check for the TRANSFORMED
// output the formatter produces from it, not the source text itself.
// marker is checkValue's own random marker, needed to derive a real
// execution-probe variant (see deriveExecPayload) once a match is
// found -- verifier (nil-safe) is then used to independently confirm
// that probe actually executes in a real headless browser before
// deciding severity: SeverityCritical/Exploited:true when confirmed,
// SeverityMedium/Exploited:false when execution-verification applies
// but didn't confirm, or the original, unconditional SeverityHigh/
// Exploited:true when this candidate's shape has no verifiable
// execution mechanism at all (see deriveExecPayload's doc comment).
// titleFmt takes the resolved action URL; descFn is called with
// (actionURL, checkURL, location, execNote) to build the finding's
// description once a match is found. requireExecProof (see
// sanitizerBypassTechnique.requireExecProof's own doc comment) is true
// for a technique whose confirmFn is too weak, on its own, to safely
// report even at the conservative SeverityMedium/Exploited:false --
// unlike every other technique (which still reports at that lower
// severity when real execution can't be confirmed), a requireExecProof
// technique produces NOTHING for a checkURL that doesn't independently
// confirm real execution, trying the next checkURL instead of settling
// for a heuristic-only result. domTagName (empty for most techniques --
// see its own use below) is the bare custom-element tag name to also
// check for as a REAL, LIVE DOM element via
// xssverify.ConfirmMarkerRendered when confirmFn finds nothing in the
// raw HTML source at all -- see that method's own doc comment for why
// this is the one way to catch "stored DOM XSS" (PortSwigger's own lab
// of that name): a value this plain-HTTP-client check can never see
// because some OTHER page's client-side JS fetches and renders it via
// a separate API call the initial HTML response never contains at all.
// Only the plain bare-tag baseline technique passes this (its payload
// IS a single, cleanly tag-name-shaped marker); every curated
// sanitizer-bypass/link-scheme technique's payload is a more elaborate
// construct that doesn't map onto a single tag-name check the same way,
// so they leave this empty and skip the fallback entirely. targetField
// is the one field this attempt's payload goes into -- every other
// field is filled with a realistic bystanderValue instead (see
// buildSubmissionData's own doc comment for why: a payload landing in
// EVERY field at once can trip an unrelated field's own server-side
// validation and get the whole submission rejected before the actually-
// vulnerable field is ever tested).
func submitAndCheck(ctx context.Context, client *http.Client, pageURL string, form htmlform.Form, targetField, submitValue, checkValue, marker string, otherPages []string, verifier *xssverify.Verifier, onAttempt func(string), confirmFn func(body, contentType, payload string) bool, requireExecProof bool, domTagName string, titleFmt string, descFn func(actionURL, checkURL, location, execNote string) string) []Finding {
	return submitAndCheckWithManualPoC(ctx, client, pageURL, form, targetField, submitValue, checkValue, marker, otherPages, verifier, onAttempt, confirmFn, requireExecProof, domTagName, titleFmt, descFn, "", false, false)
}

// submitAndCheckWithManualPoC is submitAndCheck's own full implementation,
// taking one extra parameter manualPoC only needed by the (structurally
// proven but not real-browser exec-verifiable, e.g. click-only) callers
// whose own checkValue isn't already a working, real alert()-based
// payload a human could paste/click directly -- appended to the
// unconditional-Exploited:true branch's execNote, since that's the one
// path deriveExecPayload/humanAlertPayload's substitution never runs for
// at all (verifiable=false). Every other caller passes "" and behaves
// exactly as before.
//
// Tries buildSubmissionData's own realistic-bystander-value strategy
// first, then buildSparseSubmissionData (every bystander field left
// EMPTY instead) only as a fallback when the first attempt found
// nothing -- a classic "sticky form" server (redisplays previously-
// entered values, unescaped, ONLY on its own validation-error path,
// e.g. "Name is required") never reaches that code path at all when
// every field validates successfully, which a fully realistic
// submission always does by design. Found live (2026-10-08,
// sipower.us): a real, manually-confirmed reflected XSS in a contact
// form's Message field -- the identical payload produced ZERO
// reflection with every bystander field filled in (hits the success
// path, which never echoes anything), confirmed side by side against
// the real target. Neither strategy subsumes the other (a genuinely
// STORED value, this package's whole reason to exist, routinely
// requires passing validation to ever be persisted at all), so both
// get tried, same "plain payload first, fallback variant only on
// failure" shape this project's ssti/blindsqli/reflectedxss packages
// already use.
//
// anchorClickExecVerify, when true, means submitValue/checkValue is a
// clickable javascript:/vbscript: anchor whose href embeds THIS attempt's
// own ExecutionScriptJS(marker) flag (see linkscheme.go's
// TestDangerousSchemeLink). deriveExecPayloads returns verifiable=false
// for that shape (a javascript: href never auto-fires on load), so the
// ordinary exec-verification path never runs for it -- instead, in the
// verifiable=false branch below, the stored page is re-opened and a real
// victim click on that exact anchor is simulated
// (xssverify.ConfirmAnchorClick). A confirmed click-execution upgrades
// the structural (High-severity) anchor to execution-confirmed Critical/
// Exploited:true; NO confirmation keeps the High severity but leaves
// Exploited:false -- a surviving dangerous anchor is strong structural
// proof, but execution is never CLAIMED without an observed click. Every
// other caller passes false for both flags and behaves exactly as before.
//
// structuralInjectionOnly marks a technique whose surviving construct is a
// real, unescaped but NON-EXECUTING structural HTML injection (a stored
// <base href> tag): it is graded low-severity and Exploited:false and is
// never titled/described as XSS -- see submitAndCheckOnce's own grading.
func submitAndCheckWithManualPoC(ctx context.Context, client *http.Client, pageURL string, form htmlform.Form, targetField, submitValue, checkValue, marker string, otherPages []string, verifier *xssverify.Verifier, onAttempt func(string), confirmFn func(body, contentType, payload string) bool, requireExecProof bool, domTagName string, titleFmt string, descFn func(actionURL, checkURL, location, execNote string) string, manualPoC string, anchorClickExecVerify bool, structuralInjectionOnly bool) []Finding {
	if out := submitAndCheckOnce(ctx, client, pageURL, form, targetField, submitValue, checkValue, marker, otherPages, verifier, onAttempt, confirmFn, requireExecProof, domTagName, titleFmt, descFn, manualPoC, anchorClickExecVerify, structuralInjectionOnly, buildSubmissionData, "other fields filled with realistic values"); len(out) > 0 {
		return out
	}
	if ctx.Err() != nil {
		return nil
	}
	return submitAndCheckOnce(ctx, client, pageURL, form, targetField, submitValue, checkValue, marker, otherPages, verifier, onAttempt, confirmFn, requireExecProof, domTagName, titleFmt, descFn, manualPoC, anchorClickExecVerify, structuralInjectionOnly, buildSparseSubmissionData, "every other field left empty -- may trigger a validation-error/incomplete-submission path some apps only echo or store raw input on")
}

func submitAndCheckOnce(ctx context.Context, client *http.Client, pageURL string, form htmlform.Form, targetField, submitValue, checkValue, marker string, otherPages []string, verifier *xssverify.Verifier, onAttempt func(string), confirmFn func(body, contentType, payload string) bool, requireExecProof bool, domTagName string, titleFmt string, descFn func(actionURL, checkURL, location, execNote string) string, manualPoC string, anchorClickExecVerify bool, structuralInjectionOnly bool, buildData func(form htmlform.Form, targetField, value string) (url.Values, bool), bystanderDescription string) []Finding {
	actionURL, err := form.ResolveAction(pageURL)
	if err != nil {
		actionURL = pageURL
	}
	method := strings.ToUpper(strings.TrimSpace(form.Method))
	if method == "" {
		method = http.MethodPost
	}

	data, found := buildData(form, targetField, submitValue)
	if !found {
		return nil
	}

	if onAttempt != nil {
		onAttempt("submitting stored-XSS payload " + submitValue + " into field " + targetField + " (" + bystanderDescription + ") at " + actionURL)
	}
	status, err := submitForm(ctx, client, actionURL, method, data)
	if err != nil {
		return nil
	}
	if status >= 400 {
		// The server itself rejected this submission -- most likely
		// server-side validation on a DIFFERENT (bystander) field that
		// urlLikeBystanderName's own narrow heuristic didn't anticipate.
		// Nothing was actually stored, so checking for the payload below
		// would only ever find nothing; say so plainly instead of quietly
		// reporting "no stored XSS" as if a real test had run.
		if onAttempt != nil {
			onAttempt(fmt.Sprintf("server rejected the submission (HTTP %d) -- likely server-side validation on a bystander field, skipping this attempt", status))
		}
		return nil
	}

	checkPages := append([]string{pageURL}, otherPages...)
	if len(checkPages) > maxPagesToRecheck {
		checkPages = checkPages[:maxPagesToRecheck]
	}

	var out []Finding
	for _, checkURL := range checkPages {
		if ctx.Err() != nil {
			break
		}
		if onAttempt != nil {
			onAttempt("checking " + checkURL + " for the stored payload")
		}
		body, contentType, raw, err := fetchBody(ctx, client, checkURL)
		if err != nil {
			continue
		}
		if confirmFn(body, contentType, checkValue) {
			same := checkURL == pageURL
			location := "the same page"
			if !same {
				location = "a different, already-known page"
			}

			severity, exploited, execNote := SeverityHigh, true, ""
			var screenshot []byte
			switch {
			case structuralInjectionOnly:
				// A real, unescaped but NON-EXECUTING structural HTML
				// injection (a stored <base href> tag): it survives the
				// sanitizer and is a genuine bug worth fixing, but it runs no
				// script by itself. It must never be graded as XSS or marked
				// Exploited without separately demonstrated code-execution
				// impact, so it is capped at Low/Exploited:false here (the
				// caller supplies a non-XSS title/description for it).
				severity, exploited = SeverityLow, false
				execNote = " This is a non-executing structural HTML injection: the tag survives unescaped (a real sanitizer " +
					"gap worth fixing), but it runs no script on its own, so it is reported as HTML injection rather than XSS " +
					"and is not marked as an exploited finding without separately demonstrated impact."

			case anchorClickExecVerify:
				// checkValue is a real, unescaped javascript:/vbscript: anchor
				// whose href embeds THIS attempt's own ExecutionScriptJS flag
				// (linkscheme.go's TestDangerousSchemeLink, and the entity-
				// encoded-scheme sanitizer-bypass technique). The surviving
				// anchor is strong STRUCTURAL proof, so severity stays High --
				// but such a href only ever fires on a real CLICK, never
				// automatically, so Exploited stays FALSE unless a simulated
				// real victim click (ConfirmAnchorClick; its
				// ClickInjectedProbesIfPresent keeps the dangerousActionWords
				// guard, so a pre-existing dangerous control the href might
				// have landed in is never clicked) actually executes it, which
				// raises this to Critical/Exploited:true with a real
				// screenshot of the executed page.
				exploited = false
				if verifier != nil {
					if onAttempt != nil {
						onAttempt("re-verifying the stored javascript: anchor at " + checkURL + " by simulating a real victim click in a headless browser")
					}
					if confirmed, shot := verifier.ConfirmAnchorClick(ctx, checkURL, marker); confirmed {
						exploited = true
						screenshot = shot
						severity = SeverityCritical
						execNote = " Independently re-verified in a real headless browser: loading the stored page and " +
							"simulating a real victim click on the injected javascript: anchor actually EXECUTED JavaScript " +
							"(confirmed via real window state, not just the surviving href string) -- a fully proven, one-" +
							"click exploit."
						if manualPoC != "" {
							execNote += " Manual PoC (resubmit the same link syntax into the " + targetField + " field with a " +
								"real payload, then click the resulting link yourself -- a real alert() popup confirms it): " + manualPoC
						}
					}
				}
				if !exploited {
					execNote = " The injected javascript: anchor survived unescaped (strong structural proof of a missing " +
						"URI-scheme restriction), but its execution was NOT independently observed -- a headless-browser click " +
						"check being unavailable in this environment, or a Content-Security-Policy blocking it, are the common " +
						"reasons. Treat execution as unconfirmed until manually verified."
					if manualPoC != "" {
						execNote += " Manual PoC (resubmit this into the " + targetField + " field yourself, then click the " +
							"resulting link -- a real alert() popup confirms it): " + manualPoC
					}
				}

			default:
				if execPayloads, verifiable := deriveExecPayloads(checkValue, marker); verifiable {
					if onAttempt != nil {
						onAttempt("re-verifying stored XSS at " + checkURL + " with a real headless browser")
					}
					confirmedExec, shot := reverifyExecution(ctx, client, actionURL, method, form, targetField, execPayloads, checkURL, verifier, marker, buildData)
					switch {
					case confirmedExec:
						screenshot = shot
						severity, exploited = SeverityCritical, true
						execNote = " Independently re-verified in a real headless browser: resubmitting with a real, minimal " +
							"execution probe in place of the marker, then reloading the stored page, actually EXECUTED " +
							"JavaScript (confirmed via real DOM/window state, not just text matching) -- this is a fully " +
							"proven, real exploit. Manual PoC (resubmit this into the " + targetField + " field yourself -- a " +
							"real alert() popup when the page reloads confirms it): " + humanAlertPayload(checkValue, marker)
					case requireExecProof:
						// This technique's confirmFn is too weak on its own (see
						// requireExecProof's own doc comment) -- try the next
						// checkURL instead of settling for a heuristic-only
						// result at this one.
						continue
					default:
						severity, exploited = SeverityMedium, false
						execNote = " This has NOT been independently confirmed to execute in a real browser: resubmitting " +
							"with a real execution probe and reloading the stored page did not observe it run (a Content-" +
							"Security-Policy blocking inline scripts/event handlers is the most common reason, but a " +
							"headless-browser check being unavailable in this environment is another). The unescaped/" +
							"bypassed storage itself is still a real bug worth fixing -- but treat this as unconfirmed until " +
							"manually verified."
					}
				}
				// A verifiable==false, non-anchor, non-structural payload (no
				// such case exists today -- base-tag and the javascript:
				// anchors are handled by the cases above) keeps the original
				// SeverityHigh/Exploited:true structural floor.
			}

			// Mandatory-screenshot policy applies to confirmed/Exploited:true
			// findings only; a structural-floor Exploited:false result does
			// not force a capture.
			if exploited && screenshot == nil && verifier != nil {
				screenshot = verifier.Screenshot(ctx, checkURL)
			}

			out = append(out, Finding{
				Title:       fmt.Sprintf(titleFmt, actionURL),
				Severity:    severity,
				Exploited:   exploited,
				Description: descFn(actionURL, checkURL, location, execNote),
				Evidence:    checkValue,
				// The request that RETRIEVES the page showing the stored
				// payload is captured, not the original submission -- it's
				// the one that directly proves the bug when replayed.
				URL: checkURL, RawRequest: raw,
				Screenshot: screenshot,
			})
			break // one confirmed location is enough evidence for this form
		}

		// Stored DOM XSS fallback: the marker isn't anywhere in this
		// page's raw HTML source at all (confirmFn already said so
		// above), but this page's OWN client-side JS might still fetch
		// and render it via a separate API call this plain HTTP client
		// never evaluates -- see domTagName's own doc comment. A real,
		// live DOM element existing is deterministic proof the injection
		// point itself is real and unescaped -- but, exactly like the
		// sibling raw-HTML-source path just above, that alone is NOT yet
		// proof a real browser would actually EXECUTE anything there
		// (the client-side rendering call might use a safe DOM API
		// elsewhere, or a CSP might block what would otherwise run) --
		// so this now demands the same independent execution-probe
		// confirmation before ever claiming Critical/Exploited:true,
		// downgrading to Medium/Exploited:false otherwise. Found live:
		// the original version of this fallback reported unconditional
		// Critical/Exploited:true from DOM presence alone, with its own
		// comment explicitly noting "no further downgrade path" --
		// inconsistent with the sibling path's own discipline for the
		// exact same evidentiary strength (a tag surviving unescaped
		// somewhere the browser parses it).
		if domTagName != "" && verifier != nil {
			if onAttempt != nil {
				onAttempt("checking " + checkURL + " for the stored marker rendered in the live DOM (client-side JS, not just the raw HTML source)")
			}
			// Plain live-DOM check first (the common, cheaper case); if the
			// marker isn't rendered on plain page load, fall through to the
			// reveal-click fallback exactly as apiendpoint.go already does --
			// stored content is routinely gated behind a safe, read-only
			// "view details"/"see more" interaction (a product card opening a
			// details dialog, an accordion row) and never enters the DOM
			// until then. The reveal targeting is already allowlist- and
			// dangerousActionWords-guarded (see
			// ConfirmMarkerRenderedAfterReveal), so this adds no new FP
			// surface.
			domRendered := verifier.ConfirmMarkerRendered(ctx, checkURL, domTagName)
			if !domRendered {
				if onAttempt != nil {
					onAttempt("checking " + checkURL + " for the stored marker rendered live in the DOM after a safe, read-only reveal click (e.g. a product card opening a details view)")
				}
				domRendered = verifier.ConfirmMarkerRenderedAfterReveal(ctx, checkURL, domTagName)
			}
			if domRendered {
				same := checkURL == pageURL
				location := "the same page"
				if !same {
					location = "a different, already-known page"
				}

				severity, exploited, execNote := SeverityMedium, false, " This has NOT been independently confirmed to "+
					"execute in a real browser: resubmitting with a real execution probe and reloading the page did not "+
					"observe it run (a Content-Security-Policy blocking inline event handlers is the most common reason, "+
					"but the client-side rendering call using a safe DOM API for THIS specific probe shape, or a headless-"+
					"browser check being unavailable in this environment, are others). The unescaped client-side rendering "+
					"itself is still a real bug worth fixing -- but treat this as unconfirmed until manually verified."
				var screenshot []byte
				if onAttempt != nil {
					onAttempt("re-verifying stored DOM XSS at " + checkURL + " with a real headless browser")
				}
				confirmedExec, shot := reverifyExecution(ctx, client, actionURL, method, form, targetField, []string{domExecPayload(marker)}, checkURL, verifier, marker, buildData)
				if confirmedExec {
					screenshot = shot
					severity, exploited = SeverityCritical, true
					execNote = " Independently re-verified in a real headless browser: resubmitting with a real, minimal " +
						"execution probe (an intentionally-broken image whose onerror handler still fires even when " +
						"inserted via the same client-side rendering call, unlike a <script> tag) in place of the marker, " +
						"then reloading the page, actually EXECUTED JavaScript (confirmed via real DOM/window state, not " +
						"just tag presence) -- this is a fully proven, real exploit. Manual PoC (resubmit this into the " +
						targetField + " field yourself -- a real alert() popup when the page reloads confirms it): " +
						"<img src=x onerror=alert(document.cookie)>"
				}

				out = append(out, Finding{
					Title:     fmt.Sprintf("Stored DOM-based Cross-Site Scripting (XSS) via form at %s", actionURL),
					Severity:  severity,
					Exploited: exploited,
					Description: fmt.Sprintf("Submitting %s (a fake, non-existent HTML tag used purely as an unambiguous "+
						"marker) into every visible field of the form at %s did NOT show up anywhere in %s's raw HTML "+
						"response -- but loading that page in a real browser found it rendered as a REAL, live DOM "+
						"element anyway. This page's own client-side JavaScript fetches the stored value separately "+
						"(a JSON/API call the initial HTML response never contains at all) and inserts it into the DOM "+
						"unsanitized -- a plain HTTP client (or a server-side-rendering-only check) can never see this "+
						"class of bug, since the vulnerable code only ever runs in a real browser, after the page has "+
						"already loaded.%s", checkValue, actionURL, location, execNote),
					Evidence:   fmt.Sprintf("document.getElementsByTagName(%q).length > 0 after loading %s in a real browser (marker absent from the raw HTTP response)", domTagName, checkURL),
					URL:        checkURL,
					Screenshot: screenshot,
				})
				break
			}
		}
	}
	return out
}
