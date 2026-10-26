package ssti

import (
	"context"
	"fmt"
	"strings"
)

// wafBypassPayloadFamilies are obfuscated variants of payloadFamilies'
// own syntax families, tried ONLY as a fallback once every plain
// family has already failed to confirm anything for a given parameter/
// field -- mirrors sqlmap.go's own "retry once with WAF-evasion tamper
// scripts, only after the plain attempt fails" fallback design (see
// its doc comment), and ssrf/bypass.go's/xxe.go's own curated
// obfuscated-payload fallbacks. Real, documented SSTI WAF-bypass
// technique families (PortSwigger's SSTI methodology), not invented:
//
//   - Whitespace-padded expressions ("{{ 7 * 7 }}" instead of
//     "{{7*7}}") defeat a WAF regex anchored to the tight, no-space
//     form a naive blacklist commonly uses.
//   - Parenthesized operands ("{{(7)*(7)}}") defeat a WAF regex
//     expecting bare digits immediately adjacent to the operator.
//   - Statement-block-then-print ("{% set r=7*7 %}{{r}}" for Jinja2/
//     Twig, "<#assign r=7*7>${r}" for Freemarker) is a genuinely
//     DIFFERENT syntax shape from the inline expression form -- a WAF
//     blacklisting only "{{...}}"/"${...}" inline arithmetic would miss
//     this entirely, since the actual multiplication never appears
//     inside a "{{ }}"/"${ }" delimiter pair at all in the request.
//
// Every variant still relies on the exact same "the computed product
// must appear in the response" proof mechanism payloadFamilies does --
// this only changes how the SAME underlying expression is spelled in
// the request, never what counts as confirmed.
var wafBypassPayloadFamilies = []payloadFamily{
	{"Jinja2/Twig/Django-template-style {{ }} (whitespace-padded)", func(a, b int) string { return fmt.Sprintf("{{ %d * %d }}", a, b) }},
	{"Jinja2/Twig/Django-template-style {{ }} (parenthesized operands)", func(a, b int) string { return fmt.Sprintf("{{(%d)*(%d)}}", a, b) }},
	{"Jinja2/Twig statement-block {% set %} then print", func(a, b int) string { return fmt.Sprintf("{%% set sstiCheck=%d*%d %%}{{sstiCheck}}", a, b) }},
	{"Freemarker/JSP-EL/Velocity-style ${ } (whitespace-padded)", func(a, b int) string { return fmt.Sprintf("${ %d * %d }", a, b) }},
	{"Freemarker <#assign> statement then print", func(a, b int) string { return fmt.Sprintf("<#assign sstiCheck=%d*%d>${sstiCheck}", a, b) }},
	{"ERB (Ruby) <%= %> (parenthesized operands)", func(a, b int) string { return fmt.Sprintf("<%%= (%d)*(%d) %%>", a, b) }},
	{"Smarty { } (whitespace-padded)", func(a, b int) string { return fmt.Sprintf("{ %d * %d }", a, b) }},
}

// sstiConfirmResult is one confirmed match from tryPayloadFamilies:
// which family/payload/raw-request produced it, so the caller can
// build a Finding and (for the plain-family pass only) attempt RCE
// escalation exactly as before.
type sstiConfirmResult struct {
	family  payloadFamily
	payload string
	rawReq  string
}

// tryPayloadFamilies is testQueryParams'/testForm's shared per-family
// attempt+confirm+reproduce loop, extracted so it can run twice (the
// plain families, then -- only if that finds nothing -- the obfuscated
// fallback) without duplicating the confirmation logic itself. send
// performs one request with payload substituted into the field/param
// under test and returns (body, capturedRawRequest, error); attemptMsg
// builds the onAttempt log line for a given family. Confirmation logic
// (marker present in response + absent from baseline + reproduced on a
// second independent request) is byte-for-byte the same as before this
// refactor -- unchanged from testQueryParams'/testForm's own prior
// inline loops.
// controlValue is an inert string substituted for the real payload in
// tryPayloadFamilies' own final confirmation gate -- see its doc
// comment for the live false positive (2026-10-04, help.slice.bank.in's
// "matchcase" query parameter) this closes. It must never itself
// resemble template syntax (no {{ }}/${ }/<%= %>/{ } delimiters) so no
// engine, however permissive, could evaluate it to anything --
// including, by sheer chance, the marker itself.
const controlValue = "bbtool-ssti-baseline-control-not-a-template-expression"

// tryPayloadFamilies is testQueryParams'/testForm's shared per-family
// attempt+confirm+reproduce loop, extracted so it can run twice (the
// plain families, then -- only if that finds nothing -- the obfuscated
// fallback) without duplicating the confirmation logic itself. send
// performs one request with payload substituted into the field/param
// under test and returns (body, capturedRawRequest, error); attemptMsg
// builds the onAttempt log line for a given family.
func tryPayloadFamilies(ctx context.Context, families []payloadFamily, a, b int, marker, baselineBody string, send func(payload string) (respBody, rawReq string, err error), attemptMsg func(fam payloadFamily) string, onAttempt func(string)) *sstiConfirmResult {
	for _, fam := range families {
		if ctx.Err() != nil {
			return nil
		}
		payload := fam.build(a, b)
		if onAttempt != nil {
			onAttempt(attemptMsg(fam))
		}
		respBody, raw, err := send(payload)
		if err != nil {
			continue
		}
		if !strings.Contains(respBody, marker) || strings.Contains(baselineBody, marker) {
			continue
		}
		// Reproduce on a second, independent request before trusting
		// this -- rules out a one-off transient fluke, but NOT ambient
		// page content that is itself stable/cached across repeated
		// requests (see the control check just below for that case).
		respBody2, _, err2 := send(payload)
		if err2 != nil || !strings.Contains(respBody2, marker) {
			continue
		}
		// Found live (2026-10-04, help.slice.bank.in's "matchcase" query
		// parameter, a front-end-only Zendesk/Freshdesk search-widget
		// flag never passed into any server-side template): baselineBody
		// is a SINGLE snapshot of the page taken once, before this whole
		// page's entire check battery started -- by the time THIS
		// param/field's attempts run (after whichever other checks ran
		// first), real ambient page content (a "trending"/"recently
		// viewed" widget, a rotating recommendation block, anything a
		// CDN/output cache populates and then serves identically for a
		// while) can have drifted to newly contain the marker as a pure
		// coincidence -- and once it has, it reproduces identically on
		// every request for as long as that cached/ambient state holds,
		// passing the "reproduce on a second request" check above too,
		// even though NOTHING about the response is reacting to the
		// payload at all. Closing the exact live case this was caught
		// on: sending {47*67}, {53*59}, a plain non-template garbage
		// string, and no payload at all (matchcase=1) to this one URL
		// all returned the byte-identical page, already containing
		// "3149" regardless. A control request sent in the SAME time
		// window as the two confirm requests just above -- with an
		// inert value instead of the real payload -- catches this: if
		// the marker shows up even without ever sending the payload at
		// all, it was never evaluation, just ambient/cached content this
		// check happened to collide with.
		controlResp, _, controlErr := send(controlValue)
		if controlErr == nil && strings.Contains(controlResp, marker) {
			continue
		}
		return &sstiConfirmResult{family: fam, payload: payload, rawReq: raw}
	}
	return nil
}
