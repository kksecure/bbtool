// This file covers protocol smuggling: if an SSRF-vulnerable
// parameter's underlying fetcher also accepts gopher://, dict://, or
// similar non-HTTP schemes, an attacker can craft a payload that
// speaks a completely different protocol to an internal service
// (Redis, Memcached, SMTP) reachable only from the server itself --
// turning a "just" SSRF into command injection against that internal
// service. Actually building a working exploit needs to know exactly
// which internal service is listening and its specific wire protocol
// (a Gopherus-generated Redis/Memcached payload, say) -- this project
// has no safe, generic way to guess that, so this check only confirms
// the PRECONDITION (the scheme itself isn't rejected the way an
// obviously-invalid one is) and reports it as evidence to verify
// manually, the same "flag it, don't fake it" pattern already used for
// GraphQL's operation-chaining check and the OAuth/CSRF checks.
package ssrf

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"bbtool/internal/httpcheck"
)

type schemeProbe struct {
	scheme      string
	url         string
	serviceHint string
}

var schemeProbes = []schemeProbe{
	{"gopher", "gopher://127.0.0.1:70/_test", "commonly used to smuggle Redis/Memcached commands (see Gopherus)"},
	{"dict", "dict://127.0.0.1:11211/stat", "Memcached's own protocol; a dict:// URL can issue single commands directly"},
	{"ftp", "ftp://127.0.0.1/", "FTP servers/internal file shares"},
	{"ldap", "ldap://127.0.0.1:389/", "internal LDAP/directory services"},
}

const bogusScheme = "bbtoolinvalidscheme://example.invalid/probe"

// stripReflectedPayload strips every reflected form of payload (raw,
// URL-query-escaped, and alphanumeric-only) out of body -- same
// three-way strip as metadata.go's identical fix, needed here for the
// same reason: a bare scheme name like "gopher" is pure letters, so it
// survives URL-encoding and an alphanumeric-only reduction completely
// unchanged, and would otherwise make a page that reflects its own
// request URL anywhere look like it treats every scheme differently.
func stripReflectedPayload(body, payload string) string {
	stripped := strings.ReplaceAll(body, payload, "")
	stripped = strings.ReplaceAll(stripped, url.QueryEscape(payload), "")
	stripped = strings.ReplaceAll(stripped, alphanumericOnly(payload), "")
	return stripped
}

// testProtocolSchemeParam confirms an OBVIOUSLY-invalid scheme is
// rejected (a cheap early bail-out: if even two back-to-back samples of
// THAT can't agree, the page is hopeless and there's no point trying
// anything further), then checks each real non-HTTP scheme in turn via
// testOneScheme -- which does its OWN tight, freshly-bracketed
// comparison right around each individual scheme attempt, rather than
// reusing this one far-earlier sample. See testOneScheme's own doc
// comment for why that distinction is exactly what a real, live
// (2026-09-24) false positive against viezu-master-files.com needed.
//
// decoyGet mirrors get but targets a DIFFERENT, never-otherwise-used
// parameter name on the exact same page/endpoint -- see
// looksLikeHostWideBlock's own doc comment for the real, live false-
// positive class (2026-10-06, app-api.8slp.net) this exists to rule
// out before trusting any status-code-based signal get produces.
//
// Never returns Exploited=true -- this only identifies a precondition
// worth manual follow-up, since a working exploit needs target-specific
// protocol knowledge this check can't safely assume.
func testProtocolSchemeParam(ctx context.Context, paramName string, get, decoyGet func(string) (fetchResult, string, error)) *Finding {
	quick1, _, err := get(bogusScheme)
	if err != nil {
		return nil // couldn't establish a baseline at all
	}
	quick2, _, err := get(bogusScheme)
	if err != nil {
		return nil
	}
	// Found live (2026-09-10, emails.emizentech.com and
	// project.emizentech.com): a page whose body is non-deterministic on
	// literally every request (a fresh CAPTCHA token, a Cloudflare
	// bot-challenge that varies) makes ANY body comparison worthless
	// before even trying a scheme -- bail out here rather than burning
	// requests on a page that's already proven hopeless.
	if quick1.status != quick2.status || stripReflectedPayload(quick1.body, bogusScheme) != stripReflectedPayload(quick2.body, bogusScheme) {
		return nil
	}

	for _, sp := range schemeProbes {
		if ctx.Err() != nil {
			return nil
		}
		if f := testOneScheme(ctx, paramName, sp, get, decoyGet); f != nil {
			return f
		}
	}
	return nil
}

// bodiesLookSimilar reports whether a and b are close enough to be the
// SAME underlying page/template -- the same tolerant prefix+suffix-
// coverage comparison httpcheck.GroupSimilarCounts already uses to
// dedupe fuzz/sensitive-path hits, reused here instead of this file's
// old plain "==" because a real, data-rich authenticated page (a job
// dashboard, say) legitimately differs by a few incidental bytes
// between any two fetches -- a live timestamp, a request-scoped nonce,
// a notification counter -- that have nothing to do with whichever
// scheme was requested. Exact-string equality treated every one of
// those as "the page changed," which is exactly the same volatile-
// baseline false-positive class this project has already fixed
// (cmdinjection/timing.go, blindsqli/timebased.go, the SSRF metadata
// check) -- this file's own bracket/reproduction discipline guards
// against TIME-based drift, but never against a page that's simply
// never byte-identical to itself in the first place.
func bodiesLookSimilar(a, b string) bool {
	if a == b {
		return true
	}
	counts := httpcheck.GroupSimilarCounts([]int{len(a), len(b)}, []string{a, b})
	return counts[0] >= 2
}

// baselineBracket reports whether two bogus-scheme samples -- taken
// immediately before and immediately after a candidate request -- agree
// with each other (status AND a near-identical stripped body), i.e.
// whether the page was genuinely stable across whatever real time
// elapsed between them. Only a stable bracket is trustworthy to compare
// a candidate against at all.
func baselineBracket(before, after fetchResult) bool {
	return before.status == after.status && bodiesLookSimilar(stripReflectedPayload(before.body, bogusScheme), stripReflectedPayload(after.body, bogusScheme))
}

// candidateDiffers reports whether res looks like a genuinely different
// outcome than baseline. A status-code change is trusted -- a coarse,
// reliable signal unrelated page dynamism (ads, analytics beacons,
// rotating tokens) doesn't produce by accident -- UNLESS res's own body
// reads like a block/noise page (httpcheck.LooksLikeBlockPage), not
// real application content. Found live (2026-10-19, the real Intigriti
// "Halloween Store" challenge): under this project's own concurrent
// request load, a connection-reuse desync on the target's backend
// produced a one-off 501 "Unsupported method" protocol-error page for
// an otherwise perfectly ordinary request -- a pure transport-layer
// accident with nothing to do with the scheme/payload under test, but
// still a genuine status-code CHANGE from the 200 baseline, which this
// function's own "always trusted" fast path would otherwise accept
// immediately with no further scrutiny at all (unlike the weaker same-
// status/different-body path just below, which already requires
// reproduction on a second independently-bracketed trial). When status
// matches, the body is compared with candidatePayload's own reflected
// form (raw/URL-encoded/alphanumeric-only) stripped out first -- found
// live (2026-09-08, cpanel.viezu.com): a page that reflects the current
// request's own query string ANYWHERE (a "return to" field, a canonical
// link, an error banner) naturally produces a byte-different body for
// two payloads that are simply different TEXT, regardless of whether
// the fetcher ever treated either scheme differently.
func candidateDiffers(res fetchResult, candidatePayload string, baseline fetchResult, baselineStripped string) bool {
	if res.status != baseline.status {
		return !httpcheck.LooksLikeBlockPage(res.body)
	}
	return !bodiesLookSimilar(stripReflectedPayload(res.body, candidatePayload), baselineStripped)
}

// testOneScheme checks a single non-HTTP scheme (sp) for paramName.
//
// Found live (2026-09-24, viezu-master-files.com): the previous version
// of this whole check compared every scheme in schemeProbes against ONE
// baseline sampled once, up front, before the scheme-probe loop even
// started. Real elapsed time -- a politeness delay per candidate, times
// up to 4 schemes, times however many OTHER parameters this same page's
// SSRF checks already burned through first -- passes between that
// baseline and each later scheme attempt. A page whose body has
// anything time-sensitive in it (a rotating CDN/WAF request-ID, a
// cache-generation timestamp) that happens to stay identical across the
// baseline's own two back-to-back samples can still drift by the time a
// scheme is actually tested minutes later -- the exact same underlying
// failure class as the cpanel.viezu.com and emizentech.com false
// positives already fixed here, just manifesting on a LONGER timescale
// neither of those fixes checked for. Every one of six "gopher scheme"
// findings against viezu-master-files.com showed baseline status 404
// and candidate status 404 -- IDENTICAL -- with the finding fired
// purely off a body difference against a baseline that was, by the time
// gopher was actually tried, stale.
//
// The fix: sample a fresh baseline immediately before AND immediately
// after the candidate request (baselineBracket), bracketing it tightly
// enough that real elapsed time is milliseconds, not minutes. If that
// bracket itself doesn't agree, the page just isn't stable enough to
// trust HERE, regardless of what the far-earlier top-level baseline
// showed -- skip this scheme rather than risk another false positive.
// A genuine status-code change is trusted on this first bracketed trial
// alone (see candidateDiffers' own doc comment for why). The weaker
// same-status/different-body signal is additionally required to
// reproduce on a SECOND, independently-bracketed trial before being
// trusted at all -- the same "don't trust it until it repeats"
// discipline this project's own timing-based checks (cmdinjection/
// timing.go, blindsqli/timebased.go) already hold themselves to.
func testOneScheme(ctx context.Context, paramName string, sp schemeProbe, get, decoyGet func(string) (fetchResult, string, error)) *Finding {
	before1, _, err := get(bogusScheme)
	if err != nil {
		return nil
	}
	res1, testURL1, err := get(sp.url)
	if err != nil {
		return nil
	}
	after1, _, err := get(bogusScheme)
	if err != nil {
		return nil
	}
	if !baselineBracket(before1, after1) {
		return nil // page drifted during this exact window -- not safe to compare
	}
	beforeStripped1 := stripReflectedPayload(before1.body, bogusScheme)
	if !candidateDiffers(res1, sp.url, before1, beforeStripped1) {
		return nil // no real difference
	}
	if res1.status != before1.status {
		if looksLikeHostWideBlock(sp, decoyGet) {
			return nil
		}
		return buildProtocolFinding(paramName, sp, res1, testURL1, before1)
	}

	if ctx.Err() != nil {
		return nil
	}
	// Weaker signal (status matched, only the body differed after
	// stripping) -- require it to reproduce on an independently-
	// bracketed second trial before reporting anything.
	before2, _, err := get(bogusScheme)
	if err != nil {
		return nil
	}
	res2, testURL2, err := get(sp.url)
	if err != nil {
		return nil
	}
	after2, _, err := get(bogusScheme)
	if err != nil {
		return nil
	}
	if !baselineBracket(before2, after2) {
		return nil
	}
	beforeStripped2 := stripReflectedPayload(before2.body, bogusScheme)
	if !candidateDiffers(res2, sp.url, before2, beforeStripped2) {
		return nil // didn't reproduce -- the first trial was noise
	}
	if looksLikeHostWideBlock(sp, decoyGet) {
		return nil
	}
	return buildProtocolFinding(paramName, sp, res2, testURL2, before2)
}

// looksLikeHostWideBlock reports whether sp's scheme produces the exact
// same "rejected differently than an obviously-invalid scheme" shift
// when carried by a COMPLETELY DIFFERENT, never-otherwise-used
// parameter name on the exact same page -- i.e. whether the shift is
// tied to the LITERAL SCHEME STRING appearing anywhere in the request
// at all, rather than to this specific parameter's own fetcher
// actually parsing and attempting it.
//
// Found live (2026-10-06, app-api.8slp.net/v1/users/): a query
// parameter named "graphlot" (and a dozen others on the same host,
// including completely unrelated ones like a CSRF token field and an
// OTP field that could never plausibly drive an outbound fetch at
// all) all "failed" this check identically -- gopher:// and dict://
// got HTTP 403 while every other scheme (including a real
// https://example.com/ URL) got the same HTTP 401 as the invalid-
// scheme baseline. The 403 response's own headers (Server:
// awselb/2.0) and generic, content-free "403 Forbidden" body proved
// it was an AWS ALB/WAF rule blocking any request whose query string
// contains the literal substring "gopher://" or "dict://" -- rejected
// BEFORE the request ever reached the application at all, completely
// independent of which parameter carried it or whether that
// parameter's own backend code does anything with URLs whatsoever.
// This is the exact opposite of the precondition this check exists to
// find (a WAF correctly blocking a known-dangerous scheme is the
// target being PROTECTED, not vulnerable), so it must be ruled out
// before ever trusting a bare status-code shift -- the same
// discipline httpcheck.LooksLikeBlockPage already applies to a block
// page that happens to return 200, generalized here to a block that
// happens to return a DIFFERENT-but-still-plausible status instead of
// one a generic WAF page's own wording would otherwise give away.
func looksLikeHostWideBlock(sp schemeProbe, decoyGet func(string) (fetchResult, string, error)) bool {
	decoyBaseline, _, err := decoyGet(bogusScheme)
	if err != nil {
		return false // inconclusive -- don't suppress a real finding over a network hiccup
	}
	decoyCandidate, _, err := decoyGet(sp.url)
	if err != nil {
		return false
	}
	return decoyCandidate.status != decoyBaseline.status
}

func buildProtocolFinding(paramName string, sp schemeProbe, res fetchResult, testURL string, baseline fetchResult) *Finding {
	return &Finding{
		Title:    fmt.Sprintf("SSRF parameter %s may accept the %s:// scheme (possible protocol smuggling)", paramName, sp.scheme),
		Severity: SeverityMedium, Exploited: false,
		Description: fmt.Sprintf("An obviously-invalid scheme was rejected as expected, but a %s:// URL got a DIFFERENT "+
			"response (status %d vs. the invalid-scheme baseline's %d), reproduced on an independently-verified, freshly-"+
			"bracketed retest -- suggesting this fetcher parses and attempts the %s scheme rather than rejecting it "+
			"outright like it does an unrecognized one. %s. Building a working exploit needs knowing exactly what's "+
			"listening on the target internal port and its wire protocol, which this check can't safely guess -- verify "+
			"manually with a tool like Gopherus for a working payload.",
			sp.scheme, res.status, baseline.status, sp.scheme, sp.serviceHint),
		Evidence: fmt.Sprintf("baseline (%s) -> status %d; %s -> status %d", bogusScheme, baseline.status, sp.url, res.status),
		URL:      testURL, RawRequest: res.rawReq,
	}
}
