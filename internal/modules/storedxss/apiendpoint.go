package storedxss

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"bbtool/internal/modules/apischema"
	"bbtool/internal/modules/xssverify"
	"bbtool/internal/rawreq"
)

// maxAPIFieldsPerEndpoint bounds how many of ep's own documented JSON
// body fields get tried as the stored-XSS injection point -- matching
// every other TestAPIEndpoint's own per-endpoint cap in this project.
const maxAPIFieldsPerEndpoint = 3

// TestAPIEndpoint is Test's JSON-API-body counterpart: "submit a fake-
// tag marker into a documented JSON body field, then check whether it
// survives unescaped on this same endpoint's own response OR any other
// already-known page" -- the identical stored/second-order philosophy
// Test's own package doc comment explains, just reached via a direct
// API call (PUT/PATCH/POST with a JSON body) instead of an HTML
// <form> submission. This closes a real, common real-world gap: an
// app's own UI form can sanitize/restrict what a user types, while the
// raw REST API underneath (reachable directly with curl/Burp/any HTTP
// client, not just through the UI) applies no such restriction at all
// -- "API-only" stored XSS, confirmed live (2026-10-14) against OWASP
// Juice Shop's own real mechanism: `PUT /api/Products/:id`'s
// authorization check is literally commented out in its own server.ts
// (`// app.put('/api/Products/:id', security.isAuthorized())`), so ANY
// authenticated user (not even an admin) can set a product's
// `description` field; the model's own setter hook
// (models/product.ts) skips sanitization outright; the search-RESULTS
// page (frontend/src/app/search-result/search-result.component.ts)
// then renders it via Angular's `sanitizer.bypassSecurityTrustHtml`
// with zero escaping. Both the broken-authorization angle (any
// authenticated user, not just admin, can reach this) and the stored-
// XSS angle are real, generic bug shapes -- this package only tests
// the latter; a captured/documented PUT/PATCH/POST endpoint simply
// being reachable by this scan's own single authenticated session
// already demonstrates the former is at least possible, worth noting
// in the finding.
//
// A thin wrapper around TestWithSubmitter (see its own doc comment):
// builds the one thing specific to a REST JSON body field -- a submit
// closure that PUTs/PATCHes/POSTs the full baseline body with one field
// overridden -- and otherwise defers entirely to the shared submit-
// check-reverify engine.
func TestAPIEndpoint(ctx context.Context, client *http.Client, baseURL string, ep apischema.Endpoint, otherPages []string, verifier *xssverify.Verifier, onAttempt func(string)) []Finding {
	fullURL, err := apischema.ResolveURL(baseURL, ep)
	if err != nil {
		return nil
	}
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method == "" || method == http.MethodGet {
		// A GET endpoint carries no JSON body to put a stored-XSS
		// payload in.
		return nil
	}
	_, bodyTargets, _, baseline := apischema.BaselineParams(ep)
	if len(bodyTargets) == 0 {
		return nil
	}
	if len(bodyTargets) > maxAPIFieldsPerEndpoint {
		bodyTargets = bodyTargets[:maxAPIFieldsPerEndpoint]
	}

	for _, field := range bodyTargets {
		if ctx.Err() != nil {
			break
		}
		submit := func(payload string) (status int, rawReq string, err error) {
			body := map[string]any{}
			for k, v := range baseline {
				body[k] = v
			}
			body[field] = payload
			raw, merr := json.Marshal(body)
			if merr != nil {
				return 0, "", merr
			}
			req, rerr := http.NewRequestWithContext(ctx, method, fullURL, bytes.NewReader(raw))
			if rerr != nil {
				return 0, "", rerr
			}
			req.Header.Set("Content-Type", "application/json")
			rawReq = rawreq.Capture(req)
			resp, derr := client.Do(req)
			if derr != nil {
				return 0, rawReq, derr
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
			return resp.StatusCode, rawReq, nil
		}
		label := fmt.Sprintf("the %q field in a %s request to %s (every other field held at a realistic baseline value)", field, method, fullURL)
		if findings := TestWithSubmitter(ctx, client, "JSON API endpoint", label, fullURL, otherPages, verifier, submit, onAttempt); len(findings) > 0 {
			return findings
		}
	}
	return nil
}

// SubmitFunc sends payload via whatever request shape a caller's own
// injection point requires -- a REST JSON body field (TestAPIEndpoint),
// a GraphQL mutation argument (graphqlscan's own caller) -- and reports
// the resulting HTTP status (so a >=400 rejection can be told apart
// from "nothing stored, but the request itself succeeded") plus the
// raw request text kept as evidence on a confirmed finding.
type SubmitFunc func(payload string) (status int, rawReq string, err error)

// TestWithSubmitter is TestAPIEndpoint's request-shape-agnostic core:
// submit a fake-tag marker via submit, then check whether it survives
// unescaped on findingURL itself or any of otherPages -- this
// package's own "submit here, check everywhere else" stored/second-
// order philosophy (see the package doc comment), reached through
// whatever request submit's own caller builds. kind names the
// channel for the finding's own Title ("JSON API endpoint", "GraphQL
// mutation argument", ...); label is a human-readable phrase
// describing exactly where the payload was submitted, used in the
// finding's Description.
//
// Built for graphqlscan's own argument-fuzzing (see that package's
// argfuzz.go doc comment for the gap this closes): reflectedxss's own
// TestWithFetcher can never confirm anything against a GraphQL
// response, since that response is always application/json and
// reflectedxss's own confirmation requires an HTML-ish Content-Type --
// but the REAL exploit shape for a GraphQL mutation argument is
// exactly the STORED, second-order one this function already proves
// for a REST JSON body field: a value saved via the mutation, then
// rendered unescaped somewhere else in the target's own UI. Checking
// "somewhere else" (findingURL/otherPages) rather than the mutation's
// own JSON response is what makes this already GraphQL-shaped with no
// GraphQL-specific logic needed here at all -- only submit's own
// closure needs to know how to speak GraphQL.
func TestWithSubmitter(ctx context.Context, client *http.Client, kind, label, findingURL string, otherPages []string, verifier *xssverify.Verifier, submit SubmitFunc, onAttempt func(string)) []Finding {
	marker := randomMarker()
	payload := "<" + marker + ">"

	if findings := trySubmittedPayload(ctx, client, kind, label, findingURL, otherPages, verifier, submit, onAttempt, marker, payload, payload); findings != nil {
		return findings
	}

	// The plain marker got accepted but never showed up anywhere --
	// escalate to a mutation/filter-evasion variant of the SAME marker
	// before giving up. A naive sanitizer that strips a disallowed tag
	// (the plain marker's own fake tag name is never on any real
	// allowlist, so THIS is the common case a plain allowlist sanitizer
	// actually defeats, not an all-or-nothing escape hatch) commonly
	// does so via a single, non-recursive pass over the parsed DOM --
	// found live and fully root-caused (2026-10-22, OWASP Juice Shop's
	// own "Server-side XSS Protection" challenge, sanitize-html 1.4.2's
	// REAL shipped defaults): orphaning the marker's own leading '<' as
	// plain text (via a doubled '<<'), then consuming a real but EMPTY
	// disallowed non-text tag (<script></script> -- a non-text tag
	// because disallowed script/style content is dropped outright by
	// essentially every sanitizer, not reconstructed into a false
	// positive) right after it, leaves the REST of the marker text
	// (no longer preceded by its own '<', so never re-tokenized as a
	// tag attempt at all) to flow through as ordinary, unescaped TEXT --
	// a real, historically common sanitizer bug class (an output path
	// that never re-encodes raw text nodes it decided were "already
	// safe"), not specific to any one library or target. Reuses the
	// exact same marker, so every existing check below (raw-body
	// substring, xssverify's live-DOM marker search) works unchanged;
	// only the wrapper shape submitted differs.
	mutatedPayload := "<<script></script>" + marker + ">"
	if onAttempt != nil {
		onAttempt(fmt.Sprintf("plain marker wasn't found anywhere -- trying a sanitizer-mutation/filter-evasion variant %s via %s", mutatedPayload, label))
	}
	// checkPayload stays the PLAIN bare-tag shape ("<marker>"), never
	// mutatedPayload itself: the whole point of this technique is that a
	// vulnerable sanitizer's OWN output reconstructs the plain shape
	// from the mutated input (see this function's own doc comment) --
	// the literal mutated wrapper text is never expected to survive
	// verbatim anywhere, so checking for IT would always (wrongly)
	// find nothing even against a genuinely vulnerable target.
	return trySubmittedPayload(ctx, client, kind, label, findingURL, otherPages, verifier, submit, onAttempt, marker, mutatedPayload, payload)
}

// trySubmittedPayload is TestWithSubmitter's own submit-then-check core,
// factored out so a second, mutated payload shape (see TestWithSubmitter's
// own doc comment on why) can be tried with IDENTICAL check logic -- marker
// stays the same across both attempts (only the wrapper shape submitted
// differs). submitPayload is what's actually SENT; checkPayload is what's
// searched for in later responses -- identical for the plain attempt, but
// deliberately DIFFERENT for the mutation attempt (see TestWithSubmitter's
// own call site comment on why checking for the mutated wrapper text
// itself would never find anything, even against a genuinely vulnerable
// target).
func trySubmittedPayload(ctx context.Context, client *http.Client, kind, label, findingURL string, otherPages []string, verifier *xssverify.Verifier, submit SubmitFunc, onAttempt func(string), marker, submitPayload, checkPayload string) []Finding {
	if onAttempt != nil {
		onAttempt(fmt.Sprintf("submitting stored-XSS payload %s via %s", submitPayload, label))
	}
	status, submitRaw, serr := submit(submitPayload)
	if serr != nil {
		return nil
	}
	if status >= 400 {
		// The server rejected this submission outright (most likely
		// server-side validation on a DIFFERENT, bystander field/
		// argument the generic baseline value didn't satisfy, or this
		// scan's own session genuinely lacking permission here) --
		// nothing was actually stored, so checking below would only
		// ever find nothing. Say so plainly rather than silently
		// reporting "no stored XSS" as if a real test had run.
		if onAttempt != nil {
			onAttempt(fmt.Sprintf("server rejected the submission (HTTP %d) -- skipping %s", status, label))
		}
		return nil
	}

	checkPages := append([]string{findingURL}, otherPages...)
	if len(checkPages) > maxPagesToRecheck {
		checkPages = checkPages[:maxPagesToRecheck]
	}

	for _, checkURL := range checkPages {
		if ctx.Err() != nil {
			break
		}
		if onAttempt != nil {
			onAttempt("checking " + checkURL + " for the stored payload")
		}
		body, contentType, _, ferr := fetchBody(ctx, client, checkURL)
		rawFound := ferr == nil && storedConfirmed(body, contentType, checkPayload)

		domConfirmed := false
		domConfirmedAfterReveal := false
		if !rawFound && verifier != nil {
			// The payload may only ever reach the live DOM via
			// client-side JS fetching it through a SEPARATE API call
			// (exactly OWASP Juice Shop's own real case: the search-
			// results page's initial server-rendered HTML never
			// contains product data at all, only what its own
			// Angular code fetches and inserts afterward) -- a value
			// submitAndCheck's own domTagName fallback (Test, above)
			// exists for the identical reason. ConfirmMarkerRendered
			// navigates a real headless browser to checkURL and
			// checks whether a LIVE DOM element named marker genuinely
			// exists, independent of whatever the page's raw,
			// pre-JS-execution HTML source happens to contain.
			if onAttempt != nil {
				onAttempt("checking " + checkURL + " for the stored payload rendered live in the DOM (client-side-fetched content)")
			}
			domConfirmed = verifier.ConfirmMarkerRendered(ctx, checkURL, marker)
			if !domConfirmed {
				// Found live (2026-10-14, OWASP Juice Shop's own
				// restfulXssChallenge): the stored, unsanitized
				// description never reaches the DOM at all on plain
				// page load -- it's only rendered (via Angular's
				// bypassSecurityTrustHtml) inside a MatDialog that
				// opens when a specific, explicitly "Click for more
				// information"-labeled element on the search-results
				// page is clicked. ConfirmMarkerRenderedAfterReveal's
				// own doc comment explains exactly how narrowly this
				// is scoped to avoid clicking anything that isn't
				// provably a safe, read-only reveal.
				if onAttempt != nil {
					onAttempt("checking " + checkURL + " for the stored payload rendered live in the DOM after a safe, read-only reveal click (e.g. a product card opening a details view)")
				}
				domConfirmed = verifier.ConfirmMarkerRenderedAfterReveal(ctx, checkURL, marker)
				domConfirmedAfterReveal = domConfirmed
			}
		}
		if !rawFound && !domConfirmed {
			continue
		}

		same := checkURL == findingURL
		location := "this same endpoint's own response"
		if !same {
			location = "a different, already-known page"
		}
		if domConfirmed && !rawFound {
			location += " (rendered live in the DOM by client-side JS -- not present in that page's own raw, pre-JS-execution HTML source at all)"
			if domConfirmedAfterReveal {
				location += ", and only after clicking a safe, read-only \"view more\"-labeled reveal element first -- the stored content is gated behind a user interaction (e.g. opening a product-details view), not visible on plain page load"
			}
		}

		// Default Medium/Exploited:false: the bare-tag marker's own
		// unescaped presence (raw in the HTML source, or rendered as a
		// live DOM element) is real, structural proof of missing output-
		// encoding, but -- exactly like the sibling main path
		// storedxss.go's own submitAndCheck for the identical bare-tag
		// baseline -- that alone is NOT proof a real browser would
		// actually EXECUTE anything there (a CSP, or the value being
		// rendered as a text node rather than markup, can block it). Only
		// an independent headless-browser re-verification that OBSERVES
		// real execution escalates this to Critical/Exploited:true. A
		// structural-only result (execution attempted and not observed,
		// the DOM-confirmed-but-not-executed case, or no verifier
		// available to attempt it at all) stays Medium/Exploited:false,
		// never claimed as a proven exploit.
		severity, exploited := SeverityMedium, false
		execNote := " This has NOT been independently confirmed to execute in a real browser: the marker survived unescaped " +
			"(or rendered as a live DOM element), but a real execution probe was not observed to run -- a headless-browser " +
			"check being unavailable in this environment, a Content-Security-Policy blocking inline scripts/event handlers, or " +
			"the value being rendered as text rather than markup are the common reasons. The unescaped storage itself is still " +
			"a real bug worth fixing -- but treat execution as unconfirmed until manually verified."
		var screenshot []byte
		if execPayloads, verifiable := deriveExecPayloads(submitPayload, marker); verifiable && verifier != nil {
			if onAttempt != nil {
				onAttempt("re-verifying stored XSS at " + checkURL + " with a real headless browser")
			}
			for _, execPayload := range execPayloads {
				if ctx.Err() != nil {
					break
				}
				execStatus, _, eerr := submit(execPayload)
				if eerr != nil || execStatus >= 400 {
					continue
				}
				if confirmed, shot := verifier.ConfirmGET(ctx, checkURL, marker); confirmed {
					screenshot = shot
					severity, exploited = SeverityCritical, true
					execNote = " Independently re-verified in a real headless browser: resubmitting with a real, minimal execution probe in " +
						"place of the marker, then reloading " + checkURL + ", actually EXECUTED JavaScript (confirmed via real DOM/window " +
						"state, not just text matching) -- this is a fully proven, real exploit. Manual PoC (resubmit this payload yourself -- " +
						"a real alert() popup when " + checkURL + " reloads confirms it): " + humanAlertPayload(submitPayload, marker)
					break
				}
			}
		}

		submittedDesc := fmt.Sprintf("Sending %s (a fake, non-existent HTML tag used purely as an unambiguous marker) via %s, then checking %s, "+
			"found that exact tag", checkPayload, label, checkURL)
		evidence := submitPayload
		if submitPayload != checkPayload {
			// The mutation-escalation path: what was SENT and what
			// actually SURVIVED are deliberately different strings (see
			// TestWithSubmitter's own doc comment) -- say both plainly
			// rather than implying the literal mutated text itself was
			// found verbatim.
			submittedDesc = fmt.Sprintf("Sending %s via %s -- a sanitizer-mutation/filter-evasion variant of the plain %s marker, tried only "+
				"because the plain shape alone was accepted but never showed up anywhere -- then checking %s, found the marker RECONSTRUCTED "+
				"as %s", submitPayload, label, checkPayload, checkURL, checkPayload)
			evidence = fmt.Sprintf("submitted: %s | reconstructed/found: %s", submitPayload, checkPayload)
		}

		return []Finding{{
			Title:     "Stored (second-order) XSS confirmed via " + kind,
			Severity:  severity,
			Exploited: exploited,
			Description: fmt.Sprintf(
				"%s -- %s. The storage/rendering path does not HTML-escape this input when reached this way, independent of whatever "+
					"client-side validation the application's own UI form might separately apply (a common real-world bypass: the UI "+
					"sanitizes/restricts input, the raw API/mutation underneath does not). This scan's own single authenticated session was "+
					"able to reach this at all -- if that session is a non-admin/regular user, this may also indicate a broken-access-control "+
					"gap (this should plausibly require a higher privilege level than it does) worth separately reviewing.%s",
				submittedDesc, location, execNote),
			Evidence:   evidence,
			URL:        checkURL,
			RawRequest: submitRaw,
			Screenshot: screenshot,
		}}
	}
	return nil
}
