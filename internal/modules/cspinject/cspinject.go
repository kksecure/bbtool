// Package cspinject generically detects CSP (Content-Security-Policy)
// header injection: a server that builds a security-relevant response
// header by concatenating an attacker-controlled value UNVALIDATED,
// letting an attacker inject an entirely new, additional CSP directive
// (here, a "script-src 'unsafe-inline'" directive) that the real
// browser receiving that header will honor.
//
// Confirmed live (2026-10-22) against OWASP Juice Shop's own real
// source (routes/userProfile.ts): its per-user profile page builds its
// OWN dynamic CSP header as a plain JS template literal --
//
//	`img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
//
// -- with ZERO validation or escaping of profileImage before splicing it
// directly into the header string. Setting a profile's own image URL to
// a value containing "; script-src 'unsafe-inline'" makes the SERVER
// itself emit that extra directive verbatim in its own
// Content-Security-Policy header, weakening that user's own CSP (the
// combination with a separate, Juice-Shop-specific username-templating
// quirk is what that app's own "CSP Bypass" challenge additionally
// needs to turn this into a scoreboard-visible XSS -- but the CSP
// header injection itself, which this package tests for, is the real,
// generic, independently-valuable bug: any app building a CSP (or
// similar directive-structured security header) from unvalidated user
// input has this exact shape, regardless of what else is or isn't also
// broken on that same page).
//
// False-positive discipline: the confirmation payload is NOT just "does
// our marker text appear in the header" (a value legitimately
// allowlisted into e.g. img-src, exactly as designed, would trivially
// match that and isn't a bug by itself) -- it specifically checks
// whether a literal, UNESCAPED directive-separator semicolon followed by
// an entirely new "script-src 'unsafe-inline' <marker>" directive
// appears verbatim in the header. No legitimate header-construction
// code ever produces that shape from validated/allowlisted input; its
// presence is unambiguous, structural proof the header is built by
// unvalidated string concatenation. A plain HTTP client is all that's
// needed to confirm this (the vulnerability IS the literal header text
// the server sends) -- no headless-browser re-verification step, unlike
// this project's XSS-execution checks.
package cspinject

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"bbtool/internal/htmlform"
	"bbtool/internal/modules/apischema"
	"bbtool/internal/rawreq"
)

const (
	// SeverityHigh: the injected header text is itself unambiguous,
	// structural proof (see package doc comment) -- no further
	// execution-style re-verification applies or is needed, the same
	// "complete and unambiguous without observing execution" grading
	// storedxss.SeverityHigh's own doc comment describes for an
	// analogous structural-proof-only bug class. Only ever used for a
	// match on the real, currently-enforced header (enforcedCSPHeaderNames) --
	// see that var's own doc comment for why a match on anything else
	// must never share this grading.
	SeverityHigh = "high"

	// SeverityMedium is for a match on a header no current browser
	// actually enforces (Content-Security-Policy-Report-Only, or a
	// long-dead vendor-prefixed name) -- see legacyOrReportOnlyCSPHeaderNames'
	// own doc comment. The unvalidated-concatenation bug is still real
	// and worth fixing, but the finding must say plainly that THIS
	// specific instance bypasses nothing a real browser was enforcing,
	// rather than inheriting SeverityHigh/Exploited:true's "real CSP
	// integrity bypass" claim it hasn't earned.
	SeverityMedium = "medium"

	// maxPagesToRecheck mirrors storedxss/headerxss's own identical
	// constant.
	maxPagesToRecheck = 20

	// maxAPIFieldsPerEndpoint mirrors every other TestAPIEndpoint in
	// this project's own identical per-endpoint field cap.
	maxAPIFieldsPerEndpoint = 3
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
}

// enforcedCSPHeaderNames is the one header name every current browser
// actually ENFORCES as a Content-Security-Policy -- a match here is a
// genuine integrity bypass (SeverityHigh/Exploited:true).
var enforcedCSPHeaderNames = []string{
	"Content-Security-Policy",
}

// legacyOrReportOnlyCSPHeaderNames are checked too (an injected
// directive there is still real, independent evidence the server
// builds a security header by unvalidated concatenation, worth
// reporting), but a match here must NEVER be graded the same as
// enforcedCSPHeaderNames: found live (2026-10-23, a project self-audit
// fork review) that the original single combined list let a match on
// ANY of these produce the identical SeverityHigh/Exploited:true "real
// CSP integrity bypass" claim as a match on the real header -- an
// overclaim, since:
//   - Content-Security-Policy-Report-Only is BY SPEC never enforced at
//     all -- a browser only POSTs a violation report, it never blocks
//     anything, so there is nothing a directive injected there could
//     "bypass".
//   - X-Content-Security-Policy/-Report-Only and X-WebKit-CSP are the
//     pre-standardization vendor-prefixed names (old Firefox/IE10 and
//     old Chrome/Safari respectively) -- no currently-supported browser
//     reads any of them anymore, so an injected directive there is
//     equally inert against real traffic today.
var legacyOrReportOnlyCSPHeaderNames = []string{
	"Content-Security-Policy-Report-Only",
	"X-Content-Security-Policy",
	"X-Content-Security-Policy-Report-Only",
	"X-WebKit-CSP",
}

func randomMarker() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "bbtoolcspinjfallback"
	}
	return "bbtoolcspinj" + hex.EncodeToString(b)
}

// buildPayload returns the value submitted into a candidate field
// (payload) and the exact injected substring later checked for
// (injectedFragment). payload's own prefix (marker+".test") deliberately
// looks host/URL-shaped -- a realistic value for the kind of field
// (a profile image URL, an avatar host, ...) this bug class actually
// involves -- so a field expecting something URL-like doesn't reject
// the submission outright before the injected part is ever reached.
// injectedFragment is a SEPARATE, new "script-src 'unsafe-inline'"
// directive naming its own unique marker host -- see the package doc
// comment for why this exact shape is the unambiguous proof, not just
// "the marker appears somewhere."
func buildPayload(marker string) (payload, injectedFragment string) {
	injectedFragment = "; script-src 'unsafe-inline' " + marker + "-allow.test"
	payload = marker + ".test" + injectedFragment
	return payload, injectedFragment
}

// headerInjectionConfirmed checks every candidate CSP-family header in
// h for injectedFragment appearing verbatim -- enforcedCSPHeaderNames
// is checked first (the only case worth returning early for, since
// finding it means the strongest, unambiguous result), then
// legacyOrReportOnlyCSPHeaderNames. enforced reports which group
// matched, so the caller can grade the finding accordingly -- see
// legacyOrReportOnlyCSPHeaderNames' own doc comment for why the two
// must never share a severity/Exploited verdict.
func headerInjectionConfirmed(h http.Header, injectedFragment string) (headerName, headerValue string, enforced, ok bool) {
	for _, name := range enforcedCSPHeaderNames {
		v := h.Get(name)
		if v != "" && strings.Contains(v, injectedFragment) {
			return name, v, true, true
		}
	}
	for _, name := range legacyOrReportOnlyCSPHeaderNames {
		v := h.Get(name)
		if v != "" && strings.Contains(v, injectedFragment) {
			return name, v, false, true
		}
	}
	return "", "", false, false
}

// fetchHeaders GETs u and returns its response headers, discarding the
// body (bounded read, same budget convention every other module in this
// project uses).
func fetchHeaders(ctx context.Context, client *http.Client, u string) (http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.Header, nil
}

// SubmitFunc sends payload via whatever request shape a caller's own
// injection point requires (an HTML form submission, a JSON API body
// field) and reports the resulting HTTP status (so a >=400 rejection
// can be told apart from "nothing stored, but the request itself
// succeeded") plus the raw request text kept as evidence on a confirmed
// finding -- the same shape storedxss.SubmitFunc uses, kept as its own
// independent type here rather than importing storedxss for one type
// alias (these packages share no other internals by design, same as
// headerxss).
type SubmitFunc func(payload string) (status int, rawReq string, err error)

// tryInjection is this package's shared submit-then-check core: submit
// payload via submit, then check findingURL and otherPages' own
// response headers for the injected directive surviving. Returns at
// most one Finding (the first confirmed location is enough evidence),
// matching storedxss/headerxss's own "one confirmed location is enough"
// convention.
func tryInjection(ctx context.Context, client *http.Client, kind, label, findingURL string, otherPages []string, submit SubmitFunc, onAttempt func(string)) []Finding {
	marker := randomMarker()
	payload, injectedFragment := buildPayload(marker)

	if onAttempt != nil {
		onAttempt(fmt.Sprintf("submitting CSP-header-injection payload %s via %s", payload, label))
	}
	status, submitRaw, serr := submit(payload)
	if serr != nil {
		return nil
	}
	if status >= 400 {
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
			onAttempt("checking " + checkURL + "'s own response headers for the injected CSP directive")
		}
		headers, ferr := fetchHeaders(ctx, client, checkURL)
		if ferr != nil {
			continue
		}
		headerName, headerValue, enforced, ok := headerInjectionConfirmed(headers, injectedFragment)
		if !ok {
			continue
		}

		same := checkURL == findingURL
		location := "this same endpoint's own response"
		if !same {
			location = "a different, already-known page"
		}

		severity, exploited, impactNote := SeverityHigh, true, " The specific directive used here (an extra "+
			"script-src allowing 'unsafe-inline') fully disables script-src protection for this response if it's "+
			"the first script-src directive present (per the CSP spec's own \"first occurrence per directive type "+
			"wins\" merging rule) -- this is a real CSP integrity bypass, independent of whatever client-side "+
			"validation the application's own UI form might separately apply."
		if !enforced {
			severity, exploited = SeverityMedium, false
			impactNote = fmt.Sprintf(" This specific header, %q, is NOT enforced by any current browser (either it's "+
				"a Report-Only header -- which by spec only sends a violation REPORT and never blocks anything -- or "+
				"a pre-standardization vendor-prefixed name no supported browser reads anymore), so this exact match "+
				"bypasses nothing real traffic is actually enforcing today. The underlying bug (building a security "+
				"header via unvalidated string concatenation) is still real and worth fixing -- if the application "+
				"builds its real, enforced Content-Security-Policy header the same way, that is the finding to chase "+
				"next.", headerName)
		}

		return []Finding{{
			Title:     "CSP header injection confirmed via " + kind,
			Severity:  severity,
			Exploited: exploited,
			Description: fmt.Sprintf(
				"Submitting %s via %s, then checking %s (%s), found its %s response header now literally contains an "+
					"ADDITIONAL directive this scan injected: %q. The server builds this security header by "+
					"concatenating this value UNVALIDATED -- any value an attacker can get into this field lets them "+
					"inject an arbitrary extra CSP directive into this header.%s",
				payload, label, checkURL, location, headerName, injectedFragment, impactNote),
			Evidence:   headerName + ": " + headerValue,
			URL:        checkURL,
			RawRequest: submitRaw,
		}}
	}
	return nil
}

// testableFields mirrors storedxss.testableFields exactly: every named,
// free-text-ish field in form, excluding structural types and any
// credential field (see htmlform.Input.IsCredentialField's own doc
// comment for why -- a field reached during an authenticated crawl is
// routinely the logged-in account's own edit-profile page).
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

// buildFormSubmissionData builds one submission of form with exactly
// targetField set to value and every other field at a realistic
// bystander value (htmlform.Input.SyntheticValue) -- a credential field
// keeps its own real captured value unchanged, never a synthesized one
// (same reasoning as storedxss.buildSubmissionData). Deliberately
// simpler than storedxss's own version: no sparse-fallback second
// attempt, no name-based "looks like a URL" bystander override -- a
// reasonable v1 scope reduction (this package's realistic targets --
// profile/settings-style fields -- are a narrower, usually simpler
// shape than storedxss's fully general "any form on any page" scope),
// easy to extend later if a real target needs it.
func buildFormSubmissionData(form htmlform.Form, targetField, value string) (data url.Values, found bool) {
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
		data.Set(in.Name, in.SyntheticValue())
	}
	return data, found
}

func submitForm(ctx context.Context, client *http.Client, actionURL, method string, data url.Values) (status int, rawReq string, err error) {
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
		return 0, "", err
	}
	rawReq = rawreq.CaptureWithCookies(req, client.Jar)
	resp, err := client.Do(req)
	if err != nil {
		return 0, rawReq, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, rawReq, nil
}

// Test tries each of form's own testableFields in turn (one submission
// per field, every other field held at a realistic bystander value),
// then checks pageURL and otherPages' response headers for the injected
// CSP directive surviving. Returns at most one Finding.
func Test(ctx context.Context, client *http.Client, pageURL string, form htmlform.Form, otherPages []string, onAttempt func(string)) []Finding {
	actionURL, err := form.ResolveAction(pageURL)
	if err != nil {
		return nil
	}
	method := strings.ToUpper(strings.TrimSpace(form.Method))
	if method == "" {
		method = http.MethodGet
	}

	for _, field := range testableFields(form) {
		if ctx.Err() != nil {
			break
		}
		field := field
		submit := func(payload string) (int, string, error) {
			data, found := buildFormSubmissionData(form, field, payload)
			if !found {
				return 0, "", fmt.Errorf("cspinject: field %q not found in form", field)
			}
			return submitForm(ctx, client, actionURL, method, data)
		}
		label := fmt.Sprintf("the %q field in a %s request to %s (every other field held at a realistic baseline value)", field, method, actionURL)
		if findings := tryInjection(ctx, client, "an HTML form field", label, pageURL, otherPages, submit, onAttempt); len(findings) > 0 {
			return findings
		}
	}
	return nil
}

// TestAPIEndpoint is Test's JSON-API-body counterpart, mirroring
// storedxss.TestAPIEndpoint's own exact scope and reasoning: a
// documented PUT/PATCH/POST endpoint's own JSON body field, reached
// directly (not through whatever client-side form validation the UI
// might separately apply). GET endpoints are skipped (no body to carry
// a payload in -- query-parameter-driven CSP injection is a different,
// not-yet-covered vector, same honestly-scoped boundary storedxss's own
// TestAPIEndpoint documents).
func TestAPIEndpoint(ctx context.Context, client *http.Client, baseURL string, ep apischema.Endpoint, otherPages []string, onAttempt func(string)) []Finding {
	fullURL, err := apischema.ResolveURL(baseURL, ep)
	if err != nil {
		return nil
	}
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method == "" || method == http.MethodGet {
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
		field := field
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
			req, rerr := http.NewRequestWithContext(ctx, method, fullURL, strings.NewReader(string(raw)))
			if rerr != nil {
				return 0, "", rerr
			}
			req.Header.Set("Content-Type", "application/json")
			rawReq = rawreq.CaptureWithCookies(req, client.Jar)
			resp, derr := client.Do(req)
			if derr != nil {
				return 0, rawReq, derr
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			return resp.StatusCode, rawReq, nil
		}
		label := fmt.Sprintf("the %q field in a %s request to %s (every other field held at a realistic baseline value)", field, method, fullURL)
		if findings := tryInjection(ctx, client, "a JSON API endpoint", label, fullURL, otherPages, submit, onAttempt); len(findings) > 0 {
			return findings
		}
	}
	return nil
}
