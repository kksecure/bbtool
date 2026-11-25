// Package ssti tests for Server-Side Template Injection: submitting a
// template-syntax expression that, if the target's template engine
// actually evaluates user input as template code rather than plain
// text, computes to a distinctive number this check chose -- and
// simply checking whether that exact number comes back in the
// response. No baseline request is needed: two random two-digit
// primes multiplied together (e.g. 4087) are astronomically unlikely
// to appear in any normal response by coincidence, so finding that
// exact product IS the evidence.
//
// Several template-syntax families are tried per field (Jinja2/Twig/
// Django-style {{ }}, Freemarker/JSP-EL/Velocity-style ${ }, ERB's
// <%= %>, Smarty's { }, Velocity's #set) since which engine (if any)
// a target uses isn't known in advance; a match's family name is
// reported as a strong hint, not a certainty, since some of these
// syntaxes overlap between engines.
//
// This deliberately stops at confirming injection via a math
// expression -- it never attempts an actual code-execution payload
// (reading a file, running a command, ysoserial-style gadget chains).
// SSTI frequently does escalate to full RCE depending on the engine
// and how it's sandboxed, which the finding description says plainly,
// but proving that needs an engine-specific, environment-specific
// payload this check has no safe way to pick blindly.
//
// The "exact product is astronomically unlikely to appear by
// coincidence" claim above is true for one arbitrary page, but not
// once you actually search: the marker is only a bare 3-4 digit
// decimal substring (961-9409), and a real page -- especially the
// product-listing/pricing pages this module runs against constantly --
// routinely contains coincidental 3-4 digit runs (prices, SKUs, stock
// counts, pagination, JS chunk hashes). A bare `strings.Contains`
// against the full response, with no baseline, would flag those.
// Test() is handed the page's own unmodified body (already fetched
// once by the caller before any injection attempt -- see scan.go's
// fetchPageBody call ahead of ssti.Test) specifically so every
// confirmation can require the marker be ABSENT from that real,
// untouched baseline AND present in the test response: a page that
// coincidentally contains this marker already fails that baseline
// check and is correctly not flagged, at zero extra HTTP cost.
package ssti

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"bbtool/internal/htmlform"
	"bbtool/internal/httpproxy"
	"bbtool/internal/modules/apischema"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityInfo     = "info"

	maxFieldsPerForm = 8
	maxParamsPerURL  = 8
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

type payloadFamily struct {
	name  string
	build func(a, b int) string
}

var payloadFamilies = []payloadFamily{
	{"Jinja2/Twig/Django-template-style {{ }}", func(a, b int) string { return fmt.Sprintf("{{%d*%d}}", a, b) }},
	{"Freemarker/JSP-EL/Velocity-style ${ }", func(a, b int) string { return fmt.Sprintf("${%d*%d}", a, b) }},
	{"ERB (Ruby) <%= %>", func(a, b int) string { return fmt.Sprintf("<%%= %d*%d %%>", a, b) }},
	{"Smarty { }", func(a, b int) string { return fmt.Sprintf("{%d*%d}", a, b) }},
	{"Velocity #set", func(a, b int) string { return fmt.Sprintf("#set($sstiCheck=%d*%d)$sstiCheck", a, b) }},
	// Pug/Jade (Node.js) compiles #{ } interpolation straight into a JS
	// expression -- "#{7*6}" genuinely evaluates to 42 in real Pug, the
	// same arithmetic-evaluation proof this package uses for every other
	// engine. EJS and Nunjucks need no separate family here: EJS's
	// <%= %> is plain JS too and already shares ERB's family above
	// (ERB's Ruby interpreter also evaluates "<%= 7*6 %>" to 42), and
	// Nunjucks shares Jinja2's {{ }} family for the same reason (both
	// evaluate "{{7*6}}" as an expression) -- see rce_escalation.go for
	// where each of those three gets its own Node-specific RCE payload.
	{"Pug/Jade JS-expression-style #{ }", func(a, b int) string { return fmt.Sprintf("#{%d*%d}", a, b) }},
}

func randSmallPrime() int {
	primes := []int{31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(primes))))
	if err != nil {
		return primes[0]
	}
	return primes[n.Int64()]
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

func fetch(ctx context.Context, client *http.Client, method, targetURL string, body io.Reader, contentType string) (respBody string, rawReq string, err error) {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
	if err != nil {
		return "", "", err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return "", "", err
	}
	return string(raw), rawreq.Capture(req), nil
}

// Test tries every query-string parameter on pageURL and every
// non-hidden, non-button field in body's forms for SSTI, one field at
// a time (every other field on the same request keeps its original/a
// placeholder value, same convention as this project's other
// per-field injection checks). Bounded to maxParamsPerURL query
// params and maxFieldsPerForm fields per form to keep the request
// count reasonable.
//
// client is the caller's own HTTP client -- for an authenticated page
// this MUST be the host's authenticated session client, not a fresh
// anonymous one (same bug shape as blindsqli.Test/reflectedxss.Test's
// own 2026-09-24 fix): a page gated behind login otherwise always
// responds with the same login-redirect regardless of the injected
// template expression, masking any real SSTI behavior on the actual
// authenticated page.
// aggressive gates the opt-in Smarty/Velocity RCE escalation (the
// caller passes scope.EnableAggressiveExploit). With aggressive=false
// behavior is identical to before: Smarty/Velocity stay at "confirmed
// SSTI, verify manually" -- see rce_escalation.go's
// aggressiveRCEEscalationPayloads doc comment.
func Test(ctx context.Context, client *http.Client, pageURL, body string, aggressive bool, onAttempt func(string)) []Finding {
	a, b := randSmallPrime(), randSmallPrime()
	product := a * b
	marker := strconv.Itoa(product)
	// body is the page's own real, unmodified content -- see the
	// package doc comment for why this doubles as the baseline every
	// confirmation below requires the marker be ABSENT from.
	baselineBody := body

	var out []Finding
	out = append(out, testQueryParams(ctx, client, pageURL, a, b, marker, baselineBody, aggressive, onAttempt)...)
	for _, form := range htmlform.Parse(body) {
		out = append(out, testForm(ctx, client, pageURL, form, a, b, marker, baselineBody, aggressive, onAttempt)...)
	}
	return out
}

// TestWithFetcher drives this package's own shared payload-family
// engine (tryPayloadFamilies: plain template-syntax families first,
// then a WAF-bypass-obfuscated fallback if those confirm nothing --
// the identical discipline Test/TestForm already use) against ANY
// injection point reachable via a caller-supplied send function, not
// only a query-string parameter or an HTML <form> field. Built for
// graphqlscan's own GraphQL argument fuzzing (see that package's doc
// comment), but deliberately not GraphQL-specific: send is handed the
// raw payload string and must return exactly what a plain HTTP round-
// trip would (response body, a raw request for Repeater, error).
//
// baselineBody is the UNMODIFIED response this SAME injection point
// returns for a harmless value -- the caller must fetch this itself
// (via the same send function, before ever trying a real payload) and
// hand it in, mirroring Test's own "body is the page's own unmodified
// content, fetched once before any injection attempt" requirement (see
// the package doc comment for exactly why this absent-from-baseline
// check matters at all). Does not attempt escalateQueryParamRCE's own
// GET-query-string-specific RCE escalation -- confirmed template
// injection via the arithmetic proof is still reported in full either
// way.
func TestWithFetcher(ctx context.Context, baselineBody, label, findingURL string, send func(payload string) (respBody, rawReq string, err error), onAttempt func(string)) []Finding {
	a, b := randSmallPrime(), randSmallPrime()
	product := a * b
	marker := strconv.Itoa(product)

	result := tryPayloadFamilies(ctx, payloadFamilies, a, b, marker, baselineBody, send,
		func(fam payloadFamily) string {
			return "trying " + fam.name + " SSTI payload in " + label + " at " + findingURL
		}, onAttempt)
	obfuscated := false
	if result == nil {
		result = tryPayloadFamilies(ctx, wafBypassPayloadFamilies, a, b, marker, baselineBody, send,
			func(fam payloadFamily) string {
				return "plain SSTI payloads did not confirm anything for " + label + " -- trying WAF-bypass obfuscated variant (" + fam.name + ") at " + findingURL
			}, onAttempt)
		obfuscated = true
	}
	if result == nil {
		return nil
	}
	fam, payload, raw := result.family, result.payload, result.rawReq
	obfuscatedNote := ""
	if obfuscated {
		obfuscatedNote = " Plain, unobfuscated template-syntax payloads did not confirm anything here -- this only worked " +
			"with a WAF-bypass-style obfuscated/statement-block variant of the same syntax, which suggests something " +
			"upstream is filtering the plain form specifically, not that the underlying template-injection bug is any " +
			"less real."
	}
	return []Finding{{
		Title:    "Server-Side Template Injection (SSTI) confirmed via " + label,
		Severity: SeverityHigh, Exploited: true,
		Description: fmt.Sprintf("Submitting %s (a %s expression evaluating %d*%d) to %s returned the computed "+
			"product %s in the response -- the server evaluated it as template code rather than treating it as plain "+
			"text. This class of bug frequently escalates to full remote code execution depending on the exact "+
			"template engine and how (or whether) it's sandboxed; verify manually with an engine-specific payload "+
			"before treating this as more than confirmed template injection.%s",
			payload, fam.name, a, b, findingURL, marker, obfuscatedNote),
		Evidence: label + "=" + payload,
		URL:      findingURL, RawRequest: raw,
	}}
}

func testQueryParams(ctx context.Context, client *http.Client, pageURL string, a, b int, marker, baselineBody string, aggressive bool, onAttempt func(string)) []Finding {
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
		if ctx.Err() != nil {
			return out
		}
		send := func(payload string) (string, string, error) {
			testVals := url.Values{}
			for k, v := range vals {
				testVals[k] = v
			}
			testVals.Set(name, payload)
			testURL := *u
			testURL.RawQuery = testVals.Encode()
			return fetch(ctx, client, http.MethodGet, testURL.String(), nil, "")
		}

		result := tryPayloadFamilies(ctx, payloadFamilies, a, b, marker, baselineBody, send,
			func(fam payloadFamily) string {
				return "trying " + fam.name + " SSTI payload in query param " + name + " at " + u.String()
			}, onAttempt)
		obfuscated := false
		if result == nil {
			// Plain families found nothing for this param -- fall back
			// to WAF-bypass-style obfuscated variants of the same
			// syntax families before giving up on it. See
			// wafBypassPayloadFamilies' own doc comment.
			result = tryPayloadFamilies(ctx, wafBypassPayloadFamilies, a, b, marker, baselineBody, send,
				func(fam payloadFamily) string {
					return "plain SSTI payloads did not confirm anything for query param " + name + " -- trying WAF-bypass obfuscated variant (" + fam.name + ") at " + u.String()
				}, onAttempt)
			obfuscated = true
		}
		if result == nil {
			continue
		}
		fam, payload, raw := result.family, result.payload, result.rawReq

		if escalated := escalateQueryParamRCE(ctx, client, u, vals, name, fam, aggressive, onAttempt); escalated != nil {
			out = append(out, *escalated)
			continue
		}
		obfuscatedNote := ""
		if obfuscated {
			obfuscatedNote = " Plain, unobfuscated template-syntax payloads did not confirm anything here -- this only worked " +
				"with a WAF-bypass-style obfuscated/statement-block variant of the same syntax, which suggests something " +
				"upstream is filtering the plain form specifically, not that the underlying template-injection bug is any " +
				"less real."
		}
		out = append(out, Finding{
			Title:    "Server-Side Template Injection (SSTI) confirmed via query parameter " + name,
			Severity: SeverityHigh, Exploited: true,
			Description: fmt.Sprintf("Submitting %s=%s (a %s expression evaluating %d*%d) to %s returned the computed "+
				"product %s in the response -- the server evaluated it as template code rather than treating it as plain "+
				"text. This class of bug frequently escalates to full remote code execution depending on the exact "+
				"template engine and how (or whether) it's sandboxed; verify manually with an engine-specific payload "+
				"before treating this as more than confirmed template injection.%s",
				name, payload, fam.name, a, b, u.String(), marker, obfuscatedNote),
			Evidence: name + "=" + payload,
			URL:      u.String(), RawRequest: raw,
		})
	}
	return out
}

func testForm(ctx context.Context, client *http.Client, pageURL string, form htmlform.Form, a, b int, marker, baselineBody string, aggressive bool, onAttempt func(string)) []Finding {
	actionURL, err := form.ResolveAction(pageURL)
	if err != nil {
		actionURL = pageURL
	}
	method := strings.ToUpper(strings.TrimSpace(form.Method))
	if method == "" {
		method = http.MethodPost
	}

	var testableFields []string
	baseline := map[string]string{}
	for _, in := range form.Inputs {
		if in.Type == "submit" || in.Type == "button" || in.Type == "file" {
			continue
		}
		// A credential field (password, or a pre-filled email/username --
		// see htmlform.Input.IsCredentialField) never becomes the
		// injection target and never gets a synthetic bystander value --
		// a page reached during the authenticated crawl is routinely the
		// logged-in account's own edit-profile form, and overwriting its
		// password/email/username would silently change the scan's own
		// login credentials mid-scan. Whatever it already held (possibly
		// empty) is submitted unchanged.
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

	var out []Finding
	for _, field := range testableFields {
		if ctx.Err() != nil {
			return out
		}
		send := func(payload string) (string, string, error) {
			attempt := map[string]string{}
			for k, v := range baseline {
				attempt[k] = v
			}
			attempt[field] = payload
			data := url.Values{}
			for k, v := range attempt {
				data.Set(k, v)
			}
			if method == http.MethodGet {
				return fetch(ctx, client, http.MethodGet, actionURL+"?"+data.Encode(), nil, "")
			}
			return fetch(ctx, client, method, actionURL, strings.NewReader(data.Encode()), "application/x-www-form-urlencoded")
		}

		result := tryPayloadFamilies(ctx, payloadFamilies, a, b, marker, baselineBody, send,
			func(fam payloadFamily) string {
				return "trying " + fam.name + " SSTI payload in field " + field + " at " + actionURL
			}, onAttempt)
		obfuscated := false
		if result == nil {
			// Plain families found nothing for this field -- fall back
			// to WAF-bypass-style obfuscated variants of the same
			// syntax families before giving up on it. See
			// wafBypassPayloadFamilies' own doc comment.
			result = tryPayloadFamilies(ctx, wafBypassPayloadFamilies, a, b, marker, baselineBody, send,
				func(fam payloadFamily) string {
					return "plain SSTI payloads did not confirm anything for field " + field + " -- trying WAF-bypass obfuscated variant (" + fam.name + ") at " + actionURL
				}, onAttempt)
			obfuscated = true
		}
		if result == nil {
			continue
		}
		fam, payload, raw := result.family, result.payload, result.rawReq

		if escalated := escalateFormFieldRCE(ctx, client, actionURL, method, baseline, field, fam, aggressive, onAttempt); escalated != nil {
			out = append(out, *escalated)
			continue
		}
		obfuscatedNote := ""
		if obfuscated {
			obfuscatedNote = " Plain, unobfuscated template-syntax payloads did not confirm anything here -- this only worked " +
				"with a WAF-bypass-style obfuscated/statement-block variant of the same syntax, which suggests something " +
				"upstream is filtering the plain form specifically, not that the underlying template-injection bug is any " +
				"less real."
		}
		out = append(out, Finding{
			Title:    "Server-Side Template Injection (SSTI) confirmed via field " + field,
			Severity: SeverityHigh, Exploited: true,
			Description: fmt.Sprintf("Submitting %s=%s (a %s expression evaluating %d*%d) to %s returned the computed "+
				"product %s in the response -- the server evaluated it as template code rather than treating it as plain "+
				"text. This class of bug frequently escalates to full remote code execution depending on the exact "+
				"template engine and how (or whether) it's sandboxed; verify manually with an engine-specific payload "+
				"before treating this as more than confirmed template injection.%s",
				field, payload, fam.name, a, b, actionURL, marker, obfuscatedNote),
			Evidence: field + "=" + payload,
			URL:      actionURL, RawRequest: raw,
		})
	}
	return out
}

// TestAPIEndpoint tests ep's own documented JSON body fields for SSTI --
// found live (2026-09-28): Test only ever reaches a page's query string
// or an HTML <form>'s fields, neither of which exists for a PUT/PATCH/
// JSON-POST-only endpoint (a templated "report name"/"email subject"
// field in a JSON body has no <form> equivalent at all). Mirrors
// blindsqli.TestAPIEndpoint/reflectedxss.TestAPIEndpoint/
// ssrf.TestAPIEndpoint's identical fix, reusing this package's own
// tryPayloadFamilies confirmation logic and marker/baseline discipline
// exactly as testForm already does -- only the request-body ENCODING
// (JSON, not form-urlencoded) differs.
func TestAPIEndpoint(ctx context.Context, client *http.Client, baseURL string, ep apischema.Endpoint, aggressive bool, onAttempt func(string)) []Finding {
	fullURL, err := apischema.ResolveURL(baseURL, ep)
	if err != nil {
		return nil
	}
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method == "" || method == http.MethodGet {
		// A GET-method documented endpoint's query params are already
		// reached by Test via apischema.FuzzableURLs feeding this same
		// URL back into the normal crawl-and-test loop as an ordinary
		// page -- testing it again here would just be redundant work
		// against the identical request shape.
		return nil
	}
	// BaselineParams resolves ep's real captured example values (when
	// this Endpoint came from authcrawl's own passively-captured
	// browser traffic -- see apischema.FromRequest) in preference to
	// the hardcoded "test" placeholder below, and excludes a
	// credential-shaped field (the logged-in account's own email/
	// password) from ever being chosen as the injection TARGET.
	_, bodyNames, _, baseline := apischema.BaselineParams(ep)
	if len(bodyNames) > maxFieldsPerForm {
		bodyNames = bodyNames[:maxFieldsPerForm]
	}
	if len(bodyNames) == 0 {
		return nil
	}

	a, b := randSmallPrime(), randSmallPrime()
	product := a * b
	marker := strconv.Itoa(product)

	var out []Finding
	for _, field := range bodyNames {
		if ctx.Err() != nil {
			return out
		}
		send := func(payload string) (string, string, error) {
			attempt := map[string]string{}
			for k, v := range baseline {
				attempt[k] = v
			}
			attempt[field] = payload
			raw, jerr := json.Marshal(attempt)
			if jerr != nil {
				return "", "", jerr
			}
			return fetch(ctx, client, method, fullURL, bytes.NewReader(raw), "application/json")
		}

		// baselineBody here is the synthetic-value JSON itself (never
		// containing the marker), not a real page fetch -- there is no
		// crawled "real" API response to diff against, same reasoning
		// TestAPIEndpoint's sibling packages already apply for their own
		// synthetic baselines.
		baselineJSON, _ := json.Marshal(baseline)
		result := tryPayloadFamilies(ctx, payloadFamilies, a, b, marker, string(baselineJSON), send,
			func(fam payloadFamily) string {
				return "trying " + fam.name + " SSTI payload in JSON field " + field + " (method " + method + ") at " + fullURL
			}, onAttempt)
		obfuscated := false
		if result == nil {
			result = tryPayloadFamilies(ctx, wafBypassPayloadFamilies, a, b, marker, string(baselineJSON), send,
				func(fam payloadFamily) string {
					return "plain SSTI payloads did not confirm anything for JSON field " + field + " -- trying WAF-bypass obfuscated variant (" + fam.name + ") at " + fullURL
				}, onAttempt)
			obfuscated = true
		}
		if result == nil {
			continue
		}
		fam, payload, raw := result.family, result.payload, result.rawReq

		if escalated := escalateJSONFieldRCE(ctx, client, fullURL, method, baseline, field, fam, aggressive, onAttempt); escalated != nil {
			out = append(out, *escalated)
			continue
		}
		obfuscatedNote := ""
		if obfuscated {
			obfuscatedNote = " Plain, unobfuscated template-syntax payloads did not confirm anything here -- this only worked " +
				"with a WAF-bypass-style obfuscated/statement-block variant of the same syntax, which suggests something " +
				"upstream is filtering the plain form specifically, not that the underlying template-injection bug is any " +
				"less real."
		}
		out = append(out, Finding{
			Title:    "Server-Side Template Injection (SSTI) confirmed via JSON field " + field,
			Severity: SeverityHigh, Exploited: true,
			Description: fmt.Sprintf("Submitting %s=%s (a %s expression evaluating %d*%d, method %s) to %s returned the "+
				"computed product %s in the response -- the server evaluated it as template code rather than treating it "+
				"as plain text. This class of bug frequently escalates to full remote code execution depending on the "+
				"exact template engine and how (or whether) it's sandboxed; verify manually with an engine-specific "+
				"payload before treating this as more than confirmed template injection.%s",
				field, payload, fam.name, a, b, method, fullURL, marker, obfuscatedNote),
			Evidence: field + "=" + payload,
			URL:      fullURL, RawRequest: raw,
		})
	}
	return out
}
