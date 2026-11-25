// Package hpp tests for HTTP Parameter Pollution: submitting the same
// parameter name twice with two different, distinctive marker values
// and checking whether the target's own reflected response shows the
// SECOND value instead of the first a plain single-value request would
// produce -- direct, observable proof that this application does not
// consistently pick "the first occurrence" the way most WAFs, reverse
// proxies, and front-end validation layers conventionally do. When a
// validation/security layer reads one occurrence of a duplicated
// parameter while the application itself processes a different one,
// an attacker can pass a value that "looks safe" to the validating
// layer while a different value is what the application actually acts
// on. Real-world impact from this exact primitive: HackerOne report
// #2341038 (Mars) used a duplicated `email` parameter on a password-
// reset endpoint to redirect the reset link to an attacker-controlled
// address while front-end validation still believed it was going to
// the victim.
//
// Two duplicate-parameter shapes are tried per candidate field: the
// plain repeated key (`name=A&name=B`, the classic "which layer wins"
// ambiguity -- PHP takes the last occurrence by default, most
// reverse-proxy/WAF parsers and Go's own url.Values.Get() take the
// first) and PHP/Node-style array-bracket notation (`name[]=A&name[]=B`),
// which several frameworks parse into an actual array rather than a
// scalar, sometimes silently coalescing to a different element than a
// naive validator expects.
//
// Deliberately ONLY tests fields whose name looks security-sensitive
// (see looksSensitive) -- an email/phone/token/account/credential
// field, matching the exact shape of the Mars precedent above. "The
// app reflects the last of two duplicated values" is completely normal
// last-write-wins query-parsing behavior for a huge fraction of real
// frameworks -- by itself, on an ordinary field (a search box, a
// coupon code shown back in a confirmation message), it proves nothing
// exploitable: there is no security boundary for two layers to
// disagree across. Found live against mydukaan.io: a WordPress blog's
// plain `?s=` search-box parameter reflected the last of two duplicated
// values in its "search results for" heading, exactly like every other
// text field on the page, and was reported as a Medium-severity HTTP
// Parameter Pollution vulnerability with zero plausible impact -- this
// package tested (and would flag) literally any reflecting parameter,
// not just ones where a duplicate-value mismatch could ever be abused.
// Restricting to sensitive-looking names doesn't make the underlying
// evidence any more rigorous, but it keeps this package from reporting
// findings a bug bounty program has no way to award: without a real,
// demonstrable security boundary on the other side of the duplicated
// value, "the app reflects the second occurrence" is a parsing fact,
// not a vulnerability.
package hpp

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
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const (
	SeverityHigh   = "high"
	SeverityMedium = "medium"

	maxParamsPerURL  = 6
	maxFieldsPerForm = 6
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

// sensitiveFieldNeedles are substrings commonly found in a field name
// whose duplicate-value confusion has real security consequences (a
// destination address for a password-reset/2FA-disable/account-change
// flow, an authentication credential) -- this is also the gate on
// whether a field is tested at all (see the package doc comment), not
// just severity.
//
// Deliberately narrower than openredirect.CandidateParamNames's full
// redirect-parameter vocabulary (next/dest/out/view/goto/forward/...):
// tried that broader list live against mydukaan.io/blog/ and it
// reintroduced the exact class of false positive this gate exists to
// prevent -- a WordPress pagination widget carries forward EVERY
// unrecognized query parameter verbatim into its own same-page
// pagination links (`<a href=".../page/2/?dest=MARKER">`), regardless
// of whether "dest" (or "return_to", "window", ...) does anything at
// all server-side. That reflection context proves nothing: the value
// never became the actual target of a redirect/Location/href-base,
// just an inert tail appended to a link that still points at this same
// site. Telling that apart from a genuine redirect sink needs the
// Location-header-aware, non-redirect-following client
// openredirect.go already uses -- out of scope for this package, which
// only has plain body-text reflection to go on. So this list sticks to
// names whose real-world HPP impact (the Mars precedent this package's
// doc comment cites) doesn't depend on distinguishing "reflected in an
// href's query tail" from "actually used as a destination": an email/
// phone/token/credential field's value showing up in a confirmation
// message ("a reset link was sent to X") IS the actual application
// behavior being confused, not an incidental link-building artifact.
var sensitiveFieldNeedles = []string{
	"email", "mail", "phone", "address", "password", "token", "otp",
	"code", "account", "username",
}

func looksSensitive(name string) bool {
	lower := strings.ToLower(name)
	for _, n := range sensitiveFieldNeedles {
		if strings.Contains(lower, n) {
			return true
		}
	}
	return false
}

// linkAttrValuePattern matches the quoted VALUE of an href/src/action
// HTML attribute (either quote style). Used by reflectedOutsideLinks to
// tell "the app processed and displayed this value" apart from "some
// unrelated widget (pagination, canonical link, share button, ...)
// mechanically carried the raw current-URL query string forward into a
// same-page link, regardless of what the parameter is or does."
var linkAttrValuePattern = regexp.MustCompile(`(?i:href|src|action)\s*=\s*"[^"]*"|(?i:href|src|action)\s*=\s*'[^']*'`)

// reflectedOutsideLinks reports whether value appears in body somewhere
// other than inside an href/src/action attribute value. Found live
// against mydukaan.io/blog/: a WordPress pagination widget echoes the
// ENTIRE current query string verbatim into its own `<a href="...">`
// pagination links, so literally any parameter name -- "s", "dest",
// even "email" itself -- shows up "reflected" there regardless of
// whether the application does anything with it server-side at all.
// Since PHP's own query-string parser resolves a duplicated key to its
// last occurrence before any application or theme code ever runs, that
// mechanical link-building echo ALSO always shows the second of two
// duplicated values -- indistinguishable, by plain substring search,
// from a genuine application-level precedence decision. Restricting to
// security-sensitive field names (see looksSensitive) does not help:
// "email" was carried into the exact same pagination links as "s" and
// "dest" were. Requiring the value to appear OUTSIDE any href/src/
// action attribute does: a real "a reset link was sent to X"-style
// confirmation message is plain page text, never inside a link
// attribute, while this class of false positive is ONLY ever inside
// one.
func reflectedOutsideLinks(body, value string) bool {
	if !strings.Contains(body, value) {
		return false
	}
	stripped := linkAttrValuePattern.ReplaceAllString(body, "")
	return strings.Contains(stripped, value)
}

func randomMarker(tag string) string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "bbtoolhpp" + tag + "fallback"
	}
	return "bbtoolhpp" + tag + hex.EncodeToString(b)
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

func fetch(ctx context.Context, client *http.Client, method, targetURL string, body io.Reader, contentType string) (respBody, rawReq string, status int, err error) {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
	if err != nil {
		return "", "", 0, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rawReq = rawreq.Capture(req)
	resp, err := client.Do(req)
	if err != nil {
		return "", "", 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return "", "", 0, err
	}
	return string(raw), rawReq, resp.StatusCode, nil
}

// buildFinding assembles the Finding once a real precedence mismatch
// is confirmed on a security-sensitive field (see looksSensitive --
// callers only reach here for such a field, so this is always at
// least worth reporting). shape names which duplicate-parameter
// encoding worked.
//
// Severity/Exploited deliberately downgraded to Medium/false: this
// check only ever observes ONE layer (the origin app's own duplicate-
// key parsing/reflection). The Mars precedent (HackerOne #2341038)
// this package's doc comment cites needed TWO layers disagreeing --
// a validating layer reading one occurrence while the application
// acts on a different one -- and this check has no way to see whether
// a second, differently-behaving layer (a WAF, a reverse proxy, a
// front-end validator) actually exists for this target at all. What
// it DID actually observe is real and worth reporting: this specific
// layer doesn't process "the first occurrence" the way most upstream
// parsers conventionally do, which is the PRECONDITION a two-layer
// HPP attack would need, not proof one is possible here. Matches this
// project's existing pattern for an honest, partially-verified
// precondition finding -- see bolacheck.go's TestCrossAccess, which
// reports Medium/Exploited:false with the same "verify manually"
// caveat when it can only prove one half of what a full exploit chain
// would need.
func buildFinding(name, shape, valueA, valueB, testURL, rawReq string) Finding {
	sensitivity := " This field's name suggests it controls a security-sensitive destination or credential (an email/" +
		"phone/token/account identifier), so IF a second layer upstream (a WAF, reverse proxy, or front-end validator) " +
		"also handles this same duplicated parameter but resolves it differently, the mismatch could plausibly be abused " +
		"to redirect a sensitive action (e.g. a password-reset link, as in HackerOne report #2341038) to an " +
		"attacker-controlled value while that upstream layer still sees the legitimate one. This has NOT been verified -- " +
		"no second layer's handling of this parameter was observed or tested."
	return Finding{
		Title:    "HTTP Parameter Pollution precondition: inconsistent handling of duplicate parameter " + name,
		Severity: SeverityMedium, Exploited: false,
		Description: fmt.Sprintf("Submitting parameter %q twice in the SAME request (%s) -- once as %q, once as %q -- resulted "+
			"in %q being reflected in the response, not %q, the value a plain single-value request produces. This ONE layer "+
			"(this application's own parsing/reflection, as directly observed) does not process \"the first occurrence\" of a "+
			"duplicated parameter the way most WAFs, reverse proxies, and front-end validation layers conventionally do -- the "+
			"precondition a two-layer HTTP Parameter Pollution attack would need, but not a demonstrated attack: this check "+
			"only has visibility into this one layer, so whether a second, differently-behaving layer actually exists for "+
			"this target (and therefore whether the two layers disagree) has NOT been verified. Verify manually whether "+
			"another layer (WAF, reverse proxy, load balancer, front-end validation) sits in front of this endpoint and "+
			"reads a different occurrence before treating this as exploitable.%s", name, shape, valueA, valueB, valueB, valueA, sensitivity),
		Evidence: fmt.Sprintf("%s=%s&%s (%s) -- %s reflected, not %s", name, valueA, buildDuplicateFragment(name, shape, valueB), shape, valueB, valueA),
		URL:      testURL, RawRequest: rawReq,
	}
}

func buildDuplicateFragment(name, shape, valueB string) string {
	if shape == "array-bracket" {
		return name + "[]=" + valueB
	}
	return name + "=" + valueB
}

// Test tries every query-string parameter on pageURL and every non-
// hidden, non-button, non-file field in body's forms for HTTP
// Parameter Pollution, one field at a time. Bounded to maxParamsPerURL
// query params and maxFieldsPerForm fields per form.
//
// client is the caller's own HTTP client -- for an authenticated page
// this MUST be the host's authenticated session client, not a fresh
// anonymous one (same bug shape as blindsqli.Test/reflectedxss.Test's
// own 2026-09-24 fix): a page gated behind login otherwise always
// responds with the same login-redirect regardless of the duplicated
// parameter, masking any real HPP behavior on the actual authenticated
// page.
func Test(ctx context.Context, client *http.Client, pageURL, body string, onAttempt func(string)) []Finding {
	var out []Finding
	out = append(out, testQueryParams(ctx, client, pageURL, onAttempt)...)
	for _, form := range htmlform.Parse(body) {
		out = append(out, testForm(ctx, client, pageURL, form, onAttempt)...)
	}
	return out
}

func testQueryParams(ctx context.Context, client *http.Client, pageURL string, onAttempt func(string)) []Finding {
	u, err := url.Parse(pageURL)
	if err != nil || u.RawQuery == "" {
		return nil
	}
	vals := u.Query()
	names := make([]string, 0, len(vals))
	for name := range vals {
		if !looksSensitive(name) {
			continue // see the package doc comment: a bare reflection-precedence mismatch on an
			// ordinary field proves nothing exploitable -- only test fields where it plausibly would
		}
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
		if f := testOneQueryParam(ctx, client, u, vals, name, onAttempt); f != nil {
			out = append(out, *f)
		}
	}
	return out
}

func testOneQueryParam(ctx context.Context, client *http.Client, u *url.URL, vals url.Values, name string, onAttempt func(string)) *Finding {
	valueA := randomMarker("a")
	valueB := randomMarker("b")

	baseVals := url.Values{}
	for k, v := range vals {
		baseVals[k] = v
	}
	baseVals.Set(name, valueA)
	baseURL := *u
	baseURL.RawQuery = baseVals.Encode()

	if onAttempt != nil {
		onAttempt("trying HTTP Parameter Pollution baseline for query param " + name + " at " + u.String())
	}
	baseBody, _, baseStatus, err := fetch(ctx, client, http.MethodGet, baseURL.String(), nil, "")
	if err != nil || !reflectedOutsideLinks(baseBody, valueA) {
		return nil // not reflected at all, or only inside a link's own href/src/action -- see reflectedOutsideLinks
	}

	for _, shape := range []string{"repeated-key", "array-bracket"} {
		if ctx.Err() != nil {
			return nil
		}
		dupVals := url.Values{}
		for k, v := range vals {
			if k == name {
				continue
			}
			dupVals[k] = v
		}
		key := name
		if shape == "array-bracket" {
			key = name + "[]"
		}
		dupVals[key] = []string{valueA, valueB}
		testURL := *u
		testURL.RawQuery = dupVals.Encode()

		if onAttempt != nil {
			onAttempt("trying HTTP Parameter Pollution (" + shape + ") in query param " + name + " at " + u.String())
		}
		dupBody, raw, dupStatus, err := fetch(ctx, client, http.MethodGet, testURL.String(), nil, "")
		if err != nil {
			continue
		}
		if dupStatus != baseStatus {
			continue // a status change (e.g. a 400 validation error rejecting the duplicate) means this
			// isn't real application-level precedence confusion -- see buildFinding's own doc comment
		}
		if reflectedOutsideLinks(dupBody, valueB) && !strings.Contains(dupBody, valueA) {
			f := buildFinding(name, shape, valueA, valueB, testURL.String(), raw)
			return &f
		}
	}
	return nil
}

func testForm(ctx context.Context, client *http.Client, pageURL string, form htmlform.Form, onAttempt func(string)) []Finding {
	actionURL, err := form.ResolveAction(pageURL)
	if err != nil {
		actionURL = pageURL
	}
	method := strings.ToUpper(strings.TrimSpace(form.Method))
	if method == "" {
		method = http.MethodPost
	}

	baseline := url.Values{}
	var testableFields []string
	for _, in := range form.Inputs {
		if in.Type == "submit" || in.Type == "button" || in.Type == "file" {
			continue
		}
		// Found live (2026-09-28 re-audit): this baseline fill ran
		// UNCONDITIONALLY, before the IsCredentialField check below ever
		// got a say -- that check only ever gated whether a field's name
		// was ADDED to testableFields (the HPP-pollution target list),
		// it did nothing to stop THIS line from already writing a
		// synthesized value into baseline for a password/pre-filled-
		// email/username field regardless. baseline is what gets
		// submitted, unchanged, for every OTHER field on every single
		// HPP attempt against any field on this form -- so a real
		// password field was still getting clobbered with
		// SyntheticValue()'s literal test string on every attempt, even
		// once the field itself could no longer be CHOSEN as the
		// pollution target. Never invent a value for one here; submit
		// whatever it already held (possibly empty).
		if in.IsCredentialField() {
			baseline.Set(in.Name, in.Value)
		} else {
			baseline.Set(in.Name, in.SyntheticValue())
		}
		// Deliberately does NOT exclude an EMPTY email/account-shaped
		// field here -- that's exactly the real Mars precedent this
		// package exists for (HackerOne #2341038: a public, unauthenticated
		// "forgot password" form's own empty email input). What IS
		// excluded is htmlform.Input.IsCredentialField's narrower case: a
		// field that's a password, or ALREADY carries a real, non-empty
		// value -- the concrete signal that this is the CURRENTLY
		// LOGGED-IN account's own identity being redisplayed on an
		// authenticated edit-profile page, not a public reset form.
		// Polluting that with two random markers risks changing the
		// scan's own account email/password, a different (and
		// unintended) consequence from the reflection bug this module
		// tests for.
		if in.Type != "hidden" && looksSensitive(in.Name) && !in.IsCredentialField() {
			testableFields = append(testableFields, in.Name)
		}
	}
	// See htmlform.Form.SubmitFieldValue's own doc comment: a form gated
	// behind a named submit button (`isset($_POST['submit'])`, an
	// extremely common real-world pattern) never runs its handler at all
	// without this -- every HPP attempt below would otherwise reach the
	// action URL but silently no-op.
	if name, value, ok := form.SubmitFieldValue(); ok {
		baseline.Set(name, value)
	}
	if len(testableFields) > maxFieldsPerForm {
		testableFields = testableFields[:maxFieldsPerForm]
	}

	var out []Finding
	for _, name := range testableFields {
		if ctx.Err() != nil {
			return out
		}
		if f := testOneFormField(ctx, client, actionURL, method, baseline, name, onAttempt); f != nil {
			out = append(out, *f)
		}
	}
	return out
}

func testOneFormField(ctx context.Context, client *http.Client, actionURL, method string, baseline url.Values, name string, onAttempt func(string)) *Finding {
	valueA := randomMarker("a")
	valueB := randomMarker("b")

	baseVals := url.Values{}
	for k, v := range baseline {
		baseVals[k] = v
	}
	baseVals.Set(name, valueA)

	if onAttempt != nil {
		onAttempt("trying HTTP Parameter Pollution baseline for field " + name + " at " + actionURL)
	}
	baseBody, _, baseStatus, err := submitForm(ctx, client, actionURL, method, baseVals)
	if err != nil || !reflectedOutsideLinks(baseBody, valueA) {
		return nil
	}

	for _, shape := range []string{"repeated-key", "array-bracket"} {
		if ctx.Err() != nil {
			return nil
		}
		dupVals := url.Values{}
		for k, v := range baseline {
			if k == name {
				continue
			}
			dupVals[k] = v
		}
		key := name
		if shape == "array-bracket" {
			key = name + "[]"
		}
		dupVals[key] = []string{valueA, valueB}

		if onAttempt != nil {
			onAttempt("trying HTTP Parameter Pollution (" + shape + ") in field " + name + " at " + actionURL)
		}
		dupBody, raw, dupStatus, err := submitForm(ctx, client, actionURL, method, dupVals)
		if err != nil {
			continue
		}
		if dupStatus != baseStatus {
			continue // a status change (e.g. a 400 validation error rejecting the duplicate) means this
			// isn't real application-level precedence confusion -- see buildFinding's own doc comment
		}
		if reflectedOutsideLinks(dupBody, valueB) && !strings.Contains(dupBody, valueA) {
			f := buildFinding(name, shape, valueA, valueB, actionURL, raw)
			return &f
		}
	}
	return nil
}

func submitForm(ctx context.Context, client *http.Client, actionURL, method string, vals url.Values) (respBody, rawReq string, status int, err error) {
	if method == http.MethodGet {
		u, err := url.Parse(actionURL)
		if err != nil {
			return "", "", 0, err
		}
		u.RawQuery = vals.Encode()
		return fetch(ctx, client, http.MethodGet, u.String(), nil, "")
	}
	return fetch(ctx, client, method, actionURL, strings.NewReader(vals.Encode()), "application/x-www-form-urlencoded")
}
