// Package bizlogic does two best-effort, heuristic business-logic
// checks: numeric-parameter tampering (does a form accept an
// obviously-invalid price/quantity/amount, like negative or zero?)
// and multi-step-workflow step-skip (can a later step of a detected
// step-N workflow be reached directly, without completing earlier
// steps?).
//
// Both are inherently heuristic -- there's no generic way to know
// what a given business actually intends to allow, so every result is
// reported as evidence to verify manually, and the numeric-tampering
// check actually submits a real, potentially state-changing request
// (unlike step-skip, which is a read-only GET) -- that's why this
// whole package sits behind one opt-in scan option rather than running
// by default.
//
// A curated set of 10 disclosed HackerOne "price manipulation"-themed
// reports (#682344, #364843, #1403176, #17502, #1328278, #927661,
// #771694, #1562515, #614523, #1420697) was reviewed against this
// package on 2026-09-07: negative/zero values, a tiny-but-positive
// value, integer-overflow boundaries, and field omission are all now
// covered by tamperValues/testFieldOmission above.
//
// Deliberately NOT automated: price/plan-ID substitution (HackerOne
// #1403176 Acronis, #1328278 Stripe -- referencing a different,
// cheaper/archived price or plan identifier found elsewhere on the
// site, rather than tampering with a raw numeric value). Detecting
// this would need a cross-page pool of every price/plan/coupon-shaped
// ID seen anywhere during the crawl, plus a substitution strategy
// careful enough not to submit what could look like someone else's
// real coupon/order ID -- a genuinely different (and larger) piece of
// state-management infrastructure than this package has today, not a
// same-shape extension of the per-form numeric checks above. Also not
// automated: #1420697 (lemlist, "improper handling of payment leads to
// bypass") -- too workflow-specific to generalize from a title alone;
// TestStepSkip already covers the generic "reach a later step without
// completing an earlier one" shape this might reduce to, for apps
// whose flow is step-N-URL-shaped.
package bizlogic

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"bbtool/internal/htmlform"
	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const (
	SeverityInfo   = "info"
	SeverityLow    = "low"
	SeverityMedium = "medium"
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

// numericFieldNeedles are substrings looked for (case-insensitively) in
// an input's name -- used by valueAppearsBoundToField below as extra
// vocabulary a genuine price/quantity echo is expected to sit near
// (alongside the field's own name), not as FindNumericFields' own
// inclusion gate any more (see that function's own doc comment for why
// that changed).
var numericFieldNeedles = []string{"price", "amount", "total", "qty", "quantity", "cost", "discount", "fee", "balance"}

// nonMonetaryNumericFieldNeedles are substrings that mean a numeric-
// valued field is something OTHER than a price/quantity worth tamper-
// testing here -- an id/page-number/CSRF-token/date/postal-code field
// commonly holds a real number too, but tampering with it tests an
// entirely different bug class (BOLA, pagination, CSRF, input
// validation) this package isn't built to confirm, and reporting it as
// a "numeric field accepts an invalid value" finding would just be
// noise. Used by FindNumericFields as an EXCLUSION list -- see its own
// doc comment for why this replaced the old needle-based inclusion
// list.
var nonMonetaryNumericFieldNeedles = []string{
	"id", "page", "csrf", "token", "index", "offset", "count",
	"year", "month", "day", "zip", "postal", "phone", "otp", "pin",
	"rating", "star", "version",
}

// tamperValues are the obviously-invalid values tried per detected
// field. A curated survey of real disclosed price-manipulation
// reports (HackerOne #682344 WordPress, #364843 Upserve/OLO, #17502
// Uzbey, #927661 Eternal, #771694 Semrush, #1562515 Glovo, #614523
// Eternal) informed this list well beyond the original two:
//   - negative/zero: the two most obviously-invalid values, and the
//     only ones a naive validator commonly checks for.
//   - a tiny-but-still-positive value (0.01): just as common in real
//     reports as negative/zero, and a naive ">= 0"/">  0" check lets
//     it straight through -- the bug in most of these reports wasn't
//     "no validation at all," it was "never checked against the
//     server's own known catalog price," which zero and negative
//     values don't distinguish from a real validation gap on their own.
//   - integer-overflow boundaries: a value that overflows a 32- or
//     64-bit signed integer can wrap around to a small (or negative)
//     number server-side (HackerOne #1562515, Glovo) even though the
//     submitted string itself looks like an unremarkable large
//     positive number -- a distinct bypass from a naive ">= 0"/"> 0"
//     check on the successfully-parsed value. 4294967297 (2^32+1) and
//     2147483648 (2^31) are chosen specifically because they wrap to a
//     small positive (1) and a large-magnitude negative (INT32_MIN)
//     value respectively under the classic uint64->int32 truncation
//     bug, covering both real failure shapes; the last value is large
//     enough to overflow uint64 entirely, for a server whose own
//     parser doesn't even bound-check before that point.
var tamperValues = []string{
	"-1", "0", "0.01",
	"2147483648", "4294967297", "9223372036854775808", "99999999999999999999999999",
}

// rejectionWordRe matches response content that suggests the tampered
// value was rejected -- used to avoid over-claiming "accepted" on a
// response that's actually an error page.
var rejectionWordRe = regexp.MustCompile(`(?i)invalid|error|denied|not allowed|must be (?:greater|positive|at least)|out of range|bad request`)

// valueAppearsBoundToField reports whether tv appears in body genuinely
// bound to field's own value, not merely present somewhere on the page
// -- a bare substring search on a short, generic tamper value ("0",
// "-1") matches almost any real HTML page (a CSS "margin:0", a
// tabindex="0", an unrelated already-zero field, a Google Analytics ID)
// with zero relation to whether the tampered field was actually
// accepted at that value. This is the same bug class apibola's
// idAppearsAsJSONValue was built to prevent for IDs, applied here to a
// numeric field instead.
//
// The context required nearby is deliberately wider than just field's
// own internal name: a real order-confirmation page almost always
// echoes a tampered price/quantity back next to its human-readable
// LABEL ("Total: $0.01"), not the raw HTML input name a user never
// sees -- so the same numericFieldNeedles words this package already
// uses to recognize a numeric field in the first place (price, amount,
// total, qty, quantity, cost, discount, fee, balance) double as the
// vocabulary a genuine echo is expected to sit near. A short/generic
// value appearing with NONE of that vocabulary nearby is exactly the
// unrelated-CSS/analytics-ID false-positive shape this fix closes.
func valueAppearsBoundToField(body, field, tv string) bool {
	const proximityWindow = 150
	lbody := strings.ToLower(body)
	ltv := strings.ToLower(tv)
	if ltv == "" {
		return false
	}
	contextWords := append([]string{strings.ToLower(field)}, numericFieldNeedles...)

	searchFrom := 0
	for {
		idx := strings.Index(lbody[searchFrom:], ltv)
		if idx < 0 {
			return false
		}
		idx += searchFrom
		start := idx - proximityWindow
		if start < 0 {
			start = 0
		}
		end := idx + len(ltv) + proximityWindow
		if end > len(lbody) {
			end = len(lbody)
		}
		window := lbody[start:end]
		for _, w := range contextWords {
			if strings.Contains(window, w) {
				return true
			}
		}
		searchFrom = idx + len(ltv)
		if searchFrom >= len(lbody) {
			return false
		}
	}
}

// FindNumericFields returns form's inputs whose CURRENT VALUE genuinely
// parses as a number, excluding fields whose name marks them as some
// other kind of numeric field entirely (an id/page/CSRF token --
// nonMonetaryNumericFieldNeedles).
//
// Used to require the field's NAME to also contain a price/quantity
// word (numericFieldNeedles) on top of that -- found live (2026-09-28):
// the value-parses-as-a-number check already IS the real, structural
// signal that a field is worth tamper-testing (the same class of "a
// real signal already available, ANDed with a needless name guess on
// top" bug this project's location.search/AngularJS-CSTI-via-form
// fixes closed elsewhere) -- a genuinely numeric-valued field named
// "unitValue"/"subtotalDue"/"vat"/"shipping"/"rate"/"premium" was
// silently skipped for containing none of the original 9 needle words,
// even though its own current value already proved it numeric. An
// exclusion list for the (comparatively small, enumerable) set of
// numeric fields that are NOT a price/quantity concern is far more
// robust than an inclusion list can ever be for the effectively
// unbounded real-world vocabulary of monetary field names.
func FindNumericFields(form htmlform.Form) []htmlform.Input {
	var out []htmlform.Input
	for _, in := range form.Inputs {
		if in.Type == "submit" || in.Type == "button" || in.Type == "checkbox" || in.Type == "radio" {
			continue
		}
		if _, err := strconv.ParseFloat(strings.TrimSpace(in.Value), 64); err != nil {
			continue
		}
		lname := strings.ToLower(in.Name)
		excluded := false
		for _, needle := range nonMonetaryNumericFieldNeedles {
			if strings.Contains(lname, needle) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		out = append(out, in)
	}
	return out
}

func newClient(ctx context.Context) *http.Client {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(ctx, transport)
	// A fresh, empty cookie jar: for a single-request check (the whole
	// non-aggressive path) this has no observable effect, but it lets the
	// aggressive checkout-completion path carry any session cookie the
	// review step set forward to the complete-order step the same way a
	// real browser would. TestStepSkip deliberately uses its own fresh
	// newClient per call, so each still gets an empty jar, matching its
	// "brand-new, unauthenticated session" contract.
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Timeout:   15 * time.Second,
		Jar:       jar,
		Transport: ratelimit.WrapTransport(ctx, transport),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

func submitForm(ctx context.Context, client *http.Client, actionURL, method string, fields map[string]string) (status int, body string, rawReq string, err error) {
	data := url.Values{}
	for k, v := range fields {
		data.Set(k, v)
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodPost
	}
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
		return 0, "", "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, string(raw), rawreq.Capture(req), nil
}

// TestNumericTampering submits pageURL's form once per detected
// numeric field x tamper value, keeping every other field at its
// original value, and classifies each attempt: Exploited=true only
// when the tampered value is reflected back in the response body
// (concrete evidence it was accepted and used, not just that the HTTP
// request itself succeeded); a "possibly accepted" low-severity result
// when the response looks successful with no rejection wording but the
// value isn't reflected; and an info-level "rejected" result otherwise.
//
// aggressive gates the opt-in checkout-completion proof (scan.go wires
// it to scope.EnableAggressiveExploit). When false this function behaves
// exactly as it always did -- a reflected-at-review value stays a Medium
// Exploited:false finding. When true, after a tampered value is
// reflected at a review step, it additionally attempts to COMPLETE the
// checkout, but ONLY in cases that provably move no real money (a total
// <= 0, or an order created in a pending/unpaid state before any real
// payment step), and upgrades to an Exploited:true finding ONLY on a
// genuine order-created/success response carrying the tampered total --
// see checkout.go for the full safe-vs-real-payment reasoning.
func TestNumericTampering(ctx context.Context, pageURL string, form htmlform.Form, aggressive bool, onAttempt func(string)) []Finding {
	actionURL, err := form.ResolveAction(pageURL)
	if err != nil {
		actionURL = pageURL
	}
	fields := FindNumericFields(form)
	if len(fields) == 0 {
		return nil
	}
	client := newClient(ctx)

	baseline := map[string]string{}
	for _, in := range form.Inputs {
		if in.Type == "submit" || in.Type == "button" {
			continue
		}
		// A type-aware synthesized value for every OTHER field (a
		// required email/select alongside the numeric field under test)
		// so the whole submission doesn't get rejected by validation
		// before the tampered numeric value is even evaluated -- the
		// field actually under test is overwritten by attempt[field.Name]
		// = tv immediately below regardless, so this never affects it.
		baseline[in.Name] = in.SyntheticValue()
	}
	// See htmlform.Form.SubmitFieldValue's own doc comment: a form gated
	// behind a named submit button never runs its handler at all
	// without this.
	if name, value, ok := form.SubmitFieldValue(); ok {
		baseline[name] = value
	}

	var out []Finding
	// completionAttempts/completionSucceeded bound the aggressive-only
	// checkout-completion path: each completion is a real (free/unpaid)
	// state-changing write, so we make at most maxCompletionAttempts and
	// stop entirely once one succeeds.
	completionAttempts := 0
	completionSucceeded := false
	for _, field := range fields {
		for _, tv := range tamperValues {
			if onAttempt != nil {
				onAttempt("trying " + field.Name + "=" + tv + " against " + actionURL)
			}
			attempt := map[string]string{}
			for k, v := range baseline {
				attempt[k] = v
			}
			attempt[field.Name] = tv

			status, body, raw, err := submitForm(ctx, client, actionURL, form.Method, attempt)
			if err != nil {
				continue
			}
			evidence := field.Name + "=" + tv
			switch {
			case status >= 200 && status < 400 && valueAppearsBoundToField(body, field.Name, tv) && !rejectionWordRe.MatchString(body):
				// Aggressive-only: the tampered value was reflected at a
				// review step -- try to turn that into genuine proof by
				// completing the checkout, but only in cases that provably
				// move no real money (see checkout.go). On success this
				// replaces the reflected-at-review Medium finding below with
				// an Exploited:true one for this attempt.
				if aggressive && !completionSucceeded && completionAttempts < maxCompletionAttempts {
					completionAttempts++
					if f, ok := attemptCheckoutCompletion(ctx, client, actionURL, body, form.Method, field.Name, tv, onAttempt); ok {
						out = append(out, *f)
						completionSucceeded = true
						continue
					}
				}
				out = append(out, Finding{
					Title: "Numeric field accepts an invalid value: " + field.Name,
					// Exploited deliberately false -- the description
					// below says outright "verify manually whether this
					// actually affects a real transaction/order," which
					// Exploited:true would contradict. An intermediate
					// "review your order" step commonly echoes entered
					// values before real server-side validation later in
					// the flow, so reflection-with-no-rejection-wording
					// alone isn't proof a tampered value drove a
					// completed transaction.
					Severity: SeverityMedium, Exploited: false,
					Description: "Submitting " + evidence + " to " + actionURL + " (status " + strconv.Itoa(status) + ") produced a response " +
						"that reflects the tampered value back with no rejection wording -- this looks like the backend accepted and used an " +
						"invalid " + field.Name + ". Verify manually whether this actually affects a real transaction/order.",
					Evidence: evidence, URL: actionURL, RawRequest: raw,
				})
			default:
				// No Finding here, deliberately. This covers BOTH a plain
				// rejection AND a 2xx-with-no-rejection-wording where the
				// tampered value was NOT reflected back: neither is proof
				// the invalid value was accepted. The old "may accept an
				// invalid value" Low fired on that bare 2xx + no-rejection
				// signal, which is a known false positive (most backends
				// return a generic 200 without echoing or validating the
				// value until a later step). A form with 5 numeric fields x
				// 10 tamper values would otherwise persist dozens of
				// unconfirmed rows per form. Only the reflected-at-review
				// case above (value provably bound to the field) is kept.
				// onAttempt already carries the attempt to the live log.
			}
		}
	}

	out = append(out, testFieldOmission(ctx, client, actionURL, form.Method, baseline, fields, onAttempt)...)
	return out
}

// testFieldOmission submits the form once per detected numeric field
// with that field removed from the request entirely -- not set to a
// tampered value, simply absent -- since some validation only runs
// when the parameter is found in the request at all (HackerOne
// #614523, Eternal: manipulating the order amount by removing the
// cancellation-amount parameter rather than changing its value).
//
// A finding is emitted ONLY on an OBSERVED favorable effect, not on the
// bare "2xx + no rejection word" signal the old code used (which fired on
// any backend that legitimately treats the field as optional -- a known
// false positive). The gate compares a baseline response (all fields
// present) against the omitted one: the field's value must be reflected
// bound to the field WHEN PRESENT (proving it genuinely influences the
// response) and must be GONE from the omitted response (proving the
// server silently used a different, defaulted value rather than requiring
// it), with both responses accepted (2xx, no rejection wording). Without
// that measured difference there is nothing to report. Still never
// Exploited=true: the favorable default's real monetary impact isn't
// confirmed here.
func testFieldOmission(ctx context.Context, client *http.Client, actionURL, method string, baseline map[string]string, fields []htmlform.Input, onAttempt func(string)) []Finding {
	var out []Finding

	// Control response with every field present -- what each omission is
	// measured against. If the full submission is itself rejected/errored
	// there is no usable baseline, so nothing can be concluded.
	baseStatus, baseBody, _, baseErr := submitForm(ctx, client, actionURL, method, baseline)
	baselineUsable := baseErr == nil && baseStatus >= 200 && baseStatus < 400 && !rejectionWordRe.MatchString(baseBody)

	for _, field := range fields {
		if onAttempt != nil {
			onAttempt("trying to omit " + field.Name + " entirely against " + actionURL)
		}
		if !baselineUsable {
			continue
		}
		baseVal := baseline[field.Name]
		// The field must provably influence the response when present (its
		// value echoed back bound to the field). A field the response never
		// reflects offers no measurable omission effect to observe.
		if !valueAppearsBoundToField(baseBody, field.Name, baseVal) {
			continue
		}
		attempt := map[string]string{}
		for k, v := range baseline {
			if k == field.Name {
				continue
			}
			attempt[k] = v
		}
		status, body, raw, err := submitForm(ctx, client, actionURL, method, attempt)
		if err != nil {
			continue
		}
		// Observed favorable effect: the omission was accepted (2xx, no
		// rejection) AND the field's own value -- present in the baseline
		// response -- is gone from this one, i.e. the server silently used
		// a different (defaulted) value instead of requiring and validating
		// it. A plain rejection, or a 2xx where the field's value is
		// unchanged/reflected either way, produces no finding (deliberately
		// -- that is the old false-positive signal and the per-field noise
		// class TestNumericTampering's own loop was already fixed for).
		if status >= 200 && status < 400 && !rejectionWordRe.MatchString(body) &&
			!valueAppearsBoundToField(body, field.Name, baseVal) {
			evidence := field.Name + " omitted entirely; value " + baseVal + " reflected when present, gone when omitted"
			out = append(out, Finding{
				Title:    "Numeric field silently ignored when omitted: " + field.Name,
				Severity: SeverityLow,
				Description: "Submitting the form to " + actionURL + " with the " + field.Name + " parameter removed entirely (status " +
					strconv.Itoa(status) + ") was accepted with no rejection wording, and the value this field carried when present (" + baseVal +
					") no longer appears in the response -- so the server silently used a different default instead of requiring and validating " +
					"it the way it does when a value is actually present (HackerOne #614523). Verify manually whether that default (e.g. 0/free) " +
					"is favorable to an attacker.",
				Evidence: evidence, URL: actionURL, RawRequest: raw,
			})
		}
	}
	return out
}

// stepRe matches a "step" segment followed by a number, either in a
// path segment (/step-3, /step3, /steps/3) or a query parameter
// (?step=3, &step=3).
var stepRe = regexp.MustCompile(`(?i)step[-_/=]?(\d+)`)

// DetectWorkflowSteps groups pageURLs by everything except a detected
// step number and returns the highest-numbered URL from every group
// that has 2 or more distinct step numbers -- a single step-shaped URL
// with nothing else nearby is more likely a coincidence than a real
// multi-step workflow.
func DetectWorkflowSteps(pageURLs []string) []string {
	type group struct {
		maxN     int
		maxURL   string
		distinct map[int]bool
	}
	groups := map[string]*group{}
	for _, u := range pageURLs {
		loc := stepRe.FindStringSubmatchIndex(u)
		if loc == nil {
			continue
		}
		n, err := strconv.Atoi(u[loc[2]:loc[3]])
		if err != nil {
			continue
		}
		key := u[:loc[2]] + "N" + u[loc[3]:]
		g, ok := groups[key]
		if !ok {
			g = &group{distinct: map[int]bool{}}
			groups[key] = g
		}
		g.distinct[n] = true
		if n > g.maxN || g.maxURL == "" {
			g.maxN, g.maxURL = n, u
		}
	}
	var out []string
	for _, g := range groups {
		if len(g.distinct) >= 2 {
			out = append(out, g.maxURL)
		}
	}
	return out
}

// loginPageMarkerRe matches content shaped like a login page or an
// explicit "start over"/session-expired message -- used to avoid
// flagging a step-skip attempt that was actually properly redirected
// back to an earlier point in the flow.
var loginPageMarkerRe = regexp.MustCompile(`(?i)type="password"|log ?in|sign ?in|session (?:expired|timed out)|start (?:over|from)|please complete`)

// workflowStateMarkerRe matches wording that only a later workflow step
// which actually EXPOSES state built up by earlier steps would carry: an
// order/cart summary, a running total, a confirmation/review of entered
// shipping/payment/booking details. Reaching such a page directly from a
// fresh unauthenticated session is real evidence the step-completion
// order isn't enforced. A generic step-shaped page with none of this
// (a static informational page that merely happens to sit at /step-3)
// reaching 200 directly is NOT, on its own, an enforcement gap -- it is
// the old false-positive signal and is no longer reported.
var workflowStateMarkerRe = regexp.MustCompile(`(?i)your (order|cart|purchase|booking|reservation)|order (summary|total|confirmation|details)|cart (total|summary|contents)|sub-?total|shipping address|billing address|payment (method|details)|review your|confirm your|items? in your (cart|order)`)

// TestStepSkip fetches stepURL with a fresh, entirely unauthenticated
// client (its own empty cookie jar) -- deliberately not reusing
// whatever session the crawl already built up, since that session may
// have already legitimately visited the earlier steps, which would
// make the test meaningless. A fresh session hitting a later step
// directly and getting back a 200 that both looks like a workflow step
// (not a login/restart page) AND exposes earlier-step state
// (workflowStateMarkerRe) is reported as possible evidence of missing
// step-completion enforcement.
func TestStepSkip(ctx context.Context, stepURL string) []Finding {
	client := newClient(ctx)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, stepURL, nil)
	if err != nil {
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return []Finding{{
			Title:       "Could not test workflow step-skip",
			Severity:    SeverityInfo,
			Description: "Fetching " + stepURL + " directly with a fresh session failed: " + err.Error(),
			URL:         stepURL,
		}}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	bodyStr := string(body)
	raw := rawreq.Capture(req)

	if resp.StatusCode == 200 && !loginPageMarkerRe.MatchString(bodyStr) && workflowStateMarkerRe.MatchString(bodyStr) {
		return []Finding{{
			Title:    "Possible workflow step-skip: " + stepURL,
			Severity: SeverityLow,
			Description: "Fetching " + stepURL + " directly with a brand-new, unauthenticated session (never having visited any earlier " +
				"step of this workflow) returned a 200 that is not a login/restart page AND exposes state that should only exist after " +
				"earlier steps were completed (an order/cart summary, a running total, or a review of entered shipping/payment details). " +
				"This suggests the step-completion order isn't enforced server-side -- verify manually that the exposed state is genuinely " +
				"tied to an earlier step rather than static page content.",
			URL: stepURL, RawRequest: raw,
		}}
	}
	// No Finding when the step-skip attempt didn't reach the page directly,
	// deliberately: a workflow with several detected steps would otherwise
	// persist one "did not reach the page directly" Info row per step --
	// the same "attempted, not confirmed" noise class TestNumericTampering's
	// own tamper-value loop was already fixed for. Nothing actionable comes
	// from a clean redirect/login-wall response.
	return nil
}
