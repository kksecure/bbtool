// Package racecheck fires a small burst of identical, concurrent
// requests at a discovered state-changing form and checks whether more
// than one came back looking like a "success" -- the classic race-
// condition pattern (a coupon redeemed twice, a limited action
// performed more times than a single-use guard should allow).
//
// This has real side effects on the target -- it actually performs
// whatever action the form triggers, N times, all at once -- so
// candidate forms are deliberately restricted to ones whose submit
// button/action text uses a word associated with a commonly single-
// use/rate-limited action (coupon/redeem/promo/vote/like/claim/apply/
// enter), and explicitly excludes anything that reads as a payment/
// order/transfer/deletion action, to keep the blast radius as narrow
// as this kind of test can be. Callers must still only run this behind
// an explicit opt-in.
package racecheck

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"bbtool/internal/htmlform"
	"bbtool/internal/httpproxy"
	"bbtool/internal/rawreq"
)

const (
	SeverityInfo   = "info"
	SeverityMedium = "medium"
	SeverityHigh   = "high"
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

// candidateWordRe matches an action word associated with a commonly
// single-use or rate-limited operation -- the only kind of form this
// package will fire concurrent duplicate requests at.
var candidateWordRe = regexp.MustCompile(`(?i)coupon|redeem|promo|voucher|discount.?code|vote|like|claim|apply.?code|enter`)

// excludedWordRe excludes anything that reads as a payment, transfer,
// order, or destructive action, regardless of also matching
// candidateWordRe -- e.g. "apply for refund" would otherwise match
// "apply".
var excludedWordRe = regexp.MustCompile(`(?i)payment|checkout|purchase|order|transfer|withdraw|delete|remove|cancel|refund|password|delete.?account`)

// IsCandidateForm reports whether form (found at pageURL, with
// buttonText being its submit control's visible text if known) is
// narrow enough in scope for a concurrent-duplicate-request test.
func IsCandidateForm(form htmlform.Form, buttonText string) bool {
	haystack := strings.ToLower(form.Action + " " + buttonText)
	for _, in := range form.Inputs {
		haystack += " " + strings.ToLower(in.Name)
	}
	if excludedWordRe.MatchString(haystack) {
		return false
	}
	// A structural check alongside excludedWordRe's own text-based one
	// (which only catches a field literally NAMED "password", not a
	// type="password" field named something generic like "field2"): a
	// form reached during the authenticated crawl that has ANY
	// credential field (see htmlform.Input.IsCredentialField) at all is
	// routinely the logged-in account's own edit-profile/change-password
	// form -- firing N concurrent duplicate requests at it would fire N
	// concurrent writes of a synthesized password/email/username, not a
	// safe "same value N times" replay.
	for _, in := range form.Inputs {
		if in.IsCredentialField() {
			return false
		}
	}
	return candidateWordRe.MatchString(haystack)
}

func newClient(ctx context.Context) *http.Client {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(ctx, transport)
	// transport was built and proxy-configured above but never actually
	// attached to the returned client -- every racecheck request had
	// been silently going out over http.DefaultTransport (no
	// InsecureSkipVerify, no Burp proxy) regardless of this function's
	// own config. Fixed here.
	return &http.Client{Timeout: 15 * time.Second, Transport: transport}
}

// rejectionWordRe mirrors bizlogic's heuristic: content suggesting the
// request was rejected/already-used, used to tell a genuine duplicate
// "success" apart from N requests that all just got the same rejection.
var rejectionWordRe = regexp.MustCompile(`(?i)invalid|already (?:used|redeemed|claimed|voted)|expired|not found|error|denied|rate limit|too many requests`)

func looksSuccessful(status int, body string) bool {
	return status >= 200 && status < 400 && !rejectionWordRe.MatchString(body)
}

// TestConcurrentDuplicate fires n identical requests at form (found at
// pageURL) as close to simultaneously as possible -- a WaitGroup
// barrier releases every goroutine only once all requests are built,
// so they hit the server in a tight burst rather than one at a time.
// Exploited=true only when 2 or more of the n attempts independently
// look successful (status 2xx/3xx, no rejection wording) -- a single
// success among n is the expected, correctly-guarded outcome.
func TestConcurrentDuplicate(ctx context.Context, pageURL string, form htmlform.Form, n int, onAttempt func(string)) []Finding {
	actionURL, err := form.ResolveAction(pageURL)
	if err != nil {
		actionURL = pageURL
	}
	fields := url.Values{}
	for _, in := range form.Inputs {
		if in.Type == "submit" || in.Type == "button" {
			continue
		}
		// Defense in depth alongside IsCandidateForm's own structural
		// exclusion above (which should already keep any form with a
		// credential field from reaching this function at all): never
		// invent a synthetic value for one here either.
		if in.IsCredentialField() {
			fields.Set(in.Name, in.Value)
			continue
		}
		fields.Set(in.Name, in.SyntheticValue())
	}
	// See htmlform.Form.SubmitFieldValue's own doc comment: a form gated
	// behind a named submit button never runs its handler at all
	// without this.
	if name, value, ok := form.SubmitFieldValue(); ok {
		fields.Set(name, value)
	}
	method := strings.ToUpper(strings.TrimSpace(form.Method))
	if method == "" {
		method = http.MethodPost
	}

	if onAttempt != nil {
		onAttempt("firing " + strconv.Itoa(n) + " concurrent duplicate requests at " + actionURL)
	}

	// One representative raw request, captured separately from the N
	// concurrent ones actually fired below (which are all identical
	// anyway) -- purely for evidence/replay purposes, so building it
	// doesn't touch anything shared with the concurrent goroutines.
	var raw string
	if repReq, err := http.NewRequestWithContext(ctx, method, actionURL, strings.NewReader(fields.Encode())); err == nil {
		repReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		raw = rawreq.Capture(repReq)
	}

	client := newClient(ctx)
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make([]struct {
		status int
		body   string
		err    error
	}, n)

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := strings.NewReader(fields.Encode())
			req, err := http.NewRequestWithContext(ctx, method, actionURL, body)
			if err != nil {
				results[i].err = err
				return
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			<-start
			resp, err := client.Do(req)
			if err != nil {
				results[i].err = err
				return
			}
			defer resp.Body.Close()
			respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
			results[i].status, results[i].body = resp.StatusCode, string(respBody)
		}(i)
	}
	close(start)
	wg.Wait()

	successCount := 0
	for _, r := range results {
		if r.err == nil && looksSuccessful(r.status, r.body) {
			successCount++
		}
	}

	evidence := strconv.Itoa(successCount) + " of " + strconv.Itoa(n) + " concurrent requests looked successful"
	if successCount >= 2 {
		return []Finding{{
			Title: "Possible race condition: concurrent duplicate requests both succeeded",
			// Exploited deliberately false -- the title says "Possible"
			// and the description below says outright "verify manually
			// what actually happened server-side," which Exploited:true
			// would contradict. No backend-state check (did the coupon/
			// vote count actually increment more than once) exists here:
			// many properly-deduped backends still render an identical
			// generic success page to a rejected duplicate.
			Severity: SeverityHigh, Exploited: false,
			Description: "Firing " + strconv.Itoa(n) + " identical concurrent requests at " + actionURL + " resulted in " +
				strconv.Itoa(successCount) + " of them looking successful (no rejection wording, 2xx/3xx status) -- if this " +
				"action is meant to be single-use or rate-limited (a coupon redemption, a vote, a claim), this suggests " +
				"a race condition around whatever guard is supposed to prevent that. Verify manually what actually " +
				"happened server-side (e.g. was the coupon/action actually applied more than once).",
			Evidence: evidence, URL: actionURL, RawRequest: raw,
		}}
	}
	// No Finding when no race was observed, deliberately: persisting one
	// "not observed" Info row per tested candidate form is the same
	// "attempted, not confirmed" noise class the 403/401-bypass listing
	// rule exists to avoid elsewhere -- nothing actionable comes from a
	// clean result.
	return nil
}
