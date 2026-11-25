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
	"bbtool/internal/ratelimit"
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
	return &http.Client{Timeout: 15 * time.Second, Transport: ratelimit.WrapTransport(ctx, transport)}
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

	client := newClient(ctx)

	// BEFORE the burst: read a baseline occurrence-counter snapshot from
	// the page the form lives on (a plain GET -- the same navigable page a
	// crawler already fetches, so it adds no new write; the POST action
	// endpoint is deliberately NOT GET-probed, since a GET there could
	// itself trigger the state-changing action on a misbehaving target).
	// When the page exposes no count/votes/uses-style counter this stays
	// empty and the honest "looked successful" fallback is used below.
	baseline, haveBaseline := readCounterSnapshot(ctx, client, pageURL)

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

	// AFTER the burst: re-read the same counter and measure the real
	// double-effect. Only attempted when a baseline counter was actually
	// found -- otherwise there is nothing to compare against.
	if haveBaseline {
		if after, haveAfter := readCounterSnapshot(ctx, client, pageURL); haveAfter {
			if field, delta, measured := maxCounterDelta(baseline, after); measured {
				if delta >= 2 {
					// Measured double-effect: a single-use counter climbed
					// by >= 2, so at least two concurrent requests truly
					// took effect. This is ground truth, not a look-alike,
					// so Exploited is true regardless of successCount.
					ev := field + " increased by " + strconv.FormatFloat(delta, 'f', -1, 64) +
						" (before " + strconv.FormatFloat(baseline[field], 'f', -1, 64) +
						", after " + strconv.FormatFloat(after[field], 'f', -1, 64) + ") across " +
						strconv.Itoa(n) + " concurrent requests"
					return []Finding{{
						Title:    "Race condition confirmed: single-use action applied more than once",
						Severity: SeverityHigh, Exploited: true,
						Description: "Firing " + strconv.Itoa(n) + " identical concurrent requests at " + actionURL +
							" made the single-use counter \"" + field + "\" increase by " +
							strconv.FormatFloat(delta, 'f', -1, 64) + " (from " +
							strconv.FormatFloat(baseline[field], 'f', -1, 64) + " to " +
							strconv.FormatFloat(after[field], 'f', -1, 64) + "). A correctly guarded single-use/" +
							"rate-limited action would increment by at most 1; a measured delta of 2 or more is proof " +
							"the guard was bypassed by the concurrent burst (a real double-effect), not merely a " +
							"look-alike success page.",
						Evidence: ev, URL: actionURL, RawRequest: raw,
					}}
				}
				// Counter was measurable and did NOT double (delta < 2):
				// we have proof the backend deduped correctly, so emitting
				// the old "possible race" High here would be a known false
				// positive. Suppress it.
				return nil
			}
		}
	}

	// No Finding beyond the measured counter-delta path above, deliberately.
	// The old "possible race" High fired purely on successCount >= 2
	// (looksSuccessful = 2xx/3xx + no rejection word) whenever no counter
	// field was extractable -- a known false positive on benign dedup
	// endpoints, which routinely render an identical generic success page to
	// a correctly-rejected duplicate. Without a measured double-effect
	// (maxCounterDelta >= 2, handled above with Exploited:true) there is no
	// ground truth that a race actually occurred, so nothing actionable is
	// reported here. onAttempt already carries the attempt to the live log.
	return nil
}
