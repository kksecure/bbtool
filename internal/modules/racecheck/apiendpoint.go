// This file is TestConcurrentDuplicate's JSON/XHR-API counterpart: the
// rest of this package only ever reaches an htmlform.Form-based entry
// point (IsCandidateForm/TestConcurrentDuplicate), so a "redeem
// coupon"/"claim"/"vote" action fired purely via fetch()/XHR on a
// modern SPA -- with no <form> element behind it at all -- was never
// race-tested, even though the exact same race-condition pattern
// applies identically regardless of how the client happens to submit
// the request. No new confirmation logic lives here: this reuses
// looksSuccessful/the same WaitGroup-barrier concurrent-fire shape
// TestConcurrentDuplicate already established.
package racecheck

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"bbtool/internal/htmlform"
	"bbtool/internal/modules/apischema"
	"bbtool/internal/rawreq"
)

// IsCandidateEndpoint mirrors IsCandidateForm's own reasoning exactly,
// against an API endpoint's own path/body-field names instead of a
// form's action/button text/input names. Exported so a caller (scan.go)
// can pre-filter the SAME way it already does for IsCandidateForm
// before deciding whether to spend its own once-per-host "did we even
// attempt this" bookkeeping on a given endpoint -- TestAPIEndpoint
// below re-checks this itself too, so calling it directly without this
// pre-check is still always safe, just loses that bookkeeping distinction.
func IsCandidateEndpoint(path string, bodyFieldNames []string) bool {
	haystack := strings.ToLower(path)
	for _, name := range bodyFieldNames {
		haystack += " " + strings.ToLower(name)
	}
	if excludedWordRe.MatchString(haystack) {
		return false
	}
	return candidateWordRe.MatchString(haystack)
}

// HasCredentialShapedBodyField mirrors IsCandidateForm's own structural
// check alongside its text-based one: a credential-shaped field
// anywhere in the endpoint's body (even one BaselineParams itself
// wouldn't offer as a fuzz TARGET, since baselineBody -- the actual
// JSON payload this file fires N times concurrently -- still carries
// every field's own real/synthetic value regardless) means this
// endpoint is never a safe concurrent-fire candidate, the same
// "logged-in account's own edit-profile/change-password action" risk
// IsCandidateForm's own doc comment names. Exported alongside
// IsCandidateEndpoint so a caller (scan.go) can run the exact same full
// gate IsCandidateForm itself encapsulates in one call, BEFORE deciding
// whether to mark a host as "an endpoint was attempted" -- without this,
// a host whose only keyword-matching endpoint happens to also be
// credential-shaped would be marked tested (and never retried against a
// different candidate) despite TestAPIEndpoint never actually firing a
// single request.
func HasCredentialShapedBodyField(baselineBody map[string]string) bool {
	for name, val := range baselineBody {
		// A JSON body field obviously never carries a real
		// type="password" HTML attribute -- apischema.FieldLooksLikePassword
		// is BaselineParams' own stand-in for it (see that var's doc
		// comment), reused here rather than kept as a second, driftable
		// copy of the same regex.
		typ := ""
		if apischema.FieldLooksLikePassword.MatchString(name) {
			typ = "password"
		}
		if (htmlform.Input{Name: name, Value: val, Type: typ}).IsCredentialField() {
			return true
		}
	}
	return false
}

// TestAPIEndpoint fires n identical, concurrent requests at ep (a
// documented REST endpoint) and checks whether more than one came back
// looking like a "success" -- see this file's own doc comment and
// TestConcurrentDuplicate's doc comment for the full race-condition
// reasoning, identical here. Only ever attempted against a POST/PUT/
// PATCH endpoint (a GET has no state-changing body to fire
// concurrently) that both looks like a genuine single-use/rate-limited
// action (isCandidateEndpoint) and carries no credential-shaped body
// field at all (hasCredentialShapedBodyField) -- this has real side
// effects on the target, same as TestConcurrentDuplicate, so callers
// must still only run this behind the same explicit opt-in.
func TestAPIEndpoint(ctx context.Context, client *http.Client, baseURL string, ep apischema.Endpoint, n int, onAttempt func(string)) []Finding {
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch {
		return nil
	}

	fullURL, err := apischema.ResolveURL(baseURL, ep)
	if err != nil {
		return nil
	}

	_, bodyTargets, _, baselineBody := apischema.BaselineParams(ep)
	if !IsCandidateEndpoint(ep.Path, bodyTargets) {
		return nil
	}
	if HasCredentialShapedBodyField(baselineBody) {
		return nil
	}

	var bodyBytes []byte
	if len(baselineBody) > 0 {
		payload := make(map[string]any, len(baselineBody))
		for k, v := range baselineBody {
			payload[k] = v
		}
		raw, merr := json.Marshal(payload)
		if merr != nil {
			return nil
		}
		bodyBytes = raw
	}

	// BEFORE the burst: read a baseline occurrence-counter snapshot via a
	// companion GET on the same resource URL (a read, never a write). When
	// the resource exposes no count/votes/uses-style counter this stays
	// empty and the honest "looked successful" fallback is used below.
	baseline, haveBaseline := readCounterSnapshot(ctx, client, fullURL)

	if onAttempt != nil {
		onAttempt(fmt.Sprintf("firing %d concurrent duplicate requests at %s %s", n, method, fullURL))
	}

	var raw string
	if repReq, rerr := http.NewRequestWithContext(ctx, method, fullURL, bytes.NewReader(bodyBytes)); rerr == nil {
		repReq.Header.Set("Content-Type", "application/json")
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
			req, err := http.NewRequestWithContext(ctx, method, fullURL, bytes.NewReader(bodyBytes))
			if err != nil {
				results[i].err = err
				return
			}
			req.Header.Set("Content-Type", "application/json")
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
	// double-effect. Only attempted when a baseline counter was found.
	if haveBaseline {
		if after, haveAfter := readCounterSnapshot(ctx, client, fullURL); haveAfter {
			if field, delta, measured := maxCounterDelta(baseline, after); measured {
				if delta >= 2 {
					// Measured double-effect: a single-use counter climbed
					// by >= 2, so at least two concurrent requests truly
					// took effect -- ground truth, so Exploited is true
					// regardless of successCount.
					ev := fmt.Sprintf("%s increased by %s (before %s, after %s) across %d concurrent requests",
						field,
						strconv.FormatFloat(delta, 'f', -1, 64),
						strconv.FormatFloat(baseline[field], 'f', -1, 64),
						strconv.FormatFloat(after[field], 'f', -1, 64), n)
					return []Finding{{
						Title:    "Race condition confirmed: single-use API action applied more than once",
						Severity: SeverityHigh, Exploited: true,
						Description: fmt.Sprintf("Firing %d identical concurrent requests at %s %s made the single-use "+
							"counter %q increase by %s (from %s to %s). A correctly guarded single-use/rate-limited "+
							"action would increment by at most 1; a measured delta of 2 or more is proof the guard was "+
							"bypassed by the concurrent burst (a real double-effect), not merely a look-alike success page.",
							n, method, fullURL, field,
							strconv.FormatFloat(delta, 'f', -1, 64),
							strconv.FormatFloat(baseline[field], 'f', -1, 64),
							strconv.FormatFloat(after[field], 'f', -1, 64)),
						Evidence: ev, URL: fullURL, RawRequest: raw,
					}}
				}
				// Counter measurable and did NOT double: proof the backend
				// deduped correctly, so the old "possible race" High would
				// be a known false positive. Suppress it.
				return nil
			}
		}
	}

	// No Finding beyond the measured counter-delta path above, deliberately.
	// The old "possible race" High fired purely on successCount >= 2
	// (looksSuccessful = 2xx/3xx + no rejection word) whenever no counter
	// field was extractable -- a known false positive on benign dedup
	// endpoints. Without a measured double-effect (maxCounterDelta >= 2,
	// handled above with Exploited:true) there is no ground truth that a
	// race actually occurred, so nothing actionable is reported here.
	return nil
}
