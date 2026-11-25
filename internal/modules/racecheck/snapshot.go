// This file adds the real "did the race actually win" measurement that
// TestConcurrentDuplicate / TestAPIEndpoint deliberately lacked: both
// only ever counted how many of the N concurrent responses *looked*
// successful (looksSuccessful), which -- as their own doc comments admit
// -- cannot tell a genuine double-effect apart from a properly-deduped
// backend that still renders an identical generic success page to a
// rejected duplicate. The functions here read a numeric counter from the
// target's own state BEFORE and AFTER the burst and compute the delta:
// an occurrence-counter that climbed by >= 2 is proof the single-use
// guard was actually bypassed, not just a look-alike success.
//
// The extractor is adapted from couponabuse.extractMonetarySnapshot /
// codeUseCount (internal/modules/couponabuse/couponabuse.go): same
// walk-the-JSON-tree, sum-numeric-values-by-field-name shape, narrowed
// here to occurrence-counter-shaped field names whose increment
// semantics are reliably +1 per successful single-use action. It is kept
// as a small adapted copy rather than exporting couponabuse's unexported
// internals across the module boundary.
package racecheck

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// counterFieldNameRe matches an OCCURRENCE-counter-shaped field name -- a
// field whose value is a count of how many times a discrete action was
// performed, and which therefore increments by exactly +1 per successful
// single-use action (count/uses/votes/redemptions/claims/quantity...).
//
// Deliberately NARROWER than couponabuse's monetary snapshot: value-
// shaped fields (balance/points/total/amount/price) are EXCLUDED on
// purpose. Their per-operation unit is unknown, so a raw delta magnitude
// proves nothing about *how many times* the action ran -- a single
// legitimate "credit 50 points" would show delta 50 and be mistaken for
// many. Only occurrence counters give a unit-1, FP-safe double-effect
// measurement, so only they gate Exploited:true.
var counterFieldNameRe = regexp.MustCompile(`(?i)^count$|\bcount\b|times.?applied|use.?count|applied.?count|redemption.?count|\buses\b|\bvotes?\b|\bqty\b|quantity|\bredemptions?\b|\bclaims?\b|\blikes?\b`)

// numericSnapshot sums every numeric value found under a counter-shaped
// field name, keyed by the lowercased field name. Summing (rather than
// last-write-wins) means a per-item counter broken out across an array
// still produces a stable total; because the SAME summation is used for
// the before and after snapshots, any unrelated constant counters cancel
// out in the delta, leaving only the change caused by the burst.
type numericSnapshot map[string]float64

// numberValueAny mirrors couponabuse.numberValue: a JSON counter is
// usually a float64, but some backends serialise it as a numeric string.
func numberValueAny(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(t), 64); err == nil {
			return f, true
		}
	}
	return 0, false
}

// extractCounterSnapshot walks body's JSON tree once, summing every
// numeric value under an occurrence-counter-shaped field name. A body
// that is not JSON (e.g. an HTML page) yields an empty snapshot, which
// callers treat as "no companion counter available" -> honest fallback.
func extractCounterSnapshot(body []byte) numericSnapshot {
	snap := numericSnapshot{}
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return snap
	}
	var walk func(node any)
	walk = func(node any) {
		switch t := node.(type) {
		case map[string]any:
			for k, val := range t {
				if counterFieldNameRe.MatchString(k) {
					if n, ok := numberValueAny(val); ok {
						snap[strings.ToLower(k)] += n
					}
				}
				walk(val)
			}
		case []any:
			for _, item := range t {
				walk(item)
			}
		}
	}
	walk(v)
	return snap
}

// readCounterSnapshot issues a single companion GET (a read, never a
// write) and extracts the occurrence-counter snapshot from its body. The
// bool reports whether at least one counter was actually found -- when
// false, no double-effect is measurable and the caller must keep the
// existing Exploited:false "looked successful" behavior unchanged.
func readCounterSnapshot(ctx context.Context, client *http.Client, getURL string) (numericSnapshot, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, getURL, nil)
	if err != nil {
		return nil, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	snap := extractCounterSnapshot(body)
	if len(snap) == 0 {
		return nil, false
	}
	return snap, true
}

// maxCounterDelta returns the largest increase of any counter field that
// is present in BOTH snapshots, and whether such a comparable counter
// existed at all. Requiring the key in both snapshots means a counter
// that only appears post-burst (and so has no trustworthy baseline) does
// not get mistaken for a jump from zero.
func maxCounterDelta(before, after numericSnapshot) (field string, delta float64, measured bool) {
	for k, a := range after {
		b, ok := before[k]
		if !ok {
			continue
		}
		measured = true
		if d := a - b; d > delta {
			field, delta = k, d
		}
	}
	return field, delta, measured
}
