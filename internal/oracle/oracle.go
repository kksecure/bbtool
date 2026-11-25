// Package oracle is the ONE shared place where a boolean-differential
// check (blind SQLi, MongoDB $where, ...) decides whether a TRUE/FALSE
// response split is the application answering the injected condition,
// or just noise from the target / its edge.
//
// Why it exists: every module used to carry its own copy of this logic,
// so a hardening fix landed in one module and silently missed the
// others. Concretely: asm.goallsecure.com/__l5e/trackevents (a Lovable
// telemetry beacon that 400s every payload identically) was reported as
// blind SQLi (fixed in blindsqli on 2026-11-19 with a determinism gate)
// and then AGAIN as MongoDB $where injection on 2026-11-24 -- nosqli had
// its own oracle that never got that gate. The captured traffic showed
// only two responses ever: 400/43 bytes and 429/149 bytes (rate
// limiting); the "FALSE branch differs" signal was the edge throttling
// some requests. Any module with a TRUE/FALSE oracle must route its
// sampling through Throttled and Reproduces so a fix here reaches all.
package oracle

import (
	"context"
	"strings"
)

// Throttled reports a response that reflects the server's or its edge's
// own load / anti-automation state instead of the application's answer
// to the payload: rate limiting, overload, gateway failures, timeouts.
// Such a response is never evidence of a boolean split -- the same
// request sent a moment later can get a different answer.
func Throttled(status int, body string) bool {
	switch status {
	case 408, 429, 502, 503, 504, 509:
		return true
	}
	if status >= 520 && status <= 530 { // Cloudflare origin/edge errors
		return true
	}
	if status < 400 {
		return false // a normal page may legitimately mention "rate limit"
	}
	head := strings.ToLower(body)
	if len(head) > 4096 {
		head = head[:4096]
	}
	for _, m := range throttleMarkers {
		if strings.Contains(head, m) {
			return true
		}
	}
	return false
}

var throttleMarkers = []string{
	"too many requests", "rate limit", "rate-limit", "ratelimit", "rate limited",
	"slow down", "throttl", "try again later", "quota exceeded", "request limit",
}

// AnyThrottled reports whether any of the given (status, body) samples
// is Throttled. Pass statuses and bodies pairwise.
func AnyThrottled(samples ...Sample) bool {
	for _, s := range samples {
		if Throttled(s.Status, s.Body) {
			return true
		}
	}
	return false
}

// Sample is one response as an oracle sees it.
type Sample struct {
	Status int
	Body   string
}

// Fetch sends payload through the injection point under test.
type Fetch func(ctx context.Context, payload string) (Sample, error)

// StabilityRounds is how many extra baseline/TRUE/FALSE rounds a
// candidate must reproduce in Reproduces, on top of whatever rounds the
// module already ran (two, in every current caller): a noisy endpoint
// must win the coin-flip on every one of them or it is rejected.
const StabilityRounds = 3

// Reproduces re-samples baseline/TRUE/FALSE `rounds` more times and
// reports whether the split held on EVERY round, with the reason when it
// did not. A round fails on any request error, any Throttled response,
// the baseline drifting away from ref (same decides "same response"),
// split (the module's own per-context comparison, which can also reject
// module-specific noise such as WAF pages) not holding, or the FALSE
// response itself changing between rounds -- a real FALSE branch is as
// deterministic as the TRUE one.
func Reproduces(ctx context.Context, rounds int, fetch Fetch, original, truePayload, falsePayload string,
	ref Sample, same func(a, b Sample) bool, split func(base, t, f Sample) bool) (bool, string) {
	var firstFalse *Sample
	for i := 0; i < rounds; i++ {
		if ctx.Err() != nil {
			return false, "cancelled"
		}
		b, err := fetch(ctx, original)
		if err != nil {
			return false, "request error: " + err.Error()
		}
		t, err := fetch(ctx, truePayload)
		if err != nil {
			return false, "request error: " + err.Error()
		}
		f, err := fetch(ctx, falsePayload)
		if err != nil {
			return false, "request error: " + err.Error()
		}
		if AnyThrottled(b, t, f) {
			return false, "target was rate-limiting/overloaded during confirmation (inconclusive, not a vulnerability signal)"
		}
		if !same(b, ref) {
			return false, "baseline response drifted between rounds"
		}
		if !split(b, t, f) {
			return false, "TRUE/FALSE split did not reproduce"
		}
		if firstFalse == nil {
			ff := f
			firstFalse = &ff
		} else if !same(f, *firstFalse) {
			return false, "FALSE-branch response is not deterministic"
		}
	}
	return true, ""
}
