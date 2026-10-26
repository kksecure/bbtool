package cmdinjection

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// newFakeVulnerableTimingFetcher returns a fetchFunc simulating a real
// app that executes a shell command built from its input: if the value
// contains a recognized sleep-shaped payload, it actually sleeps for
// unitDelay PER REQUESTED SECOND (parsed out of the payload's own
// embedded sleep-duration number) before responding -- a genuine
// injected sleep scales linearly with the requested duration, which is
// exactly what timingBlindProbe's proportional-scaling check now
// requires to confirm (short, test-scale unitDelay -- real production
// code uses sleepSeconds=6s, this uses milliseconds so the test runs
// fast).
func newFakeVulnerableTimingFetcher(unitDelay time.Duration) fetchFunc {
	return func(value string) (string, time.Duration, string, error) {
		start := time.Now()
		if n, ok := extractSleepSeconds(value); ok {
			time.Sleep(time.Duration(n) * unitDelay)
		}
		return "ok", time.Since(start), "", nil
	}
}

// newFakeWAFThrottleTimingFetcher simulates a WAF/CDN that recognizes a
// shell-metacharacter/sleep-shaped payload and imposes its own FIXED
// throttle delay on it -- reproducible on every request, but NOT
// scaling with the requested sleep duration the way a real injected
// sleep would. This is the exact false-positive scenario
// scalesProportionally exists to reject.
func newFakeWAFThrottleTimingFetcher(fixedDelay time.Duration) fetchFunc {
	return func(value string) (string, time.Duration, string, error) {
		start := time.Now()
		if containsSleepPayload(value) {
			time.Sleep(fixedDelay)
		}
		return "ok", time.Since(start), "", nil
	}
}

func newFakeSafeTimingFetcher() fetchFunc {
	return func(value string) (string, time.Duration, string, error) {
		start := time.Now()
		return "ok", time.Since(start), "", nil
	}
}

func containsSleepPayload(input string) bool {
	for _, sep := range []string{"; sleep", "| sleep", "`sleep", "$(sleep", "&& sleep", "|| sleep", "\n sleep"} {
		if strings.Contains(input, sep) {
			return true
		}
	}
	return false
}

var sleepSecondsRe = regexp.MustCompile(`sleep (\d+)`)

// extractSleepSeconds pulls the sleep-duration number a real vulnerable
// fake fetcher needs to know how long to actually sleep -- bbtool
// itself never does this (it's blind to what the target executes),
// this is purely test-fixture plumbing to simulate a target whose
// sleep genuinely scales with the requested duration.
func extractSleepSeconds(input string) (int, bool) {
	m := sleepSecondsRe.FindStringSubmatch(input)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false
	}
	return n, true
}

func TestTimingBlindProbe_ConfirmsReproducibleProportionalDelay(t *testing.T) {
	get := newFakeVulnerableTimingFetcher(80 * time.Millisecond)
	f := timingBlindProbe(context.Background(), "host", "http://example.com/ping", get, 1, 40*time.Millisecond, 200*time.Millisecond, timingPayloadTemplates)
	if f == nil {
		t.Fatal("expected a timing-based finding")
	}
	if !f.Exploited || f.Severity != SeverityCritical {
		t.Errorf("expected Exploited=true, Critical severity, got %+v", f)
	}
}

// TestTimingBlindProbe_FixedWAFThrottleDelayNotConfirmed locks in the
// fix for a real, previously unmitigated false-positive risk: a
// WAF/CDN that reproducibly throttles recognized attack-shaped
// payloads with its OWN fixed delay -- independent of the requested
// sleep duration -- must NOT be confirmed as a real injected sleep,
// even though the delay reproduces on both attempts (the old
// same-duration-twice discipline alone couldn't tell these apart).
func TestTimingBlindProbe_FixedWAFThrottleDelayNotConfirmed(t *testing.T) {
	get := newFakeWAFThrottleTimingFetcher(80 * time.Millisecond)
	f := timingBlindProbe(context.Background(), "host", "http://example.com/ping", get, 1, 40*time.Millisecond, 200*time.Millisecond, timingPayloadTemplates)
	if f != nil {
		t.Errorf("expected no finding when the delay reproduces but doesn't scale with the requested sleep duration (WAF-throttle-shaped), got %+v", f)
	}
}

func TestTimingBlindProbe_NoFindingWhenNothingDelays(t *testing.T) {
	get := newFakeSafeTimingFetcher()
	f := timingBlindProbe(context.Background(), "host", "http://example.com/ping", get, 1, 40*time.Millisecond, 200*time.Millisecond, timingPayloadTemplates)
	if f != nil {
		t.Errorf("expected no finding against a safe app, got %+v", f)
	}
}

func TestTimingBlindProbe_OneOffDelayNotConfirmed(t *testing.T) {
	// Delays only on the FIRST injected attempt, not the second --
	// simulates a one-off network fluke rather than a real, injected
	// sleep, which must reproduce to be reported.
	calls := 0
	get := func(value string) (string, time.Duration, string, error) {
		calls++
		start := time.Now()
		if containsSleepPayload(value) && calls == 3 { // 1st+2nd calls are the two baselines; 3rd is the first payload attempt
			time.Sleep(80 * time.Millisecond)
		}
		return "ok", time.Since(start), "", nil
	}
	f := timingBlindProbe(context.Background(), "host", "http://example.com/ping", get, 1, 40*time.Millisecond, 200*time.Millisecond, timingPayloadTemplates)
	if f != nil {
		t.Errorf("expected no finding when the delay doesn't reproduce on a second attempt, got %+v", f)
	}
}

// TestTimingBlindProbe_VolatileBaselineWithCoincidentalDoublingNotConfirmed
// locks in the fix for a REAL false positive found live (2026-09-09,
// partners.glia.com): the target's own baseline latency was volatile
// (ordinary requests swung by close to a second), and one unlucky
// baseline sample plus two independently-slow "injected" samples
// coincidentally cleared the doubling round's proportional-scaling
// check (ratio ~1.4) with zero real sleep ever executing -- confirmed
// on live manual reproduction, where an actual `sleep 30` (5x the
// original request) showed NO additional delay at all. This fixture
// reproduces that exact numeric shape deterministically: a fixed,
// NON-scaling delay on every sleep-shaped payload (simulating
// coincidental target noise, not a real per-payload throttle) sized so
// the doubling round juuust passes, proving the third, much-larger
// round is what actually catches it.
func TestTimingBlindProbe_VolatileBaselineWithCoincidentalDoublingNotConfirmed(t *testing.T) {
	calls := 0
	get := func(value string) (string, time.Duration, string, error) {
		calls++
		switch calls {
		case 1, 2: // the two baseline samples
			return "ok", 0, "", nil
		case 3: // 1st template's round 1 (sleepSecs)
			return "ok", 60 * time.Millisecond, "", nil
		case 4: // 1st template's round 2 (2x) -- ratio 85/60 = 1.417, JUST clears scalingRatioMin (1.4)
			return "ok", 85 * time.Millisecond, "", nil
		case 5: // 1st template's round 3 (5x) -- ratio 90/60 = 1.5, well UNDER thirdConfirmRatioMin (2.5): doesn't keep scaling
			return "ok", 90 * time.Millisecond, "", nil
		default: // every other template's own round 1: no delay, so isDelayed fails immediately and the loop moves on
			return "ok", 0, "", nil
		}
	}
	f := timingBlindProbe(context.Background(), "host", "http://example.com/ping", get, 1, 40*time.Millisecond, 200*time.Millisecond, timingPayloadTemplates)
	if f != nil {
		t.Errorf("expected no finding when round 2 only coincidentally clears its ratio but round 3's much larger requested delay doesn't scale further, got %+v", f)
	}
}

// TestTimingBlindProbe_BailsOutWhenBaselineItselfIsTooVolatile locks in
// the OTHER half of the same fix: two independent baseline samples that
// already disagree by more than baselineVarianceFloor mean this
// target's latency can't be trusted as a reference at all, so testing
// should stop honestly rather than risk building on an unreliable
// foundation.
func TestTimingBlindProbe_BailsOutWhenBaselineItselfIsTooVolatile(t *testing.T) {
	calls := 0
	get := func(value string) (string, time.Duration, string, error) {
		calls++
		if calls == 1 {
			return "ok", 5 * time.Millisecond, "", nil
		}
		if calls == 2 {
			return "ok", 500 * time.Millisecond, "", nil // wildly different from the first baseline sample
		}
		t.Fatalf("expected testing to stop after the two baseline samples disagree too much, but got a 3rd call with %q", value)
		return "", 0, "", nil
	}
	f := timingBlindProbe(context.Background(), "host", "http://example.com/ping", get, 1, 40*time.Millisecond, 100*time.Millisecond, timingPayloadTemplates)
	if f != nil {
		t.Errorf("expected no finding when the baseline itself is too volatile to trust, got %+v", f)
	}
}

func TestIsDelayed_RespectsAbsoluteFloor(t *testing.T) {
	if isDelayed(2*time.Millisecond, 20*time.Millisecond, 40*time.Millisecond) {
		t.Error("expected a small absolute gap to NOT be flagged despite a 10x ratio")
	}
	if !isDelayed(2*time.Millisecond, 50*time.Millisecond, 40*time.Millisecond) {
		t.Error("expected a gap clearing the floor to be flagged")
	}
}

func TestScalesProportionally(t *testing.T) {
	if scalesProportionally(80*time.Millisecond, 90*time.Millisecond, scalingRatioMin) {
		t.Error("expected a near-identical gap (WAF-fixed-delay-shaped) to NOT count as proportional scaling")
	}
	if !scalesProportionally(80*time.Millisecond, 160*time.Millisecond, scalingRatioMin) {
		t.Error("expected a doubled gap (real-sleep-shaped) to count as proportional scaling")
	}
	if scalesProportionally(0, 100*time.Millisecond, scalingRatioMin) {
		t.Error("expected a zero/negative first gap to be rejected rather than divide-by-zero")
	}
	if scalesProportionally(80*time.Millisecond, 110*time.Millisecond, thirdConfirmRatioMin) {
		t.Error("expected a ratio that clears scalingRatioMin but not thirdConfirmRatioMin to fail the stricter threshold")
	}
	if !scalesProportionally(80*time.Millisecond, 400*time.Millisecond, thirdConfirmRatioMin) {
		t.Error("expected a genuinely large (5x-shaped) ratio to clear thirdConfirmRatioMin")
	}
}
