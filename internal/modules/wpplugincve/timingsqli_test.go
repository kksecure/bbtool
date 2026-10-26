package wpplugincve

import (
	"context"
	"testing"
	"time"
)

// fakeTimingProbe returns a timingProbe that never actually sleeps --
// it looks up value in responses (falling back to defaultElapsed for
// anything not listed) so the shared proportional-scaling logic can be
// unit-tested in milliseconds instead of real multi-second waits, the
// same way this project avoids real sleeps in cmdinjection/blindsqli's
// own timing-check unit tests.
func fakeTimingProbe(responses map[string]time.Duration, defaultElapsed time.Duration) timingProbe {
	return func(ctx context.Context, value string) (time.Duration, string, error) {
		if d, ok := responses[value]; ok {
			return d, "raw:" + value, nil
		}
		return defaultElapsed, "raw:" + value, nil
	}
}

func testPayload(prefix string) func(int) string {
	return func(seconds int) string {
		return prefix + ":" + time.Duration(seconds).String()
	}
}

var testTimingConfig = timingSQLiConfig{
	sleepSeconds:     5,
	minTimingGap:     4 * time.Second,
	scalingRatioMin:  1.4,
	thirdMultiplier:  5,
	thirdRatioMin:    2.5,
	baselineVarFloor: 2 * time.Second,
}

func TestTimingSQLiConfirm_ConfirmsCleanProportionalScaling(t *testing.T) {
	payload := testPayload("p")
	responses := map[string]time.Duration{
		"b1":        50 * time.Millisecond,
		"b2":        60 * time.Millisecond,
		payload(5):  5100 * time.Millisecond,
		payload(10): 10100 * time.Millisecond,
		payload(25): 25100 * time.Millisecond,
	}
	probe := fakeTimingProbe(responses, 50*time.Millisecond)

	result, ok := timingSQLiConfirm(context.Background(), testTimingConfig, "b1", "b2", payload, probe)
	if !ok {
		t.Fatal("expected a confirmed result against clean, perfectly-proportional scaling")
	}
	if result.secondSecs != 10 || result.thirdSecs != 25 {
		t.Errorf("expected secondSecs=10 thirdSecs=25, got %d/%d", result.secondSecs, result.thirdSecs)
	}
}

func TestTimingSQLiConfirm_RejectsVolatileBaseline(t *testing.T) {
	payload := testPayload("p")
	responses := map[string]time.Duration{
		"b1": 50 * time.Millisecond,
		"b2": 3 * time.Second, // wildly different from b1 -- baseline itself isn't trustworthy
	}
	probe := fakeTimingProbe(responses, 5*time.Second)

	_, ok := timingSQLiConfirm(context.Background(), testTimingConfig, "b1", "b2", payload, probe)
	if ok {
		t.Fatal("expected rejection -- a 3s baseline swing makes any timing oracle against this target untrustworthy")
	}
}

func TestTimingSQLiConfirm_RejectsNonScalingDelay(t *testing.T) {
	payload := testPayload("p")
	responses := map[string]time.Duration{
		"b1":        50 * time.Millisecond,
		"b2":        60 * time.Millisecond,
		payload(5):  5100 * time.Millisecond,
		payload(10): 5150 * time.Millisecond, // did NOT scale with the doubled sleep
		payload(25): 5200 * time.Millisecond,
	}
	probe := fakeTimingProbe(responses, 50*time.Millisecond)

	_, ok := timingSQLiConfirm(context.Background(), testTimingConfig, "b1", "b2", payload, probe)
	if ok {
		t.Fatal("expected rejection -- doubling the sleep didn't proportionally scale the delay, a fixed WAF/CDN throttle shape, not real SQL sleep")
	}
}

func TestTimingSQLiConfirm_RejectsFirstDelayBelowMinimumGap(t *testing.T) {
	payload := testPayload("p")
	responses := map[string]time.Duration{
		"b1":       50 * time.Millisecond,
		"b2":       60 * time.Millisecond,
		payload(5): 100 * time.Millisecond, // barely above baseline, nowhere near minTimingGap
	}
	probe := fakeTimingProbe(responses, 50*time.Millisecond)

	_, ok := timingSQLiConfirm(context.Background(), testTimingConfig, "b1", "b2", payload, probe)
	if ok {
		t.Fatal("expected rejection -- first injected delay never cleared the minimum timing gap at all")
	}
}

func TestWPAutomaticIntegrity_MatchesKnownRealPoCHash(t *testing.T) {
	// Verified by hand against a real public CVE-2024-27956 PoC's own
	// example payload (q=SELECT+IF(1=1,sleep(5),sleep(0))&integ=
	// 93cf9aa11e746596d6f31765a7222c9f) -- confirms the integrity check
	// really is just md5() of the decoded query string, nothing more,
	// so bbtool computing it the same way always produces a value the
	// vulnerable plugin's own check accepts.
	got := wpAutomaticIntegrity("SELECT IF(1=1,sleep(5),sleep(0))")
	want := "93cf9aa11e746596d6f31765a7222c9f"
	if got != want {
		t.Fatalf("wpAutomaticIntegrity mismatch against known-real PoC hash: got %s, want %s", got, want)
	}
}
