package blindsqli

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var sqlSleepSecondsRe = regexp.MustCompile(`SLEEP\((\d+)\)|PG_SLEEP\((\d+)\)|WAITFOR DELAY '0:0:(\d+)'`)

func extractSQLSleepSeconds(payload string) (int, bool) {
	m := sqlSleepSecondsRe.FindStringSubmatch(payload)
	if m == nil {
		return 0, false
	}
	for _, g := range m[1:] {
		if g != "" {
			n, err := strconv.Atoi(g)
			return n, err == nil
		}
	}
	return 0, false
}

// newFakeVulnerableSQLTimingFetcher simulates a real backend that
// actually executes the injected SQL sleep condition: it sleeps
// unitDelay PER REQUESTED SECOND parsed out of the payload -- a genuine
// injected sleep scales linearly with the requested duration, which is
// exactly what timingBlindSQLiProbe's proportional-scaling check
// requires to confirm (short, test-scale unitDelay).
func newFakeVulnerableSQLTimingFetcher(unitDelay time.Duration) fetcher {
	return func(ctx context.Context, payload string) (int, string, string, error) {
		if n, ok := extractSQLSleepSeconds(payload); ok {
			time.Sleep(time.Duration(n) * unitDelay)
		}
		return 200, "ok", "", nil
	}
}

// newFakeWAFThrottleSQLTimingFetcher simulates a WAF/CDN that
// recognizes a SQL-sleep-shaped payload and imposes its own FIXED
// throttle delay on it -- reproducible on every request, but NOT
// scaling with the requested sleep duration the way a real injected
// sleep would. This is the exact false-positive scenario
// sqlScalesProportionally exists to reject.
func newFakeWAFThrottleSQLTimingFetcher(fixedDelay time.Duration) fetcher {
	return func(ctx context.Context, payload string) (int, string, string, error) {
		if _, ok := extractSQLSleepSeconds(payload); ok {
			time.Sleep(fixedDelay)
		}
		return 200, "ok", "", nil
	}
}

func newFakeSafeSQLTimingFetcher() fetcher {
	return func(ctx context.Context, payload string) (int, string, string, error) {
		return 200, "ok", "", nil
	}
}

func TestTimingBlindSQLiProbe_RealScalingSleepConfirmed(t *testing.T) {
	get := newFakeVulnerableSQLTimingFetcher(80 * time.Millisecond)
	f, ok := timingBlindSQLiProbe(context.Background(), get, "1", "test param", "http://example.com/", 1, 40*time.Millisecond, 200*time.Millisecond, timingConditions, mssqlStackedTimingSuffix, nil)
	if !ok {
		t.Fatal("expected a time-based finding against a genuinely scaling delay")
	}
	if !f.Exploited || f.Severity != SeverityHigh {
		t.Errorf("expected Exploited=true, High severity, got %+v", f)
	}
	if !strings.Contains(f.Title, "Time-based blind SQL injection confirmed") {
		t.Errorf("unexpected title: %q", f.Title)
	}
}

// TestTimingBlindSQLiProbe_FixedWAFThrottleNotConfirmed locks in the
// same fix already shipped for cmdinjection/timing.go, applied here:
// a WAF/CDN that reproducibly throttles recognized attack-shaped
// payloads with its OWN fixed delay -- independent of the requested
// sleep duration -- must NOT be confirmed as a real injected sleep.
func TestTimingBlindSQLiProbe_FixedWAFThrottleNotConfirmed(t *testing.T) {
	get := newFakeWAFThrottleSQLTimingFetcher(60 * time.Millisecond)
	_, ok := timingBlindSQLiProbe(context.Background(), get, "1", "test param", "http://example.com/", 1, 40*time.Millisecond, 200*time.Millisecond, timingConditions, mssqlStackedTimingSuffix, nil)
	if ok {
		t.Error("expected no finding when the delay reproduces but doesn't scale with the requested sleep duration (WAF-throttle-shaped)")
	}
}

func TestTimingBlindSQLiProbe_NoFindingWhenNothingDelays(t *testing.T) {
	get := newFakeSafeSQLTimingFetcher()
	_, ok := timingBlindSQLiProbe(context.Background(), get, "1", "test param", "http://example.com/", 1, 40*time.Millisecond, 200*time.Millisecond, timingConditions, mssqlStackedTimingSuffix, nil)
	if ok {
		t.Error("expected no finding against a safe app")
	}
}

func TestSqlIsDelayed_RespectsAbsoluteFloor(t *testing.T) {
	if sqlIsDelayed(2*time.Millisecond, 20*time.Millisecond, 40*time.Millisecond) {
		t.Error("expected a small absolute gap to NOT be flagged despite a 10x ratio")
	}
	if !sqlIsDelayed(2*time.Millisecond, 50*time.Millisecond, 40*time.Millisecond) {
		t.Error("expected a gap clearing the floor to be flagged")
	}
}

func TestSqlScalesProportionally(t *testing.T) {
	if sqlScalesProportionally(80*time.Millisecond, 90*time.Millisecond, sqlScalingRatioMin) {
		t.Error("expected a near-identical gap (WAF-fixed-delay-shaped) to NOT count as proportional scaling")
	}
	if !sqlScalesProportionally(80*time.Millisecond, 160*time.Millisecond, sqlScalingRatioMin) {
		t.Error("expected a doubled gap (real-sleep-shaped) to count as proportional scaling")
	}
	if sqlScalesProportionally(0, 100*time.Millisecond, sqlScalingRatioMin) {
		t.Error("expected a zero/negative first gap to be rejected rather than divide-by-zero")
	}
	if sqlScalesProportionally(80*time.Millisecond, 110*time.Millisecond, sqlThirdConfirmRatioMin) {
		t.Error("expected a ratio that clears sqlScalingRatioMin but not sqlThirdConfirmRatioMin to fail the stricter threshold")
	}
	if !sqlScalesProportionally(80*time.Millisecond, 400*time.Millisecond, sqlThirdConfirmRatioMin) {
		t.Error("expected a genuinely large (5x-shaped) ratio to clear sqlThirdConfirmRatioMin")
	}
}

// TestTimingBlindSQLiProbe_VolatileBaselineWithCoincidentalDoublingNotConfirmed
// mirrors cmdinjection/timing.go's identical regression test -- locks in
// the same real live false positive (a target whose own baseline
// latency is volatile enough that a coincidentally-slow pair of
// samples clears the doubling round's ratio with zero real sleep ever
// executing) applied to this package's own time-based SQLi check.
func TestTimingBlindSQLiProbe_VolatileBaselineWithCoincidentalDoublingNotConfirmed(t *testing.T) {
	calls := 0
	get := func(ctx context.Context, payload string) (int, string, string, error) {
		calls++
		switch calls {
		case 1, 2: // the two baseline samples
			return 200, "ok", "", nil
		case 3: // 1st attempt's round 1 (sleepSecs)
			time.Sleep(60 * time.Millisecond)
		case 4: // 1st attempt's round 2 (2x) -- ratio 85/60 = 1.417, JUST clears sqlScalingRatioMin (1.4)
			time.Sleep(85 * time.Millisecond)
		case 5: // 1st attempt's round 3 (5x) -- ratio 90/60 = 1.5, well UNDER sqlThirdConfirmRatioMin (2.5)
			time.Sleep(90 * time.Millisecond)
		}
		// every other attempt's own round 1: no delay, so sqlIsDelayed fails immediately and the loop moves on
		return 200, "ok", "", nil
	}
	_, ok := timingBlindSQLiProbe(context.Background(), get, "1", "test param", "http://example.com/", 1, 40*time.Millisecond, 200*time.Millisecond, timingConditions, mssqlStackedTimingSuffix, nil)
	if ok {
		t.Error("expected no finding when round 2 only coincidentally clears its ratio but round 3's much larger requested delay doesn't scale further")
	}
}

// TestTimingBlindSQLiProbe_BailsOutWhenBaselineItselfIsTooVolatile
// mirrors cmdinjection/timing.go's identical regression test.
func TestTimingBlindSQLiProbe_BailsOutWhenBaselineItselfIsTooVolatile(t *testing.T) {
	calls := 0
	get := func(ctx context.Context, payload string) (int, string, string, error) {
		calls++
		switch calls {
		case 1:
			return 200, "ok", "", nil
		case 2:
			time.Sleep(500 * time.Millisecond) // wildly different from the first baseline sample
			return 200, "ok", "", nil
		default:
			t.Fatalf("expected testing to stop after the two baseline samples disagree too much, but got a call with %q", payload)
		}
		return 200, "ok", "", nil
	}
	_, ok := timingBlindSQLiProbe(context.Background(), get, "1", "test param", "http://example.com/", 1, 40*time.Millisecond, 100*time.Millisecond, timingConditions, mssqlStackedTimingSuffix, nil)
	if ok {
		t.Error("expected no finding when the baseline itself is too volatile to trust")
	}
}
