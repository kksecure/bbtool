package blindsqli

import (
	"context"
	"math/rand"
	"strings"
	"testing"
)

// Same live endpoint as nosqli's telemetry_fp_test.go: 400/43B for
// everything, 429/149B when the edge throttles. Must never be blind SQLi.
func TestBlindSQLi_TelemetryBeaconWithRateLimitIsNotInjection(t *testing.T) {
	beacon := func(throttle func(string) bool) fetcher {
		return func(ctx context.Context, payload string) (int, string, string, error) {
			if throttle(payload) {
				return 429, strings.Repeat("r", 149), "", nil
			}
			return 400, strings.Repeat("e", 43), "", nil
		}
	}
	isFalse := func(p string) bool { return strings.Contains(p, "1=2") }
	if f, ok := testInjectionPoint(context.Background(), beacon(isFalse), "1", "field envelope_schema_version", "https://x.test/__l5e/trackevents", false, nil); ok {
		t.Fatalf("throttle-aligned telemetry beacon confirmed as SQLi: %s", f.Title)
	}
	rng := rand.New(rand.NewSource(2))
	for i := 0; i < 100; i++ {
		random := func(string) bool { return rng.Intn(5) == 0 }
		if f, ok := testInjectionPoint(context.Background(), beacon(random), "1", "field artifact", "https://x.test/__l5e/trackevents", false, nil); ok {
			t.Fatalf("run %d: randomly throttled beacon confirmed as SQLi: %s", i, f.Title)
		}
	}
}
