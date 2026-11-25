package nosqli

import (
	"context"
	"math/rand"
	"strings"
	"testing"
)

// telemetryBeacon replays asm.goallsecure.com/__l5e/trackevents as
// captured live (2026-11-24): every request 400 with the same 43-byte
// body, except requests the edge rate-limits: 429 with 149 bytes.
// throttle decides which requests get 429.
func telemetryBeacon(throttle func(payload string) bool) whereJSFetcher {
	return func(ctx context.Context, payload string) (int, string, string, error) {
		if throttle(payload) {
			return 429, strings.Repeat("r", 149), "", nil
		}
		return 400, strings.Repeat("e", 43), "", nil
	}
}

// Was reported live as "Boolean-blind MongoDB $where injection
// confirmed" (High, Exploited) -- twice. Must never be confirmed, even
// in the worst case where the throttle always lands on the FALSE payload.
func TestWhereJS_TelemetryBeaconWithRateLimitIsNotInjection(t *testing.T) {
	isFalse := func(p string) bool { return strings.Contains(p, "(0)") }
	if f, ok := testWhereJSBooleanBlind(context.Background(), telemetryBeacon(isFalse), "1", "field envelope_schema_version", "https://x.test/__l5e/trackevents", false, nil); ok {
		t.Fatalf("throttle-aligned telemetry beacon confirmed as injection: %s", f.Title)
	}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 200; i++ {
		random := func(string) bool { return rng.Intn(5) == 0 } // ~20% throttled, as observed live
		if f, ok := testWhereJSBooleanBlind(context.Background(), telemetryBeacon(random), "1", "field artifact", "https://x.test/__l5e/trackevents", false, nil); ok {
			t.Fatalf("run %d: randomly throttled telemetry beacon confirmed as injection: %s", i, f.Title)
		}
	}
}
