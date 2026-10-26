package correlate

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testBus() (*Bus, *int32, *int32) {
	var persisted, updated int32
	b := NewBus(
		func(source, title, severity, description, evidence, url string, exploited bool, rawRequest string) int64 {
			atomic.AddInt32(&persisted, 1)
			return 1
		},
		func(id int64, severity, description, evidence string, exploited bool) {
			atomic.AddInt32(&updated, 1)
		},
		func(msg string) {},
	)
	return b, &persisted, &updated
}

// TestClaim_DedupesSameKey is the performance guardrail: the exact same
// (technique, credential, asset) combination must only ever be
// attempted once, even if emitted repeatedly.
func TestClaim_DedupesSameKey(t *testing.T) {
	b, _, _ := testBus()
	key := triedKey("test", "a", "b")
	if !b.claim(key) {
		t.Fatal("expected first claim to succeed")
	}
	if b.claim(key) {
		t.Fatal("expected second claim of the same key to be rejected (dedup)")
	}
}

// TestClaim_RespectsCap is the safety-valve guardrail: once
// maxCorrelationAttempts distinct combinations have been claimed, no
// further combination is allowed, however many secrets/assets exist.
func TestClaim_RespectsCap(t *testing.T) {
	b, _, _ := testBus()
	for i := 0; i < maxCorrelationAttempts; i++ {
		if !b.claim(triedKey("cap", string(rune(i)))) {
			t.Fatalf("expected claim %d to succeed (under the cap)", i)
		}
	}
	if b.claim(triedKey("cap", "one-too-many")) {
		t.Fatal("expected claim past maxCorrelationAttempts to be rejected")
	}
}

// TestEmitOrdering_DoesNotMatter is the core guarantee this package
// exists for: a hardcoded chain in scan.go fires exactly once, at the
// moment the trigger is produced, so a secret discovered AFTER its
// target asset (or vice versa) is simply missed. Confirms both emission
// orders reach the shared accumulator identically.
func TestEmitOrdering_DoesNotMatter(t *testing.T) {
	ctx := context.Background()

	assetFirst, _, _ := testBus()
	assetFirst.EmitAsset(ctx, AssetSignal{Host: "a.example.com", URL: "https://a.example.com/api", Kind: KindAPIEndpoint})
	assetFirst.EmitSecret(ctx, SecretSignal{Host: "a.example.com", Provider: "generic_apikey", Value: "leaked-key-1"})
	assetFirst.Wait()

	secretFirst, _, _ := testBus()
	secretFirst.EmitSecret(ctx, SecretSignal{Host: "a.example.com", Provider: "generic_apikey", Value: "leaked-key-1"})
	secretFirst.EmitAsset(ctx, AssetSignal{Host: "a.example.com", URL: "https://a.example.com/api", Kind: KindAPIEndpoint})
	secretFirst.Wait()

	for _, b := range []*Bus{assetFirst, secretFirst} {
		b.mu.Lock()
		nAssets, nSecrets := len(b.assets), len(b.secrets)
		b.mu.Unlock()
		if nAssets != 1 || nSecrets != 1 {
			t.Fatalf("expected 1 asset and 1 secret accumulated regardless of emission order, got %d/%d", nAssets, nSecrets)
		}
	}
}

// TestBus_WaitDrainsInFlightReactions confirms Wait actually blocks
// until every b.run goroutine finishes -- used by the scan orchestrator
// to attach late correlation results to the SAME scan rather than
// letting them trickle in after the scan already reports done.
func TestBus_WaitDrainsInFlightReactions(t *testing.T) {
	b, _, _ := testBus()
	var mu sync.Mutex
	done := false
	b.run(func() {
		time.Sleep(50 * time.Millisecond)
		mu.Lock()
		done = true
		mu.Unlock()
	})
	b.Wait()
	mu.Lock()
	defer mu.Unlock()
	if !done {
		t.Fatal("expected Wait to block until the in-flight reaction finished")
	}
}

// TestBus_ConcurrencyBounded confirms no more than correlationConcurrency
// reactions run at once -- the performance guardrail that keeps a scan
// with many secrets/assets from flooding the target or bbtool's own
// request budget.
func TestBus_ConcurrencyBounded(t *testing.T) {
	b, _, _ := testBus()
	var current, maxSeen int32
	var wg sync.WaitGroup
	for i := 0; i < correlationConcurrency*4; i++ {
		wg.Add(1)
		b.run(func() {
			defer wg.Done()
			n := atomic.AddInt32(&current, 1)
			for {
				old := atomic.LoadInt32(&maxSeen)
				if n <= old || atomic.CompareAndSwapInt32(&maxSeen, old, n) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			atomic.AddInt32(&current, -1)
		})
	}
	wg.Wait()
	b.Wait()
	if maxSeen > correlationConcurrency {
		t.Fatalf("expected at most %d concurrent reactions, saw %d", correlationConcurrency, maxSeen)
	}
}
