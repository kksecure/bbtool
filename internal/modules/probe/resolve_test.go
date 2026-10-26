package probe

import (
	"context"
	"errors"
	"testing"
	"time"
)

func alwaysFails(msg string) lookupFunc {
	return func(ctx context.Context, host string) ([]string, error) {
		return nil, errors.New(msg)
	}
}

func alwaysSucceeds(ips ...string) lookupFunc {
	return func(ctx context.Context, host string) ([]string, error) {
		return ips, nil
	}
}

func TestResolveWithFallback_SucceedsOnFirstTry(t *testing.T) {
	calls := 0
	sys := func(ctx context.Context, host string) ([]string, error) {
		calls++
		return []string{"1.2.3.4"}, nil
	}
	ips, err := resolveWithFallback(context.Background(), "example.com", sys, nil, 2, time.Millisecond)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ips) != 1 || ips[0] != "1.2.3.4" {
		t.Errorf("got %v, want [1.2.3.4]", ips)
	}
	if calls != 1 {
		t.Errorf("expected exactly 1 attempt against the system resolver when it succeeds immediately, got %d", calls)
	}
}

// TestResolveWithFallback_RetriesSystemResolverBeforeFallback locks in
// the real scenario found live: a transient failure against the
// system's own resolver (a flaky/rate-limited local or corporate DNS
// server under bulk concurrent lookups) should be retried before ever
// falling back to a public resolver.
func TestResolveWithFallback_RetriesSystemResolverBeforeFallback(t *testing.T) {
	attempts := 0
	sys := func(ctx context.Context, host string) ([]string, error) {
		attempts++
		if attempts < 3 {
			return nil, errors.New("timeout")
		}
		return []string{"5.6.7.8"}, nil
	}
	ips, err := resolveWithFallback(context.Background(), "example.com", sys, nil, 2, time.Millisecond)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ips) != 1 || ips[0] != "5.6.7.8" {
		t.Errorf("got %v, want [5.6.7.8]", ips)
	}
	if attempts != 3 {
		t.Errorf("expected exactly 3 attempts (1 initial + 2 retries) against the system resolver, got %d", attempts)
	}
}

// TestResolveWithFallback_FallsBackWhenSystemResolverFailsEntirely
// covers the exact live-found bug: a system resolver that hard-fails
// (NXDOMAIN) for a genuinely live host must not leave Probe reporting
// it dead if a fallback resolver can actually reach it.
func TestResolveWithFallback_FallsBackWhenSystemResolverFailsEntirely(t *testing.T) {
	fallbackCalls := 0
	fb1 := alwaysFails("also fails")
	fb2 := func(ctx context.Context, host string) ([]string, error) {
		fallbackCalls++
		return []string{"9.9.9.9"}, nil
	}
	ips, err := resolveWithFallback(context.Background(), "example.com", alwaysFails("nxdomain"), []lookupFunc{fb1, fb2}, 1, time.Millisecond)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ips) != 1 || ips[0] != "9.9.9.9" {
		t.Errorf("got %v, want [9.9.9.9] from the second fallback resolver", ips)
	}
	if fallbackCalls != 1 {
		t.Errorf("expected the second fallback to be tried exactly once, got %d", fallbackCalls)
	}
}

func TestResolveWithFallback_ReturnsLastErrorWhenEverythingFails(t *testing.T) {
	_, err := resolveWithFallback(context.Background(), "example.com", alwaysFails("sys down"), []lookupFunc{alwaysFails("fb1 down"), alwaysFails("fb2 down")}, 0, time.Millisecond)
	if err == nil {
		t.Fatal("expected an error when every resolver (system + all fallbacks) fails")
	}
	if err.Error() != "fb2 down" {
		t.Errorf("expected the LAST attempted resolver's error, got %q", err.Error())
	}
}

func TestResolveWithFallback_RespectsContextCancellationDuringRetryDelay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled
	_, err := resolveWithFallback(ctx, "example.com", alwaysFails("timeout"), nil, 2, 50*time.Millisecond)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled when the context is already done before a retry delay, got %v", err)
	}
}

func TestResolverFor_SystemVsCustomServer(t *testing.T) {
	sys := resolverFor("")
	if sys.Dial != nil {
		t.Error("expected no custom Dial func for the system resolver (server == \"\")")
	}
	custom := resolverFor("1.1.1.1:53")
	if custom.Dial == nil {
		t.Error("expected a custom Dial func when a specific server is given")
	}
}
