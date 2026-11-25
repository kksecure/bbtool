package ratelimit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// TestLimiter_EnforcesRate proves N requests at rps R take at least
// (N-1)/R seconds -- the core "never exceeds the cap" guarantee, exercised
// concurrently (every goroutine shares the one limiter).
func TestLimiter_EnforcesRate(t *testing.T) {
	const rps = 20 // 50ms apart
	l := NewLimiter(rps)
	const n = 10
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := l.Wait(context.Background()); err != nil {
				t.Errorf("Wait: %v", err)
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	// (n-1) gaps of 1/rps = 9 * 50ms = 450ms minimum.
	min := time.Duration(n-1) * time.Second / rps
	if elapsed < min {
		t.Errorf("%d requests at %d rps took %v, want >= %v (rate not enforced)", n, rps, elapsed, min)
	}
	// Generous upper bound guards against accidental over-throttling.
	if elapsed > min+2*time.Second {
		t.Errorf("%d requests took %v, way over expected ~%v (over-throttled)", n, elapsed, min)
	}
}

// TestLimiter_NilIsNoOp proves rps<=0 yields a nil limiter that never
// blocks -- bbtool's historical unthrottled behavior when no cap is set.
func TestLimiter_NilIsNoOp(t *testing.T) {
	if NewLimiter(0) != nil || NewLimiter(-1) != nil {
		t.Fatal("NewLimiter(<=0) should return nil (no limit)")
	}
	var l *Limiter // nil
	start := time.Now()
	for i := 0; i < 1000; i++ {
		if err := l.Wait(context.Background()); err != nil {
			t.Fatalf("nil Wait: %v", err)
		}
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Error("nil limiter should not block")
	}
}

// TestLimiter_ContextCancel proves a blocked Wait returns promptly on ctx
// cancellation rather than hanging for its full slot.
func TestLimiter_ContextCancel(t *testing.T) {
	l := NewLimiter(1) // 1 req/s -- second Wait would block ~1s
	_ = l.Wait(context.Background())
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	start := time.Now()
	err := l.Wait(ctx)
	if err == nil {
		t.Error("expected ctx cancellation error from a blocked Wait")
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Error("Wait did not return promptly on cancel")
	}
}

// TestWrapTransport_NoLimiterPassthrough proves WrapTransport returns the
// base unchanged when ctx has no limiter (zero overhead / identical
// behavior to not wrapping).
func TestWrapTransport_NoLimiterPassthrough(t *testing.T) {
	base := http.DefaultTransport
	if got := WrapTransport(context.Background(), base); got != base {
		t.Error("WrapTransport with no limiter on ctx should return base unchanged")
	}
	// With a limiter, it must wrap (different pointer) and RPS reflects it.
	ctx := WithLimiter(context.Background(), NewLimiter(10))
	if got := WrapTransport(ctx, base); got == base {
		t.Error("WrapTransport with a limiter should wrap base")
	}
	if RPS(ctx) != 10 {
		t.Errorf("RPS(ctx) = %d, want 10", RPS(ctx))
	}
	if RPS(context.Background()) != 0 {
		t.Error("RPS with no limiter should be 0")
	}
}

// TestWrapTransport_EndToEndThrottlesRealClient fires real HTTP requests
// through an http.Client whose Transport is wrapped by WrapTransport, and
// confirms the server actually receives them no faster than the cap -- the
// real wiring (req.Context() flows into Wait), not just the limiter in
// isolation.
func TestWrapTransport_EndToEndThrottlesRealClient(t *testing.T) {
	var mu sync.Mutex
	var hits []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, time.Now())
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer srv.Close()

	const rps = 20 // 50ms apart
	ctx := WithLimiter(context.Background(), NewLimiter(rps))
	client := &http.Client{Transport: WrapTransport(ctx, http.DefaultTransport)}

	const n = 8
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
			resp, err := client.Do(req)
			if err != nil {
				t.Errorf("request: %v", err)
				return
			}
			resp.Body.Close()
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	min := time.Duration(n-1) * time.Second / rps // 7 * 50ms = 350ms
	if elapsed < min {
		t.Errorf("%d real requests at %d rps took %v, want >= %v (Transport wrapper didn't throttle)", n, rps, elapsed, min)
	}
	if len(hits) != n {
		t.Errorf("server got %d requests, want %d", len(hits), n)
	}
}

// TestNucleiArgs proves the nuclei rate flag is emitted only when a limit
// is set.
func TestNucleiArgs(t *testing.T) {
	if args := NucleiArgs(context.Background()); args != nil {
		t.Errorf("NucleiArgs with no limiter = %v, want nil", args)
	}
	ctx := WithLimiter(context.Background(), NewLimiter(7))
	args := NucleiArgs(ctx)
	if len(args) != 2 || args[0] != "-rate-limit" || args[1] != "7" {
		t.Errorf("NucleiArgs = %v, want [-rate-limit 7]", args)
	}
}
