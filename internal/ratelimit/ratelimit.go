// Package ratelimit provides a single, scan-wide outbound-request rate
// limiter. A bug-bounty program commonly caps the request rate a tester
// may generate (e.g. BoursoBank's "maximum of 10 requests per second");
// bbtool otherwise has no global throttle at all -- every module fetches
// at its own concurrency, and with many subdomains scanned in parallel
// the aggregate easily reaches hundreds of req/s, which both violates
// such a cap and risks tripping WAF/rate-limit defenses that pollute
// results.
//
// The limiter is carried on the scan's context.Context (WithLimiter) and
// enforced by wrapping every scan HTTP client's Transport with
// WrapTransport. Because the SAME *Limiter instance is shared by every
// client (probe's, authcrawl's, and every clone that reuses their
// Transport), the cap is GLOBAL across the whole scan -- every target
// host, subdomain, and module draws from one token budget, so N req/s is
// the total the scan ever emits, not per-host. rps <= 0 means "no limit"
// (NewLimiter returns nil, and a nil *Limiter is a zero-overhead no-op on
// every call), preserving bbtool's historical unthrottled behavior when
// the user hasn't opted in.
package ratelimit

import (
	"context"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Limiter enforces a steady maximum request rate. It spaces requests
// exactly 1/rps apart (no large burst), which gives a hard "never exceeds
// N req/s" guarantee rather than a bucket that can briefly spike -- the
// safe choice for a program that states an explicit per-second cap. All
// goroutines share one Limiter; access is serialized by mu.
type Limiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time // earliest instant the next request may proceed
}

// NewLimiter returns a Limiter emitting at most rps requests per second,
// or nil when rps <= 0 (no limit). A nil *Limiter is a valid no-op
// receiver, so callers never need to nil-check before Wait.
func NewLimiter(rps int) *Limiter {
	if rps <= 0 {
		return nil
	}
	return &Limiter{interval: time.Second / time.Duration(rps)}
}

// Wait blocks until the caller is allowed to send one request, or until
// ctx is cancelled (returning ctx.Err()). A nil *Limiter returns
// immediately. Each successful Wait reserves the next 1/rps time slot, so
// concurrent callers are serialized into a steady stream.
func (l *Limiter) Wait(ctx context.Context) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	wait := l.next.Sub(now)
	l.next = l.next.Add(l.interval)
	l.mu.Unlock()

	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type ctxKey struct{}

// WithLimiter returns a context carrying l (overriding any existing one).
// A nil l is stored as-is and read back as "no limit".
func WithLimiter(ctx context.Context, l *Limiter) context.Context {
	return context.WithValue(ctx, ctxKey{}, l)
}

// FromContext returns the Limiter carried on ctx, or nil (no limit) when
// none is set.
func FromContext(ctx context.Context) *Limiter {
	l, _ := ctx.Value(ctxKey{}).(*Limiter)
	return l
}

// roundTripper waits on the shared Limiter before delegating each request
// to base. The limiter is captured from the scan context at client
// construction time (WrapTransport); cancellation uses each request's own
// context, so an in-flight wait is released promptly when the scan is
// cancelled.
type roundTripper struct {
	base http.RoundTripper
	lim  *Limiter
}

func (rt *roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := rt.lim.Wait(req.Context()); err != nil {
		return nil, err
	}
	return rt.base.RoundTrip(req)
}

// WrapTransport returns base wrapped so that every request first waits on
// the scan-wide Limiter carried by ctx. When ctx has no limiter (or an
// explicit nil), base is returned unchanged -- zero overhead and
// identical behavior to not calling this at all. A nil base defaults to
// http.DefaultTransport.
func WrapTransport(ctx context.Context, base http.RoundTripper) http.RoundTripper {
	lim := FromContext(ctx)
	if lim == nil {
		return base
	}
	if base == nil {
		base = http.DefaultTransport
	}
	return &roundTripper{base: base, lim: lim}
}

// NucleiArgs returns nuclei CLI flags that cap its own request rate to
// match the scan-wide limit on ctx (nuclei makes its requests in its own
// process, outside Go's http stack, so the Transport wrapper can't throttle
// it). Returns nil when no limit is set. Note: this is a SEPARATE budget
// from the Go limiter, so a nuclei run concurrent with other Go traffic can
// briefly sum above the cap; in practice nuclei runs as its own phase.
func NucleiArgs(ctx context.Context) []string {
	rps := RPS(ctx)
	if rps <= 0 {
		return nil
	}
	return []string{"-rate-limit", strconv.Itoa(rps)}
}

// RPS reports the configured rate of the limiter on ctx (0 = no limit) --
// used to pass an equivalent cap to external tools that make their own
// requests outside Go's http stack (e.g. nuclei's -rate-limit).
func RPS(ctx context.Context) int {
	l := FromContext(ctx)
	if l == nil || l.interval <= 0 {
		return 0
	}
	return int(time.Second / l.interval)
}
