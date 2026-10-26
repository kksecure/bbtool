package subdomain

import (
	"context"
	"errors"
	"testing"
)

func TestNormalizeHost(t *testing.T) {
	const domain = "mydukaan.io"

	cases := []struct {
		name string
		host string
		want string
	}{
		{"root domain itself", "mydukaan.io", "mydukaan.io"},
		{"genuine subdomain", "api.mydukaan.io", "api.mydukaan.io"},
		{"mixed case", "API.MyDukaan.IO", "api.mydukaan.io"},
		{"wildcard SAN", "*.mydukaan.io", "mydukaan.io"},
		{"wildcard on subdomain", "*.staging.mydukaan.io", "staging.mydukaan.io"},
		{"trailing dot", "www.mydukaan.io.", "www.mydukaan.io"},
		{"whitespace", "  cdn.mydukaan.io  ", "cdn.mydukaan.io"},
		{"unrelated co-hosted SAN dropped", "evil-other-domain.com", ""},
		{"suffix-but-not-subdomain dropped", "notmydukaan.io", ""},
		{"empty", "", ""},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := normalizeHost(c.host, domain)
			if got != c.want {
				t.Errorf("normalizeHost(%q, %q) = %q, want %q", c.host, domain, got, c.want)
			}
		})
	}
}

func TestDiscoverDedupesAcrossSources(t *testing.T) {
	var (
		mu   = struct{}{}
		_    = mu
		seen = map[string]struct{}{}
		out  []string
	)
	add := func(host string) {
		h := normalizeHost(host, "mydukaan.io")
		if h == "" {
			return
		}
		if _, dup := seen[h]; dup {
			return
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}

	// Simulate subfinder and crt.sh both reporting the same host in
	// different casing/wildcard forms -- must collapse to one entry.
	add("api.mydukaan.io")
	add("API.mydukaan.io")
	add("*.mydukaan.io")
	add("mydukaan.io")
	add("cdn.mydukaan.io")

	if len(out) != 3 {
		t.Fatalf("expected 3 unique hosts, got %d: %v", len(out), out)
	}
}

// TestDiscover_ContextCancellationReturnsPartialResults locks in the
// fix for a real bug: Discover used to do `if ctx.Err() != nil { return
// nil, ctx.Err() }` at several points, discarding every host already
// reported via add/onHost by a source that had already completed --
// this test substitutes a fake crt.sh source that reports one host and
// then cancels ctx (simulating the scan's context being cancelled right
// after a source finishes), and proves Discover now returns that host
// in its partial results slice instead of nil/empty.
func TestDiscover_ContextCancellationReturnsPartialResults(t *testing.T) {
	origSubfinder, origCrtsh := subfinderSource, crtshSource
	defer func() { subfinderSource, crtshSource = origSubfinder, origCrtsh }()

	ctx, cancel := context.WithCancel(context.Background())

	crtshSource = func(ctx context.Context, domain string, add func(string)) error {
		add("found-before-cancel." + domain)
		cancel() // simulate the scan's context being cancelled right after this source reports a host
		<-ctx.Done()
		return ctx.Err()
	}
	subfinderSource = func(ctx context.Context, domain string, add func(string)) error {
		<-ctx.Done()
		return ctx.Err()
	}

	hosts, err := Discover(ctx, "example.com", false, nil, nil)
	if err == nil {
		t.Fatal("expected a context error")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got %v", err)
	}
	if len(hosts) == 0 {
		t.Fatal("expected a non-empty, best-effort hosts slice on context cancellation, got nil/empty")
	}
	found := false
	for _, h := range hosts {
		if h == "found-before-cancel.example.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected the partial hosts slice to contain found-before-cancel.example.com (added before cancellation), got %v", hosts)
	}
}
