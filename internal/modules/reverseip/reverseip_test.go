package reverseip

import (
	"context"
	"errors"
	"sort"
	"testing"
)

func withFakeSources(t *testing.T, hackerTarget, shodan func(ctx context.Context, ip string) ([]string, error)) {
	t.Helper()
	origHT, origShodan, origVerify := hackerTargetSource, shodanSource, verifyResolvesTo
	t.Cleanup(func() {
		hackerTargetSource, shodanSource, verifyResolvesTo = origHT, origShodan, origVerify
	})
	if hackerTarget != nil {
		hackerTargetSource = hackerTarget
	}
	if shodan != nil {
		shodanSource = shodan
	}
}

func domains(results []Result) []string {
	out := make([]string, len(results))
	for i, r := range results {
		out[i] = r.Domain
	}
	sort.Strings(out)
	return out
}

// TestDiscover_MergesAndDedupesAcrossSources locks in the core
// behavior: two sources reporting overlapping hostnames (different
// subdomains of the same apex, and the exact same apex from both)
// collapse to one deduplicated apex-domain list, with every verified
// domain's Sources field recording which source(s) actually found it.
func TestDiscover_MergesAndDedupesAcrossSources(t *testing.T) {
	withFakeSources(t,
		func(ctx context.Context, ip string) ([]string, error) {
			return []string{"www.example.com", "mail.example.com"}, nil
		},
		func(ctx context.Context, ip string) ([]string, error) {
			return []string{"example.com", "other.net"}, nil
		},
	)
	verifyResolvesTo = func(ctx context.Context, domain, ip string) bool { return true }

	results := Discover(context.Background(), "203.0.113.5", nil)
	got := domains(results)
	want := []string{"example.com", "other.net"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v, want %v", got, want)
	}

	for _, r := range results {
		if r.Domain == "example.com" {
			if len(r.Sources) != 2 {
				t.Errorf("expected example.com to be attributed to both sources, got %v", r.Sources)
			}
		}
		if r.Domain == "other.net" {
			if len(r.Sources) != 1 || r.Sources[0] != "shodan InternetDB" {
				t.Errorf("expected other.net to be attributed to shodan InternetDB only, got %v", r.Sources)
			}
		}
	}
}

// TestDiscover_DiscardsDomainsThatNoLongerResolveToTheIP is the real
// false-positive guard this package exists to provide: a reverse-IP
// data source reporting a domain that USED to be hosted here (stale
// historical data) must never be reported as currently found on this
// IP.
func TestDiscover_DiscardsDomainsThatNoLongerResolveToTheIP(t *testing.T) {
	withFakeSources(t,
		func(ctx context.Context, ip string) ([]string, error) {
			return []string{"stillhere.com", "movedaway.com"}, nil
		},
		func(ctx context.Context, ip string) ([]string, error) { return nil, nil },
	)
	verifyResolvesTo = func(ctx context.Context, domain, ip string) bool {
		return domain == "stillhere.com"
	}

	results := Discover(context.Background(), "203.0.113.5", nil)
	got := domains(results)
	if len(got) != 1 || got[0] != "stillhere.com" {
		t.Fatalf("expected only stillhere.com to survive verification, got %v", got)
	}
}

// TestDiscover_OneSourceFailingDoesntBlockTheOther mirrors
// subdomain.Discover's own per-source resilience: hackertarget.com
// being rate-limited (a real, documented free-tier limit) must never
// prevent Shodan's own independent results from being reported.
func TestDiscover_OneSourceFailingDoesntBlockTheOther(t *testing.T) {
	withFakeSources(t,
		func(ctx context.Context, ip string) ([]string, error) {
			return nil, errors.New("error check your api quota")
		},
		func(ctx context.Context, ip string) ([]string, error) {
			return []string{"stillworks.com"}, nil
		},
	)
	verifyResolvesTo = func(ctx context.Context, domain, ip string) bool { return true }

	results := Discover(context.Background(), "203.0.113.5", nil)
	got := domains(results)
	if len(got) != 1 || got[0] != "stillworks.com" {
		t.Fatalf("expected the working source's result despite the other failing, got %v", got)
	}
}

// TestDiscover_ReducesHostnamesToRegistrableApexDomain locks in the
// publicsuffix-aware reduction this package depends on: a plain "last
// two labels" split would wrongly treat "co.uk" itself as the apex for
// a ".co.uk" hostname (a real, live-observed shape -- see this
// package's own doc comment) instead of the real registrable domain.
func TestDiscover_ReducesHostnamesToRegistrableApexDomain(t *testing.T) {
	withFakeSources(t,
		func(ctx context.Context, ip string) ([]string, error) {
			return []string{"cpanel.example.co.uk", "webmail.example.co.uk", "sub.deeply.nested.example.com"}, nil
		},
		func(ctx context.Context, ip string) ([]string, error) { return nil, nil },
	)
	verifyResolvesTo = func(ctx context.Context, domain, ip string) bool { return true }

	results := Discover(context.Background(), "203.0.113.5", nil)
	got := domains(results)
	want := []string{"example.co.uk", "example.com"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// TestDiscover_InvalidIPReturnsNoResults ensures a caller mistake (a
// domain passed where an IP was expected) fails safely rather than
// querying the reverse-IP sources with garbage.
func TestDiscover_InvalidIPReturnsNoResults(t *testing.T) {
	var attempted bool
	withFakeSources(t,
		func(ctx context.Context, ip string) ([]string, error) { attempted = true; return nil, nil },
		func(ctx context.Context, ip string) ([]string, error) { attempted = true; return nil, nil },
	)

	results := Discover(context.Background(), "not-an-ip", nil)
	if len(results) != 0 {
		t.Errorf("expected no results for an invalid IP, got %v", results)
	}
	if attempted {
		t.Error("expected Discover to reject an invalid IP before ever calling a source")
	}
}

// TestDiscover_NoSourcesFindAnythingReturnsEmpty is the honest-failure
// case: an IP neither source has any data for reports zero domains,
// not an error and not a crash.
func TestDiscover_NoSourcesFindAnythingReturnsEmpty(t *testing.T) {
	withFakeSources(t,
		func(ctx context.Context, ip string) ([]string, error) { return nil, nil },
		func(ctx context.Context, ip string) ([]string, error) { return nil, nil },
	)

	results := Discover(context.Background(), "203.0.113.5", nil)
	if len(results) != 0 {
		t.Errorf("expected no results, got %v", results)
	}
}
