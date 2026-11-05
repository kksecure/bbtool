package scan

import (
	"reflect"
	"testing"
)

// TestDedupeWWWApex locks in the rule requested directly by the user:
// when both a bare domain and its "www." alias are in scope (e.g.
// example.com and www.example.com), only one gets scanned -- for the
// WHOLE scan, not just port scanning (see dedupeWWWForPortScan for the
// older, narrower port-scan-only version this generalizes).
func TestDedupeWWWApex(t *testing.T) {
	hosts := []string{
		"example.com", "www.example.com", "api.example.com",
		"www.other-only.example", // no bare "other-only.example" present -- must be kept
	}

	out, skipped := dedupeWWWApex(hosts, nil)

	want := []string{"example.com", "api.example.com", "www.other-only.example"}
	if !reflect.DeepEqual(out, want) {
		t.Errorf("dedupeWWWApex(%v) = %v, want %v", hosts, out, want)
	}
	if len(skipped) != 1 || skipped[0].www != "www.example.com" || skipped[0].apex != "example.com" {
		t.Errorf("expected exactly one skip (www.example.com -> example.com), got %+v", skipped)
	}
}

// TestDedupeWWWApex_NoPairLeavesListUnchanged is the negative control:
// a host list with no www/apex pair at all must pass through
// unmodified, with nothing reported as skipped.
func TestDedupeWWWApex_NoPairLeavesListUnchanged(t *testing.T) {
	hosts := []string{"example.com", "api.example.com", "www.other-only.example"}

	out, skipped := dedupeWWWApex(hosts, nil)

	if !reflect.DeepEqual(out, hosts) {
		t.Errorf("expected the list unchanged, got %v", out)
	}
	if len(skipped) != 0 {
		t.Errorf("expected no skips, got %+v", skipped)
	}
}

// TestDedupeWWWApex_CaseInsensitive proves the pairing still works
// when one of the two hostnames was discovered/typed in a different
// case -- DNS names are case-insensitive, and subdomain-discovery
// sources don't all normalize case consistently.
func TestDedupeWWWApex_CaseInsensitive(t *testing.T) {
	hosts := []string{"Example.com", "www.example.com"}

	out, skipped := dedupeWWWApex(hosts, nil)

	if len(out) != 1 || out[0] != "Example.com" {
		t.Errorf("expected only the apex (original casing preserved) to survive, got %v", out)
	}
	if len(skipped) != 1 {
		t.Errorf("expected exactly one skip, got %+v", skipped)
	}
}

// TestDedupeWWWApex_ApexWithoutDNSKeepsWWW: live regression
// (citytechinnsg.com) -- the apex had no A record, only www resolved.
// Keeping the apex there dropped the only live host from the scan.
func TestDedupeWWWApex_ApexWithoutDNSKeepsWWW(t *testing.T) {
	hosts := []string{"example.com", "www.example.com", "api.example.com"}
	resolves := func(h string) bool { return h != "example.com" }

	out, skipped := dedupeWWWApex(hosts, resolves)

	want := []string{"www.example.com", "api.example.com"}
	if !reflect.DeepEqual(out, want) {
		t.Errorf("got %v, want %v", out, want)
	}
	if len(skipped) != 1 || !skipped[0].keptWWW {
		t.Errorf("expected one keptWWW skip, got %+v", skipped)
	}
}

// TestDedupeWWWApex_NeitherResolvesKeepsApex: when DNS is useless for
// both (proxy-only env), fall back to the original apex-wins rule.
func TestDedupeWWWApex_NeitherResolvesKeepsApex(t *testing.T) {
	hosts := []string{"example.com", "www.example.com"}
	out, _ := dedupeWWWApex(hosts, func(string) bool { return false })
	if !reflect.DeepEqual(out, []string{"example.com"}) {
		t.Errorf("got %v, want [example.com]", out)
	}
}
