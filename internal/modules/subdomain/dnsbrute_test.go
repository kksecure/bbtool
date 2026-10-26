package subdomain

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// withFakeResolver swaps resolveHost for a deterministic, offline
// resolver backed by exists (host -> whether it "resolves"), restored
// via t.Cleanup. Every dnsbrute.go/permute.go function under test reads
// resolveHost through this package-level var, so this covers all of
// them without any real DNS traffic.
func withFakeResolver(t *testing.T, exists map[string]bool) {
	t.Helper()
	original := resolveHost
	var mu sync.Mutex
	resolveHost = func(_ context.Context, host string) bool {
		mu.Lock()
		defer mu.Unlock()
		return exists[host]
	}
	t.Cleanup(func() { resolveHost = original })
}

func TestBruteforceWordlist_EmbeddedSecListsLoadedAtScale(t *testing.T) {
	// 5,000-entry list, deliberately not SecLists' larger 20k/100k
	// variants -- see bruteforceWordlist's own doc comment for the real,
	// live-measured throughput reasoning behind that choice.
	if len(bruteforceWordlist) < 4000 {
		t.Fatalf("expected the embedded SecLists DNS wordlist to contribute thousands of entries, got only %d -- is seclists_dns_wordlist.txt embedded correctly?", len(bruteforceWordlist))
	}
	for _, w := range bruteforceWordlist {
		if !dnsLabelRe.MatchString(w) {
			t.Errorf("expected every entry to be a valid DNS label, got %q", w)
		}
	}
	// The known-real word this whole feature was built around (see the
	// package doc comment) must actually be present.
	found := false
	for _, w := range bruteforceWordlist {
		if w == "studio" {
			found = true
			break
		}
	}
	if !found {
		t.Error(`expected "studio" to be present in the embedded wordlist`)
	}
}

func TestHasWildcardDNS_DetectsWildcard(t *testing.T) {
	withFakeResolver(t, nil) // exists is empty, but resolveHost's closure checks a map -- override per case below

	// A wildcard domain: EVERY random label resolves.
	resolveHost = func(_ context.Context, host string) bool { return true }
	if !hasWildcardDNS(context.Background(), "wildcard.example.com") {
		t.Error("expected wildcard DNS to be detected when every random label resolves")
	}

	// A normal domain: nothing random resolves.
	resolveHost = func(_ context.Context, host string) bool { return false }
	if hasWildcardDNS(context.Background(), "normal.example.com") {
		t.Error("expected no wildcard DNS when random labels never resolve")
	}
}

func TestRunDNSBruteforce_SkipsEntirelyOnWildcardDNS(t *testing.T) {
	resolveHost = func(_ context.Context, host string) bool { return true } // wildcard: everything resolves
	t.Cleanup(func() { resolveHost = quickResolves })

	var added []string
	var logs []string
	runDNSBruteforce(context.Background(), "wildcard.example.com",
		func(host string) { added = append(added, host) },
		func(msg string) { logs = append(logs, msg) },
	)
	if len(added) != 0 {
		t.Errorf("expected no hosts added when wildcard DNS is detected, got %v", added)
	}
	foundSkipLog := false
	for _, l := range logs {
		if strings.Contains(l, "wildcard DNS") {
			foundSkipLog = true
		}
	}
	if !foundSkipLog {
		t.Errorf("expected a log line explaining the wildcard-DNS skip, got %v", logs)
	}
}

func TestRunDNSBruteforce_FindsGenuineResolvingCandidate(t *testing.T) {
	// Simulate a normal (non-wildcard) domain where exactly one
	// brute-force candidate genuinely resolves.
	real := bruteforceWordlist[0] + ".example.com"
	withFakeResolver(t, map[string]bool{real: true})

	var added []string
	var mu sync.Mutex
	runDNSBruteforce(context.Background(), "example.com", func(host string) {
		mu.Lock()
		added = append(added, host)
		mu.Unlock()
	}, nil)

	if len(added) != 1 || added[0] != real {
		t.Errorf("expected exactly [%q] to be added, got %v", real, added)
	}
}

// TestResolveCandidates_RetriesTransientFailure locks in the real fix
// for a live-observed issue: a candidate that genuinely resolves can
// still fail its FIRST lookup attempt under real network conditions
// (packet loss at volume, not a deterministic per-hostname problem --
// see resolveCandidates' own doc comment). extraRetries=1 must give it
// a second, independent chance.
func TestResolveCandidates_RetriesTransientFailure(t *testing.T) {
	var attempts int32
	original := resolveHost
	resolveHost = func(_ context.Context, host string) bool {
		n := atomic.AddInt32(&attempts, 1)
		return n >= 2 // fails the first attempt, succeeds on retry
	}
	t.Cleanup(func() { resolveHost = original })

	var added []string
	resolveCandidates(context.Background(), []string{"flaky.example.com"}, func(host string) {
		added = append(added, host)
	}, 1)

	if len(added) != 1 || added[0] != "flaky.example.com" {
		t.Errorf("expected the retry to succeed and add the host, got %v (attempts=%d)", added, attempts)
	}
}

// TestResolveCandidates_NoRetriesMeansNoSecondChance locks in that
// extraRetries=0 (bulk brute force's own choice) genuinely gives up
// after one failed attempt, unlike permutation's extraRetries=1.
func TestResolveCandidates_NoRetriesMeansNoSecondChance(t *testing.T) {
	original := resolveHost
	resolveHost = func(_ context.Context, host string) bool { return false }
	t.Cleanup(func() { resolveHost = original })

	var added []string
	resolveCandidates(context.Background(), []string{"never.example.com"}, func(host string) {
		added = append(added, host)
	}, 0)

	if len(added) != 0 {
		t.Errorf("expected no hosts added with extraRetries=0 and every attempt failing, got %v", added)
	}
}
