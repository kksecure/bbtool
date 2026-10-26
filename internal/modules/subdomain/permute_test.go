package subdomain

import (
	"context"
	"sort"
	"sync"
	"testing"
)

func TestExtractLabels(t *testing.T) {
	cases := []struct {
		host, domain string
		want         []string
	}{
		{"preview.studio.arc.io", "arc.io", []string{"preview", "studio"}},
		{"www.arc.io", "arc.io", []string{"www"}},
		{"arc.io", "arc.io", nil},
		{"notarc.io", "arc.io", nil}, // suffix collision, not a real subdomain
	}
	for _, c := range cases {
		got := extractLabels(c.host, c.domain)
		if len(got) != len(c.want) {
			t.Errorf("extractLabels(%q, %q) = %v, want %v", c.host, c.domain, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("extractLabels(%q, %q) = %v, want %v", c.host, c.domain, got, c.want)
			}
		}
	}
}

// TestSuffixCandidates_CatchesTheMotivatingLiveCase locks in the exact
// scenario this whole feature was built for: "preview.studio.arc.io"
// was known (via crt.sh/subfinder), but "studio.arc.io" -- a genuinely
// live, in-scope host -- was missing from every passive source. Suffix
// reduction must derive it by dropping the leading label.
func TestSuffixCandidates_CatchesTheMotivatingLiveCase(t *testing.T) {
	got := suffixCandidates("preview.studio.arc.io", "arc.io")
	want := "studio.arc.io"
	found := false
	for _, c := range got {
		if c == want {
			found = true
		}
	}
	if !found {
		t.Errorf("expected suffixCandidates to derive %q from \"preview.studio.arc.io\", got %v", want, got)
	}
}

func TestSuffixCandidates_SingleLabelHasNoSuffix(t *testing.T) {
	if got := suffixCandidates("www.arc.io", "arc.io"); len(got) != 0 {
		t.Errorf("expected no suffix candidates for a single-label host, got %v", got)
	}
}

func TestSubstitutionCandidates_GeneratesSiblingEnvironments(t *testing.T) {
	got := substitutionCandidates("preview.studio.arc.io", "arc.io")
	want := map[string]bool{"dev.studio.arc.io": false, "staging.studio.arc.io": false, "preview.dev.arc.io": false}
	for _, c := range got {
		if _, ok := want[c]; ok {
			want[c] = true
		}
	}
	for c, found := range want {
		if !found {
			t.Errorf("expected substitution candidate %q, got %v", c, got)
		}
	}
	// Substituting a label with its OWN current value would just
	// regenerate a host already known -- must not happen.
	for _, c := range got {
		if c == "preview.studio.arc.io" {
			t.Error("expected substitutionCandidates to never regenerate the input host itself")
		}
	}
}

func TestRunPermutation_DerivesAndConfirmsTheMotivatingLiveCase(t *testing.T) {
	withFakeResolver(t, map[string]bool{"studio.arc.io": true})

	discovered := []string{"arc.io", "preview.studio.arc.io", "preview.studio-staging.arc.io"}
	var added []string
	var mu sync.Mutex
	runPermutation(context.Background(), "arc.io", discovered, func(host string) {
		mu.Lock()
		added = append(added, host)
		mu.Unlock()
	}, nil)

	found := false
	for _, h := range added {
		if h == "studio.arc.io" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected runPermutation to derive and confirm studio.arc.io, got %v", added)
	}
}

func TestRunPermutation_NeverReAddsAlreadyKnownHosts(t *testing.T) {
	// Every candidate this could possibly generate already resolves in
	// the fake resolver -- if dedup against `discovered` didn't work,
	// already-known hosts would be re-added as if newly found.
	withFakeResolver(t, map[string]bool{
		"studio.arc.io":                 true,
		"preview.studio.arc.io":         true,
		"preview.studio-staging.arc.io": true,
	})
	discovered := []string{"arc.io", "preview.studio.arc.io", "preview.studio-staging.arc.io"}
	var added []string
	var mu sync.Mutex
	runPermutation(context.Background(), "arc.io", discovered, func(host string) {
		mu.Lock()
		added = append(added, host)
		mu.Unlock()
	}, nil)

	sort.Strings(added)
	if len(added) != 1 || added[0] != "studio.arc.io" {
		t.Errorf("expected only the genuinely NEW host to be added, got %v", added)
	}
}

func TestRunPermutation_NoCandidatesWhenNothingDiscoveredYet(t *testing.T) {
	withFakeResolver(t, map[string]bool{"anything.example.com": true})
	var added []string
	runPermutation(context.Background(), "example.com", []string{"example.com"}, func(host string) {
		added = append(added, host)
	}, nil)
	if len(added) != 0 {
		t.Errorf("expected no permutation candidates when only the bare domain is known, got %v", added)
	}
}
