// permute.go generates and DNS-confirms subdomain PERMUTATIONS derived
// from hosts already discovered by any other source (subfinder, crt.sh,
// or dnsbrute.go's own brute force) -- see dnsbrute.go's own doc
// comment for the live case that motivated this: "preview.studio.arc.io"
// was known, but "studio.arc.io" itself (a genuinely live, in-scope
// host) was missing from every passive source AND wasn't in any
// generic brute-force wordlist either, because "studio" combined with
// this project's own naming isn't a globally-common word. Only
// deriving new candidates FROM what's already been found catches that
// -- no static wordlist, however large, can.
package subdomain

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// permutationWords is a small, curated list of common environment/
// deployment-stage names -- substituted into an already-discovered
// host's own label positions to find SIBLING environments a generic
// wordlist wouldn't specifically guess (e.g. deriving "dev.studio.arc.io"
// from a known "preview.studio.arc.io").
var permutationWords = []string{
	"dev", "development", "staging", "stage", "test", "testing", "uat", "qa",
	"beta", "alpha", "demo", "sandbox", "preview", "prod", "production",
	"old", "new", "internal", "admin", "api", "app", "backup", "v1", "v2",
	"canary", "edge", "next", "preprod", "review", "sit", "int",
}

// maxPermutationCandidates is a pure safety valve (the same philosophy
// as scan.go's maxDiscoveredDirectories) -- a scan with hundreds of
// already-discovered hosts, each contributing several labels, could in
// principle generate a candidate set large enough to make this phase
// itself take unreasonably long. Hitting it is logged once, not
// silently; this is not an artificial coverage cap on how many ALREADY-
// discovered hosts get used as permutation input, only a ceiling on the
// generated candidate list's own size.
const maxPermutationCandidates = 20000

// permutationTimeBudget is permutation's OWN time bound, separate from
// dnsBruteTimeBudget -- deliberately NOT left to just compete for
// whatever's left of brute force's budget: permutation's candidate set
// is typically far smaller (bounded by how many hosts other sources
// already found, usually low hundreds, not tens of thousands) and is
// this project's own most targeted technique for the live case that
// motivated this whole feature (see the package doc comment), so it
// gets a guaranteed window of its own rather than risking starvation
// if brute force happens to use its full budget.
const permutationTimeBudget = 90 * time.Second

// extractLabels returns host's own labels (excluding domain's), most-
// specific first -- e.g. for host "preview.studio.arc.io" and domain
// "arc.io", returns ["preview", "studio"]. Returns nil for domain
// itself or a host that isn't actually a subdomain of domain.
func extractLabels(host, domain string) []string {
	trimmed := strings.TrimSuffix(host, "."+domain)
	if trimmed == host || trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, ".")
}

// suffixCandidates returns every progressively-shorter suffix of a
// multi-label host -- dropping "preview." from "preview.studio.arc.io"
// to also try "studio.arc.io" is the exact technique that catches this
// package's own motivating live case (see the package doc comment).
// A single-label host (e.g. "www.arc.io") has no shorter suffix to
// contribute beyond domain itself, which is already known.
func suffixCandidates(host, domain string) []string {
	labels := extractLabels(host, domain)
	var out []string
	for i := 1; i < len(labels); i++ {
		out = append(out, strings.Join(labels[i:], ".")+"."+domain)
	}
	return out
}

// substitutionCandidates replaces EACH of host's own labels, one at a
// time, with each permutationWords entry -- e.g. from
// "preview.studio.arc.io", generates "dev.studio.arc.io",
// "staging.studio.arc.io", "preview.dev.arc.io", "preview.staging.arc.io",
// and so on for every (position, word) pair.
func substitutionCandidates(host, domain string) []string {
	labels := extractLabels(host, domain)
	var out []string
	for i := range labels {
		for _, w := range permutationWords {
			if labels[i] == w {
				continue
			}
			newLabels := append([]string(nil), labels...)
			newLabels[i] = w
			out = append(out, strings.Join(newLabels, ".")+"."+domain)
		}
	}
	return out
}

// runPermutation generates every suffix/substitution candidate derived
// from discovered (hosts already found by any other source, including
// an earlier call to runDNSBruteforce in the same Discover run), DNS-
// resolves each one not already known, and calls add for every genuine
// hit. Skipped entirely by the caller when the domain has wildcard DNS
// -- see hasWildcardDNS's own doc comment for why that would otherwise
// make every single candidate falsely "hit".
func runPermutation(ctx context.Context, domain string, discovered []string, add func(host string), onLog func(msg string)) {
	known := make(map[string]bool, len(discovered))
	for _, h := range discovered {
		known[h] = true
	}

	candidateSet := map[string]bool{}
	for _, h := range discovered {
		if h == domain {
			continue
		}
		for _, c := range suffixCandidates(h, domain) {
			if !known[c] {
				candidateSet[c] = true
			}
		}
		for _, c := range substitutionCandidates(h, domain) {
			if !known[c] {
				candidateSet[c] = true
			}
		}
	}
	if len(candidateSet) == 0 {
		return
	}

	candidates := make([]string, 0, len(candidateSet))
	for c := range candidateSet {
		candidates = append(candidates, c)
	}
	if len(candidates) > maxPermutationCandidates {
		if onLog != nil {
			onLog(fmt.Sprintf("permute: %d candidate permutation(s) generated from %d already-discovered host(s), truncating to the %d safety-valve cap", len(candidates), len(discovered), maxPermutationCandidates))
		}
		candidates = candidates[:maxPermutationCandidates]
	} else if onLog != nil {
		onLog(fmt.Sprintf("permute: trying %d permutation(s) derived from %d already-discovered host(s) (bounded to %s)", len(candidates), len(discovered), permutationTimeBudget))
	}

	budgetCtx, cancel := context.WithTimeout(ctx, permutationTimeBudget)
	defer cancel()
	// 2 extra retries (unlike brute force's 0): permutation's candidate
	// set is far smaller and every candidate is derived from a host this
	// scan already confirmed real, so it's specifically worth the extra
	// cost of more independent attempts at a candidate that didn't
	// resolve the first time -- see resolveCandidates' own doc comment
	// for the real packet-loss-under-load evidence behind this (found
	// live: even one retry sometimes still missed a host confirmed to
	// genuinely resolve in isolation moments later).
	resolveCandidates(budgetCtx, candidates, add, 2)
}
