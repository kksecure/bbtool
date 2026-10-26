// dnsbrute.go adds ACTIVE subdomain discovery to this package's
// previously passive-only sources (subfinder, crt.sh). Found live: a
// real target's own certificate transparency log and every passive
// source subfinder queries had NO record at all of a genuinely live,
// in-scope subdomain -- it was reachable via DNS and served a real
// 200 response, but was never issued its own distinctly-logged
// certificate and wasn't indexed by any passive aggregator. No
// passive-only source can ever find a host like that; only actually
// asking DNS "does this name exist" can.
//
// This runs two complementary techniques, both confirming purely via
// DNS resolution (never guessed, never assumed from a wordlist hit
// alone):
//   - Brute force: try a large, generic wordlist of common subdomain
//     labels (bruteforceWordlist, embedded below) against the root
//     domain. Catches globally-common names any target might use.
//   - Permutation: take every hostname ALREADY discovered (by
//     subfinder, crt.sh, or brute force itself) and generate variants
//     by dropping/substituting labels (see permute.go) -- catches
//     project-specific names no generic wordlist would ever guess at,
//     but that are derivable from what's already been found (the
//     live case above: "preview.studio.arc.io" was known; stripping
//     its leading label produces "studio.arc.io", the exact host every
//     passive source had missed).
package subdomain

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed seclists_dns_wordlist.txt
var rawDNSWordlist string

// dnsLabelRe rejects the one non-label line already found in this
// SecLists snapshot (a bare "*", meant there as a wildcard-DNS hint,
// not a literal candidate) and guards against any future revision
// introducing something else that isn't a plain DNS label.
var dnsLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// bruteforceWordlist is SecLists'
// "Discovery/DNS/subdomains-top1million-5000.txt" -- MIT-licensed
// (Copyright 2018 Daniel Miessler, https://github.com/danielmiessler/
// SecLists), a point-in-time snapshot, filtered to entries that are
// actually valid single DNS labels. Deliberately the 5,000-entry list,
// not SecLists' own much larger 20k/100k variants: measured live
// against a real target, even after fixing the resolver bottleneck
// bulkResolver's own doc comment describes, a 100k-entry run still
// took several minutes and hadn't finished -- direct public-DNS-
// resolver throughput at real, sustained scale (not just a short
// burst) is genuinely bounded by more than just raw lookups/sec, and
// dnsBruteTimeBudget below exists specifically so a resolver having a
// bad day never turns this into an indefinitely-hanging recon phase
// regardless of wordlist size.
var bruteforceWordlist = func() []string {
	lines := splitWordlistFile(rawDNSWordlist)
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if dnsLabelRe.MatchString(l) {
			out = append(out, l)
		}
	}
	return out
}()

// splitWordlistFile splits an embedded newline-separated wordlist file
// into its entries, dropping blank lines.
func splitWordlistFile(raw string) []string {
	lines := strings.Split(strings.TrimRight(raw, "\n"), "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

const (
	// dnsBruteConcurrency is higher than any HTTP-fetching phase's
	// concurrency in this project -- a DNS lookup is orders of
	// magnitude cheaper for both this tool and the target's own
	// nameservers than an HTTP request. Deliberately not pushed higher
	// than this, though: measured live, sustained concurrent UDP DNS
	// query volume on this platform can leave a minority of individual
	// lookups stuck past their own deadline (see bulkResolver/
	// quickResolves' own doc comments for the two independent layers of
	// timeout enforcement added because of this) -- more concurrency
	// means more of these accumulating at once, which is pure downside
	// once a real per-query deadline is already being enforced two
	// different ways.
	dnsBruteConcurrency = 20
	dnsLookupTimeout    = 3 * time.Second

	// dnsBruteTimeBudget bounds the brute-force step -- the same
	// "-max-time"-bounded philosophy runSubfinder already applies to
	// subfinder itself, for the identical reason: a resolver having a
	// bad day (rate-limiting, an overloaded local network path, ...)
	// must never turn subdomain discovery -- the very first phase of a
	// scan -- into an indefinite hang. Whatever's been confirmed by the
	// time this expires is kept; nothing found so far is ever discarded.
	// Permutation (permute.go) gets its own, separate, smaller budget --
	// see its own doc comment for why it isn't just left to compete for
	// whatever's left of this one.
	dnsBruteTimeBudget = 3 * time.Minute
)

// resolveHost is the DNS resolution primitive dnsbrute.go/permute.go
// build on -- a package-level var (not a hardcoded call) so a test can
// swap in a fake, deterministic, offline resolver instead of hitting
// real DNS thousands of times.
var resolveHost = quickResolves

// bulkResolver queries a fast public resolver DIRECTLY over UDP,
// bypassing the machine's own local/system resolver entirely -- found
// live, via direct measurement, not assumed: on this machine, routing
// 2,000 lookups through net.DefaultResolver (the local system
// resolver) took 88 SECONDS with a 42% timeout rate, while the exact
// same 2,000 lookups sent directly to 1.1.1.1 took 0.7 seconds with
// ZERO timeouts (3,884/sec direct to 8.8.8.8). The local resolver chain
// -- not the network, not the target's own nameservers -- was the
// bottleneck, and it degrades further (not better) under the
// concurrency bulk brute-forcing needs, since most OS-level stub
// resolvers/local caching daemons were never built to sustain dozens of
// simultaneous distinct-name queries. Cloudflare's 1.1.1.1 is
// deliberately the one used, not a fallback list -- see resolveHost's
// own doc comment for why retrying across multiple resolvers is the
// WRONG fix for this specific problem.
var bulkResolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: dnsLookupTimeout}
		conn, err := d.DialContext(ctx, network, "1.1.1.1:53")
		if err != nil {
			return nil, err
		}
		// Set an OS-enforced socket deadline directly, HERE, rather than
		// trusting the ctx this Dial func received to unblock a stuck
		// Read() later -- found live, via a captured goroutine dump
		// under real sustained load: net.(*Resolver).LookupHost's own
		// context-to-deadline propagation did not reliably unblock
		// net.(*conn).Read on this platform for a resolver using a
		// CUSTOM Dial, leaving individual queries permanently stuck past
		// their intended timeout regardless of the ctx passed to
		// LookupHost. SetDeadline is a property the OS enforces on the
		// socket itself, independent of whatever context-cancellation
		// plumbing Go's resolver internals do (or don't) wire up
		// correctly for a non-default Dial.
		if err := conn.SetDeadline(time.Now().Add(dnsLookupTimeout)); err != nil {
			conn.Close()
			return nil, err
		}
		return conn, nil
	},
}

// quickResolves is a single, fast, no-retry DNS lookup -- deliberately
// NOT probe.Resolve, whose retry-across-two-fallback-resolvers
// discipline exists for a different job (never missing a small list of
// already-likely-real hosts, each worth retrying hard for) and would
// make bulk-brute-forcing thousands of mostly-nonexistent names far
// slower for no benefit: a genuine NXDOMAIN from a direct, uncongested
// resolver is already a fast, authoritative, reliable answer, not a
// transient failure worth retrying. A rare transient miss here just
// means one fewer brute-force hit out of many thousands of attempts,
// not a meaningfully worse result.
//
// The timeout enforcement here is deliberately INDEPENDENT of
// bulkResolver.LookupHost's own context handling, via a real
// goroutine+select race rather than trusting context.WithTimeout
// alone to unblock it -- found live, via a captured goroutine dump: at
// real sustained volume (thousands of queries in one process), some
// individual net.(*Resolver).LookupHost calls through a CUSTOM Dial
// blocked in net.(*conn).Read WELL PAST their own context deadline,
// each one permanently pinning one dnsBruteConcurrency worker forever.
// Over the course of a large batch, enough of these accumulate to
// exhaust the entire worker pool waiting for lookups that context
// cancellation itself never actually cut off -- which is exactly what
// made a specific known-real candidate late in one batch never even
// get ATTEMPTED before the phase's own outer time budget expired. This
// wrapper guarantees the CALLER always gets an answer within
// dnsLookupTimeout regardless of what the underlying network call is
// doing; a genuinely-stuck lookup's goroutine is abandoned (a small,
// bounded leak until it eventually unblocks or the process exits), not
// waited on.
func quickResolves(ctx context.Context, host string) bool {
	resultCh := make(chan bool, 1)
	go func() {
		lookupCtx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
		defer cancel()
		_, err := bulkResolver.LookupHost(lookupCtx, host)
		resultCh <- err == nil
	}()
	select {
	case ok := <-resultCh:
		return ok
	case <-time.After(dnsLookupTimeout):
		return false
	case <-ctx.Done():
		return false
	}
}

// randomLabel returns a short, effectively-unguessable DNS label, for
// probing whether a domain has wildcard DNS (every subdomain resolves,
// real or not) -- collisions with a genuine real subdomain are not
// realistically possible.
func randomLabel() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("bbtool-wc-check-%d", time.Now().UnixNano())
	}
	return "bbtool-wc-check-" + hex.EncodeToString(b)
}

// hasWildcardDNS reports whether domain resolves ANY subdomain,
// genuine or not -- if so, active brute force/permutation would report
// every single one of tens of thousands of candidates as a "hit"
// (pure noise, not a single real finding), so both are skipped
// entirely rather than run and produce a scan-ruining false-positive
// flood. Checks 3 independent random labels (not just 1) so a single
// coincidental transient resolver hiccup can't itself look like a
// wildcard.
func hasWildcardDNS(ctx context.Context, domain string) bool {
	hits := 0
	for i := 0; i < 3; i++ {
		if resolveHost(ctx, randomLabel()+"."+domain) {
			hits++
		}
	}
	return hits >= 2
}

// runDNSBruteforce tries every bruteforceWordlist entry as a candidate
// subdomain of domain, calling add for each one DNS actually confirms
// resolves. onLog narrates progress/skip decisions the same way every
// other active-testing phase in this project already does.
func runDNSBruteforce(ctx context.Context, domain string, add func(host string), onLog func(msg string)) {
	if hasWildcardDNS(ctx, domain) {
		if onLog != nil {
			onLog(fmt.Sprintf("dnsbrute: %s has wildcard DNS (every subdomain resolves, real or not) -- skipping active brute force/permutation entirely, since every one of %d candidates would falsely \"hit\"", domain, len(bruteforceWordlist)))
		}
		return
	}
	if onLog != nil {
		onLog(fmt.Sprintf("dnsbrute: brute-forcing %d candidate subdomain(s) of %s (bounded to %s)", len(bruteforceWordlist), domain, dnsBruteTimeBudget))
	}

	budgetCtx, cancel := context.WithTimeout(ctx, dnsBruteTimeBudget)
	defer cancel()
	candidates := make([]string, len(bruteforceWordlist))
	for i, w := range bruteforceWordlist {
		candidates[i] = w + "." + domain
	}
	resolveCandidates(budgetCtx, candidates, add, 0)
}

// resolveCandidates is runDNSBruteforce/runPermutation's shared worker
// pool: resolves every candidate concurrently (dnsBruteConcurrency at a
// time), calling add for each one that genuinely resolves. extraRetries
// retries a candidate that failed to resolve up to that many more
// times before giving up on it -- bulk brute force passes 0 (a rare
// missed candidate out of thousands of mostly-nonexistent guesses isn't
// worth doubling the whole pass's cost for), while permutation passes 1
// (see its own call site's doc comment for why its much smaller,
// higher-value candidate set justifies the extra cost): found live, a
// candidate resolving via a completely independent, freshly-issued
// lookup moments after an identical query silently got no response is
// consistent with real UDP packet loss under sustained volume, not a
// deterministic per-hostname failure -- a fresh retry genuinely has an
// independent chance for the SAME query to succeed the second time.
func resolveCandidates(ctx context.Context, candidates []string, add func(host string), extraRetries int) {
	candCh := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < dnsBruteConcurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range candCh {
				ok := resolveHost(ctx, c)
				for attempt := 0; !ok && attempt < extraRetries && ctx.Err() == nil; attempt++ {
					// A short, real backoff before retrying -- found
					// live, retrying a candidate immediately back-to-back
					// still missed a host that genuinely resolves, which
					// is consistent with the retry landing inside the
					// SAME transient congestion window as the original
					// attempt rather than a genuinely independent shot at
					// it. A brief pause gives the retry an actual chance
					// to land outside whatever caused the first miss.
					select {
					case <-time.After(250 * time.Millisecond):
					case <-ctx.Done():
					}
					ok = resolveHost(ctx, c)
				}
				if ok {
					add(c)
				}
			}
		}()
	}
feed:
	for _, c := range candidates {
		select {
		case <-ctx.Done():
			break feed
		case candCh <- c:
		}
	}
	close(candCh)
	wg.Wait()
}
