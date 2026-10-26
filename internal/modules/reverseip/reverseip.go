// Package reverseip discovers every domain actually hosted on a given
// IP address ("reverse IP lookup"), so a user can hand bbtool a bare IP
// instead of a domain and have it find -- then fully scan -- everything
// real that's reachable there, the same real-world recon technique a
// human pentester runs by hand against the same free, keyless data
// sources this package queries.
//
// A SINGLE IP, especially a shared-hosting one, commonly answers for
// MANY completely unrelated organizations' domains -- confirmed live
// (2026-10-11) against a real example IP, whose reverse-IP lookup
// returned over 20 distinct apex domains belonging to entirely
// different, unrelated real companies on the same cPanel reseller
// server. Discover only ever REPORTS what it finds -- deciding which
// discovered domains are actually authorized to scan is the caller's
// job (see scan.go's own IP-target handling), the same authorization
// boundary that already applies to every domain a user hands bbtool
// directly.
//
// Two independent passive sources are queried concurrently (one
// source failing or being rate-limited never blocks the other), and
// every resulting hostname is reduced to its REGISTRABLE apex domain
// (via golang.org/x/net/publicsuffix, which correctly handles multi-
// label public suffixes like ".co.uk" -- a plain "last two labels"
// split would wrongly treat "co.uk" itself as the apex for every
// ".co.uk" hostname found). Every candidate apex domain is then
// independently VERIFIED to actually, currently resolve back to the
// same IP before being reported -- reverse-IP data sources are known
// to include stale/historical mappings (a domain that moved hosts
// since the data was last crawled), and reporting one of those as
// "found on this IP" when it no longer is would be exactly the kind
// of false positive this project's own "no false positives by design"
// rule exists to prevent.
package reverseip

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Result is one verified apex domain found on the queried IP.
type Result struct {
	// Domain is the registrable apex domain (e.g. "example.com", or
	// "example.co.uk" for a multi-label public suffix).
	Domain string
	// Sources lists which of this package's own data source(s)
	// reported this domain -- purely informational (surfaced in scan
	// logs/findings so a human reviewing results can see WHY a given
	// domain was included), never used to gate verification itself.
	Sources []string
}

// candidateSource and secondCandidateSource are package-level
// indirections, exactly mirroring subdomain.go's own
// subfinderSource/crtshSource pattern -- so a test can substitute a
// fake source (no real network call needed) to exercise Discover's own
// concurrency/merge/verification logic in isolation. Production code
// never reassigns these.
var (
	hackerTargetSource = queryHackerTarget
	shodanSource       = queryShodanInternetDB
)

// verifyResolvesTo is a package-level indirection over the real DNS
// lookup Discover uses to confirm a candidate domain still resolves to
// the queried IP -- substitutable by tests for the same reason the two
// sources above are.
var verifyResolvesTo = dnsResolvesTo

// Discover queries every available source for ip concurrently, reduces
// every hostname found to its registrable apex domain, and returns
// only the domains independently confirmed (via a live DNS lookup) to
// still resolve to ip -- sorted, deduplicated, each with the source(s)
// that reported it. onAttempt, if non-nil, narrates progress the same
// way every other discovery phase in this project does. Never returns
// an error: a source failing or being unavailable is reported via
// onAttempt and simply contributes nothing, exactly like
// subdomain.Discover's own per-source resilience -- only when NEITHER
// source found anything at all does the returned slice come back
// empty.
func Discover(ctx context.Context, ip string, onAttempt func(string)) []Result {
	if net.ParseIP(ip) == nil {
		if onAttempt != nil {
			onAttempt("reverseip: " + ip + " is not a valid IP address, skipping")
		}
		return nil
	}

	type hit struct {
		host   string
		source string
	}
	var (
		mu      sync.Mutex
		hits    []hit
		seenPTR string
	)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		hosts, err := hackerTargetSource(ctx, ip)
		if err != nil {
			if onAttempt != nil {
				onAttempt("reverseip: hackertarget.com: " + err.Error())
			}
			return
		}
		mu.Lock()
		for _, h := range hosts {
			hits = append(hits, hit{host: h, source: "hackertarget.com"})
		}
		mu.Unlock()
		if onAttempt != nil {
			onAttempt("reverseip: hackertarget.com: found " + strconv.Itoa(len(hosts)) + " hostname(s) on " + ip)
		}
	}()
	go func() {
		defer wg.Done()
		hosts, err := shodanSource(ctx, ip)
		if err != nil {
			if onAttempt != nil {
				onAttempt("reverseip: shodan InternetDB: " + err.Error())
			}
			return
		}
		mu.Lock()
		for _, h := range hosts {
			hits = append(hits, hit{host: h, source: "shodan InternetDB"})
		}
		mu.Unlock()
		if onAttempt != nil {
			onAttempt("reverseip: shodan InternetDB: found " + strconv.Itoa(len(hosts)) + " hostname(s) on " + ip)
		}
	}()
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}

	// Reverse DNS (PTR): the one source that needs no external API at
	// all, and the only one that can work for a dedicated (non-shared)
	// IP with no reverse-IP-lookup provider coverage yet. Kept separate
	// from the two above (not run concurrently with them) since it's a
	// single, near-instant local-resolver call -- not worth the extra
	// goroutine bookkeeping.
	if names, err := net.DefaultResolver.LookupAddr(ctx, ip); err == nil {
		for _, n := range names {
			n = strings.TrimSuffix(strings.ToLower(n), ".")
			if n != "" {
				seenPTR = n
				mu.Lock()
				hits = append(hits, hit{host: n, source: "reverse DNS (PTR)"})
				mu.Unlock()
			}
		}
	}
	if onAttempt != nil && seenPTR != "" {
		onAttempt("reverseip: reverse DNS (PTR): " + ip + " -> " + seenPTR)
	}

	// Reduce every raw hostname to its registrable apex domain, merging
	// sources for the same apex together.
	apex := map[string]map[string]bool{} // domain -> set of sources
	for _, h := range hits {
		d, err := publicsuffix.EffectiveTLDPlusOne(h.host)
		if err != nil {
			continue // h.host IS itself a public suffix, or otherwise not a real registrable domain -- never a real target
		}
		if apex[d] == nil {
			apex[d] = map[string]bool{}
		}
		apex[d][h.source] = true
	}

	if len(apex) == 0 {
		return nil
	}

	candidates := make([]string, 0, len(apex))
	for d := range apex {
		candidates = append(candidates, d)
	}
	sort.Strings(candidates)

	if onAttempt != nil {
		onAttempt("reverseip: " + strconv.Itoa(len(candidates)) + " candidate apex domain(s) found across all sources, verifying each still resolves to " + ip + " before reporting")
	}

	// Verify each candidate concurrently -- a live DNS lookup per
	// domain, independent of the discovery sources above, is the only
	// way to rule out a stale/historical reverse-IP record (see this
	// package's own doc comment).
	var (
		verifyWG sync.WaitGroup
		resMu    sync.Mutex
		out      []Result
	)
	sem := make(chan struct{}, 10)
	for _, d := range candidates {
		d := d
		verifyWG.Add(1)
		go func() {
			defer verifyWG.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			ok := verifyResolvesTo(ctx, d, ip)
			if onAttempt != nil {
				if ok {
					onAttempt("reverseip: " + d + " confirmed -- currently resolves to " + ip)
				} else {
					onAttempt("reverseip: " + d + " does NOT currently resolve to " + ip + " -- discarding as stale reverse-IP data")
				}
			}
			if !ok {
				return
			}
			srcSet := apex[d]
			srcs := make([]string, 0, len(srcSet))
			for s := range srcSet {
				srcs = append(srcs, s)
			}
			sort.Strings(srcs)
			resMu.Lock()
			out = append(out, Result{Domain: d, Sources: srcs})
			resMu.Unlock()
		}()
	}
	verifyWG.Wait()

	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}

// dnsResolvesTo reports whether domain currently has an A/AAAA record
// equal to ip -- the live verification step every candidate apex
// domain must pass before Discover reports it.
func dnsResolvesTo(ctx context.Context, domain, ip string) bool {
	qCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(qCtx, domain)
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if a == ip {
			return true
		}
	}
	return false
}

