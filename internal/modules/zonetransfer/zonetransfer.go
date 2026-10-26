// Package zonetransfer checks whether a domain's own authoritative
// nameservers will hand over a full DNS zone transfer (AXFR) to an
// arbitrary, unauthenticated requester -- a classic, decades-old
// misconfiguration that, when present, leaks the ENTIRE DNS zone in
// one query: every subdomain and internal-only hostname the
// nameserver knows about, including ones never registered anywhere
// public and therefore invisible to passive subdomain enumeration
// (subfinder) or any brute-force wordlist. AXFR exists so a zone's
// SECONDARY nameservers can replicate it from the primary -- it was
// never meant to answer a request from anyone else, and any modern
// DNS server ships configured to refuse it by default, so a server
// that actually answers is a real, unambiguous misconfiguration, not
// a guess.
package zonetransfer

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const SeverityHigh = "high"

// Finding is a single confirmed zone-transfer exposure.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	// Exploited is always true: a successful AXFR IS the exposure --
	// there's no separate "confirm" step the way an SSRF/XXE finding
	// might need an OOB callback. The zone transfer either succeeded
	// (records came back) or it didn't.
	Exploited  bool
	RawRequest string
}

// nsLookupFunc and axfrFunc are factored out (mirroring emailsec's own
// txtLookupFunc split) so Check's decision logic -- which nameservers
// to try, what counts as a finding -- is unit-testable against fake
// nameserver lists and fake transfer results, without needing a real
// DNS server or real network access in tests.
type nsLookupFunc func(ctx context.Context, domain string) ([]string, error)
type axfrFunc func(ctx context.Context, nsHost, zone string) (recordCount int, err error)

func systemNSLookup(ctx context.Context, domain string) ([]string, error) {
	records, err := net.DefaultResolver.LookupNS(ctx, domain)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(records))
	for _, r := range records {
		out = append(out, strings.TrimSuffix(r.Host, "."))
	}
	return out, nil
}

// realAXFR attempts one real zone transfer against nsHost:53 for zone,
// returning how many DNS records came back. DialTimeout/ReadTimeout
// bound every individual network step (miekg/dns defaults to 2s each
// if unset; set explicitly here to be self-documenting) so a
// nameserver that never responds fails fast rather than hanging --
// the deadline loop below is an additional pure safety valve against
// the opposite case, a transfer that DOES succeed but for a
// pathologically huge zone, so this can't turn into an unbounded
// download; it only caps how much of a genuinely leaking zone gets
// counted; the finding fires as soon as any records come back.
func realAXFR(ctx context.Context, nsHost, zone string) (int, error) {
	m := new(dns.Msg)
	m.SetAxfr(dns.Fqdn(zone))

	t := &dns.Transfer{DialTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second}
	env, err := t.In(m, net.JoinHostPort(nsHost, "53"))
	if err != nil {
		return 0, err
	}

	deadline := time.Now().Add(20 * time.Second)
	count := 0
	for e := range env {
		if e.Error != nil {
			return count, e.Error
		}
		count += len(e.RR)
		if ctx.Err() != nil {
			return count, ctx.Err()
		}
		if time.Now().After(deadline) {
			break
		}
	}
	return count, nil
}

// Check queries rootDomain's own NS records and attempts a real AXFR
// against each distinct nameserver returned. Never returns an error
// itself (mirrors emailsec.Check/probe.Probe's own philosophy) -- a
// lookup or transfer failure just means no finding, not an abort.
func Check(ctx context.Context, rootDomain string) []Finding {
	return check(ctx, rootDomain, systemNSLookup, realAXFR)
}

func check(ctx context.Context, rootDomain string, lookupNS nsLookupFunc, axfr axfrFunc) []Finding {
	nameservers, err := lookupNS(ctx, rootDomain)
	if err != nil || len(nameservers) == 0 {
		return nil
	}

	var out []Finding
	seen := map[string]bool{}
	for _, host := range nameservers {
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		if ctx.Err() != nil {
			return out
		}

		records, err := axfr(ctx, host, rootDomain)
		if err != nil || records == 0 {
			continue
		}
		out = append(out, Finding{
			Title:    "DNS zone transfer (AXFR) allowed on " + host,
			Severity: SeverityHigh, Exploited: true,
			Description: fmt.Sprintf("Nameserver %s answered an unauthenticated AXFR zone-transfer request for %s "+
				"with %d real DNS record(s) -- not refused, not rate-limited. AXFR exists so a zone's own SECONDARY "+
				"nameservers can replicate it from the primary; it was never meant to answer an arbitrary requester, "+
				"and every modern DNS server ships configured to refuse it by default. A full transfer hands over "+
				"the ENTIRE zone in one query: every subdomain and internal-only hostname this nameserver knows "+
				"about, including ones never registered anywhere public and therefore invisible to passive "+
				"subdomain enumeration or any brute-force wordlist.",
				host, rootDomain, records),
			Evidence: fmt.Sprintf("dig axfr %s @%s returned %d record(s)", rootDomain, host, records),
			URL:      rootDomain,
		})
	}
	return out
}
