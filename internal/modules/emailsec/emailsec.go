// Package emailsec checks a domain's own email-authentication DNS
// records (SPF, DMARC) for the missing/weak configurations that let an
// attacker send phishing email that appears to come from the target's
// own domain -- generalized from HackerOne report #120 ("Missing SPF
// for hackerone.com"), not a reproduction of that one report: any
// domain missing or misconfiguring these records has the identical
// real-world exposure, regardless of what originally disclosed it.
//
// Deliberately does NOT check DKIM. DKIM's TXT record lives at an
// arbitrary, operator-chosen selector name (e.g. "google._domainkey.
// <domain>", "selector1._domainkey.<domain>", ...) with no fixed,
// guessable convention -- unlike SPF (always at the domain's own apex)
// and DMARC (always at "_dmarc.<domain>"), there is no reliable,
// low-false-positive way to check for DKIM's presence via a handful of
// black-box DNS queries. Guessing at a short list of common selector
// names would produce a stream of "not found" non-findings for any
// domain using an uncommon one, indistinguishable from a domain that
// truly has no DKIM at all -- exactly the kind of unreliable heuristic
// this project avoids shipping.
package emailsec

import (
	"context"
	"net"
	"strings"
)

const (
	SeverityHigh   = "high"
	SeverityMedium = "medium"
	SeverityLow    = "low"
)

// Finding is a single email-authentication DNS misconfiguration.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	// Exploited is always false: these are DNS-configuration facts, not
	// an executed spoofing attempt (which would mean actually sending
	// phishing-shaped email through a real mail system this project has
	// no authorization to touch).
	Exploited  bool
	RawRequest string
}

// txtLookupFunc abstracts a single TXT-record DNS query -- factored out
// so classify (the actual decision logic) is testable with fake record
// sets, without needing a real or fake DNS server, mirroring
// probe.go's resolveWithFallback/lookupFunc split.
type txtLookupFunc func(ctx context.Context, name string) ([]string, error)

func systemTXTLookup(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}

// Check queries rootDomain's own SPF record and its "_dmarc." DMARC
// record, and classifies what it finds. Never returns an error itself
// (mirrors probe.Probe's own philosophy) -- a lookup failure (e.g. no
// TXT record at all, which is exactly what "missing SPF/DMARC" looks
// like on the wire) is itself meaningful input to classify, not a
// reason to abort.
func Check(ctx context.Context, rootDomain string) []Finding {
	return check(ctx, rootDomain, systemTXTLookup)
}

func check(ctx context.Context, rootDomain string, lookup txtLookupFunc) []Finding {
	spfRecords, _ := lookup(ctx, rootDomain)
	dmarcRecords, _ := lookup(ctx, "_dmarc."+rootDomain)
	return classify(rootDomain, spfRecords, dmarcRecords)
}

// classify is the pure decision logic behind Check, split out so tests
// can feed in already-fetched TXT record sets directly instead of
// depending on real DNS.
func classify(rootDomain string, spfRecords, dmarcRecords []string) []Finding {
	var out []Finding

	if allSPF := findAllRecords(spfRecords, "v=spf1"); len(allSPF) > 1 {
		out = append(out, Finding{
			Title:    "Multiple SPF records found for " + rootDomain,
			Severity: SeverityMedium,
			Description: "This domain has more than one TXT record starting with \"v=spf1\". RFC 7208 explicitly makes " +
				"more than one matching SPF record a PermError -- a receiving mail server MUST then treat the domain's " +
				"SPF check as failed/neutral, regardless of what either individual record says, the same practical " +
				"outcome as having no working SPF protection at all. This commonly happens when multiple mail providers " +
				"are each added as \"the\" SPF record instead of being merged into one.",
			Evidence: strings.Join(allSPF, " | "),
			URL:      rootDomain,
		})
	}

	spf, hasSPF := findRecord(spfRecords, "v=spf1")
	switch {
	case !hasSPF:
		out = append(out, Finding{
			Title:    "Missing SPF record for " + rootDomain,
			Severity: SeverityMedium,
			Description: "This domain has no SPF (Sender Policy Framework) TXT record. SPF tells receiving mail " +
				"servers which servers are authorized to send email on the domain's behalf -- without one, nothing " +
				"stops an attacker from sending phishing email that appears to come from this domain, and most " +
				"receiving mail servers have no authoritative signal to reject or flag it.",
			Evidence: "No TXT record starting with \"v=spf1\" was found for " + rootDomain + ".",
			URL:      rootDomain,
		})
	case strings.Contains(strings.ToLower(spf), "+all"):
		out = append(out, Finding{
			Title:    "Overly permissive SPF record for " + rootDomain,
			Severity: SeverityHigh,
			Description: "This domain's SPF record explicitly ends in \"+all\", which tells receiving mail servers " +
				"that ANY server is authorized to send email as this domain -- the exact opposite of what SPF exists " +
				"to prevent, and a stronger, more clearly exploitable misconfiguration than simply having no SPF " +
				"record at all.",
			Evidence: "SPF record: " + spf,
			URL:      rootDomain,
		})
	case !hasAllMechanism(spf):
		out = append(out, Finding{
			Title:    "SPF record has no explicit \"all\" mechanism for " + rootDomain,
			Severity: SeverityLow,
			Description: "This domain's SPF record doesn't end with an explicit \"all\" mechanism (\"-all\" hard " +
				"fail or \"~all\" soft fail). Without one, how a receiving mail server treats a message from an " +
				"unlisted sender is entirely up to that server's own default, rather than this domain's own explicit " +
				"policy.",
			Evidence: "SPF record: " + spf,
			URL:      rootDomain,
		})
	}

	dmarc, hasDMARC := findRecord(dmarcRecords, "v=dmarc1")
	switch {
	case !hasDMARC:
		out = append(out, Finding{
			Title:    "Missing DMARC record for " + rootDomain,
			Severity: SeverityMedium,
			Description: "This domain has no DMARC TXT record at _dmarc." + rootDomain + ". Without DMARC, most " +
				"receiving mail servers don't actually ACT on an SPF or DKIM failure (reject/quarantine it) -- so " +
				"email-spoofing protection is incomplete even when SPF exists, since there's no enforced policy " +
				"tying the two together.",
			Evidence: "No TXT record starting with \"v=DMARC1\" was found for _dmarc." + rootDomain + ".",
			URL:      rootDomain,
		})
	case dmarcPolicy(dmarc) == "none":
		out = append(out, Finding{
			Title:    "DMARC policy is monitor-only (p=none) for " + rootDomain,
			Severity: SeverityLow,
			Description: "This domain has a DMARC record, but its policy is \"p=none\" -- monitor-only. Receiving " +
				"mail servers are told to take NO enforcement action (no reject, no quarantine) even when a message " +
				"fails SPF/DKIM alignment, so spoofed email is still delivered exactly as if DMARC weren't configured " +
				"at all; only reporting is enabled.",
			Evidence: "DMARC record: " + dmarc,
			URL:      rootDomain,
		})
	}

	return out
}

// findRecord returns the first record (case-insensitively) starting
// with prefix, joining any records DNS split across multiple quoted
// TXT strings back into one (Go's LookupTXT already concatenates each
// TXT record's own segments into one string per record, so this is
// just a prefix match over the returned slice).
func findRecord(records []string, prefix string) (string, bool) {
	for _, r := range records {
		if len(r) >= len(prefix) && strings.EqualFold(r[:len(prefix)], prefix) {
			return r, true
		}
	}
	return "", false
}

// findAllRecords returns every record (case-insensitively) starting
// with prefix, unlike findRecord, which stops at the first match. This
// exists to detect the RFC 7208 PermError case: a domain publishing
// MORE THAN ONE matching SPF record, which a real receiving mail server
// must treat as a failed/neutral SPF check regardless of what either
// individual record says -- a case findRecord's own first-match-wins
// return can never surface on its own.
func findAllRecords(records []string, prefix string) []string {
	var out []string
	for _, r := range records {
		if len(r) >= len(prefix) && strings.EqualFold(r[:len(prefix)], prefix) {
			out = append(out, r)
		}
	}
	return out
}

// hasAllMechanism reports whether an SPF record ends with a real "all"
// mechanism (any of -all/~all/?all/+all) as its own directive, not
// merely containing the substring "all" somewhere unrelated (e.g. an
// "include:" domain name that happens to contain it).
func hasAllMechanism(spf string) bool {
	fields := strings.Fields(spf)
	for _, f := range fields {
		lf := strings.ToLower(f)
		if lf == "-all" || lf == "~all" || lf == "?all" || lf == "+all" || lf == "all" {
			return true
		}
	}
	return false
}

// dmarcPolicy extracts the value of DMARC's own "p=" tag (case-
// insensitive, tolerant of surrounding whitespace around the ";"
// separators real-world records commonly have).
func dmarcPolicy(dmarc string) string {
	for _, tag := range strings.Split(dmarc, ";") {
		tag = strings.TrimSpace(tag)
		if len(tag) > 2 && strings.EqualFold(tag[:2], "p=") {
			return strings.ToLower(strings.TrimSpace(tag[2:]))
		}
	}
	return ""
}
