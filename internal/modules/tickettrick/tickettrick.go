// Package tickettrick detects a necessary precondition for the
// "Ticket Trick" account-takeover technique publicly disclosed by Inti
// De Ceukelaire in 2017 and awarded PortSwigger's "Top 10 web hacking
// technique" that year -- see HackerOne report #999765 (Acronis) for a
// real-world instance of it.
//
// The technique: many companies run their customer-support helpdesk on
// a third-party platform (Zendesk, Freshdesk, ...) under a subdomain
// derived from their own name (e.g. acme.zendesk.com), and configure
// it to accept anonymous ticket creation. An attacker registers on an
// unrelated third-party service (Slack, GitHub, Trello, ...) using an
// email address at that helpdesk subdomain. The service's confirmation
// email lands in the company's shared ticket queue, where a support
// agent (or the helpdesk's own link-preview bot) opens it -- and
// whatever clicks the confirmation link completes an account takeover
// of a workspace gated only by "any @company-looking address can
// join".
//
// This package only checks the passive, non-intrusive half of that
// chain: whether such a helpdesk subdomain is actually live and
// provisioned for this company. It never creates a ticket, signs up
// for a third-party service, or sends any email -- that would mean
// actively testing services this scan was never authorized against,
// and depends on human/bot behaviour bbtool has no way to observe.
// Every finding is informational and never marked Exploited; a human
// tester still has to confirm anonymous ticket creation is actually
// enabled before treating this as a real vulnerability. See
// knowledge.go's "tickettrick" entry for the full, written-out manual
// PoC a tester would follow to complete the chain.
package tickettrick

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"bbtool/internal/httpcheck"
	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
)

// Finding is a single detected helpdesk-exposure precondition.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	// Exploited is always false: this package only confirms the
	// helpdesk is live, never that ticket creation is actually open or
	// that the chain through a third-party service actually works.
	Exploited  bool
	RawRequest string
}

type provider struct {
	name string
	host string // "%s." + host is the candidate subdomain
	path string // path fetched on that subdomain
	// closedMarkers are substrings (matched case-insensitively) that
	// only appear on this provider's own generic "no help center
	// configured for this subdomain" placeholder -- which several
	// providers serve with a normal 200 OK, not a 404. Confirmed live
	// against a random nonexistent Zendesk slug, which returned
	// "Help Centre closed | Zendesk India" at HTTP 200: status code
	// alone is not a reliable signal, so any match here overrides an
	// otherwise-provisioned-looking status.
	closedMarkers []string
}

// providers is deliberately short: only platforms whose "this slug
// isn't provisioned" response was verified live against a real
// nonexistent slug, using bbtool's own HTTP client (not curl -- these
// two gave different answers for the same URL during development,
// apparently depending on which edge/routing path was hit). Add more
// here only after the same live verification.
var providers = []provider{
	{name: "Zendesk", host: "zendesk.com", path: "/hc/en-us", closedMarkers: []string{"help centre closed", "help center closed"}},
	// Freshdesk needs no closedMarkers: live-verified 2026-09-08 against
	// 4 different nonexistent slugs (random-alphanumeric and
	// realistic-company-name-shaped) -- every one either failed DNS
	// resolution outright or returned a genuine HTTP 404, never a 200
	// with a "no help center configured" placeholder the way Zendesk
	// does. looksProvisioned's own status-code gate (only 200/301/302/
	// 303 count as provisioned-looking) already rejects both of those
	// outcomes on its own, so an empty list here is a verified-correct
	// fact about this provider, not an unverified gap.
	{name: "Freshdesk", host: "freshdesk.com", path: ""},
}

// looksProvisioned reports whether status/body indicate a real, live
// helpdesk instance: a provisioned-looking status (200, or a redirect
// to e.g. the company's own custom-domain help center) whose body
// doesn't match the provider's known "not actually provisioned"
// placeholder page.
func looksProvisioned(status int, body string, p provider) bool {
	switch status {
	case http.StatusOK, http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther:
	default:
		return false
	}
	lower := strings.ToLower(body)
	for _, marker := range p.closedMarkers {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	return true
}

// slugCandidates derives the company-name slug(s) a helpdesk would
// plausibly be registered under from the scan's root domain: the
// domain's first label, and the same with hyphens stripped (many
// orgs register SaaS slugs without punctuation their domain name
// carries).
func slugCandidates(rootDomain string) []string {
	rootDomain = strings.ToLower(strings.TrimSpace(rootDomain))
	rootDomain = strings.TrimPrefix(rootDomain, "www.")
	labels := strings.Split(rootDomain, ".")
	if len(labels) == 0 || labels[0] == "" {
		return nil
	}
	base := labels[0]

	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add(base)
	add(strings.ReplaceAll(base, "-", ""))
	return out
}

func newHTTPClient(ctx context.Context) *http.Client {
	transport := &http.Transport{}
	httpproxy.Apply(ctx, transport)
	return &http.Client{Timeout: 15 * time.Second, Transport: ratelimit.WrapTransport(ctx, transport)}
}

// Scan checks whether rootDomain's company name is registered on a
// known third-party helpdesk platform, reachable and live. It issues
// at most len(slugCandidates)*len(providers) GET requests (4 by
// default) -- one per candidate subdomain -- and returns one
// informational Finding per live match.
func Scan(ctx context.Context, rootDomain string) []Finding {
	client := newHTTPClient(ctx)
	var findings []Finding

	for _, slug := range slugCandidates(rootDomain) {
		for _, p := range providers {
			candidate := fmt.Sprintf("https://%s.%s%s", slug, p.host, p.path)
			status, length, body, rawReq := httpcheck.FetchPath(ctx, client, candidate)
			if status == 0 || !looksProvisioned(status, body, p) {
				continue
			}
			findings = append(findings, Finding{
				Title:    fmt.Sprintf("Support helpdesk exposed via %s subdomain (\"Ticket Trick\" precondition)", p.name),
				Severity: "info",
				Description: fmt.Sprintf(
					"A live, provisioned %s helpdesk instance was found at a subdomain matching this organization's name "+
						"(%s). This is the necessary infrastructure precondition for the \"Ticket Trick\" technique "+
						"(Inti De Ceukelaire, 2017; PortSwigger's #1 web hacking technique of 2017; see HackerOne report "+
						"#999765 for a real-world instance against Acronis): if this helpdesk also accepts anonymous "+
						"ticket creation, an attacker can register on an unrelated third-party service (Slack, GitHub, "+
						"Trello, etc.) using an email address at this subdomain, and the resulting confirmation email -- "+
						"delivered into this organization's shared ticket queue -- may be opened or auto-previewed by a "+
						"support agent or bot, completing an account takeover of a workspace gated only by \"any address "+
						"that looks like it belongs to this company can join\".\n\nbbtool only confirmed the subdomain is "+
						"live -- it did not attempt to create a ticket, sign up for any third-party service, or send any "+
						"email. Whether this is actually exploitable depends on whether anonymous ticket creation is "+
						"enabled on this instance, which requires manual verification (see Proof of Concept below).",
					p.name, candidate),
				Evidence:   fmt.Sprintf("GET %s -> HTTP %d (%d byte response)", candidate, status, length),
				URL:        candidate,
				RawRequest: rawReq,
			})
		}
	}
	return findings
}
