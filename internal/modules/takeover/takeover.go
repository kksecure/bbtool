// Package takeover checks a subdomain for the classic "dangling CNAME"
// subdomain-takeover pattern: the subdomain's own DNS CNAME record
// points at a third-party hosting/PaaS/CDN service (GitHub Pages,
// Heroku, AWS S3, Shopify, ...), but the specific app/bucket/site slot
// on that provider was deleted or never claimed -- meaning anyone who
// registers that same name on the provider's side takes control of
// whatever this subdomain serves, entirely outside the target's own
// infrastructure. A near-universally in-scope, easy-to-confirm, and
// well-documented bug bounty category (see EdOverflow's
// "can-i-take-over-xyz" list, and every major bounty program's own
// "subdomain takeover" write-ups).
//
// Confirmation requires BOTH signals to agree, the same discipline
// every real subdomain-takeover tool (subjack, nuclei's own
// can-i-take-over-xyz templates) uses -- CNAME-suffix matching alone is
// not proof: the overwhelming majority of subdomains CNAMEd to a known
// provider are legitimately claimed and actively serving real content
// there.
//  1. The subdomain's CNAME target matches a known provider's suffix.
//  2. Fetching the subdomain's own URL returns a response matching
//     that SAME provider's own distinctive "unclaimed"/"not found"
//     signal -- body text for most providers, but a specific HTTP
//     status/redirect-header combination for a provider whose real
//     signal isn't body text at all (Ghost(Pro): a 302 to
//     error.ghost.org/offline.ghost.org) -- never a generic 404 a
//     legitimately-claimed site could also plausibly show.
//
// The provider list and every signature are periodically cross-checked
// live against two independently-maintained, authoritative community
// sources -- EdOverflow's can-i-take-over-xyz fingerprint registry and
// ProjectDiscovery's nuclei-templates takeovers/ directory -- rather
// than trusted from memory (a live cross-check on 2026-09-21 found and
// fixed several real drifts: two providers, Squarespace and Fastly,
// turned out to have NO real, currently-corroborated takeover
// mechanism at all per either source and were removed entirely; see
// each remaining fingerprint's own doc comments for specific fixes).
// A provider both sources still list as ambiguous/not-uniformly-
// reliable ("Edge case" in the registry -- GitHub Pages, Heroku,
// Shopify, Tumblr, Netlify) is kept (nuclei itself still ships several
// of these) but reported at SeverityMedium with an explicit caveat,
// not the SeverityHigh a "Vulnerable"-status provider (AWS S3,
// WordPress.com, Ghost, Pantheon, Surge.sh) gets.
//
// Deliberately NOT attempted: actually registering/claiming the
// resource to prove exploitability. That's a real, effectful action on
// a third-party service this project has no authorization to take
// automatically -- a match here is reported as a strong candidate but
// never Exploited:true, and the finding says so explicitly.
package takeover

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const SeverityHigh = "high"
const SeverityMedium = "medium"

// Finding is one observation from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// fingerprint is one takeover-prone provider: a CNAME target this
// service is reached through, and the distinctive page text it serves
// for an unclaimed/deleted slot. Deliberately a curated, high-
// confidence subset (not the full ~60-entry community list) -- every
// signature here is the provider's own specific wording for "nothing
// is configured here", not a generic phrase ("404", "not found" alone)
// that a legitimately-claimed site could also plausibly show on some
// unrelated page and false-positive against.
type fingerprint struct {
	service       string
	cnameSuffixes []string
	// bodySignatures is checked (OR-matched, case-insensitive) against
	// the response body -- the primary confirmation mechanism for most
	// providers. Mutually exclusive with headerSignatures in practice
	// (a fingerprint sets one or the other): Ghost's real signal is a
	// header, not body text (see headerSignatures's own doc comment).
	bodySignatures []string
	// headerSignatures, when set, is checked (OR-matched, case-
	// insensitive) against the response's Location header instead of
	// the body. Confirmed against ProjectDiscovery's own currently-
	// maintained nuclei ghost-takeover.yaml template (fetched and
	// cross-checked live, 2026-09-21): Ghost(Pro)'s real, current
	// unclaimed-domain signal is a redirect to error.ghost.org/
	// offline.ghost.org, not any body text -- bbtool previously
	// checked an invented, unverified body phrase here that matched
	// neither this nuclei template nor the EdOverflow can-i-take-
	// over-xyz registry, and so would essentially never confirm a
	// real Ghost takeover.
	headerSignatures []string
	// requireStatus, when non-zero, is an exact HTTP status code that
	// must match before bodySignatures/headerSignatures are even
	// checked -- mirrors an extra confirmation condition present in
	// that provider's own real, currently-maintained nuclei takeover
	// template (Surge.sh requires 404; Ghost requires 302). Confirming
	// this ALONGSIDE the text signal is what those templates do; text
	// alone is looser than the real, community-vetted check.
	requireStatus int
	// excludeCNAMEContains, when set, is a list of substrings that --
	// found anywhere in the resolved CNAME -- make this fingerprint
	// never match even on an otherwise-perfect suffix+body match.
	// Mirrors a real, documented false-positive exclusion present in
	// that provider's own maintained nuclei template (Pantheon's own
	// "gods are wise" error text is also coincidentally served by some
	// apigee.io-fronted hosts that are NOT Pantheon-takeover-
	// vulnerable at all).
	excludeCNAMEContains []string
	// edgeCase marks a provider the community's own can-i-take-over-
	// xyz registry (github.com/EdOverflow/can-i-take-over-xyz,
	// cross-checked live 2026-09-21) explicitly lists as "Edge case"
	// rather than flatly "Vulnerable" -- meaning a text match alone is
	// known to be ambiguous/not-reliably-exploitable (e.g. GitHub
	// Pages has required verifying custom-domain ownership in repo
	// settings since 2018, closing most but not all real instances;
	// Shopify shows the identical message for a merely suspended/
	// billing-frozen store, not just a genuinely unclaimed domain).
	// Reported at SeverityMedium instead of SeverityHigh, with
	// edgeCaseNote appended to the finding's description, rather than
	// removed outright -- these are still real, worth-reporting
	// candidates (nuclei itself still ships github-takeover.yaml), just
	// lower-confidence ones than a provider with a "Vulnerable"-status
	// signature.
	edgeCase     bool
	edgeCaseNote string
	// confirmViaDNSFailure marks a provider whose OWN real takeover
	// signal (per the EdOverflow can-i-take-over-xyz registry,
	// cross-checked 2026-10-23) is NXDOMAIN on the CNAME TARGET itself,
	// not any HTTP response body/header text -- Azure App Service is the
	// one entry needing this. checkWithCNAME's own HTTP fetch of host
	// (which CNAMEs to the dead target) fails with a DNS "no such host"
	// error in this exact case; that failure IS the confirmation, not a
	// reason to give up. Deliberately narrow: only a genuine DNS-not-
	// found error confirms this (checked via *net.DNSError.IsNotFound),
	// never a generic timeout/connection-refused/TLS error, which could
	// just as easily be an unrelated transient network problem.
	confirmViaDNSFailure bool
}

// fingerprints is deliberately smaller than an earlier version of this
// package: Squarespace and Fastly were removed entirely after live
// cross-referencing (2026-09-21) against both the EdOverflow can-i-
// take-over-xyz registry and ProjectDiscovery's own maintained nuclei-
// templates repo found NEITHER source treats either as a real,
// currently-exploitable dangling-CNAME takeover vector at all
// (Squarespace: registry status "Not vulnerable", empty fingerprint,
// no nuclei template; Fastly: registry status "Not vulnerable", no
// nuclei template -- Fastly requires account-level domain validation
// to configure a service for a hostname, unlike simple app-name
// squatting on the providers below). Keeping either would be a pure
// false-positive risk with no corroborated true-positive value: even a
// textually-accurate signature match doesn't mean anything if the
// underlying re-claim mechanism the finding describes doesn't actually
// exist for that provider.
var fingerprints = []fingerprint{
	{
		service:        "GitHub Pages",
		cnameSuffixes:  []string{"github.io", "github.map.fastly.net"},
		bodySignatures: []string{"there isn't a github pages site here"},
		edgeCase:       true,
		edgeCaseNote:   "GitHub Pages has required verifying custom-domain ownership in the repository's own settings since 2018, which closes most (but not provably all) real-world instances of this exact page text -- treat this as a weaker signal than a provider without that mitigation.",
	},
	{
		service:        "Heroku",
		cnameSuffixes:  []string{"herokuapp.com", "herokussl.com"},
		bodySignatures: []string{"no such app"},
		edgeCase:       true,
		edgeCaseNote:   "Community reports on this exact signature have found it inconsistently reproducible as a real, re-claimable takeover over time -- Heroku's own app-slug availability behavior for a deleted app is not as uniformly predictable as e.g. an S3 bucket name.",
	},
	{
		service:        "AWS S3",
		cnameSuffixes:  []string{"s3.amazonaws.com", "s3-website"},
		bodySignatures: []string{"the specified bucket does not exist", "nosuchbucket"},
	},
	{
		service:        "Shopify",
		cnameSuffixes:  []string{"myshopify.com"},
		bodySignatures: []string{"sorry, this shop is currently unavailable"},
		edgeCase:       true,
		edgeCaseNote:   "Shopify shows this exact same message for a store that is merely suspended or frozen for billing/policy reasons, not only for a genuinely unclaimed/never-connected domain -- confirm the shop name is actually available to register on Shopify before treating this as a real takeover.",
	},
	{
		service:        "Tumblr",
		cnameSuffixes:  []string{"tumblr.com"},
		bodySignatures: []string{"whatever you were looking for doesn't currently exist at this address"},
		edgeCase:       true,
		edgeCaseNote:   "This is also Tumblr's own generic 404 wording; while fetched here against the domain's OWN root (where a live, claimed blog would normally show its homepage, not a 404), it is not as uniformly reliable a takeover signal as a provider whose unclaimed page is textually distinct from any normal in-app 404.",
	},
	{
		service:        "Surge.sh",
		cnameSuffixes:  []string{"surge.sh"},
		bodySignatures: []string{"project not found"},
		requireStatus:  http.StatusNotFound,
	},
	{
		service:        "Netlify",
		cnameSuffixes:  []string{"netlify.app", "netlify.com"},
		bodySignatures: []string{"not found - request id"},
		edgeCase:       true,
		edgeCaseNote:   "Netlify's own error page for an unmapped custom domain is fairly generic; this signature is community-flagged as an edge case, not a uniformly reliable confirmation.",
	},
	{
		service:              "Pantheon",
		cnameSuffixes:        []string{"pantheonsite.io"},
		bodySignatures:       []string{"the gods are wise"},
		excludeCNAMEContains: []string{"apigee.io"},
	},
	{
		service:        "WordPress.com",
		cnameSuffixes:  []string{"wordpress.com"},
		bodySignatures: []string{"do you want to register"},
	},
	{
		service:          "Ghost (Pro)",
		cnameSuffixes:    []string{"ghost.io"},
		headerSignatures: []string{"error.ghost.org", "offline.ghost.org"},
		requireStatus:    http.StatusFound,
	},
	// The following were added 2026-10-23 (a project self-audit fork
	// review), each cross-checked live against the EdOverflow can-i-
	// take-over-xyz registry before being added -- several providers the
	// fork ALSO suggested (AWS CloudFront, Fly.io, UserVoice, Unbounce,
	// StatusPage) were deliberately left OUT after that same check: the
	// registry currently lists every one of them "Not vulnerable" (most
	// explicitly noting the vendor added domain-ownership verification
	// specifically to close this exact class of takeover), the same
	// "don't add an entry with no real corroborated exploit" discipline
	// this file's own Squarespace/Fastly removal (2026-09-21) already
	// established.
	{
		service:              "Microsoft Azure (App Service)",
		cnameSuffixes:        []string{"azurewebsites.net"},
		confirmViaDNSFailure: true,
	},
	{
		service:        "Bitbucket",
		cnameSuffixes:  []string{"bitbucket.io"},
		bodySignatures: []string{"repository not found"},
	},
	{
		service:        "Vercel",
		cnameSuffixes:  []string{"vercel.app"},
		bodySignatures: []string{"deployment_not_found"},
		edgeCase:       true,
		edgeCaseNote:   "The EdOverflow can-i-take-over-xyz registry lists Vercel as an \"Edge case\", not flatly vulnerable -- treat this as a weaker signal than a provider with a clean \"Vulnerable\" status.",
	},
	{
		service:        "Help Scout",
		cnameSuffixes:  []string{"helpscoutdocs.com"},
		bodySignatures: []string{"no settings were found for this company:"},
	},
	{
		service:        "Campaign Monitor",
		cnameSuffixes:  []string{"createsend.com"},
		bodySignatures: []string{"trying to access your account?"},
		edgeCase:       true,
		edgeCaseNote:   "The EdOverflow can-i-take-over-xyz registry lists Campaign Monitor as vulnerable, but its own community CI verification for this exact signature is currently failing -- treat this as a weaker, not-recently-reconfirmed signal.",
	},
}

func newClient(ctx context.Context) *http.Client {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(ctx, transport)
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: ratelimit.WrapTransport(ctx, transport),
		// Never auto-follow a redirect: every real, currently-
		// maintained nuclei takeover template for these providers
		// confirms against the FIRST response, never one reached after
		// following a redirect -- and Ghost's own real signal (see
		// fingerprint.headerSignatures's doc comment) is the 302/
		// Location header itself, which auto-following would consume
		// and hide before this package ever got to inspect it.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// hasSuffixDomain reports whether host equals suffix or ends with
// suffix on a real DNS-label boundary ("."+suffix) -- a plain
// strings.HasSuffix(host, "github.io") would also (wrongly) match a
// hypothetical "evilgithub.io", so every comparison in this package
// goes through this instead.
func hasSuffixDomain(host, suffix string) bool {
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

// Check resolves host's CNAME chain and, if it matches a known
// takeover-prone provider, fetches scheme://host/ and looks for that
// same provider's own "unclaimed" page text. onAttempt, if non-nil, is
// called once a CNAME match makes this worth an actual HTTP fetch (a
// plain CNAME lookup with no match is never logged -- it's the normal
// case for the vast majority of hosts and would just be noise).
func Check(ctx context.Context, host, scheme string, onAttempt func(string)) *Finding {
	cname, err := net.DefaultResolver.LookupCNAME(ctx, host)
	if err != nil {
		reportDNSFailure(ctx, host, err, onAttempt)
		return nil // no CNAME (an A/AAAA-only host, or the lookup itself failed) -- nothing to check
	}
	return checkWithCNAME(ctx, host, strings.ToLower(strings.TrimSuffix(cname, ".")), scheme, onAttempt)
}

// reportDNSFailure calls onAttempt with an explanatory message when a
// CNAME lookup for host failed with err while a proxy is configured for
// ctx. Split out from Check purely so this specific decision is unit-
// testable (via a synthetic err) without needing a real DNS failure --
// the same reasoning checkWithCNAME is split out from Check for.
//
// probe.Probe hit this exact failure mode (see its own
// fallbackDNSServers/Probe doc comments): a host only resolvable
// through the configured proxy's own DNS path (e.g. a VPN-only internal
// zone) looks like NXDOMAIN to this process's own resolvers. probe.Probe
// can still recover by sending the plain hostname to the proxy and
// letting IT resolve (an HTTP CONNECT/forward proxy resolves the target
// itself) -- but a CNAME lookup is a raw DNS-protocol query, not an HTTP
// request, and neither the HTTP CONNECT nor SOCKS proxying this
// package's client uses gives a way to ask the proxy "what is this
// host's CNAME record" and get an answer back. There's no equivalent
// fetch to fall back to here, so the most faithful port of probe.go's
// fix achievable is making the loss non-silent instead of returning nil
// with no trace at all -- a user can then understand why takeover
// coverage is missing for this specific host, rather than it just
// silently never being checked.
func reportDNSFailure(ctx context.Context, host string, err error, onAttempt func(string)) {
	if !httpproxy.Configured(ctx) || onAttempt == nil {
		return
	}
	onAttempt(fmt.Sprintf("takeover: skipping %s -- CNAME lookup failed (%v) while a proxy is configured; "+
		"this host may only be resolvable through the proxy's own DNS path, which this package cannot use for "+
		"a raw DNS CNAME query, so takeover coverage for it is incomplete", host, err))
}

// matchFingerprint returns the first fingerprints entry whose
// cnameSuffixes matches cname, or nil. Split out from checkWithCNAME
// purely so the CNAME-matching decision is independently unit-testable
// without needing a real DNS lookup or HTTP fetch.
func matchFingerprint(cname string) *fingerprint {
	for i, fp := range fingerprints {
		for _, suf := range fp.cnameSuffixes {
			if hasSuffixDomain(cname, suf) {
				return &fingerprints[i]
			}
		}
	}
	return nil
}

// checkWithCNAME is Check's own logic with the DNS lookup already done
// (cname is what host's CNAME record already resolved to) -- split out
// so a real HTTP fetch (via httptest.Server) can be unit-tested without
// needing a real, resolvable-to-a-takeover-prone-provider DNS record,
// which isn't practical to set up in a test environment.
func checkWithCNAME(ctx context.Context, host, cname, scheme string, onAttempt func(string)) *Finding {
	if cname == "" || cname == strings.ToLower(host) {
		return nil // CNAME resolved right back to itself (or is empty) -- not a real delegation
	}

	fp := matchFingerprint(cname)
	if fp == nil {
		return nil
	}
	for _, excl := range fp.excludeCNAMEContains {
		excl = strings.ToLower(excl)
		// Checked against BOTH the subdomain being tested and its
		// resolved CNAME target: the real nuclei template this mirrors
		// (pantheon-takeover.yaml) excludes on its own "host" DSL
		// variable, whose exact binding (the scanned hostname vs. a
		// resolved value) isn't fully certain from the template text
		// alone -- checking both sides is strictly safer (never
		// narrows a real exclusion) and costs nothing, since a false
		// positive avoided this way was never going to be a true
		// positive either.
		if strings.Contains(strings.ToLower(host), excl) || strings.Contains(cname, excl) {
			return nil // known false-positive pattern for this exact provider -- see excludeCNAMEContains's doc comment
		}
	}

	if onAttempt != nil {
		onAttempt(fmt.Sprintf("possible %s subdomain takeover: %s CNAMEs to %s -- checking for %s's own unclaimed-page signature", fp.service, host, cname, fp.service))
	}

	severity, note := SeverityHigh, ""
	if fp.edgeCase {
		severity = SeverityMedium
		note = " Note: " + fp.edgeCaseNote
	}

	targetURL := scheme + "://" + host + "/"
	client := newClient(ctx)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil
	}
	rawReq := rawreq.Capture(req)
	resp, err := client.Do(req)
	if err != nil {
		// Azure App Service's own real takeover signal (per the
		// EdOverflow registry) is NXDOMAIN on the CNAME target itself,
		// not any HTTP response -- confirmed here ONLY for a fingerprint
		// that opted into this (confirmViaDNSFailure), and ONLY for a
		// genuine DNS-not-found error, never a generic timeout/
		// connection-refused/TLS error that could just as easily be an
		// unrelated transient network problem.
		var dnsErr *net.DNSError
		if fp.confirmViaDNSFailure && errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return &Finding{
				Title:    "Possible subdomain takeover: " + host + " (" + fp.service + ")",
				Severity: severity, Exploited: false,
				Description: fmt.Sprintf("%s's DNS CNAME record points to %s (a %s address), and that target itself does "+
					"NOT resolve (NXDOMAIN) -- the specific signal %s's own takeover vector depends on. This suggests "+
					"whatever %s app this subdomain used to point to was deleted -- an attacker who registers the same "+
					"app name on %s could potentially claim it and serve their own content from %s, under this site's "+
					"own domain. This is NOT independently exploited: actually registering the app to prove it is a "+
					"real, effectful action on someone else's platform this tool never takes automatically.%s",
					host, cname, fp.service, fp.service, fp.service, fp.service, host, note),
				Evidence: fmt.Sprintf("CNAME: %s -> %s | DNS lookup of the CNAME target: %v", host, cname, err),
				URL:      targetURL, RawRequest: rawReq,
			}
		}
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	resp.Body.Close()

	if fp.requireStatus != 0 && resp.StatusCode != fp.requireStatus {
		return nil
	}

	buildFinding := func(matchDesc, evidence string) *Finding {
		return &Finding{
			Title:    "Possible subdomain takeover: " + host + " (" + fp.service + ")",
			Severity: severity, Exploited: false,
			Description: fmt.Sprintf("%s's DNS CNAME record points to %s (a %s address), and fetching %s %s. This suggests "+
				"whatever %s resource this subdomain used to point to (a repository, app, bucket, or site) was deleted or "+
				"never created -- an attacker who registers the same name on %s could potentially claim it and serve their "+
				"own content from %s, under this site's own domain. This is NOT independently exploited: actually "+
				"registering the third-party resource to prove it is a real, effectful action on someone else's platform "+
				"this tool never takes automatically. Verify manually (e.g. by checking whether the exact slug/app-name is "+
				"available to register on %s) before treating this as confirmed.%s",
				host, cname, fp.service, targetURL, matchDesc, fp.service, fp.service, host, fp.service, note),
			Evidence: evidence,
			URL:      targetURL, RawRequest: rawReq,
		}
	}

	if len(fp.headerSignatures) > 0 {
		location := strings.ToLower(resp.Header.Get("Location"))
		for _, sig := range fp.headerSignatures {
			if !strings.Contains(location, strings.ToLower(sig)) {
				continue
			}
			return buildFinding(
				fmt.Sprintf("returned a %d redirect to %s's own \"unclaimed\" signature (Location header contains %q)", resp.StatusCode, fp.service, sig),
				fmt.Sprintf("CNAME: %s -> %s | HTTP %d | Location header matched %s signature: %q", host, cname, resp.StatusCode, fp.service, sig))
		}
		return nil
	}

	lowerBody := strings.ToLower(string(body))
	for _, sig := range fp.bodySignatures {
		if !strings.Contains(lowerBody, strings.ToLower(sig)) {
			continue
		}
		return buildFinding(
			fmt.Sprintf("returned a page matching %s's own \"unclaimed\"/\"not found\" signature (found the text %q)", fp.service, sig),
			fmt.Sprintf("CNAME: %s -> %s | matched %s signature: %q", host, cname, fp.service, sig))
	}
	return nil
}
