// Package probe does native DNS resolution and HTTP liveness probing
// for candidate hosts, without depending on external tools like dnsx/httpx.
package probe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"bbtool/internal/httpcheck"
	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

// Result describes what was learned about a single host.
type Result struct {
	Host          string
	IPs           []string
	Live          bool
	Scheme        string
	FinalURL      string
	RedirectChain []string
	StatusCode    int
	Title         string
	Server        string
	Headers       map[string]string
	// CSPHeaders holds EVERY "Content-Security-Policy" occurrence on the
	// response, in order -- Headers itself only ever keeps the FIRST
	// (resp.Header.Get's own behavior), which silently discards a real,
	// independently-enforced second policy (e.g. an origin app's own CSP
	// plus a CDN/WAF-injected one) a real browser still applies. Purely
	// additive: every other consumer of Headers is unaffected.
	CSPHeaders []string
	Cookies    []string
	TLSVersion string
	// PeerCertificates and CipherSuite come off the SAME TLS handshake
	// this probe request already made -- populated only as a side
	// effect of a request bbtool was already sending, never a separate
	// connection of their own. See tlscheck.Analyze, which turns these
	// into findings (expired/self-signed cert, non-forward-secret
	// cipher) purely from already-fetched data with zero added network
	// cost -- the exact "unused data from an already-made connection"
	// pattern this project's own performance work found and fixed
	// elsewhere today.
	PeerCertificates []*x509.Certificate
	CipherSuite      uint16
	WordPress        bool
	Error            string
	// RawRequest is the raw HTTP/1.1 request that produced this
	// result -- the base recon request every downstream check derived
	// purely from Result's own fields (header/cookie analysis,
	// cvematch's CVE correlation) has no separate request of its own
	// to point at, so they all reuse this one: it's genuinely the
	// exact request whose response revealed whatever they flagged.
	RawRequest string
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// wordPressRe matches body content that reliably indicates WordPress:
// asset paths WordPress itself generates on nearly every page
// (wp-content/wp-includes), or the generator meta tag it emits by
// default. Far more reliable than a cookie or page-title guess, since
// most WP sites never set a distinctive cookie for an anonymous visitor.
var wordPressRe = regexp.MustCompile(`(?i)wp-content/|wp-includes/|<meta[^>]+name=["']generator["'][^>]+content=["']WordPress`)

// burpErrorPageRe matches Burp Suite's own synthetic "couldn't reach
// the real upstream server" error page -- served with an ordinary 200
// status and a normal-looking Content-Type, with nothing in the HTTP
// envelope itself distinguishing it from the real target's own
// content. Found live (2026-09-09): a TLS handshake failure between
// Burp's proxy and the REAL upstream server (intermittently -- the
// exact same host had worked moments earlier in the same scan)
// produced this exact page instead of a request-level error bbtool's
// HTTP client would see and correctly treat as unreachable -- silently
// poisoning Title/tech-detection/every downstream signal with Burp's
// OWN branding while still reporting Live:true/Status:200 as if it
// were the genuine response.
var burpErrorPageRe = regexp.MustCompile(`(?is)<title>\s*Burp Suite\s*</title>.*?<h1>\s*Error\s*</h1>`)

// wafChallengePageRe matches known WAF/CDN interstitial CHALLENGE pages
// (Cloudflare's JS/managed-challenge screen, Imperva/Incapsula's bot
// page, PerimeterX/HUMAN's captcha wall, DataDome's captcha wall) by
// their own distinctive title/markup signatures -- the same failure
// mode burpErrorPageRe exists for above, just sourced from the edge/CDN
// layer in front of the real target rather than bbtool's own proxy: an
// ordinary 200/403 status with a normal-looking body, nothing in the
// HTTP envelope itself distinguishing it from the real target's own
// content, silently poisoning Title/Server/WordPress with the
// challenge page's own content while still reporting Live:true. Kept
// to structural markers (a distinctive <title>, a CSS class/JS
// variable/incident-ID string unique to that vendor's challenge
// markup) rather than a loose brand-name keyword like "cloudflare",
// which a real page genuinely ABOUT Cloudflare could legitimately
// contain without being a challenge page at all.
// Akamai/Sucuri markers added 2026-10-23 (a project self-audit fork
// review): both vendors' own challenge-page signatures already existed
// elsewhere in this codebase (wpplugincve/catalog.go's wafBlockSignatures
// -- "sucuri website firewall", "sucuri cloudproxy", "akamai reference #")
// but were never cross-populated here, even though probe.Probe/
// ProbeAuthority is the single shared gate nearly every other module
// depends on for "is this host actually live" -- a target behind Akamai
// Bot Manager or Sucuri's firewall could have its challenge page
// misread as a genuine response by every caller of this package.
var wafChallengePageRe = regexp.MustCompile(`(?is)<title>\s*(just a moment\.{3}|attention required! \| cloudflare)\s*</title>|cf-browser-verification|cf_chl_opt|checking your browser before accessing|id=["']challenge-running["']|incapsula incident id|_incapsula_resource|px-captcha|perimeterx|captcha-delivery\.com|datadome|sucuri website firewall|sucuri cloudproxy|akamai reference #`)

// looksLikeChallengePage reports whether body is a synthetic WAF/CDN
// challenge or block page rather than the real target's own content --
// wafChallengePageRe's own vendor-specific structural markers, plus
// httpcheck.LooksLikeBlockPage's generic denial-page phrasing (already
// the one shared, false-positive-audited "is this a block page" check
// every other path-existence prober in this codebase reuses; reused
// here rather than duplicated) for a challenge wall that phrases itself
// in those same generic terms without matching a specific vendor's
// known markup.
func looksLikeChallengePage(body []byte) bool {
	return wafChallengePageRe.Match(body) || httpcheck.LooksLikeBlockPage(string(body))
}

// sameSite reports whether finalURL's host is host itself (allowing a
// www. prefix either way) -- i.e. whether the response actually came
// from the host being probed, not somewhere a redirect sent it.
//
// This matters specifically for the WordPress signal below: a host
// that just 301/302s elsewhere (a mail.* subdomain pointed at a
// shared-hosting webmail panel that, misconfigured or not, redirects
// unmatched vhosts to the company's main marketing site; a bare
// apex->www redirect; a retired subdomain forwarded to the current
// site) isn't itself running whatever the redirect TARGET runs.
// Found live: mail.staging.example.com and mail.example.com both
// redirect to the company's real (WordPress-powered) sites, and
// without this check both got tagged WordPress themselves purely
// because the body wordPressRe matched against belonged to the
// redirect target, not the probed host -- queuing wpscan against two
// hosts that were never running WordPress, burning its per-scan host
// budget on duplicates of the same real target instead.
func sameSite(host, finalURL string) bool {
	u, err := url.Parse(finalURL)
	if err != nil || u.Hostname() == "" {
		return true // can't tell either way -- don't suppress a real signal over a parse failure
	}
	a := strings.TrimPrefix(strings.ToLower(host), "www.")
	b := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	return a == b
}

// interestingHeaders are the response headers worth persisting for
// downstream tech fingerprinting and header-security analysis.
var interestingHeaders = []string{
	"Server", "X-Powered-By", "Via", "X-Aspnet-Version", "X-Generator",
	"Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options",
	"X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
	"Access-Control-Allow-Origin", "Set-Cookie",
}

// NewClient returns an http.Client configured for recon-style probing
// (short timeout, bounded redirects, TLS verification relaxed so we can
// still report on hosts with broken/self-signed certs).
func NewClient(ctx context.Context) *http.Client {
	return newClient(ctx)
}

func newClient(ctx context.Context) *http.Client {
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, // recon: report state, don't refuse to look
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   4,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	httpproxy.Apply(ctx, transport)
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
		// Wrapped with the scan-wide rate limiter (no-op unless the scan
		// set one via scope MaxRPS). Every clone that reuses this
		// Transport (patientClientFor, etc.) inherits the same global cap.
		Transport: ratelimit.WrapTransport(ctx, transport),
	}
}

// fallbackDNSServers are queried, in order, only if the system's own
// default resolver fails every retry -- found live (2026-09-09): a
// misconfigured/rate-limited local or corporate DNS resolver returned a
// hard NXDOMAIN (or timed out) for several real, live subdomains of a
// scan target, confirmed directly against the exact same hostnames
// (`assets.instacart.com`, `bigeye.instacart.com`, ...) which resolved
// and responded normally the moment the identical request went through
// a working HTTP proxy instead. This isn't just a missed DNS record --
// Probe returning Live:false for a host silently skips EVERY downstream
// check for it (tech detection, and every vulnerability module this
// project has), so a single flaky resolver can quietly gut a whole
// scan's real coverage without any error ever surfacing.
var fallbackDNSServers = []string{"1.1.1.1:53", "8.8.8.8:53"}

const (
	dnsRetryAttempts = 2 // additional attempts against the system resolver before falling back
	dnsRetryDelay    = 300 * time.Millisecond
)

// lookupFunc abstracts a single resolver attempt -- factored out so the
// retry/fallback SEQUENCING logic (resolveWithFallback) is testable
// with fake lookups, without needing a real or fake DNS server.
type lookupFunc func(ctx context.Context, host string) ([]string, error)

// resolverFor returns a net.Resolver that queries server directly
// (server == "" for the system's own default resolver/nameservers).
func resolverFor(server string) *net.Resolver {
	if server == "" {
		return &net.Resolver{}
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, network, server)
		},
	}
}

// resolveWithFallback retries sysLookup up to retries additional times
// (pausing retryDelay between attempts) before trying each of
// fallbackLookups in turn, returning the FIRST successful result.
// Only returns an error if every attempt across every resolver failed.
func resolveWithFallback(ctx context.Context, host string, sysLookup lookupFunc, fallbackLookups []lookupFunc, retries int, retryDelay time.Duration) ([]string, error) {
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		ips, err := sysLookup(ctx, host)
		if err == nil {
			return ips, nil
		}
		lastErr = err
		if attempt < retries {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(retryDelay):
			}
		}
	}
	for _, fb := range fallbackLookups {
		ips, err := fb(ctx, host)
		if err == nil {
			return ips, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// Resolve returns the A/AAAA IPs for host: the system's own default
// resolver first (retried dnsRetryAttempts times -- a transient failure
// under many concurrent lookups hitting the same local/corporate
// resolver is common), then each of fallbackDNSServers in turn if that
// still fails entirely.
func Resolve(ctx context.Context, host string) ([]string, error) {
	sysLookup := func(ctx context.Context, host string) ([]string, error) {
		return resolverFor("").LookupHost(ctx, host)
	}
	fallbacks := make([]lookupFunc, len(fallbackDNSServers))
	for i, server := range fallbackDNSServers {
		server := server
		fallbacks[i] = func(ctx context.Context, host string) ([]string, error) {
			return resolverFor(server).LookupHost(ctx, host)
		}
	}
	return resolveWithFallback(ctx, host, sysLookup, fallbacks, dnsRetryAttempts, dnsRetryDelay)
}

// Probe resolves host and attempts an HTTPS then HTTP request, returning
// a populated Result. It never returns an error itself; failures are
// reported via Result.Error/Result.Live so batch callers can keep going.
func Probe(ctx context.Context, client *http.Client, host string) Result {
	return ProbeAuthority(ctx, client, host, "")
}

// ProbeAuthority is Probe, but dials authority (a "host:port" pair, e.g.
// from a URL that pins a non-standard port bbtool has no other way to
// carry for a host -- see scope.Scope's SinglePageURL/
// CrawlFromSinglePageURL) instead of host itself, while still using the
// bare host for DNS resolution, Result.Host (every caller keys its own
// per-host maps off this, unchanged), and the sameSite/WordPress-signal
// comparison below (both of which parse a hostname back OUT of a URL,
// which never carries the dialed port). An empty authority behaves
// exactly like Probe (dial host itself), so every existing caller is
// unaffected.
func ProbeAuthority(ctx context.Context, client *http.Client, host string, authority string) Result {
	res := Result{Host: host, Headers: map[string]string{}}
	if authority == "" {
		authority = host
	}

	ips, err := Resolve(ctx, host)
	if err != nil {
		if !httpproxy.Configured(ctx) {
			// No proxy to fall back on -- bbtool's own HTTP client must
			// resolve the host itself to connect at all, so a DNS
			// failure here really does mean unreachable.
			res.Error = fmt.Sprintf("dns: %v", err)
			return res
		}
		// A configured HTTP proxy resolves the target host ITSELF -- the
		// client only ever needs the proxy's own address (already
		// resolved), then sends the target hostname as plain text
		// (CONNECT host:443 for HTTPS). Found live (2026-09-09): several
		// genuinely reachable subdomains of a real scan target returned
		// a hard NXDOMAIN from EVERY resolver this process could reach
		// directly -- its own configured local/corporate resolver, AND
		// public 1.1.1.1/8.8.8.8 queried directly -- yet resolved and
		// responded normally the instant the identical request was
		// proxied through Burp, which evidently has a working resolution
		// path this process doesn't (most likely a VPN-only internal DNS
		// zone). Continuing to attempt the fetch (Result.IPs just stays
		// empty, which is only ever used for display, never to build the
		// request) rather than aborting on a DNS failure that may only
		// be true from THIS process's own vantage point is the only way
		// to actually reach those hosts through the same path Burp
		// already proved works.
	} else {
		res.IPs = ips
	}

	if client == nil {
		client = newClient(ctx)
	}

	for _, scheme := range []string{"https", "http"} {
		url := scheme + "://" + authority + "/"

		// Retried up to maxChallengePageRetries times, but ONLY when the
		// specific failure shape is a challenge/Burp-error page -- a
		// genuinely transient-looking response, not a real "nothing is
		// there" signal (DNS/connection failures below still fail fast,
		// retrying those instantly resolves nothing). Found live
		// (2026-10-19, the real Intigriti "Halloween Store" challenge):
		// this exact target's own backend produces a one-off garbled/
		// error-shaped response under concurrent load (the same
		// connection-reuse desync already confirmed elsewhere this
		// session) -- a SINGLE unlucky probe attempt here was enough to
		// misreport the entire host as not live and skip the whole scan,
		// even though the target was (and remained) genuinely reachable
		// the whole time. One retry is cheap insurance against exactly
		// that single-sample fragility.
		for attempt := 0; attempt <= maxChallengePageRetries; attempt++ {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			if err != nil {
				break
			}
			req.Header.Set("User-Agent", "bbtool/0.1 (authorized-scan)")

			var redirects []string
			reqClient := *client
			reqClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
				redirects = append(redirects, req.URL.String())
				if len(via) >= 5 {
					return http.ErrUseLastResponse
				}
				return nil
			}

			resp, err := reqClient.Do(req)
			if err != nil {
				res.Error = fmt.Sprintf("%s: %v", scheme, err)
				break
			}
			transientFailure := false
			func() {
				defer resp.Body.Close()
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))

				if burpErrorPageRe.Match(body) {
					// Not the real target's response -- see burpErrorPageRe's
					// doc comment. Leave res.Live/Title/tech untouched so the
					// outer loop's "if res.Live { return res }" check below
					// falls through to try the next scheme instead of
					// returning this poisoned result as if it were genuine.
					res.Error = fmt.Sprintf("%s: Burp's own proxy error page was returned instead of the real site (likely a transient upstream TLS handshake failure)", scheme)
					transientFailure = true
					return
				}

				if looksLikeChallengePage(body) {
					// Same reasoning as the Burp-error-page branch above --
					// this isn't the real target's response, so leave
					// res.Live/Title/tech untouched and let the outer loop
					// fall through to the next scheme instead of returning a
					// WAF/CDN challenge page's own content as if it were
					// genuine.
					res.Error = fmt.Sprintf("%s: a WAF/CDN challenge or block page was returned instead of the real site", scheme)
					transientFailure = true
					return
				}

				res.Live = true
				res.Scheme = scheme
				res.FinalURL = resp.Request.URL.String()
				res.RedirectChain = redirects
				res.StatusCode = resp.StatusCode
				res.Server = resp.Header.Get("Server")
				res.WordPress = wordPressRe.Match(body) && sameSite(host, res.FinalURL)
				res.Error = ""
				res.RawRequest = rawreq.Capture(req)

				if m := titleRe.FindSubmatch(body); m != nil {
					res.Title = strings.TrimSpace(strings.Join(strings.Fields(string(m[1])), " "))
				}

				for _, h := range interestingHeaders {
					if v := resp.Header.Get(h); v != "" {
						res.Headers[h] = v
					}
				}
				res.CSPHeaders = resp.Header.Values("Content-Security-Policy")
				res.Cookies = resp.Header["Set-Cookie"]

				if resp.TLS != nil {
					res.TLSVersion = tlsVersionName(resp.TLS.Version)
					res.PeerCertificates = resp.TLS.PeerCertificates
					res.CipherSuite = resp.TLS.CipherSuite
				}
			}()

			if res.Live {
				return res
			}
			if !transientFailure {
				// A real failure (DNS/connection error, or a genuine non-
				// transient response) -- retrying instantly resolves
				// nothing, move on to the next scheme right away.
				break
			}
			// transientFailure: loop back for another attempt at this
			// SAME scheme (bounded by maxChallengePageRetries) before
			// giving up on it.
		}
	}

	return res
}

// maxChallengePageRetries bounds how many extra attempts a single
// scheme gets when the first one looked like a transient challenge/
// Burp-error page rather than the real site -- see its own call site's
// doc comment for the live incident this exists to guard against.
const maxChallengePageRetries = 1

// wildcardProbeCount is how many random, near-certainly-nonexistent
// subdomains DetectWildcardDNS checks -- 3 is enough to be confident a
// shared response isn't a one-off coincidence (a single random probe
// could theoretically collide with a real, unrelated subdomain that
// happens to serve similarly-shaped content) while staying cheap.
const wildcardProbeCount = 3

// wildcardProbeResult is a random subdomain's DNS+HTTP outcome for
// DetectWildcardDNS's own use -- deliberately separate from Result
// since this needs the full response body to hash for a real
// content-equality check, which Result doesn't retain.
type wildcardProbeResult struct {
	host       string
	live       bool
	statusCode int
	bodyLen    int
	bodyHash   uint64
	// body is the full (size-limited) response body -- needed only by
	// the templated-catch-all check below, which has to actually strip
	// each probe's own random hostname out of its body and compare what
	// remains; bodyHash alone can't do that since a same-length,
	// same-hash comparison only ever detects a BYTE-IDENTICAL body.
	body string
}

func fetchWildcardProbe(ctx context.Context, client *http.Client, host string) wildcardProbeResult {
	res := wildcardProbeResult{host: host}
	if _, err := Resolve(ctx, host); err != nil {
		return res // correctly failed to resolve -- not a wildcard
	}
	if client == nil {
		client = newClient(ctx)
	}
	for _, scheme := range []string{"https", "http"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+host+"/", nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "bbtool/0.1 (authorized-scan)")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
		res.live = true
		res.statusCode = resp.StatusCode
		res.bodyLen = len(body)
		res.body = string(body)
		h := fnv.New64a()
		h.Write(body)
		res.bodyHash = h.Sum64()
		return res
	}
	return res
}

// DetectWildcardDNS reports whether rootDomain appears to have wildcard
// DNS (or a catch-all vhost) -- i.e. ANY subdomain guess, real or not,
// resolves and serves a live, near-identical response. Left undetected,
// this silently inflates subdomain.Discover's counts and every
// downstream per-subdomain check with hosts that were never real,
// distinct applications, just the same catch-all answering for
// anything. Detection: probe wildcardProbeCount deliberately random,
// near-certainly-nonexistent subdomains; if ALL of them resolve, are
// live, AND their response bodies are BYTE-IDENTICAL (same status +
// length + content hash), that's wildcard DNS -- three independent
// random guesses coincidentally resolving to the exact same distinct
// real content is not a realistic scenario. evidence is a human-
// readable summary for the scan log/UI when isWildcard is true; empty
// otherwise.
func DetectWildcardDNS(ctx context.Context, client *http.Client, rootDomain string) (isWildcard bool, evidence string) {
	var results []wildcardProbeResult
	for i := 0; i < wildcardProbeCount; i++ {
		if ctx.Err() != nil {
			return false, ""
		}
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		probeHost := "bbtool-wildcard-check-" + hex.EncodeToString(b) + "." + rootDomain
		res := fetchWildcardProbe(ctx, client, probeHost)
		if !res.live {
			return false, "" // at least one random guess correctly failed to resolve/respond -- no wildcard
		}
		results = append(results, res)
	}

	return decideWildcard(rootDomain, results)
}

// decideWildcard is DetectWildcardDNS's pure decision logic, split out
// so it's unit-testable without needing real DNS/HTTP (fetching the
// probes is thin, untestable-in-isolation glue -- same division this
// package already draws between Probe and sameSite).
func decideWildcard(rootDomain string, results []wildcardProbeResult) (isWildcard bool, evidence string) {
	if len(results) == 0 {
		return false, ""
	}
	for _, r := range results {
		if !r.live {
			return false, ""
		}
	}

	first := results[0]
	exactMatch := true
	for _, r := range results[1:] {
		if r.statusCode != first.statusCode || r.bodyLen != first.bodyLen || r.bodyHash != first.bodyHash {
			exactMatch = false
			break
		}
	}
	if exactMatch {
		return true, fmt.Sprintf(
			"%d random, never-registered subdomains of %s (e.g. %s) ALL resolved and returned a byte-identical HTTP %d response (%d bytes) -- "+
				"this domain has wildcard DNS or a catch-all vhost, so subdomain enumeration results for it should be treated with suspicion: "+
				"a discovered subdomain being 'live' does not by itself mean it's a real, distinct application.",
			len(results), rootDomain, first.host, first.statusCode, first.bodyLen)
	}

	// Additive fallback: a common real-world catch-all is a shared-
	// hosting "domain parked"/"coming soon" page that templates the
	// REQUESTED HOSTNAME into its own title/body -- e.g. "<title>{host}
	// is coming soon</title>". That produces a genuinely DIFFERENT body
	// per probe (each probe used a different random hostname), so the
	// exact-match check above never catches it, even though it's the
	// exact same catch-all vhost. Detected by stripping each probe's own
	// hostname substrings out of its own body and comparing what's left.
	if isTemplatedWildcard(rootDomain, results) {
		return true, fmt.Sprintf(
			"%d random, never-registered subdomains of %s (e.g. %s) all resolved and returned HTTP %d, and their response bodies became "+
				"IDENTICAL once each probe's own randomly-generated hostname was stripped back out -- a shared-hosting 'domain parked'/"+
				"'coming soon' catch-all page that templates the REQUESTED HOSTNAME into its own content. Same conclusion as a byte-identical "+
				"match: this domain has wildcard DNS or a catch-all vhost, so subdomain enumeration results for it should be treated with "+
				"suspicion.",
			len(results), rootDomain, first.host, first.statusCode)
	}

	return false, ""
}

// hostTemplateVariants returns the substrings of host a catch-all
// template could plausibly have echoed back verbatim: the full probed
// hostname, and (since a page more often templates just the subdomain
// label than the whole FQDN) that hostname with its rootDomain suffix
// stripped off.
func hostTemplateVariants(host, rootDomain string) []string {
	variants := []string{host}
	if label := strings.TrimSuffix(host, "."+rootDomain); label != host && label != "" {
		variants = append(variants, label)
	}
	return variants
}

// stripHostTemplate removes every occurrence of host's own template
// variants from body, leaving only the parts of the page that don't
// depend on which random hostname was requested.
func stripHostTemplate(body, host, rootDomain string) string {
	out := body
	for _, v := range hostTemplateVariants(host, rootDomain) {
		out = strings.ReplaceAll(out, v, "")
	}
	return out
}

// isTemplatedWildcard reports whether results share the same status
// code and, once each result's own hostname is stripped out of its own
// body, the same resulting content -- real similarity on the parts of
// the page that don't vary per request, not just a coincidental same
// length. Requires every result to have a non-empty captured body (a
// caller that didn't populate wildcardProbeResult.body, e.g. an older
// test fixture built before this field existed, gets a safe "no match"
// rather than a false match from comparing two empty strings) and a
// non-empty result after stripping (an all-hostname, no-other-content
// body would otherwise trivially "match" after stripping everything
// away, which isn't real evidence of a shared template).
func isTemplatedWildcard(rootDomain string, results []wildcardProbeResult) bool {
	first := results[0]
	for _, r := range results {
		if r.body == "" || r.statusCode != first.statusCode {
			return false
		}
	}
	normalizedFirst := strings.TrimSpace(stripHostTemplate(first.body, first.host, rootDomain))
	if normalizedFirst == "" {
		return false
	}
	for _, r := range results[1:] {
		if strings.TrimSpace(stripHostTemplate(r.body, r.host, rootDomain)) != normalizedFirst {
			return false
		}
	}
	return true
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "unknown"
	}
}
