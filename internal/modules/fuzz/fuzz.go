// Package fuzz performs a tech-aware content-discovery fuzz against a
// host: a wordlist of common directory/file names, combined with file
// extensions chosen from the host's already-detected technology (PHP
// -> .php, ASP.NET/IIS -> .aspx/.asp, Java/Tomcat/Jetty -> .jsp, etc.)
// so requests aren't wasted trying .aspx candidates against a PHP site
// or vice versa. It also runs a SEPARATE, dedicated pass (FuzzAPI) for
// undocumented API endpoints -- see apiWordlist's own doc comment for
// why this needs its own wordlist and its own labeled findings rather
// than being folded into the generic pass above.
//
// The generic wordlist (seclists_common.txt, embedded below) is
// SecLists' own "Discovery/Web-Content/common.txt" -- the de facto
// standard dirb/gobuster content-discovery list -- merged with this
// project's own hand-picked additions (a handful of entries specific
// to checks bbtool already runs elsewhere, e.g. "graphql", "actuator").
// SecLists is MIT-licensed (Copyright 2018 Daniel Miessler,
// https://github.com/danielmiessler/SecLists); this is a point-in-time
// snapshot, not a live feed.
package fuzz

import (
	"context"
	_ "embed"
	"fmt"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"bbtool/internal/httpcheck"
)

const (
	SeverityInfo   = "info"
	SeverityLow    = "low"
	SeverityMedium = "medium"
	SeverityHigh   = "high"
)

// Finding is a single fuzz hit: a candidate path that genuinely appears
// to exist (passed the soft-404 + shared-signature filters).
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	RawRequest  string
	Exploited   bool
}

//go:embed seclists_common.txt
var rawSeclistsCommon string

//go:embed seclists_api_endpoints.txt
var rawSeclistsAPIEndpoints string

// handPickedWordlist is this project's own additions to SecLists'
// common.txt (see the package doc comment) -- kept as a separate,
// named list (rather than edited directly into the fetched snapshot)
// so refreshing the embedded SecLists file later is a plain
// find-and-replace, not a manual re-merge. mergeWordlists dedupes this
// against the embedded list, so an entry already present in both
// costs nothing extra.
var handPickedWordlist = []string{
	"api-docs", "apidocs", "swagger", "graphql",
	"phpmyadmin", "pma", "adminer",
	"server-info", "server-status", "actuator",
	"portal", "gateway", "rest", "soap", "xmlrpc", "rpc",
}

// splitWordlistFile splits an embedded newline-separated wordlist file
// into its entries, dropping blank lines (a trailing newline in the
// source file would otherwise produce one).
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

// mergeWordlists concatenates lists in order, dropping any entry
// already seen (case-sensitive: SecLists' own lists are consistently
// lowercase, and a case-sensitive check costs nothing extra here).
func mergeWordlists(lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range lists {
		for _, w := range list {
			if !seen[w] {
				seen[w] = true
				out = append(out, w)
			}
		}
	}
	return out
}

// wordlist is the full generic content-discovery candidate list: every
// entry from SecLists' common.txt, plus this project's own hand-picked
// additions, deduped. ~4,700 entries -- see the package doc comment for
// where this data actually comes from.
var wordlist = mergeWordlists(splitWordlistFile(rawSeclistsCommon), handPickedWordlist)

// apiWordlist is SecLists' "Discovery/Web-Content/api/api-endpoints.txt"
// -- unlike wordlist above (generic website directory/file names),
// these are real REST-resource-shaped paths (already including their
// own "api/" prefix: "api/users", "api/auth/login", "api/cart/create",
// ...), curated specifically for finding an application's own API
// surface. This is why API-endpoint discovery needs its own dedicated
// pass (FuzzAPI) rather than just adding a bare "api" entry to the
// generic wordlist above: an undocumented API's actual sub-resources
// follow REST naming conventions that a website-directory wordlist was
// never built to guess at, and this project's own webenum curated-path
// check deliberately excludes even trying a bare "/api" on its own
// (too generic/soft-404-prone with nothing more specific to confirm
// against) -- see webenum/sensitivefiles.go's own comment on that.
var apiWordlist = splitWordlistFile(rawSeclistsAPIEndpoints)

// techExtensions maps a fingerprinted tech tag (see
// webenum.fingerprint's headerSignatures/cookieSignatures) to the file
// extensions worth trying against it. Tags with no entry here (web
// servers/CDNs like nginx, Apache, Cloudflare, Varnish -- infrastructure,
// not a language/framework) contribute nothing; a host is fuzzed with
// extension-less candidates only if none of its tech tags resolve to an
// extension.
var techExtensions = map[string][]string{
	"PHP":                      {".php"},
	"Laravel":                  {".php"},
	"WordPress":                {".php"},
	"ASP.NET":                  {".aspx", ".asp"},
	"Microsoft IIS":            {".aspx", ".asp"},
	"Kestrel (.NET)":           {".aspx"},
	"Java (Servlet container)": {".jsp", ".do"},
	"Apache Tomcat":            {".jsp", ".do"},
	"Jetty":                    {".jsp"},
	"Django":                   {".py"},
	"Werkzeug (Flask)":         {".py"},
	"Gunicorn (Python)":        {".py"},
	"Express (Node.js)":        {".js"},
}

// ExtensionsFor returns the deduplicated set of file extensions to try
// for a host given its fingerprinted tech tags.
func ExtensionsFor(tech []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range tech {
		for _, ext := range techExtensions[t] {
			if !seen[ext] {
				seen[ext] = true
				out = append(out, ext)
			}
		}
	}
	return out
}

// pathSegment makes w safe to embed as one raw URL path segment -- the
// only real-world case this matters for is a small handful of
// SecLists common.txt entries containing a literal space (e.g.
// "Program Files"), which would otherwise produce an invalid request
// URL. Every other character in these wordlists is already a
// plain-ASCII, unreserved path character needing no escaping.
func pathSegment(w string) string {
	return strings.ReplaceAll(w, " ", "%20")
}

// candidates builds the full path list for a host: every wordlist entry
// bare (extension-less, as a directory/route), plus every wordlist
// entry with each of extensions appended.
func candidates(extensions []string) []string {
	out := make([]string, 0, len(wordlist)*(1+len(extensions)))
	for _, w := range wordlist {
		w = pathSegment(w)
		out = append(out, "/"+w)
		for _, ext := range extensions {
			out = append(out, "/"+w+ext)
		}
	}
	return out
}

// apiCandidates builds the API-endpoint candidate list -- unlike
// candidates() above, apiWordlist's own entries are already complete,
// extension-less REST-resource-shaped relative paths (see apiWordlist's
// own doc comment), so no tech-extension combination is needed or
// meaningful here.
func apiCandidates() []string {
	out := make([]string, 0, len(apiWordlist))
	for _, w := range apiWordlist {
		out = append(out, "/"+pathSegment(w))
	}
	return out
}

// CandidateCount returns how many paths Fuzz checks per host for the
// given tech tags, for callers that want to report scope/progress.
func CandidateCount(tech []string) int {
	return len(candidates(ExtensionsFor(tech)))
}

// APICandidateCount returns how many paths FuzzAPI checks per host, for
// callers that want to report scope/progress.
func APICandidateCount() int {
	return len(apiCandidates())
}

// SecretDedup tracks confirmed/possible-secret snippets already
// reported for one HOST across multiple fuzz passes against it. Fuzz
// and FuzzAPI (and a recursive Fuzz call into a discovered
// subdirectory) each run their own wordlist as an independent pass with
// its own "hits" list, so the WITHIN-pass shared-template dedup
// (sharedCounts, below) never sees a hit from a DIFFERENT pass to
// compare against. Found live (2026-10-02, slice.bank.in): the exact
// same embedded secret, served by this host's shared authenticated SPA
// shell on every route, was returned as a "hit" by one wordlist entry
// in the generic pass and a different wordlist entry in the API pass --
// each pass saw only its own single hit, so neither's own dedup ever
// fired, and the same secret was reported as two independent
// Exploited:true findings. Callers share one SecretDedup (created once
// per host) across every Fuzz/FuzzAPI call against that host so the
// second pass to see an already-claimed snippet downgrades instead of
// duplicating. A nil *SecretDedup disables this (every method is a
// no-op), so existing callers that don't have per-host state handy
// aren't forced to.
type SecretDedup struct {
	mu   sync.Mutex
	seen map[string]bool
}

// NewSecretDedup returns a SecretDedup ready to share across every
// Fuzz/FuzzAPI call made against one host.
func NewSecretDedup() *SecretDedup {
	return &SecretDedup{seen: make(map[string]bool)}
}

// claim reports whether snippet was already claimed by an earlier call
// (from this pass or another), claiming it for future calls either way.
func (d *SecretDedup) claim(snippet string) bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.seen[snippet] {
		return true
	}
	d.seen[snippet] = true
	return false
}

// Fuzz probes the tech-appropriate candidate list under baseURL and
// returns a finding for each path that genuinely appears present (via
// the same soft-404 baseline + shared-signature filtering used by the
// curated sensitive-path/certificate checks). onCheck, if non-nil, is
// called before each path is requested, for progress logging. onWildcard,
// if non-nil, is called instead of returning any findings when this
// pass's hit rate looks like a wildcard/catch-all host rather than
// genuine content -- see runFuzz's own doc comment for why suppressing
// (not just flagging) those hits matters here specifically. dedup, if
// non-nil, is shared with any other Fuzz/FuzzAPI call against the same
// host -- see SecretDedup's own doc comment.
func Fuzz(ctx context.Context, client *http.Client, baseURL string, tech []string, onCheck func(path string), onWildcard func(hits, total int), dedup *SecretDedup) []Finding {
	return runFuzz(ctx, client, baseURL, candidates(ExtensionsFor(tech)), "Content-discovery fuzzing", onCheck, onWildcard, dedup)
}

// FuzzAPI probes apiWordlist's REST-resource-shaped candidates under
// baseURL -- see apiWordlist's own doc comment for why this needs a
// separate wordlist and its own labeled findings rather than being
// folded into Fuzz above. Same soft-404/shared-signature confirmation
// discipline; onCheck/onWildcard/dedup behave exactly as in Fuzz.
func FuzzAPI(ctx context.Context, client *http.Client, baseURL string, onCheck func(path string), onWildcard func(hits, total int), dedup *SecretDedup) []Finding {
	return runFuzz(ctx, client, baseURL, apiCandidates(), "API endpoint discovery", onCheck, onWildcard, dedup)
}

// fuzzConcurrency bounds how many candidate requests run at once against
// ONE host. Necessary now that wordlist/apiWordlist are SecLists-scale
// (~4,700 / ~300 entries, not the ~90-entry hand-picked list this
// package originally shipped with): the previous strictly-sequential
// loop, at a fixed 100ms "polite scanner" gap per request, would have
// taken close to 16 minutes for a single PHP-fingerprinted host's
// generic pass alone (~9,500 candidates) -- impractical at any real
// multi-subdomain scale. Each worker still waits its own 100ms between
// its own requests (the actual politeness budget, preserved
// unchanged), so this scales aggregate throughput by the concurrency
// factor rather than removing the per-request pacing altogether.
const fuzzConcurrency = 10

// wildcardMinHits and wildcardHitRatePercent gate runFuzz's wildcard/
// catch-all circuit breaker: a real site's hit rate against a large
// generic wordlist is normally well under this even when it genuinely
// has a handful of discoverable paths, so both a hit COUNT and a hit
// RATE are required before a pass is distrusted -- a small,
// legitimately content-rich site (a dozen or two real hits out of a
// huge wordlist) must never trip this. Found live (2026-09-18,
// gdc-tech.com's calcium/curry subdomains): a shared generic catch-all
// backend returned "present" for a large fraction of an entire
// wordlist, and since scan.go recurses into every hit that looks
// directory-shaped with the FULL wordlist again, this turned into
// 192,612 findings from ONE host before this breaker existed.
const (
	wildcardMinHits        = 20
	wildcardHitRatePercent = 12
	// wildcardAbsoluteHits trips the breaker on hit COUNT alone,
	// regardless of ratio -- found live (2026-09-19, gdc-tech.com's
	// root domain): a host fingerprinted with multiple tech extensions
	// multiplies candidatePaths' own size (each wordlist entry tried
	// bare AND with every extension), which dilutes the hit-RATE
	// denominator enough that a genuine wildcard/SPA-shell host (838
	// hits) stayed under wildcardHitRatePercent and slipped through
	// this breaker entirely, relying only on GroupSimilarCounts'
	// content-similarity dedup downstream to catch it. This is a
	// second, independent line of defense: this many "hits" on one
	// host is already an overwhelming wildcard signal on its own, no
	// matter how large the candidate pool was.
	wildcardAbsoluteHits = 300
)

// runFuzz is Fuzz/FuzzAPI's shared implementation -- label only affects
// the wording of any resulting Finding, so a report reader can tell at
// a glance whether a hit came from generic content-discovery fuzzing or
// dedicated API-endpoint discovery.
func runFuzz(ctx context.Context, client *http.Client, baseURL string, candidatePaths []string, label string, onCheck func(path string), onWildcard func(hits, total int), dedup *SecretDedup) []Finding {
	baseline := httpcheck.FetchBaseline(ctx, client, baseURL)
	// A second, differently-shaped baseline probe -- see
	// FetchShortBaseline's own doc comment for the live case (a
	// catch-all backend whose generic response size tracks the
	// requested path in a way a single long-hex probe never resembles)
	// this exists to catch that the length-similarity check below
	// otherwise misses entirely.
	shortBaseline := httpcheck.FetchShortBaseline(ctx, client, baseURL)
	// extBaselines caches one extra, extension-matched baseline per
	// distinct extension among the tech-appropriate candidates -- same
	// fix as webenum's CheckSensitivePaths/CheckCertificateFiles: some
	// targets serve a completely different generic "not found" page for
	// an extension-shaped path (e.g. every .php/.aspx/.jsp candidate)
	// than for the plain extensionless baseline, which this fuzzer tries
	// far more of than either curated-path check (every wordlist entry
	// times every tech extension). Guarded by mu, same as hits below --
	// fuzzConcurrency workers read/write both concurrently.
	var mu sync.Mutex
	extBaselines := map[string]httpcheck.Baseline{}
	var hits []fuzzHit

	pathCh := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < fuzzConcurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range pathCh {
				if onCheck != nil {
					onCheck(p)
				}

				requestedURL := baseURL + p
				res := httpcheck.FetchPathDetailed(ctx, client, requestedURL)
				status, length, body, rawReq := res.Status, res.Length, res.Body, res.RawReq
				time.Sleep(100 * time.Millisecond) // stay a polite scanner, per worker

				if status != 0 && httpcheck.RedirectedAway(requestedURL, res.FinalURL) && !httpcheck.PathIsLoginShaped(requestedURL) {
					// The server bounced this candidate to a different host/
					// path entirely -- it does not serve its own content at the
					// requested path, so this is not a genuine content-discovery
					// hit. See httpcheck.RedirectedAway's doc comment for the
					// live amazon.fr case (every path 301'd to www.amazon.fr,
					// turning 2031 random paths into bogus reachable-path hits).
					// This subsumes the older login-wall-only check
					// (LooksLikeUnrelatedLoginRedirect) -- any off-path bounce,
					// not just one that lands on a login form, is suppressed --
					// while the PathIsLoginShaped carve-out keeps a candidate
					// that is itself login-shaped (landing on a login page is
					// the interesting result there).
					continue
				}

				baselines := []httpcheck.Baseline{baseline, shortBaseline}
				if ext := path.Ext(p); ext != "" {
					mu.Lock()
					extBaseline, cached := extBaselines[ext]
					mu.Unlock()
					if !cached {
						// Two workers can race to fetch the same missing
						// extension baseline the first time it's needed --
						// harmless (a handful of extra requests at most,
						// never incorrect), so not worth a singleflight
						// guard here.
						if fetched, ok := httpcheck.FetchExtensionBaseline(ctx, client, baseURL, p); ok {
							extBaseline = fetched
							mu.Lock()
							extBaselines[ext] = fetched
							mu.Unlock()
							cached = true
						}
					}
					if cached {
						baselines = append(baselines, extBaseline)
					}
				}

				if status == 0 || !httpcheck.LooksPresentAgainstBaselines(status, length, body, baselines...) {
					continue
				}
				mu.Lock()
				hits = append(hits, fuzzHit{
					path: p, status: status, length: length, body: body, rawReq: rawReq,
				})
				mu.Unlock()
			}
		}()
	}

feed:
	for _, p := range candidatePaths {
		select {
		case <-ctx.Done():
			break feed
		case pathCh <- p:
		}
	}
	close(pathCh)
	wg.Wait()

	total := len(candidatePaths)
	if len(hits) >= wildcardAbsoluteHits ||
		(total > 0 && len(hits) >= wildcardMinHits && len(hits)*100 >= wildcardHitRatePercent*total) {
		// Individually filtering these would need per-path certainty
		// this package's existing checks don't have -- suppressing the
		// whole pass is deliberate, not a shortcut: see this function's
		// own doc comment on wildcardMinHits/wildcardHitRatePercent for
		// why a real site's hit rate never gets close to this, and
		// scan.go's recursive directory-crawl+fuzz worklist for why an
		// unsuppressed false hit here is what actually explodes into
		// hundreds of thousands of findings, not just a handful.
		if onWildcard != nil {
			onWildcard(len(hits), total)
		}
		return nil
	}

	lengths := make([]int, len(hits))
	bodies := make([]string, len(hits))
	for i, h := range hits {
		lengths[i] = h.length
		bodies[i] = h.body
	}
	return findings(hits, baseURL, httpcheck.GroupSimilarCounts(lengths, bodies), label, dedup)
}

// ubiquitousNoisePaths are files that are standard/present on essentially
// every web server or platform, so a 200 for one is never itself a
// content-discovery finding -- reporting them as "reachable path" hits is
// pure client-report noise (confirmed live 2026-11-17, amazon.fr: after
// the catch-all-redirect FPs were removed, favicon.ico / robots.txt /
// crossdomain.xml / .well-known/* were the bulk of what remained). Every
// entry here is either auto-served by the platform or, by spec, meant to
// be publicly fetchable (assetlinks.json, apple-app-site-association,
// security.txt, web manifests). A hit whose BODY is genuinely secret-
// shaped is still kept -- see findings().
var ubiquitousNoisePaths = map[string]bool{
	"/favicon.ico":                            true,
	"/robots.txt":                             true,
	"/sitemap.xml":                            true,
	"/sitemap_index.xml":                      true,
	"/crossdomain.xml":                        true,
	"/clientaccesspolicy.xml":                 true,
	"/humans.txt":                             true,
	"/ads.txt":                                true,
	"/app-ads.txt":                            true,
	"/browserconfig.xml":                      true,
	"/manifest.json":                          true,
	"/site.webmanifest":                       true,
	"/.well-known/assetlinks.json":            true,
	"/.well-known/apple-app-site-association": true,
	"/apple-app-site-association":             true,
	"/.well-known/security.txt":               true,
	"/security.txt":                           true,
}

// isUbiquitousNoisePath reports whether p is one of the standard,
// present-on-every-server files that should never be a reachable-path
// finding on its own.
func isUbiquitousNoisePath(p string) bool {
	return ubiquitousNoisePaths[strings.ToLower(strings.TrimRight(p, "/"))]
}

// fuzzHit is one candidate path that passed the soft-404 baseline check.
type fuzzHit struct {
	path   string
	status int
	length int
	body   string
	rawReq string
}

func findings(hits []fuzzHit, baseURL string, sharedCounts []int, label string, dedup *SecretDedup) []Finding {
	var out []Finding
	for i, h := range hits {
		if sharedCounts != nil && sharedCounts[i] >= 2 {
			continue // shared login-wall/WAF/error/SPA-shell page, not a genuine hit
		}
		// Ubiquitous standard files (favicon/robots/.well-known/...) are
		// present on nearly every server and are not findings on their own.
		// Keep one only if its body is genuinely secret-shaped (handled
		// below); otherwise it is pure noise. See isUbiquitousNoisePath.
		if isUbiquitousNoisePath(h.path) {
			if _, ok := httpcheck.ClassifySensitiveContent(h.body); !ok {
				continue
			}
		}
		title := label + " found a reachable path: " + h.path
		severity := SeverityLow
		desc := label + " found a path that returns a genuine (non-soft-404) response, worth manual follow-up to see what it exposes."
		evidence := fmt.Sprintf("HTTP %d, %d bytes", h.status, h.length)
		exploited := false
		// Same content check as the curated sensitive-path/certificate
		// checks: a fuzz hit whose body is genuinely secret-shaped is a
		// confirmed exposure, not just a reachable path worth a look.
		if match, ok := httpcheck.ClassifySensitiveContent(h.body); ok {
			if dedup.claim(match.Snippet) {
				// Same secret snippet already reported from a DIFFERENT
				// fuzz pass against this host (see SecretDedup's own doc
				// comment) -- this is the same underlying exposure, not a
				// second one; keep this hit as a plain reachable-path
				// finding instead of duplicating the secret finding.
				desc = label + " found a path whose response body repeats a " + match.Kind + " already reported elsewhere on this host (same underlying page/template, not a separate exposure)."
			} else if match.Unconfirmed {
				title = label + " found a possible credential fragment at: " + h.path
				severity = SeverityMedium
				desc = label + " found a path whose response body contains a " + match.Kind + " -- an ID alone, with no paired secret and no way to live-verify it, so this is NOT a confirmed exploit; manual review needed to tell a real leak from a coincidental/decoy match."
				evidence = fmt.Sprintf("HTTP %d, %d bytes -- possible %s in response body (unconfirmed): %q", h.status, h.length, match.Kind, match.Snippet)
			} else {
				title = label + " found an exposed secret at: " + h.path
				severity = SeverityHigh
				exploited = true
				desc = label + " found a path whose response body contains confirmed secret-shaped content."
				evidence = fmt.Sprintf("HTTP %d, %d bytes -- confirmed %s in response body: %q", h.status, h.length, match.Kind, match.Snippet)
			}
		}
		out = append(out, Finding{
			Title: title, Severity: severity, Description: desc, Evidence: evidence,
			URL: baseURL + h.path, RawRequest: h.rawReq, Exploited: exploited,
		})
	}
	return out
}
