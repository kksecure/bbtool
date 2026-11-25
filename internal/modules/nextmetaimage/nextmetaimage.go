// Package nextmetaimage tests for CVE-2026-94485 (GHSA-f87g-xv8r-7p7x):
// "Information disclosure in Next.js App Router metadata image routes
// via dynamicParams bypass" -- metadata image routes such as
// opengraph-image and twitter-image ignore the dynamicParams route
// segment option in applications built with webpack, letting an
// attacker request metadata image URLs for dynamic segments that were
// deliberately excluded from generateStaticParams() (i.e. where
// dynamicParams=false should make that segment behave as fully
// not-found). Fixed in Next.js 15.5.27 / 16.3.8 (so every 15.5.x
// release up to and including 15.5.26 ships this). The advisory states
// Turbopack builds are NOT affected; this package has no reliable,
// generic, blackbox way to distinguish a Webpack production build from
// a Turbopack one (checked 2026-10-07 -- no public writeup documents
// such a signal either), so it says so honestly in the finding rather
// than guessing the build tool.
//
// Confirmation never trusts a bare "the image route didn't 404" --
// that is reproduced by ordinary (non-vulnerable) dynamicParams=true
// behavior too, and by a page that simply serves one shared, static
// fallback OG image for every parameter regardless of validity. This
// package only reports a finding after proving ALL of:
//
//  1. Two DIFFERENT, real, already-crawled pages sharing the same
//     route template each have their own metadata image (og:image or
//     twitter:image), and those two images are byte-for-byte
//     DIFFERENT -- proof the image is genuinely rendered per-parameter,
//     not one shared static fallback.
//  2. The real PAGE for a freshly invented, never-crawled, clearly
//     synthetic slug under that same route template returns HTTP 404
//     -- proof that slug is genuinely excluded/not-found content, the
//     precondition the advisory's "deliberately excluded from
//     generateStaticParams()" describes.
//  3. The METADATA IMAGE route for that SAME excluded slug still
//     returns a real image, and that image is byte-for-byte DIFFERENT
//     from BOTH baseline images from step 1 -- proof the image route
//     rendered genuine, unique content for a parameter the page itself
//     refuses to serve, i.e. the dynamicParams restriction was bypassed
//     specifically for the metadata image route.
//
// This differential design is deliberately the same "prove a real,
// server-side difference that reflection/coincidence cannot fake"
// discipline this project's other CVE modules use (see nextjsog's own
// pixel-differential proof and nextcachepoison's twice-confirmed
// persistence proof).
//
// IMPORTANT, honest finding (2026-10-07): this package's confirmation
// logic was built and unit-tested as above, then live-tested against a
// real, locally built and run Next.js 15.5.26 app (exact target
// version) across FOUR separate configurations that each match a
// plausible reading of the advisory and/or the actual upstream fix
// (vercel/next.js PR #99478, "[webpack] Ensure dynamicParams is
// respected in opengraph-image.ts") -- dynamicParams+generateStaticParams
// declared directly on opengraph-image.js (matching that PR's own e2e
// test fixture verbatim), declared on a layout.js instead, declared on
// page.js instead, and the page validated via an explicit notFound()
// call with no dynamicParams export at all -- including rebuilding in
// `output: "standalone"` mode to match a genuine self-hosted deployment.
// In every configuration, the real Next.js 15.5.26 server correctly
// returned 404 for the excluded slug's metadata image route; the
// bypass never reproduced. One independent source (checked 2026-10-07)
// states this CVE's vulnerable range as "Next.js >= 16.0.0" specifically
// (as opposed to the broader 15.0.0+ range most other September 2026
// advisories in this batch share), which would explain this cleanly:
// Vercel's coordinated release bundles the fix into 15.5.27 regardless,
// but the actual vulnerable code path may be specific to the 16.x
// metadata-route-loader rather than present in 15.x at all.
//
// This package is kept (its confirmation logic is sound and provably
// zero-false-positive -- see the tests) but is DELIBERATELY NOT wired
// into internal/scan/scan.go for a Next.js 15.5.26 target: shipping an
// always-dormant check into the active pipeline for a version it
// cannot fire against would be dead weight, not a real detection
// capability, and this project does not present unreproduced CVE
// attributions as confirmed coverage (see
// feedback_no_false_positives_by_design rule #11 / rscdos's own
// correction for the same discipline), including the ok-to-say-"not
// yet" presentation when the vulnerability itself is simply absent.
package nextmetaimage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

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

func newClient(ctx context.Context) *http.Client {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(ctx, transport)
	return &http.Client{Timeout: 15 * time.Second, Transport: ratelimit.WrapTransport(ctx, transport)}
}

type fetchResult struct {
	status      int
	body        []byte
	contentType string
	rawReq      string
}

func fetch(ctx context.Context, client *http.Client, targetURL string) (fetchResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return fetchResult{}, err
	}
	req.Header.Set("User-Agent", "bbtool/0.1 (authorized-scan)")
	rawReq := rawreq.Capture(req)
	resp, err := client.Do(req)
	if err != nil {
		return fetchResult{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return fetchResult{}, err
	}
	return fetchResult{status: resp.StatusCode, body: body, contentType: resp.Header.Get("Content-Type"), rawReq: rawReq}, nil
}

func looksLikeImage(contentType string, body []byte) bool {
	if !strings.HasPrefix(strings.ToLower(contentType), "image/") {
		return false
	}
	return len(body) > 64
}

// metaImageRes covers both attribute orders real pages use
// ("property"/"name" before "content" and vice versa) for both
// Open Graph and Twitter Card image tags.
var metaImageRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)<meta[^>]+property=["']og:image["'][^>]*content=["']([^"']+)["']`),
	regexp.MustCompile(`(?i)<meta[^>]+content=["']([^"']+)["'][^>]*property=["']og:image["']`),
	regexp.MustCompile(`(?i)<meta[^>]+name=["']twitter:image["'][^>]*content=["']([^"']+)["']`),
	regexp.MustCompile(`(?i)<meta[^>]+content=["']([^"']+)["'][^>]*name=["']twitter:image["']`),
}

// extractMetaImageURL finds a page's own og:image/twitter:image meta
// tag and resolves it to an absolute URL against pageURL.
func extractMetaImageURL(pageURL, html string) (string, bool) {
	base, err := url.Parse(pageURL)
	if err != nil {
		return "", false
	}
	for _, re := range metaImageRes {
		if m := re.FindStringSubmatch(html); m != nil {
			ref, err := url.Parse(m[1])
			if err != nil {
				continue
			}
			return base.ResolveReference(ref).String(), true
		}
	}
	return "", false
}

// lastSegmentAndPrefix splits a URL path into its final segment (the
// candidate dynamic route parameter) and everything before it,
// e.g. "/blog/post-1" -> ("/blog/", "post-1").
func lastSegmentAndPrefix(path string) (prefix, segment string, ok bool) {
	trimmed := strings.TrimSuffix(path, "/")
	idx := strings.LastIndex(trimmed, "/")
	if idx < 0 || idx == len(trimmed)-1 {
		return "", "", false
	}
	segment = trimmed[idx+1:]
	if segment == "" {
		return "", "", false
	}
	return trimmed[:idx+1], segment, true
}

// findSibling returns the first URL in candidates that shares pageURL's
// directory prefix (same route template) but has a different final
// segment -- a second, independent page generated from that template.
func findSibling(prefix, segment string, candidates []string) (string, bool) {
	for _, c := range candidates {
		u, err := url.Parse(c)
		if err != nil || u.Path == "" {
			continue
		}
		p, s, ok := lastSegmentAndPrefix(u.Path)
		if !ok || p != prefix || s == segment {
			continue
		}
		return c, true
	}
	return "", false
}

func randomNonceSlug() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "bbtool-nmi-" + hex.EncodeToString(b)
}

// substituteSlug replaces the first occurrence of oldSlug in imageURL's
// PATH (never its query string, which commonly carries unrelated
// cache-busting hashes) with newSlug. Returns ok=false if oldSlug
// doesn't appear in the path at all -- this package never guesses an
// image URL template it can't verify against real, observed data.
func substituteSlug(imageURL, oldSlug, newSlug string) (string, bool) {
	u, err := url.Parse(imageURL)
	if err != nil {
		return "", false
	}
	if !strings.Contains(u.Path, oldSlug) {
		return "", false
	}
	u.Path = strings.Replace(u.Path, oldSlug, newSlug, 1)
	return u.String(), true
}

// Test actively probes pageURL (an already-crawled page) for
// CVE-2026-94485, using otherPages (every other page this scan already
// discovered) to find a second real page generated from the same
// dynamic route template.
func Test(ctx context.Context, client *http.Client, pageURL string, otherPages []string, onAttempt func(string)) []Finding {
	u, err := url.Parse(pageURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil
	}
	prefix, segment, ok := lastSegmentAndPrefix(u.Path)
	if !ok {
		return nil
	}
	siblingURL, ok := findSibling(prefix, segment, otherPages)
	if !ok {
		return nil
	}

	if client == nil {
		client = newClient(ctx)
	}

	if onAttempt != nil {
		onAttempt("nextmetaimage: checking " + pageURL + " and sibling " + siblingURL + " for a per-page metadata image")
	}

	pageA, err := fetch(ctx, client, pageURL)
	if err != nil || pageA.status != http.StatusOK {
		return nil
	}
	imageAURL, ok := extractMetaImageURL(pageURL, string(pageA.body))
	if !ok {
		return nil
	}

	pageB, err := fetch(ctx, client, siblingURL)
	if err != nil || pageB.status != http.StatusOK {
		return nil
	}
	imageBURL, ok := extractMetaImageURL(siblingURL, string(pageB.body))
	if !ok {
		return nil
	}

	imageA, err := fetch(ctx, client, imageAURL)
	if err != nil || !looksLikeImage(imageA.contentType, imageA.body) {
		return nil
	}
	imageB, err := fetch(ctx, client, imageBURL)
	if err != nil || !looksLikeImage(imageB.contentType, imageB.body) {
		return nil
	}
	if bytes.Equal(imageA.body, imageB.body) {
		// Same image for two different real pages -- a shared static
		// fallback, not per-parameter rendering. Nothing to prove here.
		return nil
	}

	nonceSlug := randomNonceSlug()
	nonceImageURL, ok := substituteSlug(imageAURL, segment, nonceSlug)
	if !ok {
		return nil
	}
	noncePageURL := prefix + nonceSlug

	if onAttempt != nil {
		onAttempt("nextmetaimage: confirming the synthetic slug " + nonceSlug + " is genuinely excluded (page must 404) at " + noncePageURL)
	}
	noncePage, err := fetch(ctx, client, u.Scheme+"://"+u.Host+noncePageURL)
	if err != nil || noncePage.status != http.StatusNotFound {
		// Either an error, or this route doesn't restrict unknown slugs
		// at all (dynamicParams isn't false) -- no restriction exists
		// to bypass.
		return nil
	}

	if onAttempt != nil {
		onAttempt("nextmetaimage: requesting the metadata image for that same excluded slug at " + nonceImageURL)
	}
	imageX, err := fetch(ctx, client, nonceImageURL)
	if err != nil || !looksLikeImage(imageX.contentType, imageX.body) {
		return nil
	}
	if bytes.Equal(imageX.body, imageA.body) || bytes.Equal(imageX.body, imageB.body) {
		// Identical to an existing real image/fallback -- not proof of
		// unique rendering for the excluded parameter.
		return nil
	}

	return []Finding{
		{
			Title:    "Next.js Metadata Image Route dynamicParams Bypass (CVE-2026-94485)",
			Severity: SeverityMedium,
			Description: fmt.Sprintf(
				"The route template at %s generates a per-page metadata image (og:image/twitter:image) that is genuinely "+
					"rendered per-parameter -- confirmed by two real pages (%s and %s) producing two byte-for-byte "+
					"DIFFERENT images. The real page for a freshly invented, never-published slug (%s) correctly returns "+
					"HTTP 404 -- proving this route excludes unknown slugs (dynamicParams=false). However, the metadata "+
					"image route for that SAME excluded slug (%s) still returned a real, uniquely-rendered image "+
					"(different from both baseline images), disclosing content for a parameter the application itself "+
					"refuses to serve as a page. This is CVE-2026-94485 / GHSA-f87g-xv8r-7p7x (CVSS 6.3 Medium, fixed in "+
					"Next.js 15.5.27/16.3.8): metadata image routes (opengraph-image/twitter-image) built with webpack "+
					"ignore the dynamicParams route segment option. This check cannot reliably distinguish a webpack "+
					"production build from Turbopack from the outside -- the advisory states Turbopack builds are NOT "+
					"affected by this specific CVE, so confirm the build tool manually before treating the CVE "+
					"attribution as certain; the information-disclosure behavior demonstrated here is real either way. "+
					"Upgrade Next.js to >=15.5.27 (or >=16.3.8).",
				prefix, pageURL, siblingURL, noncePageURL, nonceImageURL,
			),
			Evidence: fmt.Sprintf(
				"baseline image A (%s): %d bytes; baseline image B (%s): %d bytes (different from A); excluded-slug page "+
					"%s: HTTP %d; excluded-slug image %s: HTTP %d, %d bytes (different from both baselines)",
				imageAURL, len(imageA.body), imageBURL, len(imageB.body), noncePageURL, noncePage.status, nonceImageURL, imageX.status, len(imageX.body),
			),
			URL:        nonceImageURL,
			Exploited:  true,
			RawRequest: imageX.rawReq,
		},
	}
}
