// Package wayback queries the Internet Archive's Wayback Machine CDX
// API (https://web.archive.org/cdx/search/cdx) for every URL ever
// archived under a domain, including all its subdomains -- a free,
// keyless recon source (no API key/registration of any kind; the same
// public endpoint tools like waybackurls/gau/hakrawler already use)
// that surfaces old/forgotten endpoints and parameters no longer
// linked from the live site but which the application may still
// accept. bbtool's own crawl can only ever find what's REACHABLE from
// the homepage right now; this finds what USED to be reachable, which
// is exactly the kind of thing a real attacker (and a thorough bug
// bounty hunter) checks too.
package wayback

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
)

// cdxURL is a var, not a const, purely so tests can point it at a local
// httptest.Server instead of the real Internet Archive (both to avoid
// real network flakiness/rate-limiting in automated tests, and to
// simulate response shapes -- empty index, malformed JSON -- that
// aren't practical to force against the live service on demand).
// Production code never changes it.
var cdxURL = "https://web.archive.org/cdx/search/cdx"

// maxURLs bounds how many distinct archived URLs a single FetchURLs
// call returns -- a safety valve against a huge, long-lived domain's
// CDX index (which can run into the millions of captures) turning one
// recon step into an unbounded flood of downstream testing work, not a
// coverage promise. collapse=urlkey (see the request below) already
// groups near-duplicate captures of the same URL together before this
// limit is even applied, so this is a real, meaningful cap on DISTINCT
// URLs, not redundant snapshots of the same one.
const maxURLs = 2000

// staticAssetExtensions are file types never worth adding to the
// vulnerability-testing target list -- an archived image/font/media
// file has no query-param/form/injection surface, only bulk.
var staticAssetExtensions = map[string]bool{
	".css": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".webp": true, ".ico": true, ".bmp": true, ".woff": true, ".woff2": true, ".ttf": true,
	".eot": true, ".otf": true, ".mp4": true, ".mp3": true, ".webm": true, ".avi": true,
	".mov": true, ".wav": true, ".ogg": true,
}

func newClient(ctx context.Context) *http.Client {
	transport := &http.Transport{}
	httpproxy.Apply(ctx, transport)
	return &http.Client{Timeout: 30 * time.Second, Transport: ratelimit.WrapTransport(ctx, transport)}
}

// FetchURLs queries the CDX API for every distinct URL (deduplicated
// via collapse=urlkey) ever archived under domain OR any of its
// subdomains (matchType=domain), bounded to maxURLs and with common
// static-asset extensions filtered out. onURL, if non-nil, is called
// once per surfaced URL for progress logging.
//
// Best-effort and deliberately fail-quiet: a network error, a non-200
// response, or a body that doesn't parse as the expected JSON shape all
// just return nil -- this is recon icing, never something a scan
// should fail over just because the Internet Archive is slow/down/
// rate-limiting this request right now.
func FetchURLs(ctx context.Context, domain string, onURL func(string)) []string {
	client := newClient(ctx)
	q := url.Values{}
	// matchType=domain already means "this host and every subdomain of
	// it" on its own -- a trailing "/*" wildcard is for matchType=prefix
	// instead (path-prefix matching under one exact host) and combined
	// with matchType=domain here returned zero results in live testing,
	// not an error either way, silently. Bare domain is the correct
	// pairing for matchType=domain.
	q.Set("url", domain)
	q.Set("matchType", "domain")
	q.Set("output", "json")
	q.Set("collapse", "urlkey")
	q.Set("fl", "original")
	q.Set("limit", fmt.Sprint(maxURLs))
	reqURL := cdxURL + "?" + q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil
	}
	// Go's default "Go-http-client/1.1" User-Agent gets rate-limited/
	// blocked by archive.org far more aggressively than an ordinary
	// browser-shaped one -- confirmed live: the identical request
	// (same URL, same query params) succeeded via curl (default UA
	// "curl/8.x") immediately after this exact Go client got nothing
	// back, repeatedly, with no error surfaced (a non-200 here is
	// swallowed as "nothing found" -- see this function's own doc
	// comment on being fail-quiet).
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024*1024))
	if err != nil {
		return nil
	}

	// The CDX API's own json output shape: an array of arrays, the
	// FIRST row a header naming each column ("original", since fl=
	// original is all this requests) -- every row after that is one
	// matching capture's value(s) for those same columns, in the same
	// order. An empty index (nothing ever archived for this domain) is
	// legitimately either "[]" or just the lone header row -- both
	// handled as "nothing found", not an error.
	var rows [][]string
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil
	}
	if len(rows) <= 1 {
		return nil
	}

	seen := map[string]bool{}
	var out []string
	for _, row := range rows[1:] {
		if len(row) == 0 {
			continue
		}
		raw := strings.TrimSpace(row[0])
		if raw == "" || seen[raw] || isStaticAsset(raw) {
			continue
		}
		seen[raw] = true
		out = append(out, raw)
		if onURL != nil {
			onURL(raw)
		}
	}
	return out
}

func isStaticAsset(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	p := strings.ToLower(u.Path)
	idx := strings.LastIndex(p, ".")
	if idx == -1 {
		return false
	}
	return staticAssetExtensions[p[idx:]]
}
