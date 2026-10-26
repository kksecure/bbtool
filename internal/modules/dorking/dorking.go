// Package dorking runs "Google dorking" against a host: a curated set of
// advanced-search-operator queries (filetype:, inurl:, intitle:, intext:)
// known to surface publicly indexed files/pages that leak credentials,
// source code, backups, or other information relevant to a domain's
// security posture. It uses Google's official Custom Search JSON API --
// not scraping google.com -- so it needs an API key and a Custom Search
// Engine ID (see README) and is subject to that API's quota.
package dorking

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"bbtool/internal/httpcheck"
	"bbtool/internal/httpproxy"
)

const (
	SeverityInfo   = "info"
	SeverityLow    = "low"
	SeverityMedium = "medium"
	SeverityHigh   = "high"
)

// ErrQuotaExceeded is returned by Scan when Google's Custom Search API
// reports the caller's quota exhausted (HTTP 429). Callers should stop
// issuing further queries for the rest of the scan rather than retrying
// -- every other host would just hit the same wall.
var ErrQuotaExceeded = errors.New("dorking: google custom search api quota exceeded")

// minQueryInterval throttles requests so a scan with many hosts doesn't
// hammer Google's API; it's a considerate default, not a documented hard
// limit from Google.
const minQueryInterval = 1100 * time.Millisecond

var (
	apiKey string
	cx     string
)

// Configure sets the Google Custom Search API credentials used by every
// Scan call. Intended to be called once at startup (main.go) from the
// BBTOOL_GOOGLE_API_KEY / BBTOOL_GOOGLE_CSE_ID env vars; calling it with
// empty strings just leaves the module unavailable.
func Configure(googleAPIKey, googleCSEID string) {
	apiKey = strings.TrimSpace(googleAPIKey)
	cx = strings.TrimSpace(googleCSEID)
}

// Available reports whether Google dorking is configured. Both an API
// key and a Custom Search Engine ID are required.
func Available() bool {
	return apiKey != "" && cx != ""
}

// Finding is a single dork hit: at least one Google result matched a
// sensitive-file/credential/exposure query for a host.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	// Exploited is true only when the indexed URL was fetched directly
	// and its live content was confirmed genuinely secret-shaped --
	// Google's index can be stale (the file may since have been removed
	// or put behind auth), so a dork hit is never marked exploited on
	// the search snippet alone.
	Exploited bool
	// RawRequest is the real request bbtool itself sent while live-
	// verifying the hit -- present whenever that fetch succeeded at
	// all, regardless of whether it went on to confirm Exploited.
	RawRequest string
}

type dork struct {
	query       string // appended to "site:<host> "
	title       string
	severity    string
	description string
}

// catalog is a curated set of classic Google dork queries covering the
// exposure categories bug bounty recon commonly checks for: leaked
// credentials/secrets, exposed source/config/backup files, open
// directory listings, and forgotten admin/debug endpoints that Google
// has indexed.
var catalog = []dork{
	{`filetype:env`, "Exposed .env File", SeverityHigh,
		"A .env file was indexed by Google for this host. These commonly contain database credentials, API keys, and other secrets."},
	{`filetype:sql`, "Exposed SQL Dump", SeverityHigh,
		"A .sql file was indexed by Google for this host. SQL dumps can contain full database contents, including user credentials."},
	{`filetype:log`, "Exposed Log File", SeverityMedium,
		"A .log file was indexed by Google for this host. Log files can leak internal paths, stack traces, session tokens, or credentials."},
	{`filetype:bak OR filetype:backup OR filetype:old`, "Exposed Backup File", SeverityHigh,
		"A backup file (.bak/.backup/.old) was indexed by Google for this host. Backups often contain source code or credentials not meant to be public."},
	{`intitle:"index of"`, "Directory Listing Exposed", SeverityMedium,
		"Google indexed an open directory listing on this host, which can expose files never meant to be browsed directly."},
	{`ext:pem OR ext:key OR ext:ppk OR ext:p12`, "Exposed Private Key or Certificate", SeverityHigh,
		"A private key/certificate file was indexed by Google for this host."},
	{`inurl:wp-config.php`, "Exposed WordPress Configuration", SeverityHigh,
		"wp-config.php was indexed by Google for this host; it contains the WordPress database credentials and secret keys."},
	{`filetype:xml OR filetype:conf OR filetype:cnf OR filetype:ini`, "Exposed Configuration File", SeverityMedium,
		"A configuration file was indexed by Google for this host and may reveal internal architecture or credentials."},
	{`filetype:json intext:password`, "Exposed Credentials in JSON File", SeverityHigh,
		`A JSON file mentioning "password" was indexed by Google for this host.`},
	{`inurl:phpinfo.php`, "Exposed phpinfo() Page", SeverityMedium,
		"A phpinfo() page was indexed by Google for this host; it discloses detailed server configuration useful for further attacks."},
	{`inurl:".git" intitle:"index of"`, "Exposed .git Directory", SeverityHigh,
		"An indexed .git directory listing was found for this host, which can allow reconstruction of the full source repository."},
	{`intext:"api_key" OR intext:"apikey" OR intext:"secret_key" OR intext:"aws_secret_access_key"`, "Possible Exposed API Key or Secret", SeverityHigh,
		"Google indexed a page for this host containing text matching common API key/secret patterns."},
	{`filetype:pdf intext:confidential`, "Confidential Document Exposed", SeverityMedium,
		"A PDF marked confidential was indexed by Google for this host."},
	{`inurl:swagger OR inurl:"api-docs"`, "Exposed API Documentation", SeverityInfo,
		"API documentation (Swagger/OpenAPI) was indexed by Google for this host, potentially revealing internal endpoints."},
	{`filetype:txt intext:password`, "Exposed Credentials in Text File", SeverityHigh,
		`A .txt file mentioning "password" was indexed by Google for this host.`},
	{`filetype:yml OR filetype:yaml intext:password`, "Exposed Credentials in YAML File", SeverityHigh,
		`A YAML file mentioning "password" was indexed by Google for this host.`},
	{`inurl:admin intitle:login`, "Exposed Admin Login Panel", SeverityInfo,
		"An admin login panel was indexed by Google for this host."},
	{`inurl:docker-compose filetype:yml`, "Exposed Docker Compose File", SeverityHigh,
		"A docker-compose file was indexed by Google for this host and may reveal internal service topology or embedded secrets."},
}

// QueryCount is how many dork queries Scan issues per host.
func QueryCount() int { return len(catalog) }

type searchItem struct {
	Title   string `json:"title"`
	Link    string `json:"link"`
	Snippet string `json:"snippet"`
}

type searchResponse struct {
	Items []searchItem `json:"items"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// newHTTPClient builds a fresh client on every call (rather than a
// package-level var) since httpproxy.Configure runs during main()
// startup, after Go package-level vars would already have been
// initialized -- a var built once at package-init time would always
// see an unconfigured proxy.
func newHTTPClient(ctx context.Context) *http.Client {
	transport := &http.Transport{}
	httpproxy.Apply(ctx, transport)
	return &http.Client{Timeout: 15 * time.Second, Transport: transport}
}

func search(ctx context.Context, query string) ([]searchItem, error) {
	q := url.Values{}
	q.Set("key", apiKey)
	q.Set("cx", cx)
	q.Set("q", query)
	q.Set("num", "10")

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.googleapis.com/customsearch/v1?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := newHTTPClient(ctx).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var out searchResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("dorking: decoding response: %w", err)
	}
	if resp.StatusCode == http.StatusTooManyRequests || (out.Error != nil && out.Error.Code == 429) {
		return nil, ErrQuotaExceeded
	}
	if resp.StatusCode != http.StatusOK {
		msg := resp.Status
		if out.Error != nil && out.Error.Message != "" {
			msg = out.Error.Message
		}
		return nil, fmt.Errorf("dorking: google custom search api: %s", msg)
	}
	return out.Items, nil
}

// verifyLive fetches a Google-indexed hit directly and reports whether
// its live content is still genuinely secret-shaped -- never trusting
// Google's (possibly stale) cached snippet alone. Refuses to fetch
// anything not actually under host, a defensive check against the rare
// case where a "site:" query still returns an off-host result (a
// redirect target Google indexed, for instance).
func verifyLive(ctx context.Context, host, hitURL string) (kind, snippet, rawReq string, exploited, unconfirmed bool) {
	u, err := url.Parse(hitURL)
	if err != nil {
		return "", "", "", false, false
	}
	if h := strings.ToLower(u.Hostname()); h != strings.ToLower(host) && !strings.HasSuffix(h, "."+strings.ToLower(host)) {
		return "", "", "", false, false
	}

	transport := &http.Transport{}
	httpproxy.Apply(ctx, transport)
	client := &http.Client{Timeout: 15 * time.Second, Transport: transport}

	status, _, body, raw := httpcheck.FetchPath(ctx, client, hitURL)
	if status == 0 {
		return "", "", "", false, false
	}
	// raw is captured (and returned) regardless of whether the content
	// classifier matches below -- a real, replayable request for "Send
	// to Repeater" is worth having even when this particular fetch
	// doesn't confirm a live secret, the same way every other module's
	// findings carry one whenever bbtool itself made the request.
	m, matched := httpcheck.ClassifySensitiveContent(body)
	if !matched {
		return "", "", raw, false, false
	}
	if m.Unconfirmed {
		// An ID-only credential fragment (see SensitiveContentMatch.
		// Unconfirmed's own doc comment) -- never claim this is a
		// live-verified exploit, just surface it for manual review.
		return m.Kind, m.Snippet, raw, false, true
	}
	return m.Kind, m.Snippet, raw, true, false
}

// Scan runs every catalog dork query against host (as "site:<host> "
// plus the dork's operators) via the Google Custom Search JSON API,
// throttled to stay polite to Google's rate limit. onQuery is called
// with the exact query string right before each request fires, for
// progress logging. A single failed/empty query doesn't abort the host,
// except ErrQuotaExceeded, which callers should treat as a signal to
// stop dorking entirely for the rest of the scan.
func Scan(ctx context.Context, host string, onQuery func(query string)) ([]Finding, error) {
	if !Available() {
		return nil, fmt.Errorf("dorking: not configured")
	}

	var findings []Finding
	for i, d := range catalog {
		if ctx.Err() != nil {
			return findings, ctx.Err()
		}
		if i > 0 {
			select {
			case <-time.After(minQueryInterval):
			case <-ctx.Done():
				return findings, ctx.Err()
			}
		}

		query := fmt.Sprintf("site:%s %s", host, d.query)
		if onQuery != nil {
			onQuery(query)
		}

		items, err := search(ctx, query)
		if err != nil {
			if errors.Is(err, ErrQuotaExceeded) {
				return findings, err
			}
			continue
		}
		if len(items) == 0 {
			continue
		}

		const maxCited = 5
		cited := items
		if len(cited) > maxCited {
			cited = cited[:maxCited]
		}
		var evidence strings.Builder
		for _, it := range cited {
			fmt.Fprintf(&evidence, "%s\n", it.Link)
			if it.Snippet != "" {
				fmt.Fprintf(&evidence, "  %s\n", strings.ReplaceAll(it.Snippet, "\n", " "))
			}
		}

		desc := fmt.Sprintf("%s Google dork query: %s -- %d result(s) indexed.", d.description, query, len(items))
		ev := strings.TrimRight(evidence.String(), "\n")
		// Google's index can be stale -- the file may since have been
		// removed, moved behind auth, or the snippet may just be a
		// stale cache. Fetch the top hit directly (same in-scope host
		// the "site:" query was already restricted to) so the finding
		// carries a real, replayable request either way, and only
		// claim a confirmed exploit when the live content genuinely
		// still contains secret-shaped material, never on the snippet
		// alone.
		kind, snippet, rawReq, exploited, unconfirmed := verifyLive(ctx, host, items[0].Link)
		if exploited {
			desc += fmt.Sprintf(" Live-verified: the page still exposes %s.", kind)
			ev = fmt.Sprintf("Confirmed %s in live response body: %q\n\n%s", kind, snippet, ev)
		} else if unconfirmed {
			desc += fmt.Sprintf(" The live page contains a possible %s -- an ID-only fragment, not confirmed live-exploitable; manual review needed.", kind)
			ev = fmt.Sprintf("Possible %s in live response body (unconfirmed): %q\n\n%s", kind, snippet, ev)
		}

		findings = append(findings, Finding{
			Title:       d.title,
			Severity:    d.severity,
			Description: desc,
			Evidence:    ev,
			URL:         items[0].Link,
			Exploited:   exploited,
			RawRequest:  rawReq,
		})
	}
	return findings, nil
}
