// Package cvematch correlates tech/version fingerprints bbtool has
// already gathered (the Server, X-Powered-By, X-Aspnet-Version, and
// X-Generator response headers probe.go already captures) against the
// National Vulnerability Database's public CVE API to surface known,
// high-severity CVEs affecting the exact detected version -- even
// when none of bbtool's other checks (nuclei's ~10,000-template
// corpus, jslibs' embedded JS-library database, wpscan's WordPress-
// specific lookup) happen to have a matching signature for that
// specific product. NVD is the canonical, official, free public CVE
// database (https://nvd.nist.gov) -- no scraping or unofficial source
// involved.
//
// This is deliberately CORRELATION, not exploitation automation:
// every result is reported as "this detected version has a known
// CVE, go verify/exploit it deliberately" with the CVE ID, CVSS
// score, and a link to the NVD page. It never attempts to download or
// run a matching public PoC/exploit for whatever CVE ID comes back --
// doing that blindly, across an open-ended set of arbitrary unvetted
// third-party exploit code with no engine- or environment-specific
// safety check, is a fundamentally different (and far riskier) thing
// than every other check in this project attempts, and follows the
// same reasoning deserialization (signature detection only, no gadget
// chain) and ssti (math-proof only, no RCE payload) already apply.
//
// Matching is keyword-based (a "product version" search against CVE
// descriptions), not exact CPE matching -- precise CPE matching would
// need a vendor:product mapping table this package doesn't have, so
// results are best-effort: verify manually, the same standard this
// project holds every other best-effort check to (hostheader,
// oauthscan, wsscan).
package cvematch

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
)

// nvdAPIBase is a var, not a const, purely so tests can point it at a
// local fixture instead of the real NVD API -- production code never
// changes it.
var nvdAPIBase = "https://services.nvd.nist.gov/rest/json/cves/2.0"

const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"

	// minCVSSScore filters out everything below "high" -- this
	// package's whole point is surfacing the CVEs worth a human's
	// immediate attention, not an exhaustive low-severity list.
	minCVSSScore = 7.0
	// maxCVEsPerFingerprint bounds how many CVEs get reported per
	// detected product+version, keeping the noisiest matches from
	// flooding the findings list.
	maxCVEsPerFingerprint = 3
	// maxPoCLinksPerCVE bounds how many of NVD's own "Exploit"-tagged
	// reference links get surfaced per CVE -- a widely-exploited CVE
	// can carry dozens (confirmed: CVE-2017-5638 alone has 20), more
	// than a person needs to start from.
	maxPoCLinksPerCVE = 3
)

var apiKey string

// Configure sets an optional NVD API key (BBTOOL_NVD_API_KEY):
// unauthenticated requests are limited to 5 per rolling 30s window;
// a free key (https://nvd.nist.gov/developers/request-an-api-key)
// raises that to 50. Safe to leave unconfigured -- this package
// simply runs slower/more conservatively without one.
func Configure(key string) {
	apiKey = strings.TrimSpace(key)
}

// Finding is one observation from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	// RawRequest is NOT a request to nvd.nist.gov (this package never
	// sends one against the scan target at all -- it only correlates
	// against a header the target's own probe response already
	// carried) -- it's the caller-supplied raw request whose response
	// revealed that header, so "Send to Repeater" still has something
	// real and relevant to offer for this finding.
	RawRequest string
}

// Fingerprint is one detected product+version pair worth correlating.
type Fingerprint struct {
	Product string // human-readable, e.g. "Apache", "PHP", "nginx"
	Version string
	Source  string // which header this came from, for the finding's evidence
}

// headerPatterns extracts a product+version from a single header
// value. Each pattern's first two capture groups are (product,
// version); a header with no recognizable version-bearing product
// (e.g. a bare "ASP.NET" with nothing after it) yields nothing --
// there is no version to correlate against.
var headerPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)^(Apache)/([\d.]+)`),
	regexp.MustCompile(`(?i)^(nginx)/([\d.]+)`),
	regexp.MustCompile(`(?i)^(Microsoft-IIS)/([\d.]+)`),
	regexp.MustCompile(`(?i)^(PHP)/([\d.]+)`),
	regexp.MustCompile(`(?i)^(OpenSSL)/([\d.]+)`),
	regexp.MustCompile(`(?i)^(Tomcat)/([\d.]+)`),
	regexp.MustCompile(`(?i)^(Jetty)\(([\d.]+)`),
	// Added 2026-10-23 (a project self-audit fork review): real, common
	// server stacks that previously never got a version extracted at
	// all, so never correlated against NVD even though Lookup itself is
	// sound.
	regexp.MustCompile(`(?i)^(lighttpd)/([\d.]+)`),
	regexp.MustCompile(`(?i)^(Caddy)/([\d.]+)`),
	regexp.MustCompile(`(?i)^(Varnish)/([\d.]+)`),
	regexp.MustCompile(`(?i)^(Werkzeug)/([\d.]+)`), // Python's Flask/Django dev server
	regexp.MustCompile(`(?i)^(gunicorn)/([\d.]+)`),
	regexp.MustCompile(`(?i)^(uvicorn)/([\d.]+)`),
	regexp.MustCompile(`(?i)^(Kestrel)/([\d.]+)`), // ASP.NET Core's own server, when a deployment does expose a version
	regexp.MustCompile(`(?i)^(openresty)/([\d.]+)`),
	regexp.MustCompile(`(?i)^([\d.]+)$`), // a bare version (e.g. X-Aspnet-Version: 4.0.30319) -- product filled in by caller
}

// ExtractFingerprints pulls product+version pairs out of headers (the
// same map probe.Result.Headers already carries -- Server,
// X-Powered-By, X-Aspnet-Version, X-Generator). Bounded implicitly by
// the small, fixed set of header names this looks at.
func ExtractFingerprints(headers map[string]string) []Fingerprint {
	var out []Fingerprint
	for _, name := range []string{"Server", "X-Powered-By", "X-Generator"} {
		v := strings.TrimSpace(headers[name])
		if v == "" {
			continue
		}
		for _, re := range headerPatterns {
			if m := re.FindStringSubmatch(v); m != nil && len(m) == 3 {
				out = append(out, Fingerprint{Product: m[1], Version: m[2], Source: name + ": " + v})
				break
			}
		}
	}
	if v := strings.TrimSpace(headers["X-Aspnet-Version"]); v != "" {
		out = append(out, Fingerprint{Product: "ASP.NET", Version: v, Source: "X-Aspnet-Version: " + v})
	}
	return out
}

func newClient(ctx context.Context) *http.Client {
	transport := &http.Transport{}
	httpproxy.Apply(ctx, transport)
	return &http.Client{Timeout: 20 * time.Second, Transport: ratelimit.WrapTransport(ctx, transport)}
}

type nvdResponse struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				CvssMetricV31 []cvssMetric `json:"cvssMetricV31"`
				CvssMetricV30 []cvssMetric `json:"cvssMetricV30"`
				CvssMetricV2  []cvssMetric `json:"cvssMetricV2"`
			} `json:"metrics"`
			// References is NVD's own curated reference list for this
			// CVE -- each entry NVD itself has tagged, including
			// "Exploit" for a link NVD has confirmed is a public PoC/
			// exploit writeup (exploit-db, a GitHub PoC repo, a
			// researcher's technical writeup, ...), not just any page
			// that happens to mention the CVE. Confirmed directly
			// against the real NVD API (CVE-2021-41773, CVE-2017-5638)
			// before relying on this -- real exploit-db/GitHub PoC
			// links do come back tagged this way.
			References []struct {
				URL  string   `json:"url"`
				Tags []string `json:"tags"`
			} `json:"references"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

type cvssMetric struct {
	CvssData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
}

// Lookup queries NVD for fp and returns matching CVEs at or above
// minCVSSScore, most severe first, bounded to maxCVEsPerFingerprint.
// A network failure or empty result set is never an error to the
// caller -- it just means nothing to report for this fingerprint.
// targetURL is the page whose response revealed fp (probe.Result.
// FinalURL) -- used as the Finding's own URL/connection target,
// consistent with every other check in this project ("URL" = the
// target page this finding is about), even though the CVE reference
// link (nvd.nist.gov) is what a person will actually want to click
// through to -- that link is still given in full in Description.
func Lookup(ctx context.Context, client *http.Client, fp Fingerprint, targetURL, rawReq string, onAttempt func(string)) []Finding {
	if client == nil {
		client = newClient(ctx)
	}
	keyword := fp.Product + " " + fp.Version
	q := url.Values{}
	q.Set("keywordSearch", keyword)
	q.Set("resultsPerPage", "20")
	reqURL := nvdAPIBase + "?" + q.Encode()

	if onAttempt != nil {
		onAttempt("querying NVD for known CVEs matching " + keyword)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil
	}
	if apiKey != "" {
		req.Header.Set("apiKey", apiKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil // includes 403/429 rate-limiting -- silently skip rather than erroring the scan
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil
	}
	var parsed nvdResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil
	}

	type match struct {
		id, desc, severity string
		score              float64
		pocLinks           []string
	}
	var matches []match
	for _, v := range parsed.Vulnerabilities {
		score, severity := 0.0, ""
		switch {
		case len(v.CVE.Metrics.CvssMetricV31) > 0:
			score, severity = v.CVE.Metrics.CvssMetricV31[0].CvssData.BaseScore, v.CVE.Metrics.CvssMetricV31[0].CvssData.BaseSeverity
		case len(v.CVE.Metrics.CvssMetricV30) > 0:
			score, severity = v.CVE.Metrics.CvssMetricV30[0].CvssData.BaseScore, v.CVE.Metrics.CvssMetricV30[0].CvssData.BaseSeverity
		case len(v.CVE.Metrics.CvssMetricV2) > 0:
			score, severity = v.CVE.Metrics.CvssMetricV2[0].CvssData.BaseScore, v.CVE.Metrics.CvssMetricV2[0].CvssData.BaseSeverity
		}
		if score < minCVSSScore {
			continue
		}
		desc := ""
		for _, d := range v.CVE.Descriptions {
			if d.Lang == "en" {
				desc = d.Value
				break
			}
		}
		var pocLinks []string
		for _, r := range v.CVE.References {
			for _, tag := range r.Tags {
				if tag == "Exploit" {
					pocLinks = append(pocLinks, r.URL)
					break
				}
			}
			if len(pocLinks) >= maxPoCLinksPerCVE {
				break
			}
		}
		matches = append(matches, match{id: v.CVE.ID, desc: desc, severity: severity, score: score, pocLinks: pocLinks})
	}
	// Highest CVSS score first.
	for i := 1; i < len(matches); i++ {
		for j := i; j > 0 && matches[j].score > matches[j-1].score; j-- {
			matches[j], matches[j-1] = matches[j-1], matches[j]
		}
	}
	if len(matches) > maxCVEsPerFingerprint {
		matches = matches[:maxCVEsPerFingerprint]
	}

	var out []Finding
	for _, m := range matches {
		// Capped at Medium regardless of the CVE's own CVSS-derived
		// Critical/High rating: every match here comes from NVD's
		// free-text keywordSearch (see Lookup above), not an exact CPE
		// match -- a spurious match sharing only generic product/version
		// terms would otherwise show a Critical/High severity right next
		// to genuinely confirmed findings in a client report, reading as
		// an overclaim even though Exploited stays false and the
		// description already says "verify manually."
		sev := SeverityMedium
		desc := m.desc
		if len(desc) > 400 {
			desc = desc[:400] + "..."
		}
		descText := fmt.Sprintf("Detected %s (from %s) matches %s (CVSS %.1f, %s) in the National Vulnerability "+
			"Database: %s This is keyword-based correlation, not an exact CPE match or a confirmed exploit -- "+
			"verify the finding applies to this exact build/patch level before treating it as more than a strong "+
			"lead. NVD entry: https://nvd.nist.gov/vuln/detail/%s",
			fp.Product+" "+fp.Version, fp.Source, m.id, m.score, m.severity, desc, m.id)
		evidence := fmt.Sprintf("%s (CVSS %.1f %s) -- https://nvd.nist.gov/vuln/detail/%s", m.id, m.score, m.severity, m.id)

		// bbtool deliberately never auto-downloads/runs a third-party
		// exploit for an arbitrary CVE (see this package's doc comment
		// for why -- unvetted code with no environment-specific safety
		// check is a fundamentally riskier automation than every other
		// check here attempts). When automated exploitation isn't
		// possible, the next best thing is a real starting point: NVD's
		// own reference list, which it tags "Exploit" for links it has
		// confirmed are a public PoC/exploit writeup -- not a guess or
		// a constructed search-engine link, an official NVD-curated one.
		if len(m.pocLinks) > 0 {
			descText += " Public PoC/exploit references (from NVD's own reference list, verify manually before use -- bbtool does not run these): " + strings.Join(m.pocLinks, ", ")
			evidence += "\nPoC references (NVD):\n  " + strings.Join(m.pocLinks, "\n  ")
		}

		// Deeper PoC research beyond NVD's own (sometimes empty --
		// confirmed live on CVE-2018-1312) tagged reference list: cross-
		// reference trickest/cve's curated GitHub PoC index and
		// ExploitDB's own metadata, so a real public exploit still
		// surfaces even when NVD didn't tag one. Same absolute rule as
		// every other reference here: surfaced for manual verification
		// only, bbtool never fetches or runs any of it.
		if extra := ResearchPoCs(ctx, client, m.id, onAttempt); len(extra) > 0 {
			var lines []string
			for _, p := range extra {
				line := fmt.Sprintf("[%s] %s", p.Source, p.URL)
				if p.Note != "" {
					line += " (" + p.Note + ")"
				}
				lines = append(lines, line)
			}
			descText += " Additional researched PoC references: " + strings.Join(lines, "; ")
			evidence += "\nPoC references (researched -- trickest/cve, ExploitDB):\n  " + strings.Join(lines, "\n  ")
		}

		out = append(out, Finding{
			Title:       fmt.Sprintf("Known CVE for detected %s %s: %s", fp.Product, fp.Version, m.id),
			Severity:    sev,
			Description: descText,
			Evidence:    evidence,
			URL:         targetURL,
			RawRequest:  rawReq,
		})
	}
	return out
}
