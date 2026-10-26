package cvematch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExtractFingerprints(t *testing.T) {
	headers := map[string]string{
		"Server":           "Apache/2.4.29 (Ubuntu)",
		"X-Powered-By":     "PHP/7.4.3",
		"X-Aspnet-Version": "4.0.30319",
	}
	fps := ExtractFingerprints(headers)

	want := map[string]string{"Apache": "2.4.29", "PHP": "7.4.3", "ASP.NET": "4.0.30319"}
	if len(fps) != len(want) {
		t.Fatalf("expected %d fingerprints, got %+v", len(want), fps)
	}
	for _, fp := range fps {
		v, ok := want[fp.Product]
		if !ok {
			t.Errorf("unexpected product %q", fp.Product)
			continue
		}
		if fp.Version != v {
			t.Errorf("product %s: expected version %q, got %q", fp.Product, v, fp.Version)
		}
	}
}

func TestExtractFingerprints_NoVersionYieldsNothing(t *testing.T) {
	fps := ExtractFingerprints(map[string]string{"X-Powered-By": "ASP.NET"})
	if len(fps) != 0 {
		t.Errorf("expected no fingerprint from a bare, versionless header, got %+v", fps)
	}
}

// TestExtractFingerprints_AdditionalServerStacks covers the header
// patterns added 2026-10-23 (a project self-audit fork review): real,
// common server stacks that previously never got a version extracted
// at all.
func TestExtractFingerprints_AdditionalServerStacks(t *testing.T) {
	cases := []struct {
		header      string
		wantProduct string
		wantVersion string
	}{
		{"lighttpd/1.4.59", "lighttpd", "1.4.59"},
		{"Caddy/2.6.2", "Caddy", "2.6.2"},
		{"Varnish/6.6.1", "Varnish", "6.6.1"},
		{"Werkzeug/2.0.1 Python/3.9.5", "Werkzeug", "2.0.1"},
		{"gunicorn/20.1.0", "gunicorn", "20.1.0"},
		{"uvicorn/0.17.6", "uvicorn", "0.17.6"},
		{"Kestrel/6.0.1", "Kestrel", "6.0.1"},
		{"openresty/1.21.4.1", "openresty", "1.21.4.1"},
	}
	for _, c := range cases {
		t.Run(c.wantProduct, func(t *testing.T) {
			fps := ExtractFingerprints(map[string]string{"Server": c.header})
			if len(fps) != 1 || fps[0].Product != c.wantProduct || fps[0].Version != c.wantVersion {
				t.Errorf("Server: %q -> expected {%s %s}, got %+v", c.header, c.wantProduct, c.wantVersion, fps)
			}
		})
	}
}

// realShapedNVDResponse mirrors the actual NVD CVE API v2.0 JSON
// schema (https://nvd.nist.gov/developers/vulnerabilities) closely
// enough to prove this package's parser handles the real shape, not a
// simplified stand-in.
const realShapedNVDResponse = `{
  "resultsPerPage": 20,
  "totalResults": 2,
  "vulnerabilities": [
    {
      "cve": {
        "id": "CVE-2021-99999",
        "descriptions": [
          {"lang": "en", "value": "A critical remote code execution vulnerability in Example Server before 2.4.30."}
        ],
        "metrics": {
          "cvssMetricV31": [
            {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
          ]
        }
      }
    },
    {
      "cve": {
        "id": "CVE-2020-11111",
        "descriptions": [
          {"lang": "en", "value": "A low-severity information disclosure issue."}
        ],
        "metrics": {
          "cvssMetricV31": [
            {"cvssData": {"baseScore": 3.1, "baseSeverity": "LOW"}}
          ]
        }
      }
    }
  ]
}`

const testTargetURL = "http://example.invalid/"
const testRawReq = "GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n"

func TestLookup_FiltersToHighSeverityOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Query().Get("keywordSearch"), "Apache") {
			t.Errorf("expected keywordSearch to contain the product name, got %q", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(realShapedNVDResponse))
	}))
	defer srv.Close()

	orig := nvdAPIBase
	nvdAPIBase = srv.URL
	defer func() { nvdAPIBase = orig }()

	findings := Lookup(context.Background(), srv.Client(), Fingerprint{Product: "Apache", Version: "2.4.29", Source: "Server: Apache/2.4.29"}, testTargetURL, testRawReq, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding (the low-severity CVE should be filtered out), got %+v", findings)
	}
	f := findings[0]
	// Capped at Medium even for a 9.8 CVSS score: every match here comes
	// from NVD's free-text keywordSearch, not an exact CPE match (see
	// Lookup's own comment) -- the CVE's own CVSS-derived rating is never
	// passed through directly.
	if f.Severity != SeverityMedium {
		t.Errorf("expected severity capped at medium regardless of CVSS score, got %q", f.Severity)
	}
	if !strings.Contains(f.Title, "CVE-2021-99999") {
		t.Errorf("expected the critical CVE in the title, got %q", f.Title)
	}
	if strings.Contains(f.Title, "CVE-2020-11111") {
		t.Errorf("did not expect the low-severity CVE to be reported: %q", f.Title)
	}
	if !strings.Contains(f.Evidence, "CVE-2021-99999") {
		t.Errorf("expected the NVD reference to name the matched CVE, got %q", f.Evidence)
	}
	if f.URL != testTargetURL {
		t.Errorf("expected URL to be the target page (not the NVD link), got %q", f.URL)
	}
	if f.RawRequest != testRawReq {
		t.Errorf("expected the caller-supplied raw request to be threaded onto the finding, got %q", f.RawRequest)
	}
}

func TestLookup_NoMatchesYieldsNoFindings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"resultsPerPage":20,"totalResults":0,"vulnerabilities":[]}`))
	}))
	defer srv.Close()

	orig := nvdAPIBase
	nvdAPIBase = srv.URL
	defer func() { nvdAPIBase = orig }()

	findings := Lookup(context.Background(), srv.Client(), Fingerprint{Product: "Nonexistent", Version: "1.0.0"}, testTargetURL, testRawReq, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings for a product with no CVE matches, got %+v", findings)
	}
}

func TestLookup_RateLimitedResponseProducesNoFindingsNotAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	orig := nvdAPIBase
	nvdAPIBase = srv.URL
	defer func() { nvdAPIBase = orig }()

	findings := Lookup(context.Background(), srv.Client(), Fingerprint{Product: "Apache", Version: "2.4.29"}, testTargetURL, testRawReq, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings (not a panic/error) when NVD rate-limits the request, got %+v", findings)
	}
}

func TestLookup_UnreachableAPIProducesNoFindings(t *testing.T) {
	orig := nvdAPIBase
	nvdAPIBase = "http://127.0.0.1:1"
	defer func() { nvdAPIBase = orig }()

	findings := Lookup(context.Background(), nil, Fingerprint{Product: "Apache", Version: "2.4.29"}, testTargetURL, testRawReq, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against an unreachable NVD endpoint, got %+v", findings)
	}
}

// nvdResponseWithExploitRefs mirrors the real shape confirmed directly
// against NVD's live API for CVE-2021-41773 and CVE-2017-5638: a
// references array where NVD itself tags some entries "Exploit" (a
// confirmed public PoC/exploit writeup) alongside others tagged only
// "Patch"/"Vendor Advisory"/etc. that aren't PoC material at all.
const nvdResponseWithExploitRefs = `{
  "resultsPerPage": 20,
  "totalResults": 1,
  "vulnerabilities": [
    {
      "cve": {
        "id": "CVE-2021-41773",
        "descriptions": [
          {"lang": "en", "value": "A path traversal flaw in Apache HTTP Server 2.4.49."}
        ],
        "metrics": {
          "cvssMetricV31": [
            {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
          ]
        },
        "references": [
          {"url": "https://httpd.apache.org/security/vulnerabilities_24.html", "tags": ["Vendor Advisory"]},
          {"url": "http://packetstormsecurity.com/files/164418/Apache-HTTP-Server-2.4.49-Path-Traversal-Remote-Code-Execution.html", "tags": ["Exploit", "Third Party Advisory"]},
          {"url": "https://github.com/mazen160/struts-pwn", "tags": ["Exploit"]},
          {"url": "https://www.oracle.com/security-alerts/cpujan2022.html", "tags": ["Patch"]}
        ]
      }
    }
  ]
}`

// TestLookup_SurfacesRealPoCReferenceLinks proves cvematch extracts
// NVD's own "Exploit"-tagged reference links (real PoC/exploit-db/
// GitHub writeups, not a guessed or constructed search link) into both
// the description and evidence -- bbtool's fallback when automated
// exploitation isn't something this package safely attempts, per its
// own documented safety boundary. A non-"Exploit"-tagged reference
// (the vendor advisory, the patch link) must NOT show up as a PoC link.
func TestLookup_SurfacesRealPoCReferenceLinks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(nvdResponseWithExploitRefs))
	}))
	defer srv.Close()

	orig := nvdAPIBase
	nvdAPIBase = srv.URL
	defer func() { nvdAPIBase = orig }()

	findings := Lookup(context.Background(), srv.Client(), Fingerprint{Product: "Apache", Version: "2.4.49", Source: "Server: Apache/2.4.49"}, testTargetURL, testRawReq, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	f := findings[0]

	for _, want := range []string{
		"packetstormsecurity.com/files/164418",
		"github.com/mazen160/struts-pwn",
	} {
		if !strings.Contains(f.Description, want) {
			t.Errorf("expected description to include PoC link %q, got:\n%s", want, f.Description)
		}
		if !strings.Contains(f.Evidence, want) {
			t.Errorf("expected evidence to include PoC link %q, got:\n%s", want, f.Evidence)
		}
	}
	if strings.Contains(f.Description, "cpujan2022") || strings.Contains(f.Evidence, "cpujan2022") {
		t.Error("expected the Patch-tagged (non-Exploit) reference to NOT be surfaced as a PoC link")
	}
}
