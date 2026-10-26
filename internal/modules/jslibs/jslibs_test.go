package jslibs

import (
	"os"
	"strings"
	"testing"
)

// TestScanScript_RealVulnerableJQuery validates detection against an
// actual jQuery 1.6.2 file downloaded from code.jquery.com (a real,
// historically vulnerable release -- CVE-2011-4969, XSS via
// location.hash, fixed in 1.6.3), not a synthetic fixture. This is the
// exact kind of check the embedded database exists to catch.
func TestScanScript_RealVulnerableJQuery(t *testing.T) {
	content, err := os.ReadFile("testdata/jquery-1.6.2.js")
	if err != nil {
		t.Fatalf("reading testdata: %v", err)
	}

	findings := ScanScript("https://example.com/js/jquery-1.6.2.js", content, "GET /js/jquery-1.6.2.js HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if len(findings) == 0 {
		t.Fatal("expected at least one finding for jQuery 1.6.2, got none")
	}

	var sawCVE20114969 bool
	for _, f := range findings {
		t.Logf("[%s] %s", f.Severity, f.Title)
		if strings.Contains(f.Evidence, "CVE-2011-4969") {
			sawCVE20114969 = true
		}
		if f.RawRequest == "" {
			t.Error("expected the caller-supplied raw request to be threaded onto the finding")
		}
	}
	if !sawCVE20114969 {
		t.Errorf("expected CVE-2011-4969 among the findings for jQuery 1.6.2, got: %+v", findings)
	}
}

// TestScanScript_FilenameOnlyDetection covers the case where content
// matching fails (e.g. a truncated/unusual fetch) but the filename
// itself carries the version, using synthetic content deliberately
// free of jQuery's real header comment.
func TestScanScript_FilenameOnlyDetection(t *testing.T) {
	findings := ScanScript("https://example.com/js/jquery-1.4.2.min.js", []byte("/* stripped */"), "raw-request-placeholder")
	if len(findings) == 0 {
		t.Fatal("expected findings from filename-based detection alone")
	}
}

// TestScanScript_LatestVersionNotFlagged ensures a modern, non-vulnerable
// jQuery version (per the embedded database at snapshot time) does not
// produce a false positive for version-specific CVEs -- only the
// generic "EOL for 1.x/2.x" notice, if any, which doesn't apply to 3.x.
func TestScanScript_LatestVersionNotFlagged(t *testing.T) {
	content := []byte("/*! jQuery v3.7.1 | (c) OpenJS Foundation */")
	findings := ScanScript("https://example.com/js/jquery-3.7.1.min.js", content, "raw-request-placeholder")
	for _, f := range findings {
		if strings.Contains(f.Title, "3.7.1") {
			t.Errorf("did not expect a vulnerability finding for jQuery 3.7.1, got: %+v", f)
		}
	}
}

func TestIsAtOrAbove(t *testing.T) {
	cases := []struct {
		v1, v2 string
		want   bool
	}{
		{"1.6.2", "1.6.3", false},
		{"1.6.3", "1.6.3", true},
		{"1.7.0", "1.6.3", true},
		{"1.9.0", "1.2.1", true},
		{"1.1.0", "1.2.1", false},
		{"2.0.0", "1.12.3", true},
	}
	for _, c := range cases {
		if got := isAtOrAbove(c.v1, c.v2); got != c.want {
			t.Errorf("isAtOrAbove(%q, %q) = %v, want %v", c.v1, c.v2, got, c.want)
		}
	}
}

func TestDatabaseLoaded(t *testing.T) {
	if len(components) == 0 {
		t.Fatal("expected the embedded database to load at least one component")
	}
	var haveJQuery bool
	for _, c := range components {
		if c.name == "jquery" {
			haveJQuery = true
			if len(c.vulns) == 0 {
				t.Error("expected jquery to have known vulnerabilities in the embedded database")
			}
		}
	}
	if !haveJQuery {
		t.Fatal("expected the embedded database to include jquery")
	}
}
