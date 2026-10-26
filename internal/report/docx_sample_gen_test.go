package report

import (
	"os"
	"testing"
	"time"

	"bbtool/internal/store"
)

// TestGenerateSampleDOCX is a throwaway manual-inspection helper, not
// part of the regular suite -- run it explicitly with
// `go test ./internal/report/ -run TestGenerateSampleDOCX -v` to write
// a sample report to the path in BBTOOL_SAMPLE_DOCX_OUT for visual
// review (e.g. in python-docx or Word). Skipped otherwise.
func TestGenerateSampleDOCX(t *testing.T) {
	out := os.Getenv("BBTOOL_SAMPLE_DOCX_OUT")
	if out == "" {
		t.Skip("set BBTOOL_SAMPLE_DOCX_OUT to generate a sample report")
	}
	scan := store.Scan{ID: "sample-scan-1", TargetDomain: "shop.example.com", Status: "completed", CreatedAt: time.Now().Add(-2 * time.Hour)}
	now := time.Now()
	scan.CompletedAt = &now
	assets := []store.Asset{
		{Subdomain: "shop.example.com", HTTPStatus: 200, Title: "Example Shop"},
		{Subdomain: "api.example.com", HTTPStatus: 200, Title: "Example API"},
	}
	findings := []store.Finding{
		{
			Title: "Local File Inclusion", Severity: "critical", Source: "lfirce",
			URL:         "http://shop.example.com/admin/includes/download.php?file=../../../../../etc/passwd",
			Description: "The application is vulnerable to a Local File Inclusion attack within the `download.php` endpoint. The file parameter does not properly validate or sanitize user input, allowing directory traversal sequences to reach arbitrary files on the filesystem.\n\nBy manipulating the parameter, an unauthenticated attacker can access arbitrary files stored on the server, including operating system and application configuration files that may contain credentials.",
			Evidence:    "HTTP/1.1 200 OK\nContent-Type: text/plain\n\nroot:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n...",
			Exploited:   true,
		},
		{
			Title: "SQL Injection in search parameter", Severity: "critical", Source: "sqlmap",
			URL:         "http://shop.example.com/search?q=1",
			Description: "The `q` parameter of the /search endpoint is vulnerable to SQL injection, confirmed via sqlmap. The backend is MySQL and the injection is exploitable via UNION-based and boolean-blind techniques.",
			Evidence:    "sqlmap identified the following injection point:\nParameter: q (GET)\n  Type: boolean-based blind\n  Payload: q=1 AND 1=1",
			Exploited:   true,
		},
		{
			Title: "Cross-Origin Resource Sharing misconfiguration", Severity: "medium", Source: "webenum:cors",
			URL:         "http://api.example.com/api/user/profile",
			Description: "The API reflects an arbitrary Origin header in Access-Control-Allow-Origin together with Access-Control-Allow-Credentials: true.",
		},
		{
			Title: "Missing Security Headers", Severity: "low", Source: "webenum",
			URL: "http://shop.example.com/",
		},
		{
			Title: "Informational: server banner disclosure", Severity: "info", Source: "probe",
			URL: "http://shop.example.com/",
		},
	}

	data, err := DOCX(scan, assets, findings, nil)
	if err != nil {
		t.Fatalf("DOCX: %v", err)
	}
	if err := os.WriteFile(out, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", out, err)
	}
	t.Logf("wrote %d bytes to %s", len(data), out)
}
