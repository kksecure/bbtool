package php2shell

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// phpLikeServer returns the PHP engine's own malformed-session-id warning
// so CorroborateGenuinePHP observes a genuine live PHP interpreter.
func phpLikeServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("Warning: Session ID is too long or contains illegal characters"))
	}))
}

// nonPHPServer returns ordinary JSON with no PHP-specific signature, so
// corroboration cannot confirm a genuine live PHP interpreter.
func nonPHPServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte(`{"ok":true}`))
	}))
}

// TestCheck_VulnerableBranchCorroborated_IsCritical locks in the escalation
// half of the severity gate: a vulnerable, still-supported version WITH a
// genuine-PHP corroboration is reported Critical (and never Exploited).
func TestCheck_VulnerableBranchCorroborated_IsCritical(t *testing.T) {
	srv := phpLikeServer(t)
	defer srv.Close()
	cases := []string{"8.2.0", "8.2.34", "8.3.35", "8.4.26", "8.5.11"}
	for _, v := range cases {
		f := Check(context.Background(), srv.Client(), v, srv.URL, "GET / HTTP/1.1")
		if f == nil {
			t.Errorf("Check(%q) = nil, want a vulnerable finding", v)
			continue
		}
		if f.Exploited {
			t.Errorf("Check(%q): expected Exploited=false -- this package never auto-exploits", v)
		}
		if f.Severity != SeverityCritical {
			t.Errorf("Check(%q): severity = %q, want %q (genuine PHP corroborated)", v, f.Severity, SeverityCritical)
		}
		if !strings.Contains(f.Title, "CVE-2026-109618") || !strings.Contains(f.Title, "CVE-2026-109619") {
			t.Errorf("Check(%q): expected title to name both CVEs, got %q", v, f.Title)
		}
	}
}

// TestCheck_VulnerableBranchNotCorroborated_CappedLow is the FP fix: a
// vulnerable version banner with NO genuine-PHP corroboration (a spoofed/
// CDN/reverse-proxy banner, or no live PHP behind it) must NOT be reported
// Critical -- it is capped Low.
func TestCheck_VulnerableBranchNotCorroborated_CappedLow(t *testing.T) {
	srv := nonPHPServer(t)
	defer srv.Close()
	cases := []string{"8.2.0", "8.2.34", "8.3.35", "8.4.26", "8.5.11"}
	for _, v := range cases {
		f := Check(context.Background(), srv.Client(), v, srv.URL, "GET / HTTP/1.1")
		if f == nil {
			t.Errorf("Check(%q) = nil, want a (capped) finding", v)
			continue
		}
		if f.Exploited {
			t.Errorf("Check(%q): expected Exploited=false", v)
		}
		if f.Severity != SeverityLow {
			t.Errorf("Check(%q): severity = %q, want %q (no corroboration -- version-only must not be Critical)", v, f.Severity, SeverityLow)
		}
	}
}

func TestCheck_FixedVersionsNotFlagged(t *testing.T) {
	cases := []string{"8.2.35", "8.2.40", "8.3.36", "8.4.27", "8.5.12", "8.5.20"}
	for _, v := range cases {
		// Fixed versions return nil before any corroboration probe, so a
		// nil client / dummy URL is fine.
		if f := Check(context.Background(), nil, v, "https://target/", ""); f != nil {
			t.Errorf("Check(%q) = %+v, want nil (fixed version)", v, f)
		}
	}
}

// TestCheck_ExactPatchBoundary locks in the precise off-by-one boundary
// for each branch -- the last vulnerable patch and the first fixed one,
// cross-checked against PHP's own changelog.
func TestCheck_ExactPatchBoundary(t *testing.T) {
	srv := nonPHPServer(t)
	defer srv.Close()
	boundaries := []struct {
		lastVulnerable, firstFixed string
	}{
		{"8.2.34", "8.2.35"},
		{"8.3.35", "8.3.36"},
		{"8.4.26", "8.4.27"},
		{"8.5.11", "8.5.12"},
	}
	for _, b := range boundaries {
		if f := Check(context.Background(), srv.Client(), b.lastVulnerable, srv.URL, ""); f == nil {
			t.Errorf("Check(%q) = nil, want vulnerable (last affected patch)", b.lastVulnerable)
		}
		if f := Check(context.Background(), nil, b.firstFixed, "https://target/", ""); f != nil {
			t.Errorf("Check(%q) = %+v, want nil (first fixed patch)", b.firstFixed, f)
		}
	}
}

// TestCheck_UnsupportedEOLBranches locks in that an EOL-branch match is
// always capped Low (never escalated, even if PHP is corroborated genuine)
// because a distro backport patches without bumping the version string.
func TestCheck_UnsupportedEOLBranches(t *testing.T) {
	srv := phpLikeServer(t) // even WITH genuine-PHP corroboration, EOL stays Low
	defer srv.Close()
	cases := []string{"7.4.33", "8.0.30", "8.1.29"}
	for _, v := range cases {
		f := Check(context.Background(), srv.Client(), v, srv.URL, "")
		if f == nil {
			t.Errorf("Check(%q) = nil, want an EOL-branch finding", v)
			continue
		}
		if f.Exploited {
			t.Errorf("Check(%q): expected Exploited=false", v)
		}
		if f.Severity != SeverityLow {
			t.Errorf("Check(%q): severity = %q, want %q (EOL version-only is not proof)", v, f.Severity, SeverityLow)
		}
		if !strings.Contains(f.Description, "no official fixed version") && !strings.Contains(f.Description, "WITHOUT a version-number bump") {
			t.Errorf("Check(%q): expected the EOL-specific caveat in the description, got %q", v, f.Description)
		}
	}
}

func TestCheck_UnrelatedVersionsNotFlagged(t *testing.T) {
	cases := []string{"7.3.33", "5.6.40", "9.0.0"}
	for _, v := range cases {
		if f := Check(context.Background(), nil, v, "https://target/", ""); f != nil {
			t.Errorf("Check(%q) = %+v, want nil (unrelated branch)", v, f)
		}
	}
}

func TestCheck_UnparseableVersionReturnsNil(t *testing.T) {
	cases := []string{"", "not-a-version", "8"}
	for _, v := range cases {
		if f := Check(context.Background(), nil, v, "https://target/", ""); f != nil {
			t.Errorf("Check(%q) = %+v, want nil (unparseable)", v, f)
		}
	}
}

// TestCheck_NeverSetsExploitedTrue locks in the package's own central
// design constraint across every single branch -- see package doc
// comment for why this must never change.
func TestCheck_NeverSetsExploitedTrue(t *testing.T) {
	srv := phpLikeServer(t)
	defer srv.Close()
	allVersions := []string{"8.2.0", "8.3.0", "8.4.0", "8.5.0", "7.4.0", "8.0.0", "8.1.0"}
	for _, v := range allVersions {
		if f := Check(context.Background(), srv.Client(), v, srv.URL, ""); f != nil && f.Exploited {
			t.Fatalf("Check(%q): Exploited=true -- this package must NEVER auto-confirm exploitation", v)
		}
	}
}
