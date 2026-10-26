package php2shell

import (
	"strings"
	"testing"
)

func TestCheck_VulnerableBranches(t *testing.T) {
	cases := []string{"8.2.0", "8.2.30", "8.2.34", "8.3.0", "8.3.35", "8.4.0", "8.4.26", "8.5.0", "8.5.11"}
	for _, v := range cases {
		f := Check(v, "https://target/", "GET / HTTP/1.1")
		if f == nil {
			t.Errorf("Check(%q) = nil, want a vulnerable finding", v)
			continue
		}
		if f.Exploited {
			t.Errorf("Check(%q): expected Exploited=false -- this package never auto-exploits", v)
		}
		if f.Severity != SeverityCritical {
			t.Errorf("Check(%q): severity = %q, want %q", v, f.Severity, SeverityCritical)
		}
		if !strings.Contains(f.Title, "CVE-2026-109618") || !strings.Contains(f.Title, "CVE-2026-109619") {
			t.Errorf("Check(%q): expected title to name both CVEs, got %q", v, f.Title)
		}
	}
}

func TestCheck_FixedVersionsNotFlagged(t *testing.T) {
	cases := []string{"8.2.35", "8.2.40", "8.3.36", "8.4.27", "8.5.12", "8.5.20"}
	for _, v := range cases {
		if f := Check(v, "https://target/", ""); f != nil {
			t.Errorf("Check(%q) = %+v, want nil (fixed version)", v, f)
		}
	}
}

// TestCheck_ExactPatchBoundary locks in the precise off-by-one boundary
// for each branch -- the last vulnerable patch and the first fixed one,
// cross-checked against PHP's own changelog.
func TestCheck_ExactPatchBoundary(t *testing.T) {
	boundaries := []struct {
		lastVulnerable, firstFixed string
	}{
		{"8.2.34", "8.2.35"},
		{"8.3.35", "8.3.36"},
		{"8.4.26", "8.4.27"},
		{"8.5.11", "8.5.12"},
	}
	for _, b := range boundaries {
		if f := Check(b.lastVulnerable, "https://target/", ""); f == nil {
			t.Errorf("Check(%q) = nil, want vulnerable (last affected patch)", b.lastVulnerable)
		}
		if f := Check(b.firstFixed, "https://target/", ""); f != nil {
			t.Errorf("Check(%q) = %+v, want nil (first fixed patch)", b.firstFixed, f)
		}
	}
}

func TestCheck_UnsupportedEOLBranches(t *testing.T) {
	cases := []string{"7.4.33", "8.0.30", "8.1.29"}
	for _, v := range cases {
		f := Check(v, "https://target/", "")
		if f == nil {
			t.Errorf("Check(%q) = nil, want an EOL-branch finding", v)
			continue
		}
		if f.Exploited {
			t.Errorf("Check(%q): expected Exploited=false", v)
		}
		if !strings.Contains(f.Description, "no official fixed version") && !strings.Contains(f.Description, "WITHOUT a version-number bump") {
			t.Errorf("Check(%q): expected the EOL-specific caveat in the description, got %q", v, f.Description)
		}
	}
}

func TestCheck_UnrelatedVersionsNotFlagged(t *testing.T) {
	cases := []string{"7.3.33", "5.6.40", "9.0.0"}
	for _, v := range cases {
		if f := Check(v, "https://target/", ""); f != nil {
			t.Errorf("Check(%q) = %+v, want nil (unrelated branch)", v, f)
		}
	}
}

func TestCheck_UnparseableVersionReturnsNil(t *testing.T) {
	cases := []string{"", "not-a-version", "8"}
	for _, v := range cases {
		if f := Check(v, "https://target/", ""); f != nil {
			t.Errorf("Check(%q) = %+v, want nil (unparseable)", v, f)
		}
	}
}

// TestCheck_NeverSetsExploitedTrue locks in the package's own central
// design constraint across every single branch -- see package doc
// comment for why this must never change.
func TestCheck_NeverSetsExploitedTrue(t *testing.T) {
	allVersions := []string{"8.2.0", "8.3.0", "8.4.0", "8.5.0", "7.4.0", "8.0.0", "8.1.0"}
	for _, v := range allVersions {
		if f := Check(v, "https://target/", ""); f != nil && f.Exploited {
			t.Fatalf("Check(%q): Exploited=true -- this package must NEVER auto-confirm exploitation", v)
		}
	}
}
