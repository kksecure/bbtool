package emailsec

import (
	"strings"
	"testing"
)

func titles(findings []Finding) []string {
	out := make([]string, len(findings))
	for i, f := range findings {
		out[i] = f.Title
	}
	return out
}

func containsSubstr(list []string, substr string) bool {
	for _, s := range list {
		if strings.Contains(s, substr) {
			return true
		}
	}
	return false
}

func TestClassify_NoSPFRecordAtAll(t *testing.T) {
	findings := classify("example.com", nil, []string{"v=DMARC1; p=reject;"})
	got := titles(findings)
	if !containsSubstr(got, "Missing SPF record") {
		t.Errorf("expected a missing-SPF finding, got %v", got)
	}
	if containsSubstr(got, "Overly permissive") || containsSubstr(got, "no explicit") {
		t.Errorf("expected no OTHER SPF finding alongside missing-SPF, got %v", got)
	}
}

func TestClassify_RealStrictSPFRecordNotFlagged(t *testing.T) {
	findings := classify("example.com", []string{"v=spf1 include:_spf.google.com ~all"}, []string{"v=DMARC1; p=reject;"})
	got := titles(findings)
	for _, title := range got {
		if strings.Contains(title, "SPF") {
			t.Errorf("expected no SPF finding for a real, strict SPF record, got %v", got)
		}
	}
}

func TestClassify_PlusAllSPFFlaggedAsOverlyPermissive(t *testing.T) {
	findings := classify("example.com", []string{"v=spf1 include:_spf.google.com +all"}, []string{"v=DMARC1; p=reject;"})
	got := titles(findings)
	if !containsSubstr(got, "Overly permissive SPF") {
		t.Errorf("expected an overly-permissive SPF finding, got %v", got)
	}
	if containsSubstr(got, "Missing SPF") {
		t.Errorf("a +all record is NOT a missing record -- should not also flag missing-SPF, got %v", got)
	}
}

func TestClassify_SPFWithNoAllMechanismFlaggedMildly(t *testing.T) {
	findings := classify("example.com", []string{"v=spf1 include:_spf.google.com"}, []string{"v=DMARC1; p=reject;"})
	got := titles(findings)
	if !containsSubstr(got, "no explicit \\\"all\\\" mechanism") && !containsSubstr(got, `no explicit "all" mechanism`) {
		t.Errorf("expected a no-all-mechanism finding, got %v", got)
	}
	for _, f := range findings {
		if strings.Contains(f.Title, "SPF") && f.Severity != SeverityLow {
			t.Errorf("expected the no-all-mechanism SPF finding to be Low severity, got %+v", f)
		}
	}
}

// TestClassify_MultipleSPFRecordsFlaggedAsMisconfiguration locks in
// detection of RFC 7208's "more than one matching SPF record" PermError
// case -- a common real misconfiguration (e.g. stacking multiple mail
// providers' own SPF records instead of merging them into one) that,
// before this fix, was silently ignored: classify used only the FIRST
// SPF-looking TXT record it found and reported the domain as fine.
func TestClassify_MultipleSPFRecordsFlaggedAsMisconfiguration(t *testing.T) {
	findings := classify("example.com",
		[]string{"v=spf1 include:_spf.google.com -all", "v=spf1 include:mailgun.org ~all"},
		[]string{"v=DMARC1; p=reject;"})
	got := titles(findings)
	if !containsSubstr(got, "Multiple SPF records") {
		t.Errorf("expected a multiple-SPF-records finding, got %v", got)
	}
}

func TestClassify_SingleSPFRecordNotFlaggedAsMultiple(t *testing.T) {
	findings := classify("example.com", []string{"v=spf1 include:_spf.google.com -all"}, []string{"v=DMARC1; p=reject;"})
	got := titles(findings)
	if containsSubstr(got, "Multiple SPF records") {
		t.Errorf("expected no multiple-SPF finding for a domain with exactly one SPF record, got %v", got)
	}
}

func TestClassify_NoDMARCRecordAtAll(t *testing.T) {
	findings := classify("example.com", []string{"v=spf1 -all"}, nil)
	got := titles(findings)
	if !containsSubstr(got, "Missing DMARC record") {
		t.Errorf("expected a missing-DMARC finding, got %v", got)
	}
}

func TestClassify_DMARCPolicyNoneFlaggedAsMonitorOnly(t *testing.T) {
	findings := classify("example.com", []string{"v=spf1 -all"}, []string{"v=DMARC1; p=none;"})
	got := titles(findings)
	if !containsSubstr(got, "monitor-only") {
		t.Errorf("expected a monitor-only (p=none) finding, got %v", got)
	}
	if containsSubstr(got, "Missing DMARC") {
		t.Errorf("a p=none record is NOT a missing record -- should not also flag missing-DMARC, got %v", got)
	}
}

func TestClassify_DMARCPolicyRejectNotFlagged(t *testing.T) {
	findings := classify("example.com", []string{"v=spf1 -all"}, []string{"v=DMARC1; p=reject;"})
	got := titles(findings)
	for _, title := range got {
		if strings.Contains(title, "DMARC") {
			t.Errorf("expected no DMARC finding for a real p=reject policy, got %v", got)
		}
	}
}

func TestClassify_CompletelyCleanDomainProducesNoFindings(t *testing.T) {
	findings := classify("example.com", []string{"v=spf1 include:_spf.google.com -all"}, []string{"v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"})
	if len(findings) != 0 {
		t.Errorf("expected no findings for a domain with strict SPF and an enforcing DMARC policy, got %+v", findings)
	}
}

func TestClassify_IgnoresUnrelatedTXTRecords(t *testing.T) {
	// A domain can have MANY unrelated TXT records (domain verification
	// tokens, etc.) alongside or instead of a real SPF/DMARC one -- these
	// must never be mistaken for the real thing.
	findings := classify("example.com", []string{"google-site-verification=abc123"}, []string{"some-other-txt-record"})
	got := titles(findings)
	if !containsSubstr(got, "Missing SPF") || !containsSubstr(got, "Missing DMARC") {
		t.Errorf("expected both missing-SPF and missing-DMARC when only unrelated TXT records exist, got %v", got)
	}
}

func TestHasAllMechanism(t *testing.T) {
	cases := map[string]bool{
		"v=spf1 include:_spf.google.com ~all": true,
		"v=spf1 include:_spf.google.com -all": true,
		"v=spf1 a mx -all":                    true,
		"v=spf1 include:_spf.google.com":      false,
		// "allowlist" contains the substring "all" but is not the token
		// "-all"/"~all"/etc -- must not cause a false match.
		"v=spf1 include:allowlist.example.com": false,
	}
	for spf, want := range cases {
		if got := hasAllMechanism(spf); got != want {
			t.Errorf("hasAllMechanism(%q) = %v, want %v", spf, got, want)
		}
	}
}

func TestDMARCPolicy(t *testing.T) {
	if got := dmarcPolicy("v=DMARC1; p=none; rua=mailto:x@example.com"); got != "none" {
		t.Errorf("got %q, want none", got)
	}
	if got := dmarcPolicy("v=DMARC1;p=reject;"); got != "reject" {
		t.Errorf("got %q, want reject", got)
	}
	if got := dmarcPolicy("v=DMARC1"); got != "" {
		t.Errorf("expected empty policy when no p= tag present, got %q", got)
	}
}
