package scan

import "testing"

// TestDedupeWWWForPortScan locks in the rule: when both a bare domain
// and its "www." alias are discovered (e.g. lbsredman.co.uk and
// www.lbsredman.co.uk), a full nmap -p- scan should only run once,
// against the apex domain.
func TestDedupeWWWForPortScan(t *testing.T) {
	hostIPs := map[string]string{
		"lbsredman.co.uk":        "1.2.3.4",
		"www.lbsredman.co.uk":    "1.2.3.4",
		"api.lbsredman.co.uk":    "5.6.7.8",
		"www.other-only.example": "9.9.9.9", // no bare "other-only.example" present -- must be kept
	}

	filtered, skipped := dedupeWWWForPortScan(hostIPs)

	if _, ok := filtered["www.lbsredman.co.uk"]; ok {
		t.Error("www.lbsredman.co.uk should have been dropped in favor of the apex")
	}
	if _, ok := filtered["lbsredman.co.uk"]; !ok {
		t.Error("lbsredman.co.uk (the apex) should be kept")
	}
	if _, ok := filtered["api.lbsredman.co.uk"]; !ok {
		t.Error("unrelated subdomain api.lbsredman.co.uk should be kept")
	}
	if _, ok := filtered["www.other-only.example"]; !ok {
		t.Error("www.other-only.example should be kept -- its bare domain was never discovered")
	}

	if len(skipped) != 1 || skipped[0].www != "www.lbsredman.co.uk" || skipped[0].apex != "lbsredman.co.uk" {
		t.Errorf("expected exactly one skip (www.lbsredman.co.uk -> lbsredman.co.uk), got %+v", skipped)
	}
}
