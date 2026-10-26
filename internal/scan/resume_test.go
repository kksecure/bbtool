package scan

import (
	"testing"

	"bbtool/internal/scope"
)

func TestPhaseIndex(t *testing.T) {
	if phaseIndex(PhaseRecon) != 0 {
		t.Errorf("phaseIndex(PhaseRecon) = %d, want 0", phaseIndex(PhaseRecon))
	}
	if phaseIndex(PhaseVuln) != 7 {
		t.Errorf("phaseIndex(PhaseVuln) = %d, want 7", phaseIndex(PhaseVuln))
	}
	if phaseIndex("") != 0 {
		t.Errorf("phaseIndex(\"\") = %d, want 0 (unknown/empty defaults to the very start)", phaseIndex(""))
	}
	if phaseIndex("not-a-real-phase") != 0 {
		t.Errorf("phaseIndex of an unrecognized phase should default to 0")
	}
}

func TestEarliestAffectedPhase_NoChangeReturnsEmpty(t *testing.T) {
	s := scope.Scope{RootDomain: "example.com", EnablePortScan: true}
	if got := earliestAffectedPhase(s, s); got != "" {
		t.Errorf("expected no forced phase for an identical scope, got %q", got)
	}
}

func TestEarliestAffectedPhase_BOLACredentialsChangeForcesAuthCrawl(t *testing.T) {
	old := scope.Scope{RootDomain: "example.com"}
	updated := scope.Scope{
		RootDomain: "example.com",
		BOLACredentials: []scope.BOLACredential{
			{Host: "api.example.com", Role: "admin", Username: "a", Password: "p"},
			{Host: "api.example.com", Role: "user", Username: "u", Password: "p"},
		},
	}
	got := earliestAffectedPhase(old, updated)
	if got != PhaseAuthCrawl {
		t.Errorf("earliestAffectedPhase = %q, want %q", got, PhaseAuthCrawl)
	}
}

func TestEarliestAffectedPhase_RootDomainChangeForcesRecon(t *testing.T) {
	old := scope.Scope{RootDomain: "example.com", EnableWPScan: true}
	updated := scope.Scope{RootDomain: "other.com", EnableWPScan: true}
	got := earliestAffectedPhase(old, updated)
	if got != PhaseRecon {
		t.Errorf("earliestAffectedPhase = %q, want %q", got, PhaseRecon)
	}
}

// TestEarliestAffectedPhase_SingleHostOnlyChangeForcesRecon locks in
// that toggling "scan only this one domain" on a rescan re-runs the
// recon phase -- otherwise a scan resumed/rescanned after flipping
// this on would keep whatever subdomains an earlier recon pass already
// discovered and persisted as assets, silently ignoring the new
// restriction.
func TestEarliestAffectedPhase_SingleHostOnlyChangeForcesRecon(t *testing.T) {
	old := scope.Scope{RootDomain: "example.com"}
	updated := scope.Scope{RootDomain: "example.com", SingleHostOnly: true}
	got := earliestAffectedPhase(old, updated)
	if got != PhaseRecon {
		t.Errorf("earliestAffectedPhase = %q, want %q", got, PhaseRecon)
	}
}

// TestEarliestAffectedPhase_SinglePageURLChangeForcesRecon locks in
// the same rescan-safety guarantee for single-page mode: changing
// (including newly setting or clearing) SinglePageURL must re-run
// recon, otherwise a rescan after narrowing/widening which one page
// this scan is scoped to would keep whatever hostPages an earlier,
// differently-scoped crawl already discovered and persisted.
func TestEarliestAffectedPhase_SinglePageURLChangeForcesRecon(t *testing.T) {
	old := scope.Scope{RootDomain: "example.com"}
	updated := scope.Scope{RootDomain: "example.com", SinglePageURL: "https://example.com/checkout"}
	got := earliestAffectedPhase(old, updated)
	if got != PhaseRecon {
		t.Errorf("earliestAffectedPhase = %q, want %q", got, PhaseRecon)
	}
}

// TestEarliestAffectedPhase_EveryOptInGetsAConsiderEntry is
// TestCreateScanRequest_ToScope_CarriesEveryOptIntoScope's own concern
// (a field existing on scope.Scope but silently unwired into the one
// place that's supposed to handle every field) applied here instead --
// found live (2026-09-22): EnableDirectoryFuzzing, EnableHiddenParamDiscovery,
// EnableVerticalBOLAWriteTest, and EnableCredentialCorrelation all had
// NO consider() entry at all, so flipping any of them on during "Edit
// settings & Resume" silently kept the OLD behavior for every
// already-probed host instead of re-running the phase that setting
// actually affects.
func TestEarliestAffectedPhase_EveryOptInGetsAConsiderEntry(t *testing.T) {
	base := scope.Scope{RootDomain: "example.com"}
	cases := []struct {
		name   string
		update scope.Scope
		want   string
	}{
		{"EnableDirectoryFuzzing", scope.Scope{RootDomain: "example.com", EnableDirectoryFuzzing: true}, PhaseWebEnum},
		{"EnableHiddenParamDiscovery", scope.Scope{RootDomain: "example.com", EnableHiddenParamDiscovery: true}, PhaseWebEnum},
		{"EnableVerticalBOLAWriteTest", scope.Scope{RootDomain: "example.com", EnableVerticalBOLAWriteTest: true}, PhaseAuthCrawl},
		{"EnableCredentialCorrelation", scope.Scope{RootDomain: "example.com", EnableCredentialCorrelation: true}, PhaseProbe},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := earliestAffectedPhase(base, c.update)
			if got != c.want {
				t.Errorf("earliestAffectedPhase after changing %s = %q, want %q", c.name, got, c.want)
			}
		})
	}
}

func TestEarliestAffectedPhase_PicksTheEarliestOfMultipleChanges(t *testing.T) {
	old := scope.Scope{RootDomain: "example.com"}
	updated := scope.Scope{
		RootDomain:     "example.com",
		EnableWPScan:   true, // affects wpscan (index 5)
		EnablePortScan: true, // affects portscan (index 2) -- should win, being earlier
	}
	got := earliestAffectedPhase(old, updated)
	if got != PhasePortScan {
		t.Errorf("earliestAffectedPhase = %q, want %q (the earliest of the two changed fields)", got, PhasePortScan)
	}
}

// TestEarliestAffectedPhase_NilVsEmptySliceIsNotAChange locks in a
// real bug found via a live integration test: Scope.Normalized() turns
// a nil slice into a non-nil, zero-length one (make([]string, 0, 0)),
// so diffing a raw, never-normalized old scope (as loaded straight
// from a stored scan -- AllowPatterns/DenyPatterns nil if never set)
// against an always-normalized new one made an untouched field look
// "changed" under reflect.DeepEqual (nil != []string{}), wrongly
// forcing a resume all the way back to recon even with an edit that
// only touched, say, BOLACredentials. Resume's fix is to diff
// scopeVal.Normalized() rather than the raw scopeVal -- this test
// locks in that exact pattern.
func TestEarliestAffectedPhase_NilVsEmptySliceIsNotAChange(t *testing.T) {
	rawOld := scope.Scope{RootDomain: "example.com"} // AllowPatterns/DenyPatterns nil, as if loaded straight from a hand-written or legacy scope_json
	editedNew := scope.Scope{RootDomain: "example.com"}.Normalized()

	if got := earliestAffectedPhase(rawOld, editedNew); got == "" {
		t.Fatal("test setup is wrong: expected the buggy nil-vs-normalized comparison to actually show a difference here")
	}
	if got := earliestAffectedPhase(rawOld.Normalized(), editedNew); got != "" {
		t.Errorf("expected no forced phase once BOTH sides are normalized before comparing, got %q", got)
	}
}

func TestEarliestAffectedPhase_APIDocsSourceChangeForcesAuthCrawl(t *testing.T) {
	old := scope.Scope{RootDomain: "example.com"}
	updated := scope.Scope{RootDomain: "example.com", APIDocsSource: "https://api.example.com/docs"}
	got := earliestAffectedPhase(old, updated)
	if got != PhaseAuthCrawl {
		t.Errorf("earliestAffectedPhase = %q, want %q", got, PhaseAuthCrawl)
	}
}
