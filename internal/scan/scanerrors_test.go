package scan

import (
	"strings"
	"testing"

	"bbtool/internal/store"
)

func TestToolErrorReport(t *testing.T) {
	nucleiErr := "nuclei: exit status 1 [stderr: [FTL] Could not initialize protocols: There is not enough space on the disk.]"
	notes := []store.SystemNote{
		{Title: "Wildcard DNS detected", Description: "informational"},
		{Title: "Port scan target list truncated", Description: "informational"},
		{Title: "Google dorking skipped", Description: "not configured"},
		{Title: "Vulnerability scan reported an error", Description: nucleiErr},
		{Title: "WPScan reported an error for blog.example.com", Description: "wpscan: exit 4"},
	}
	r := toolErrorReport(notes)
	for _, want := range []string{"2 part(s)", "1. Vulnerability scan reported an error", nucleiErr, "2. WPScan reported an error for blog.example.com", "wpscan: exit 4"} {
		if !strings.Contains(r, want) {
			t.Fatalf("report missing %q:\n%s", want, r)
		}
	}
	for _, bad := range []string{"Wildcard", "truncated", "dorking skipped"} {
		if strings.Contains(r, bad) {
			t.Fatalf("informational note %q counted as an error:\n%s", bad, r)
		}
	}
	if got := toolErrorReport(notes[:3]); got != "" {
		t.Fatalf("informational-only scan must stay completed, got report:\n%s", got)
	}
}

// Every per-host error title the orchestrator writes must be recognized.
func TestIsToolErrorTitle_PrefixesNeedTrailingHost(t *testing.T) {
	for _, title := range []string{"Port scan failed for 1.2.3.4", "Google dorking failed for a.example", "Vulnerability scan skipped"} {
		if !isToolErrorTitle(title) {
			t.Errorf("%q not recognized as a tool error", title)
		}
	}
	if isToolErrorTitle("Port scan failed") || isToolErrorTitle("Vulnerability scan reported an error (old)") {
		t.Error("near-miss title wrongly matched")
	}
}

// Resuming an "error" scan starts at the earliest failed phase, re-queues
// hosts whose tool failed, and drops only the failure notes.
func TestPlanErrorResume(t *testing.T) {
	p := planErrorResume([]store.SystemNote{
		{Title: "Wildcard DNS detected"},
		{Title: "Vulnerability scan reported an error"},
		{Title: "WPScan reported an error for blog.example.com"},
	})
	if p.fromPhase != PhaseWPScan {
		t.Fatalf("fromPhase = %q, want %q", p.fromPhase, PhaseWPScan)
	}
	if len(p.unmark) != 1 || p.unmark[0] != (hostPhase{PhaseWPScan, "blog.example.com"}) {
		t.Fatalf("unmark = %+v", p.unmark)
	}
	if len(p.titles) != 2 {
		t.Fatalf("titles = %v (informational note must be kept)", p.titles)
	}
}
