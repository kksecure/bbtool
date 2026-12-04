package scan

import (
	"context"
	"fmt"
	"strings"

	"bbtool/internal/store"
)

// toolErrors are the titles (or title prefixes ending in a space, for
// per-host ones -- the rest of the title is the host) of the "system"
// findings that mean part of the scan genuinely FAILED -- a tool crashed,
// errored or could not run, so its results are missing -- with the phase
// that produced each. A scan that recorded any of them must not finish
// as "completed": it finishes as store.StatusError with the full list in
// scans.error, and Resume re-runs from the earliest failed phase.
// Purely informational notes (wildcard DNS, list truncated, Google
// dorking not configured) are deliberately not here.
var toolErrors = []struct{ title, phase string }{
	{"Configured proxy is not reachable", PhaseRecon},
	{"Subdomain enumeration failed", PhaseRecon},
	{"Could not parse the provided API docs source", PhaseRecon},
	{"Port scan skipped", PhasePortScan}, // nmap not installed while port scanning is enabled
	{"Port scan failed for ", PhasePortScan},
	{"Google dorking stopped: API quota exceeded", PhaseDorking},
	{"Google dorking failed for ", PhaseDorking},
	{"WPScan skipped", PhaseWPScan}, // wpscan not installed while WordPress hosts were found
	{"WPScan reported an error for ", PhaseWPScan},
	{"Browser-driven crawl unavailable", PhaseAuthCrawl},
	{"Vulnerability scan skipped", PhaseVuln}, // nuclei not installed
	{"Vulnerability scan reported an error", PhaseVuln},
}

// classifyToolError reports whether title is a tool-failure note, and if
// so the phase it came from and (for per-host titles) the host.
func classifyToolError(title string) (phase, host string, ok bool) {
	for _, t := range toolErrors {
		if title == t.title {
			return t.phase, "", true
		}
		if strings.HasSuffix(t.title, " ") && strings.HasPrefix(title, t.title) {
			return t.phase, strings.TrimPrefix(title, t.title), true
		}
	}
	return "", "", false
}

func isToolErrorTitle(title string) bool {
	_, _, ok := classifyToolError(title)
	return ok
}

// errorResumePlan is what resuming an "error" scan has to redo: start at
// the earliest phase that failed, un-mark the per-host checkpoints of
// hosts whose tool failed (WPScan marks an errored host done so a plain
// resume would skip it), and drop the old failure notes -- the failed
// parts are being retried, and if they fail again they record new ones.
type hostPhase struct{ phase, host string }

type errorResumePlan struct {
	fromPhase string
	unmark    []hostPhase
	titles    []string
}

func planErrorResume(notes []store.SystemNote) errorResumePlan {
	var plan errorResumePlan
	for _, n := range notes {
		phase, host, ok := classifyToolError(n.Title)
		if !ok {
			continue
		}
		if plan.fromPhase == "" || phaseIndex(phase) < phaseIndex(plan.fromPhase) {
			plan.fromPhase = phase
		}
		if host != "" {
			plan.unmark = append(plan.unmark, hostPhase{phase, host})
		}
		plan.titles = append(plan.titles, n.Title)
	}
	return plan
}

// toolErrorReport builds the full error report from a scan's stored
// system notes (so errors from before a resume or restart count too).
// It returns "" when nothing failed.
func toolErrorReport(notes []store.SystemNote) string {
	var lines []string
	for _, n := range notes {
		if !isToolErrorTitle(n.Title) {
			continue
		}
		lines = append(lines, fmt.Sprintf("%d. %s\n%s", len(lines)+1, n.Title, strings.TrimSpace(n.Description)))
	}
	if len(lines) == 0 {
		return ""
	}
	return fmt.Sprintf("The scan ran to the end, but %d part(s) of it FAILED, so their results are missing -- fix the cause and re-run the scan:\n\n%s",
		len(lines), strings.Join(lines, "\n\n"))
}

// scanErrorReport is toolErrorReport for a scan that is still running
// (called right before it would be marked completed).
func (o *Orchestrator) scanErrorReport(ctx context.Context, scanID string) (string, error) {
	notes, err := o.st.ListSystemNotes(ctx, scanID, store.StatusRunning)
	if err != nil {
		return "", err
	}
	return toolErrorReport(notes), nil
}

// ReclassifyErroredScans fixes scans that finished before this check
// existed: a "completed" scan that recorded a tool failure becomes
// StatusError with its full report. Idempotent; call once at startup.
func (o *Orchestrator) ReclassifyErroredScans(ctx context.Context) (int, error) {
	notes, err := o.st.ListSystemNotes(ctx, "", store.StatusCompleted)
	if err != nil {
		return 0, err
	}
	byScan := map[string][]store.SystemNote{}
	var order []string
	for _, n := range notes {
		if _, ok := byScan[n.ScanID]; !ok {
			order = append(order, n.ScanID)
		}
		byScan[n.ScanID] = append(byScan[n.ScanID], n)
	}
	fixed := 0
	for _, id := range order {
		report := toolErrorReport(byScan[id])
		if report == "" {
			continue
		}
		if err := o.st.MarkScanErrored(ctx, id, report); err != nil {
			return fixed, err
		}
		fixed++
	}
	return fixed, nil
}
