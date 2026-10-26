package report

import (
	"strings"
	"testing"
	"time"

	"bbtool/internal/store"
)

func sampleScan() store.Scan {
	return store.Scan{ID: "s1", TargetDomain: "example.com", Status: "completed", CreatedAt: time.Now()}
}

func TestHTML_MarksExploitedFindingDistinctly(t *testing.T) {
	findings := []store.Finding{
		{Title: "Confirmed bypass", Severity: "critical", Source: "middlewarebypass", Exploited: true},
		{Title: "Heuristic observation", Severity: "info", Source: "webenum", Exploited: false},
	}
	out := HTML(sampleScan(), nil, findings, nil)

	if !strings.Contains(out, `class="finding exploited"`) {
		t.Errorf("expected the exploited finding to get the exploited CSS class, got:\n%s", out)
	}
	if !strings.Contains(out, "CONFIRMED EXPLOITED") {
		t.Errorf("expected an exploited badge in the output, got:\n%s", out)
	}
	if !strings.Contains(out, "1 CONFIRMED EXPLOITED") {
		t.Errorf("expected the summary to count exactly 1 confirmed-exploited finding, got:\n%s", out)
	}
	if strings.Count(out, `class="finding exploited"`) != 1 {
		t.Errorf("expected exactly one exploited finding div, the heuristic one must not be marked, got:\n%s", out)
	}
}

func TestMarkdown_MarksExploitedFindingDistinctly(t *testing.T) {
	findings := []store.Finding{
		{Title: "Confirmed bypass", Severity: "critical", Source: "middlewarebypass", Exploited: true},
		{Title: "Heuristic observation", Severity: "info", Source: "webenum", Exploited: false},
	}
	out := Markdown(sampleScan(), nil, findings, nil)

	if !strings.Contains(out, "Confirmed bypass -- **[CONFIRMED EXPLOITED]**") {
		t.Errorf("expected the exploited finding's heading to carry the marker, got:\n%s", out)
	}
	if strings.Contains(out, "Heuristic observation -- **[CONFIRMED EXPLOITED]**") {
		t.Errorf("expected the non-exploited finding NOT to carry the marker, got:\n%s", out)
	}
	if !strings.Contains(out, "Confirmed exploited: 1") {
		t.Errorf("expected the summary to count exactly 1 confirmed-exploited finding, got:\n%s", out)
	}
}

func TestHTML_NoExploitedBadgeWhenNoneConfirmed(t *testing.T) {
	findings := []store.Finding{
		{Title: "Heuristic observation", Severity: "info", Source: "webenum", Exploited: false},
	}
	out := HTML(sampleScan(), nil, findings, nil)
	if strings.Contains(out, "CONFIRMED EXPLOITED") {
		t.Errorf("expected no exploited badge/summary when nothing was confirmed exploited, got:\n%s", out)
	}
}
