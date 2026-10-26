package scan

import (
	"strings"
	"testing"

	"bbtool/internal/modules/blindsqli"
)

func TestAutoSqlmapEligible_HappyPath(t *testing.T) {
	f := blindsqli.Finding{
		Title: "Boolean-blind SQL injection confirmed via query parameter id", Exploited: true,
		RawRequest: "GET /?id=1 HTTP/1.1\r\nHost: x\r\n\r\n", URL: "https://x/?id=1",
	}
	name, ok := autoSqlmapEligible(42, f, true)
	if !ok || name != "id" {
		t.Errorf("autoSqlmapEligible() = (%q, %v), want (\"id\", true)", name, ok)
	}
}

func TestAutoSqlmapEligible_RejectsFailedInsert(t *testing.T) {
	f := blindsqli.Finding{Title: "Boolean-blind SQL injection confirmed via query parameter id", Exploited: true, RawRequest: "GET / HTTP/1.1\r\n\r\n"}
	if _, ok := autoSqlmapEligible(0, f, true); ok {
		t.Error("expected findingID=0 (a failed insert) to be rejected")
	}
}

func TestAutoSqlmapEligible_RejectsNotYetExploited(t *testing.T) {
	f := blindsqli.Finding{Title: "Boolean-blind SQL injection confirmed via query parameter id", Exploited: false, RawRequest: "GET / HTTP/1.1\r\n\r\n"}
	if _, ok := autoSqlmapEligible(1, f, true); ok {
		t.Error("expected a not-yet-Exploited finding to be rejected -- sqlmap only goes further on an already-confirmed injection")
	}
}

func TestAutoSqlmapEligible_RejectsMissingRawRequest(t *testing.T) {
	f := blindsqli.Finding{Title: "Boolean-blind SQL injection confirmed via query parameter id", Exploited: true, RawRequest: ""}
	if _, ok := autoSqlmapEligible(1, f, true); ok {
		t.Error("expected a finding with no captured raw request to be rejected -- nothing to replay")
	}
}

func TestAutoSqlmapEligible_RejectsSqlmapNotAvailable(t *testing.T) {
	f := blindsqli.Finding{Title: "Boolean-blind SQL injection confirmed via query parameter id", Exploited: true, RawRequest: "GET / HTTP/1.1\r\n\r\n"}
	if _, ok := autoSqlmapEligible(1, f, false); ok {
		t.Error("expected sqlmap not being installed to be rejected")
	}
}

// TestAutoSqlmapEligible_RejectsPathSegmentFinding proves a URL-path-
// segment SQLi finding (no named parameter for sqlmap's -p flag to
// target) is never eligible -- see blindsqli.ExtractParamName's own
// doc comment.
func TestAutoSqlmapEligible_RejectsPathSegmentFinding(t *testing.T) {
	f := blindsqli.Finding{Title: `Boolean-blind SQL injection confirmed via URL path segment 2 ("123")`, Exploited: true, RawRequest: "GET /a/123 HTTP/1.1\r\n\r\n"}
	if _, ok := autoSqlmapEligible(1, f, true); ok {
		t.Error("expected a path-segment finding (no named parameter) to be rejected")
	}
}

func TestCombineAutoSqlmapDescription_PreservesOriginal(t *testing.T) {
	got := combineAutoSqlmapDescription("bbtool's own original confirmation text.", "sqlmap confirmed it too, current database: shop_db.")
	if !strings.Contains(got, "bbtool's own original confirmation text.") {
		t.Errorf("expected the original description to be preserved, got %q", got)
	}
	if !strings.Contains(got, "shop_db") {
		t.Errorf("expected the sqlmap result to be appended, got %q", got)
	}
}
