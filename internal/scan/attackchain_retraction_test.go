package scan

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"bbtool/internal/sse"
	"bbtool/internal/store"
)

// TestUpdateFindingResult_RetractsStaleAttackChain locks in the fix for
// a structural gap found in the 2026-10-19 codebase audit:
// attackchain.DetectChains runs exactly once, at the end of PhaseVuln,
// and is never re-run or invalidated -- so when a finding that fed a
// Critical "combined attack path" chain is later corrected to
// Exploited:false (the exact thing this same session did by hand, four
// separate times, to real false positives found live that evening), the
// chain built from it used to stay in the report unchanged, still
// claiming the same Critical, Exploited:true combined narrative.
func TestUpdateFindingResult_RetractsStaleAttackChain(t *testing.T) {
	st := store.OpenTest(t)
	o := New(st, sse.NewHub())
	ctx := context.Background()
	scanID := "s1"
	if err := st.CreateScan(ctx, store.Scan{
		ID: scanID, TargetDomain: "example.com", ScopeJSON: `{"rootDomain":"example.com"}`,
		Status: store.StatusRunning, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	// Seed the underlying finding a chain was built from -- a nosqli
	// $where injection confirmed, exactly tonight's own real incident
	// shape.
	nosqliID, err := st.InsertFinding(ctx, store.Finding{
		ScanID: scanID, Source: "nosqli", Title: "Boolean-blind MongoDB $where (NoSQL) injection confirmed",
		Severity: "high", Description: "...", Evidence: "...", URL: "https://example.com/", Exploited: true,
	})
	if err != nil {
		t.Fatalf("InsertFinding nosqli: %v", err)
	}
	// A second, unrelated side the chain also referenced -- this one
	// stays genuinely confirmed; only the nosqli side gets corrected.
	bolaID, err := st.InsertFinding(ctx, store.Finding{
		ScanID: scanID, Source: "bolacheck", Title: "Broken object-level authorization confirmed",
		Severity: "medium", Description: "...", Evidence: "...", URL: "https://example.com/api/orders/123", Exploited: true,
	})
	if err != nil {
		t.Fatalf("InsertFinding bolacheck: %v", err)
	}

	// Seed the chain finding itself, in attackchain.evidenceLine's exact
	// real format -- "- #<id> %q (%s): %s" per finding, one line each.
	chainEvidence := fmt.Sprintf("- #%d %q (nosqli): ...\n- #%d %q (bolacheck): ...", nosqliID, "...", bolaID, "...")
	chainID, err := st.InsertFinding(ctx, store.Finding{
		ScanID: scanID, Source: "attackchain", Title: "Authentication bypass + broken object-level authorization on example.com",
		Severity: "critical", Description: "This scan confirmed an authentication bypass and separately confirmed broken object-level authorization...",
		Evidence: chainEvidence, URL: "https://example.com/", Exploited: true,
	})
	if err != nil {
		t.Fatalf("InsertFinding attackchain: %v", err)
	}

	// The exact real-world correction this session performed by hand
	// four times tonight: the nosqli finding turns out to be a false
	// positive (a WAF block page misread as a boolean oracle) and gets
	// downgraded.
	o.updateFindingResult(ctx, scanID, nosqliID, "high", "CORRECTED: false positive, WAF block page.", "...", false)

	findings, err := st.ListFindings(ctx, scanID, "")
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	var chain *store.Finding
	for i := range findings {
		if findings[i].ID == chainID {
			chain = &findings[i]
		}
	}
	if chain == nil {
		t.Fatal("chain finding vanished entirely -- must be retracted in place, never deleted (this project's own standing discipline)")
	}
	if chain.Exploited {
		t.Error("expected the stale chain to be retracted (Exploited=false), got still Exploited=true")
	}
	if !strings.Contains(chain.Description, "RETRACTED") {
		t.Errorf("expected a visible retraction note in the chain's Description, got %q", chain.Description)
	}
	if !strings.Contains(chain.Description, fmt.Sprintf("#%d", nosqliID)) {
		t.Errorf("expected the retraction note to reference the corrected finding's id (#%d), got %q", nosqliID, chain.Description)
	}
}

// TestUpdateFindingResult_DowngradingNonChainFindingLeavesOtherChainsAlone
// proves the fix is narrowly scoped: downgrading a finding that ISN'T
// referenced by any chain must never touch an unrelated chain.
func TestUpdateFindingResult_DowngradingNonChainFindingLeavesOtherChainsAlone(t *testing.T) {
	st := store.OpenTest(t)
	o := New(st, sse.NewHub())
	ctx := context.Background()
	scanID := "s1"
	if err := st.CreateScan(ctx, store.Scan{
		ID: scanID, TargetDomain: "example.com", ScopeJSON: `{"rootDomain":"example.com"}`,
		Status: store.StatusRunning, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	unrelatedID, err := st.InsertFinding(ctx, store.Finding{
		ScanID: scanID, Source: "secretscan", Title: "unrelated finding", Severity: "medium",
		Description: "...", Evidence: "...", URL: "https://example.com/", Exploited: true,
	})
	if err != nil {
		t.Fatalf("InsertFinding unrelated: %v", err)
	}
	chainEvidence := fmt.Sprintf("- #%d %q (ssrf): ...\n- #%d %q (deserialization): ...", 9001, "...", 9002, "...")
	chainID, err := st.InsertFinding(ctx, store.Finding{
		ScanID: scanID, Source: "attackchain", Title: "SSRF reaches an insecure deserialization endpoint",
		Severity: "critical", Description: "...", Evidence: chainEvidence, URL: "https://example.com/", Exploited: true,
	})
	if err != nil {
		t.Fatalf("InsertFinding attackchain: %v", err)
	}

	o.updateFindingResult(ctx, scanID, unrelatedID, "medium", "corrected for an unrelated reason", "...", false)

	findings, err := st.ListFindings(ctx, scanID, "")
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	for i := range findings {
		if findings[i].ID == chainID && !findings[i].Exploited {
			t.Error("an unrelated finding's downgrade must never retract a chain that doesn't reference it")
		}
	}
}
