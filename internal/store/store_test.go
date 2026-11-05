package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	return OpenTest(t)
}

// TestDeleteScan_CascadesToAssetsAndFindings locks in the actual
// point of DeleteScan: the schema declares ON DELETE CASCADE for both
// assets and findings referencing scans(id), which InnoDB (the engine
// migrate() creates every table with) enforces natively -- without
// that, this delete would leave every asset/finding row orphaned
// instead of actually removing them.
func TestDeleteScan_CascadesToAssetsAndFindings(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	scanID := "scan-1"
	if err := st.CreateScan(ctx, Scan{ID: scanID, TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusCompleted, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	assetID, err := st.UpsertAsset(ctx, Asset{ScanID: scanID, Subdomain: "example.com"})
	if err != nil {
		t.Fatalf("UpsertAsset: %v", err)
	}
	if _, err := st.InsertFinding(ctx, Finding{ScanID: scanID, AssetID: &assetID, Source: "test", Title: "finding 1", Severity: "info"}); err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	found, err := st.DeleteScan(ctx, scanID)
	if err != nil {
		t.Fatalf("DeleteScan: %v", err)
	}
	if !found {
		t.Fatal("expected found=true for an existing scan")
	}

	if _, err := st.GetScan(ctx, scanID); err == nil {
		t.Error("expected the scan itself to be gone")
	}
	assets, err := st.ListAssets(ctx, scanID)
	if err != nil {
		t.Fatalf("ListAssets: %v", err)
	}
	if len(assets) != 0 {
		t.Errorf("expected the asset to be cascade-deleted, got %d remaining: %+v", len(assets), assets)
	}
	findings, err := st.ListFindings(ctx, scanID, "")
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected the finding to be cascade-deleted, got %d remaining: %+v", len(findings), findings)
	}
}

// TestInsertFinding_RoundTripsExploitedFlag locks in that the
// Exploited bool actually survives a real database round trip (stored
// as TINYINT 0/1, scanned back into a Go bool) -- not assumed just
// because the struct field compiles.
func TestInsertFinding_RoundTripsExploitedFlag(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	scanID := "scan-1"
	if err := st.CreateScan(ctx, Scan{ID: scanID, TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusCompleted, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if _, err := st.InsertFinding(ctx, Finding{ScanID: scanID, Source: "test", Title: "exploited one", Severity: "critical", Exploited: true}); err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}
	if _, err := st.InsertFinding(ctx, Finding{ScanID: scanID, Source: "test", Title: "not exploited", Severity: "info", Exploited: false}); err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	findings, err := st.ListFindings(ctx, scanID, "")
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	for _, f := range findings {
		want := f.Title == "exploited one"
		if f.Exploited != want {
			t.Errorf("finding %q: expected Exploited=%v, got %v", f.Title, want, f.Exploited)
		}
	}
}

// TestInsertFinding_SuppressesExactDuplicate locks in the scan-wide
// exact-duplicate guard: a byte-identical finding (same source/title/URL/
// severity/evidence/description/exploited) is not re-inserted, but a
// finding that differs in any identifying field (here, the URL) still is.
func TestInsertFinding_SuppressesExactDuplicate(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	scanID := "scan-dedup"
	if err := st.CreateScan(ctx, Scan{ID: scanID, TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusCompleted, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	f := Finding{ScanID: scanID, Source: "ratelimitcheck", Title: "No rate limiting", Severity: "medium",
		Description: "burst of 10", Evidence: "10 identical requests, statuses: [200...]", URL: "https://x/api/s", Exploited: false}

	id1, err := st.InsertFinding(ctx, f)
	if err != nil {
		t.Fatalf("insert1: %v", err)
	}
	id2, err := st.InsertFinding(ctx, f) // byte-identical -> must be suppressed, returning the existing id
	if err != nil {
		t.Fatalf("insert2: %v", err)
	}
	if id2 != id1 {
		t.Errorf("exact-duplicate finding inserted as a new row (id=%d), want the existing id=%d", id2, id1)
	}

	f2 := f
	f2.URL = "https://x/api/other" // a different URL is a different finding
	id3, err := st.InsertFinding(ctx, f2)
	if err != nil {
		t.Fatalf("insert3: %v", err)
	}
	if id3 == id1 || id3 == 0 {
		t.Errorf("a finding at a different URL must be its own row, got id=%d", id3)
	}

	var n int
	if err := st.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM findings WHERE scan_id=?", scanID).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 2 {
		t.Errorf("expected 2 findings after 3 inserts (one exact duplicate suppressed), got %d", n)
	}
}

// TestFindingScreenshot_RoundTripsAndReportsHasScreenshot locks in
// that a finding's proof-of-execution screenshot survives a real
// database round trip byte-for-byte, that ListFindings' computed
// HasScreenshot flag reflects whether one is actually attached (not
// just whether InsertFindingScreenshot was ever called for ANY
// finding), and that GetFindingScreenshot honestly reports found=false
// for a finding with none.
func TestFindingScreenshot_RoundTripsAndReportsHasScreenshot(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	scanID := "scan-screenshot"
	if err := st.CreateScan(ctx, Scan{ID: scanID, TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusCompleted, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	withID, err := st.InsertFinding(ctx, Finding{ScanID: scanID, Source: "test", Title: "with screenshot", Severity: "critical", Exploited: true})
	if err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}
	if _, err := st.InsertFinding(ctx, Finding{ScanID: scanID, Source: "test", Title: "without screenshot", Severity: "info"}); err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	png := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xde, 0xad, 0xbe, 0xef}
	if err := st.InsertFindingScreenshot(ctx, withID, "image/png", png); err != nil {
		t.Fatalf("InsertFindingScreenshot: %v", err)
	}

	findings, err := st.ListFindings(ctx, scanID, "")
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	for _, f := range findings {
		want := f.Title == "with screenshot"
		if f.HasScreenshot != want {
			t.Errorf("finding %q: expected HasScreenshot=%v, got %v", f.Title, want, f.HasScreenshot)
		}
	}

	data, mimeType, found, err := st.GetFindingScreenshot(ctx, withID)
	if err != nil {
		t.Fatalf("GetFindingScreenshot: %v", err)
	}
	if !found {
		t.Fatal("expected found=true for a finding with a screenshot attached")
	}
	if mimeType != "image/png" {
		t.Errorf("mimeType = %q, want %q", mimeType, "image/png")
	}
	if !bytes.Equal(data, png) {
		t.Errorf("screenshot bytes did not round-trip: got %v, want %v", data, png)
	}

	var withoutID int64
	for _, f := range findings {
		if f.Title == "without screenshot" {
			withoutID = f.ID
		}
	}
	_, _, found, err = st.GetFindingScreenshot(ctx, withoutID)
	if err != nil {
		t.Fatalf("GetFindingScreenshot: %v", err)
	}
	if found {
		t.Error("expected found=false for a finding with no screenshot attached")
	}
}

// TestInsertFinding_RoundTripsRawRequest locks in that a finding's raw
// HTTP request text -- what the "Send to Repeater" feature needs --
// actually survives a real database round trip, and that a finding with
// no raw request captured comes back as "" rather than erroring or
// panicking on a NULL/missing value.
func TestInsertFinding_RoundTripsRawRequest(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	scanID := "scan-rawreq"
	if err := st.CreateScan(ctx, Scan{ID: scanID, TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusCompleted, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	raw := "GET /admin/users HTTP/1.1\r\nHost: example.com\r\n\r\n"
	if _, err := st.InsertFinding(ctx, Finding{ScanID: scanID, Source: "test", Title: "with request", Severity: "high", RawRequest: raw}); err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}
	if _, err := st.InsertFinding(ctx, Finding{ScanID: scanID, Source: "test", Title: "without request", Severity: "info"}); err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	findings, err := st.ListFindings(ctx, scanID, "")
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	for _, f := range findings {
		switch f.Title {
		case "with request":
			if f.RawRequest != raw {
				t.Errorf("expected raw request to round-trip verbatim, got %q", f.RawRequest)
			}
		case "without request":
			if f.RawRequest != "" {
				t.Errorf("expected empty RawRequest, got %q", f.RawRequest)
			}
		}
	}
}

// TestUpdateFindingResult_UpdatesInPlace proves the automatic sqlmap
// hand-to-hand trigger's core requirement: a finding's severity/
// description/evidence/exploited fields can be updated on the SAME row
// (same id), rather than requiring a second, disconnected row the way
// InsertFinding-only ever allowed.
func TestUpdateFindingResult_UpdatesInPlace(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	scanID := "scan-update"
	if err := st.CreateScan(ctx, Scan{ID: scanID, TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusCompleted, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	id, err := st.InsertFinding(ctx, Finding{
		ScanID: scanID, Source: "blindsqli", Title: "Boolean-blind SQL injection confirmed via query parameter id",
		Severity: "high", Description: "original description", Exploited: true,
	})
	if err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	if err := st.UpdateFindingResult(ctx, id, "critical", "original description\n\nsqlmap: current database is shop_db", "full transcript here", true); err != nil {
		t.Fatalf("UpdateFindingResult: %v", err)
	}

	findings, err := st.ListFindings(ctx, scanID, "")
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected UpdateFindingResult to update the SAME row, not add a new one -- got %d findings", len(findings))
	}
	f := findings[0]
	if f.ID != id {
		t.Errorf("expected the same finding id %d, got %d", id, f.ID)
	}
	if f.Severity != "critical" {
		t.Errorf("severity = %q, want critical", f.Severity)
	}
	if !strings.Contains(f.Description, "shop_db") {
		t.Errorf("expected the description to be updated with the sqlmap result, got %q", f.Description)
	}
	if f.Evidence != "full transcript here" {
		t.Errorf("evidence = %q, want %q", f.Evidence, "full transcript here")
	}
	if f.Title != "Boolean-blind SQL injection confirmed via query parameter id" {
		t.Errorf("expected the original title to be left untouched, got %q", f.Title)
	}
}

// TestUpdateFindingResult_UnknownIDReturnsErrNoRows proves a caller can
// tell "nothing was updated" apart from a real DB error.
func TestUpdateFindingResult_UnknownIDReturnsErrNoRows(t *testing.T) {
	st := openTestStore(t)
	if err := st.UpdateFindingResult(context.Background(), 999999, "critical", "x", "y", true); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("expected sql.ErrNoRows for an unknown finding id, got %v", err)
	}
}

func TestDeleteScan_NonexistentReturnsFoundFalse(t *testing.T) {
	st := openTestStore(t)
	found, err := st.DeleteScan(context.Background(), "does-not-exist")
	if err != nil {
		t.Fatalf("DeleteScan: %v", err)
	}
	if found {
		t.Error("expected found=false for a scan id that never existed")
	}
}

// TestDeleteScan_OtherScansUntouched ensures deleting one scan never
// takes another scan's assets/findings with it.
func TestDeleteScan_OtherScansUntouched(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	for _, id := range []string{"scan-a", "scan-b"} {
		if err := st.CreateScan(ctx, Scan{ID: id, TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusCompleted, CreatedAt: time.Now()}); err != nil {
			t.Fatalf("CreateScan(%s): %v", id, err)
		}
		if _, err := st.UpsertAsset(ctx, Asset{ScanID: id, Subdomain: "example.com"}); err != nil {
			t.Fatalf("UpsertAsset(%s): %v", id, err)
		}
	}

	if _, err := st.DeleteScan(ctx, "scan-a"); err != nil {
		t.Fatalf("DeleteScan: %v", err)
	}

	if _, err := st.GetScan(ctx, "scan-b"); err != nil {
		t.Error("expected scan-b to still exist")
	}
	assets, err := st.ListAssets(ctx, "scan-b")
	if err != nil {
		t.Fatalf("ListAssets: %v", err)
	}
	if len(assets) != 1 {
		t.Errorf("expected scan-b's asset to survive, got %d", len(assets))
	}
}

// TestUpdateScanPhase_StampsPhaseStartedAt locks in what Resume relies
// on: every phase transition stamps a fresh phase_started_at, not just
// the phase name.
func TestUpdateScanPhase_StampsPhaseStartedAt(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	before, err := st.GetScanPhaseStartedAt(ctx, "s1")
	if err != nil {
		t.Fatalf("GetScanPhaseStartedAt: %v", err)
	}
	if !before.IsZero() {
		t.Fatalf("expected a zero time before any phase was ever set, got %v", before)
	}

	if err := st.UpdateScanPhase(ctx, "s1", "webenum"); err != nil {
		t.Fatalf("UpdateScanPhase: %v", err)
	}
	after, err := st.GetScanPhaseStartedAt(ctx, "s1")
	if err != nil {
		t.Fatalf("GetScanPhaseStartedAt: %v", err)
	}
	if after.IsZero() {
		t.Fatal("expected a non-zero phase_started_at after UpdateScanPhase")
	}
	if time.Since(after) > time.Minute {
		t.Errorf("expected phase_started_at to be roughly now, got %v", after)
	}
}

// TestGetScan_ExposesPhaseStartedAt locks in the fix for a real gap:
// GetScan/ListScans used to never select phase_started_at at all, so
// the dashboard had no way to show accurate "time in this phase"
// without waiting for a live SSE event -- reopening or refreshing a
// scan's page mid-phase showed 0s elapsed, or let a viewer mistake
// createdAt (which can be hours older, across an earlier cancel/resume
// cycle) for how long the CURRENT phase has actually been running.
func TestGetScan_ExposesPhaseStartedAt(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	fresh, err := st.GetScan(ctx, "s1")
	if err != nil {
		t.Fatalf("GetScan: %v", err)
	}
	if fresh.PhaseStartedAt != nil {
		t.Errorf("expected nil PhaseStartedAt before any phase was ever set, got %v", *fresh.PhaseStartedAt)
	}

	if err := st.UpdateScanPhase(ctx, "s1", "authcrawl"); err != nil {
		t.Fatalf("UpdateScanPhase: %v", err)
	}
	after, err := st.GetScan(ctx, "s1")
	if err != nil {
		t.Fatalf("GetScan: %v", err)
	}
	if after.PhaseStartedAt == nil {
		t.Fatal("expected a non-nil PhaseStartedAt after UpdateScanPhase")
	}
	if time.Since(*after.PhaseStartedAt) > time.Minute {
		t.Errorf("expected PhaseStartedAt to be roughly now, got %v", *after.PhaseStartedAt)
	}
}

// TestFindActiveScanByDomain_FindsRunningOrPendingOnly locks in the
// duplicate-scan guard: a scan of the same domain that's already
// running or pending must be found (so the API can reject starting a
// second one), while a completed/failed/cancelled scan of that same
// domain must NOT count as active.
func TestFindActiveScanByDomain_FindsRunningOrPendingOnly(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	if _, found, err := st.FindActiveScanByDomain(ctx, "example.com"); err != nil {
		t.Fatalf("FindActiveScanByDomain: %v", err)
	} else if found {
		t.Fatal("expected no active scan before any scan exists")
	}

	if err := st.CreateScan(ctx, Scan{ID: "old", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusCompleted, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if _, found, err := st.FindActiveScanByDomain(ctx, "example.com"); err != nil {
		t.Fatalf("FindActiveScanByDomain: %v", err)
	} else if found {
		t.Error("a completed scan must not count as active")
	}

	if err := st.CreateScan(ctx, Scan{ID: "live", TargetDomain: "Example.com", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	sc, found, err := st.FindActiveScanByDomain(ctx, "example.com") // different case on purpose
	if err != nil {
		t.Fatalf("FindActiveScanByDomain: %v", err)
	}
	if !found || sc.ID != "live" {
		t.Errorf("expected to find the running scan case-insensitively, got found=%v id=%q", found, sc.ID)
	}
}

// TestFormatTime_SortsCorrectlyDespiteTrailingZeros locks in a real
// bug: time.RFC3339Nano strips trailing zeros from the fractional-
// seconds field, so a timestamp whose nanosecond component happens to
// end in one or more zeros formats to a SHORTER string than one that
// doesn't -- which breaks plain lexicographic string comparison
// (exactly what DeleteFindingsSince's SQL "created_at >= ?" does)
// for two timestamps in real chronological order. formatTime must
// produce a fixed-width string so this can never happen.
func TestFormatTime_SortsCorrectlyDespiteTrailingZeros(t *testing.T) {
	earlier := time.Date(2026, 9, 11, 20, 11, 25, 500000000, time.UTC) // ends in zeros -- RFC3339Nano would print ".5"
	later := time.Date(2026, 9, 11, 20, 11, 25, 500000001, time.UTC)

	s0, s1 := formatTime(earlier), formatTime(later)
	if s0 >= s1 {
		t.Fatalf("expected formatTime(earlier) < formatTime(later) as plain strings, got %q >= %q", s0, s1)
	}

	// Confirm it still parses correctly via the same time.RFC3339Nano
	// layout used everywhere else in this package to READ these strings
	// back -- the fix must not require touching any parsing code.
	parsed, err := time.Parse(time.RFC3339Nano, s0)
	if err != nil {
		t.Fatalf("time.Parse(time.RFC3339Nano, %q): %v", s0, err)
	}
	if !parsed.Equal(earlier) {
		t.Errorf("round-trip mismatch: parsed %v, want %v", parsed, earlier)
	}
}

// TestHostPhaseProgress_RoundTripsAndClears locks in the mechanism
// behind letting Resume skip already-finished hosts within a phase
// instead of only skipping whole phases: MarkHostPhaseDone records a
// host as done, CompletedHostsForPhase reports it back, it's scoped
// per phase (marking it done for one phase doesn't leak into another),
// and ClearHostPhaseProgress wipes it (the edit-and-resume path).
func TestHostPhaseProgress_RoundTripsAndClears(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	done, err := st.CompletedHostsForPhase(ctx, "s1", "authcrawl")
	if err != nil {
		t.Fatalf("CompletedHostsForPhase: %v", err)
	}
	if len(done) != 0 {
		t.Fatalf("expected no completed hosts yet, got %v", done)
	}

	if err := st.MarkHostPhaseDone(ctx, "s1", "authcrawl", "www.example.com"); err != nil {
		t.Fatalf("MarkHostPhaseDone: %v", err)
	}
	if err := st.MarkHostPhaseDone(ctx, "s1", "authcrawl", "api.example.com"); err != nil {
		t.Fatalf("MarkHostPhaseDone: %v", err)
	}
	// Re-marking an already-done host must be a harmless no-op, not an error.
	if err := st.MarkHostPhaseDone(ctx, "s1", "authcrawl", "www.example.com"); err != nil {
		t.Fatalf("MarkHostPhaseDone (re-mark): %v", err)
	}

	done, err = st.CompletedHostsForPhase(ctx, "s1", "authcrawl")
	if err != nil {
		t.Fatalf("CompletedHostsForPhase: %v", err)
	}
	if len(done) != 2 || !done["www.example.com"] || !done["api.example.com"] {
		t.Fatalf("expected exactly {www.example.com, api.example.com}, got %v", done)
	}

	// Scoped per phase: a different phase name sees nothing.
	doneOtherPhase, err := st.CompletedHostsForPhase(ctx, "s1", "webenum")
	if err != nil {
		t.Fatalf("CompletedHostsForPhase (webenum): %v", err)
	}
	if len(doneOtherPhase) != 0 {
		t.Errorf("expected authcrawl progress not to leak into webenum, got %v", doneOtherPhase)
	}

	if err := st.ClearHostPhaseProgress(ctx, "s1", "authcrawl"); err != nil {
		t.Fatalf("ClearHostPhaseProgress: %v", err)
	}
	done, err = st.CompletedHostsForPhase(ctx, "s1", "authcrawl")
	if err != nil {
		t.Fatalf("CompletedHostsForPhase after clear: %v", err)
	}
	if len(done) != 0 {
		t.Errorf("expected no completed hosts after ClearHostPhaseProgress, got %v", done)
	}
}

// TestPageProgress_RoundTripsAndClears locks in the general,
// phase-parameterized page-level resume mechanism (see page_progress's
// own migration comment for why this is separate from crawl_progress):
// MarkPageProgress persists that a page's WHOLE battery of checks for
// one phase is done, CompletedPagesForPhase hands that back for a
// resumed loop to skip, HostsWithPageProgress finds every host with any
// partial progress at all (for Resume's own finding-preservation), and
// it's correctly scoped per PHASE (the same host+url under a different
// phase name is untouched).
func TestPageProgress_RoundTripsAndClears(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	done, err := st.CompletedPagesForPhase(ctx, "s1", "vuln", "example.com")
	if err != nil {
		t.Fatalf("CompletedPagesForPhase: %v", err)
	}
	if len(done) != 0 {
		t.Fatalf("expected no completed pages yet, got %v", done)
	}

	if err := st.MarkPageProgress(ctx, "s1", "vuln", "example.com", "https://example.com/a"); err != nil {
		t.Fatalf("MarkPageProgress a: %v", err)
	}
	if err := st.MarkPageProgress(ctx, "s1", "vuln", "example.com", "https://example.com/a"); err != nil {
		t.Fatalf("MarkPageProgress a (re-mark): %v", err)
	}

	done, err = st.CompletedPagesForPhase(ctx, "s1", "vuln", "example.com")
	if err != nil {
		t.Fatalf("CompletedPagesForPhase: %v", err)
	}
	if len(done) != 1 || !done["https://example.com/a"] {
		t.Errorf("expected only /a done, got %v", done)
	}

	// Scoped per phase: a different phase name sees nothing for the
	// same host+url.
	doneOtherPhase, err := st.CompletedPagesForPhase(ctx, "s1", "authcrawl", "example.com")
	if err != nil {
		t.Fatalf("CompletedPagesForPhase (authcrawl): %v", err)
	}
	if len(doneOtherPhase) != 0 {
		t.Errorf("expected vuln progress not to leak into authcrawl, got %v", doneOtherPhase)
	}

	hosts, err := st.HostsWithPageProgress(ctx, "s1", "vuln")
	if err != nil {
		t.Fatalf("HostsWithPageProgress: %v", err)
	}
	if !hosts["example.com"] {
		t.Errorf("expected example.com in HostsWithPageProgress, got %v", hosts)
	}

	if err := st.ClearPageProgress(ctx, "s1", "vuln", "example.com"); err != nil {
		t.Fatalf("ClearPageProgress: %v", err)
	}
	done, err = st.CompletedPagesForPhase(ctx, "s1", "vuln", "example.com")
	if err != nil {
		t.Fatalf("CompletedPagesForPhase after clear: %v", err)
	}
	if len(done) != 0 {
		t.Errorf("expected no progress after ClearPageProgress, got %v", done)
	}
}

// TestCrawlProgress_RoundTripsAndClears locks in the page-granular
// crawl-resume mechanism (see authcrawl.CrawlResumeState's own doc
// comment for why it exists): MarkCrawlQueued/MarkCrawlVisited persist
// a crawl's own BFS state, CrawlResumeState hands it back in the right
// shape for a resumed Crawl() call to seed itself with, and a 'visited'
// row is never accidentally downgraded back to 'queued' if it's
// rediscovered as a link on some other page.
func TestCrawlProgress_RoundTripsAndClears(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	visited, queue, err := st.CrawlResumeState(ctx, "s1", "example.com")
	if err != nil {
		t.Fatalf("CrawlResumeState: %v", err)
	}
	if len(visited) != 0 || len(queue) != 0 {
		t.Fatalf("expected no progress yet, got visited=%v queue=%v", visited, queue)
	}

	if err := st.MarkCrawlQueued(ctx, "s1", "example.com", "https://example.com/a", 1); err != nil {
		t.Fatalf("MarkCrawlQueued a: %v", err)
	}
	if err := st.MarkCrawlQueued(ctx, "s1", "example.com", "https://example.com/b", 2); err != nil {
		t.Fatalf("MarkCrawlQueued b: %v", err)
	}
	if err := st.MarkCrawlVisited(ctx, "s1", "example.com", "https://example.com/a"); err != nil {
		t.Fatalf("MarkCrawlVisited a: %v", err)
	}

	visited, queue, err = st.CrawlResumeState(ctx, "s1", "example.com")
	if err != nil {
		t.Fatalf("CrawlResumeState: %v", err)
	}
	if len(visited) != 1 || !visited["https://example.com/a"] {
		t.Errorf("expected only /a visited, got %v", visited)
	}
	if len(queue) != 1 || queue[0] != "https://example.com/b" {
		t.Errorf("expected queue=[/b], got %v", queue)
	}

	// Rediscovering an already-VISITED url as a link must not downgrade
	// it back to 'queued' -- INSERT IGNORE's whole point.
	if err := st.MarkCrawlQueued(ctx, "s1", "example.com", "https://example.com/a", 3); err != nil {
		t.Fatalf("MarkCrawlQueued (rediscovered a): %v", err)
	}
	visited, queue, err = st.CrawlResumeState(ctx, "s1", "example.com")
	if err != nil {
		t.Fatalf("CrawlResumeState: %v", err)
	}
	if !visited["https://example.com/a"] {
		t.Errorf("expected /a to remain visited after being rediscovered as a link, got %v / %v", visited, queue)
	}

	hosts, err := st.HostsWithCrawlProgress(ctx, "s1")
	if err != nil {
		t.Fatalf("HostsWithCrawlProgress: %v", err)
	}
	if !hosts["example.com"] {
		t.Errorf("expected example.com in HostsWithCrawlProgress, got %v", hosts)
	}

	if err := st.ClearCrawlProgress(ctx, "s1", "example.com"); err != nil {
		t.Fatalf("ClearCrawlProgress: %v", err)
	}
	visited, queue, err = st.CrawlResumeState(ctx, "s1", "example.com")
	if err != nil {
		t.Fatalf("CrawlResumeState after clear: %v", err)
	}
	if len(visited) != 0 || len(queue) != 0 {
		t.Errorf("expected no progress after ClearCrawlProgress, got visited=%v queue=%v", visited, queue)
	}
}

// TestDeleteFindingsSince_OnlyRemovesFindingsAtOrAfterCutoff proves the
// exact mechanism Resume depends on: findings from a phase that
// already completed (persisted before the cutoff) survive, while
// findings left behind by an interrupted attempt of the phase being
// re-run (persisted at or after the cutoff) are removed.
func TestDeleteFindingsSince_OnlyRemovesFindingsAtOrAfterCutoff(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	if _, err := st.InsertFinding(ctx, Finding{ScanID: "s1", Source: "webenum", Title: "from a completed phase", Severity: "info"}); err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	time.Sleep(10 * time.Millisecond)
	cutoff := time.Now().UTC()
	time.Sleep(10 * time.Millisecond)

	if _, err := st.InsertFinding(ctx, Finding{ScanID: "s1", Source: "vuln", Title: "from the interrupted attempt", Severity: "info"}); err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	if err := st.DeleteFindingsSince(ctx, "s1", cutoff); err != nil {
		t.Fatalf("DeleteFindingsSince: %v", err)
	}

	findings, err := st.ListFindings(ctx, "s1", "")
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(findings) != 1 || findings[0].Title != "from a completed phase" {
		t.Fatalf("expected only the pre-cutoff finding to survive, got %+v", findings)
	}
}

// TestScanTargets_AddListDedupe proves the round-trip a resumed scan
// depends on to recover extra vulnerability-scan targets discovered by
// phases that already completed and are therefore skipped, not re-run.
func TestScanTargets_AddListDedupe(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	for _, u := range []string{"https://example.com/a?x=1", "https://example.com/b?y=1", "https://example.com/a?x=1"} {
		if err := st.AddScanTarget(ctx, "s1", u); err != nil {
			t.Fatalf("AddScanTarget(%s): %v", u, err)
		}
	}

	targets, err := st.ListScanTargets(ctx, "s1")
	if err != nil {
		t.Fatalf("ListScanTargets: %v", err)
	}
	if len(targets) != 2 {
		t.Fatalf("expected 2 deduped targets, got %d: %v", len(targets), targets)
	}
}

// TestDeleteScan_CascadesToScanTargets ensures scan_targets rows are
// covered by the same cascade-delete guarantee as assets/findings.
func TestDeleteScan_CascadesToScanTargets(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusCompleted, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if err := st.AddScanTarget(ctx, "s1", "https://example.com/a"); err != nil {
		t.Fatalf("AddScanTarget: %v", err)
	}
	if _, err := st.DeleteScan(ctx, "s1"); err != nil {
		t.Fatalf("DeleteScan: %v", err)
	}
	targets, err := st.ListScanTargets(ctx, "s1")
	if err != nil {
		t.Fatalf("ListScanTargets: %v", err)
	}
	if len(targets) != 0 {
		t.Errorf("expected scan_targets to be cascade-deleted with the scan, got %v", targets)
	}
}

// TestAddLog_ListLogs_RoundTripsInOrder locks in the whole point of
// persisting Activity lines: they come back in the order they were
// logged (by insertion id, not created_at -- two lines logged in the
// same millisecond are otherwise unorderable) and with the same
// message/timestamp shape the live SSE "log" event already uses.
func TestAddLog_ListLogs_RoundTripsInOrder(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	messages := []string{"recon: starting", "probe: resolving example.com", "webenum: checking /admin"}
	for _, m := range messages {
		if err := st.AddLog(ctx, "s1", m, time.Now()); err != nil {
			t.Fatalf("AddLog(%s): %v", m, err)
		}
	}

	logs, err := st.ListLogs(ctx, "s1", 0)
	if err != nil {
		t.Fatalf("ListLogs: %v", err)
	}
	if len(logs) != len(messages) {
		t.Fatalf("expected %d log(s), got %d: %+v", len(messages), len(logs), logs)
	}
	for i, m := range messages {
		if logs[i].Message != m {
			t.Errorf("log %d: expected message %q, got %q", i, m, logs[i].Message)
		}
		if logs[i].At == 0 {
			t.Errorf("log %d: expected a nonzero timestamp", i)
		}
	}
}

// TestListLogs_LimitReturnsMostRecentInChronologicalOrder is the
// regression test for the view-killing bug a runaway-logging scan (a
// since-fixed crawler-trap bug piled up millions of scan_logs rows for
// one scan, see store.ListLogs' own doc comment) exposed: a limit must
// return the TAIL of the history (the most recent lines, what an
// Activity view actually wants), not an arbitrary/oldest-first slice,
// and must still hand them back oldest-first so the view doesn't need
// its own re-sort.
func TestListLogs_LimitReturnsMostRecentInChronologicalOrder(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	messages := []string{"one", "two", "three", "four", "five"}
	for _, m := range messages {
		if err := st.AddLog(ctx, "s1", m, time.Now()); err != nil {
			t.Fatalf("AddLog(%s): %v", m, err)
		}
	}

	logs, err := st.ListLogs(ctx, "s1", 2)
	if err != nil {
		t.Fatalf("ListLogs: %v", err)
	}
	want := []string{"four", "five"}
	if len(logs) != len(want) {
		t.Fatalf("expected %d log(s), got %d: %+v", len(want), len(logs), logs)
	}
	for i, m := range want {
		if logs[i].Message != m {
			t.Errorf("log %d: expected message %q, got %q", i, m, logs[i].Message)
		}
	}
}

// TestDeleteScan_CascadesToScanLogs ensures scan_logs rows are covered
// by the same cascade-delete guarantee as assets/findings/scan_targets.
func TestDeleteScan_CascadesToScanLogs(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusCompleted, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if err := st.AddLog(ctx, "s1", "recon: starting", time.Now()); err != nil {
		t.Fatalf("AddLog: %v", err)
	}
	if _, err := st.DeleteScan(ctx, "s1"); err != nil {
		t.Fatalf("DeleteScan: %v", err)
	}
	logs, err := st.ListLogs(ctx, "s1", 0)
	if err != nil {
		t.Fatalf("ListLogs: %v", err)
	}
	if len(logs) != 0 {
		t.Errorf("expected scan_logs to be cascade-deleted with the scan, got %v", logs)
	}
}

// TestDeleteFindingsSinceExcept_PreservesKeptAssetsButNotOthers is the
// regression test for the bug per-host resume would otherwise
// introduce: without keepAssetIDs, DeleteFindingsSince wipes every
// finding since cutoff, including ones from a host already marked done
// (MarkHostPhaseDone) that a resume is about to SKIP rather than
// regenerate -- permanently losing them. DeleteFindingsSinceExcept must
// preserve exactly the kept asset's findings, still delete every other
// post-cutoff finding (both a different asset's and a host-less one),
// and leave pre-cutoff findings alone either way.
func TestDeleteFindingsSinceExcept_PreservesKeptAssetsButNotOthers(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	keepAsset, err := st.UpsertAsset(ctx, Asset{ScanID: "s1", Subdomain: "done.example.com"})
	if err != nil {
		t.Fatalf("UpsertAsset(keep): %v", err)
	}
	dropAsset, err := st.UpsertAsset(ctx, Asset{ScanID: "s1", Subdomain: "interrupted.example.com"})
	if err != nil {
		t.Fatalf("UpsertAsset(drop): %v", err)
	}

	if _, err := st.InsertFinding(ctx, Finding{ScanID: "s1", AssetID: &keepAsset, Source: "webenum", Title: "before cutoff", Severity: "info"}); err != nil {
		t.Fatalf("InsertFinding(pre-cutoff): %v", err)
	}

	time.Sleep(10 * time.Millisecond)
	cutoff := time.Now().UTC()
	time.Sleep(10 * time.Millisecond)

	if _, err := st.InsertFinding(ctx, Finding{ScanID: "s1", AssetID: &keepAsset, Source: "webenum", Title: "already-done host, must survive", Severity: "info"}); err != nil {
		t.Fatalf("InsertFinding(keep): %v", err)
	}
	if _, err := st.InsertFinding(ctx, Finding{ScanID: "s1", AssetID: &dropAsset, Source: "webenum", Title: "interrupted host, must be wiped", Severity: "info"}); err != nil {
		t.Fatalf("InsertFinding(drop): %v", err)
	}
	if _, err := st.InsertFinding(ctx, Finding{ScanID: "s1", Source: "tickettrick", Title: "host-less, must be wiped", Severity: "info"}); err != nil {
		t.Fatalf("InsertFinding(host-less): %v", err)
	}

	if err := st.DeleteFindingsSinceExcept(ctx, "s1", cutoff, []int64{keepAsset}); err != nil {
		t.Fatalf("DeleteFindingsSinceExcept: %v", err)
	}

	findings, err := st.ListFindings(ctx, "s1", "")
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	var titles []string
	for _, f := range findings {
		titles = append(titles, f.Title)
	}
	if len(findings) != 2 {
		t.Fatalf("expected exactly 2 surviving findings (pre-cutoff + kept-asset), got %d: %v", len(findings), titles)
	}
	want := map[string]bool{"before cutoff": true, "already-done host, must survive": true}
	for _, ti := range titles {
		if !want[ti] {
			t.Errorf("unexpected surviving finding %q", ti)
		}
	}
}

// TestDeleteFindingsSince_NeverDeletesExploitedFindings is the
// regression test for a real live incident: resuming a single-host
// scan cancelled mid-"vuln"-phase deleted an already-confirmed SQL
// injection AND reflected XSS finding, because the host hadn't been
// marked fully done for that phase yet (so keepAssetIDs came back
// empty and DeleteFindingsSinceExcept fell back to plain
// DeleteFindingsSince, wiping the whole phase's output for that host).
// A finding this project already independently confirmed (Exploited:
// true) must survive resume cleanup regardless of cutoff or asset --
// it was real before the scan got interrupted, and being interrupted
// afterward doesn't change that. Only the non-exploited findings from
// the same interrupted attempt should be cleaned up.
func TestDeleteFindingsSince_NeverDeletesExploitedFindings(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	time.Sleep(10 * time.Millisecond)
	cutoff := time.Now().UTC()
	time.Sleep(10 * time.Millisecond)

	if _, err := st.InsertFinding(ctx, Finding{
		ScanID: "s1", Source: "blindsqli", Title: "Confirmed SQL injection", Severity: "high", Exploited: true,
	}); err != nil {
		t.Fatalf("InsertFinding(exploited): %v", err)
	}
	if _, err := st.InsertFinding(ctx, Finding{
		ScanID: "s1", Source: "webenum", Title: "an inconclusive attempt from the interrupted run", Severity: "info", Exploited: false,
	}); err != nil {
		t.Fatalf("InsertFinding(non-exploited): %v", err)
	}

	// Plain DeleteFindingsSince, the exact path a single-host resume
	// falls back to when the host was never marked done for the phase.
	if err := st.DeleteFindingsSince(ctx, "s1", cutoff); err != nil {
		t.Fatalf("DeleteFindingsSince: %v", err)
	}

	findings, err := st.ListFindings(ctx, "s1", "")
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(findings) != 1 || findings[0].Title != "Confirmed SQL injection" || !findings[0].Exploited {
		t.Fatalf("expected only the exploited finding to survive, got %+v", findings)
	}
}

// TestDeleteFindingsSinceExcept_NeverDeletesExploitedFindings is
// TestDeleteFindingsSince_NeverDeletesExploitedFindings's counterpart
// for the keepAssetIDs path -- an exploited finding on a DROPPED asset
// (one NOT in keepAssetIDs, i.e. a host whose attempt genuinely was
// interrupted) must still survive, not just one on a kept asset.
func TestDeleteFindingsSinceExcept_NeverDeletesExploitedFindings(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	keepAsset, err := st.UpsertAsset(ctx, Asset{ScanID: "s1", Subdomain: "done.example.com"})
	if err != nil {
		t.Fatalf("UpsertAsset(keep): %v", err)
	}
	dropAsset, err := st.UpsertAsset(ctx, Asset{ScanID: "s1", Subdomain: "interrupted.example.com"})
	if err != nil {
		t.Fatalf("UpsertAsset(drop): %v", err)
	}

	time.Sleep(10 * time.Millisecond)
	cutoff := time.Now().UTC()
	time.Sleep(10 * time.Millisecond)

	if _, err := st.InsertFinding(ctx, Finding{
		ScanID: "s1", AssetID: &dropAsset, Source: "reflectedxss", Title: "Confirmed reflected XSS", Severity: "critical", Exploited: true,
	}); err != nil {
		t.Fatalf("InsertFinding(exploited on dropped asset): %v", err)
	}
	if _, err := st.InsertFinding(ctx, Finding{
		ScanID: "s1", AssetID: &dropAsset, Source: "webenum", Title: "inconclusive, interrupted host", Severity: "info", Exploited: false,
	}); err != nil {
		t.Fatalf("InsertFinding(non-exploited on dropped asset): %v", err)
	}

	if err := st.DeleteFindingsSinceExcept(ctx, "s1", cutoff, []int64{keepAsset}); err != nil {
		t.Fatalf("DeleteFindingsSinceExcept: %v", err)
	}

	findings, err := st.ListFindings(ctx, "s1", "")
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(findings) != 1 || findings[0].Title != "Confirmed reflected XSS" || !findings[0].Exploited {
		t.Fatalf("expected only the exploited finding (even on the dropped asset) to survive, got %+v", findings)
	}
}

// TestCheckProgress_RoundTripsAndClears locks in the per-check
// granularity a page's own formchecks battery relies on for both an
// ordinary interrupted-scan resume AND the Skip/Start-Again feature:
// MarkCheckProgress/CompletedChecksForPage let a resumed page redo only
// whichever checks never finished, and ClearCheckProgressForPage wipes
// that detail once the whole page itself is marked done.
func TestCheckProgress_RoundTripsAndClears(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	done, err := st.CompletedChecksForPage(ctx, "s1", "vuln", "example.com", "https://example.com/a")
	if err != nil {
		t.Fatalf("CompletedChecksForPage: %v", err)
	}
	if len(done) != 0 {
		t.Fatalf("expected no completed checks yet, got %v", done)
	}

	if err := st.MarkCheckProgress(ctx, "s1", "vuln", "example.com", "https://example.com/a", "blindsqli"); err != nil {
		t.Fatalf("MarkCheckProgress blindsqli: %v", err)
	}
	if err := st.MarkCheckProgress(ctx, "s1", "vuln", "example.com", "https://example.com/a", "blindsqli"); err != nil {
		t.Fatalf("MarkCheckProgress blindsqli (re-mark): %v", err)
	}
	if err := st.MarkCheckProgress(ctx, "s1", "vuln", "example.com", "https://example.com/a", "hpp"); err != nil {
		t.Fatalf("MarkCheckProgress hpp: %v", err)
	}

	done, err = st.CompletedChecksForPage(ctx, "s1", "vuln", "example.com", "https://example.com/a")
	if err != nil {
		t.Fatalf("CompletedChecksForPage: %v", err)
	}
	if len(done) != 2 || !done["blindsqli"] || !done["hpp"] {
		t.Errorf("expected blindsqli+hpp done, got %v", done)
	}

	// Scoped per URL: a different page on the same host sees nothing.
	doneOtherPage, err := st.CompletedChecksForPage(ctx, "s1", "vuln", "example.com", "https://example.com/b")
	if err != nil {
		t.Fatalf("CompletedChecksForPage (other page): %v", err)
	}
	if len(doneOtherPage) != 0 {
		t.Errorf("expected no check progress to leak into a different page, got %v", doneOtherPage)
	}

	if err := st.ClearCheckProgressForPage(ctx, "s1", "vuln", "example.com", "https://example.com/a"); err != nil {
		t.Fatalf("ClearCheckProgressForPage: %v", err)
	}
	done, err = st.CompletedChecksForPage(ctx, "s1", "vuln", "example.com", "https://example.com/a")
	if err != nil {
		t.Fatalf("CompletedChecksForPage after clear: %v", err)
	}
	if len(done) != 0 {
		t.Errorf("expected no check progress after ClearCheckProgressForPage, got %v", done)
	}
}

// TestPageSkip_RoundTripsAndClears locks in the Skip feature's own
// durable state: MarkPageSkipped/SkippedPagesForHost back the Live
// Activity view's one-way Skip button (re-marking the same URL is a
// harmless no-op, not a second row), and AllSkippedPages is what a
// fresh page load hydrates its button state from across every host in
// the scan.
func TestPageSkip_RoundTripsAndClears(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	skipped, err := st.SkippedPagesForHost(ctx, "s1", "example.com")
	if err != nil {
		t.Fatalf("SkippedPagesForHost: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("expected nothing skipped yet, got %v", skipped)
	}

	if err := st.MarkPageSkipped(ctx, "s1", "example.com", "https://example.com/a"); err != nil {
		t.Fatalf("MarkPageSkipped: %v", err)
	}
	if err := st.MarkPageSkipped(ctx, "s1", "example.com", "https://example.com/a"); err != nil {
		t.Fatalf("MarkPageSkipped (re-mark): %v", err)
	}

	skipped, err = st.SkippedPagesForHost(ctx, "s1", "example.com")
	if err != nil {
		t.Fatalf("SkippedPagesForHost: %v", err)
	}
	if len(skipped) != 1 || !skipped["https://example.com/a"] {
		t.Errorf("expected only /a skipped, got %v", skipped)
	}

	// Scoped per host: a different host on the same scan sees nothing.
	skippedOtherHost, err := st.SkippedPagesForHost(ctx, "s1", "other.example.com")
	if err != nil {
		t.Fatalf("SkippedPagesForHost (other host): %v", err)
	}
	if len(skippedOtherHost) != 0 {
		t.Errorf("expected no skip state to leak into a different host, got %v", skippedOtherHost)
	}

	if err := st.MarkPageSkipped(ctx, "s1", "other.example.com", "https://other.example.com/z"); err != nil {
		t.Fatalf("MarkPageSkipped (other host): %v", err)
	}
	all, err := st.AllSkippedPages(ctx, "s1")
	if err != nil {
		t.Fatalf("AllSkippedPages: %v", err)
	}
	if len(all) != 2 || !all["https://example.com/a"] || !all["https://other.example.com/z"] {
		t.Errorf("expected both hosts' skipped pages, got %v", all)
	}
}

