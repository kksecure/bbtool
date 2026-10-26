package scan

import (
	"context"
	"testing"

	"bbtool/internal/sse"
	"bbtool/internal/store"
)

// TestSkipPage_TakesEffectImmediatelyViaLiveCache locks in the whole
// point of the in-memory skippedPages cache: a check already mid-flight
// via runCheck must see a Skip the very next time it asks, without a DB
// round trip, and loadSkippedPages must correctly hydrate that cache
// from a page_skip row recorded before this host's battery ever started
// (the "skipped pre-emptively, before the scan reached this page"
// case).
func TestSkipPage_TakesEffectImmediatelyViaLiveCache(t *testing.T) {
	st := store.OpenTest(t)
	o := New(st, sse.NewHub())
	ctx := context.Background()
	if err := st.CreateScan(ctx, store.Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: store.StatusRunning}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	completed := map[string]bool{}
	if !o.runCheck("s1", "example.com", "https://example.com/a", "blindsqli", completed) {
		t.Fatalf("expected runCheck to allow an unskipped, not-yet-done check")
	}

	if err := o.SkipPage(ctx, "s1", "example.com", "https://example.com/a"); err != nil {
		t.Fatalf("SkipPage: %v", err)
	}

	if o.runCheck("s1", "example.com", "https://example.com/a", "hpp", completed) {
		t.Errorf("expected runCheck to refuse a check on a page skipped moments ago, mid-battery")
	}
	// A different page on the same host must be entirely unaffected.
	if !o.runCheck("s1", "example.com", "https://example.com/b", "hpp", completed) {
		t.Errorf("expected runCheck to still allow checks on a page that was never skipped")
	}

	// Pre-emptive skip: a brand new Orchestrator (simulating a server
	// restart) must still honor a skip recorded before this host's
	// battery even started, once loadSkippedPages hydrates it.
	o2 := New(st, sse.NewHub())
	if o2.isPageSkipped("s1", "example.com", "https://example.com/a") {
		t.Fatalf("expected isPageSkipped to be false before loadSkippedPages hydrates the cache")
	}
	o2.loadSkippedPages(ctx, "s1", "example.com")
	if !o2.isPageSkipped("s1", "example.com", "https://example.com/a") {
		t.Errorf("expected loadSkippedPages to hydrate the earlier Skip from the durable page_skip table")
	}

	// Skip is one-way/permanent -- there is no "Start Again". Once
	// skipped, it stays skipped for the rest of this scan, even across
	// a fresh Orchestrator (server restart) re-hydrating from the same
	// durable row.
	if !o2.isPageSkipped("s1", "example.com", "https://example.com/a") {
		t.Errorf("expected a skip to remain in effect permanently -- there is no unskip")
	}
}

// TestSkipPage_DirectorySkipCoversDiscoveredChildren locks in the
// directory-prefix behavior: skipping a URL that is itself a directory
// (ends in "/") must also cover every page later discovered under it,
// without those child URLs ever being individually skipped -- exactly
// the /twiki/ -> /twiki/readme.txt, /twiki/license.txt,
// /twiki/TWikiDocumentation.html case found live. A same-named FILE
// (no trailing slash) must only ever cover its own exact URL, never
// act as a prefix for anything else.
func TestSkipPage_DirectorySkipCoversDiscoveredChildren(t *testing.T) {
	st := store.OpenTest(t)
	o := New(st, sse.NewHub())
	ctx := context.Background()
	if err := st.CreateScan(ctx, store.Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: store.StatusRunning}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	if err := o.SkipPage(ctx, "s1", "example.com", "https://example.com/twiki/"); err != nil {
		t.Fatalf("SkipPage: %v", err)
	}

	for _, child := range []string{
		"https://example.com/twiki/readme.txt",
		"https://example.com/twiki/license.txt",
		"https://example.com/twiki/sub/deep.php",
		"https://example.com/twiki", // the bare directory URL itself, no trailing slash
	} {
		if !o.isPageSkipped("s1", "example.com", child) {
			t.Errorf("expected %s to be covered by the /twiki/ directory skip", child)
		}
	}

	// A sibling path that merely shares a string prefix (not a real
	// path-segment boundary under /twiki/) must NOT be caught.
	if o.isPageSkipped("s1", "example.com", "https://example.com/twiki-old/readme.txt") {
		t.Errorf("expected /twiki-old/readme.txt to be unaffected by a /twiki/ directory skip")
	}

	// Skipping a specific FILE must never act as a directory prefix.
	if err := o.SkipPage(ctx, "s1", "example.com", "https://example.com/phpinfo.php"); err != nil {
		t.Fatalf("SkipPage: %v", err)
	}
	if o.isPageSkipped("s1", "example.com", "https://example.com/phpinfo.php/extra") {
		t.Errorf("expected a skipped FILE URL to never act as a directory prefix")
	}
	if !o.isPageSkipped("s1", "example.com", "https://example.com/phpinfo.php") {
		t.Errorf("expected the exact skipped file URL itself to still be skipped")
	}
}

// TestRunCheck_SkipsAlreadyCompletedChecksRegardlessOfSkipState locks in
// that completed-check tracking and the live skip flag are independent
// gates: a check already recorded done must never re-run, whether or
// not the page is currently skipped, and markCheckDone must update both
// the caller's local map (so the SAME page-loop iteration never repeats
// it) and the durable check_progress table (so a later resume sees it
// too).
func TestRunCheck_SkipsAlreadyCompletedChecksRegardlessOfSkipState(t *testing.T) {
	st := store.OpenTest(t)
	o := New(st, sse.NewHub())
	ctx := context.Background()
	if err := st.CreateScan(ctx, store.Scan{ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: store.StatusRunning}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	completed := map[string]bool{}
	if !o.runCheck("s1", "example.com", "https://example.com/a", "ssti", completed) {
		t.Fatalf("expected runCheck to allow ssti the first time")
	}
	o.markCheckDone(ctx, "s1", "example.com", "https://example.com/a", "ssti", completed)

	if o.runCheck("s1", "example.com", "https://example.com/a", "ssti", completed) {
		t.Errorf("expected runCheck to refuse ssti again in the SAME local completed map")
	}

	persisted, err := st.CompletedChecksForPage(ctx, "s1", PhaseVuln, "example.com", "https://example.com/a")
	if err != nil {
		t.Fatalf("CompletedChecksForPage: %v", err)
	}
	if !persisted["ssti"] {
		t.Errorf("expected markCheckDone to persist ssti to check_progress, got %v", persisted)
	}
}
