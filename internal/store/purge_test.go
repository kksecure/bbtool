package store

import (
	"context"
	"testing"
	"time"

	"bbtool/internal/livetap"
)

// PurgeScan removes a scan with more child rows than one batch, and the
// status flow refuses active scans and is idempotent.
func TestPurgeScan_BatchedAndIdempotent(t *testing.T) {
	st := OpenTest(t)
	ctx := context.Background()
	for _, sc := range []Scan{
		{ID: "p-done", TargetDomain: "x.test", ScopeJSON: "{}", Status: StatusCompleted, CreatedAt: time.Now()},
		{ID: "p-run", TargetDomain: "y.test", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()},
	} {
		if err := st.CreateScan(ctx, sc); err != nil {
			t.Fatal(err)
		}
	}
	var es []*livetap.Entry
	for i := 1; i <= purgeBatch+37; i++ {
		es = append(es, &livetap.Entry{Summary: livetap.Summary{ID: int64(i), Time: time.Now(), Module: "m", Method: "GET", URL: "https://x.test/", Host: "x.test", Status: 200}})
	}
	if err := st.SaveLiveRequests(ctx, "p-done", es); err != nil {
		t.Fatal(err)
	}
	if err := st.AddLog(ctx, "p-done", "a log line", time.Now()); err != nil {
		t.Fatal(err)
	}

	if _, err := st.MarkScanDeleting(ctx, "p-run"); err != ErrScanActive {
		t.Fatalf("running scan: err = %v, want ErrScanActive", err)
	}
	if found, err := st.MarkScanDeleting(ctx, "nope"); found || err != nil {
		t.Fatalf("unknown scan: found=%v err=%v", found, err)
	}
	if found, err := st.MarkScanDeleting(ctx, "p-done"); !found || err != nil {
		t.Fatalf("mark: found=%v err=%v", found, err)
	}
	if ids, _ := st.ListDeletingScans(ctx); len(ids) != 1 || ids[0] != "p-done" {
		t.Fatalf("deleting scans = %v", ids)
	}

	if err := st.PurgeScan(ctx, "p-done"); err != nil {
		t.Fatal(err)
	}
	var left int
	_ = st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM live_requests WHERE scan_id = 'p-done'`).Scan(&left)
	if left != 0 {
		t.Fatalf("%d live rows left", left)
	}
	if _, err := st.GetScan(ctx, "p-done"); err == nil {
		t.Fatal("scan row still there")
	}
	if err := st.PurgeScan(ctx, "p-done"); err != nil {
		t.Fatalf("second purge (after a restart) must be harmless: %v", err)
	}
	if _, err := st.GetScan(ctx, "p-run"); err != nil {
		t.Fatal("unrelated running scan was touched")
	}
}
