package store

import (
	"context"
	"math/rand"
	"strings"
	"testing"
	"time"

	"bbtool/internal/livetap"
)

// Every request a Live Browser scan sends is stored and pageable: per
// module, by decoded-URL search, older pages via "before", bodies
// retrievable, and gone when the scan is deleted.
func TestLiveRequests_StoreQueryPageDelete(t *testing.T) {
	st := OpenTest(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "scan-live", TargetDomain: "x.test", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	var entries []*livetap.Entry
	add := func(mod, u string, body string) {
		entries = append(entries, &livetap.Entry{
			Summary:     livetap.Summary{ID: int64(len(entries) + 1), Time: time.Now(), Module: mod, Method: "GET", URL: u, Host: "x.test", Status: 200},
			ReqHeaders:  "GET / HTTP/1.1\r\n",
			RespHeaders: "HTTP/1.1 200 OK\r\n",
			RespBody:    []byte(body),
		})
	}
	for i := 0; i < 18; i++ {
		add("deserialization", "https://x.test/invoker/JMXInvokerServlet", "")
	}
	add("reflectedxss", "https://x.test/s?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "<script>alert(1)</script>")
	for i := 0; i < 3000; i++ {
		add("fuzz", "https://x.test/f100%_x", strings.Repeat("y", 100))
	}
	if err := st.SaveLiveRequests(ctx, "scan-live", entries); err != nil {
		t.Fatal(err)
	}
	// a retried batch must not duplicate
	if err := st.SaveLiveRequests(ctx, "scan-live", entries[:5]); err != nil {
		t.Fatal(err)
	}

	counts, total, err := st.LiveModuleCounts(ctx, "scan-live")
	if err != nil || total != 3019 || counts["deserialization"] != 18 || counts["fuzz"] != 3000 {
		t.Fatalf("counts %v total %d err %v", counts, total, err)
	}
	if max, _ := st.MaxLiveSeq(ctx, "scan-live"); max != 3019 {
		t.Fatalf("max seq %d", max)
	}
	got, err := st.QueryLiveRequests(ctx, "scan-live", "deserialization", "", 0, 500)
	if err != nil || len(got) != 18 {
		t.Fatalf("deserialization: %d %v", len(got), err)
	}
	if got, _ := st.QueryLiveRequests(ctx, "scan-live", "", "<script>", 0, 10); len(got) != 1 || got[0].Module != "reflectedxss" {
		t.Fatalf("decoded search: %+v", got)
	}
	// LIKE wildcards in the search are literal
	if got, _ := st.QueryLiveRequests(ctx, "scan-live", "", "100%_", 0, 5000); len(got) != 3000 {
		t.Fatalf("literal %%_ search: %d", len(got))
	}
	// page through ALL fuzz requests
	seen, before := 0, int64(0)
	for {
		page, err := st.QueryLiveRequests(ctx, "scan-live", "fuzz", "", before, 700)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		if before > 0 && page[0].ID >= before {
			t.Fatalf("page not older than cursor")
		}
		seen += len(page)
		before = page[len(page)-1].ID
	}
	if seen != 3000 {
		t.Fatalf("paged %d fuzz requests, want all 3000", seen)
	}
	e, found, err := st.GetLiveRequest(ctx, "scan-live", 19)
	if err != nil || !found || string(e.RespBody) != "<script>alert(1)</script>" || e.Module != "reflectedxss" {
		t.Fatalf("get: %+v %v %v", e, found, err)
	}
	if _, err := st.DeleteScan(ctx, "scan-live"); err != nil {
		t.Fatal(err)
	}
	if _, total, _ := st.LiveModuleCounts(ctx, "scan-live"); total != 0 {
		t.Fatalf("live rows survived scan delete: %d", total)
	}
}

// The tap persists everything it records through its Sink, including
// what's still queued when it stops.
func TestLiveTap_PersistsEverythingThroughSink(t *testing.T) {
	st := OpenTest(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "scan-sink", TargetDomain: "x.test", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	tap, err := livetap.StartWith(livetap.Config{ScanID: "scan-sink", Sink: st, FirstID: 101, BaseCounts: map[string]int64{"fuzz": 100}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5000; i++ {
		livetap.RecordForTest(tap, "fuzz", "https://x.test/a")
	}
	tap.Stop()
	_, total, err := st.LiveModuleCounts(ctx, "scan-sink")
	if err != nil || total != 5000 {
		t.Fatalf("stored %d of 5000 (err %v), lost %d", total, err, tap.Stats().PersistLost)
	}
	if max, _ := st.MaxLiveSeq(ctx, "scan-sink"); max != 5100 {
		t.Fatalf("ids should continue after FirstID: max %d", max)
	}
	if tap.Stats().ByModule["fuzz"] != 5100 {
		t.Fatalf("base counts not seeded: %+v", tap.Stats())
	}
}

// Bodies are stored compressed (and read back intact), and once a scan's
// body budget is used up its later requests are still recorded but
// without bodies, marked truncated.
func TestLiveRequests_CompressedAndBodyBudget(t *testing.T) {
	st := OpenTest(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "scan-budget", TargetDomain: "x.test", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	st.bodies = bodyBudget{limit: 1200}
	page := strings.Repeat("<p>same page</p>", 1000) // 16 KB raw, tiny packed
	noise := func(i int) string {                    // incompressible-ish 1 KB
		r := rand.New(rand.NewSource(int64(i)))
		buf := make([]byte, 1024)
		r.Read(buf)
		return string(buf)
	}
	var entries []*livetap.Entry
	add := func(body string) {
		entries = append(entries, &livetap.Entry{
			Summary:  livetap.Summary{ID: int64(len(entries) + 1), Time: time.Now(), Module: "m", Method: "GET", URL: "https://x.test/", Host: "x.test", Status: 200},
			RespBody: []byte(body),
		})
	}
	add(page)
	for i := 0; i < 5; i++ {
		add(noise(i))
	}
	if err := st.SaveLiveRequests(ctx, "scan-budget", entries); err != nil {
		t.Fatal(err)
	}
	first, ok, err := st.GetLiveRequest(ctx, "scan-budget", 1)
	if err != nil || !ok || string(first.RespBody) != page || first.RespTruncated {
		t.Fatalf("compressed body not read back intact (ok=%v err=%v len=%d)", ok, err, len(first.RespBody))
	}
	last, ok, err := st.GetLiveRequest(ctx, "scan-budget", 6)
	if err != nil || !ok {
		t.Fatalf("request past the budget was not recorded: %v", err)
	}
	if len(last.RespBody) != 0 || !last.RespTruncated || last.Status != 200 {
		t.Fatalf("past the budget: want no body + truncated + metadata kept, got len=%d truncated=%v status=%d", len(last.RespBody), last.RespTruncated, last.Status)
	}
}

// The body budget survives a restart via the live_body_usage counter, and
// a scan stored before the counter existed is summed once in the
// background -- without blocking saves and without double-counting bytes
// saved while that sum runs.
func TestLiveRequests_BodyUsageCounterAndLegacySeed(t *testing.T) {
	st := OpenTest(t)
	ctx := context.Background()
	if err := st.CreateScan(ctx, Scan{ID: "scan-usage", TargetDomain: "x.test", ScopeJSON: "{}", Status: StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	body := func(i int) []byte { // 1 KB, incompressible
		r := rand.New(rand.NewSource(int64(1000 + i)))
		b := make([]byte, 1024)
		r.Read(b)
		return b
	}
	next := int64(0)
	save := func(k int) {
		var es []*livetap.Entry
		for i := 0; i < k; i++ {
			next++
			es = append(es, &livetap.Entry{
				Summary:  livetap.Summary{ID: next, Time: time.Now(), Module: "m", Method: "GET", URL: "https://x.test/", Host: "x.test", Status: 200},
				RespBody: body(int(next)),
			})
		}
		if err := st.SaveLiveRequests(ctx, "scan-usage", es); err != nil {
			t.Fatal(err)
		}
	}
	counter := func() int64 {
		var n int64
		_ = st.db.QueryRowContext(ctx, `SELECT bytes FROM live_body_usage WHERE scan_id = ?`, "scan-usage").Scan(&n)
		return n
	}

	// "Old server": no budget, no counter -- 3 legacy bodies.
	st.bodies = bodyBudget{}
	save(3)
	if c := counter(); c != 0 {
		t.Fatalf("counter written with no budget: %d", c)
	}

	// "New server": the first save must not wait for the legacy sum.
	st.bodies = bodyBudget{limit: 1 << 20}
	start := time.Now()
	save(2)
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("first save blocked %v", d)
	}
	deadline := time.Now().Add(10 * time.Second)
	for counter() != 5*1024 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if c := counter(); c != 5*1024 {
		t.Fatalf("counter = %d, want %d (3 legacy + 2 new, none twice)", c, 5*1024)
	}

	// "Restart" with a budget already used up: known instantly from the
	// counter, so the next body is not stored.
	st.bodies = bodyBudget{limit: 5 * 1024}
	save(1)
	e, ok, err := st.GetLiveRequest(ctx, "scan-usage", next)
	if err != nil || !ok || len(e.RespBody) != 0 || !e.RespTruncated {
		t.Fatalf("after restart over budget: want no body, got ok=%v err=%v len=%d", ok, err, len(e.RespBody))
	}
}
