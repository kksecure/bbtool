package livetap

import (
	"strings"
	"testing"
)

// A module firing thousands of payloads must not push another module's
// recent requests out of detail retention, and the byte budget holds.
func TestRetention_PerModuleFairAndBudgeted(t *testing.T) {
	tap, err := Start("retention-test", "")
	if err != nil {
		t.Fatal(err)
	}
	defer tap.Stop()
	mk := func(mod string, body int) *Entry {
		return &Entry{Summary: Summary{ID: tap.nextID.Add(1), Module: mod}, RespBody: []byte(strings.Repeat("x", body))}
	}
	var xssIDs []int64
	for i := 0; i < 10; i++ {
		e := mk("reflectedxss", 100)
		xssIDs = append(xssIDs, e.ID)
		tap.record(e)
	}
	for i := 0; i < 5000; i++ {
		tap.record(mk("cmdinjection", 100))
	}
	for _, id := range xssIDs {
		if _, ok := tap.Get(id); !ok {
			t.Fatalf("reflectedxss entry %d evicted by cmdinjection flood", id)
		}
	}
	if n := len(tap.byModQueue["cmdinjection"]); n != detailPerModule {
		t.Errorf("cmdinjection kept %d, want %d", n, detailPerModule)
	}
	// budget: big bodies across many modules
	for m := 0; m < 50; m++ {
		for i := 0; i < 40; i++ {
			tap.record(mk("m"+string(rune('a'+m%26))+string(rune('a'+m/26)), 200<<10))
		}
	}
	if tap.detailBytes > detailBudget {
		t.Errorf("detailBytes %d over budget %d", tap.detailBytes, detailBudget)
	}
	if tap.Stats().Total != 10+5000+2000 {
		t.Errorf("total %d", tap.Stats().Total)
	}
	if len(tap.globalQueue) > 4*len(tap.details)+1024 {
		t.Errorf("globalQueue not compacted: %d vs %d kept", len(tap.globalQueue), len(tap.details))
	}
}

// Filtering to a quiet module must still find its requests after a
// noisy module has rolled the shared summary ring over many times.
func TestQuery_QuietModuleSurvivesNoisyFlood(t *testing.T) {
	tap, err := Start("query-test", "")
	if err != nil {
		t.Fatal(err)
	}
	defer tap.Stop()
	add := func(mod, u string) {
		tap.record(&Entry{Summary: Summary{ID: tap.nextID.Add(1), Module: mod, URL: u}})
	}
	for i := 0; i < 18; i++ {
		add("deserialization", "https://x.test/invoker/JMXInvokerServlet")
	}
	add("reflectedxss", "https://x.test/s?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
	for i := 0; i < 3*summaryRing; i++ {
		add("fuzz", "https://x.test/fuzz")
	}
	if got := tap.Query("deserialization", "", 500); len(got) != 18 {
		t.Fatalf("deserialization: got %d summaries, want 18", len(got))
	}
	if got := tap.Query("reflectedxss", "<script>", 10); len(got) != 1 {
		t.Fatalf("decoded-URL search: got %d, want 1", len(got))
	}
	if got := tap.Query("fuzz", "", 100000); len(got) != summaryPerModule {
		t.Fatalf("fuzz kept %d, want %d", len(got), summaryPerModule)
	}
	if got := tap.Query("", "", 10); len(got) != 10 || got[0].ID < got[9].ID {
		t.Fatalf("unfiltered should be newest-first, got %d", len(got))
	}
}
