package graphqlscan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newRedosFakeServer simulates a GraphQL server whose "search" field
// feeds its "q" argument into a vulnerable regex when vulnerable is
// true: any query text carrying a long run of "a" characters (both
// redosPayloads variants have at least 35) sleeps for delay before
// responding, exactly the observable side effect a real catastrophic-
// backtracking regex would produce -- without this test actually
// running one (which would risk hanging the test itself if the
// "evil regex" logic were ever subtly wrong).
func newRedosFakeServer(t *testing.T, vulnerable bool, delay time.Duration) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Query string `json:"query"`
		}
		json.Unmarshal(body, &req)
		if vulnerable && strings.Count(req.Query, "a") >= 35 {
			time.Sleep(delay)
		}
		w.Write([]byte(`{"data":{"search":{"__typename":"SearchResult"}}}`))
	}))
}

func withTightRedosBudget(t *testing.T) {
	t.Helper()
	orig := minRedosTimingGap
	minRedosTimingGap = 200 * time.Millisecond
	t.Cleanup(func() { minRedosTimingGap = orig })
}

func withTightRedosVarianceFloor(t *testing.T, floor time.Duration) {
	t.Helper()
	orig := redosBaselineVarianceFloor
	redosBaselineVarianceFloor = floor
	t.Cleanup(func() { redosBaselineVarianceFloor = orig })
}

var searchArgSchema = Schema{
	Queries:   []string{"search"},
	QueryArgs: map[string][]string{"search": {"q"}},
}

func TestTestArgumentReDoS_VulnerableFixtureFlaggedAndConfirmed(t *testing.T) {
	withTightRedosBudget(t)
	srv := newRedosFakeServer(t, true, 400*time.Millisecond)
	defer srv.Close()

	findings := TestArgumentReDoS(context.Background(), srv.URL, searchArgSchema, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited=true (delay reproduced on a fresh request), got %+v", findings[0])
	}
	if !strings.Contains(findings[0].Title, "ReDoS") {
		t.Errorf("expected title to mention ReDoS, got %q", findings[0].Title)
	}
	if !strings.Contains(findings[0].RawRequest, "bbtoolRedos") {
		t.Errorf("expected the captured raw request to carry the probe query, got: %s", findings[0].RawRequest)
	}
}

func TestTestArgumentReDoS_SafeFixtureProducesNoFindings(t *testing.T) {
	withTightRedosBudget(t)
	srv := newRedosFakeServer(t, false, 0)
	defer srv.Close()

	findings := TestArgumentReDoS(context.Background(), srv.URL, searchArgSchema, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a safe (non-backtracking) fixture, got %+v", findings)
	}
}

func TestTestArgumentReDoS_NoStringArgsProducesNoFindings(t *testing.T) {
	srv := newRedosFakeServer(t, true, 400*time.Millisecond)
	defer srv.Close()

	findings := TestArgumentReDoS(context.Background(), srv.URL, Schema{}, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the schema has no String arguments to test at all, got %+v", findings)
	}
}

func TestTestArgumentReDoS_OneOffDelayNotConfirmed(t *testing.T) {
	withTightRedosBudget(t)
	// Delays exactly once (the first payload attempt), then behaves
	// safely -- simulating a one-off timing fluke rather than a real,
	// reproducible ReDoS.
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Query string `json:"query"`
		}
		json.Unmarshal(body, &req)
		calls++
		if calls == 2 && strings.Count(req.Query, "a") >= 35 {
			time.Sleep(400 * time.Millisecond)
		}
		w.Write([]byte(`{"data":{"search":{"__typename":"SearchResult"}}}`))
	}))
	defer srv.Close()

	findings := TestArgumentReDoS(context.Background(), srv.URL, searchArgSchema, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 (unconfirmed) finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Exploited {
		t.Error("expected Exploited=false -- the delay did not reproduce on the confirmation request")
	}
}

// TestTestArgumentReDoS_GeneralSlowdownNotFalselyConfirmed locks in the
// fix for a real bug: the confirmation round used to compare the
// re-sent payload's elapsed time against the SAME stale baseline
// captured once, before the whole probe started, instead of re-
// sampling a fresh baseline around the confirmation attempt itself. A
// target whose response time simply gets slower over the course of
// the probe -- server load, GC, an unrelated regression -- with NO
// regex backtracking involved at all, could pass both the initial
// delay check and the stale-baseline "confirm" re-attempt purely from
// that trend, and get reported as Exploited:true ("reproduced twice")
// when nothing was ever actually reproduced. This must still be
// reported as a best-effort, unconfirmed finding -- just not escalated
// to confirmed from baseline volatility alone.
func TestTestArgumentReDoS_GeneralSlowdownNotFalselyConfirmed(t *testing.T) {
	withTightRedosBudget(t)
	withTightRedosVarianceFloor(t, 400*time.Millisecond)

	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		// Every response gets progressively slower, regardless of which
		// payload is used -- a general slowdown, not a backtracking regex.
		time.Sleep(time.Duration(calls) * 250 * time.Millisecond)
		w.Write([]byte(`{"data":{"search":{"__typename":"SearchResult"}}}`))
	}))
	defer srv.Close()

	findings := TestArgumentReDoS(context.Background(), srv.URL, searchArgSchema, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 (unconfirmed, best-effort) finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Exploited {
		t.Error("expected Exploited=false -- the apparent reproduction came from a general slowdown affecting every " +
			"request equally, which a freshly re-sampled baseline should have caught as inconsistent with the original")
	}
}
