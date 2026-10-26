package graphqlscan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

var aliasFieldRe = regexp.MustCompile(`alias\d+:__typename`)

// newAliasCountingServer resolves every aliased field it's asked for
// when unguarded is true; when false, it rejects any request with more
// than maxAliases aliases (simulating a real alias-count limit).
func newAliasCountingServer(t *testing.T, unguarded bool, maxAliases int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Query string `json:"query"`
		}
		json.Unmarshal(body, &req)
		count := len(aliasFieldRe.FindAllString(req.Query, -1))
		if !unguarded && count > maxAliases {
			fmt.Fprint(w, `{"errors":[{"message":"query exceeds maximum alias count"}]}`)
			return
		}
		data := map[string]string{}
		for i := 0; i < count; i++ {
			data[fmt.Sprintf("alias%d", i)] = "Query"
		}
		out, _ := json.Marshal(map[string]any{"data": data})
		w.Write(out)
	}))
}

func TestTestAliasOverload_UnguardedServerFlagged(t *testing.T) {
	srv := newAliasCountingServer(t, true, 0)
	defer srv.Close()

	f := TestAliasOverload(context.Background(), srv.URL)
	if f.Title == "" {
		t.Fatal("expected an alias-overloading finding against an unguarded server")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
}

func TestTestAliasOverload_GuardedServerReportsNothing(t *testing.T) {
	srv := newAliasCountingServer(t, false, 50)
	defer srv.Close()

	f := TestAliasOverload(context.Background(), srv.URL)
	if f.Title != "" {
		t.Errorf("expected no finding against a server that enforces an alias-count limit, got %+v", f)
	}
}

// newBatchCountingServer processes every batched query when unguarded,
// rejects a too-large batch otherwise.
func newBatchCountingServer(t *testing.T, unguarded bool, maxBatch int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var arr []json.RawMessage
		if err := json.Unmarshal(body, &arr); err != nil {
			w.Write([]byte(`{"data":{"__typename":"Query"}}`))
			return
		}
		if !unguarded && len(arr) > maxBatch {
			w.Write([]byte(`{"errors":[{"message":"batch too large"}]}`))
			return
		}
		results := make([]map[string]any, len(arr))
		for i := range arr {
			results[i] = map[string]any{"data": map[string]string{"__typename": "Query"}}
		}
		out, _ := json.Marshal(results)
		w.Write(out)
	}))
}

func TestTestArrayBatchDoS_UnguardedServerFlagged(t *testing.T) {
	srv := newBatchCountingServer(t, true, 0)
	defer srv.Close()

	f := TestArrayBatchDoS(context.Background(), srv.URL)
	if f.Title == "" {
		t.Fatal("expected a batch-DoS finding against an unguarded server")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
}

func TestTestArrayBatchDoS_GuardedServerReportsNothing(t *testing.T) {
	srv := newBatchCountingServer(t, false, 5)
	defer srv.Close()

	f := TestArrayBatchDoS(context.Background(), srv.URL)
	if f.Title != "" {
		t.Errorf("expected no finding against a server that caps batch size, got %+v", f)
	}
}

var includeDirectiveRe = regexp.MustCompile(`@include\(if: ?true\)`)

func newDirectiveCountingServer(t *testing.T, unguarded bool, maxDirectives int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Query string `json:"query"`
		}
		json.Unmarshal(body, &req)
		count := len(includeDirectiveRe.FindAllString(req.Query, -1))
		if !unguarded && count > maxDirectives {
			fmt.Fprint(w, `{"errors":[{"message":"too many directives"}]}`)
			return
		}
		fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
	}))
}

func TestTestDirectiveOverload_UnguardedServerFlagged(t *testing.T) {
	srv := newDirectiveCountingServer(t, true, 0)
	defer srv.Close()

	f := TestDirectiveOverload(context.Background(), srv.URL)
	if f.Title == "" {
		t.Fatal("expected a directive-overloading finding against an unguarded server")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
}

func TestTestDirectiveOverload_GuardedServerReportsNothing(t *testing.T) {
	srv := newDirectiveCountingServer(t, false, 10)
	defer srv.Close()

	f := TestDirectiveOverload(context.Background(), srv.URL)
	if f.Title != "" {
		t.Errorf("expected no finding against a server that caps directive count, got %+v", f)
	}
}

// newFieldDuplicationTimingServer sleeps a fixed, deliberately large
// delay for a duplicated-field request when slow is true (simulating a
// naive per-duplicate resolver), or responds instantly regardless of
// count when slow is false (a real engine that dedupes identical
// selections before resolving). A flat, large delay -- rather than one
// scaled by field count -- keeps the test's signal comfortably larger
// than ordinary HTTP round-trip jitter on a loaded machine, avoiding
// the flakiness a smaller per-duplicate delay produced. Bumped 600ms
// -> 2s -> 4s after this test started intermittently failing again
// under a busier test suite (more real network/sleep-based tests
// accumulated in the same binary) -- both 600ms and 2s still
// occasionally landed within reach of a baseline-measurement spike
// large enough to fail the 5x-ratio check on its own; confirmed stable
// across 8 repeated full-package runs at 4s.
func newFieldDuplicationTimingServer(t *testing.T, slow bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Query string `json:"query"`
		}
		json.Unmarshal(body, &req)
		count := strings.Count(req.Query, "__typename")
		if slow && count > 1 {
			time.Sleep(4 * time.Second)
		}
		fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
	}))
}

func TestTestFieldDuplication_SlowServerFlagged(t *testing.T) {
	srv := newFieldDuplicationTimingServer(t, true)
	defer srv.Close()

	f := TestFieldDuplication(context.Background(), srv.URL)
	if f.Title == "" {
		t.Fatal("expected a field-duplication timing finding against a server that re-resolves each duplicate")
	}
}

func TestTestFieldDuplication_FastServerReportsNothing(t *testing.T) {
	srv := newFieldDuplicationTimingServer(t, false)
	defer srv.Close()

	f := TestFieldDuplication(context.Background(), srv.URL)
	if f.Title != "" {
		t.Errorf("expected no finding against a server that dedupes before resolving, got %+v", f)
	}
}

func TestCircularFragmentProbe_FastRejectionReportsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"errors":[{"message":"fragment cycle detected"}]}`)
	}))
	defer srv.Close()

	f := circularFragmentProbe(context.Background(), srv.URL, 2*time.Second, 500*time.Millisecond, time.Second)
	if f.Title != "" {
		t.Errorf("expected no finding against a server that rejects fragment cycles quickly, got %+v", f)
	}
}

func TestCircularFragmentProbe_SlowResponseFlagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
	}))
	defer srv.Close()

	f := circularFragmentProbe(context.Background(), srv.URL, 2*time.Second, 10*time.Millisecond, 100*time.Millisecond)
	if f.Title == "" {
		t.Fatal("expected a slow-response finding")
	}
	if !strings.Contains(f.Title, "slow") {
		t.Errorf("expected the slow-response variant, got %q", f.Title)
	}
}

func TestCircularFragmentProbe_TimeoutFlaggedHigh(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
		fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
	}))
	defer srv.Close()

	f := circularFragmentProbe(context.Background(), srv.URL, 100*time.Millisecond, 10*time.Millisecond, 50*time.Millisecond)
	if f.Title == "" {
		t.Fatal("expected a timeout/hang finding")
	}
	if f.Severity != SeverityHigh {
		t.Errorf("expected High severity for an actual timeout, got %q", f.Severity)
	}
}
