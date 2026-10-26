package wp2shell

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// batchHandlerOpts configures the mock vulnerable/patched WordPress
// batch endpoint used throughout this file. The handler works purely
// off substring matching against the raw JSON request body -- the
// payload builders in client.go always URL-escape the injected SQL
// into a path string, but url.QueryEscape never touches plain letters
// (UNION, SLEEP, ...), so those keywords always survive verbatim and a
// raw substring check is both correct and far simpler than
// reconstructing the exact nested-batch JSON shape.
type batchHandlerOpts struct {
	// routeConfused: whether the marker probe should show the full
	// three-code route-confusion pattern (vulnerable CVE-2026-63030) or
	// not (patched).
	routeConfused bool
	// injectable: whether the author_exclude sink should actually be
	// queryable (vulnerable CVE-2026-60137) once reached.
	injectable bool
	// sleepUnit: real, test-scale delay per requested SQL sleep second
	// -- only consulted when injectable, simulating a real injected
	// sleep that scales linearly with the requested duration.
	sleepUnit time.Duration
}

var sleepSecondsRe = regexp.MustCompile(`SLEEP%28(\d+)%29|SLEEP\((\d+)\)`)

func extractSleepSeconds(body string) (int, bool) {
	m := sleepSecondsRe.FindStringSubmatch(body)
	if m == nil {
		return 0, false
	}
	for _, g := range m[1:] {
		if g != "" {
			n, err := strconv.Atoi(g)
			return n, err == nil
		}
	}
	return 0, false
}

func newMockBatchServer(t *testing.T, opts batchHandlerOpts) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("rest_route") != "/batch/v1" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)

		if !strings.Contains(body, "author_exclude") {
			// The benign marker probe -- no injection attempt at all.
			w.WriteHeader(http.StatusMultiStatus)
			if opts.routeConfused {
				fmt.Fprint(w, `{"responses":[{"code":"parse_path_failed"},{"code":"block_cannot_read"},{"code":"rest_batch_not_allowed"}]}`)
			} else {
				fmt.Fprint(w, `{"responses":[{"code":"parse_path_failed"},{"id":1},{"code":"rest_no_route"}]}`)
			}
			return
		}

		// An injection attempt. Only dispatched through the confused
		// route at all on a vulnerable target -- a patched target would
		// 404/validate normally, but since this mock's only job is to
		// simulate the SINK's own behavior once reached, routeConfused
		// alone already gates Detect's marker-probe stage above this.
		w.WriteHeader(http.StatusMultiStatus)
		switch {
		case !opts.injectable:
			fmt.Fprint(w, `{"responses":[{"status":200,"body":[]}]}`)
		case strings.Contains(body, "UNION"):
			// Every UNION read this package ever sends wraps its
			// expression in CONCAT(0x7c7c,HEX(...),0x7c7c) -- decode
			// what's actually being asked for well enough to answer the
			// one expression Detect's unionAvailable check sends
			// (SELECT 0x4f4b, i.e. the literal string "OK") and nothing
			// else, since that's the only UNION read this test exercises.
			if strings.Contains(body, "0x4f4b") {
				fmt.Fprint(w, `{"responses":[{"status":200,"body":[{"title":{"rendered":"||4f4b||"}}]}]}`)
			} else {
				fmt.Fprint(w, `{"responses":[{"status":200,"body":[]}]}`)
			}
		case strings.Contains(body, "SLEEP"):
			if seconds, ok := extractSleepSeconds(body); ok && opts.sleepUnit > 0 {
				time.Sleep(time.Duration(seconds) * opts.sleepUnit)
			}
			fmt.Fprint(w, `{"responses":[{"status":200,"body":[]}]}`)
		default:
			fmt.Fprint(w, `{"responses":[{"status":200,"body":[]}]}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDetect_ConfirmsViaUnionOnVulnerableTarget(t *testing.T) {
	srv := newMockBatchServer(t, batchHandlerOpts{routeConfused: true, injectable: true})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	f, ok := Detect(ctx, srv.URL, nil)
	if !ok {
		t.Fatal("expected a finding")
	}
	if !f.Exploited {
		t.Errorf("expected Exploited=true via UNION confirmation, got %+v", f)
	}
	if f.Severity != SeverityCritical {
		t.Errorf("expected critical severity, got %q", f.Severity)
	}
	if !strings.Contains(f.Evidence, "OK") {
		t.Errorf("expected the UNION read-back value 'OK' in evidence, got %q", f.Evidence)
	}
}

func TestDetect_NoFindingWhenRouteNotConfused(t *testing.T) {
	srv := newMockBatchServer(t, batchHandlerOpts{routeConfused: false, injectable: false})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, ok := Detect(ctx, srv.URL, nil)
	if ok {
		t.Error("expected no finding against a patched (non-desynced) batch endpoint")
	}
}

func TestDetect_NoFindingOnNonWordPressHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, ok := Detect(ctx, srv.URL, nil)
	if ok {
		t.Error("expected no finding against a host with no batch endpoint at all")
	}
}

func TestDetect_LowerConfidenceWhenRouteConfusedButSQLiNotInjectable(t *testing.T) {
	// Route confusion present, but the chained sink itself never
	// actually queries the database (UNION reads come back empty) and
	// the fallback timing probe below is never reached by this test --
	// confirmTiming would correctly fail too, since this mock never
	// sleeps.
	srv := newMockBatchServer(t, batchHandlerOpts{routeConfused: true, injectable: false})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	f, ok := Detect(ctx, srv.URL, nil)
	if !ok {
		t.Fatal("expected a (lower-confidence) finding for the route-confusion precondition alone")
	}
	if f.Exploited {
		t.Errorf("expected Exploited=false when SQLi could not be confirmed through the confused route, got %+v", f)
	}
	if f.Severity != SeverityMedium {
		t.Errorf("expected medium severity for the precondition-only finding, got %q", f.Severity)
	}
}

func TestIsAffectedVersion(t *testing.T) {
	cases := []struct {
		version  string
		affected bool
	}{
		{"6.8.5", false},
		{"6.9.0", true},
		{"6.9.4", true},
		{"6.9.5", false},
		{"7.0.0", true},
		{"7.0.1", true},
		{"7.0.2", false},
		{"8.0.0", false},
	}
	for _, tc := range cases {
		if got := isAffectedVersion(tc.version); got != tc.affected {
			t.Errorf("isAffectedVersion(%q) = %v, want %v", tc.version, got, tc.affected)
		}
	}
}

// -- timing-confirmation unit tests (bypass Detect/unionAvailable so a
// pure timing-only vulnerable target can be simulated without a UNION
// oracle at all) --------------------------------------------------------

func TestConfirmTimingWith_ConfirmsRealProportionalDelay(t *testing.T) {
	srv := newMockBatchServer(t, batchHandlerOpts{routeConfused: true, injectable: true, sleepUnit: 20 * time.Millisecond})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := newHTTPClient(ctx)

	gap1, gap2, gap3, rawReq, ok := confirmTimingWith(ctx, client, srv.URL, 1, 15*time.Millisecond, 200*time.Millisecond, 1.4, 5, 2.5)
	if !ok {
		t.Fatalf("expected timing confirmation to succeed, gaps=%s/%s/%s", gap1, gap2, gap3)
	}
	if rawReq == "" {
		t.Error("expected a captured raw request")
	}
}

func TestConfirmTimingWith_NoConfirmationWhenNotInjectable(t *testing.T) {
	srv := newMockBatchServer(t, batchHandlerOpts{routeConfused: true, injectable: true, sleepUnit: 0})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := newHTTPClient(ctx)

	_, _, _, _, ok := confirmTimingWith(ctx, client, srv.URL, 1, 15*time.Millisecond, 200*time.Millisecond, 1.4, 5, 2.5)
	if ok {
		t.Error("expected no timing confirmation when the target never actually sleeps")
	}
}

func TestConfirmTimingWith_NoConfirmationOnFixedWAFThrottle(t *testing.T) {
	// A WAF/CDN that imposes the SAME fixed delay regardless of the
	// requested sleep duration must not be mistaken for a real,
	// proportionally-scaling injected sleep.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(string(raw), "SLEEP") {
			if _, ok := extractSleepSeconds(string(raw)); ok {
				time.Sleep(40 * time.Millisecond) // fixed, not scaling
			}
		}
		w.WriteHeader(http.StatusMultiStatus)
		fmt.Fprint(w, `{"responses":[{"status":200,"body":[]}]}`)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := newHTTPClient(ctx)

	_, _, _, _, ok := confirmTimingWith(ctx, client, srv.URL, 1, 15*time.Millisecond, 200*time.Millisecond, 1.4, 5, 2.5)
	if ok {
		t.Error("expected no timing confirmation against a fixed, non-scaling throttle delay")
	}
}
