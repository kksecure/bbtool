package nuclei

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestExtractTimingPayload(t *testing.T) {
	cases := []struct {
		url     string
		wantOK  bool
		wantSec int
	}{
		{"http://x/?id=1' AND (SELECT 2042 FROM (SELECT SLEEP(6)))b)--+", true, 6},
		{"http://x/?id=1 AND pg_sleep(3)--", true, 3},
		{"http://x/?id=1 AND BENCHMARK(5000000,MD5(1))--", true, 5000000},
		{"http://x/?id=1;WAITFOR DELAY '0:0:7'--", true, 7},
		{"http://x/?id=1", false, 0},
		{"http://x/?q=hello world", false, 0},
	}
	for _, c := range cases {
		_, sec, ok := extractTimingPayload(c.url)
		if ok != c.wantOK {
			t.Errorf("extractTimingPayload(%q) ok = %v, want %v", c.url, ok, c.wantOK)
			continue
		}
		if ok && sec != c.wantSec {
			t.Errorf("extractTimingPayload(%q) seconds = %d, want %d", c.url, sec, c.wantSec)
		}
	}
}

func TestLooksTimeBased(t *testing.T) {
	if !LooksTimeBased("http://x/?id=1 AND (SELECT SLEEP(6))") {
		t.Error("expected a SLEEP() payload to be recognized as time-based")
	}
	if LooksTimeBased("http://x/?id=1") {
		t.Error("expected a plain URL to not be recognized as time-based")
	}
}

func TestWithTimingDuration_ReplacesOnlyTheDelayNumber(t *testing.T) {
	orig := "http://x/wp-json/mapsvg/v1/maps/2?id=1%27%20AND%20(SELECT%202042%20FROM%20(SELECT%20SLEEP(6)))b)--+"
	idx, _, ok := extractTimingPayload(orig)
	if !ok {
		t.Fatal("expected the fixture URL to be recognized")
	}
	got := withTimingDuration(orig, idx, 30)
	want := "http://x/wp-json/mapsvg/v1/maps/2?id=1%27%20AND%20(SELECT%202042%20FROM%20(SELECT%20SLEEP(30)))b)--+"
	if got != want {
		t.Errorf("withTimingDuration:\n got  %q\n want %q", got, want)
	}
}

func TestRequestMethod(t *testing.T) {
	cases := map[string]string{
		"GET /foo HTTP/1.1\r\nHost: x\r\n\r\n":  "GET",
		"POST /foo HTTP/1.1\r\nHost: x\r\n\r\n": "POST",
		"":                                      "GET",
		"garbage":                               "GET",
	}
	for raw, want := range cases {
		if got := requestMethod(raw); got != want {
			t.Errorf("requestMethod(%q) = %q, want %q", raw, got, want)
		}
	}
}

// newFakeServerWithRealSleep simulates a genuinely vulnerable target:
// it parses the SLEEP(N) argument out of the query string and actually
// sleeps N*unitDelay before responding -- a real injected sleep scales
// linearly with the requested duration.
func newFakeServerWithRealSleep(unitDelay time.Duration) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, n, ok := extractTimingPayload(r.URL.String()); ok {
			time.Sleep(time.Duration(n) * unitDelay)
		}
		w.WriteHeader(200)
	}))
}

func newFakeSafeServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
	}))
}

const testMatchedAtTemplate = "%s/wp-json/mapsvg/v1/maps/2?id=1%%27%%20AND%%20(SELECT%%202042%%20FROM%%20(SELECT%%20SLEEP(1)))b)--+"

func TestVerifyTimingMatch_ConfirmsGenuineInjectedSleep(t *testing.T) {
	srv := newFakeServerWithRealSleep(80 * time.Millisecond)
	defer srv.Close()

	f := Finding{MatchedAt: fmt.Sprintf(testMatchedAtTemplate, srv.URL)}
	confirmed, note := verifyTimingMatchWithParams(context.Background(), srv.Client(), f,
		40*time.Millisecond, 200*time.Millisecond, 1.4, 5, 2.5)
	if !confirmed {
		t.Fatalf("expected confirmation for a genuinely reproducible, scaling injected sleep, got: %s", note)
	}
}

func TestVerifyTimingMatch_NoFindingAgainstSafeTarget(t *testing.T) {
	srv := newFakeSafeServer()
	defer srv.Close()

	f := Finding{MatchedAt: fmt.Sprintf(testMatchedAtTemplate, srv.URL)}
	confirmed, note := verifyTimingMatchWithParams(context.Background(), srv.Client(), f,
		40*time.Millisecond, 200*time.Millisecond, 1.4, 5, 2.5)
	if confirmed {
		t.Errorf("expected no confirmation against a safe target that never actually delays, got note: %s", note)
	}
}

// TestVerifyTimingMatch_VolatileBaselineNotConfirmed is the exact
// false-positive class this file exists to catch: a target with
// volatile/generally-slow latency (simulated here with a random-ish
// jitter unrelated to the payload) must not be confirmed just because
// one lucky pair of samples happens to look like it's scaling.
func TestVerifyTimingMatch_VolatileBaselineNotConfirmed(t *testing.T) {
	var call int
	// A fixed sequence of jittery response times, deliberately NOT
	// scaling with the requested sleep duration -- mimics a real target
	// whose latency swings around regardless of the payload.
	jitter := []time.Duration{
		10 * time.Millisecond, 90 * time.Millisecond, // baseline pair: exceeds a 40ms variance floor
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if call < len(jitter) {
			time.Sleep(jitter[call])
			call++
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	f := Finding{MatchedAt: fmt.Sprintf(testMatchedAtTemplate, srv.URL)}
	confirmed, note := verifyTimingMatchWithParams(context.Background(), srv.Client(), f,
		40*time.Millisecond, 40*time.Millisecond, 1.4, 5, 2.5)
	if confirmed {
		t.Errorf("expected no confirmation when the baseline itself is too volatile, got note: %s", note)
	}
}

func TestVerifyTimingMatch_NotRecognizedPayloadShapeReturnsFalse(t *testing.T) {
	confirmed, note := VerifyTimingMatch(context.Background(), nil, Finding{MatchedAt: "http://example.invalid/?id=1"})
	if confirmed {
		t.Error("expected no confirmation for a URL with no recognized time-delay payload")
	}
	if note == "" {
		t.Error("expected a non-empty reason")
	}
}
