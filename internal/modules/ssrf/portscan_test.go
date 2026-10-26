package ssrf

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// newPortScanFakeServer builds a real server whose "url" query param
// handler simulates the closed-port baseline (port 1: a short, fixed
// error body) for every request EXCEPT differingPort, which -- if
// non-negative -- gets a meaningfully longer, different-shaped body,
// simulating a real service actually responding differently on that
// port. differingPort=-1 means every port looks identically closed.
func newPortScanFakeServer(t *testing.T, differingPort int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		port := portFromInternalURL(target)
		if differingPort >= 0 && port == differingPort {
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, strings.Repeat("X", 500)) // a real, much larger response
			return
		}
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprint(w, "connection failed")
	}))
}

// portFromInternalURL extracts the port from a "http://127.0.0.1:N/"
// target string, or -1 if it can't parse one.
func portFromInternalURL(target string) int {
	u, err := url.Parse(target)
	if err != nil {
		return -1
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil {
		return -1
	}
	return p
}

func TestDiffersFromBaseline_DifferentStatus(t *testing.T) {
	baseline := portSignature{status: 502, bodyLen: 20, elapsed: 10 * time.Millisecond}
	candidate := portSignature{status: 200, bodyLen: 20, elapsed: 10 * time.Millisecond}
	if !differsFromBaseline(baseline, candidate) {
		t.Error("expected a status-code difference to be flagged")
	}
}

func TestDiffersFromBaseline_MeaningfullyLongerBody(t *testing.T) {
	baseline := portSignature{status: 502, bodyLen: 20, elapsed: 10 * time.Millisecond}
	candidate := portSignature{status: 502, bodyLen: 500, elapsed: 10 * time.Millisecond}
	if !differsFromBaseline(baseline, candidate) {
		t.Error("expected a large body-length difference to be flagged")
	}
}

func TestDiffersFromBaseline_SameShapeNotFlagged(t *testing.T) {
	baseline := portSignature{status: 502, bodyLen: 20, elapsed: 10 * time.Millisecond}
	candidate := portSignature{status: 502, bodyLen: 21, elapsed: 12 * time.Millisecond}
	if differsFromBaseline(baseline, candidate) {
		t.Error("expected a near-identical response to NOT be flagged")
	}
}

func TestDiffersFromBaseline_MuchSlowerFlagged(t *testing.T) {
	baseline := portSignature{status: 502, bodyLen: 20, elapsed: 10 * time.Millisecond}
	candidate := portSignature{status: 502, bodyLen: 20, elapsed: 300 * time.Millisecond}
	if !differsFromBaseline(baseline, candidate) {
		t.Error("expected a much-slower response to be flagged")
	}
}

func TestDiffersFromBaseline_SmallTimingGapNotFlagged(t *testing.T) {
	// A gap well under the 200ms floor should never be flagged on
	// timing alone, even if the ratio looks extreme -- ordinary
	// request jitter on a fast target can easily produce a large ratio
	// between two very small absolute durations.
	baseline := portSignature{status: 502, bodyLen: 20, elapsed: 2 * time.Millisecond}
	candidate := portSignature{status: 502, bodyLen: 20, elapsed: 20 * time.Millisecond}
	if differsFromBaseline(baseline, candidate) {
		t.Error("expected a small absolute timing gap to NOT be flagged despite a 10x ratio")
	}
}

func TestTestInternalPortScanIfWarranted_FlagsDifferingPort(t *testing.T) {
	srv := newPortScanFakeServer(t, 6379) // simulate port 6379 (Redis) behaving differently
	defer srv.Close()

	u, _ := url.Parse(srv.URL + "/?url=http://example.com/harmless")
	findings := testInternalPortScanIfWarranted(context.Background(), u, "url", nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 port-scan finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Exploited {
		t.Error("expected Exploited=false -- a differing response is evidence of behavior, not proof a real service is listening; verify manually")
	}
	if !strings.Contains(findings[0].Evidence, "6379") {
		t.Errorf("expected port 6379 in evidence, got %q", findings[0].Evidence)
	}
}

// TestPortDiffersOnFreshBracket_UnstableBracketNotTrusted covers the
// same-package protocol.go bracket-instability discipline: if the
// closed-port baseline itself doesn't agree between the sample taken
// immediately before and immediately after the candidate fetch, that
// candidate is never trusted, no matter how different it looked.
func TestPortDiffersOnFreshBracket_UnstableBracketNotTrusted(t *testing.T) {
	var call int32
	fetch := func(port int) (portSignature, string, error) {
		n := atomic.AddInt32(&call, 1)
		if port != baselineClosedPort {
			return portSignature{status: 200, bodyLen: 500}, "", nil
		}
		if n == 1 {
			return portSignature{status: 502, bodyLen: 20}, "", nil
		}
		return portSignature{status: 502, bodyLen: 900}, "", nil // baseline itself drifted by the "after" sample
	}
	if portDiffersOnFreshBracket(fetch, 6379) {
		t.Error("expected an unstable baseline bracket to be rejected regardless of how different the candidate looked")
	}
}

func TestPortDiffersOnFreshBracket_StableBracketTrustsRealDifference(t *testing.T) {
	fetch := func(port int) (portSignature, string, error) {
		if port == baselineClosedPort {
			return portSignature{status: 502, bodyLen: 20}, "", nil
		}
		return portSignature{status: 200, bodyLen: 500}, "", nil
	}
	if !portDiffersOnFreshBracket(fetch, 6379) {
		t.Error("expected a stable baseline bracket with a genuinely differing candidate to be trusted")
	}
}

// driftingContentServer reproduces the exact bug shape fixed in
// portDiffersOnFreshBracket: its response has nothing to do with which
// port is being "tested" (the "url" query param is ignored entirely) --
// every single request, baseline or candidate alike, gets a body that
// grows purely with the total number of requests served so far, the
// same kind of drift a rotating request-ID or cache-generation
// timestamp produces on a real target. The OLD code sampled the
// closed-port baseline exactly once, up front, and compared all 10
// ports (each burning 1-2 requests of its own) against that single
// increasingly-stale sample -- by the time a later port was reached,
// accumulated drift alone could push its body length outside the 10%
// band and get an unrelated port wrongly reported as "different."
func driftingContentServer(t *testing.T) *httptest.Server {
	t.Helper()
	var n int32
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := atomic.AddInt32(&n, 1)
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprint(w, strings.Repeat("X", 1000+int(count)*80))
	}))
}

func TestTestInternalPortScanIfWarranted_DriftingContentDoesNotFalsePositive(t *testing.T) {
	srv := driftingContentServer(t)
	defer srv.Close()

	u, _ := url.Parse(srv.URL + "/?url=http://example.com/harmless")
	findings := testInternalPortScanIfWarranted(context.Background(), u, "url", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the response drifts identically for every request regardless of port (fresh-baseline-per-candidate should cancel the drift), got %+v", findings)
	}
}

func TestTestInternalPortScanIfWarranted_NoFindingWhenAllPortsLookClosed(t *testing.T) {
	srv := newPortScanFakeServer(t, -1) // no port behaves differently
	defer srv.Close()

	u, _ := url.Parse(srv.URL + "/?url=http://example.com/harmless")
	findings := testInternalPortScanIfWarranted(context.Background(), u, "url", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when every port looks closed, got %+v", findings)
	}
}

// TestTestInternalPortScanIfWarranted_NoFindingWhenDifferenceIsConnectionDesyncNoise
// locks in a real live false positive (2026-10-19, the real Intigriti
// "Halloween Store" challenge): under this project's own concurrent
// request load, a connection-reuse desync on the target's backend
// produced a one-off 501 "Unsupported method" protocol-error page for
// an otherwise perfectly ordinary port probe -- unrelated to which port
// was actually being probed, but still a genuine status-code CHANGE
// from the closed-port baseline's 200. Reproducible enough across BOTH
// of this check's own bracketed trials (the real target's backend is
// apparently prone to it under load) to survive the existing double-
// reproduction requirement too.
func TestTestInternalPortScanIfWarranted_NoFindingWhenDifferenceIsConnectionDesyncNoise(t *testing.T) {
	const desyncErrorPage = `<!DOCTYPE HTML>
<html lang="en">
    <head><title>Error response</title></head>
    <body>
        <h1>Error response</h1>
        <p>Error code: 501</p>
        <p>Message: Unsupported method ('{"email":"test1@test.com"}GET').</p>
        <p>Error code explanation: 501 - Server does not support this operation.</p>
    </body>
</html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		port := portFromInternalURL(target)
		if port == 6379 {
			w.WriteHeader(http.StatusNotImplemented)
			fmt.Fprint(w, desyncErrorPage)
			return
		}
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprint(w, "connection failed")
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL + "/?url=http://example.com/harmless")
	findings := testInternalPortScanIfWarranted(context.Background(), u, "url", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the status-code difference is just a connection-desync noise page, got %+v", findings)
	}
}
