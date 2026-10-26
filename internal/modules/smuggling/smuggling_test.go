package smuggling

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// chunkedComplete reports whether buf is a complete, valid chunked
// stream ending in the zero-length terminator chunk, and how many of
// buf's bytes that terminated stream consumes. ok=false means buf is
// (at best) a valid PREFIX -- more bytes are needed to find the
// terminator.
func chunkedComplete(buf []byte) (n int, ok bool) {
	i := 0
	for {
		j := bytes.Index(buf[i:], []byte("\r\n"))
		if j < 0 {
			return 0, false
		}
		size, err := strconv.ParseInt(strings.TrimSpace(string(buf[i:i+j])), 16, 64)
		if err != nil {
			return 0, false
		}
		i += j + 2
		if size == 0 {
			if i+2 > len(buf) || string(buf[i:i+2]) != "\r\n" {
				return 0, false
			}
			return i + 2, true
		}
		need := int(size) + 2
		if i+need > len(buf) {
			return 0, false
		}
		i += need
	}
}

func parseContentLength(headers string) int {
	for _, line := range strings.Split(headers, "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), "content-length:") {
			n, _ := strconv.Atoi(strings.TrimSpace(line[len("content-length:"):]))
			return n
		}
	}
	return 0
}

func readAvailable(conn net.Conn, timeout time.Duration) []byte {
	var all []byte
	buf := make([]byte, 4096)
	for {
		conn.SetReadDeadline(time.Now().Add(timeout))
		n, err := conn.Read(buf)
		if n > 0 {
			all = append(all, buf[:n]...)
		}
		if err != nil {
			break
		}
	}
	return all
}

func writeOK(conn net.Conn) {
	conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"))
}

// splitHeadersBody returns (lowercased headers, body, true) if all
// contains a complete header block, else ("", nil, false).
func splitHeadersBody(all []byte) (string, []byte, bool) {
	i := bytes.Index(all, []byte("\r\n\r\n"))
	if i < 0 {
		return "", nil, false
	}
	return strings.ToLower(string(all[:i])), all[i+4:], true
}

// hangThenClose simulates a hop that's still waiting for bytes that
// will never arrive: it blocks on one more Read (bounded by a budget
// far longer than any test's client-side budget) and never writes a
// response.
func hangThenClose(conn net.Conn) {
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	buf := make([]byte, 1)
	conn.Read(buf)
}

// clteVulnHandler faithfully emulates a CL.TE-vulnerable chain: the
// simulated front hop trusts Content-Length (forwards only the first
// declaredCL body bytes), the simulated back hop trusts
// Transfer-Encoding (chunk-decodes exactly that forwarded slice). If
// the forwarded slice isn't a complete chunked stream, the back hop
// hangs waiting for a continuation that will never come -- exactly
// what a real CL.TE-vulnerable proxy chain does.
func clteVulnHandler(conn net.Conn) {
	defer conn.Close()
	all := readAvailable(conn, 200*time.Millisecond)
	headers, body, ok := splitHeadersBody(all)
	if !ok {
		return
	}
	if !strings.Contains(headers, "transfer-encoding:") || !strings.Contains(headers, "content-length:") {
		writeOK(conn) // no CL/TE ambiguity on this request (e.g. a plain baseline GET) -- normal fast path
		return
	}
	declaredCL := parseContentLength(headers)
	if len(body) > declaredCL {
		body = body[:declaredCL]
	}
	if _, ok := chunkedComplete(body); ok {
		writeOK(conn)
		return
	}
	hangThenClose(conn)
}

// teclVulnHandler faithfully emulates a TE.CL-vulnerable chain: the
// front hop trusts Transfer-Encoding (forwards only up to and
// including the chunked terminator), the back hop trusts
// Content-Length (waits for declaredCL bytes total). If the front hop
// forwarded fewer bytes than the back hop's declared Content-Length,
// the back hop hangs waiting for the rest.
func teclVulnHandler(conn net.Conn) {
	defer conn.Close()
	all := readAvailable(conn, 200*time.Millisecond)
	headers, body, ok := splitHeadersBody(all)
	if !ok {
		return
	}
	if !strings.Contains(headers, "transfer-encoding:") || !strings.Contains(headers, "content-length:") {
		writeOK(conn)
		return
	}
	declaredCL := parseContentLength(headers)
	forwarded, complete := chunkedComplete(body)
	if !complete {
		writeOK(conn) // not even a well-formed chunked stream -- nothing this fixture models, just respond
		return
	}
	if forwarded >= declaredCL {
		writeOK(conn)
		return
	}
	hangThenClose(conn)
}

// teteVulnHandler emulates a TE.TE-vulnerable chain specifically via
// duplicate-Transfer-Encoding confusion, distinct from a blanket
// CL.TE bug: a single, unambiguous Transfer-Encoding header is trusted
// correctly (chunked wins, same as any properly-behaving
// implementation -- NOT CL.TE-vulnerable on its own), but a
// DUPLICATED Transfer-Encoding header (RFC 7230-invalid) makes this
// hop distrust it and fall back to Content-Length instead -- mirroring
// a hop that treats the ambiguous duplicate as reason to reject
// Transfer-Encoding altogether. If some OTHER hop in the real chain
// still honors chunked despite the duplicate (Node.js's pre-CVE-2020-
// 8287 behavior: silently picks the first occurrence), this hop is
// left waiting for bytes that will never arrive.
func teteVulnHandler(conn net.Conn) {
	defer conn.Close()
	all := readAvailable(conn, 200*time.Millisecond)
	headers, body, ok := splitHeadersBody(all)
	if !ok {
		return
	}
	teCount := strings.Count(headers, "transfer-encoding:")
	if teCount == 0 {
		writeOK(conn)
		return
	}
	if teCount == 1 {
		if _, complete := chunkedComplete(body); complete {
			writeOK(conn)
			return
		}
		hangThenClose(conn)
		return
	}
	// Duplicated Transfer-Encoding -- falls back to Content-Length.
	declaredCL := parseContentLength(headers)
	if len(body) > declaredCL {
		body = body[:declaredCL]
	}
	if _, complete := chunkedComplete(body); complete {
		writeOK(conn)
		return
	}
	hangThenClose(conn)
}

func cleanHandler(conn net.Conn) {
	defer conn.Close()
	readAvailable(conn, 200*time.Millisecond)
	writeOK(conn)
}

func startFixture(t *testing.T, handler func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handler(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func withTightBudget(t *testing.T) {
	t.Helper()
	origMin, origMax := minBudget, maxBudget
	minBudget, maxBudget = 800*time.Millisecond, 2*time.Second
	t.Cleanup(func() { minBudget, maxBudget = origMin, origMax })
}

func TestTest_CLTEVulnerableFixtureFlagsOnlyCLTE(t *testing.T) {
	withTightBudget(t)
	addr := startFixture(t, clteVulnHandler)
	findings := Test(context.Background(), "http://"+addr+"/", nil)

	var sawCLTE, sawTECL bool
	for _, f := range findings {
		if strings.Contains(f.Title, "CL.TE") {
			sawCLTE = true
		}
		if strings.Contains(f.Title, "TE.CL") {
			sawTECL = true
		}
		if !f.Exploited {
			t.Errorf("finding %q not marked Exploited", f.Title)
		}
		if f.RawRequest == "" {
			t.Errorf("finding %q has no captured raw request", f.Title)
		}
		if !strings.Contains(f.RawRequest, "Transfer-Encoding: chunked") {
			t.Errorf("expected the raw request to be the actual crafted desync probe, got: %q", f.RawRequest)
		}
	}
	if !sawCLTE {
		t.Errorf("expected a CL.TE finding against a CL.TE-vulnerable fixture, got %+v", findings)
	}
	if sawTECL {
		t.Errorf("did not expect a TE.CL finding against a CL.TE-only-vulnerable fixture, got %+v", findings)
	}
}

func TestTest_TECLVulnerableFixtureFlagsOnlyTECL(t *testing.T) {
	withTightBudget(t)
	addr := startFixture(t, teclVulnHandler)
	findings := Test(context.Background(), "http://"+addr+"/", nil)

	var sawCLTE, sawTECL bool
	for _, f := range findings {
		if strings.Contains(f.Title, "CL.TE") {
			sawCLTE = true
		}
		if strings.Contains(f.Title, "TE.CL") {
			sawTECL = true
		}
	}
	if sawCLTE {
		t.Errorf("did not expect a CL.TE finding against a TE.CL-only-vulnerable fixture, got %+v", findings)
	}
	if !sawTECL {
		t.Errorf("expected a TE.CL finding against a TE.CL-vulnerable fixture, got %+v", findings)
	}
}

func TestTest_TETEVulnerableFixtureFlagsOnlyTETE(t *testing.T) {
	withTightBudget(t)
	addr := startFixture(t, teteVulnHandler)
	findings := Test(context.Background(), "http://"+addr+"/", nil)

	var sawCLTE, sawTECL, sawTETE bool
	for _, f := range findings {
		switch {
		case strings.Contains(f.Title, "TE.TE"):
			sawTETE = true
			if !f.Exploited {
				t.Errorf("finding %q not marked Exploited", f.Title)
			}
			if strings.Count(f.RawRequest, "Transfer-Encoding: chunked") != 2 {
				t.Errorf("expected the raw request to carry the duplicated header twice, got: %q", f.RawRequest)
			}
		case strings.Contains(f.Title, "TE.CL"):
			sawTECL = true
		case strings.Contains(f.Title, "CL.TE"):
			sawCLTE = true
		}
	}
	if sawCLTE || sawTECL {
		t.Errorf("expected no CL.TE/TE.CL finding against a fixture that correctly trusts a single, unambiguous Transfer-Encoding header, got %+v", findings)
	}
	if !sawTETE {
		t.Errorf("expected a TE.TE finding against a TE.TE-vulnerable (duplicate-header) fixture, got %+v", findings)
	}
}

func TestTest_CleanFixtureProducesNoFindings(t *testing.T) {
	withTightBudget(t)
	addr := startFixture(t, cleanHandler)
	findings := Test(context.Background(), "http://"+addr+"/", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a non-desynced fixture, got %+v", findings)
	}
}

func TestTest_UnreachableTargetProducesNoFindings(t *testing.T) {
	withTightBudget(t)
	findings := Test(context.Background(), "http://127.0.0.1:1/", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against an unreachable target, got %+v", findings)
	}
}

// globalSlowdownHandler returns a handler simulating a target that's
// perfectly healthy (fast, no real desync) when its baseline is first
// measured, but becomes uniformly slow for every request afterward --
// including an ordinary, unambiguous request -- for reasons that have
// nothing to do with request smuggling (real, unrelated server load,
// exactly the false-positive mechanism confirmed live against
// gdcdoc.gdc-tech.com: bbtool's own concurrent scan traffic made the
// shared backend briefly slow for EVERYTHING, and a crafted CL/TE
// probe landing in that window looked identical to a genuine hang).
// The first two connections (measureBaseline's own two samples) get a
// fast response; every connection after that -- both desync probes
// AND any later plain GET -- sleeps past budget before responding.
func globalSlowdownHandler(slowAfter time.Duration) func(net.Conn) {
	var n int32
	return func(conn net.Conn) {
		defer conn.Close()
		readAvailable(conn, 200*time.Millisecond)
		if atomic.AddInt32(&n, 1) > 2 {
			time.Sleep(slowAfter)
		}
		writeOK(conn)
	}
}

// TestTest_GlobalSlowdownProducesNoFindings locks in the fix for a
// real false positive: a hang that reproduces twice is NOT enough
// evidence of a front/back desync if the whole target has simply
// become slow for everything, unrelated to the crafted request --
// confirmed live against gdcdoc.gdc-tech.com, where an identical raw
// probe run moments later (outside the scan's own concurrent load)
// got a clean, fast response with no hang at all. The post-hang
// sanity GET this test locks in is what tells the two cases apart.
func TestTest_GlobalSlowdownProducesNoFindings(t *testing.T) {
	withTightBudget(t) // minBudget=800ms, maxBudget=2s
	addr := startFixture(t, globalSlowdownHandler(1500*time.Millisecond))
	findings := Test(context.Background(), "http://"+addr+"/", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the WHOLE target (not just the crafted probe) is slow, got %+v", findings)
	}
}

// TestMeasureBaseline_BailsOutWhenVolatile locks in the same fix
// cmdinjection/timing.go's baselineVarianceFloor exists for (see this
// file's own baselineVarianceFloor doc comment): two baseline samples
// disagreeing by more than the floor mean this target's latency can't
// be trusted to size budget against reliably.
func TestMeasureBaseline_BailsOutWhenVolatile(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n == 2 {
			time.Sleep(2500 * time.Millisecond) // disagrees with the first sample by more than baselineVarianceFloor (2s)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parsing test server URL: %v", err)
	}
	if _, err := measureBaseline(context.Background(), u); err == nil {
		t.Error("expected measureBaseline to error when two samples disagree by more than baselineVarianceFloor")
	}
}

// TestMeasureBaseline_AgreeingSamplesSucceed ensures ordinary, low-
// variance latency still produces a usable baseline.
func TestMeasureBaseline_AgreeingSamplesSucceed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parsing test server URL: %v", err)
	}
	if _, err := measureBaseline(context.Background(), u); err != nil {
		t.Errorf("expected no error for two agreeing samples, got %v", err)
	}
}
