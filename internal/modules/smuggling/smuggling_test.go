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
	"sync"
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

// strictExactMatchVulnHandler emulates a CL.TE-vulnerable chain (same
// front/back roles as clteVulnHandler) whose Transfer-Encoding
// recognition is strict and line-exact: a header line counts ONLY if it
// is precisely "Transfer-Encoding: chunked" (nothing else on the line,
// correct capitalization-insensitive header NAME, exactly one space,
// exact value), and exactly one such line -- any OTHER Transfer-
// Encoding-named line present at all (even with a different value) is
// treated as ambiguous and rejected outright, same as a real RFC 7230-
// compliant parser refusing a duplicate. None of this package's TE.TE
// obfuscation probes should be mistaken for the canonical header by
// this fixture -- proving they don't produce a false positive against a
// correctly-implemented hop.
func strictExactMatchVulnHandler(conn net.Conn) {
	defer conn.Close()
	all := readAvailable(conn, 200*time.Millisecond)
	idx := bytes.Index(all, []byte("\r\n\r\n"))
	if idx < 0 {
		return
	}
	headerBlock := string(all[:idx])
	body := all[idx+4:]

	var anyTECount, exactChunkedCount int
	for _, line := range strings.Split(headerBlock, "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), "transfer-encoding:") {
			anyTECount++
		}
		if line == "Transfer-Encoding: chunked" {
			exactChunkedCount++
		}
	}
	if anyTECount != 1 || exactChunkedCount != 1 || !strings.Contains(strings.ToLower(headerBlock), "content-length:") {
		writeOK(conn) // not recognized as unambiguous chunked -- safe fallback, no hang
		return
	}
	declaredCL := parseContentLength(headerBlock)
	if len(body) > declaredCL {
		body = body[:declaredCL]
	}
	if _, ok := chunkedComplete(body); ok {
		writeOK(conn)
		return
	}
	hangThenClose(conn)
}

// poisonedPoolHandler simulates the REAL mechanism
// attemptDifferentialPoC's differential-response technique exploits: a
// reverse proxy's single pooled backend connection being reused across
// genuinely separate client connections. This fixture directly plays
// that shared backend connection's role: whatever bytes are left over
// after processing one accepted connection's own request (trusting
// Transfer-Encoding over Content-Length, the CL.TE-family role) are
// PREPENDED onto the NEXT accepted connection's own bytes before
// parsing -- exactly what a shared, reused backend connection does
// after a CL.TE desync leaves a dangling fragment behind. Returns 404
// for any request whose request-line path contains
// "bbtool-smuggling-poc-" (the smuggled, nonexistent path), 200 for
// anything else -- the differential signal attemptDifferentialPoC looks
// for.
func poisonedPoolHandler() func(net.Conn) {
	var mu sync.Mutex
	var pending []byte
	return func(conn net.Conn) {
		defer conn.Close()
		all := readAvailable(conn, 300*time.Millisecond)
		mu.Lock()
		combined := append(append([]byte{}, pending...), all...)
		pending = nil
		mu.Unlock()

		idx := bytes.Index(combined, []byte("\r\n\r\n"))
		if idx < 0 {
			writeOK(conn)
			return
		}
		headerBlock := string(combined[:idx])
		body := combined[idx+4:]
		requestLine := strings.SplitN(headerBlock, "\r\n", 2)[0]

		if strings.Contains(strings.ToLower(headerBlock), "transfer-encoding:") {
			if consumed, complete := chunkedComplete(body); complete {
				mu.Lock()
				pending = append([]byte{}, body[consumed:]...)
				mu.Unlock()
			}
		}

		if strings.Contains(strings.ToLower(requestLine), "bbtool-smuggling-poc-") {
			conn.Write([]byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			return
		}
		writeOK(conn)
	}
}

// poisonedPoolHandlerTECL is poisonedPoolHandler's TE.CL-family
// counterpart: this fixture's simulated backend trusts Content-Length
// instead, so whatever comes after the declared length (rather than
// after the chunk terminator) is what gets stashed for the next
// connection.
func poisonedPoolHandlerTECL() func(net.Conn) {
	var mu sync.Mutex
	var pending []byte
	return func(conn net.Conn) {
		defer conn.Close()
		all := readAvailable(conn, 300*time.Millisecond)
		mu.Lock()
		combined := append(append([]byte{}, pending...), all...)
		pending = nil
		mu.Unlock()

		idx := bytes.Index(combined, []byte("\r\n\r\n"))
		if idx < 0 {
			writeOK(conn)
			return
		}
		headerBlock := string(combined[:idx])
		body := combined[idx+4:]
		requestLine := strings.SplitN(headerBlock, "\r\n", 2)[0]

		if strings.Contains(strings.ToLower(headerBlock), "content-length:") {
			declaredCL := parseContentLength(headerBlock)
			if declaredCL <= len(body) {
				mu.Lock()
				pending = append([]byte{}, body[declaredCL:]...)
				mu.Unlock()
			}
		}

		if strings.Contains(strings.ToLower(requestLine), "bbtool-smuggling-poc-") {
			conn.Write([]byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			return
		}
		writeOK(conn)
	}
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
	origMin, origMax, origDial := minBudget, maxBudget, dialTimeout
	minBudget, maxBudget = 800*time.Millisecond, 2*time.Second
	dialTimeout = 2 * time.Second
	t.Cleanup(func() { minBudget, maxBudget, dialTimeout = origMin, origMax, origDial })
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
		// clteVulnHandler reproduces the HANG deterministically but its
		// connections are genuinely independent (no shared pooled backend
		// / leftover-fragment reuse), so the differential-response split
		// PoC cannot reproduce against it -- this is the timing-only case,
		// which must now be reported Exploited:false (strongly suspected),
		// not Exploited:true.
		if f.Exploited {
			t.Errorf("timing-only finding %q must NOT be marked Exploited (no observed differential split against a non-pooled fixture)", f.Title)
		}
		if !strings.Contains(f.Title, "Suspected") {
			t.Errorf("expected a timing-only finding to be titled as suspected, got %q", f.Title)
		}
		if f.RawRequest == "" {
			t.Errorf("finding %q has no captured raw request", f.Title)
		}
		// Case-insensitive substring, not the exact literal spelling --
		// several TE.TE obfuscation variants (xchunked, tab-after-colon,
		// a comma-list, ...) deliberately carry a DIFFERENTLY-SPELLED
		// Transfer-Encoding header, by design (see probes' own doc
		// comments), so the raw request can't be expected to always
		// contain the one canonical "Transfer-Encoding: chunked" string.
		if !strings.Contains(strings.ToLower(f.RawRequest), "transfer-encoding") {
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
			// teteVulnHandler reproduces the hang but, like clteVulnHandler,
			// its connections are independent (no pooled-backend reuse), so
			// the differential split PoC can't reproduce -- timing-only,
			// now Exploited:false.
			if f.Exploited {
				t.Errorf("timing-only finding %q must NOT be marked Exploited (no observed differential split against a non-pooled fixture)", f.Title)
			}
			// Only the specific exact-duplicate variant's raw request is
			// expected to carry the literal header twice -- the fixture
			// also legitimately fires for the "differing duplicate
			// values" variant (teCount >= 2 either way), whose second
			// occurrence is deliberately spelled differently (see that
			// probe's own doc comment).
			if strings.Contains(f.Title, "duplicate Transfer-Encoding") && strings.Count(f.RawRequest, "Transfer-Encoding: chunked") != 2 {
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
	if _, _, err := measureBaseline(context.Background(), u); err == nil {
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
	if _, _, err := measureBaseline(context.Background(), u); err != nil {
		t.Errorf("expected no error for two agreeing samples, got %v", err)
	}
}

// TestMeasureBaseline_BailsOutOnVolatileStatus locks in the new
// status-code stability check attemptDifferentialPoC's own baseline
// comparison depends on: a page whose status code isn't even stable
// across two independent plain requests (a rotating A/B test, a flaky
// backend) can't be trusted to judge a post-attack status CHANGE as
// meaningful.
func TestMeasureBaseline_BailsOutOnVolatileStatus(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 2 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parsing test server URL: %v", err)
	}
	if _, _, err := measureBaseline(context.Background(), u); err == nil {
		t.Error("expected measureBaseline to error when two samples disagree on status code")
	}
}

// TestTest_StrictImplementationRejectsAllTEObfuscationVariants proves
// the TE.TE obfuscation probes added for the 2026-10-27 request-
// smuggling gap audit don't produce a false positive against a
// correctly-implemented, strict hop: only the canonical, unobfuscated
// CL.TE probe should ever flag against strictExactMatchVulnHandler.
func TestTest_StrictImplementationRejectsAllTEObfuscationVariants(t *testing.T) {
	withTightBudget(t)
	addr := startFixture(t, strictExactMatchVulnHandler)
	findings := Test(context.Background(), "http://"+addr+"/", nil)

	var sawCLTE bool
	for _, f := range findings {
		if f.Title == "" {
			continue
		}
		if strings.Contains(f.Title, "CL.TE") && !strings.Contains(f.Title, "TE.TE") {
			sawCLTE = true
			continue
		}
		t.Errorf("expected no finding other than the canonical CL.TE one against a strict, correctly-implemented hop, got %q", f.Title)
	}
	if !sawCLTE {
		t.Errorf("expected the canonical CL.TE finding to still fire against strictExactMatchVulnHandler, got %+v", findings)
	}
}

// TestAttemptDifferentialPoC_CLTEPoisonedPoolProducesEvidence proves
// the CL.TE-family differential-response proof-of-concept (see
// cltePoCRequest's own doc comment) works end to end against a fixture
// that genuinely reproduces the real mechanism (a shared backend
// connection poisoned by one client connection's leftover fragment,
// then reused by a separate one) -- the standard, industry-accepted
// confirmation technique this project chose over touching real
// bystander traffic.
func TestAttemptDifferentialPoC_CLTEPoisonedPoolProducesEvidence(t *testing.T) {
	withTightBudget(t)
	addr := startFixture(t, poisonedPoolHandler())
	u, err := url.Parse("http://" + addr + "/")
	if err != nil {
		t.Fatalf("parsing fixture URL: %v", err)
	}
	_, baselineStatus, err := measureBaseline(context.Background(), u)
	if err != nil {
		t.Fatalf("measureBaseline: %v", err)
	}
	if baselineStatus != 200 {
		t.Fatalf("expected a 200 baseline, got %d", baselineStatus)
	}

	evidence, rawReq, ok := attemptDifferentialPoC(context.Background(), u, probes[0] /* CL.TE */, baselineStatus)
	if !ok {
		t.Fatal("expected attemptDifferentialPoC to succeed against a genuinely poisoned-pool fixture")
	}
	if !strings.Contains(evidence, "404") {
		t.Errorf("expected evidence to mention the hijacked 404 status, got %q", evidence)
	}
	if !strings.Contains(rawReq, "bbtool-smuggling-poc-") {
		t.Errorf("expected the raw attack request to carry the smuggled marker path, got %q", rawReq)
	}
}

// TestAttemptDifferentialPoC_TECLPoisonedPoolProducesEvidence is
// TestAttemptDifferentialPoC_CLTEPoisonedPoolProducesEvidence's TE.CL-
// family counterpart (see teclPoCRequest's own doc comment).
func TestAttemptDifferentialPoC_TECLPoisonedPoolProducesEvidence(t *testing.T) {
	withTightBudget(t)
	addr := startFixture(t, poisonedPoolHandlerTECL())
	u, err := url.Parse("http://" + addr + "/")
	if err != nil {
		t.Fatalf("parsing fixture URL: %v", err)
	}
	_, baselineStatus, err := measureBaseline(context.Background(), u)
	if err != nil {
		t.Fatalf("measureBaseline: %v", err)
	}

	evidence, _, ok := attemptDifferentialPoC(context.Background(), u, probes[1] /* TE.CL */, baselineStatus)
	if !ok {
		t.Fatal("expected attemptDifferentialPoC to succeed against a genuinely poisoned-pool TE.CL fixture")
	}
	if !strings.Contains(evidence, "404") {
		t.Errorf("expected evidence to mention the hijacked 404 status, got %q", evidence)
	}
}

// TestAttemptDifferentialPoC_CleanFixtureProducesNoEvidence is the
// false-positive guard: a fixture whose connections are genuinely
// independent (no pooling/leftover-fragment reuse at all, exactly like
// a real non-vulnerable server) must never report differential-response
// evidence, however the attack request happens to be shaped.
func TestAttemptDifferentialPoC_CleanFixtureProducesNoEvidence(t *testing.T) {
	withTightBudget(t)
	addr := startFixture(t, cleanHandler)
	u, err := url.Parse("http://" + addr + "/")
	if err != nil {
		t.Fatalf("parsing fixture URL: %v", err)
	}
	_, baselineStatus, err := measureBaseline(context.Background(), u)
	if err != nil {
		t.Fatalf("measureBaseline: %v", err)
	}

	for _, p := range []probe{probes[0], probes[1]} { // CL.TE, TE.CL
		if _, _, ok := attemptDifferentialPoC(context.Background(), u, p, baselineStatus); ok {
			t.Errorf("expected no differential-response evidence against a clean, non-pooled fixture for %s", p.name)
		}
	}
}

// TestAttemptDifferentialPoCTwice_RequiresBothAttemptsToSucceed proves
// the "reproduce twice" discipline attemptDifferentialPoCTwice applies:
// a fixture that only poisons the pool on its FIRST poisoning cycle (a
// stand-in for a one-off coincidence, not a real, deterministic
// desync) must not be trusted.
func TestAttemptDifferentialPoCTwice_RequiresBothAttemptsToSucceed(t *testing.T) {
	withTightBudget(t)
	real := poisonedPoolHandler()
	// The first attack+confirm PAIR (2 connections) goes through the
	// real, poisoning-aware handler; everything after that (the second
	// pair) is answered by a plain, unrelated 200 -- simulating a
	// one-off fluke that doesn't reproduce on the second, independent
	// attempt. baselineStatus is a known, hardcoded 200 (matching both
	// handlers' own plain-GET behavior) rather than measured through
	// this same connection-counting fixture, so measureBaseline's own
	// two samples don't consume connections this test needs to count
	// precisely.
	var cycles int32
	addr := startFixture(t, func(conn net.Conn) {
		n := atomic.AddInt32(&cycles, 1)
		if n <= 2 {
			real(conn)
			return
		}
		cleanHandler(conn)
	})
	u, err := url.Parse("http://" + addr + "/")
	if err != nil {
		t.Fatalf("parsing fixture URL: %v", err)
	}

	if _, _, ok := attemptDifferentialPoCTwice(context.Background(), u, probes[0], 200, nil); ok {
		t.Error("expected attemptDifferentialPoCTwice to reject a signal that didn't reproduce on the second attempt")
	}
}

// clteStrictVulnPoisonedPoolHandler is the one fixture that drives
// Test()'s FULL confirmed path to Exploited:true. It recognizes ONLY a
// strict, canonical single "Transfer-Encoding: chunked" header (so none
// of the TE.TE/obfuscation probes trip it -- keeping exactly ONE probe,
// the canonical CL.TE one, in play and the test deterministic), and for
// such a request it behaves as a CL.TE-vulnerable shared backend: the
// front hop trusts Content-Length (forwards declaredCL bytes), the back
// hop trusts Transfer-Encoding (chunk-decodes the forwarded slice). An
// incomplete forwarded chunked stream HANGS (the timing signal, so it
// reproduces twice); a complete one has any bytes left after the chunk
// terminator PREPENDED onto the next accepted connection (the shared,
// reused backend connection the differential-response PoC poisons). A
// (possibly poisoned) request whose request line names the smuggled
// bbtool-smuggling-poc- path returns 404; everything else returns 200.
func clteStrictVulnPoisonedPoolHandler() func(net.Conn) {
	var mu sync.Mutex
	var pending []byte
	return func(conn net.Conn) {
		defer conn.Close()
		all := readAvailable(conn, 300*time.Millisecond)
		mu.Lock()
		combined := append(append([]byte{}, pending...), all...)
		pending = nil
		mu.Unlock()

		idx := bytes.Index(combined, []byte("\r\n\r\n"))
		if idx < 0 {
			return
		}
		headerBlock := string(combined[:idx])
		body := combined[idx+4:]
		requestLine := strings.SplitN(headerBlock, "\r\n", 2)[0]

		// A (possibly poisoned) request naming the smuggled, nonexistent
		// path -- the differential signal attemptDifferentialPoC looks for.
		if strings.Contains(strings.ToLower(requestLine), "bbtool-smuggling-poc-") {
			conn.Write([]byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			return
		}

		var anyTECount, exactChunkedCount int
		for _, line := range strings.Split(headerBlock, "\r\n") {
			if strings.HasPrefix(strings.ToLower(line), "transfer-encoding:") {
				anyTECount++
			}
			if line == "Transfer-Encoding: chunked" {
				exactChunkedCount++
			}
		}
		if anyTECount != 1 || exactChunkedCount != 1 || !strings.Contains(strings.ToLower(headerBlock), "content-length:") {
			writeOK(conn) // plain GET or a non-canonical TE shape -- safe fast 200
			return
		}

		declaredCL := parseContentLength(headerBlock)
		forwarded := body
		if len(forwarded) > declaredCL {
			forwarded = forwarded[:declaredCL]
		}
		consumed, complete := chunkedComplete(forwarded)
		if !complete {
			hangThenClose(conn) // back hop waiting for bytes that never arrive
			return
		}
		if leftover := forwarded[consumed:]; len(leftover) > 0 {
			mu.Lock()
			pending = append([]byte{}, leftover...)
			mu.Unlock()
		}
		writeOK(conn)
	}
}

// TestTest_TimingOnlyIsNotExploited locks in the re-gated Exploited flag:
// a fixture that deterministically reproduces the HANG (timing signal,
// twice) but has genuinely independent connections (no pooled-backend
// reuse, so the differential split PoC cannot reproduce) must now be
// reported HIGH but Exploited:false -- strong timing evidence is no
// longer, on its own, enough to claim an observed desync.
func TestTest_TimingOnlyIsNotExploited(t *testing.T) {
	withTightBudget(t)
	addr := startFixture(t, clteVulnHandler)
	findings := Test(context.Background(), "http://"+addr+"/", nil)

	var sawCLTE bool
	for _, f := range findings {
		if !strings.Contains(f.Title, "CL.TE") {
			continue
		}
		sawCLTE = true
		if f.Exploited {
			t.Errorf("timing-only finding %q must be Exploited:false", f.Title)
		}
		if f.Severity != SeverityHigh {
			t.Errorf("expected timing-only finding to stay HIGH, got %q", f.Severity)
		}
		if !strings.Contains(f.Title, "Suspected") {
			t.Errorf("expected timing-only finding titled as suspected, got %q", f.Title)
		}
		if !strings.Contains(strings.ToLower(f.Description), "not reproduce") {
			t.Errorf("expected timing-only description to say the split PoC did not reproduce, got %q", f.Description)
		}
	}
	if !sawCLTE {
		t.Errorf("expected a CL.TE timing finding against a hanging fixture, got %+v", findings)
	}
}

// TestTest_DifferentialSplitSuccessIsExploited is the positive half: a
// fixture that both HANGS on the crafted timing probe AND poisons its
// shared backend pool (so the differential split PoC reproduces twice)
// must earn Exploited:true -- the only outcome that now does.
func TestTest_DifferentialSplitSuccessIsExploited(t *testing.T) {
	withTightBudget(t)
	addr := startFixture(t, clteStrictVulnPoisonedPoolHandler())
	findings := Test(context.Background(), "http://"+addr+"/", nil)

	var sawExploitedCLTE bool
	for _, f := range findings {
		if !strings.Contains(f.Title, "CL.TE") {
			continue
		}
		if !f.Exploited {
			t.Errorf("expected a confirmed differential-split CL.TE finding to be Exploited:true, got %q (%s)", f.Title, f.Evidence)
			continue
		}
		sawExploitedCLTE = true
		if strings.Contains(f.Title, "Suspected") {
			t.Errorf("a confirmed finding must not be titled as suspected, got %q", f.Title)
		}
		if !strings.Contains(f.Evidence, "differential-response PoC") {
			t.Errorf("expected confirmed finding evidence to carry the differential PoC proof, got %q", f.Evidence)
		}
		if !strings.Contains(f.RawRequest, "bbtool-smuggling-poc-") {
			t.Errorf("expected the raw request to include the smuggled PoC path, got %q", f.RawRequest)
		}
	}
	if !sawExploitedCLTE {
		t.Fatalf("expected a confirmed, Exploited:true CL.TE finding against a hang+poisoned-pool fixture, got %+v", findings)
	}
}
