// This file covers internal port scanning via a CONFIRMED SSRF
// parameter (Cross Site Port Attack / XSPA): once a parameter is
// already proven to reach attacker-influenced internal targets (via
// the metadata or blacklist-bypass techniques), the exact same
// parameter can enumerate what else is reachable from the server's own
// network position -- ports unreachable from the internet otherwise.
//
// bbtool never dials 127.0.0.1 itself here -- it only ever talks HTTP
// to the vulnerable application, which is the thing actually making
// the internal connection and deciding what to send back. That means
// there's no raw "connection refused" error for bbtool's own client to
// observe: whatever happened internally, bbtool gets back a normal,
// well-formed HTTP response from the vulnerable app itself. The real,
// observable signal is therefore a BASELINE comparison, the same
// pattern this project already uses elsewhere (cachedeception,
// hostheader, storedxss): fetch a port that's essentially certain to
// be closed (a reserved, near-never-used port) as the "closed"
// baseline, then flag any candidate port whose response meaningfully
// differs from it (different status, a body length far outside the
// baseline's, or a very different response time) -- evidence the
// vulnerable app itself behaved differently for that port, not a
// guessed status code.
package ssrf

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"bbtool/internal/httpcheck"
)

const portScanRequestTimeout = 5 * time.Second

// baselineClosedPort is IANA-reserved and essentially never bound by
// any real service -- used as the "definitely closed" reference point.
const baselineClosedPort = 1

// commonInternalPorts is intentionally short -- this is a safe-probe
// confirmation of XSPA, not an exhaustive scanner.
var commonInternalPorts = []int{22, 80, 443, 3306, 5432, 6379, 8080, 9200, 27017, 11211}

// portSignature is what's compared between the closed-port baseline
// and each candidate port.
type portSignature struct {
	status  int
	bodyLen int
	body    string // kept ONLY for the block/noise-page guard below -- not otherwise compared
	elapsed time.Duration
}

func differsFromBaseline(baseline, candidate portSignature) bool {
	if candidate.status != baseline.status {
		return true
	}
	// A body length within 10% of the baseline's (or both empty) looks
	// like the same "closed"-shaped response; anything further off
	// suggests the app's own handling of this port differed.
	if baseline.bodyLen == 0 {
		if candidate.bodyLen != 0 {
			return true
		}
	} else {
		diff := candidate.bodyLen - baseline.bodyLen
		if diff < 0 {
			diff = -diff
		}
		if float64(diff) > 0.1*float64(baseline.bodyLen) {
			return true
		}
	}
	// A response several times slower/faster than the baseline (a
	// closed port usually fails fast; an open one waiting on a real,
	// possibly-slow-to-respond service often doesn't) is worth noting
	// even when status/length happen to match -- but ONLY once the
	// absolute gap clears a floor large enough that ordinary request-
	// to-request jitter on a fast target can't cross it on its own (a
	// pure ratio check flagged ports at random in testing: two sub-5ms
	// requests can easily land 3x+ apart from scheduling noise alone
	// with nothing actually different about either one).
	const minTimingGap = 200 * time.Millisecond
	gap := candidate.elapsed - baseline.elapsed
	if gap < 0 {
		gap = -gap
	}
	if gap < minTimingGap || baseline.elapsed <= 0 {
		return false
	}
	ratio := float64(candidate.elapsed) / float64(baseline.elapsed)
	return ratio > 3 || ratio < 0.33
}

// portFetcher fetches a same-parameter signature for a candidate port
// (or baselineClosedPort itself, used both as the comparison point and
// to probe its own stability).
type portFetcher func(port int) (portSignature, string, error)

// portDiffersOnFreshBracket samples the closed-port baseline
// immediately before AND immediately after fetching port itself
// (bracketing it as tightly as this package's request-per-port
// round-trips allow), rather than comparing against one baseline
// sample reused across the whole 10-port loop.
//
// Found live in this SAME package's protocol.go (testOneScheme, fixed
// 2026-09-24 against viezu-master-files.com): reusing one baseline
// sampled once, up front, before a multi-request loop lets real
// elapsed time -- a politeness delay per candidate, times however many
// candidates came before this one -- pass between that sample and
// whichever candidate is actually being tested, so a page with
// anything time-sensitive in it (a rotating CDN/WAF request-ID, a
// cache-generation timestamp, ordinary rate-limiting/caching drift)
// can drift on its own and get misattributed to whichever port
// happened to be tried when the drift occurred. This is the identical
// stale-static-baseline-across-a-loop shape, just in the port-scan
// loop instead of the scheme-probe loop -- same fix: sample fresh,
// bracket it, and only trust the bracket if it's internally stable.
func portDiffersOnFreshBracket(fetch portFetcher, port int) bool {
	before, _, err := fetch(baselineClosedPort)
	if err != nil {
		return false
	}
	sig, _, err := fetch(port)
	if err != nil {
		return false
	}
	after, _, err := fetch(baselineClosedPort)
	if err != nil {
		return false
	}
	if differsFromBaseline(before, after) {
		// The closed-port baseline itself moved between the two samples
		// bracketing this candidate -- not stable enough to trust a
		// comparison against it right now, regardless of what the
		// candidate itself looked like.
		return false
	}
	if !differsFromBaseline(before, sig) {
		return false
	}
	// A real difference was found -- but not if the candidate's OWN
	// body reads like a block/noise page (httpcheck.LooksLikeBlockPage),
	// not real application content. Found live (2026-10-19, the real
	// Intigriti "Halloween Store" challenge): under this project's own
	// concurrent request load, a connection-reuse desync on the
	// target's backend produced a one-off 501 "Unsupported method"
	// protocol-error page for an otherwise perfectly ordinary port
	// probe -- a pure transport-layer accident with nothing to do with
	// which port was being probed, but still a genuine status-code
	// CHANGE from the closed-port baseline's 200 that this check's own
	// double-reproduction requirement didn't catch (the SAME noise
	// independently recurred across both bracketed trials often enough,
	// on a target apparently prone to it under load). Deliberately NOT
	// folded into differsFromBaseline itself -- that function is ALSO
	// used just above to judge the baseline's own before/after
	// stability, where a noise page appearing in "after" must still
	// correctly count as instability, not get waved through as "stable".
	return !httpcheck.LooksLikeBlockPage(sig.body)
}

// testInternalPortScanIfWarranted only runs once a parameter is
// already known to reach attacker-influenced internal targets (called
// right after a metadata or blacklist-bypass finding on this same
// parameter) -- probes commonInternalPorts on 127.0.0.1 through it,
// comparing each against a same-parameter fetch of a near-certainly-
// closed port.
func testInternalPortScanIfWarranted(ctx context.Context, u *url.URL, paramName string, onAttempt func(string)) []Finding {
	fetchPort := func(port int) (portSignature, string, error) {
		target := "http://127.0.0.1:" + strconv.Itoa(port) + "/"
		testURL := withParam(u, paramName, target)
		start := time.Now()
		res, err := fetchWithHeaders(ctx, newClient(ctx), "GET", testURL, nil)
		elapsed := time.Since(start)
		if err != nil {
			return portSignature{}, testURL, err
		}
		return portSignature{status: res.status, bodyLen: len(res.body), body: res.body, elapsed: elapsed}, testURL, nil
	}

	var different []string
	for _, port := range commonInternalPorts {
		if ctx.Err() != nil {
			break
		}
		if onAttempt != nil {
			onAttempt(fmt.Sprintf("port-scanning 127.0.0.1:%d via parameter %s", port, paramName))
		}
		if !portDiffersOnFreshBracket(fetchPort, port) {
			continue
		}
		// Reproduce before counting it: a single differing fetch over a
		// 10-port loop is exactly the shape ordinary rate-limiting,
		// response-caching, or dynamic-content drift accumulating across
		// the scan can produce -- and get misattributed to whichever
		// port happened to land on it. Same double-confirmation
		// discipline this project's own timing-based checks
		// (cmdinjection, redos, log4shell) already require before
		// reporting Exploited:true. Independently re-bracketed, not just
		// re-fetched, so this second trial can't be fooled by the exact
		// same stale-baseline shape either.
		if onAttempt != nil {
			onAttempt(fmt.Sprintf("re-checking 127.0.0.1:%d via parameter %s to confirm (not a one-off fluke)", port, paramName))
		}
		if !portDiffersOnFreshBracket(fetchPort, port) {
			continue
		}
		different = append(different, strconv.Itoa(port))
	}

	if len(different) == 0 {
		return nil
	}
	return []Finding{{
		Title:    "Internal port scan via SSRF parameter " + paramName + " (Cross Site Port Attack)",
		Severity: SeverityMedium, Exploited: false,
		Description: fmt.Sprintf("Using the already-confirmed SSRF parameter %s to probe common internal ports on "+
			"127.0.0.1 (the server's own loopback address, not reachable from outside its network), the port(s) below "+
			"produced a response that meaningfully differs (status, body length, or response time) from a same-parameter "+
			"fetch of port %d (reserved, essentially never bound by a real service -- the \"definitely closed\" "+
			"baseline). That difference means the vulnerable application itself behaved differently reaching these ports, "+
			"not a guessed status code. Any service listening only on localhost/internal addresses (an admin panel, a "+
			"database, an internal API) is reachable this way; verify manually what's actually running on each.",
			paramName, baselineClosedPort),
		Evidence: "differs from closed-port baseline: " + strings.Join(different, ", "),
		URL:      u.String(),
	}}
}
