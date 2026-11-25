// timingverify.go independently re-verifies a nuclei match whose
// payload is a time-delay SQL injection idiom (MySQL SLEEP(), Postgres
// pg_sleep(), MySQL BENCHMARK(), MSSQL WAITFOR DELAY) before bbtool
// trusts it -- found live: a CRITICAL "MapSVG < 6.2.20 - Unauthenticated
// SQLi" (CVE-2022-0592) match against produccionvegetalunrc.org and its
// subdomains that turned out to be a complete false positive on
// investigation -- every matched path returned an identical generic
// Apache 404 (no WordPress, no MapSVG plugin, no wp-json REST API at
// all reachable), and the target's own baseline latency, with ZERO
// payload, already varied 2.68s-5.22s across repeated plain requests --
// comfortably enough to cross nuclei's naive "duration >= 6" check by
// pure chance. The real, current upstream nuclei template for this CVE
// actually requires FOUR conditions (duration, status 200, JSON
// content-type, "map" in the body) -- but a stale/outdated local
// template cache can silently run a weaker, timing-only revision, and
// nuclei's JSONL output gives bbtool no way to tell which version of a
// template actually produced a given match. This isn't specific to
// MapSVG: it's a systemic risk for ANY time-based nuclei template,
// exactly the same false-positive class this project already found and
// fixed in its own cmdinjection/blindsqli timing checks this session
// (a volatile-baseline target coincidentally passing a doubling-round
// proportional-scaling check) -- mirrored here with the identical
// 2-baseline-variance + 3-round-scaling discipline.
package nuclei

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
)

const (
	timingBaselineVarianceFloor = 2 * time.Second
	timingGapFloor              = 4 * time.Second
	timingSecondRoundRatioMin   = 1.4
	timingThirdRoundMultiplier  = 5
	timingThirdRoundRatioMin    = 2.5
	timingVerifyRequestTimeout  = 45 * time.Second
)

// timingPayloadPattern is one DB-specific time-delay injection idiom.
// group 1 of re is always the numeric delay in seconds; rebuild
// produces the exact substring to substitute a new delay in with.
type timingPayloadPattern struct {
	re      *regexp.Regexp
	rebuild func(seconds int) string
}

var timingPayloadPatterns = []timingPayloadPattern{
	{regexp.MustCompile(`(?i)SLEEP\((\d+)\)`), func(n int) string { return fmt.Sprintf("SLEEP(%d)", n) }},
	{regexp.MustCompile(`(?i)pg_sleep\((\d+)\)`), func(n int) string { return fmt.Sprintf("pg_sleep(%d)", n) }},
	{regexp.MustCompile(`(?i)BENCHMARK\((\d+)\s*,`), func(n int) string { return fmt.Sprintf("BENCHMARK(%d,", n) }},
	{regexp.MustCompile(`(?i)WAITFOR\s+DELAY\s+'0:0:(\d+)'`), func(n int) string { return fmt.Sprintf("WAITFOR DELAY '0:0:%d'", n) }},
}

// extractTimingPayload finds a recognized time-delay pattern in rawURL
// (nuclei's own reported matched-at URL, still in whatever encoding
// nuclei itself used) and returns which pattern matched plus its
// current numeric delay. Deliberately scoped to the URL only (query
// string/path), not a POST body -- covers the overwhelming majority of
// real time-based nuclei templates; a body-based payload is a narrower,
// documented gap, not silently mishandled.
func extractTimingPayload(rawURL string) (patternIdx, seconds int, ok bool) {
	for i, p := range timingPayloadPatterns {
		if m := p.re.FindStringSubmatch(rawURL); m != nil {
			n, err := strconv.Atoi(m[1])
			if err == nil && n > 0 {
				return i, n, true
			}
		}
	}
	return 0, 0, false
}

// LooksTimeBased reports whether matchedAt's payload is a recognized
// time-delay injection idiom worth independently re-verifying before
// trusting nuclei's own single-shot timing claim.
func LooksTimeBased(matchedAt string) bool {
	_, _, ok := extractTimingPayload(matchedAt)
	return ok
}

// withTimingDuration rebuilds rawURL with its time-delay payload's
// numeric argument replaced by seconds, leaving everything else
// (path, other query params, encoding) untouched.
func withTimingDuration(rawURL string, patternIdx, seconds int) string {
	p := timingPayloadPatterns[patternIdx]
	return p.re.ReplaceAllString(rawURL, p.rebuild(seconds))
}

// requestMethod extracts the HTTP method from RawRequest's own first
// line ("METHOD /path HTTP/1.1") -- defaults to GET (the overwhelming
// common case for a URL-based time-delay payload) if RawRequest is
// empty or unparseable.
func requestMethod(rawRequest string) string {
	firstLine, _, _ := strings.Cut(rawRequest, "\r\n")
	firstLine, _, _ = strings.Cut(firstLine, "\n")
	method, _, ok := strings.Cut(strings.TrimSpace(firstLine), " ")
	if !ok || method == "" {
		return http.MethodGet
	}
	return strings.ToUpper(method)
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func scalesProportionally(gap1, gap2 time.Duration, ratioMin float64) bool {
	if gap1 <= 0 {
		return false
	}
	return float64(gap2)/float64(gap1) >= ratioMin
}

func newTimingClient(ctx context.Context) *http.Client {
	transport := &http.Transport{}
	httpproxy.Apply(ctx, transport)
	return &http.Client{Timeout: timingVerifyRequestTimeout, Transport: ratelimit.WrapTransport(ctx, transport)}
}

// VerifyTimingMatch independently re-verifies a nuclei match whose
// matched-at URL contains a recognized time-delay injection payload,
// using the same discipline already proven out live this session for
// cmdinjection/blindsqli: two independent baseline samples (the exact
// same request with the delay argument set to 0, exercising the same
// code path with zero deliberate delay) must agree within a variance
// floor before the target's own timing is trusted at all; then the
// original delay must clear a gap floor over that baseline; doubling
// it must reproduce AND scale proportionally; a third, much larger
// request (5x the original) must scale proportionally again -- only
// then is this confirmed. Any earlier failure returns false with an
// honest reason, never a guess.
func VerifyTimingMatch(ctx context.Context, client *http.Client, f Finding) (confirmed bool, note string) {
	return verifyTimingMatchWithParams(ctx, client, f,
		timingGapFloor, timingBaselineVarianceFloor, timingSecondRoundRatioMin, timingThirdRoundMultiplier, timingThirdRoundRatioMin)
}

// verifyTimingMatchWithParams is VerifyTimingMatch's parameterized
// implementation -- split out so tests can use small, fast floors/
// multipliers instead of the real (many-second) defaults above, the
// same reason uploadtest's imageTragickProbeWithParams and
// cmdinjection's timingBlindProbe exist separately from their own
// real-defaults wrappers.
func verifyTimingMatchWithParams(ctx context.Context, client *http.Client, f Finding,
	gapFloor, varianceFloor time.Duration, secondRoundRatioMin float64, thirdMultiplier int, thirdRoundRatioMin float64) (confirmed bool, note string) {
	if client == nil {
		client = newTimingClient(ctx)
	}
	if f.MatchedAt == "" {
		return false, "no matched-at URL to verify"
	}
	patternIdx, origSeconds, ok := extractTimingPayload(f.MatchedAt)
	if !ok {
		return false, "not a recognized time-delay payload shape"
	}
	method := requestMethod(f.RawRequest)

	get := func(seconds int) (time.Duration, error) {
		req, err := http.NewRequestWithContext(ctx, method, withTimingDuration(f.MatchedAt, patternIdx, seconds), nil)
		if err != nil {
			return 0, err
		}
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return time.Since(start), nil
	}

	base1, err := get(0)
	if err != nil {
		return false, "baseline request failed: " + err.Error()
	}
	base2, err := get(0)
	if err != nil {
		return false, "baseline request failed: " + err.Error()
	}
	if variance := absDuration(base2 - base1); variance >= varianceFloor {
		return false, fmt.Sprintf("target latency too volatile to verify reliably (two baseline samples disagreed by %s)", variance.Round(time.Millisecond))
	}
	baseline := base1
	if base2 > baseline {
		baseline = base2
	}

	round1, err := get(origSeconds)
	if err != nil {
		return false, "round 1 request failed: " + err.Error()
	}
	gap1 := round1 - baseline
	if gap1 < gapFloor {
		return false, fmt.Sprintf("no meaningful delay over baseline (got %s, need >= %s)", gap1.Round(time.Millisecond), gapFloor)
	}

	secondSeconds := origSeconds * 2
	round2, err := get(secondSeconds)
	if err != nil {
		return false, "round 2 request failed: " + err.Error()
	}
	gap2 := round2 - baseline
	if gap2 < gapFloor || !scalesProportionally(gap1, gap2, secondRoundRatioMin) {
		return false, "doubling the delay did not reproduce a proportionally larger response time -- consistent with volatile baseline latency, not a real injected delay"
	}

	thirdSeconds := origSeconds * thirdMultiplier
	round3, err := get(thirdSeconds)
	if err != nil {
		return false, "round 3 request failed: " + err.Error()
	}
	gap3 := round3 - baseline
	if gap3 < gapFloor || !scalesProportionally(gap1, gap3, thirdRoundRatioMin) {
		return false, "a much larger delay request did not scale up proportionally again -- not confirmed"
	}

	return true, fmt.Sprintf("independently reproduced across 3 rounds: baseline %s, %ds request -> +%s, %ds request -> +%s, %ds request -> +%s",
		baseline.Round(time.Millisecond), origSeconds, gap1.Round(time.Millisecond), secondSeconds, gap2.Round(time.Millisecond), thirdSeconds, gap3.Round(time.Millisecond))
}
