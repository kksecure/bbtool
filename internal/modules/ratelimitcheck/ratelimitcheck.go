// Package ratelimitcheck generically detects when a sensitive,
// state-changing POST/PUT/PATCH endpoint (a product review, a feedback
// form, a coupon/voucher redemption, a contact form, placing an order
// -- NOT a login endpoint, which already has its own dedicated
// brute-force module, see internal/modules/authharden) has no visible
// rate-limiting or anti-automation protection at all: a small, bounded
// burst of near-identical requests all succeeds with no HTTP 429, no
// WAF-style block, and no CAPTCHA/challenge marker anywhere in any
// response.
//
// This is deliberately a lower-certainty, absence-of-a-control
// observation, not a proven exploit -- it is reported as Exploited:
// false and graded no higher than Info (absence of a control is
// inherently un-provable without a destructive demo this tool won't
// run, so it must never surface as a Medium/"vulnerability"), with
// wording that says what manual risk assessment it still needs, never
// "critical vulnerability". It exists because this exact gap (abuse of
// unthrottled review/feedback/coupon/order endpoints -- e.g. mass fake
// reviews, coupon-code brute-forcing, automated order flooding) is a
// real, common finding class in pentest reports that this project's
// existing TestBruteForceProtection-style checks never reach, since
// those are login-specific by construction.
//
// SAFETY, BY DESIGN: the burst is small (burstSize requests) and
// paced with the same ~150ms inter-request sleep already used
// elsewhere in this project for exactly this reason (see fuzz.go,
// webenum/certfiles.go, webenum/sensitivefiles.go) -- nothing here
// resembles an actual denial-of-service attempt. Any sign of
// throttling (429/403/503, or a CAPTCHA/challenge marker in the body)
// at ANY point in the burst is treated as "protection exists" and
// stops the burst immediately with no finding at all -- there is no
// path through this code that keeps hammering an endpoint that has
// already signaled it is defended.
package ratelimitcheck

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"bbtool/internal/modules/apischema"
	"bbtool/internal/rawreq"
)

const (
	SeverityInfo   = "info"
	SeverityMedium = "medium"
)

// Finding is one observation from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// burstSize is how many near-identical requests are sent once an
// endpoint looks worth testing -- small and bounded on purpose, see
// this package's own doc comment.
const burstSize = 10

// burstDelay is the pause between each burst request -- matches the
// "stay a polite scanner" pacing already used elsewhere in this
// project (fuzz.go, webenum/certfiles.go, webenum/sensitivefiles.go).
const burstDelay = 150 * time.Millisecond

// sensitiveActionKeywords are path/field-name substrings (checked
// case-insensitively) that mark an endpoint as a genuine sensitive,
// state-changing action worth testing -- deliberately narrow, so this
// module never fires against an arbitrary read-only-shaped or
// unrelated endpoint.
var sensitiveActionKeywords = []string{
	"review", "feedback", "comment", "coupon", "voucher", "redeem",
	"order", "cart", "checkout", "contact", "subscribe", "vote", "rating",
}

// excludedActionKeywords rule an endpoint OUT even if it also matches
// a sensitiveActionKeywords substring -- principally, anything
// login/auth-shaped, which already has its own dedicated brute-force
// module (internal/modules/authharden) with its own, more specific
// confirmation logic; testing it again here would be redundant noise,
// not a new finding.
var excludedActionKeywords = []string{
	"login", "signin", "logon", "session", "auth", "password", "token", "otp",
}

// throttleMarkers are response-body substrings (checked
// case-insensitively) that indicate a CAPTCHA/anti-automation
// challenge was presented -- any of these mean protection exists, not
// a finding.
var throttleMarkers = []string{
	"captcha", "recaptcha", "hcaptcha", "please verify you are human", "too many requests",
}

// looksLikeSensitiveAction reports whether path or any of bodyNames
// marks this endpoint as a genuine sensitive, state-changing action
// worth burst-testing, and not one already ruled out as login/auth-shaped.
func looksLikeSensitiveAction(path string, bodyNames []string) bool {
	combined := strings.ToLower(path)
	for _, f := range bodyNames {
		combined += " " + strings.ToLower(f)
	}
	for _, kw := range excludedActionKeywords {
		if strings.Contains(combined, kw) {
			return false
		}
	}
	for _, kw := range sensitiveActionKeywords {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

// looksLikeThrottled reports whether status/body indicate the request
// was blocked, rate-limited, or challenged rather than genuinely
// accepted.
func looksLikeThrottled(status int, body string) bool {
	if status == http.StatusTooManyRequests || status == http.StatusForbidden || status == http.StatusServiceUnavailable {
		return true
	}
	lower := strings.ToLower(body)
	for _, m := range throttleMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func looksLikeSuccess(status int) bool { return status >= 200 && status < 300 }

// sendOnce POSTs/PUTs/PATCHes raw (already-marshaled JSON) to fullURL
// and returns the response's status, body (capped), and the captured
// raw request text.
func sendOnce(ctx context.Context, client *http.Client, fullURL, method string, raw []byte) (status int, body string, rawRequest string, err error) {
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bytes.NewReader(raw))
	if err != nil {
		return 0, "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	rawRequest = rawreq.Capture(req)
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", rawRequest, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, string(respBody), rawRequest, nil
}

// TestAPIEndpoint sends a small, bounded burst of near-identical
// requests to ep (only when it looks like a sensitive, state-changing
// action per looksLikeSensitiveAction) and reports a finding only when
// EVERY single request in the burst succeeds (2xx) with no throttling
// signal (429/403/503 status or a CAPTCHA/challenge marker in any
// response body) at any point. Any sign of protection anywhere in the
// burst -- including the very first request not even looking like a
// genuine accepted submission -- stops the burst immediately with no
// finding: this is deliberately conservative, matching this project's
// standing "no false positives by design" rule, since this is an
// absence-of-a-control signal, not a direct exploit proof.
func TestAPIEndpoint(ctx context.Context, client *http.Client, baseURL string, ep apischema.Endpoint, onAttempt func(string)) []Finding {
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch {
		// A GET request has no state-changing body to burst-submit, and
		// this check is specifically about state-changing actions.
		return nil
	}

	fullURL, err := apischema.ResolveURL(baseURL, ep)
	if err != nil {
		return nil
	}

	_, bodyNames, _, baseline := apischema.BaselineParams(ep)
	if len(baseline) == 0 {
		return nil
	}
	if !looksLikeSensitiveAction(ep.Path, bodyNames) {
		return nil
	}

	raw, merr := json.Marshal(baseline)
	if merr != nil {
		return nil
	}

	if onAttempt != nil {
		onAttempt(fmt.Sprintf("checking for rate-limiting/anti-automation protection on sensitive endpoint %s %s (%d requests, %v apart)", method, fullURL, burstSize, burstDelay))
	}

	var statuses []int
	var firstRaw, lastRaw string
	for i := 0; i < burstSize; i++ {
		if ctx.Err() != nil {
			return nil
		}
		if i > 0 {
			time.Sleep(burstDelay)
		}
		status, body, rawRequest, serr := sendOnce(ctx, client, fullURL, method, raw)
		if serr != nil {
			// A network error mid-burst is inconclusive, not a finding.
			return nil
		}
		if i == 0 {
			firstRaw = rawRequest
		}
		lastRaw = rawRequest
		if looksLikeThrottled(status, body) {
			// Protection exists -- stop immediately, no finding.
			return nil
		}
		if !looksLikeSuccess(status) {
			// Doesn't even look like a genuinely accepted submission (the
			// synthetic baseline body may simply be rejected by real
			// validation) -- nothing to conclude either way.
			return nil
		}
		statuses = append(statuses, status)
	}

	return []Finding{{
		Title: "No rate-limiting/anti-automation protection detected on sensitive endpoint",
		// Info, never Medium: this is pure absence-of-a-control (a small
		// bounded burst all returned 2xx with no throttle signal) and is
		// inherently un-provable without a destructive demo this tool will not
		// perform. A quiet, polite 10-request burst clearing a window proves
		// nothing about real abuse resistance (IP-based limits, downstream WAF
		// rules, or per-account quotas this pattern never triggered), so it
		// must not surface as a Medium vulnerability -- only as an honest,
		// conservative informational observation.
		Severity: SeverityInfo,
		Description: fmt.Sprintf("Sending %d near-identical requests to %s (%s), %v apart, all succeeded (status 2xx: %v) with no HTTP 429/403/503 response "+
			"and no CAPTCHA/challenge marker in any response body. This endpoint looks like a sensitive, state-changing action (based on its path/field "+
			"names) with no visible anti-automation control. This may enable spam, abuse, or bulk manipulation at scale (e.g. mass fake reviews, "+
			"coupon-code brute-forcing, automated order/cart flooding) -- this is an absence-of-control observation from a small, bounded probe, not a "+
			"proven exploit. Manual review is recommended to confirm whether a control exists elsewhere (e.g. IP-based rate limiting, a WAF rule, or a "+
			"CAPTCHA gated behind a separate flow) that this scan's own request pattern didn't trigger.",
			burstSize, fullURL, method, burstDelay, statuses),
		Evidence:   fmt.Sprintf("%d identical requests, statuses: %v", burstSize, statuses),
		URL:        fullURL,
		Exploited:  false,
		RawRequest: firstRaw + "\n---last---\n" + lastRaw,
	}}
}
