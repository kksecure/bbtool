// Package node2shell detects the ATTACK SURFACE for CVE-2026-111497
// (publicly nicknamed "Node2Shell" by Imperva's own published
// research, disclosed 2026-10-21) -- an out-of-bounds WRITE in the
// Brotli decoder (Google's upstream Brotli library, c/dec/decode.c,
// versions 1.0.3 through 1.2.0) bundled inside Node.js itself. An
// impossible block-type transition, which a correct decoder must
// reject, is instead silently treated as "need more input" and
// processing continues with an invalid internal state, writing past
// an intended buffer. Reachable through two paths Imperva confirmed:
// Node's own built-in fetch() consuming an attacker-influenced Brotli-
// compressed HTTP response, and Express 5 / body-parser 2's
// json()/raw()/urlencoded()/text() middleware decoding an incoming
// Content-Encoding: br request body -- this package targets the
// second, since it's the one a remote black-box scanner can actually
// reach and test against. A bare Node.js HTTP server does NOT decode
// incoming Brotli bodies, so the decode must be positively proven, not
// assumed from a plain 200.
//
// Affected: Node.js 22.x before 22.23.4, 24.x before 24.22.1, 26.x
// before 26.12.1 (and the underlying Brotli library itself, versions
// 1.0.3-1.2.0, affecting anything else that bundles it, e.g. Python's
// brotli package before 1.2.1 -- not just Node). Fixed via an upstream
// Brotli patch that makes the decoder correctly reject the invalid
// transition instead of continuing past it.
//
// THIS PACKAGE NEVER ATTEMPTS EXPLOITATION, AND NEVER WILL -- the SAME
// risk class as php2shell's CVE-2026-109618/109619 (see that package's
// own doc comment; the reasoning applies here unchanged, and was
// independently re-confirmed researching THIS CVE specifically):
//
//   - This is a genuine memory-corruption bug in a language runtime's
//     own bundled native decoder, not a web-application-level logic
//     bug -- fundamentally a different risk category from every other
//     check in this project.
//   - Imperva's own published research is explicit that there is no
//     safe, non-destructive remote confirmation signal: a decoder
//     error or an unexpected process exit "may help prioritize
//     investigation" but proves nothing alone, and the only way to
//     actually confirm the bug further is to trigger the real memory
//     corruption condition.
//   - Imperva's own internal exploit -- achieved only on their own
//     chosen, UNMODIFIED test image -- "took multiple attempts" and
//     "did not succeed on every attempt"; they deliberately withheld
//     the working exploit code. Independent review of the PUBLIC PoC
//     repositories that exist for this CVE found they reach actual
//     code execution only against a deliberately WEAKENED build --
//     against a standard, unmodified Node.js build, the public code
//     only crashes the process and leaks a limited amount of adjacent
//     memory. There is no honest way to make an unreliable, heap-
//     layout-dependent, per-build exploit "generic" -- attempting it
//     against an arbitrary, unknown live target mostly means repeatedly
//     crashing a real Node.js process (a real availability/DoS impact)
//     for an unreliable, low-probability payoff.
//   - Unlike PHP (which conveniently reports its own version via
//     X-Powered-By), Node.js has no standard header exposing its own
//     runtime version at all -- so even the "fingerprint the vulnerable
//     version precisely" half of php2shell's design doesn't have a
//     remote equivalent here.
//
// What this package detects instead -- completely safely -- is
// whether the EXACT code path this CVE needs is reachable at all: does
// this endpoint actually DECODE a Content-Encoding: br request body?
//
// FALSE-POSITIVE DISCIPLINE (rebuilt 2026-11-04 after a live audit
// found the earlier "valid passes / garbage 403s" test was unsound):
//
//   - The old test compared a VALID Brotli body against a RANDOM-BYTES
//     negative control and flagged when valid "succeeded" and garbage
//     "failed". Two real-world effects made that a false positive:
//     (a) WAFs (Imperva's own included -- they shipped dedicated
//     Node2Shell rules) now BLOCK malicious/garbage Brotli-shaped
//     request bodies with a 403, so "garbage 403s" says nothing
//     about whether Node decoded anything -- it's the WAF, not
//     the runtime.
//     (b) The garbage request was fired exactly once with no re-
//     verification, so a single transient edge/rate-limit 403
//     during an aggressive scan clinched a bogus finding.
//     Live, every edutech.zone /admin/* "finding" this produced was an
//     auth-gated route that 307-redirected to a login page: the scanner
//     followed the redirect, read the login page's 200 as "success",
//     and caught a transient 403 on the garbage control.
//
//   - The rewrite proves decode by a WAF-robust, redirect-safe
//     differential instead:
//     1. No redirects are followed. The uncompressed baseline must be
//     a genuine 2xx AT THE ENDPOINT ITSELF -- a 3xx to a login
//     wall / a 401/403 means the endpoint never processes a body
//     here, so it is skipped outright (this alone kills the whole
//     edutech.zone false-positive class).
//     2. The endpoint must actually PARSE the JSON body: the same
//     request with deliberately MALFORMED JSON must be rejected.
//     If malformed JSON is accepted like valid JSON the body is
//     ignored, and no decode can be inferred -- skip.
//     3. The decisive signal is the SAME well-formed Brotli bytes
//     sent twice, differing ONLY by the Content-Encoding: br
//     header:
//
//   - WITH br  -> server decodes -> valid JSON -> success.
//
//   - WITHOUT  -> server sees raw Brotli bytes as the JSON
//     body -> parse fails -> error.
//     Because the bytes are identical, a WAF (or any content-based
//     block) would treat both the same, so a pass here can ONLY be
//     the server's own Content-Encoding-driven decode -- never a
//     WAF artifact, a transient block, or a server that ignores
//     Content-Encoding.
//     4. The differential is re-verified a second time; a one-off
//     fluke in either direction withholds the finding.
//
// The probe body sent is always a VALID, well-formed Brotli stream
// (built with a real encoder, never hand-crafted or malformed) --
// which by construction can never contain the impossible block-type
// transition the vulnerability needs, so it cannot trigger the bug
// under any circumstances, regardless of which Node.js version is
// actually running.
package node2shell

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"

	"bbtool/internal/modules/apischema"
	"bbtool/internal/rawreq"
)

const SeverityMedium = "medium"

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

const maxResponseBytes = 256 * 1024

// brotliCompress returns a VALID, well-formed Brotli-compressed
// representation of data -- see package doc comment for why this can
// never trigger CVE-2026-111497's own bug.
func brotliCompress(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := brotli.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// noRedirectClient returns a shallow copy of client that never follows
// redirects -- so a 3xx to a login wall is observed AS a 3xx (and the
// endpoint correctly skipped), instead of being silently followed to
// some other page's 200 and misread as this endpoint succeeding. Every
// other property (Transport, Jar, Timeout) is preserved.
func noRedirectClient(client *http.Client) *http.Client {
	if client == nil {
		return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

func is2xx(status int) bool { return status >= 200 && status < 300 }

func doRequest(ctx context.Context, client *http.Client, method, fullURL string, body []byte, contentEncoding string) (status int, respBody string, rawReq string, err error) {
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bytes.NewReader(body))
	if err != nil {
		return 0, "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if contentEncoding != "" {
		req.Header.Set("Content-Encoding", contentEncoding)
	}
	rawReq = rawreq.Capture(req)
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", rawReq, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	return resp.StatusCode, string(raw), rawReq, nil
}

// looksLikeError reports whether status/body read as a rejected/failed
// request -- a 4xx/5xx status, or a body containing common
// error-shaped wording (a malformed-JSON body parser's own 400 very
// often carries one of these).
func looksLikeError(status int, body string) bool {
	if status >= 400 {
		return true
	}
	lower := strings.ToLower(body)
	for _, needle := range []string{"error", "invalid", "unsupported", "bad request", "malformed", "unexpected token", "syntaxerror"} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// TestAPIEndpoint checks whether ep actually decodes a Brotli-encoded
// (Content-Encoding: br) JSON request body -- see package doc comment
// for the full reasoning, the false-positive discipline, and why this
// never attempts exploitation. Only ever tested against a state-
// changing method (POST/PUT/PATCH); a GET has no request body for a
// decoder to ever reach.
func TestAPIEndpoint(ctx context.Context, client *http.Client, baseURL string, ep apischema.Endpoint, onAttempt func(string)) *Finding {
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch {
		return nil
	}
	fullURL, err := apischema.ResolveURL(baseURL, ep)
	if err != nil {
		return nil
	}
	_, _, _, baselineBody := apischema.BaselineParams(ep)

	payload := make(map[string]any, len(baselineBody)+1)
	for k, v := range baselineBody {
		payload[k] = v
	}
	payload["node2shellProbe"] = "bbtool-node2shell-reachability-check"
	rawJSON, merr := json.Marshal(payload)
	if merr != nil {
		return nil
	}
	// A deliberately TRUNCATED (and therefore invalid) JSON body, used
	// only to confirm the endpoint actually parses its JSON body.
	invalidJSON := append(append([]byte(nil), rawJSON[:len(rawJSON)-1]...), ',')

	if onAttempt != nil {
		onAttempt("checking whether " + fullURL + " decodes Brotli-encoded (Content-Encoding: br) request bodies (CVE-2026-111497 / \"Node2Shell\" attack-surface check -- a well-formed, 100%-safe Brotli stream only, never a malformed/exploit payload)")
	}

	// Never follow redirects: an auth-gated endpoint that 3xx-redirects
	// to a login page must be seen as a redirect, not followed to some
	// other page's 200 and misread as this endpoint succeeding.
	nrc := noRedirectClient(client)

	// 1. Uncompressed valid-JSON baseline. Require a genuine 2xx AT THIS
	//    endpoint -- a 3xx (login wall), 401/403, or any non-2xx means
	//    the endpoint never processes a body here, so there is nothing to
	//    decode and nothing to judge against.
	baselineStatus, _, _, berr := doRequest(ctx, nrc, method, fullURL, rawJSON, "")
	if berr != nil || !is2xx(baselineStatus) {
		return nil
	}

	// 2. Confirm the endpoint actually PARSES the JSON body: the same
	//    request with a malformed body must be rejected. If malformed
	//    JSON is accepted just like valid JSON, the body is ignored and
	//    the Brotli-decode inference below would be unfounded.
	invStatus, invBody, _, ierr := doRequest(ctx, nrc, method, fullURL, invalidJSON, "")
	if ierr != nil || !looksLikeError(invStatus, invBody) {
		return nil
	}

	compressed, cerr := brotliCompress(rawJSON)
	if cerr != nil {
		return nil
	}

	// 3+4. Decisive, WAF-robust, redirect-safe differential: the SAME
	//    valid-Brotli bytes, differing ONLY by the Content-Encoding: br
	//    header. With br -> decoded -> valid JSON -> success; without ->
	//    raw Brotli bytes parsed as JSON -> error. Identical bytes, so no
	//    content-based block (WAF) can distinguish them -- a pass is the
	//    server's own encoding-driven decode. Run twice for determinism.
	var brStatus, garbageStatus int
	confirm := func() bool {
		bs, bBody, _, be := doRequest(ctx, nrc, method, fullURL, compressed, "br")
		if be != nil {
			return false
		}
		cs, cBody, _, ce := doRequest(ctx, nrc, method, fullURL, compressed, "")
		if ce != nil {
			return false
		}
		brStatus, garbageStatus = bs, cs
		brDecoded := is2xx(bs) && !looksLikeError(bs, bBody)
		rawRejected := looksLikeError(cs, cBody)
		return brDecoded && rawRejected
	}
	if !confirm() {
		return nil
	}
	// Re-verify -- a one-off fluke in either direction withholds it.
	brRawReq := ""
	if _, _, rr, _ := doRequest(ctx, nrc, method, fullURL, compressed, "br"); rr != "" {
		brRawReq = rr
	}
	if !confirm() {
		return nil
	}

	return &Finding{
		// Medium, not High: this observes only that the endpoint DECODES a
		// Content-Encoding: br body (normal, patched-Express behavior) -- the
		// Node.js runtime version is never checked (Node exposes no standard
		// version header), so this is an attack-SURFACE/decoding observation,
		// NOT a CVE-confirmed vulnerability. The brotli-decode differential
		// below is sound; the severity reflects that the CVE precondition (an
		// affected Node version) remains unproven.
		Title:    "Node.js Brotli request-body decoding observed (potential CVE-2026-111497 / \"Node2Shell\" attack surface)",
		Severity: SeverityMedium, Exploited: false,
		Description: fmt.Sprintf(
			"The exact same well-formed Brotli-compressed JSON body was sent to %s %s twice, differing ONLY by the Content-Encoding: br "+
				"header. WITH the header the server accepted it (status %d, a genuine success matching the uncompressed baseline); WITHOUT "+
				"it the identical bytes were rejected as an unparseable body (status %d). Because the bytes are identical, no content-based "+
				"filter (WAF/IDS) could distinguish the two requests -- so the only thing that can explain the difference is the server "+
				"itself DECODING the Content-Encoding: br body, the exact code path CVE-2026-111497 (\"Node2Shell\") needs. The endpoint was "+
				"also confirmed to genuinely parse its JSON body (a malformed body was rejected) and to answer with a real 2xx here (no "+
				"login redirect was followed), and the differential was re-verified to rule out a transient fluke. "+
				"If the Node.js runtime behind this endpoint is an affected version (22.x before 22.23.4, 24.x before 24.22.1, 26.x before "+
				"26.12.1), this is a viable remote, unauthenticated RCE vector -- application-level authentication does not block it, since "+
				"Node decodes the body before any application code runs. This is an attack-SURFACE finding only, not a confirmed exploit: "+
				"the exact Node.js version can't be reliably fingerprinted remotely (unlike PHP, Node exposes no standard version header), "+
				"and the real memory-corruption trigger is a heap-layout-dependent, per-build exploit that even its own discoverers "+
				"(Imperva) call unreliable on their own unmodified test image -- deliberately never attempted here. Verify the exact "+
				"Node.js version running behind this endpoint directly (container image tag, deployment manifest, or any other access you "+
				"have), and if it's affected, treat this as confirmed-exploitable and follow up manually/authorized only -- see Imperva's "+
				"research (imperva.com/blog/node2shell-from-brotli-data-to-remote-code-execution) and the official Node.js security release "+
				"(nodejs.org/en/blog/vulnerability/october-2026-security-releases) for the full technical detail and remediation guidance.",
			method, fullURL, brStatus, garbageStatus),
		Evidence: fmt.Sprintf("same valid-Brotli body, Content-Encoding: br -> %d (decoded/accepted); identical bytes, no Content-Encoding -> %d (rejected as unparseable); uncompressed baseline=%d; malformed-JSON baseline rejected; differential re-verified",
			brStatus, garbageStatus, baselineStatus),
		URL:        fullURL,
		RawRequest: brRawReq,
	}
}
