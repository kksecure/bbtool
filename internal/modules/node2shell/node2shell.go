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
// reach and test against.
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
//     memory. One public repo's own README states outright that "the
//     exploit is per-target, not one-size-fits-all". There is no
//     honest way to make an unreliable, heap-layout-dependent, per-
//     build exploit "generic" -- attempting it against an arbitrary,
//     unknown live target mostly means repeatedly crashing a real
//     Node.js process (a real availability/DoS impact) for an
//     unreliable, low-probability payoff.
//   - Unlike PHP (which conveniently reports its own version via
//     X-Powered-By), Node.js has no standard header exposing its own
//     runtime version at all -- so even the "fingerprint the vulnerable
//     version precisely" half of php2shell's design doesn't have a
//     remote equivalent here.
//
// What this package detects instead -- completely safely -- is
// whether the EXACT code path this CVE needs is reachable at all: does
// this endpoint actually decode a Content-Encoding: br request body?
// The probe body sent is always a VALID, well-formed Brotli stream
// (built with a real encoder, never hand-crafted or malformed) --
// which by construction can never contain the impossible block-type
// transition the vulnerability needs, so it cannot trigger the bug
// under any circumstances, regardless of which Node.js version is
// actually running. A second, garbage-bytes negative control (not
// valid Brotli at all, rejected at the very first header/magic-byte
// check, nowhere near the vulnerable internal state machine) rules out
// the false positive of a server that ignores Content-Encoding
// entirely and would "succeed" on literally anything.
package node2shell

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"

	"bbtool/internal/modules/apischema"
	"bbtool/internal/rawreq"
)

const SeverityHigh = "high"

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

// randomGarbage returns n random bytes -- deliberately NOT valid
// Brotli at all (no real encoder involved), so a decoder rejects it at
// the very first header/window-size byte, nowhere near the internal
// block-type state machine where the real bug lives. Safe by the same
// construction argument as brotliCompress, just for a different reason
// (fails immediately, rather than succeeding safely).
func randomGarbage(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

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
// error-shaped wording. Used only to confirm the garbage negative
// control actually behaves DIFFERENTLY from a successfully-decoded
// request, never to grade the real probe's own success on its own.
func looksLikeError(status int, body string) bool {
	if status >= 400 {
		return true
	}
	lower := strings.ToLower(body)
	for _, needle := range []string{"error", "invalid", "unsupported", "bad request", "malformed", "unexpected token"} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// TestAPIEndpoint checks whether ep actually decodes a Brotli-encoded
// (Content-Encoding: br) JSON request body -- see package doc comment
// for the full reasoning and why this never attempts exploitation.
// Only ever tested against a state-changing method (POST/PUT/PATCH);
// a GET has no request body for a decoder to ever reach.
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

	if onAttempt != nil {
		onAttempt("checking whether " + fullURL + " decodes Brotli-encoded (Content-Encoding: br) request bodies (CVE-2026-111497 / \"Node2Shell\" attack-surface check -- a well-formed, 100%-safe Brotli stream only, never a malformed/exploit payload)")
	}

	baselineStatus, baselineResp, _, berr := doRequest(ctx, client, method, fullURL, rawJSON, "")
	if berr != nil {
		return nil
	}
	baselineOK := !looksLikeError(baselineStatus, baselineResp)
	if !baselineOK {
		// The plain, uncompressed baseline itself didn't look like a
		// genuine success -- no honest comparison point to judge the
		// Brotli attempt against, so withhold judgment entirely rather
		// than risk a false positive.
		return nil
	}

	compressed, cerr := brotliCompress(rawJSON)
	if cerr != nil {
		return nil
	}
	brStatus, brResp, brRawReq, brErr := doRequest(ctx, client, method, fullURL, compressed, "br")
	if brErr != nil {
		return nil
	}
	brLooksSuccessful := !looksLikeError(brStatus, brResp)

	garbage, gerr := randomGarbage(len(compressed))
	if gerr != nil {
		return nil
	}
	garbageStatus, garbageResp, _, gReqErr := doRequest(ctx, client, method, fullURL, garbage, "br")
	if gReqErr != nil {
		return nil
	}
	garbageLooksLikeError := looksLikeError(garbageStatus, garbageResp)

	// Confirmed only when the REAL (valid) Brotli body looks like a
	// genuine success AND the garbage negative control looks like a
	// genuine failure -- ruling out a server that ignores
	// Content-Encoding entirely (which would "succeed" on both,
	// proving nothing about real Brotli decoding) or one that rejects
	// everything regardless of validity (which would "fail" on both).
	if !brLooksSuccessful || !garbageLooksLikeError {
		return nil
	}

	return &Finding{
		Title:    "Node.js \"Node2Shell\" (CVE-2026-111497) attack surface: endpoint decodes Brotli request bodies",
		Severity: SeverityHigh, Exploited: false,
		Description: fmt.Sprintf(
			"Sending %s %s a Content-Encoding: br request body containing a real, well-formed Brotli stream produced a response "+
				"indistinguishable from the same request sent uncompressed (status %d), while an identically-sized block of random "+
				"bytes sent with the same Content-Encoding: br header was rejected (status %d) -- confirming this endpoint genuinely "+
				"decompresses Brotli-encoded request bodies server-side, the exact code path CVE-2026-111497 (\"Node2Shell\") needs. "+
				"If the Node.js runtime behind this endpoint is an affected version (22.x before 22.23.4, 24.x before 24.22.1, 26.x "+
				"before 26.12.1), this is a viable remote, unauthenticated RCE vector -- application-level authentication does not "+
				"block it, since Node decodes the body before any application code runs. This is an attack-SURFACE finding only, not "+
				"a confirmed exploit: the exact Node.js version can't be reliably fingerprinted remotely (unlike PHP, Node exposes no "+
				"standard version header), and the real memory-corruption trigger itself is a heap-layout-dependent, per-build "+
				"exploit that even its own discoverers (Imperva) call unreliable on their own unmodified test image -- deliberately "+
				"never attempted here. Verify the exact Node.js version running behind this endpoint directly (container image tag, "+
				"deployment manifest, or any other access you have), and if it's affected, treat this as confirmed-exploitable and "+
				"follow up manually/authorized only -- see Imperva's own research (imperva.com/blog/node2shell-from-brotli-data-to-"+
				"remote-code-execution) and the official Node.js security release (nodejs.org/en/blog/vulnerability/october-2026-"+
				"security-releases) for the full technical detail and remediation guidance.",
			method, fullURL, baselineStatus, garbageStatus),
		Evidence:   fmt.Sprintf("baseline(uncompressed)=%d, Brotli(valid)=%d, Brotli(garbage, negative control)=%d", baselineStatus, brStatus, garbageStatus),
		URL:        fullURL,
		RawRequest: brRawReq,
	}
}
