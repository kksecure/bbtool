// Package rscdos fingerprints CVE-2025-55184 (React Server Components
// Denial of Service) and its sibling CVE-2025-55183 (source-code
// exposure): react-server-dom-webpack/-parcel/-turbopack 19.0.0-19.0.1,
// 19.1.0-19.1.2, and 19.2.0-19.2.1 parse the React Flight wire protocol's
// Server Function calling convention (multiplexed "rows" like
// `0:["$F1"]` referencing a `{"id":...,"bound":...}` ServerReference) in
// a way that a genuinely malicious, SELF-REFERENTIAL chain of those
// references makes react-server-dom's chunk-resolution logic recurse
// infinitely via the Node.js microtask queue -- the process stays alive
// (the port keeps accepting connections) but never serves another
// request again (CPU pegged / event loop permanently blocked). Official
// advisories: github.com/react/react/security/advisories/GHSA-7gmr-mq3h-m5h9,
// react.dev/blog/2025/12/11/denial-of-service-and-source-code-exposure-in-react-server-components.
// Reporter: Ry0taK. Patched (after an incomplete first fix re-broken and
// re-patched as CVE-2025-67779, then a further DoS case CVE-2026-23864):
// 19.0.4+/19.1.5+/19.2.4+ (Next.js: 14.2.35, 15.0.7, 15.1.11, 15.2.8,
// 15.3.8, 15.4.10, 15.5.9, 16.0.10+).
//
// IMPORTANT, deliberate limitation (the honest kind this project
// requires, see deserialization.go/log4shell.go for the same
// discipline): the literal payload every public PoC and the
// cybertechajju CVE-2025-55184-POC-Expolit nuclei template publishes --
//
//	0=["$F1"]&1={"id":"x","bound":null}
//
// with headers Accept: text/x-component, Content-Type:
// application/x-www-form-urlencoded, Next-Action: x -- is a SAFE
// fingerprint probe, not the actual DoS trigger. "x" is not a real
// Server-Action id, so every Next.js/RSC app that merely SPEAKS the
// Flight protocol (patched or not) answers it the same way: HTTP 404,
// Content-Type containing "text/plain", body containing "Server action
// not found". That 3-part response shape (identical to the nuclei
// template's own matcher) only proves "this endpoint runs React Server
// Components' Server Function wire protocol" -- it says NOTHING about
// whether this specific install falls in the vulnerable version range,
// because no disclosed-publicly circular/self-referential reference
// chain that would actually reproduce the real hang exists in any
// source this package's author could find (every writeup -- Qualys,
// Strapi, SentinelOne, Aikido -- describes the real trigger only in the
// abstract: "a circular/self-referential Flight reference", never the
// literal malicious body). Constructing and firing an UNDISCLOSED,
// untested circular-reference payload against a live, possibly
// production target to manufacture a "confirmed hang" would itself be a
// genuinely destructive DoS attempt with no way to bound its blast
// radius or guarantee recovery -- exactly the kind of irreversible,
// shared-system-affecting action this project refuses to take
// unprompted. This package therefore reports the protocol fingerprint
// honestly as "RSC Server Function endpoint present, falls in a version
// range that HAS shipped this and the sibling source-exposure CVE in the
// past -- verify the exact patch version manually" (Medium,
// Exploited:false) rather than overclaiming a DoS that was never
// actually reproduced.
package rscdos

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
)

const (
	// SeverityMedium is what a confirmed Flight-protocol fingerprint
	// gets: real evidence this endpoint runs RSC Server Functions and
	// therefore MAY be one of the versions GHSA-7gmr-mq3h-m5h9/
	// GHSA-2m3v-v2m8-q956 shipped in, but not proof the hang itself
	// reproduces (see package doc comment) -- never Critical/Exploited
	// on the fingerprint alone.
	SeverityMedium = "medium"
)

// Finding is one observation from this package. Exploited is always
// false -- see the package doc comment for why this module deliberately
// never fires the actual (undisclosed, destructive) DoS trigger.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// fingerprintPayload is the safe probe every public source (the
// cybertechajju nuclei template, this CVE's own advisories) uses: a
// syntactically valid Flight-protocol Server Function call referencing a
// nonexistent action id ("x"), which a genuine RSC Server Function
// endpoint answers with a very specific 404 shape regardless of whether
// the real vulnerable code path is still present -- see doc comment.
const fingerprintPayload = `0=["$F1"]&1={"id":"x","bound":null}`

var requestTimeout = 15 * time.Second

func newClient(ctx context.Context, timeout time.Duration) *http.Client {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(ctx, transport)
	return &http.Client{
		Timeout:   timeout,
		Transport: ratelimit.WrapTransport(ctx, transport),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// TestURL sends the safe Flight-protocol fingerprint probe to targetURL
// and reports a finding only when the response matches ALL THREE parts
// of the real, published matcher (status 404, Content-Type containing
// "text/plain", body containing "Server action not found") -- the exact
// same three-condition AND the cybertechajju nuclei template requires,
// so this neither under- nor over-matches relative to the public
// detection logic this CVE is actually tracked with.
func TestURL(ctx context.Context, targetURL string, method string, onAttempt func(string)) []Finding {
	if method == "" {
		method = http.MethodPost
	}

	client := newClient(ctx, requestTimeout)

	if onAttempt != nil {
		onAttempt(fmt.Sprintf("probing %s %s for an RSC Server Function (Flight protocol) endpoint", method, targetURL))
	}

	resp, body, rawReq, err := sendFingerprint(ctx, client, targetURL, method)
	if err != nil {
		return nil
	}

	contentType := resp.Header.Get("Content-Type")
	if resp.StatusCode != http.StatusNotFound {
		return nil
	}
	if !strings.Contains(contentType, "text/plain") {
		return nil
	}
	if !strings.Contains(body, "Server action not found") {
		return nil
	}

	if onAttempt != nil {
		onAttempt("RSC Server Function (Flight protocol) endpoint fingerprint confirmed")
	}

	return []Finding{
		{
			Title:    "React Server Components Server Function endpoint detected (CVE-2025-55184 / CVE-2025-55183 version range)",
			Severity: SeverityMedium,
			Description: "This endpoint accepted a React Flight protocol Server Function call (Accept: text/x-component, " +
				"Next-Action header) and responded with the exact 404 'Server action not found' shape every React Server " +
				"Components deployment running Server Functions produces for an unrecognized action id. react-server-dom-webpack/" +
				"-parcel/-turbopack 19.0.0-19.0.1, 19.1.0-19.1.2, and 19.2.0-19.2.1 contain an insecure-deserialization bug " +
				"(CVE-2025-55184, CWE-502/CWE-400) in this same Server Function call-handling code: a genuine, crafted request " +
				"carrying a self-referential/circular chain of Flight references makes the chunk-resolution logic recurse " +
				"infinitely, permanently blocking the server's event loop (unauthenticated DoS) -- and the related CVE-2025-55183 " +
				"lets a Server Function's bound arguments/return value be coerced into leaking its raw source code and any " +
				"hardcoded literals in it. This probe only confirms the endpoint speaks the vulnerable code path's protocol, not " +
				"the exact patch level (no publicly disclosed circular-reference payload exists to safely reproduce the real hang " +
				"without risking an actual, unbounded denial of service against this target) -- confirm the installed " +
				"React/react-server-dom-* or Next.js version is below 19.0.4/19.1.5/19.2.4 (Next.js below 14.2.35, 15.0.7, " +
				"15.1.11, 15.2.8, 15.3.8, 15.4.10, 15.5.9, 16.0.10) before treating this as exploitable. Official advisory: " +
				"github.com/react/react/security/advisories/GHSA-7gmr-mq3h-m5h9.",
			Evidence:   "HTTP " + fmt.Sprint(resp.StatusCode) + ", Content-Type: " + contentType + ", body: " + truncate(body, 200),
			URL:        targetURL,
			Exploited:  false,
			RawRequest: rawReq,
		},
	}
}

func sendFingerprint(ctx context.Context, client *http.Client, targetURL string, method string) (*http.Response, string, string, error) {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, strings.NewReader(fingerprintPayload))
	if err != nil {
		return nil, "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/x-component")
	req.Header.Set("Next-Action", "x")
	req.Header.Set("User-Agent", "Mozilla/5.0 (bbtool)")

	rawReq := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\n", req.Method, req.URL.Path, req.Host)
	for k, v := range req.Header {
		if len(v) > 0 {
			rawReq += fmt.Sprintf("%s: %s\r\n", k, v[0])
		}
	}
	rawReq += fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(fingerprintPayload), fingerprintPayload)

	resp, err := client.Do(req)
	if err != nil {
		return nil, "", rawReq, err
	}
	defer resp.Body.Close()

	// io.ReadAll(io.LimitReader(...)), not a single bare resp.Body.Read()
	// call: found live (2026-10-23, a project self-audit fork review)
	// that Go's Read contract permits a short read, so the real
	// "Server action not found" fingerprint text could legitimately
	// land outside whatever the first chunk happened to be on a
	// chunked/slow response -- silently missing a real match (a false
	// negative). Every other module in this project already reads this
	// way; this was the one exception.
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp, string(raw), rawReq, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
