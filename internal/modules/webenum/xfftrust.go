package webenum

import (
	"context"
	"io"
	"net/http"
	"strings"

	"bbtool/internal/rawreq"
)

// xffMarkerIP is a documentation-range (TEST-NET-2, RFC 5737) address
// that can never be a real client IP and never legitimately appears in
// a page's own content. Because it is a value WE inject via a forwarded-
// for header, its presence in the response can only mean the server
// read that header and trusted/reflected it -- which is exactly the
// bug. Using a fixed, inert, non-routable marker (rather than a real IP)
// is what makes this FP-safe by design.
const xffMarkerIP = "198.51.100.77"

// forwardedForHeaders are the client-IP headers a reverse proxy / app
// commonly honours. Each is probed independently so the finding can name
// the exact header the server trusted.
var forwardedForHeaders = []string{"X-Forwarded-For", "X-Real-IP", "X-Client-IP", "True-Client-IP", "CF-Connecting-IP"}

// CheckForwardedForTrust detects a server that trusts a client-supplied
// forwarded-for header: it sends the inert marker IP in each such header
// and reports if that exact marker comes back reflected in a response
// header, a Set-Cookie value, or the body. A server that does this lets
// any client spoof its apparent source IP, defeating anything keyed on
// it -- IP allowlists/access control, rate limiting, geo-restrictions,
// audit logging, fraud scoring. Found live (pre-prodchat.edutech.zone):
// an X-Forwarded-For value was reflected straight into both an
// x-client-ip response header and a client-ip cookie.
//
// FP-safety: a baseline request WITHOUT the header is fetched first and
// must NOT already contain the marker (it never will -- the marker is a
// value we chose), so a match can only be the server echoing what we
// sent. Nothing is ever exploited; this is one extra read per header.
func CheckForwardedForTrust(ctx context.Context, client *http.Client, baseURL string) []Finding {
	baseline, _, ok := fetchForMarker(ctx, client, baseURL, "", "")
	if !ok {
		return nil
	}
	if strings.Contains(baseline, xffMarkerIP) {
		// The page's own content already contains the marker string
		// (astronomically unlikely, but if so we can't attribute a
		// reflection to our header) -- skip rather than risk a false
		// positive.
		return nil
	}

	for _, header := range forwardedForHeaders {
		if ctx.Err() != nil {
			return nil
		}
		body, resp, ok := fetchForMarker(ctx, client, baseURL, header, xffMarkerIP)
		if !ok {
			continue
		}
		where, raw := markerReflectedIn(resp, body)
		if where == "" {
			continue
		}
		return []Finding{{
			Title:    "Server trusts a client-supplied " + header + " header (IP spoofing)",
			Severity: SeverityMedium,
			Description: "The server reflected the exact value sent in the request's " + header + " header (" + xffMarkerIP +
				", an inert documentation-range address this scanner injected) back in the response " + where + ". " +
				"A baseline request without the header did not contain this value, so this is the server reading and trusting a client-controlled source-IP header, not coincidental content. " +
				"Any client can therefore set its own apparent IP: this defeats every control keyed on the client address -- IP allowlists and access checks, rate limiting, geo-restrictions, fraud/risk scoring, and the integrity of audit logs. " +
				"Impact depends on what the application does with the trusted IP; at minimum it is a spoofable identity and log-poisoning vector, and it is a full bypass wherever that IP gates access.",
			Evidence: "Sent `" + header + ": " + xffMarkerIP + "` -> reflected in " + where + ":\n" + raw +
				"\n\nHand-to-hand reproduction / exploitation:\n" +
				"  1. Baseline (your real IP is used):   curl -s " + baseURL + "\n" +
				"  2. Spoof any IP:                      curl -s -H '" + header + ": 1.3.3.7' " + baseURL + "\n" +
				"     -> the server now treats you as 1.3.3.7 (" + where + " carries it back).\n" +
				"  3. Impersonate internal/trusted:      curl -s -H '" + header + ": 127.0.0.1' " + baseURL + "\n" +
				"     -> appears to originate from localhost; test every control keyed on client IP\n" +
				"        (IP allowlist / \"internal only\" pages, rate-limit reset, geo-gating, audit log).\n" +
				"  Each injected value is accepted verbatim, so the apparent source IP is fully attacker-controlled.",
			URL:        baseURL,
			RawRequest: rawreq.Capture(mustReq(ctx, baseURL, header, xffMarkerIP)),
			Exploited:  false,
		}}
	}
	return nil
}

// fetchForMarker does one GET of baseURL, optionally setting header=value,
// and returns the (bounded) body plus the response for inspection.
func fetchForMarker(ctx context.Context, client *http.Client, baseURL, header, value string) (string, *http.Response, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL, nil)
	if err != nil {
		return "", nil, false
	}
	if header != "" {
		req.Header.Set(header, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	return string(body), resp, true
}

// markerReflectedIn reports where (if anywhere) the marker IP appears in
// the response: a Set-Cookie value, any other response header, or the
// body. Returns an empty location when it is not reflected at all. The
// Date/Server/Content-Length headers are never value-matched (they can't
// carry a reflected IP and only add noise). The returned raw string is a
// short excerpt for evidence.
func markerReflectedIn(resp *http.Response, body string) (location, raw string) {
	for _, c := range resp.Header.Values("Set-Cookie") {
		if strings.Contains(c, xffMarkerIP) {
			return "a Set-Cookie value", strings.TrimSpace(c)
		}
	}
	for name, vals := range resp.Header {
		if strings.EqualFold(name, "Set-Cookie") {
			continue
		}
		for _, v := range vals {
			if strings.Contains(v, xffMarkerIP) {
				return "the " + name + " response header", name + ": " + strings.TrimSpace(v)
			}
		}
	}
	if idx := strings.Index(body, xffMarkerIP); idx >= 0 {
		start := idx - 40
		if start < 0 {
			start = 0
		}
		end := idx + len(xffMarkerIP) + 40
		if end > len(body) {
			end = len(body)
		}
		return "the response body", "..." + strings.TrimSpace(body[start:end]) + "..."
	}
	return "", ""
}

// mustReq rebuilds the probe request purely so its raw form can be
// captured for evidence; a nil result (only on a malformed URL already
// proven fetchable above) is tolerated by rawreq.Capture.
func mustReq(ctx context.Context, baseURL, header, value string) *http.Request {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL, nil)
	if req != nil && header != "" {
		req.Header.Set(header, value)
	}
	return req
}
