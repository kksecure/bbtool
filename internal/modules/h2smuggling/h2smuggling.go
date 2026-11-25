// Package h2smuggling tests two real, independently-confirmable HTTP/2
// weaknesses that the standard net/http client cannot even express
// (it refuses to send the malformed/raw requests these need):
//
//   - HTTP/2 cleartext (h2c) reachable with prior knowledge: a plaintext
//     port that speaks HTTP/2 directly. When such a port sits behind an
//     HTTP/1.1-only front-end proxy, an attacker can tunnel raw HTTP/2
//     frames straight to the backend, bypassing every rule the front-end
//     enforces (James Kettle's h2c smuggling). Confirmed FP-safely by
//     actually completing an h2c request over cleartext and reading a
//     valid HTTP/2 response -- a server that doesn't speak h2c here can
//     never produce one.
//
//   - HTTP/2 header-value CRLF injection / response splitting: a request
//     header VALUE carrying an embedded CRLF plus a second, injected
//     header. RFC 9113 forbids CR/LF in an HTTP/2 field value, so a
//     compliant server rejects it (RST_STREAM); a server that instead
//     down-converts to HTTP/1.1 toward a backend by naive concatenation
//     splits it into a real extra header. Confirmed FP-safely ONLY when
//     the injected header's unique marker is observably reflected back in
//     the response (never on mere acceptance, which alone proves nothing).
package h2smuggling

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/url"
	"strings"
	"time"

	"bbtool/internal/h2raw"
	"golang.org/x/net/http2/hpack"
)

const (
	SeverityMedium = "medium"
	SeverityHigh   = "high"
)

// Finding is one observation from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
}

func marker() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "bbtoolh2fallback"
	}
	return "bbtoolh2" + hex.EncodeToString(b)
}

func hostPort(u *url.URL) string {
	h := u.Host
	if h == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(h); err != nil {
		if u.Scheme == "https" {
			return h + ":443"
		}
		return h + ":80"
	}
	return h
}

func authority(u *url.URL) string { return u.Host }

// Test runs both checks against baseURL and returns every confirmed
// finding. It makes at most a handful of connections and never retries
// aggressively -- a single clean confirmation (or none) per check.
func Test(ctx context.Context, baseURL string, onAttempt func(string)) []Finding {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return nil
	}
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	var out []Finding

	if f := checkH2CPriorKnowledge(ctx, u, path, onAttempt); f != nil {
		out = append(out, *f)
	}
	if u.Scheme == "https" {
		if f := checkH2CRLFInjection(ctx, u, path, onAttempt); f != nil {
			out = append(out, *f)
		}
	}
	return out
}

// checkH2CPriorKnowledge opens a PLAINTEXT TCP connection to the host and
// speaks HTTP/2 directly (prior knowledge). A valid HTTP/2 response means
// the cleartext port serves h2c -- a request-smuggling vector when an
// HTTP/1.1 front-end proxies to it. It targets the http scheme's port
// (80, or the explicit port) even for an https baseURL, since h2c lives
// on the cleartext listener.
func checkH2CPriorKnowledge(ctx context.Context, u *url.URL, path string, onAttempt func(string)) *Finding {
	host := u.Hostname()
	port := "80"
	if p := u.Port(); p != "" && u.Scheme == "http" {
		port = p
	}
	target := net.JoinHostPort(host, port)
	if onAttempt != nil {
		onAttempt("probing for h2c (cleartext HTTP/2) prior-knowledge at " + target)
	}
	dctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dctx, "tcp", target)
	if err != nil {
		return nil
	}
	defer conn.Close()
	resp, err := h2raw.RoundTrip(dctx, conn, h2raw.Request{
		Method: "GET", Scheme: "http", Authority: u.Host, Path: path,
		Headers: []hpack.HeaderField{{Name: "user-agent", Value: "bbtool-h2c"}},
	})
	if err != nil || resp == nil || resp.Status == 0 {
		return nil // no valid HTTP/2 response over cleartext -- not h2c
	}
	// A 3xx redirect (overwhelmingly "force HTTPS": a bare 301/302 whose
	// Location is the https:// version of the same URL, content-length 0, no
	// body) does NOT demonstrate a smuggling vector. It means the cleartext
	// listener is just a CDN/edge that bounces every request to HTTPS -- it
	// exposes no backend application content over h2c, and you are talking
	// to the front-end directly (nothing to smuggle PAST). Reporting it was
	// a false positive: confirmed live 2026-11-17 against boursobank.com,
	// tradingboard/clients/souscrire/ouvrir-un-compte.boursobank.com -- all
	// genuinely spoke h2c but every response was a 301/302 to the HTTPS
	// site, which the program's own rules class as a non-qualifying
	// "open port / issue without exploitation". Only an h2c response that
	// actually serves an application (non-redirect status) is reported, and
	// even then as a precondition (Exploited:false), never a proven exploit.
	if resp.Status >= 300 && resp.Status < 400 {
		if onAttempt != nil {
			onAttempt("h2c spoke on " + target + " but only redirected (status " + itoa(resp.Status) + ") -- redirect-only cleartext listener, not a demonstrated smuggling vector; not reporting")
		}
		return nil
	}
	// h2c being reachable PROVES NOTHING on its own: a backend merely
	// speaking h2c on a cleartext port is only a smuggling vector if there
	// is an HTTP/1.1-only front end to tunnel PAST -- otherwise you are
	// talking to that backend directly and there is nothing to bypass. This
	// was the live false positive (boursobank, 2026-11-17: several cleartext
	// hosts genuinely spoke h2c, but every one just redirected/served
	// directly with no HTTP/1.1-only edge to desync across). Require
	// concrete evidence of that front end (the HTTPS/:443 edge negotiating
	// http/1.1 rather than h2 via ALPN while this cleartext port speaks raw
	// h2c) before reporting; drop otherwise -- OOB-confirm-or-drop in spirit,
	// matching ssrf's precondition-only fix.
	frontEnd, frontEndEvidence := http1FrontEndEvidence(ctx, u, onAttempt)
	if !frontEnd {
		if onAttempt != nil {
			onAttempt("h2c spoke on " + target + " but no HTTP/1.1-only front end found to smuggle past (the TLS edge speaks h2 too, or none is reachable) -- precondition only, not reporting")
		}
		return nil
	}
	return &Finding{
		Title:    "HTTP/2 cleartext (h2c) enabled behind an HTTP/1.1 front end -- request-smuggling vector",
		Severity: SeverityMedium,
		Description: "The cleartext port at " + target + " answered a raw HTTP/2 (h2c) request with prior knowledge, returning a valid HTTP/2 response (status " +
			itoa(resp.Status) + "), AND the TLS front end for the same host negotiates HTTP/1.1 rather than HTTP/2 (" + frontEndEvidence + "). A backend that speaks h2c directly while the edge an external client reaches only understands HTTP/1.1 is exposed to h2c request smuggling: an attacker sends an h2c upgrade/preface that the HTTP/1.1 front-end forwards without understanding, then tunnels raw HTTP/2 frames straight to the backend, bypassing every access-control, routing, and WAF rule the front-end enforces (James Kettle, \"HTTP/2: The Sequel is Always Worse\"). Confirm the exact front-end topology, and disable h2c on any backend reachable through an HTTP/1.1 proxy (or ensure the proxy strips Upgrade/Connection and never forwards h2c).",
		Evidence: "raw HTTP/2 prior-knowledge request to cleartext " + target + " returned HTTP/2 status " + itoa(resp.Status) + "; " + frontEndEvidence,
		URL:      u.Scheme + "://" + u.Host + path,
		// Exploited:false -- the h2c backend + HTTP/1.1 front end topology is
		// the confirmed precondition; whether it bypasses a SPECIFIC front-end
		// rule is a manual step this check deliberately doesn't assert.
		Exploited: false,
	}
}

// http1FrontEndEvidence reports whether there is concrete evidence of an
// HTTP/1.1-only front end in front of this host -- the thing an h2c
// backend is actually smuggled PAST. The generic, confirmable signal: the
// HTTPS/:443 edge negotiates "http/1.1" via ALPN (or does no ALPN / does
// not speak h2 over TLS at all) while the cleartext port speaks raw h2c,
// i.e. the edge an external client reaches only understands HTTP/1.1 but
// the backend behind it understands HTTP/2. If :443 itself negotiates
// "h2", the edge speaks HTTP/2 too, so there is no HTTP/1.1 boundary to
// desync across -> no evidence. If no TLS edge is reachable at all, there
// is nothing to prove a front end with -> no evidence. Either way the
// caller drops the h2c finding rather than report an unproven precondition.
func http1FrontEndEvidence(ctx context.Context, u *url.URL, onAttempt func(string)) (bool, string) {
	host := u.Hostname()
	port := "443"
	if u.Scheme == "https" {
		if p := u.Port(); p != "" {
			port = p
		}
	}
	target := net.JoinHostPort(host, port)
	if onAttempt != nil {
		onAttempt("checking TLS front end at " + target + " for an HTTP/1.1-only edge (ALPN) before reporting h2c")
	}
	dctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	conn, alpn, err := h2raw.DialTLSH2(dctx, target, true)
	if err != nil {
		return false, "" // no reachable TLS edge to prove an HTTP/1.1-only front end
	}
	conn.Close()
	if alpn == "h2" {
		return false, "" // the edge speaks HTTP/2 too -- no HTTP/1.1-only boundary
	}
	proto := alpn
	if proto == "" {
		proto = "no ALPN (HTTP/1.1)"
	}
	return true, "TLS edge at " + target + " negotiated " + proto + " (not h2) -- HTTP/1.1-only front end over an h2c-speaking backend"
}

// checkH2CRLFInjection sends, over a real TLS HTTP/2 connection, a request
// whose header VALUE embeds a CRLF plus an injected marker header, and
// reports a finding ONLY if that marker is reflected back in the response
// (header or body) -- proof the server split the value into a real header
// (an h2->h1 downgrade desync), never on mere acceptance.
func checkH2CRLFInjection(ctx context.Context, u *url.URL, path string, onAttempt func(string)) *Finding {
	target := hostPort(u)
	if onAttempt != nil {
		onAttempt("testing HTTP/2 header-value CRLF injection at " + target)
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, alpn, err := h2raw.DialTLSH2(dctx, target, true)
	if err != nil {
		return nil
	}
	defer conn.Close()
	if alpn != "h2" {
		return nil // server doesn't negotiate HTTP/2 over TLS -- nothing to test
	}

	mk := marker()
	// A header value containing CRLF + an injected header. A compliant h2
	// server rejects this; a naive h2->h1 downgrade splits it.
	injected := "bbtool\r\nx-bbtool-smuggle: " + mk
	resp, err := h2raw.RoundTrip(dctx, conn, h2raw.Request{
		Method: "GET", Scheme: "https", Authority: authority(u), Path: path,
		Headers: []hpack.HeaderField{{Name: "x-bbtool-probe", Value: injected}},
	})
	if err != nil || resp == nil {
		return nil
	}
	if resp.Reset {
		return nil // compliant: the server rejected the malformed header (RST_STREAM) -- good
	}
	reflected := false
	for _, vs := range resp.Headers {
		for _, v := range vs {
			if strings.Contains(v, mk) {
				reflected = true
			}
		}
	}
	for name := range resp.Headers {
		if strings.Contains(name, "bbtool-smuggle") {
			reflected = true
		}
	}
	if !reflected && strings.Contains(string(resp.Body), mk) {
		reflected = true
	}
	if !reflected {
		return nil // accepted but not demonstrably split/reflected -- not confirmed, don't report
	}
	return &Finding{
		Title:       "HTTP/2 header-value CRLF injection (request/response splitting) confirmed",
		Severity:    SeverityHigh,
		Description: "Sending an HTTP/2 request to " + target + " with a header value containing an embedded CRLF and an injected \"x-bbtool-smuggle\" header caused that injected header's unique marker to appear in the response -- proof the server (or an HTTP/1.1 backend it down-converts to) split the single HTTP/2 field value into a second, real header rather than rejecting it as RFC 9113 requires. This is an HTTP/2 -> HTTP/1.1 request/response-splitting primitive: an attacker can inject arbitrary headers into the backend request (host override, cache-key manipulation, auth header smuggling) and, chained, desync the backend connection to poison another user's response. Reject CR/LF in HTTP/2 field values at the h2 front-end, and never build the downstream HTTP/1.1 request by naive header concatenation.",
		Evidence:    "injected \"x-bbtool-probe: bbtool\\r\\nx-bbtool-smuggle: " + mk + "\" over HTTP/2; marker " + mk + " reflected back in the response",
		URL:         u.Scheme + "://" + u.Host + path,
		Exploited:   true,
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
