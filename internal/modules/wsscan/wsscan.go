// Package wsscan does a best-effort check for Cross-Site WebSocket
// Hijacking (CSWSH): whether a discovered WebSocket endpoint completes
// its handshake regardless of the browser-supplied Origin header. If
// the endpoint also relies on ambient (cookie-based) auth, a page on
// any other origin could open the same authenticated WebSocket against
// a victim's browser.
//
// This does the handshake itself (a raw HTTP/1.1 Upgrade request) with
// no external dependency, and never proceeds past the handshake: no
// WebSocket frame is ever sent or read, since actually exchanging
// application data would mean acting on a real, possibly-authenticated
// channel with no idea what commands it accepts. A completed handshake
// with a hostile Origin is reported as best-effort evidence to verify
// manually, not a confirmed exploit -- some servers deliberately don't
// validate Origin at the transport layer because they enforce auth at
// a higher layer (a first message carrying a token, say), which this
// check can't see.
package wsscan

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	SeverityInfo   = "info"
	SeverityLow    = "low"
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

// wsURLRe matches an absolute ws:// or wss:// URL appearing literally
// in page or script content -- the common real-world case for a
// hardcoded WebSocket endpoint in client-side JS.
var wsURLRe = regexp.MustCompile(`wss?://[a-zA-Z0-9._\-]+(?::\d+)?(?:/[^\s"'<>\\]*)?`)

// DetectWSURLs scans content for literal ws:// or wss:// URLs and
// returns the distinct ones found.
func DetectWSURLs(content string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range wsURLRe.FindAllString(content, -1) {
		m = strings.TrimRight(m, `.,;)]}"'`)
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

const handshakeTimeout = 10 * time.Second

// CheckOriginValidation dials wsURL twice: once with legitOrigin (the
// origin of the page that referenced it, a normal same-site request)
// as a reachability baseline, then again with an unrelated, clearly
// foreign Origin. cookieHeader (may be empty) carries the same session
// cookies on both attempts, if an authenticated client is available
// for this host, since CSWSH only matters for a cookie-authenticated
// endpoint. Returns nil if the baseline itself doesn't complete (can't
// tell anything about Origin validation from an unreachable endpoint).
func CheckOriginValidation(ctx context.Context, wsURL, legitOrigin, cookieHeader string) []Finding {
	baselineOK, baselineRawReq, baselineErr := attemptHandshake(ctx, wsURL, legitOrigin, cookieHeader)
	if !baselineOK {
		reason := "no response"
		if baselineErr != nil {
			reason = baselineErr.Error()
		}
		return []Finding{{
			Title:    "Could not verify WebSocket Origin validation",
			Severity: SeverityInfo,
			Description: "A WebSocket endpoint was referenced at " + wsURL + ", but even a same-origin handshake attempt " +
				"did not complete (" + reason + "), so nothing could be concluded about Origin validation.",
			URL: wsURL, RawRequest: baselineRawReq,
		}}
	}

	foreignOrigin := "https://bbtool-cswsh-probe.invalid"
	foreignOK, foreignRawReq, _ := attemptHandshake(ctx, wsURL, foreignOrigin, cookieHeader)
	if !foreignOK {
		return []Finding{{
			Title:    "WebSocket endpoint appears to validate Origin",
			Severity: SeverityInfo,
			Description: "The handshake at " + wsURL + " completed with a same-origin request but was rejected when a " +
				"foreign Origin (" + foreignOrigin + ") was sent instead -- Origin appears to be checked.",
			URL: wsURL, RawRequest: baselineRawReq,
		}}
	}

	// Authenticated case: only actually proves anything if the cookie
	// was LOAD-BEARING -- a third, cookie-LESS handshake against the same
	// foreign Origin must be rejected (proving this endpoint really does
	// require the cookie for anything) while the cookie-carrying one
	// above succeeded. Without this control, a server that accepts any
	// handshake regardless of auth at all (this package's own doc
	// comment: auth enforced by a later in-channel message, not at
	// handshake time, is common) would pass the cookie-carrying attempt
	// the exact same way with no real session involved, and "confirmed"
	// would overclaim an auth boundary that was never actually crossed.
	if cookieHeader != "" {
		noCookieOK, _, _ := attemptHandshake(ctx, wsURL, foreignOrigin, "")
		if !noCookieOK {
			return []Finding{{
				Title:    "Cross-Site WebSocket Hijacking: authenticated handshake succeeds with a foreign Origin",
				Severity: SeverityMedium, Exploited: true,
				Description: "The WebSocket endpoint at " + wsURL + " completed its handshake -- carrying the current real " +
					"session's cookies -- with an Origin header of " + foreignOrigin + ", which has nothing to do with this " +
					"site. This is confirmed, not inferred: the same authenticated cookie that made the legitimate baseline " +
					"handshake succeed was also accepted from a foreign origin, AND the identical foreign-origin handshake " +
					"WITHOUT that cookie was rejected -- proving the cookie is genuinely load-bearing here, not merely along " +
					"for the ride on an endpoint that accepts any handshake regardless of auth. So any page on any other " +
					"origin could open this same authenticated connection against a logged-in victim's browser. Reading/" +
					"sending WebSocket frames after the handshake was not attempted (the application-level wire protocol is " +
					"unknown), so the exact data reachable through this channel still needs manual follow-up -- but the " +
					"authenticated cross-origin connection itself is real, not a suspicion.",
				Evidence: fmt.Sprintf("handshake completed with Origin: %s AND the real session cookie attached; the same handshake WITHOUT the cookie was rejected", foreignOrigin),
				URL:      wsURL, RawRequest: foreignRawReq,
			}}
		}
		// The cookie wasn't actually load-bearing -- this endpoint
		// accepts a foreign-origin handshake with or without it, so
		// nothing about the authenticated session specifically was
		// proven reachable. Falls through to the weaker, non-exploited
		// "doesn't validate Origin" finding below instead of overclaiming.
	}
	noCookieReason := "No session cookie was available to test whether this endpoint is actually cookie-authenticated"
	if cookieHeader != "" {
		noCookieReason = "A real session cookie WAS available, but the identical foreign-origin handshake succeeded with " +
			"or without it -- so this endpoint doesn't appear to be cookie-authenticated at the handshake level at all"
	}
	return []Finding{{
		Title:    "WebSocket handshake succeeds with a foreign Origin (possible CSWSH)",
		Severity: SeverityMedium,
		Description: "The WebSocket endpoint at " + wsURL + " completed its handshake with an Origin header of " +
			foreignOrigin + ", which has nothing to do with this site -- the server does not appear to validate Origin " +
			"during the handshake. " + noCookieReason + ", so this is best-effort evidence, not a confirmed exploit: " +
			"verify manually whether this connection actually grants any meaningful access.",
		Evidence: fmt.Sprintf("handshake completed with Origin: %s", foreignOrigin),
		URL:      wsURL, RawRequest: foreignRawReq,
	}}
}

// attemptHandshake performs a raw HTTP/1.1 WebSocket-upgrade handshake
// and reports whether the server answered with 101 Switching
// Protocols, along with the exact raw request bytes that were sent (so
// callers can attach it to a Finding for replay in Burp). It never
// sends or reads a single WebSocket frame -- the connection is closed
// immediately after the response headers are parsed either way.
func attemptHandshake(ctx context.Context, wsURL, origin, cookieHeader string) (bool, string, error) {
	u, err := url.Parse(wsURL)
	if err != nil {
		return false, "", err
	}
	var network string
	var tlsConn bool
	switch strings.ToLower(u.Scheme) {
	case "ws":
		network, tlsConn = "tcp", false
	case "wss":
		network, tlsConn = "tcp", true
	default:
		return false, "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}

	host := u.Host
	if !strings.Contains(host, ":") {
		if tlsConn {
			host += ":443"
		} else {
			host += ":80"
		}
	}

	dialer := &net.Dialer{Timeout: handshakeTimeout}
	var conn net.Conn
	if tlsConn {
		conn, err = tls.DialWithDialer(dialer, network, host, &tls.Config{InsecureSkipVerify: true})
	} else {
		conn, err = dialer.DialContext(ctx, network, host)
	}
	if err != nil {
		return false, "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(handshakeTimeout))

	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}

	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		return false, "", err
	}
	wsKey := base64.StdEncoding.EncodeToString(key)

	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + wsKey + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Origin: " + origin + "\r\n"
	if cookieHeader != "" {
		req += "Cookie: " + cookieHeader + "\r\n"
	}
	req += "\r\n"

	if _, err := conn.Write([]byte(req)); err != nil {
		return false, req, err
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return false, req, err
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusSwitchingProtocols, req, nil
}
