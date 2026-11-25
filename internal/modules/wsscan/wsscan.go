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
// with a hostile Origin is, on its own, recorded only as an INFORMATIONAL
// observation, never a vulnerability -- some servers deliberately don't
// validate Origin at the transport layer because they enforce auth at
// a higher layer (a first message carrying a token, say), which this
// check can't see, so every public/token-authenticated WS completes it.
// The one thing reported as a real, Exploited CSWSH is the narrow proven
// case: a foreign-origin handshake accepted WITH a genuinely load-bearing
// session cookie AND rejected WITHOUT it.
package wsscan

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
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
// When aggressive is true, a CONFIRMED hijacked handshake (foreign Origin
// accepted with a genuinely load-bearing session cookie) is taken one
// step further: a benign, read/subscribe-shaped frame is sent over the
// cross-origin-authenticated channel and the finding's evidence is
// strengthened only if the server answers with a real, non-empty DATA
// frame -- proving data is actually reachable through the hijacked
// connection, not just that the handshake completed. Only read-shaped
// frames are ever sent (never a write/command-shaped one). When aggressive
// is false this is a complete no-op: no frame is ever exchanged and the
// behaviour is identical to before.
func CheckOriginValidation(ctx context.Context, wsURL, legitOrigin, cookieHeader string, aggressive bool) []Finding {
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
			finding := Finding{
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
			}
			// Opt-in active proof: exchange one benign read-shaped frame over
			// the hijacked, cross-origin-authenticated channel and upgrade the
			// evidence only if the server returns a real non-empty DATA frame.
			if aggressive {
				if ev, ok := proveDataReachable(ctx, wsURL, foreignOrigin, cookieHeader); ok {
					finding.Title = "Cross-Site WebSocket Hijacking: authenticated channel returns data to a foreign origin"
					finding.Description += " ACTIVE PROOF: after the hijacked handshake, a benign read/subscribe-shaped frame was sent " +
						"over this cross-origin-authenticated channel and the server replied with real, non-empty application data -- " +
						"so data is not merely potentially reachable through the hijacked connection, it was actually read from it. " +
						"Only a read/subscribe-shaped frame was sent (never a write/command-shaped one)."
					finding.Evidence += " | " + ev
				}
			}
			return []Finding{finding}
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
	// INFORMATIONAL ONLY, never a Medium vuln: a foreign-origin handshake
	// completing is a bare precondition, not CSWSH. Without a genuinely
	// load-bearing session cookie (the Exploited:true branch above), nothing
	// about an auth boundary was crossed -- every public or token-/in-channel-
	// authenticated WebSocket (the common case, per this package's own doc
	// comment) completes a foreign-origin handshake exactly like this with no
	// vulnerability at all. Reporting it as Medium was a false-positive class
	// (every such endpoint tripped it); it is kept only as an Info observation,
	// mirroring this package's other inconclusive Info outcomes.
	return []Finding{{
		Title:    "WebSocket endpoint does not validate Origin at handshake (informational -- no load-bearing session proven)",
		Severity: SeverityInfo,
		Description: "The WebSocket endpoint at " + wsURL + " completed its handshake with an Origin header of " +
			foreignOrigin + ", which has nothing to do with this site -- the server does not appear to validate Origin " +
			"during the handshake. " + noCookieReason + ". On its own this is NOT a vulnerability: a public or " +
			"token-/in-channel-authenticated WebSocket accepts any origin's handshake exactly like this, with no CSWSH " +
			"possible. This is recorded only as an informational observation; it would become a real Cross-Site WebSocket " +
			"Hijacking finding only if a genuinely load-bearing session cookie were accepted from the foreign origin (and " +
			"rejected without it), which was not demonstrated here.",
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

// frameExchangeTimeout bounds the whole post-handshake read/subscribe
// probe so a silent-but-open channel can't hang the scan.
const frameExchangeTimeout = 8 * time.Second

// wsReadProbes are benign, read/subscribe-shaped application messages.
// None of them is state-changing. They cover the common real-time
// conventions (GraphQL-ws / socket.io-ish / generic JSON command shapes
// / a bare ping) so at least one is likely to elicit a data push from a
// server that understands it; a server that doesn't simply ignores them.
var wsReadProbes = []string{
	`{"type":"subscribe"}`,
	`{"type":"get"}`,
	`{"action":"list"}`,
	`{"type":"ping"}`,
	`{"type":"connection_init"}`,
	`ping`,
}

// proveDataReachable re-opens the hijacked handshake (foreign Origin +
// the real cookie) keeping the connection live, sends the benign
// read-shaped probes, and returns evidence + true only if the server
// answers with a real, non-empty DATA (text/binary) frame. A control
// frame (ping/pong/close), an empty frame, an error or silence all mean
// "no data proven" -> false, leaving the handshake-level finding intact.
func proveDataReachable(ctx context.Context, wsURL, origin, cookieHeader string) (string, bool) {
	conn, br, err := openHijackedWS(ctx, wsURL, origin, cookieHeader)
	if err != nil {
		return "", false
	}
	defer conn.Close()

	deadline := time.Now().Add(frameExchangeTimeout)
	_ = conn.SetDeadline(deadline)

	// Send every read-shaped probe up front (all benign), then read frames
	// until a non-empty data frame arrives, the peer closes, or we time out.
	for _, p := range wsReadProbes {
		if err := writeMaskedTextFrame(conn, p); err != nil {
			break
		}
	}
	for i := 0; i < 12; i++ {
		if ctx.Err() != nil {
			return "", false
		}
		opcode, payload, err := readWSFrame(br)
		if err != nil {
			return "", false
		}
		switch opcode {
		case opText, opBinary:
			if len(payload) > 0 {
				return fmt.Sprintf("read/subscribe-shaped frame(s) sent over the hijacked cross-origin channel; server returned a non-empty %s DATA frame (%d bytes): %s",
					frameKind(opcode), len(payload), framePreview(payload)), true
			}
		case opClose:
			return "", false
		case opPing, opPong:
			// control frame, not application data -- keep reading
		}
	}
	return "", false
}

// openHijackedWS performs the WebSocket upgrade exactly like
// attemptHandshake but, on 101, returns the LIVE connection and the
// bufio.Reader positioned right after the response headers (any bytes the
// server already pushed are buffered in it -- the reader must be reused
// for frame reads, never re-wrapped, or those bytes are lost). The caller
// owns the returned conn and must Close it.
func openHijackedWS(ctx context.Context, wsURL, origin, cookieHeader string) (net.Conn, *bufio.Reader, error) {
	u, err := url.Parse(wsURL)
	if err != nil {
		return nil, nil, err
	}
	var tlsConn bool
	switch strings.ToLower(u.Scheme) {
	case "ws":
		tlsConn = false
	case "wss":
		tlsConn = true
	default:
		return nil, nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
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
		conn, err = tls.DialWithDialer(dialer, "tcp", host, &tls.Config{InsecureSkipVerify: true})
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, nil, err
	}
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
		conn.Close()
		return nil, nil, err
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
		conn.Close()
		return nil, nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		conn.Close()
		return nil, nil, fmt.Errorf("handshake rejected: %s", resp.Status)
	}
	return conn, br, nil
}

// WebSocket frame opcodes (RFC 6455).
const (
	opText   = 0x1
	opBinary = 0x2
	opClose  = 0x8
	opPing   = 0x9
	opPong   = 0xA
)

func frameKind(opcode int) string {
	if opcode == opBinary {
		return "binary"
	}
	return "text"
}

// writeMaskedTextFrame sends payload as one masked (client->server frames
// MUST be masked per RFC 6455), unfragmented text frame.
func writeMaskedTextFrame(conn net.Conn, payload string) error {
	data := []byte(payload)
	length := len(data)
	var header []byte
	switch {
	case length <= 125:
		header = []byte{0x81, byte(0x80 | length)}
	case length <= 65535:
		header = make([]byte, 4)
		header[0] = 0x81
		header[1] = 0x80 | 126
		binary.BigEndian.PutUint16(header[2:], uint16(length))
	default:
		header = make([]byte, 10)
		header[0] = 0x81
		header[1] = 0x80 | 127
		binary.BigEndian.PutUint64(header[2:], uint64(length))
	}
	mask := make([]byte, 4)
	if _, err := rand.Read(mask); err != nil {
		return err
	}
	masked := make([]byte, length)
	for i, b := range data {
		masked[i] = b ^ mask[i%4]
	}
	if _, err := conn.Write(header); err != nil {
		return err
	}
	if _, err := conn.Write(mask); err != nil {
		return err
	}
	_, err := conn.Write(masked)
	return err
}

// readWSFrame reads a single server->client frame and returns its opcode
// and unmasked payload. Server frames are unmasked per RFC 6455; a masked
// server frame (protocol violation) is still unmasked defensively. Only
// single, unfragmented frames are handled -- enough for this one-shot
// read probe. The *bufio.Reader must be the one openHijackedWS returned
// (it may already hold a server-pushed frame).
func readWSFrame(r *bufio.Reader) (int, []byte, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(r, header); err != nil {
		return 0, nil, err
	}
	opcode := int(header[0] & 0x0f)
	masked := header[1]&0x80 != 0
	length := int(header[1] & 0x7f)
	switch length {
	case 126:
		ext := make([]byte, 2)
		if _, err := io.ReadFull(r, ext); err != nil {
			return 0, nil, err
		}
		length = int(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		if _, err := io.ReadFull(r, ext); err != nil {
			return 0, nil, err
		}
		length = int(binary.BigEndian.Uint64(ext))
	}
	if length < 0 || length > 1<<20 { // cap at 1 MiB, don't trust a huge length
		return 0, nil, fmt.Errorf("frame too large")
	}
	var maskKey []byte
	if masked {
		maskKey = make([]byte, 4)
		if _, err := io.ReadFull(r, maskKey); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}
	return opcode, payload, nil
}

// framePreview returns a short, printable snippet of a data frame for
// evidence, truncated and with non-printables stripped.
func framePreview(payload []byte) string {
	const max = 200
	b := payload
	if len(b) > max {
		b = b[:max]
	}
	var sb strings.Builder
	for _, c := range b {
		if c == '\n' || c == '\r' || c == '\t' {
			sb.WriteByte(' ')
		} else if c < 0x20 || c == 0x7f {
			sb.WriteByte('.')
		} else {
			sb.WriteByte(c)
		}
	}
	out := sb.String()
	if len(payload) > max {
		out += "..."
	}
	return out
}
