// This file covers GraphQL-over-WebSocket: subscriptions are commonly
// exposed at the exact same path as the HTTP endpoint with the scheme
// flipped to ws(s)://, which means (a) the existing Cross-Site
// WebSocket Hijacking risk (wsscan.CheckOriginValidation) applies here
// too -- a WAF/proxy rule written only for the HTTP path won't
// necessarily also cover the WS upgrade request -- and (b) some
// deployments that correctly block HTTP introspection forget the same
// block needs to apply over the WS transport, letting the schema leak
// out through a completely different code path.
package graphqlscan

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"bbtool/internal/modules/wsscan"
)

const wsSchemaLeakTimeout = 10 * time.Second

// httpToWS converts an http(s):// GraphQL endpoint URL into its ws(s)://
// equivalent, same host and path.
func httpToWS(endpointURL string) (string, error) {
	u, err := url.Parse(endpointURL)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
		// already a WS URL
	default:
		return "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	return u.String(), nil
}

// TestWebSocketCSWSH converts endpointURL to its ws(s):// form and
// reuses the project's existing generic CSWSH check (wsscan) against
// it -- a WAF rule or same-site check written only for the HTTP
// GraphQL path may never fire for this separate upgrade request.
// legitOrigin should be the scheme+host GraphQL itself is served from;
// cookieHeader (may be empty) carries a real authenticated session, if
// one is available for this host.
func TestWebSocketCSWSH(ctx context.Context, endpointURL, legitOrigin, cookieHeader string, aggressive bool) []Finding {
	wsURL, err := httpToWS(endpointURL)
	if err != nil {
		return nil
	}
	findings := wsscan.CheckOriginValidation(ctx, wsURL, legitOrigin, cookieHeader, aggressive)
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if f.Severity == wsscan.SeverityInfo {
			continue // "couldn't verify" / "appears to validate Origin" -- nothing worth reporting for a GraphQL-specific pass
		}
		out = append(out, Finding{
			Title: "GraphQL subscription " + f.Title, Severity: f.Severity,
			Description: f.Description, Evidence: f.Evidence,
			URL: f.URL, Exploited: f.Exploited, RawRequest: f.RawRequest,
		})
	}
	return out
}

// wsDial performs the raw WebSocket upgrade handshake with the
// "graphql-ws" subprotocol negotiated (the legacy but still widely
// deployed subscriptions-transport-ws protocol), returning the live
// connection on success.
func wsDial(ctx context.Context, wsURL string) (net.Conn, error) {
	u, err := url.Parse(wsURL)
	if err != nil {
		return nil, err
	}
	var tlsConn bool
	switch strings.ToLower(u.Scheme) {
	case "ws":
		tlsConn = false
	case "wss":
		tlsConn = true
	default:
		return nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if tlsConn {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	dialer := &net.Dialer{Timeout: wsSchemaLeakTimeout}
	var conn net.Conn
	if tlsConn {
		conn, err = tls.DialWithDialer(dialer, "tcp", host, &tls.Config{InsecureSkipVerify: true})
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(wsSchemaLeakTimeout))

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
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(key)

	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + wsKey + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Protocol: graphql-ws\r\n" +
		"\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		conn.Close()
		return nil, fmt.Errorf("handshake rejected: %s", resp.Status)
	}
	return conn, nil
}

// wsWriteText sends payload as one masked (client->server, per RFC
// 6455 requires client frames to be masked), unfragmented text frame.
func wsWriteText(conn net.Conn, payload string) error {
	data := []byte(payload)
	var header []byte
	length := len(data)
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

// wsReadText reads one server->client (unmasked) WebSocket frame from
// r and returns its payload as text. Only handles a single,
// unfragmented text/binary frame -- enough for the one-shot schema-
// leak probe this is used for, not a general-purpose client.
//
// Takes a *bufio.Reader the caller constructed once per connection and
// keeps reusing across calls -- NOT a raw net.Conn wrapped fresh each
// time. bufio.Reader's own Read pulls a full internal-buffer's worth
// of bytes from the underlying conn in one syscall, not just the few
// bytes a caller happened to ask for -- so if two frames (say,
// connection_ack then the real data frame) arrive back-to-back in the
// same TCP segment, a single Read call can consume both, but only the
// first frame's bytes ever get parsed and returned. Wrapping conn in a
// brand-new bufio.Reader on the NEXT call starts that reader's buffer
// empty, silently discarding whatever of the second frame the FIRST
// reader already buffered internally -- the next read then blocks (or
// times out) waiting for bytes that already arrived and were thrown
// away. Confirmed live: this is exactly why TestWebSocketSchemaLeak's
// own 3-iteration read loop intermittently failed to see the data
// frame at all, depending on whether the OS delivered the two frames
// in one Read or two.
func wsReadText(r *bufio.Reader) (string, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(r, header); err != nil {
		return "", err
	}
	length := int(header[1] & 0x7f)
	switch length {
	case 126:
		ext := make([]byte, 2)
		if _, err := io.ReadFull(r, ext); err != nil {
			return "", err
		}
		length = int(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		if _, err := io.ReadFull(r, ext); err != nil {
			return "", err
		}
		length = int(binary.BigEndian.Uint64(ext))
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return "", err
	}
	return string(payload), nil
}

// TestWebSocketSchemaLeak connects over WebSocket using the
// "graphql-ws" subprotocol, performs the connection_init/start
// handshake, and requests `{__schema{queryType{name}}}` as a one-shot
// query-over-subscription-transport operation. Some deployments block
// introspection only on the HTTP path and forget the WS transport
// reaches the exact same resolver -- if the schema comes back here,
// that's a real, separate bypass worth reporting even when the HTTP
// endpoint correctly blocks introspection.
// wsQueryTypeName reports the schema's query type name if frame is a
// graphql-ws message genuinely carrying real introspection data, else
// "". A raw substring check for "__schema"/"queryType" against the
// whole frame text is unreliable: the query this probe SENT already
// contains those exact words as field names, and a server that
// correctly blocks introspection commonly echoes an error like
// `Cannot query field "__schema" on type "Query"` (the same error
// shape noscheme.go's fieldDoesNotExistRe exists to recognize) -- that
// error text trivially contains the substring too, with no real schema
// data ever returned. Parsing the frame and requiring an actual
// non-empty payload.data.__schema.queryType.name survives both the
// echoed-query and the echoed-error case; only a message the server
// itself populated with real schema data satisfies it.
func wsQueryTypeName(frame string) string {
	var msg struct {
		Type    string `json:"type"`
		Payload struct {
			Data struct {
				Schema struct {
					QueryType *namedRef `json:"queryType"`
				} `json:"__schema"`
			} `json:"data"`
		} `json:"payload"`
	}
	if err := json.Unmarshal([]byte(frame), &msg); err != nil {
		return ""
	}
	if msg.Type != "next" && msg.Type != "data" {
		return ""
	}
	if msg.Payload.Data.Schema.QueryType == nil {
		return ""
	}
	return msg.Payload.Data.Schema.QueryType.Name
}

func TestWebSocketSchemaLeak(ctx context.Context, endpointURL string) Finding {
	wsURL, err := httpToWS(endpointURL)
	if err != nil {
		return Finding{}
	}
	conn, err := wsDial(ctx, wsURL)
	if err != nil {
		return Finding{}
	}
	defer conn.Close()

	if err := wsWriteText(conn, `{"type":"connection_init"}`); err != nil {
		return Finding{}
	}
	query := `{"id":"1","type":"start","payload":{"query":"{__schema{queryType{name}}}"}}`
	if err := wsWriteText(conn, query); err != nil {
		return Finding{}
	}

	// Read a couple of frames -- the first is commonly connection_ack,
	// the next carries the actual data payload. One shared bufio.Reader
	// across every iteration -- see wsReadText's doc comment for why a
	// fresh one per call silently drops buffered bytes from whichever
	// frame arrived alongside the one just parsed.
	r := bufio.NewReader(conn)
	for i := 0; i < 3; i++ {
		text, err := wsReadText(r)
		if err != nil {
			return Finding{}
		}
		if wsQueryTypeName(text) != "" {
			return Finding{
				Title:    "GraphQL schema leaks over the WebSocket subscription transport",
				Severity: SeverityMedium, Exploited: true,
				Description: "Connecting over WebSocket (graphql-ws subprotocol) and sending an introspection query through " +
					"the subscription transport returned real schema data. If the HTTP endpoint blocks introspection but this " +
					"WS path doesn't, the block is incomplete -- a WAF/proxy rule scoped to the HTTP request path won't " +
					"necessarily also apply to this separate Upgrade request, and the full schema is still enumerable through it.",
				Evidence: text,
				URL:      wsURL,
			}
		}
	}
	return Finding{}
}
