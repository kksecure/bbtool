package graphqlscan

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

// serverWriteUnmasked writes payload as one unfragmented text frame,
// unmasked (per RFC 6455, server->client frames must NOT be masked).
func serverWriteUnmasked(conn net.Conn, payload string) error {
	data := []byte(payload)
	length := len(data)
	var header []byte
	switch {
	case length <= 125:
		header = []byte{0x81, byte(length)}
	default:
		header = make([]byte, 4)
		header[0] = 0x81
		header[1] = 126
		binary.BigEndian.PutUint16(header[2:], uint16(length))
	}
	if _, err := conn.Write(header); err != nil {
		return err
	}
	_, err := conn.Write(data)
	return err
}

// serverReadMasked reads one client->server (masked) frame and returns
// its unmasked payload text.
func serverReadMasked(r *bufio.Reader) (string, error) {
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
	mask := make([]byte, 4)
	if _, err := io.ReadFull(r, mask); err != nil {
		return "", err
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return "", err
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return string(payload), nil
}

// startGraphQLWSTestServer builds a real net listener speaking the
// graphql-ws handshake: connection_init -> connection_ack, then a
// "start" message -- if introspectionEnabled, replies with real schema
// data; otherwise an error, matching what a properly-locked-down
// server should do.
func startGraphQLWSTestServer(t *testing.T, introspectionEnabled bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Protocol: graphql-ws\r\n\r\n")
		buf.Flush()

		// connection_init
		if _, err := serverReadMasked(buf.Reader); err != nil {
			return
		}
		serverWriteUnmasked(conn, `{"type":"connection_ack"}`)

		// start (the introspection query)
		if _, err := serverReadMasked(buf.Reader); err != nil {
			return
		}
		if introspectionEnabled {
			serverWriteUnmasked(conn, `{"id":"1","type":"data","payload":{"data":{"__schema":{"queryType":{"name":"Query"}}}}}`)
		} else {
			serverWriteUnmasked(conn, `{"id":"1","type":"error","payload":{"message":"introspection is disabled"}}`)
		}
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

func TestTestWebSocketSchemaLeak_LeaksWhenIntrospectionEnabledOverWS(t *testing.T) {
	addr := startGraphQLWSTestServer(t, true)
	endpointURL := "http://" + addr + "/graphql"

	f := TestWebSocketSchemaLeak(context.Background(), endpointURL)
	if f.Title == "" {
		t.Fatal("expected a schema-leak-over-WS finding")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
	if !strings.Contains(f.Evidence, "queryType") {
		t.Errorf("expected schema evidence, got %q", f.Evidence)
	}
}

func TestTestWebSocketSchemaLeak_NoFindingWhenBlockedOverWSToo(t *testing.T) {
	addr := startGraphQLWSTestServer(t, false)
	endpointURL := "http://" + addr + "/graphql"

	f := TestWebSocketSchemaLeak(context.Background(), endpointURL)
	if f.Title != "" {
		t.Errorf("expected no finding when introspection is also blocked over WS, got %+v", f)
	}
}

func TestHttpToWS_ConvertsScheme(t *testing.T) {
	cases := map[string]string{
		"http://example.com/graphql":  "ws://example.com/graphql",
		"https://example.com/graphql": "wss://example.com/graphql",
	}
	for in, want := range cases {
		got, err := httpToWS(in)
		if err != nil {
			t.Fatalf("httpToWS(%q) error: %v", in, err)
		}
		if got != want {
			t.Errorf("httpToWS(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTestWebSocketCSWSH_NoWSEndpointReportsNothing(t *testing.T) {
	// No server listening at all -- the handshake fails outright, and
	// this should return no findings rather than an error/panic.
	findings := TestWebSocketCSWSH(context.Background(), "http://127.0.0.1:1/graphql", "http://127.0.0.1:1", "", false)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the WS handshake can't even complete, got %+v", findings)
	}
}
