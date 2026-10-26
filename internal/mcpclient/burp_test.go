package mcpclient

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// mockBurpServer faithfully reproduces the exact transport behavior
// live-confirmed against a real running Burp Suite Professional
// 2026.7.3 MCP server (protocol revision 2024-11-05's HTTP+SSE
// transport): a GET opens an SSE stream whose first event names a
// session-scoped POST endpoint; every POST returns 202 Accepted with
// no body, and the actual JSON-RPC reply arrives asynchronously as a
// "message" SSE event on the SAME GET connection. This is what proves
// BurpClient's transport-handling logic, independent of Burp itself.
type mockBurpServer struct {
	mu       sync.Mutex
	sessions map[string]chan string // sessionId -> raw SSE "event:...\ndata:...\n\n" blocks to write

	toolsCalled []toolCall
}

type toolCall struct {
	name string
	args map[string]any
}

func newMockBurpServer() *mockBurpServer {
	return &mockBurpServer{sessions: map[string]chan string{}}
}

func (m *mockBurpServer) newSession() (string, chan string) {
	b := make([]byte, 8)
	rand.Read(b)
	sid := hex.EncodeToString(b)
	ch := make(chan string, 8)
	m.mu.Lock()
	m.sessions[sid] = ch
	m.mu.Unlock()
	return sid, ch
}

func (m *mockBurpServer) push(sid string, event, data string) {
	m.mu.Lock()
	ch := m.sessions[sid]
	m.mu.Unlock()
	if ch == nil {
		return
	}
	ch <- fmt.Sprintf("event: %s\ndata: %s\n\n", event, data)
}

func (m *mockBurpServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		sid, ch := m.newSession()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		fmt.Fprintf(w, "event: endpoint\ndata: ?sessionId=%s\n\n", sid)
		flusher.Flush()
		for {
			select {
			case block := <-ch:
				io.WriteString(w, block)
				flusher.Flush()
			case <-r.Context().Done():
				return
			}
		}
	}

	if r.Method == http.MethodPost {
		sid := r.URL.Query().Get("sessionId")
		var req struct {
			ID     int             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		w.WriteHeader(http.StatusAccepted)
		w.Write([]byte("Accepted"))

		go m.handle(sid, req.ID, req.Method, req.Params)
	}
}

func (m *mockBurpServer) handle(sid string, id int, method string, params json.RawMessage) {
	switch method {
	case "initialize":
		m.push(sid, "message", fmt.Sprintf(`{"id":%d,"jsonrpc":"2.0","result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"mock-burp","version":"0.0.1"}}}`, id))
	case "notifications/initialized":
		// no reply -- a real notification
	case "tools/list":
		m.push(sid, "message", fmt.Sprintf(`{"id":%d,"jsonrpc":"2.0","result":{"tools":[{"name":"create_repeater_tab","description":"Creates a Repeater tab"}]}}`, id))
	case "tools/call":
		var call struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		json.Unmarshal(params, &call)
		m.mu.Lock()
		m.toolsCalled = append(m.toolsCalled, toolCall{name: call.Name, args: call.Arguments})
		m.mu.Unlock()
		result := `{"id":%d,"jsonrpc":"2.0","result":{"content":[{"type":"text","text":"Executed tool"}],"isError":false}}`
		m.push(sid, "message", fmt.Sprintf(result, id))
	}
}

func TestConnect_PerformsHandshakeSuccessfully(t *testing.T) {
	mock := newMockBurpServer()
	srv := httptest.NewServer(mock)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := Connect(ctx, srv.URL)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer client.Close()
}

func TestListTools_ReturnsRealToolList(t *testing.T) {
	mock := newMockBurpServer()
	srv := httptest.NewServer(mock)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := Connect(ctx, srv.URL)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer client.Close()

	tools, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	found := false
	for _, tool := range tools {
		if tool.Name == "create_repeater_tab" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected create_repeater_tab in tool list, got %+v", tools)
	}
}

func TestSendToRepeater_CallsToolWithExpectedArguments(t *testing.T) {
	mock := newMockBurpServer()
	srv := httptest.NewServer(mock)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := Connect(ctx, srv.URL)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer client.Close()

	raw := "GET /admin/users HTTP/1.1\r\nHost: example.com\r\n\r\n"
	if err := client.SendToRepeater(ctx, raw, "example.com", 443, true, "bbtool-finding-1"); err != nil {
		t.Fatalf("SendToRepeater: %v", err)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.toolsCalled) != 1 {
		t.Fatalf("expected exactly one tool call, got %d", len(mock.toolsCalled))
	}
	call := mock.toolsCalled[0]
	if call.name != "create_repeater_tab" {
		t.Errorf("expected create_repeater_tab, got %q", call.name)
	}
	if call.args["content"] != raw {
		t.Errorf("expected raw request content preserved verbatim, got %v", call.args["content"])
	}
	if call.args["targetHostname"] != "example.com" {
		t.Errorf("expected targetHostname=example.com, got %v", call.args["targetHostname"])
	}
	if call.args["targetPort"].(float64) != 443 {
		t.Errorf("expected targetPort=443, got %v", call.args["targetPort"])
	}
	if call.args["usesHttps"] != true {
		t.Errorf("expected usesHttps=true, got %v", call.args["usesHttps"])
	}
	if call.args["tabName"] != "bbtool-finding-1" {
		t.Errorf("expected tabName preserved, got %v", call.args["tabName"])
	}
}

func TestConnect_UnreachableServerFailsFast(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := Connect(ctx, "127.0.0.1:1")
	if err == nil {
		t.Fatal("expected an error connecting to an unreachable address")
	}
}

// TestLazyBurpConfirmer_DoesNotConnectUntilConfirmIsCalled and
// TestLazyBurpConfirmer_CachesFailedConnectionAcrossCalls lock in the
// real regression found live (2026-09-08): an eager Burp connection
// at scan start cost every scan a real connection-timeout delay
// whenever Burp wasn't running (BurpMCPAddr defaults to
// "127.0.0.1:9876" for every scan), which pushed a real end-to-end
// test past its own completion deadline. LazyBurpConfirmer must defer
// connecting until actually needed, and never re-attempt a connection
// already known to have failed.
func TestLazyBurpConfirmer_DoesNotConnectUntilConfirmIsCalled(t *testing.T) {
	l := &LazyBurpConfirmer{Addr: "127.0.0.1:1", ConnectTimeout: 500 * time.Millisecond}
	if l.client != nil {
		t.Fatal("expected no connection before Confirm is ever called")
	}
	_, _, err := l.Confirm(context.Background(), func(host string) error { return nil })
	if err == nil {
		t.Fatal("expected an error confirming against an unreachable Burp address")
	}
}

func TestLazyBurpConfirmer_CachesFailedConnectionAcrossCalls(t *testing.T) {
	l := &LazyBurpConfirmer{Addr: "127.0.0.1:1", ConnectTimeout: 500 * time.Millisecond}
	_, _, err1 := l.Confirm(context.Background(), func(host string) error { return nil })
	if err1 == nil {
		t.Fatal("expected the first Confirm call to error")
	}
	start := time.Now()
	_, _, err2 := l.Confirm(context.Background(), func(host string) error { return nil })
	elapsed := time.Since(start)
	if err2 == nil {
		t.Fatal("expected the second Confirm call to also error")
	}
	if elapsed > 100*time.Millisecond {
		t.Errorf("expected the second call to reuse the cached failure instantly (not re-attempt a slow connection), took %s", elapsed)
	}
}

func TestParseHostPort(t *testing.T) {
	cases := []struct {
		in       string
		https    bool
		wantHost string
		wantPort int
	}{
		{"example.com:8443", true, "example.com", 8443},
		{"example.com", true, "example.com", 443},
		{"example.com", false, "example.com", 80},
		{"127.0.0.1:80", false, "127.0.0.1", 80},
	}
	for _, c := range cases {
		host, port := ParseHostPort(c.in, c.https)
		if host != c.wantHost || port != c.wantPort {
			t.Errorf("ParseHostPort(%q, %v) = (%q, %d), want (%q, %d)", c.in, c.https, host, port, c.wantHost, c.wantPort)
		}
	}
}
