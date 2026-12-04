package livebrowser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"

	"bbtool/internal/livetap"
)

// fakeConn is an in-memory viewer connection.
type fakeConn struct {
	in     chan []byte
	text   chan []byte
	frames chan struct{}
	closed chan struct{}
}

func newFakeConn() *fakeConn {
	return &fakeConn{in: make(chan []byte, 64), text: make(chan []byte, 1024), frames: make(chan struct{}, 1024), closed: make(chan struct{})}
}

func (c *fakeConn) SendText(b []byte) error {
	select {
	case c.text <- append([]byte(nil), b...):
	default:
	}
	return nil
}

func (c *fakeConn) SendBinary([]byte) error {
	select {
	case c.frames <- struct{}{}:
	default:
	}
	return nil
}

func (c *fakeConn) Receive() ([]byte, error) {
	select {
	case b := <-c.in:
		return b, nil
	case <-c.closed:
		return nil, errors.New("closed")
	}
}

func (c *fakeConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}

func (c *fakeConn) send(t *testing.T, m map[string]any) {
	t.Helper()
	b, _ := json.Marshal(m)
	c.in <- b
}

// waitFor reads viewer messages until match returns true.
func (c *fakeConn) waitFor(t *testing.T, what string, within time.Duration, match func(map[string]any) bool) map[string]any {
	t.Helper()
	deadline := time.After(within)
	for {
		select {
		case b := <-c.text:
			var m map[string]any
			if json.Unmarshal(b, &m) == nil && match(m) {
				return m
			}
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func tabsOf(m map[string]any) []map[string]any {
	raw, _ := m["tabs"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, r := range raw {
		if t, ok := r.(map[string]any); ok {
			out = append(out, t)
		}
	}
	return out
}

// TestSession_CapturedPagePopupAndDialog drives a real headless Chrome:
// a captured response is rendered (not re-fetched) with its JavaScript
// running, a target=_blank click becomes a new tab, and that popup's
// alert() on load reaches the viewer (this once wedged tab attach).
func TestSession_CapturedPagePopupAndDialog(t *testing.T) {
	if testing.Short() {
		t.Skip("launches a real browser")
	}
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("no Chrome/Chromium installed")
	}
	var liveHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/page":
			liveHits++
			fmt.Fprint(w, "<title>LIVE</title>live")
		case "/pop":
			fmt.Fprint(w, "<title>POP</title><script>alert('from-popup')</script>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	captured := &livetap.Entry{
		Summary:     livetap.Summary{ID: 7, Method: "GET", URL: srv.URL + "/page", Status: 200},
		RespHeaders: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 999",
		RespBody: []byte(`<title>CAPTURED</title><script>document.title='JS:'+document.title</script>` +
			`<a href="/pop" target="_blank" style="position:fixed;left:0;top:0;width:300px;height:300px;display:block">open</a>`),
	}
	m := NewManager(func(_ context.Context, _ string, id int64) (*livetap.Entry, error) {
		if id != 7 {
			return nil, errors.New("no such entry")
		}
		return captured, nil
	}, nil)
	defer m.CloseAll()

	s, err := m.Get("scan-1")
	if err != nil {
		t.Fatalf("starting browser: %v", err)
	}
	c := newFakeConn()
	go s.Serve(c)
	defer c.Close()
	c.send(t, map[string]any{"type": "viewport", "w": 800, "h": 600})

	c.send(t, map[string]any{"type": "openEntry", "entryId": 7, "activate": true})
	c.waitFor(t, "captured page rendered with its JS run", 20*time.Second, func(m map[string]any) bool {
		for _, tb := range tabsOf(m) {
			if tb["kind"] == "scan" && tb["title"] == "JS:CAPTURED" && !tb["loading"].(bool) {
				return true
			}
		}
		return false
	})
	if liveHits != 0 {
		t.Fatalf("captured request was re-sent to the target %d time(s)", liveHits)
	}

	for _, ev := range []string{"move", "down", "up"} {
		c.send(t, map[string]any{"type": "mouse", "event": ev, "x": 50, "y": 50, "button": map[bool]string{true: "none", false: "left"}[ev == "move"], "clickCount": 1})
	}
	// Promptly: a popup that alerts on load must not stall tab attach
	// (it once hung outright, then took a full setup timeout).
	d := c.waitFor(t, "popup's alert() reported", 5*time.Second, func(m map[string]any) bool { return m["type"] == "dialog" })
	dialog, _ := d["dialog"].(map[string]any)
	if dialog["message"] != "from-popup" || dialog["kind"] != "alert" {
		t.Fatalf("unexpected dialog %v", dialog)
	}
	popupTab, _ := dialog["tab"].(string)

	c.send(t, map[string]any{"type": "dialog", "tab": popupTab, "accept": true})
	st := c.waitFor(t, "popup adopted as a tab", 10*time.Second, func(m map[string]any) bool {
		if m["type"] != "state" {
			return false
		}
		for _, tb := range tabsOf(m) {
			if tb["id"] == popupTab && strings.HasSuffix(tb["url"].(string), "/pop") {
				return true
			}
		}
		return false
	})
	if n := len(tabsOf(st)); n != 2 {
		t.Fatalf("want 2 tabs (scan + popup), got %d", n)
	}
}
