package wpplugincve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

var bricksCodeRe = regexp.MustCompile("`echo (.*)`")

// newBricksFixture simulates a real Bricks render_element endpoint:
// the homepage leaks a nonce via bricks-scripts-js-extra (exactly like
// a real theme enqueue), and render_element "executes" a code
// element's shell-out by echoing the marker back wrapped in the exact
// Exception/END shape the real vulnerable code produces.
func newBricksFixture(t *testing.T, vulnerable bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	renderElement := func(w http.ResponseWriter, r *http.Request) {
		if !vulnerable {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"html":"<div>rendered, no eval here</div>"}`))
			return
		}
		body := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		element, _ := body["element"].(map[string]any)
		settings, _ := element["settings"].(map[string]any)
		code, _ := settings["code"].(string)
		m := bricksCodeRe.FindStringSubmatch(code)
		if m == nil {
			w.Write([]byte(`{"html":"<div>no backtick command found</div>"}`))
			return
		}
		cmd := strings.TrimPrefix(m[1], "echo ")
		w.Write([]byte(`{"error":"Exception: ` + cmd + `END"}`))
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// The vulnerable entry deliberately posts to "/?rest_route=..."
		// (not "/wp-json/...") specifically so it works regardless of
		// pretty-permalink configuration -- that query string arrives
		// at this exact "/" handler, same as a real WordPress
		// index.php rest_route fallback would.
		if r.URL.Query().Get("rest_route") == "/bricks/v1/render_element" {
			renderElement(w, r)
			return
		}
		w.Write([]byte(`<script id="bricks-scripts-js-extra">var bricksData = {"nonce":"abc123def456"};</script>`))
	})
	return httptest.NewServer(mux)
}

func TestExploitBricksRenderElementRCE_Confirmed(t *testing.T) {
	srv := newBricksFixture(t, true)
	defer srv.Close()

	f, ok := exploitBricksRenderElementRCE(t.Context(), srv.URL)
	if !ok || !f.Exploited {
		t.Fatalf("expected confirmed RCE against a vulnerable render_element endpoint, got ok=%v f=%+v", ok, f)
	}
	if f.ConfirmabilityTier != TierExploited {
		t.Errorf("expected ConfirmabilityTier=%q, got %q", TierExploited, f.ConfirmabilityTier)
	}
}

func TestExploitBricksRenderElementRCE_PatchedVersionNotConfirmed(t *testing.T) {
	srv := newBricksFixture(t, false)
	defer srv.Close()

	_, ok := exploitBricksRenderElementRCE(t.Context(), srv.URL)
	if ok {
		t.Fatal("expected no finding against a patched render_element endpoint that never evaluates the code element")
	}
}

func TestExploitBricksRenderElementRCE_NoNonceLeak(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html>no bricks-scripts-js-extra script here at all</html>`))
	}))
	defer srv.Close()

	_, ok := exploitBricksRenderElementRCE(t.Context(), srv.URL)
	if ok {
		t.Fatal("expected no finding when the homepage doesn't even leak a nonce (not a Bricks site, or a version that changed this)")
	}
}
