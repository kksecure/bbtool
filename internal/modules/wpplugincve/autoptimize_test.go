package wpplugincve

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/modules/wpauth"
)

// newAutoptimizeFixture reproduces the real vulnerable mechanism
// verified directly against Autoptimize 3.1.13's own shipped source:
// a classic wp-admin edit-post form carrying Autoptimize's own
// ao_metabox_nonce/ao_post_preload fields, whose submitted
// ao_post_preload value is matched (bare substring) against the
// post's own <img> tag and, when it matches, rewrites that tag into a
// <link rel="preload"> element -- stripping some attributes but
// (when vulnerable) leaving onerror/event-handler attributes intact.
func newAutoptimizeFixture(t *testing.T, vulnerable bool) *httptest.Server {
	t.Helper()
	var imgTag, preloadMatcher string
	var srv *httptest.Server
	mux := http.NewServeMux()

	mux.HandleFunc("/wp-json/wp/v2/posts", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if c, ok := body["content"].(string); ok {
			imgTag = c
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"id":99,"link":"%s/?p=99"}`, srv.URL)
	})

	mux.HandleFunc("/wp-admin/post.php", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Write([]byte(`<form id="post" method="post" action="post.php">
				<input type="hidden" name="post_ID" value="99">
				<input type="hidden" name="action" value="editpost">
				<input type="hidden" name="_wpnonce" value="realnonceabc">
				<input type="hidden" name="ao_metabox_nonce" value="realaononcexyz">
				<input type="text" name="ao_post_preload" value="">
			</form>`))
			return
		}
		_ = r.ParseForm()
		preloadMatcher = r.FormValue("ao_post_preload")
		if r.FormValue("ao_metabox_nonce") != "realaononcexyz" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusFound)
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if preloadMatcher == "" || !strings.Contains(imgTag, preloadMatcher) {
			w.Write([]byte(`<html><head></head><body>post, nothing preloaded</body></html>`))
			return
		}
		linkTag := strings.Replace(imgTag, "<img ", `<link rel="preload" as="image" `, 1)
		if !vulnerable {
			// The patched behavior: event-handler attributes stripped
			// too, same as title/alt/class/id already are pre-fix.
			if idx := strings.Index(linkTag, " onerror="); idx >= 0 {
				end := strings.Index(linkTag[idx+1:], " ")
				if end < 0 {
					linkTag = linkTag[:idx] + ">"
				} else {
					linkTag = linkTag[:idx] + linkTag[idx+1+end:]
				}
			}
		}
		w.Write([]byte("<html><head>" + linkTag + "</head><body>post</body></html>"))
	})

	srv = httptest.NewServer(mux)
	return srv
}

func TestExploitAutoptimizeLCPPreloadXSS_Confirmed(t *testing.T) {
	srv := newAutoptimizeFixture(t, true)
	defer srv.Close()

	session := &wpauth.Session{Client: srv.Client(), Username: "bbtooluser", Password: "pw", Email: "bbtool@mailinator.com"}
	f, ok := exploitAutoptimizeLCPPreloadXSSWithSession(t.Context(), srv.URL, session)
	if !ok || !f.Exploited {
		t.Fatalf("expected confirmed XSS against a vulnerable install, got ok=%v f=%+v", ok, f)
	}
	if f.ConfirmabilityTier != TierExploited {
		t.Errorf("expected ConfirmabilityTier=%q, got %q", TierExploited, f.ConfirmabilityTier)
	}
}

func TestExploitAutoptimizeLCPPreloadXSS_PatchedStripsEventHandler(t *testing.T) {
	srv := newAutoptimizeFixture(t, false)
	defer srv.Close()

	session := &wpauth.Session{Client: srv.Client(), Username: "bbtooluser", Password: "pw", Email: "bbtool@mailinator.com"}
	_, ok := exploitAutoptimizeLCPPreloadXSSWithSession(t.Context(), srv.URL, session)
	if ok {
		t.Fatal("expected no finding against a patched install that strips event-handler attributes")
	}
}

func TestExploitAutoptimizeLCPPreloadXSS_NoMetaboxOnEditScreen(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/wp-json/wp/v2/posts", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"id":99,"link":"http://example.invalid/?p=99"}`))
	})
	mux.HandleFunc("/wp-admin/post.php", func(w http.ResponseWriter, r *http.Request) {
		// A real edit screen, but Autoptimize isn't active -- no
		// ao_metabox_nonce field anywhere.
		w.Write([]byte(`<form id="post" method="post" action="post.php"><input type="hidden" name="post_ID" value="99"></form>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	session := &wpauth.Session{Client: srv.Client(), Username: "bbtooluser", Password: "pw", Email: "bbtool@mailinator.com"}
	_, ok := exploitAutoptimizeLCPPreloadXSSWithSession(t.Context(), srv.URL, session)
	if ok {
		t.Fatal("expected no finding when Autoptimize's own metabox isn't present on the edit screen")
	}
}
