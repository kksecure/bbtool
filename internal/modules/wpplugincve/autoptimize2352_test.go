package wpplugincve

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/modules/wpauth"
)

// newAutoptimize2352Fixture reproduces the REAL fallback mechanism
// verified by diffing Autoptimize 3.1.14 (vulnerable) against 3.1.15
// (fixed): when the submitted ao_post_preload value never matches any
// <img> tag in the post, it gets concatenated directly into a
// <link rel="preload" href="..."> tag with no escaping at all
// (vulnerable) or passed through kses_preload_link() first (patched,
// stripping event-handler attributes the same way the other call site
// already did pre-fix).
func newAutoptimize2352Fixture(t *testing.T, vulnerable bool) *httptest.Server {
	t.Helper()
	var preloadValue string
	var srv *httptest.Server
	mux := http.NewServeMux()

	mux.HandleFunc("/wp-json/wp/v2/posts", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"id":77,"link":"%s/?p=77"}`, srv.URL)
	})

	mux.HandleFunc("/wp-admin/post.php", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Write([]byte(`<form id="post" method="post" action="post.php">
				<input type="hidden" name="post_ID" value="77">
				<input type="hidden" name="action" value="editpost">
				<input type="hidden" name="ao_metabox_nonce" value="realnonce2352">
				<input type="text" name="ao_post_preload" value="">
			</form>`))
			return
		}
		_ = r.ParseForm()
		if r.FormValue("ao_metabox_nonce") != "realnonce2352" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		preloadValue = r.FormValue("ao_post_preload")
		w.WriteHeader(http.StatusFound)
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if preloadValue == "" {
			w.Write([]byte(`<html><head></head><body>post, nothing preloaded</body></html>`))
			return
		}
		// Reproduce the real fallback concatenation exactly:
		// '<link rel="preload" href="' . $img_preload . '" as="image">'
		linkTag := `<link rel="preload" href="` + preloadValue + `" as="image">`
		if !vulnerable {
			linkTag = kesPreloadLinkStub(linkTag)
		}
		w.Write([]byte("<html><head>" + linkTag + "</head><body>post</body></html>"))
	})

	srv = httptest.NewServer(mux)
	return srv
}

// kesPreloadLinkStub is a minimal stand-in for Autoptimize 3.1.15's
// own kses_preload_link() -- just enough to prove the test's "patched"
// branch genuinely neutralizes an injected event-handler attribute,
// not a claim about wp_kses's full real behavior.
func kesPreloadLinkStub(tag string) string {
	if idx := strings.Index(tag, ` onerror="`); idx >= 0 {
		rest := tag[idx+len(` onerror="`):]
		end := strings.Index(rest, `"`)
		if end >= 0 {
			tag = tag[:idx] + rest[end+1:]
		}
	}
	return tag
}

func TestExploitAutoptimizeDirectPreloadXSS_Confirmed(t *testing.T) {
	srv := newAutoptimize2352Fixture(t, true)
	defer srv.Close()

	session := &wpauth.Session{Client: srv.Client(), Username: "bbtooluser", Password: "pw", Email: "bbtool@mailinator.com"}
	f, ok := exploitAutoptimizeDirectPreloadXSSWithSession(t.Context(), srv.URL, session)
	if !ok || !f.Exploited {
		t.Fatalf("expected confirmed XSS against a vulnerable (3.1.14-shaped) install, got ok=%v f=%+v", ok, f)
	}
	if f.ConfirmabilityTier != TierExploited {
		t.Errorf("expected ConfirmabilityTier=%q, got %q", TierExploited, f.ConfirmabilityTier)
	}
	if !strings.Contains(f.Title, "CVE-2026-2352") {
		t.Errorf("expected title to reference CVE-2026-2352, got %q", f.Title)
	}
}

func TestExploitAutoptimizeDirectPreloadXSS_PatchedStripsEventHandler(t *testing.T) {
	srv := newAutoptimize2352Fixture(t, false)
	defer srv.Close()

	session := &wpauth.Session{Client: srv.Client(), Username: "bbtooluser", Password: "pw", Email: "bbtool@mailinator.com"}
	_, ok := exploitAutoptimizeDirectPreloadXSSWithSession(t.Context(), srv.URL, session)
	if ok {
		t.Fatal("expected no finding against a patched (3.1.15-shaped) install")
	}
}

func TestExploitAutoptimizeDirectPreloadXSS_NoMetaboxOnEditScreen(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/wp-json/wp/v2/posts", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"id":77,"link":"http://example.invalid/?p=77"}`))
	})
	mux.HandleFunc("/wp-admin/post.php", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<form id="post" method="post" action="post.php"><input type="hidden" name="post_ID" value="77"></form>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	session := &wpauth.Session{Client: srv.Client(), Username: "bbtooluser", Password: "pw", Email: "bbtool@mailinator.com"}
	_, ok := exploitAutoptimizeDirectPreloadXSSWithSession(t.Context(), srv.URL, session)
	if ok {
		t.Fatal("expected no finding when Autoptimize's own metabox isn't present on the edit screen")
	}
}
