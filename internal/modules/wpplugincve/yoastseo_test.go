package wpplugincve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/modules/wpauth"
)

// htmlAttrEscape is a minimal stand-in for PHP's esc_attr() -- just
// enough to prove the test fixture's "patched" branch genuinely
// neutralizes the breakout payload this entry sends.
func htmlAttrEscape(s string) string {
	r := strings.NewReplacer(`&`, "&amp;", `"`, "&quot;", `<`, "&lt;", `>`, "&gt;")
	return r.Replace(s)
}

func newYoastFixtureWithRealLink(t *testing.T, vulnerable bool) *httptest.Server {
	t.Helper()
	displayName := ""
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/wp-json/wp/v2/users/me", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if name, ok := body["name"].(string); ok {
			displayName = name
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"id":1}`))
	})
	mux.HandleFunc("/wp-json/wp/v2/posts", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"id":42,"link":"` + srv.URL + `/?p=42"}`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		rendered := displayName
		if !vulnerable {
			rendered = htmlAttrEscape(displayName)
		}
		w.Write([]byte(`<html><head><meta name="twitter:data1" content="` + rendered + `" /></head><body>post</body></html>`))
	})
	srv = httptest.NewServer(mux)
	return srv
}

func TestExploitYoastDisplayNameXSS_Confirmed(t *testing.T) {
	srv := newYoastFixtureWithRealLink(t, true)
	defer srv.Close()

	session := &wpauth.Session{Client: srv.Client(), Username: "bbtooluser", Password: "pw", Email: "bbtool@mailinator.com"}
	f, ok := exploitYoastDisplayNameXSSWithSession(t.Context(), srv.URL, session)
	if !ok || !f.Exploited {
		t.Fatalf("expected confirmed XSS against a vulnerable (unescaped) install, got ok=%v f=%+v", ok, f)
	}
	if f.ConfirmabilityTier != TierExploited {
		t.Errorf("expected ConfirmabilityTier=%q, got %q", TierExploited, f.ConfirmabilityTier)
	}
}

func TestExploitYoastDisplayNameXSS_PatchedVersionEscapesOutput(t *testing.T) {
	srv := newYoastFixtureWithRealLink(t, false)
	defer srv.Close()

	session := &wpauth.Session{Client: srv.Client(), Username: "bbtooluser", Password: "pw", Email: "bbtool@mailinator.com"}
	_, ok := exploitYoastDisplayNameXSSWithSession(t.Context(), srv.URL, session)
	if ok {
		t.Fatal("expected no finding against a patched install that properly escapes the attribute")
	}
}

func TestExploitYoastDisplayNameXSS_RESTUpdateRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"code":"rest_cannot_edit","message":"Sorry, you are not allowed to edit this user."}`))
	}))
	defer srv.Close()

	session := &wpauth.Session{Client: srv.Client(), Username: "bbtooluser", Password: "pw", Email: "bbtool@mailinator.com"}
	_, ok := exploitYoastDisplayNameXSSWithSession(t.Context(), srv.URL, session)
	if ok {
		t.Fatal("expected no finding when the REST API rejects the display_name update outright")
	}
}
