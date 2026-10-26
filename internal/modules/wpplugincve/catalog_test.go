package wpplugincve

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/httpcheck"
)

func TestExploitWPMLThemeLocalizationXSS_Confirmed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			// Echo the decoded, unsanitized posted value back, exactly like
			// the vulnerable plugin's own settings-saved confirmation would.
			w.Write([]byte("saved: " + r.FormValue("locale_file_name_en")))
			return
		}
		w.Write([]byte("<html>theme localization form</html>"))
	}))
	defer srv.Close()

	f, ok := exploitWPMLThemeLocalizationXSS(t.Context(), srv.URL)
	if !ok || !f.Exploited {
		t.Fatalf("expected confirmed exploit against an echoing server, got ok=%v f=%+v", ok, f)
	}
	if !strings.Contains(f.Evidence, "img src=x onerror=") {
		t.Errorf("expected evidence to contain the raw unescaped payload, got: %s", f.Evidence)
	}
}

func TestExploitWPMLThemeLocalizationXSS_LoginWall(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<form><input name="log"><input name="pwd"></form>`))
	}))
	defer srv.Close()

	f, ok := exploitWPMLThemeLocalizationXSS(t.Context(), srv.URL)
	if f.Exploited {
		t.Fatal("expected no confirmed exploit against a site that always shows a login wall")
	}
	if !ok || f.Description == "" {
		t.Fatalf("expected an honest 'blocked by auth wall' attempt note, got ok=%v f=%+v", ok, f)
	}
}

func TestExploitWPMLThemeLocalizationXSS_EscapedOutput(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("saved: &quot;&gt;&lt;img src=x onerror=...&gt;"))
	}))
	defer srv.Close()

	_, ok := exploitWPMLThemeLocalizationXSS(t.Context(), srv.URL)
	if ok {
		t.Fatal("expected no exploit when the value comes back HTML-escaped (properly sanitized)")
	}
}

func TestExploitWPFileManager_WAFBlocked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("<html><title>Attention Required! | Cloudflare</title>cf-error-details</html>"))
	}))
	defer srv.Close()

	f, ok := exploitWPFileManager(t.Context(), srv.URL)
	if f.Exploited {
		t.Fatal("expected no confirmed exploit against a WAF block page")
	}
	if !ok || f.Description == "" || !strings.Contains(f.Description, "WAF") {
		t.Fatalf("expected an honest WAF-block attempt note, got ok=%v f=%+v", ok, f)
	}
}

func TestExploitWPFileManager_PluginNotPresent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("404 not found"))
	}))
	defer srv.Close()

	f, ok := exploitWPFileManager(t.Context(), srv.URL)
	if ok || f.Description != "" {
		t.Fatalf("expected plain silent no-match for an ordinary 404 (no WAF signature), got ok=%v f=%+v", ok, f)
	}
}

func TestExploitDuplicatorInstaller_WAFBlocked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "installer") {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("Sucuri WebSite Firewall blocked this request"))
			return
		}
		w.Write([]byte("<html>homepage</html>"))
	}))
	defer srv.Close()

	f, ok := exploitDuplicatorInstaller(t.Context(), srv.URL)
	if f.Exploited {
		t.Fatal("expected no confirmed exploit against a WAF block page")
	}
	if !ok || f.Description == "" || !strings.Contains(f.Description, "WAF") {
		t.Fatalf("expected an honest WAF-block attempt note, got ok=%v f=%+v", ok, f)
	}
}

// TestExploitDuplicatorInstaller_NoFalsePositiveOnLargeSoftCatchAll
// reproduces the cap-mismatch bug fixed alongside forbiddenbypass's own
// (2026-10-05, see httpcheck.CompareCap's doc comment): every path on
// this server -- both installer candidate paths AND the baseline's own
// random path -- returns the EXACT SAME large (>32KB) soft-404 page,
// with a "DUPX_INIT" marker placed early enough to survive this
// package's OLD 64KB-capped doGet read even though the baseline (then
// capped at 16KB) read strictly fewer bytes of that same content. With
// both reads now sharing httpcheck.CompareCap, they capture an
// identical prefix of the identical page and correctly resemble each
// other; before the fix, doGet's much larger read saw the marker while
// the baseline's smaller read didn't, the two looked like different
// content, and this got wrongly reported as a confirmed Duplicator
// installer.
func TestExploitDuplicatorInstaller_NoFalsePositiveOnLargeSoftCatchAll(t *testing.T) {
	page := "<html><body>DUPX_INIT marker appears early in this generic page</body>" +
		strings.Repeat("x", httpcheck.SoftCatchAllHandlerSize) + "</html>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(page))
	}))
	defer srv.Close()

	f, ok := exploitDuplicatorInstaller(t.Context(), srv.URL)
	if f.Exploited {
		t.Fatalf("expected no confirmed exploit -- every path serves the identical >32KB soft-404 page, got ok=%v f=%+v", ok, f)
	}
}
