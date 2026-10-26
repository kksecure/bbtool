package wppagetemplate

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// vulnerableServer simulates an unpatched WordPress core: the REST API
// reports a real page ID, and a pagename value shaped like a real
// theme-directory prefix + traversal + "wp-links-opml" makes the
// response include the OPML marker, exactly like a real traversal-
// triggered include() would -- any other pagename value (including
// the baseline's nonexistent filename) renders an ordinary page with
// no such marker.
func vulnerableServer(prefix string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/wp-json/wp/v2/pages") {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`[{"id":7}]`))
			return
		}
		pagename := r.URL.Query().Get("pagename")
		pageID := r.URL.Query().Get("page_id")
		if pageID == "7" && strings.HasPrefix(pagename, prefix+"/") && strings.HasSuffix(pagename, "wp-links-opml") {
			w.Write([]byte(`<!doctype html><opml version="2.0"><body><outline title="Links"/></body></opml>`))
			return
		}
		w.Write([]byte(`<!doctype html><html><body>an ordinary WordPress page</body></html>`))
	}))
}

func patchedServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/wp-json/wp/v2/pages") {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`[{"id":7}]`))
			return
		}
		// Patched: pagename never reaches an include(), regardless of shape.
		w.Write([]byte(`<!doctype html><html><body>an ordinary WordPress page</body></html>`))
	}))
}

func TestConfirmsOnVulnerableServer(t *testing.T) {
	srv := vulnerableServer("page-templates")
	defer srv.Close()

	f, ok := Test(context.Background(), srv.Client(), srv.URL, nil)
	if !ok {
		t.Fatal("expected a confirmed finding against a vulnerable server")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
	if f.Severity != SeverityCritical {
		t.Errorf("expected critical severity, got %q", f.Severity)
	}
	if !strings.Contains(f.Title, "CVE-2026-87902") {
		t.Errorf("expected title to reference CVE-2026-87902, got %q", f.Title)
	}
	if f.RawRequest == "" {
		t.Error("expected a captured raw request")
	}
}

func TestConfirmsWithSecondCandidatePrefix(t *testing.T) {
	// "templates" is the literal shape observed in public exploitation
	// telemetry -- must be tried and confirmed even when "page-templates"
	// itself doesn't match.
	srv := vulnerableServer("templates")
	defer srv.Close()

	f, ok := Test(context.Background(), srv.Client(), srv.URL, nil)
	if !ok {
		t.Fatal("expected a confirmed finding via the second candidate prefix")
	}
	if !strings.Contains(f.Evidence, "wp-links-opml.php") {
		t.Errorf("expected evidence to mention wp-links-opml.php, got %q", f.Evidence)
	}
}

func TestNoFindingOnPatchedServer(t *testing.T) {
	srv := patchedServer()
	defer srv.Close()

	_, ok := Test(context.Background(), srv.Client(), srv.URL, nil)
	if ok {
		t.Fatal("expected no finding against a patched server")
	}
}

func TestNoFindingWhenBaselineAlreadyPolluted(t *testing.T) {
	// A pathological server that returns the OPML marker for EVERY
	// request (including the baseline's nonexistent filename) must
	// never be reported -- the differential guard exists exactly for
	// this case.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/wp-json/wp/v2/pages") {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`[{"id":7}]`))
			return
		}
		w.Write([]byte(`<opml version="2.0"></opml>`))
	}))
	defer srv.Close()

	_, ok := Test(context.Background(), srv.Client(), srv.URL, nil)
	if ok {
		t.Fatal("expected no finding when the baseline itself already contains the marker")
	}
}

func TestDiscoverPageIDFallsBackWhenRESTUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/wp-json/wp/v2/pages") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("page_id") == "2" && strings.HasSuffix(r.URL.Query().Get("pagename"), "wp-links-opml") &&
			strings.HasPrefix(r.URL.Query().Get("pagename"), "page-templates/") {
			w.Write([]byte(`<opml version="2.0"></opml>`))
			return
		}
		w.Write([]byte(`ordinary page`))
	}))
	defer srv.Close()

	f, ok := Test(context.Background(), srv.Client(), srv.URL, nil)
	if !ok {
		t.Fatal("expected the page_id=2 fallback to still find the vulnerability when the REST API is unavailable")
	}
	if !strings.Contains(f.URL, "page_id=2") {
		t.Errorf("expected the fallback page_id=2 in the confirming URL, got %q", f.URL)
	}
}
