package nextmetaimage

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// vulnerableServer reproduces CVE-2026-94485's shape: "/blog/<slug>"
// pages with dynamicParams=false (only "post-1" and "post-2" are real;
// anything else 404s), but "/blog/<slug>/opengraph-image" renders a
// genuine, unique image for ANY slug at all, including ones the page
// itself refuses to serve.
func vulnerableServer(t *testing.T) *httptest.Server {
	t.Helper()
	realSlugs := map[string]bool{"post-1": true, "post-2": true}

	mux := http.NewServeMux()
	mux.HandleFunc("/blog/", func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/blog/")
		if strings.HasSuffix(path, "/opengraph-image") {
			slug := strings.TrimSuffix(path, "/opengraph-image")
			w.Header().Set("Content-Type", "image/png")
			// A genuinely unique (and, at 100+ bytes, past this
			// package's looksLikeImage length floor) image per slug:
			// the slug itself is embedded, so different slugs always
			// produce different bytes, including ones the page itself
			// would reject.
			fmt.Fprintf(w, "PNGDATA-%s-%s", slug, strings.Repeat("X", 100))
			return
		}
		if !realSlugs[path] {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><meta property="og:image" content="/blog/%s/opengraph-image"></head><body>post %s</body></html>`, path, path)
	})
	return httptest.NewServer(mux)
}

// patchedServer reproduces post-fix behavior: the metadata image route
// also 404s for any slug the page itself doesn't recognize.
func patchedServer(t *testing.T) *httptest.Server {
	t.Helper()
	realSlugs := map[string]bool{"post-1": true, "post-2": true}

	mux := http.NewServeMux()
	mux.HandleFunc("/blog/", func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/blog/")
		if strings.HasSuffix(path, "/opengraph-image") {
			slug := strings.TrimSuffix(path, "/opengraph-image")
			if !realSlugs[slug] {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "image/png")
			fmt.Fprintf(w, "PNGDATA-%s-%s", slug, strings.Repeat("X", 100))
			return
		}
		if !realSlugs[path] {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><meta property="og:image" content="/blog/%s/opengraph-image"></head><body>post %s</body></html>`, path, path)
	})
	return httptest.NewServer(mux)
}

// staticFallbackServer: dynamicParams=true in effect (every slug
// renders, no 404 for unknown slugs) AND the og:image is one shared
// static image regardless of parameter -- neither precondition of the
// advisory holds, so this must never be flagged.
func staticFallbackServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/blog/", func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/blog/")
		if strings.HasSuffix(path, "/opengraph-image") {
			w.Header().Set("Content-Type", "image/png")
			fmt.Fprint(w, "PNGDATA-shared-fallback-image-bytes-"+strings.Repeat("X", 100))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><meta property="og:image" content="/blog/%s/opengraph-image"></head><body>post %s</body></html>`, path, path)
	})
	return httptest.NewServer(mux)
}

func TestTest_DetectsBypass(t *testing.T) {
	srv := vulnerableServer(t)
	defer srv.Close()

	pageURL := srv.URL + "/blog/post-1"
	otherPages := []string{srv.URL + "/blog/post-2"}

	var logs []string
	findings := Test(context.Background(), srv.Client(), pageURL, otherPages, func(msg string) { logs = append(logs, msg) })

	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding against the vulnerable lab, got %d (logs: %v)", len(findings), logs)
	}
	f := findings[0]
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
	if f.Severity != SeverityMedium {
		t.Errorf("expected Severity=%q, got %q", SeverityMedium, f.Severity)
	}
	if !strings.Contains(f.Title, "CVE-2026-94485") {
		t.Errorf("expected title to reference CVE-2026-94485, got %q", f.Title)
	}
}

func TestTest_NoFalsePositiveOnPatchedServer(t *testing.T) {
	srv := patchedServer(t)
	defer srv.Close()

	pageURL := srv.URL + "/blog/post-1"
	otherPages := []string{srv.URL + "/blog/post-2"}

	findings := Test(context.Background(), srv.Client(), pageURL, otherPages, nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings against the patched lab, got %d: %+v", len(findings), findings)
	}
}

func TestTest_NoFalsePositiveOnStaticFallback(t *testing.T) {
	srv := staticFallbackServer(t)
	defer srv.Close()

	pageURL := srv.URL + "/blog/post-1"
	otherPages := []string{srv.URL + "/blog/post-2"}

	findings := Test(context.Background(), srv.Client(), pageURL, otherPages, nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings when every page shares one static fallback image, got %d: %+v", len(findings), findings)
	}
}

func TestTest_NoSiblingNoFinding(t *testing.T) {
	srv := vulnerableServer(t)
	defer srv.Close()

	// No sibling page under the same route template at all.
	findings := Test(context.Background(), srv.Client(), srv.URL+"/blog/post-1", nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings with no sibling page to compare against, got %d", len(findings))
	}
}

func TestTest_RootLevelPageSkipped(t *testing.T) {
	srv := vulnerableServer(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/", []string{srv.URL + "/blog/post-1"}, nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for a root-level page with no segment to swap, got %d", len(findings))
	}
}
