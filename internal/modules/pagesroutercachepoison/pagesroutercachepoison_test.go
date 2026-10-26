package pagesroutercachepoison

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// vulnerableServer reproduces the shape CVE-2026-94543 targets: a
// Pages Router app whose "/blog/[slug]" route serves any slug through
// ISR (buildId + valid pageProps JSON for unknown slugs), where one
// specific percent-encoding technique against the /_next/data endpoint
// crashes the handler with a persisted HTTP 500 for that exact URL
// from then on, while every other slug keeps working fine.
func vulnerableServer(t *testing.T) *httptest.Server {
	t.Helper()
	const buildID = "test-build-id-123"
	var mu sync.Mutex
	poisoned := map[string]bool{}

	mux := http.NewServeMux()
	mux.HandleFunc("/blog/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><script id="__NEXT_DATA__" type="application/json">{"props":{},"page":"/blog/[slug]","buildId":%q}</script></html>`, buildID)
	})
	mux.HandleFunc("/_next/data/"+buildID+"/blog/", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.EscapedPath()

		mu.Lock()
		defer mu.Unlock()

		if poisoned[path] {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if strings.Contains(path, "%2Ftail") {
			poisoned[path] = true
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"pageProps":{"slug":"` + path + `"},"page":"/blog/[slug]"}`))
	})
	return httptest.NewServer(mux)
}

// patchedServer reproduces post-fix behavior: same ISR/buildId signal,
// but no percent-encoding technique ever crashes the data endpoint.
func patchedServer(t *testing.T) *httptest.Server {
	t.Helper()
	const buildID = "test-build-id-456"
	mux := http.NewServeMux()
	mux.HandleFunc("/blog/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><script id="__NEXT_DATA__" type="application/json">{"props":{},"page":"/blog/[slug]","buildId":%q}</script></html>`, buildID)
	})
	mux.HandleFunc("/_next/data/"+buildID+"/blog/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"pageProps":{"slug":"ok"},"page":"/blog/[slug]"}`))
	})
	return httptest.NewServer(mux)
}

// appRouterServer has no __NEXT_DATA__/buildId at all -- a real App
// Router page (React Server Components, no Pages Router data blob).
func appRouterServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body>app router page, no next_data blob here</body></html>`))
	}))
}

func TestCheck_DetectsPersistedPoisoning(t *testing.T) {
	srv := vulnerableServer(t)
	defer srv.Close()

	var logs []string
	findings := Check(context.Background(), srv.URL+"/blog/post-1", func(msg string) { logs = append(logs, msg) })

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
	if !strings.Contains(f.Title, "CVE-2026-94543") {
		t.Errorf("expected title to reference CVE-2026-94543, got %q", f.Title)
	}
}

func TestCheck_NoFalsePositiveOnPatchedServer(t *testing.T) {
	srv := patchedServer(t)
	defer srv.Close()

	findings := Check(context.Background(), srv.URL+"/blog/post-1", nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings against the patched lab, got %d: %+v", len(findings), findings)
	}
}

func TestCheck_NoFalsePositiveOnAppRouter(t *testing.T) {
	srv := appRouterServer(t)
	defer srv.Close()

	findings := Check(context.Background(), srv.URL+"/blog/post-1", nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings against an App Router page with no buildId, got %d: %+v", len(findings), findings)
	}
}

func TestCheck_SkipsRootLevelPage(t *testing.T) {
	srv := vulnerableServer(t)
	defer srv.Close()

	// "/post-1" has no directory prefix -- that precondition belongs to
	// internal/modules/nextcachepoison, not this package.
	findings := Check(context.Background(), srv.URL+"/post-1", nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for a root-level page path, got %d", len(findings))
	}
}

func TestCheck_NoFalsePositiveOnTransientErrorThatRecovers(t *testing.T) {
	const buildID = "test-build-id-789"
	var mu sync.Mutex
	hitCount := map[string]int{}

	mux := http.NewServeMux()
	mux.HandleFunc("/blog/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><script id="__NEXT_DATA__" type="application/json">{"buildId":%q}</script></html>`, buildID)
	})
	mux.HandleFunc("/_next/data/"+buildID+"/blog/", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.EscapedPath()
		mu.Lock()
		hitCount[path]++
		count := hitCount[path]
		mu.Unlock()

		if strings.Contains(path, "%2Ftail") && count == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"pageProps":{}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := Check(context.Background(), srv.URL+"/blog/post-1", nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for a one-off recovering 500, got %d: %+v", len(findings), findings)
	}
}
