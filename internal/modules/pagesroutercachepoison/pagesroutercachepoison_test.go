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

// substitutionServer models CVE-2026-94543's cross-route content
// substitution at the page level. Routes /pageA, /pageB, /pageC each serve
// their own distinctive, stable Next.js page. A response cache keyed by the
// REQUESTED path is populated on first clean request. When honorHeader is
// true, a request carrying a routing header (e.g. X-Matched-Path: /pageB)
// renders the MATCHED route's content but caches it under the REQUESTED
// path's key -- a later clean request to that path then serves the other
// route's content. When honorHeader is false (patched), the header is
// ignored.
func substitutionServer(t *testing.T, honorHeader bool) *httptest.Server {
	t.Helper()
	contents := map[string]string{
		"/pageA": `<html><body><section data-marker="bbtool-page-a-distinctive-content-0001">alpha</section><script id="__NEXT_DATA__" type="application/json">{"buildId":"x"}</script></body></html>`,
		"/pageB": `<html><body><section data-marker="bbtool-page-b-distinctive-content-0002">bravo</section><script id="__NEXT_DATA__" type="application/json">{"buildId":"x"}</script></body></html>`,
		"/pageC": `<html><body><section data-marker="bbtool-page-c-distinctive-content-0003">charlie</section><script id="__NEXT_DATA__" type="application/json">{"buildId":"x"}</script></body></html>`,
	}
	var mu sync.Mutex
	cache := map[string]string{}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		own, known := contents[path]
		if !known {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")

		mu.Lock()
		defer mu.Unlock()

		if honorHeader {
			matched := ""
			for _, h := range []string{"X-Matched-Path", "X-Invoke-Path", "X-Now-Route-Matches", "X-Nextjs-Matched-Path"} {
				if v := r.Header.Get(h); v != "" {
					matched = v
					break
				}
			}
			if mb, ok := contents[matched]; ok {
				cache[path] = mb
				w.WriteHeader(http.StatusOK)
				w.Write([]byte(mb))
				return
			}
		}

		if cached, ok := cache[path]; ok {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(cached))
			return
		}
		cache[path] = own
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(own))
	}))
}

func TestCheck_AggressiveDetectsCrossRouteSubstitution(t *testing.T) {
	srv := substitutionServer(t, true)
	defer srv.Close()

	var logs []string
	findings := Check(context.Background(), srv.URL+"/pageA", true,
		[]string{srv.URL + "/pageB", srv.URL + "/pageC"},
		func(msg string) { logs = append(logs, msg) })

	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 cross-route-substitution finding, got %d (logs: %v)", len(findings), logs)
	}
	f := findings[0]
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
	if !strings.Contains(f.Title, "Cross-Route Content Substitution") {
		t.Errorf("expected cross-route-substitution title, got %q", f.Title)
	}
	if !strings.Contains(f.Title, "CVE-2026-94543") {
		t.Errorf("expected title to reference CVE-2026-94543, got %q", f.Title)
	}
}

func TestCheck_AggressiveNoFalsePositiveWhenHeaderIgnored(t *testing.T) {
	srv := substitutionServer(t, false)
	defer srv.Close()

	findings := Check(context.Background(), srv.URL+"/pageA", true,
		[]string{srv.URL + "/pageB", srv.URL + "/pageC"}, nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings when the routing header is ignored, got %d: %+v", len(findings), findings)
	}
}

func TestCheck_AggressiveOffIsNoOp(t *testing.T) {
	srv := substitutionServer(t, true) // vulnerable, but aggressive disabled
	defer srv.Close()

	findings := Check(context.Background(), srv.URL+"/pageA", false,
		[]string{srv.URL + "/pageB", srv.URL + "/pageC"}, nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings with aggressive disabled, got %d: %+v", len(findings), findings)
	}
}

func TestCheck_DetectsPersistedPoisoning(t *testing.T) {
	srv := vulnerableServer(t)
	defer srv.Close()

	var logs []string
	findings := Check(context.Background(), srv.URL+"/blog/post-1", false, nil, func(msg string) { logs = append(logs, msg) })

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

	findings := Check(context.Background(), srv.URL+"/blog/post-1", false, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings against the patched lab, got %d: %+v", len(findings), findings)
	}
}

func TestCheck_NoFalsePositiveOnAppRouter(t *testing.T) {
	srv := appRouterServer(t)
	defer srv.Close()

	findings := Check(context.Background(), srv.URL+"/blog/post-1", false, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings against an App Router page with no buildId, got %d: %+v", len(findings), findings)
	}
}

func TestCheck_SkipsRootLevelPage(t *testing.T) {
	srv := vulnerableServer(t)
	defer srv.Close()

	// "/post-1" has no directory prefix -- that precondition belongs to
	// internal/modules/nextcachepoison, not this package.
	findings := Check(context.Background(), srv.URL+"/post-1", false, nil, nil)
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

	findings := Check(context.Background(), srv.URL+"/blog/post-1", false, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for a one-off recovering 500, got %d: %+v", len(findings), findings)
	}
}
