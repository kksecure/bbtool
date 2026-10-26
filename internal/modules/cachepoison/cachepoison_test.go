package cachepoison

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// vulnerableCacheServer simulates a real, disclosed cache-poisoning
// shape: the origin reflects X-Forwarded-Host into a canonical <link>
// tag, and an in-memory "cache" keyed ONLY by URL path (ignoring
// headers entirely) stores whatever response it saw for that path and
// replays it to every subsequent request -- exactly the PayPal-style
// bug this package targets.
func vulnerableCacheServer(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	cache := map[string]string{}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if cached, ok := cache[r.URL.Path]; ok {
			w.Write([]byte(cached))
			return
		}
		host := r.Header.Get("X-Forwarded-Host")
		if host == "" {
			host = "example.com"
		}
		body := `<html><head><link rel="canonical" href="https://` + host + r.URL.Path + `"></head></html>`
		cache[r.URL.Path] = body
		w.Write([]byte(body))
	}))
}

// safeVaryingCacheServer reflects the same header, but its cache key
// correctly includes the header value too -- a genuinely safe design
// (varies by the input it uses), so a clean second request must NEVER
// see the poisoned value.
func safeVaryingCacheServer(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	cache := map[string]string{}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		host := r.Header.Get("X-Forwarded-Host")
		key := r.URL.Path + "|" + host
		if cached, ok := cache[key]; ok {
			w.Write([]byte(cached))
			return
		}
		if host == "" {
			host = "example.com"
		}
		body := `<html><head><link rel="canonical" href="https://` + host + r.URL.Path + `"></head></html>`
		cache[key] = body
		w.Write([]byte(body))
	}))
}

// reflectedButNotCachedServer reflects the header on every request
// (no caching at all -- always computed fresh) -- the header clearly
// has SOME effect, but nothing is ever cached/replayed to a different
// request, so this must never be reported as confirmed poisoning
// (Exploited:true) even though step 2 (reflection) succeeds.
func reflectedButNotCachedServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Header.Get("X-Forwarded-Host")
		if host == "" {
			host = "example.com"
		}
		w.Write([]byte(`<html><head><link rel="canonical" href="https://` + host + r.URL.Path + `"></head></html>`))
	}))
}

func TestTest_ConfirmsRealCachePoisoning(t *testing.T) {
	srv := vulnerableCacheServer(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/", nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding for a genuinely vulnerable path-only cache, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Errorf("expected Exploited=true, got %+v", f)
	}
	if f.Severity != SeverityCritical {
		t.Errorf("expected Critical severity, got %q", f.Severity)
	}
	if !strings.Contains(f.Title, "X-Forwarded-Host") {
		t.Errorf("expected the title to name the winning header, got %q", f.Title)
	}
}

func TestTest_NoFindingWhenCacheVariesByHeader(t *testing.T) {
	srv := safeVaryingCacheServer(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the cache correctly varies by the same header it uses, got %+v", findings)
	}
}

// TestTest_NoFindingWhenReflectedButNeverCached is the critical
// false-positive case: the header IS reflected in the poisoned
// request's own response, but nothing ever caches/replays it to a
// separate request -- must not be reported at all, since a bare
// single-request reflection proves nothing was actually poisoned.
func TestTest_NoFindingWhenReflectedButNeverCached(t *testing.T) {
	srv := reflectedButNotCachedServer(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the header is reflected but never cached for a separate request, got %+v", findings)
	}
}

func TestTest_NoFindingAgainstOrdinaryServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>plain page, ignores all headers</body></html>"))
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against an ordinary server that ignores the tested headers, got %+v", findings)
	}
}
