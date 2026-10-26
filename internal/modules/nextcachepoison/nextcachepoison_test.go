package nextcachepoison

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// vulnerableServer reproduces the real, live-observed shape of
// CVE-2026-94484 this package targets: a root-level catch-all serving
// any unknown path through an ISR-style response cache (x-nextjs-cache
// header, MISS then HIT), where one specific percent-encoding
// technique crashes the handler with a persisted HTTP 500 for that
// exact URL from then on, while every other path keeps working fine.
func vulnerableServer(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	seen := map[string]bool{}
	poisoned := map[string]bool{}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.EscapedPath()
		if r.URL.RawQuery != "" {
			path += "?" + r.URL.RawQuery
		}

		mu.Lock()
		defer mu.Unlock()

		if poisoned[path] {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("Internal Server Error"))
			return
		}

		// This lab's one real trigger: an encoded literal slash
		// smuggled inside a single path segment (the "%2F" technique).
		// Chosen arbitrarily among this package's own encodingVariants
		// so the test doesn't depend on which one bbtool tries first.
		if strings.Contains(path, "%2Ftail") {
			poisoned[path] = true
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("Internal Server Error"))
			return
		}

		w.Header().Set("X-Powered-By", "Next.js")
		if seen[path] {
			w.Header().Set("X-Nextjs-Cache", "HIT")
		} else {
			seen[path] = true
			w.Header().Set("X-Nextjs-Cache", "MISS")
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("<html>__NEXT_DATA__ catchall content for " + path + "</html>"))
	}))
}

// patchedServer reproduces post-fix behavior: still a real Next.js
// app with the same ISR caching signal on unknown paths (so the cheap
// applicability gate still passes), but no percent-encoding technique
// ever crashes the handler -- cache keys are scoped correctly now.
func patchedServer(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	seen := map[string]bool{}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.EscapedPath()
		mu.Lock()
		defer mu.Unlock()

		w.Header().Set("X-Powered-By", "Next.js")
		if seen[path] {
			w.Header().Set("X-Nextjs-Cache", "HIT")
		} else {
			seen[path] = true
			w.Header().Set("X-Nextjs-Cache", "MISS")
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("<html>__NEXT_DATA__ content for " + path + "</html>"))
	}))
}

// notNextJSServer is an ordinary non-Next.js app with a generic
// catch-all (everything 200s) -- used to prove the Next.js
// fingerprint gate actually excludes unrelated targets rather than
// firing on any "unknown path returns 200" server.
func notNextJSServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("<html>generic app, nothing Next.js-specific here</html>"))
	}))
}

func TestCheck_DetectsPersistedPoisoning(t *testing.T) {
	srv := vulnerableServer(t)
	defer srv.Close()

	var logs []string
	findings := Check(context.Background(), srv.URL, func(msg string) { logs = append(logs, msg) })

	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding against the vulnerable lab, got %d (logs: %v)", len(findings), logs)
	}
	f := findings[0]
	if !f.Exploited {
		t.Errorf("expected Exploited=true, got false")
	}
	if f.Severity != SeverityMedium {
		t.Errorf("expected Severity=%q, got %q", SeverityMedium, f.Severity)
	}
	if !strings.Contains(f.Title, "CVE-2026-94484") {
		t.Errorf("expected title to reference CVE-2026-94484, got %q", f.Title)
	}
}

func TestCheck_NoFalsePositiveOnPatchedServer(t *testing.T) {
	srv := patchedServer(t)
	defer srv.Close()

	findings := Check(context.Background(), srv.URL, nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings against the patched lab, got %d: %+v", len(findings), findings)
	}
}

func TestCheck_NoFalsePositiveOnNonNextJSServer(t *testing.T) {
	srv := notNextJSServer(t)
	defer srv.Close()

	findings := Check(context.Background(), srv.URL, nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings against a non-Next.js server even though every path 200s, got %d: %+v", len(findings), findings)
	}
}

// TestCheck_NoFalsePositiveOnTransientErrorThatRecovers proves the
// twice-in-a-row persistence check actually matters: a server that
// 500s exactly once per path (then recovers on retry) must NOT be
// reported, because that's an ordinary transient error, not cache
// poisoning.
func TestCheck_NoFalsePositiveOnTransientErrorThatRecovers(t *testing.T) {
	var mu sync.Mutex
	hitCount := map[string]int{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.EscapedPath()
		mu.Lock()
		hitCount[path]++
		count := hitCount[path]
		mu.Unlock()

		w.Header().Set("X-Powered-By", "Next.js")
		w.Header().Set("X-Nextjs-Cache", "MISS")

		if strings.Contains(path, "%2Ftail") && count == 1 {
			// 500 on the FIRST request only -- recovers on the retry.
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("<html>__NEXT_DATA__ ok (request #" + strconv.Itoa(count) + ")</html>"))
	}))
	defer srv.Close()

	findings := Check(context.Background(), srv.URL, nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for a one-off recovering 500, got %d: %+v", len(findings), findings)
	}
}
