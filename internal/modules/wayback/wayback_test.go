package wayback

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func withTestCDX(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	orig := cdxURL
	cdxURL = srv.URL
	t.Cleanup(func() { cdxURL = orig })
}

// TestFetchURLs_ParsesRealShapeAndFiltersStaticAssets locks in the CDX
// API's own response shape (a header row, then one row per capture)
// and the static-asset filter -- an archived .png/.css is never worth
// adding to the vulnerability-testing target list.
func TestFetchURLs_ParsesRealShapeAndFiltersStaticAssets(t *testing.T) {
	withTestCDX(t, func(w http.ResponseWriter, r *http.Request) {
		// Also locks in the exact query shape FetchURLs sends -- found
		// live that matchType=domain combined with a "/*" wildcard
		// suffix on url (a mistake an earlier version of this code
		// made) silently returns zero results, so this is worth
		// asserting directly, not just trusting the handler ignores it.
		if r.URL.Query().Get("matchType") != "domain" {
			t.Errorf("expected matchType=domain, got %q", r.URL.Query().Get("matchType"))
		}
		if got := r.URL.Query().Get("url"); got != "example.com" {
			t.Errorf("expected a bare domain (no /* wildcard) for matchType=domain, got %q", got)
		}
		w.Write([]byte(`[["original"],
["http://example.com/"],
["http://example.com/old-admin-panel?token=abc123"],
["http://example.com/assets/logo.png"],
["http://example.com/style.css"],
["http://example.com/forgotten-api/v1/users"]]`))
	})

	var seenViaCallback []string
	urls := FetchURLs(context.Background(), "example.com", func(u string) { seenViaCallback = append(seenViaCallback, u) })

	want := []string{
		"http://example.com/",
		"http://example.com/old-admin-panel?token=abc123",
		"http://example.com/forgotten-api/v1/users",
	}
	if len(urls) != len(want) {
		t.Fatalf("expected %d URLs (static assets filtered out), got %d: %v", len(want), len(urls), urls)
	}
	for i, w := range want {
		if urls[i] != w {
			t.Errorf("urls[%d] = %q, want %q", i, urls[i], w)
		}
	}
	if len(seenViaCallback) != len(want) {
		t.Errorf("expected onURL called once per surfaced URL (%d times), got %d", len(want), len(seenViaCallback))
	}
}

// TestFetchURLs_EmptyIndexReturnsNilNotError proves a domain with
// nothing ever archived (just the header row, or a bare "[]") is
// treated as "nothing found", not a failure.
func TestFetchURLs_EmptyIndexReturnsNilNotError(t *testing.T) {
	withTestCDX(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[["original"]]`))
	})
	if urls := FetchURLs(context.Background(), "never-archived.example", nil); urls != nil {
		t.Errorf("expected nil for an empty index, got %v", urls)
	}
}

// TestFetchURLs_NonOKStatusFailsQuiet proves a non-200 response (rate-
// limited, service down, ...) is swallowed as "nothing found" rather
// than propagating an error -- this is best-effort recon, never
// something a scan should fail over.
func TestFetchURLs_NonOKStatusFailsQuiet(t *testing.T) {
	withTestCDX(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})
	if urls := FetchURLs(context.Background(), "example.com", nil); urls != nil {
		t.Errorf("expected nil on a non-200 response, got %v", urls)
	}
}

// TestFetchURLs_MalformedJSONFailsQuiet is FetchURLs' malformed-
// response counterpart to the non-200 case above.
func TestFetchURLs_MalformedJSONFailsQuiet(t *testing.T) {
	withTestCDX(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`not json at all`))
	})
	if urls := FetchURLs(context.Background(), "example.com", nil); urls != nil {
		t.Errorf("expected nil on malformed JSON, got %v", urls)
	}
}

// TestFetchURLs_DeduplicatesAcrossRows proves a duplicate URL
// appearing in more than one CDX row (a real occurrence even with
// collapse=urlkey, e.g. differing only by capture timestamp for
// otherwise-identical URLs the API didn't itself collapse) is only
// ever surfaced once.
func TestFetchURLs_DeduplicatesAcrossRows(t *testing.T) {
	withTestCDX(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[["original"],
["http://example.com/page"],
["http://example.com/page"]]`))
	})
	urls := FetchURLs(context.Background(), "example.com", nil)
	if len(urls) != 1 {
		t.Errorf("expected exactly 1 deduplicated URL, got %d: %v", len(urls), urls)
	}
}

func TestIsStaticAsset(t *testing.T) {
	cases := map[string]bool{
		"http://example.com/logo.png":       true,
		"http://example.com/style.css":      true,
		"http://example.com/font.woff2":     true,
		"http://example.com/video.mp4":      true,
		"http://example.com/admin":          false,
		"http://example.com/api/users?id=1": false,
		"http://example.com/report.pdf":     false, // not a "static asset" in the excluded sense -- could carry real content worth noting, and isn't in the denylist
	}
	for url, want := range cases {
		if got := isStaticAsset(url); got != want {
			t.Errorf("isStaticAsset(%q) = %v, want %v", url, got, want)
		}
	}
}
