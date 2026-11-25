package jsendpoints

import (
	"net/url"
	"sort"
	"strings"
	"testing"
)

func TestExtractNextRoutes(t *testing.T) {
	base, _ := url.Parse("https://app.example.com/")
	// A realistic (trimmed) _buildManifest.js: a route->chunk map plus a
	// sortedPages array, including internal, dynamic and api routes that
	// must be filtered out.
	manifest := `self.__BUILD_MANIFEST = {
		"/": ["static/chunks/pages/index-a.js"],
		"/home": ["static/chunks/pages/home-b.js"],
		"/clients": ["static/chunks/pages/clients-c.js"],
		"/clients/[id]": ["static/chunks/pages/clients/[id]-d.js"],
		"/analytics": ["static/chunks/pages/analytics-e.js"],
		"/api/health": ["static/chunks/pages/api/health.js"],
		"/_error": ["static/chunks/pages/_error.js"],
		sortedPages: ["/","/home","/clients","/clients/[id]","/analytics","/settings","/_app","/_error","/404"]
	};
	self.__BUILD_MANIFEST_CB && self.__BUILD_MANIFEST_CB();`

	got := ExtractNextRoutes(manifest, base)
	gotSet := map[string]bool{}
	for _, u := range got {
		gotSet[u] = true
	}

	mustHave := []string{
		"https://app.example.com/",
		"https://app.example.com/home",
		"https://app.example.com/clients",
		"https://app.example.com/analytics",
		"https://app.example.com/settings",
	}
	for _, w := range mustHave {
		if !gotSet[w] {
			sort.Strings(got)
			t.Errorf("missing expected route %q; got: %v", w, got)
		}
	}
	mustNotHave := []string{
		"https://app.example.com/clients/[id]", // dynamic
		"https://app.example.com/api/health",   // api
		"https://app.example.com/_error",       // internal
		"https://app.example.com/_app",         // internal
		"https://app.example.com/404",          // internal
	}
	for _, w := range mustNotHave {
		if gotSet[w] {
			t.Errorf("route %q should have been filtered out; got: %v", w, got)
		}
	}
}

func TestExtractNextRoutes_IgnoresNonManifest(t *testing.T) {
	base, _ := url.Parse("https://app.example.com/")
	if got := ExtractNextRoutes(`console.log("just an ordinary bundle"); fetch("/api/x");`, base); len(got) != 0 {
		t.Errorf("expected no routes from a non-manifest script, got: %v", got)
	}
	if got := ExtractNextRoutes(strings.Repeat("x", 100), nil); got != nil {
		t.Errorf("nil base must return nil, got: %v", got)
	}
}
