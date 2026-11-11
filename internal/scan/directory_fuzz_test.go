package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// TestSessionCookieFingerprint locks in the two properties bolacheck's
// same-session dedupe relies on: the fingerprint is order-independent (so
// the same jar in any cookie order collides), and an empty/identity-less
// jar fingerprints to "" (which callers must NOT treat as a match with
// another empty one -- two unknown identities are not "the same user").
func TestSessionCookieFingerprint(t *testing.T) {
	a := []*http.Cookie{{Name: "sid", Value: "abc"}, {Name: "csrf", Value: "z1"}}
	b := []*http.Cookie{{Name: "csrf", Value: "z1"}, {Name: "sid", Value: "abc"}} // same jar, reordered
	if fa, fb := sessionCookieFingerprint(a), sessionCookieFingerprint(b); fa != fb {
		t.Errorf("same cookies in different order must fingerprint equal: %q vs %q", fa, fb)
	}
	c := []*http.Cookie{{Name: "sid", Value: "DIFFERENT"}, {Name: "csrf", Value: "z1"}}
	if sessionCookieFingerprint(a) == sessionCookieFingerprint(c) {
		t.Error("a different session-cookie value must change the fingerprint")
	}
	if got := sessionCookieFingerprint(nil); got != "" {
		t.Errorf("no cookies must fingerprint to empty, got %q", got)
	}
	if got := sessionCookieFingerprint([]*http.Cookie{{Name: "", Value: "x"}}); got != "" {
		t.Errorf("only nameless cookies must fingerprint to empty, got %q", got)
	}
}

// TestCandidateFuzzDirectories locks in the exact gap the user found
// manually: shop.tmtfinance.com/usa/.htaccess and .../admin/error_log
// were both missed because CheckSensitivePaths/fuzz.Fuzz only ever
// tested the domain root -- this proves both real shapes now surface
// as directories worth a full sensitive-path/fuzz pass.
func TestCandidateFuzzDirectories(t *testing.T) {
	pages := []string{
		"https://shop.tmtfinance.com/usa/products",   // extension-less -> itself, AND its containing dir /usa
		"https://shop.tmtfinance.com/admin",          // -> /admin (extension-less page itself)
		"https://shop.tmtfinance.com/",               // root -- never worth a separate pass
		"https://shop.tmtfinance.com/about.html",     // has an extension -> only its containing dir (root, excluded)
		"https://shop.tmtfinance.com/usa/checkout",   // extension-less -> itself, AND /usa again (must not duplicate)
		"https://shop.tmtfinance.com/blog/2024/post", // extension-less -> itself, AND its containing dir /blog/2024
	}

	got := candidateFuzzDirectories(pages)
	want := []string{
		"/admin",
		"/blog/2024",
		"/blog/2024/post",
		"/usa",
		"/usa/checkout",
		"/usa/products",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("candidateFuzzDirectories(%v) = %v, want %v", pages, got, want)
	}
}

// TestCandidateFuzzDirectories_NoCap proves candidateFuzzDirectories
// itself no longer caps its output -- the user explicitly rejected the
// old 40-directory cap ("recursion per jitne bhi path mile un sab per
// sab kuch fuzz hona chahiye": no caps, everything found gets fuzzed).
// Total volume is now bounded only by the caller's worklist
// (maxDiscoveredDirectories in scan.go), not by this function.
func TestCandidateFuzzDirectories_NoCap(t *testing.T) {
	const n = 90
	var pages []string
	for i := 0; i < n; i++ {
		pages = append(pages, "https://example.com/dir"+string(rune('a'+i%26))+string(rune('0'+i/26))+"/page")
	}
	got := candidateFuzzDirectories(pages)
	// Each page is extension-less, so it contributes both its own path
	// ("/dirXX/page") AND its containing directory ("/dirXX") -- 2*n
	// distinct entries, well past the old 40-directory cap, proving
	// nothing was silently dropped.
	want := 2 * n
	if len(got) != want {
		t.Errorf("expected all %d distinct directories returned uncapped, got %d", want, len(got))
	}
}

// TestCandidateFuzzDirectories_EmptyForRootOnlyPages proves a host
// whose only known pages are the bare root produces no extra
// directories -- nothing new to fuzz into, so no wasted requests.
func TestCandidateFuzzDirectories_EmptyForRootOnlyPages(t *testing.T) {
	pages := []string{"https://example.com/", "https://example.com"}
	if got := candidateFuzzDirectories(pages); len(got) != 0 {
		t.Errorf("expected no directories for root-only pages, got %v", got)
	}
}

// TestIsAPITreePath locks in the exact real-world case that made
// enqueueDir need this check in the first place: gdc-tech.com's Spring
// Boot Actuator health endpoint pulled 67,000+ fuzz requests into its
// own directory before this existed, because it's extension-less
// (candidateFuzzDirectories treats that as "worth a directory pass")
// but is really a small, fixed, self-describing API tree no generic
// wordlist has a real chance against.
func TestIsAPITreePath(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"https://nextcloud.gdc-tech.com/index.php/.well-known/actuator", true},
		{"https://nextcloud.gdc-tech.com/index.php/.well-known/actuator/health", true},
		{"https://example.com/.well-known/security.txt", true},
		{"https://example.com/graphql", true},
		{"https://example.com/api/GraphQL", true}, // case-insensitive
		{"https://example.com/wp-json/wp/v2/users", true},
		{"https://example.com/usa/products", false},
		{"https://example.com/admin", false},
		{"https://example.com/", false},
	}
	for _, c := range cases {
		if got := isAPITreePath(c.path); got != c.want {
			t.Errorf("isAPITreePath(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

func TestIsFrameworkStaticPath(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"https://arkenone.arken.legal/_next/", true},
		{"https://arkenone.arken.legal/_next/static/chunks/x.js", true},
		{"https://arkenone.arken.legal/_NEXT/CVS/Entries", true}, // case-insensitive
		{"https://example.com/_nuxt/", true},
		{"https://example.com/_astro/", true},
		{"https://example.com/cdn-cgi/l/email-protection", true},
		{"https://example.com/nextcloud/", false}, // substring must not match a different real dir
		{"https://example.com/assets/app", false},
		{"https://example.com/admin", false},
		{"https://example.com/", false},
	}
	for _, c := range cases {
		if got := isFrameworkStaticPath(c.path); got != c.want {
			t.Errorf("isFrameworkStaticPath(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

// TestLooksLikeAlreadyAFile_ContentNegotiatedCSS locks in the exact
// real-world case found live (2026-09-24, 37.27.30.183):
// "/css/style" has no extension in its URL (candidateFuzzDirectories'
// own path.Ext check has no way to tell it apart from a real
// directory), but is Apache content negotiation (mod_negotiation)
// serving the real file style.css -- confirmed directly against the
// live target (curl showed Content-Location: style.css,
// Content-Type: text/css). Must be recognized as a file, not queued
// for a wasted recursive fuzz pass.
func TestLooksLikeAlreadyAFile_ContentNegotiatedCSS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Location", "style.css")
		w.Header().Set("Content-Type", "text/css")
		w.Write([]byte("body { color: red; }"))
	}))
	defer srv.Close()

	if !looksLikeAlreadyAFile(context.Background(), srv.Client(), srv.URL+"/css/style") {
		t.Error("expected a Content-Location-bearing response to be recognized as a real file")
	}
}

// TestLooksLikeAlreadyAFile_NonHTMLContentTypeWithoutContentLocation
// covers the weaker, second signal alone (no Content-Location header,
// but a declared Content-Type that only a static file -- never a
// directory's own index/autoindex response -- would ever have).
func TestLooksLikeAlreadyAFile_NonHTMLContentTypeWithoutContentLocation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Write([]byte("console.log('hi')"))
	}))
	defer srv.Close()

	if !looksLikeAlreadyAFile(context.Background(), srv.Client(), srv.URL+"/js/app") {
		t.Error("expected a non-HTML Content-Type to be recognized as a real file")
	}
}

// TestLooksLikeAlreadyAFile_RealDirectoryNotMisclassified is the
// negative control: a genuine directory (its own index page, or a
// permission-denied error page) is virtually always served as
// text/html with no Content-Location -- must NOT be skipped.
func TestLooksLikeAlreadyAFile_RealDirectoryNotMisclassified(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html><body>Index of /admin</body></html>"))
	}))
	defer srv.Close()

	if looksLikeAlreadyAFile(context.Background(), srv.Client(), srv.URL+"/admin") {
		t.Error("a real directory's own text/html response must never be misclassified as a file")
	}
}

// TestLooksLikeAlreadyAFile_RequestErrorNeverBlocksFuzzing is the
// fail-safe control: a request that can't even be built/sent must
// never SKIP fuzzing -- best-effort only ever confidently confirms a
// file, never silently drops a real directory on an error.
func TestLooksLikeAlreadyAFile_RequestErrorNeverBlocksFuzzing(t *testing.T) {
	if looksLikeAlreadyAFile(context.Background(), http.DefaultClient, "http://127.0.0.1:1/unreachable") {
		t.Error("a request error must never be treated as confirmation this is a file")
	}
}
