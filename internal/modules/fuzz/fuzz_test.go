package fuzz

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// withSmallWordlist temporarily swaps the real, SecLists-scale wordlist
// (~4,700 entries -- see the package doc comment) for a tiny, fixed one
// for the duration of a test, restored via t.Cleanup. None of these
// tests care about wordlist SIZE or its real production content, only
// about Fuzz's own logic (extension selection, soft-404 filtering,
// extension-specific baseline filtering) -- running the full real list
// against a local httptest server would still work, just at ~100ms per
// request per fuzzConcurrency-sized batch, which is pointlessly slow
// for what these tests are actually checking.
func withSmallWordlist(t *testing.T, words ...string) {
	t.Helper()
	original := wordlist
	wordlist = words
	t.Cleanup(func() { wordlist = original })
}

func TestExtensionsFor(t *testing.T) {
	cases := []struct {
		tech []string
		want []string
	}{
		{[]string{"PHP"}, []string{".php"}},
		{[]string{"nginx", "PHP"}, []string{".php"}}, // nginx contributes nothing, PHP does
		{[]string{"nginx", "Cloudflare"}, nil},       // no language/framework signal at all
		{[]string{"Java (Servlet container)", "Apache Tomcat"}, []string{".jsp", ".do"}},
	}
	for _, c := range cases {
		got := ExtensionsFor(c.tech)
		if len(got) != len(c.want) {
			t.Errorf("ExtensionsFor(%v) = %v, want %v", c.tech, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("ExtensionsFor(%v) = %v, want %v", c.tech, got, c.want)
				break
			}
		}
	}
}

// TestFuzz_PHPTechOnlyTriesPHPExtension locks in the whole point of this
// package: a PHP-fingerprinted host should have "admin.php" probed, but
// never "admin.aspx" or "admin.jsp".
func TestFuzz_PHPTechOnlyTriesPHPExtension(t *testing.T) {
	withSmallWordlist(t, "admin", "config", "backup")
	var requestedPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedPaths = append(requestedPaths, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("not found, generic 404 page filler content for baseline comparison"))
	}))
	defer srv.Close()

	Fuzz(context.Background(), srv.Client(), srv.URL, []string{"PHP"}, nil, nil, nil)

	var sawPHP, sawAspx, sawJsp bool
	for _, p := range requestedPaths {
		if strings.HasSuffix(p, ".php") {
			sawPHP = true
		}
		if strings.HasSuffix(p, ".aspx") {
			sawAspx = true
		}
		if strings.HasSuffix(p, ".jsp") {
			sawJsp = true
		}
	}
	if !sawPHP {
		t.Error("expected at least one .php candidate to be requested for a PHP-fingerprinted host")
	}
	if sawAspx || sawJsp {
		t.Error("expected no .aspx/.jsp candidates for a PHP-only fingerprinted host")
	}
}

// TestFuzz_FindsGenuineHitFiltersSoft404 ensures a real hit is reported
// but a soft-404 (everything else) doesn't drown it in false positives.
func TestFuzz_FindsGenuineHitFiltersSoft404(t *testing.T) {
	withSmallWordlist(t, "admin", "config", "backup", "login", "test")
	mux := http.NewServeMux()
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("Admin Login Panel -- please sign in to continue"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("generic 404 page filler content long enough for baseline comparison purposes"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	results := Fuzz(context.Background(), srv.Client(), srv.URL, nil, nil, nil, nil)

	var sawAdmin bool
	for _, f := range results {
		if strings.HasSuffix(f.URL, "/admin") {
			sawAdmin = true
		}
	}
	if !sawAdmin {
		t.Errorf("expected to find /admin, got %d findings: %+v", len(results), results)
	}
	if len(results) > 3 {
		t.Errorf("expected only a handful of genuine hits, got %d -- soft-404 filtering may not be working: %+v", len(results), results)
	}
}

// TestFuzz_FiltersExtensionSpecificSoftPage locks in the extension-aware
// baseline fix (same real false positive already fixed in webenum's
// CheckSensitivePaths/CheckCertificateFiles): a target serving a
// COMPLETELY DIFFERENT, per-path-varying generic "not found" page for
// every .php-suffixed candidate than for an extensionless one would,
// without this fix, misreport every single .php candidate as a genuine
// hit -- fuzz.go tries far more extension-suffixed candidates than
// either webenum check (every wordlist word x every tech extension).
func TestFuzz_FiltersExtensionSpecificSoftPage(t *testing.T) {
	withSmallWordlist(t, "admin", "config", "backup")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".php") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("static-asset-not-found-filler ", 800) + "requested: " + r.URL.Path))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>spa shell app content here</body></html>"))
	}))
	defer srv.Close()

	results := Fuzz(context.Background(), srv.Client(), srv.URL, []string{"PHP"}, nil, nil, nil)
	for _, f := range results {
		if strings.HasSuffix(f.URL, ".php") {
			t.Errorf("expected the extension-specific soft-404 page to be filtered, got a .php finding: %+v", f)
		}
	}
}

// TestFuzz_SuppressesUnrelatedLoginRedirect reproduces a real, live
// false-positive burst (2026-09-22, auth.mygreenlab.org -- a
// FusionAuth-hosted OAuth2/OIDC portal): every unrelated dotfile-shaped
// candidate under /admin/ got silently redirected (302 -> /admin/login
// -> an OAuth2 /oauth2/authorize hop) to the exact same login form,
// while a genuinely nonexistent path got a clean 404 with no redirect
// at all -- two different final status codes, so the plain baseline
// comparison never even engaged, and every candidate was reported as
// its own distinct "reachable path" finding.
func TestFuzz_SuppressesUnrelatedLoginRedirect(t *testing.T) {
	withSmallWordlist(t, ".env", ".git", ".bashrc", ".gitconfig")
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/.env", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/oauth2/authorize?state=abc123", http.StatusFound)
	})
	mux.HandleFunc("/admin/.git", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/oauth2/authorize?state=def456", http.StatusFound)
	})
	mux.HandleFunc("/admin/.bashrc", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/oauth2/authorize?state=ghi789", http.StatusFound)
	})
	mux.HandleFunc("/admin/.gitconfig", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/oauth2/authorize?state=jkl012", http.StatusFound)
	})
	mux.HandleFunc("/oauth2/authorize", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><form><input type="text" name="u"><input type="password" name="p"></form></body></html>`))
	})
	mux.HandleFunc("/admin/", func(w http.ResponseWriter, r *http.Request) {
		// A genuinely nonexistent path (the baseline probe, and any real
		// random candidate) gets a clean 404, no redirect -- exactly the
		// asymmetry that defeats a plain baseline-status comparison.
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("not found"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	results := Fuzz(context.Background(), srv.Client(), srv.URL+"/admin", nil, nil, nil, nil)
	if len(results) != 0 {
		t.Errorf("expected zero findings -- every candidate was silently redirected to the same unrelated login wall, got: %+v", results)
	}
}

// TestFuzz_SuppressesWildcardCatchAllHost locks in the live fix
// (2026-09-18, gdc-tech.com's calcium/curry subdomains): a backend that
// returns 200 with small, genuinely DIFFERENT (path-dependent, not
// identical) content for almost every candidate defeats both the
// baseline-length check (each hit's length differs too much from the
// one random-hex probe) and the shared-signature dedup (no two hits
// share an identical signature) -- only a hit-rate circuit breaker
// catches this shape. Without it, scan.go's recursive directory-crawl+
// fuzz worklist turns this into hundreds of thousands of findings from
// one host.
func TestFuzz_SuppressesWildcardCatchAllHost(t *testing.T) {
	words := make([]string, 30)
	for i := range words {
		words[i] = fmt.Sprintf("word%02d", i)
	}
	withSmallWordlist(t, words...)
	// Every REGISTERED candidate word gets a large, per-path-varying
	// response (far from either baseline's own small fixed size, and
	// never byte-identical to each other, so this can't accidentally
	// collapse into the pre-existing baseline-resemblance or shared-
	// signature checks -- this test is specifically about the hit-RATE
	// breaker). Anything else -- including BOTH baseline probes,
	// whatever shape their random paths take -- falls through to the
	// mux default and gets a small fixed soft-404 page, mirroring the
	// real asymmetry that defeated detection live.
	mux := http.NewServeMux()
	for _, wd := range words {
		w := wd
		mux.HandleFunc("/"+w, func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusOK)
			_, _ = rw.Write([]byte(strings.Repeat("y", 1000+len(w)) + " for " + w))
		})
	}
	mux.HandleFunc("/", func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write([]byte("generic catch-all filler content, same shape regardless of path"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	var wildcardHits, wildcardTotal int
	var wildcardCalled bool
	results := Fuzz(context.Background(), srv.Client(), srv.URL, nil, nil, func(hits, total int) {
		wildcardCalled = true
		wildcardHits, wildcardTotal = hits, total
	}, nil)

	if !wildcardCalled {
		t.Fatalf("expected the wildcard circuit breaker to fire for a catch-all host, got %d findings instead: %+v", len(results), results)
	}
	if len(results) != 0 {
		t.Errorf("expected zero findings once the wildcard breaker fires, got %d: %+v", len(results), results)
	}
	if wildcardTotal != len(words) {
		t.Errorf("expected onWildcard's total to be %d, got %d", len(words), wildcardTotal)
	}
	if wildcardHits < wildcardMinHits {
		t.Errorf("expected onWildcard's hits (%d) to be at least wildcardMinHits (%d)", wildcardHits, wildcardMinHits)
	}
}

// TestFuzz_FiltersClientRedirectAndBlockPage locks in folding
// httpcheck.LooksLikeClientRedirect/LooksLikeBlockPage into the shared
// LooksPresentAgainstBaselines gate: fuzz.go never called either
// directly before this fix, despite middlewarebypass/forbiddenbypass
// already relying on them for the identical false-positive shape (a
// meta-refresh/JS-redirect interstitial or a WAF/app "access denied"
// page, both commonly served with status 200 and substantial,
// distinct-looking content that passes right through a soft-404
// baseline comparison).
func TestFuzz_FiltersClientRedirectAndBlockPage(t *testing.T) {
	withSmallWordlist(t, "redirect-me", "blocked-page", "admin")
	mux := http.NewServeMux()
	mux.HandleFunc("/redirect-me", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("filler ", 200) + `<meta http-equiv="refresh" content="0; url=/login">`))
	})
	mux.HandleFunc("/blocked-page", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("filler ", 200) + "Access Denied -- request blocked by the web application firewall"))
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Admin Login Panel -- please sign in to continue"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("generic 404 page filler content long enough for baseline comparison purposes"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	results := Fuzz(context.Background(), srv.Client(), srv.URL, nil, nil, nil, nil)

	var sawAdmin bool
	for _, f := range results {
		if strings.HasSuffix(f.URL, "/redirect-me") {
			t.Errorf("expected the client-redirect interstitial to be filtered, got: %+v", f)
		}
		if strings.HasSuffix(f.URL, "/blocked-page") {
			t.Errorf("expected the WAF block page to be filtered, got: %+v", f)
		}
		if strings.HasSuffix(f.URL, "/admin") {
			sawAdmin = true
		}
	}
	if !sawAdmin {
		t.Errorf("expected the genuine /admin hit to still be reported, got %d findings: %+v", len(results), results)
	}
}

// TestWordlist_EmbeddedSecListsLoadedAtScale locks in the actual point
// of this session's change: the generic wordlist is now SecLists'
// common.txt at real scale, not the small ~90-entry hand-picked list
// this package originally shipped with. A regression that broke the
// go:embed (an empty/missing seclists_common.txt, a build tag mistake)
// would silently fall back to only handPickedWordlist's ~16 entries --
// this test would catch that immediately.
func TestWordlist_EmbeddedSecListsLoadedAtScale(t *testing.T) {
	if len(wordlist) < 4000 {
		t.Fatalf("expected the embedded SecLists common.txt to contribute thousands of entries, got only %d -- is seclists_common.txt embedded correctly?", len(wordlist))
	}
	// A handful of real common.txt entries, present regardless of
	// exactly which SecLists revision got embedded.
	want := map[string]bool{"admin": false, "login": false, ".git": false, "backup": false}
	for _, w := range wordlist {
		if _, ok := want[w]; ok {
			want[w] = true
		}
	}
	for w, found := range want {
		if !found {
			t.Errorf("expected %q to be present in the merged wordlist", w)
		}
	}
}

// TestAPIWordlist_EmbeddedSecListsLoaded locks in the same point for
// the dedicated API-endpoint wordlist: SecLists'
// Discovery/Web-Content/api/api-endpoints.txt, not empty/missing.
func TestAPIWordlist_EmbeddedSecListsLoaded(t *testing.T) {
	if len(apiWordlist) < 200 {
		t.Fatalf("expected the embedded SecLists api-endpoints.txt to contribute hundreds of entries, got only %d -- is seclists_api_endpoints.txt embedded correctly?", len(apiWordlist))
	}
	for _, w := range apiWordlist {
		if strings.Contains(w, " ") {
			t.Errorf("expected every API wordlist entry to be a clean path with no literal space, got %q", w)
		}
	}
}

func TestMergeWordlists_DedupesAcrossLists(t *testing.T) {
	got := mergeWordlists([]string{"admin", "login"}, []string{"login", "config"})
	want := []string{"admin", "login", "config"}
	if len(got) != len(want) {
		t.Fatalf("expected %d deduped entries, got %d: %v", len(want), len(got), got)
	}
	for i, w := range want {
		if got[i] != w {
			t.Errorf("expected order-preserving merge, position %d: got %q, want %q", i, got[i], w)
		}
	}
}

func TestSplitWordlistFile_DropsBlankLines(t *testing.T) {
	got := splitWordlistFile("admin\nlogin\n\nconfig\n")
	want := []string{"admin", "login", "config"}
	if len(got) != len(want) {
		t.Fatalf("expected %d entries with blank lines dropped, got %d: %v", len(want), len(got), got)
	}
}

// TestPathSegment_EncodesSpaces locks in the real fix a handful of
// common.txt entries need ("Documents and Settings", "Program Files")
// -- a literal space would otherwise produce an invalid request path.
func TestPathSegment_EncodesSpaces(t *testing.T) {
	if got := pathSegment("Program Files"); got != "Program%20Files" {
		t.Errorf("expected spaces to be percent-encoded, got %q", got)
	}
	if got := pathSegment("admin"); got != "admin" {
		t.Errorf("expected an ordinary entry to pass through unchanged, got %q", got)
	}
}

// withSmallAPIWordlist mirrors withSmallWordlist for apiWordlist -- see
// its own doc comment for why FuzzAPI's tests don't need (and
// shouldn't pay the runtime cost of) the real ~300-entry SecLists list.
func withSmallAPIWordlist(t *testing.T, words ...string) {
	t.Helper()
	original := apiWordlist
	apiWordlist = words
	t.Cleanup(func() { apiWordlist = original })
}

// TestFuzzAPI_FindsGenuineHitFiltersSoft404 mirrors
// TestFuzz_FindsGenuineHitFiltersSoft404 for the dedicated API-endpoint
// pass, and locks in the distinct "API endpoint discovery" labeling a
// report reader depends on to tell the two passes apart.
func TestFuzzAPI_FindsGenuineHitFiltersSoft404(t *testing.T) {
	withSmallAPIWordlist(t, "api/users", "api/orders", "api/health")
	mux := http.NewServeMux()
	mux.HandleFunc("/api/users", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[{"id":1,"name":"alice"},{"id":2,"name":"bob"}]`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("generic 404 page filler content long enough for baseline comparison purposes"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	results := FuzzAPI(context.Background(), srv.Client(), srv.URL, nil, nil, nil)
	var found *Finding
	for i := range results {
		if strings.HasSuffix(results[i].URL, "/api/users") {
			found = &results[i]
		}
	}
	if found == nil {
		t.Fatalf("expected to find /api/users, got %d findings: %+v", len(results), results)
	}
	if !strings.Contains(found.Title, "API endpoint discovery") {
		t.Errorf("expected the API-specific label in the finding title, got %q", found.Title)
	}
	if len(results) > 2 {
		t.Errorf("expected only the genuine hit(s), got %d -- soft-404 filtering may not be working: %+v", len(results), results)
	}
}

// TestIsUbiquitousNoisePath + findings() skiplist: standard, present-on-
// every-server files are not reachable-path findings on their own, but a
// hit whose body is genuinely secret-shaped is still kept.
func TestUbiquitousNoisePathSkiplist(t *testing.T) {
	if !isUbiquitousNoisePath("/favicon.ico") || !isUbiquitousNoisePath("/.well-known/assetlinks.json") || !isUbiquitousNoisePath("/robots.txt") {
		t.Fatal("expected favicon/assetlinks/robots to be ubiquitous noise paths")
	}
	if isUbiquitousNoisePath("/admin") || isUbiquitousNoisePath("/.env") {
		t.Fatal("expected /admin and /.env to NOT be noise paths")
	}

	hits := []fuzzHit{
		{path: "/favicon.ico", status: 200, length: 1406, body: "\x00\x00\x01\x00"}, // ubiquitous, no secret -> dropped
		{path: "/robots.txt", status: 200, length: 53, body: "User-agent: *\nDisallow:"}, // ubiquitous, no secret -> dropped
		{path: "/backup", status: 200, length: 100, body: "nothing interesting"}, // normal hit -> kept
	}
	// sharedCounts nil so nothing is dropped as a shared page.
	out := findings(hits, "https://ex.com", nil, "Content-discovery fuzzing", NewSecretDedup())
	if len(out) != 1 {
		t.Fatalf("expected 1 finding (only /backup), got %d: %+v", len(out), out)
	}
	if want := "Content-discovery fuzzing found a reachable path: /backup"; out[0].Title != want {
		t.Errorf("expected the /backup finding, got %q", out[0].Title)
	}
}
