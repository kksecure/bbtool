package depconfusion

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newFakeRegistry simulates the real public registry surface this
// package queries: knownPackages resolve 200, everything else 404.
func newFakeRegistry(t *testing.T, knownPackages map[string]bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/json")
		name = strings.TrimSuffix(name, ".json")
		if knownPackages[name] {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"name":"` + name + `"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	return httptest.NewServer(mux)
}

func TestExistsOnNpmRegistry_DistinguishesFoundFromNotFound(t *testing.T) {
	srv := newFakeRegistry(t, map[string]bool{"express": true})
	defer srv.Close()

	orig := registryBase
	setRegistryBaseForTest(srv.URL + "/")
	defer setRegistryBaseForTest(orig)

	exists, checked := existsOnNpmRegistry(context.Background(), srv.Client(), "express")
	if !checked || !exists {
		t.Errorf("expected express to resolve as existing, got exists=%v checked=%v", exists, checked)
	}

	exists, checked = existsOnNpmRegistry(context.Background(), srv.Client(), "acme-internal-build-tool")
	if !checked || exists {
		t.Errorf("expected an unpublished name to resolve as not existing, got exists=%v checked=%v", exists, checked)
	}
}

func TestExistsOnNpmRegistry_ServerErrorIsInconclusiveNotAFinding(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	orig := registryBase
	setRegistryBaseForTest(srv.URL + "/")
	defer setRegistryBaseForTest(orig)

	_, checked := existsOnNpmRegistry(context.Background(), srv.Client(), "whatever")
	if checked {
		t.Error("expected a 500 from the registry to be inconclusive (checked=false), not treated as evidence either way")
	}
}

func TestCheckNpmManifest_FlagsUnpublishedUnscopedDependency(t *testing.T) {
	srv := newFakeRegistry(t, map[string]bool{"express": true, "lodash": true})
	defer srv.Close()

	orig := registryBase
	setRegistryBaseForTest(srv.URL + "/")
	defer setRegistryBaseForTest(orig)

	body := `{"dependencies":{"express":"^4.17.1","acme-internal-build-tool":"^1.0.0"},"devDependencies":{"lodash":"^4.17.21"}}`
	findings := CheckNpmManifest(context.Background(), srv.Client(), "https://target.example/package.json", body)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding (the unpublished internal-looking name), got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Title, "acme-internal-build-tool") {
		t.Errorf("expected the finding to name the squattable package, got title: %s", findings[0].Title)
	}
	if findings[0].Exploited {
		t.Error("this is a real, unverified precondition (no package was actually published) -- must never be Exploited:true")
	}
}

func TestCheckNpmManifest_NoFindingWhenEveryDependencyIsPublished(t *testing.T) {
	srv := newFakeRegistry(t, map[string]bool{"express": true, "lodash": true})
	defer srv.Close()

	orig := registryBase
	setRegistryBaseForTest(srv.URL + "/")
	defer setRegistryBaseForTest(orig)

	body := `{"dependencies":{"express":"^4.17.1","lodash":"^4.17.21"}}`
	findings := CheckNpmManifest(context.Background(), srv.Client(), "https://target.example/package.json", body)
	if len(findings) != 0 {
		t.Errorf("expected no findings when every dependency already exists on the registry, got: %+v", findings)
	}
}

// TestCheckNpmManifest_NeverFlagsScopedPackages locks in a real
// false-positive guard: an org's own @scope/internal-tool dependency
// legitimately 404s on the public registry (scoped names are commonly
// private/unpublished by design) but can't be squatted without owning
// the scope itself -- flagging it would be pure noise on every
// properly-namespaced monorepo.
func TestCheckNpmManifest_NeverFlagsScopedPackages(t *testing.T) {
	srv := newFakeRegistry(t, map[string]bool{})
	defer srv.Close()

	orig := registryBase
	setRegistryBaseForTest(srv.URL + "/")
	defer setRegistryBaseForTest(orig)

	body := `{"dependencies":{"@acme/internal-tool":"^1.0.0"}}`
	findings := CheckNpmManifest(context.Background(), srv.Client(), "https://target.example/package.json", body)
	if len(findings) != 0 {
		t.Errorf("expected no findings for a scoped package name, got: %+v", findings)
	}
}

func TestCheckRequirementsTxt_FlagsUnpublishedName(t *testing.T) {
	srv := newFakeRegistry(t, map[string]bool{"flask": true})
	defer srv.Close()

	orig := pypiRegistryBase
	setPyPIRegistryBaseForTest(srv.URL + "/")
	defer setPyPIRegistryBaseForTest(orig)

	body := "flask==2.0.1\n# a comment\nacme-internal-pkg==1.0.0\n-r other.txt\n"
	findings := CheckRequirementsTxt(context.Background(), srv.Client(), "https://target.example/requirements.txt", body)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Title, "acme-internal-pkg") {
		t.Errorf("expected the finding to name the squattable package, got title: %s", findings[0].Title)
	}
}

func TestCheckRequirementsTxt_NoFindingWhenAllPublished(t *testing.T) {
	srv := newFakeRegistry(t, map[string]bool{"flask": true, "requests": true})
	defer srv.Close()

	orig := pypiRegistryBase
	setPyPIRegistryBaseForTest(srv.URL + "/")
	defer setPyPIRegistryBaseForTest(orig)

	body := "flask==2.0.1\nrequests>=2.25.0\n"
	findings := CheckRequirementsTxt(context.Background(), srv.Client(), "https://target.example/requirements.txt", body)
	if len(findings) != 0 {
		t.Errorf("expected no findings, got: %+v", findings)
	}
}

func TestParseRequirementsTxt_SkipsCommentsOptionsAndVCSLines(t *testing.T) {
	body := "# top comment\n\nflask==2.0.1  # inline comment\n--index-url https://example.com\n-e git+https://example.com/foo.git\nrequests\n"
	names := parseRequirementsTxt(body)
	want := []string{"flask", "requests"}
	if len(names) != len(want) {
		t.Fatalf("expected %v, got %v", want, names)
	}
	for i, n := range want {
		if names[i] != n {
			t.Errorf("expected names[%d]=%q, got %q (full: %v)", i, n, names[i], names)
		}
	}
}

func TestCheckGemfileLock_FlagsUnpublishedName(t *testing.T) {
	srv := newFakeRegistry(t, map[string]bool{"rails": true})
	defer srv.Close()

	orig := rubygemsRegistryBase
	setRubyGemsRegistryBaseForTest(srv.URL + "/")
	defer setRubyGemsRegistryBaseForTest(orig)

	body := "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.4)\n    acme-internal-gem (1.2.3)\n\nPLATFORMS\n  ruby\n"
	findings := CheckGemfileLock(context.Background(), srv.Client(), "https://target.example/Gemfile.lock", body)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Title, "acme-internal-gem") {
		t.Errorf("expected the finding to name the squattable gem, got title: %s", findings[0].Title)
	}
}

func TestParseGemfileLock_StopsAtNextTopLevelSection(t *testing.T) {
	body := "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.4)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails\n"
	names := parseGemfileLock(body)
	if len(names) != 1 || names[0] != "rails" {
		t.Errorf("expected exactly [\"rails\"], got %v", names)
	}
}
