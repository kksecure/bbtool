package webenum

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const genericNotFoundBody = "generic 404 page filler content that is reasonably long for baseline comparison purposes 1234567890"

// TestCheckSensitivePaths_FiltersSharedWAFBlockPage locks in the fix for
// a real false positive: a WAF/server rule that returns one identical
// 403 block page for every dotfile-looking path, regardless of whether
// the underlying file exists. Before this fix, every curated path behind
// such a rule was reported as a "high severity" exposure.
func TestCheckSensitivePaths_FiltersSharedWAFBlockPage(t *testing.T) {
	blockPage := strings.Repeat("blocked-by-waf ", 40)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.git/config", "/.env", "/.aws/credentials", "/.htpasswd":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(blockPage))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(genericNotFoundBody))
		}
	}))
	defer srv.Close()

	findings := CheckSensitivePaths(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings (shared WAF block page should be filtered), got %d: %+v", len(findings), findings)
	}
}

// TestCheckSensitivePaths_FiltersUnrelatedLoginRedirect reproduces a
// real live false positive (2026-09-22, auth.mygreenlab.org -- a
// FusionAuth-hosted OAuth2/OIDC portal): /.htaccess (and other curated
// paths, unrelated to login by name) got silently redirected to a
// login wall at a completely different URL, while a genuinely
// nonexistent path got a clean 404 with no redirect at all -- two
// different final status codes, so the plain baseline comparison never
// engages, and the curated path was reported as "Exposed .htaccess
// file" with no content confirmation at all.
func TestCheckSensitivePaths_FiltersUnrelatedLoginRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/.htaccess", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/oauth2/authorize?state=abc123", http.StatusFound)
	})
	mux.HandleFunc("/oauth2/authorize", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><form><input type="text" name="u"><input type="password" name="p"></form></body></html>`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(genericNotFoundBody))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := CheckSensitivePaths(context.Background(), srv.Client(), srv.URL, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, ".htaccess") {
			t.Errorf("expected .htaccess redirected to an unrelated login wall to be suppressed, got: %+v", f)
		}
	}
}

// TestCheckSensitivePaths_FiltersExtensionSpecificSoftPage locks in a
// real false positive found live (2026-09-08,
// 1stopinstruction-statging.24livehost.com): the target serves a
// COMPLETELY DIFFERENT generic "not found" page for a .json/.html/.txt
// -shaped path than for an extensionless one (a static-asset
// middleware's own catch-all vs. an SPA's client-side-routing shell
// fallback) -- and that page embeds the REQUESTED PATH itself, so its
// exact byte length differs slightly per path, defeating both the
// plain extensionless baseline AND the cross-path shared-signature
// filter. Every curated .json-suffixed path (swagger.json, package.json,
// composer.json, ...) was misreported as a real exposure before this fix.
func TestCheckSensitivePaths_FiltersExtensionSpecificSoftPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".json") || strings.HasSuffix(r.URL.Path, ".html") || strings.HasSuffix(r.URL.Path, ".txt") {
			// A generic static-asset-not-found page that embeds the
			// requested path -- byte length varies slightly per path,
			// same as the real live target's behavior.
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("static-asset-not-found-filler ", 800) + "requested: " + r.URL.Path))
			return
		}
		// Extensionless paths (including the plain baseline check) get
		// the SPA's own, completely different shell page.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>spa shell app content here</body></html>"))
	}))
	defer srv.Close()

	findings := CheckSensitivePaths(context.Background(), srv.Client(), srv.URL, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "Swagger") || strings.Contains(f.Title, "OpenAPI") || strings.Contains(f.Title, "dependency manifest") {
			t.Errorf("expected the extension-specific soft-404 page to be filtered for %q, got %+v", f.Title, f)
		}
	}
}

// TestCheckSensitivePaths_IgnoresUnrelatedContentAtEnvPath locks in the
// structural-shape gate on /.env: a 200 response there that survives the
// soft-404/shared-signature filters but isn't actually .env-shaped
// (no KEY=VALUE line at all) must not be reported as "Exposed .env
// file" just because the path returned distinct-looking content.
func TestCheckSensitivePaths_IgnoresUnrelatedContentAtEnvPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.env":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body>this app happens to render something here, unrelated to env config</body></html>"))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(genericNotFoundBody))
		}
	}))
	defer srv.Close()

	findings := CheckSensitivePaths(context.Background(), srv.Client(), srv.URL, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, ".env") {
			t.Errorf("expected no .env finding for unrelated content, got %+v", f)
		}
	}
}

// TestCheckSensitivePaths_FindsGenuineExposure ensures the fix above
// doesn't over-correct: a single path with real, distinct content must
// still be reported.
func TestCheckSensitivePaths_FindsGenuineExposure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.env":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("DB_PASSWORD=supersecret\nAPI_KEY=abcdef123456\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(genericNotFoundBody))
		}
	}))
	defer srv.Close()

	findings := CheckSensitivePaths(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding for the genuinely exposed .env, got %d: %+v", len(findings), findings)
	}
	if findings[0].URL != srv.URL+"/.env" {
		t.Errorf("finding URL = %q, want %s/.env", findings[0].URL, srv.URL)
	}
	if !strings.Contains(findings[0].Evidence, "200") {
		t.Errorf("evidence should include the numeric status code, got %q", findings[0].Evidence)
	}
	if !findings[0].Exploited {
		t.Errorf("a .env with a real DB_PASSWORD assignment should be marked Exploited, got Exploited=false (evidence: %q)", findings[0].Evidence)
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("a confirmed-exploited .env should be reported as high severity, got %q", findings[0].Severity)
	}
}

// TestCheckSensitivePaths_ReachableButNotConfirmedSecret ensures the
// content-verification fix above doesn't over-claim: a path that's
// genuinely reachable but whose body has no real secret-shaped content
// (an .env.example template with placeholder comments, not an actual
// assignment) must stay unexploited, not be upgraded on guesswork.
func TestCheckSensitivePaths_ReachableButNotConfirmedSecret(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.env.example":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("# copy this file to .env and fill in real values\n# DB_PASSWORD=\n# API_KEY=\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(genericNotFoundBody))
		}
	}))
	defer srv.Close()

	findings := CheckSensitivePaths(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding for the reachable .env.example, got %d: %+v", len(findings), findings)
	}
	if findings[0].Exploited {
		t.Errorf("a template file with no real assignment should not be marked Exploited, evidence: %q", findings[0].Evidence)
	}
}

// TestCheckSensitivePaths_FindsNestJSSwaggerJSON locks in real-world
// coverage confirmed against a live NestJS/Swagger API: NestJS's
// SwaggerModule auto-serves the raw JSON doc at "<mount>-json" next to
// wherever the HTML UI is mounted (most commonly "/api/docs", hence
// "/api/docs-json") -- distinct from the plain "/swagger.json"/
// "/openapi.json" conventions already covered, and the actual doc
// format many real Node.js APIs use.
func TestCheckSensitivePaths_FindsNestJSSwaggerJSON(t *testing.T) {
	specBody := `{"openapi":"3.0.0","paths":{"/v1/api":{"get":{"operationId":"x"}}}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/docs-json":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(specBody))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(genericNotFoundBody))
		}
	}))
	defer srv.Close()

	findings := CheckSensitivePaths(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding for the exposed NestJS swagger JSON, got %d: %+v", len(findings), findings)
	}
	if findings[0].URL != srv.URL+"/api/docs-json" {
		t.Errorf("finding URL = %q, want %s/api/docs-json", findings[0].URL, srv.URL)
	}
	if !strings.Contains(findings[0].Title, "Swagger") {
		t.Errorf("expected a Swagger-labeled finding, got title %q", findings[0].Title)
	}
}

// TestCheckSensitivePaths_ContentValidatedPathsRejectUnrelatedContent
// locks in the fix for a real gap found in a full-codebase methodology
// audit (2026-09-08): several curated paths (phpinfo.php, server-status,
// backup.zip, actuator/env) had NO content-signature validation at all --
// a status/soft-404-baseline survival alone was trusted as proof of the
// claimed content. This reproduces the exact false-positive shape: a
// distinct, per-path-varying page (not a shared soft-404, so it survives
// both baseline filters) that just isn't the claimed content type.
func TestCheckSensitivePaths_ContentValidatedPathsRejectUnrelatedContent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		// Genuinely distinct per-path content (an app that happens to
		// render *something* at these exact URLs), but none of it is
		// the real, claimed file type.
		_, _ = w.Write([]byte("<html><body>unrelated content for " + r.URL.Path + " which is definitely not the real thing at all, just filler text of a plausible length</body></html>"))
	}))
	defer srv.Close()

	findings := CheckSensitivePaths(context.Background(), srv.Client(), srv.URL, nil)
	for _, f := range findings {
		for _, want := range []string{"phpinfo()", "server-status", "backup archive", "Actuator env", "metrics endpoint"} {
			if strings.Contains(f.Title, want) {
				t.Errorf("expected no finding for %q against unrelated content, got %+v", want, f)
			}
		}
	}
}

// TestCheckSensitivePaths_ContentValidatedPathsConfirmRealContent ensures
// the fix above doesn't over-correct: genuine content at these same paths
// must still be reported.
func TestCheckSensitivePaths_ContentValidatedPathsConfirmRealContent(t *testing.T) {
	zipMagic := string([]byte{0x50, 0x4B, 0x03, 0x04}) + strings.Repeat("x", 200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/phpinfo.php":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><head><title>phpinfo()</title></head><body>PHP Version 8.2.1</body></html>"))
		case "/server-status":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Apache Server Status for cpanel.example.com\nCurrent Time: Tuesday, 08-Sep-2026 00:00:00 UTC"))
		case "/backup.zip":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(zipMagic))
		case "/actuator/env":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"activeProfiles":[],"propertySources":[{"name":"systemProperties","properties":{}}]}`))
		case "/metrics":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("# HELP go_gc_duration_seconds A summary of GC invocation durations.\n# TYPE go_gc_duration_seconds summary\ngo_gc_duration_seconds{quantile=\"0\"} 1.234e-05\n"))
		case "/actuator/metrics":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"names":["jvm.memory.used","http.server.requests"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(genericNotFoundBody))
		}
	}))
	defer srv.Close()

	findings := CheckSensitivePaths(context.Background(), srv.Client(), srv.URL, nil)
	got := map[string]bool{}
	for _, f := range findings {
		got[f.URL] = true
	}
	for _, wantPath := range []string{"/phpinfo.php", "/server-status", "/backup.zip", "/actuator/env", "/metrics", "/actuator/metrics"} {
		if !got[srv.URL+wantPath] {
			t.Errorf("expected a finding for genuine content at %s, findings: %+v", wantPath, findings)
		}
	}
}

// TestNewSensitivePathValidators covers the validate functions added
// 2026-10-23 (a project self-audit fork review): each must confirm the
// REAL shape, not just bare keyword presence.
func TestNewSensitivePathValidators(t *testing.T) {
	t.Run("isIgnitionRouteBody", func(t *testing.T) {
		if !isIgnitionRouteBody(`{"message":"The GET method is not supported for route _ignition/execute-solution. Supported methods: POST."}`) {
			t.Error("expected Laravel's own method-not-allowed message naming the ignition route to match")
		}
		if isIgnitionRouteBody(`<html><body>404 not found</body></html>`) {
			t.Error("expected an ordinary 404 page to NOT match")
		}
	})
	t.Run("isTerraformStateBody", func(t *testing.T) {
		if !isTerraformStateBody(`{"version":4,"terraform_version":"1.5.0","resources":[{"type":"aws_db_instance"}]}`) {
			t.Error("expected a real tfstate shape to match")
		}
		if isTerraformStateBody(`<html><body>some unrelated JSON-ish text with terraform mentioned</body></html>`) {
			t.Error("expected prose merely mentioning terraform to NOT match")
		}
	})
	t.Run("isNpmrcWithTokenBody", func(t *testing.T) {
		if !isNpmrcWithTokenBody("//registry.npmjs.org/:_authToken=npm_abcdef1234567890\n") {
			t.Error("expected an .npmrc with a real auth token line to match")
		}
		if isNpmrcWithTokenBody("registry=https://registry.npmjs.org/\nstrict-ssl=true\n") {
			t.Error("expected an .npmrc with no auth token to NOT match")
		}
	})
	t.Run("isDSStoreBody", func(t *testing.T) {
		if !isDSStoreBody("\x00\x00\x00\x01Bud1\x00\x00") {
			t.Error("expected the real .DS_Store magic string to match")
		}
		if isDSStoreBody("<html><body>not a DS_Store file</body></html>") {
			t.Error("expected unrelated content to NOT match")
		}
	})
	t.Run("isGitlabCIBody", func(t *testing.T) {
		if !isGitlabCIBody("stages:\n  - build\n  - test\nbuild_job:\n  stage: build\n  script:\n    - make build\n") {
			t.Error("expected a real GitLab CI structure to match")
		}
		if isGitlabCIBody("this page discusses gitlab stages and scripts in general") {
			t.Error("expected prose to NOT match")
		}
	})
	t.Run("isTravisCIBody", func(t *testing.T) {
		if !isTravisCIBody("language: go\ninstall:\n  - go build ./...\nscript:\n  - go test ./...\n") {
			t.Error("expected a real Travis CI structure to match")
		}
		if isTravisCIBody("language learning is fun") {
			t.Error("expected prose to NOT match")
		}
	})
	t.Run("isJenkinsfileBody", func(t *testing.T) {
		if !isJenkinsfileBody("pipeline {\n  agent any\n  stages {\n    stage('Build') {\n      steps { sh 'make' }\n    }\n  }\n}\n") {
			t.Error("expected a real declarative Jenkinsfile to match")
		}
		if isJenkinsfileBody("<html><body>404 not found</body></html>") {
			t.Error("expected unrelated content to NOT match")
		}
	})
	t.Run("isCircleCIBody", func(t *testing.T) {
		if !isCircleCIBody("version: 2.1\njobs:\n  build:\n    docker:\n      - image: cimg/go:1.21\n") {
			t.Error("expected a real CircleCI config structure to match")
		}
		if isCircleCIBody("version: 1.0 of the jobs listing is attached") {
			t.Error("expected prose to NOT match")
		}
	})
}

func TestLaravelFrameworkVersion(t *testing.T) {
	lock := `{"packages":[{"name":"psr/log","version":"3.0.0"},{"name":"laravel/framework","version":"v11.9.2"},{"name":"symfony/console","version":"v7.1.1"}]}`
	if v := LaravelFrameworkVersion("https://x/composer.lock", lock); v != "11.9.2" {
		t.Errorf("composer.lock: got %q want 11.9.2", v)
	}
	// composer.json carries only a constraint -> deliberately not used.
	if v := LaravelFrameworkVersion("https://x/composer.json", `{"require":{"laravel/framework":"^11.0"}}`); v != "" {
		t.Errorf("composer.json: got %q want empty", v)
	}
	// No laravel/framework package -> empty.
	if v := LaravelFrameworkVersion("https://x/composer.lock", `{"packages":[{"name":"psr/log","version":"3.0.0"}]}`); v != "" {
		t.Errorf("no-laravel: got %q want empty", v)
	}
	// Malformed body -> empty, never panics.
	if v := LaravelFrameworkVersion("https://x/composer.lock", `not json`); v != "" {
		t.Errorf("malformed: got %q want empty", v)
	}
}

// TestIsDotEnvBody locks in the tightened .env validator: a real plain-
// text .env is accepted, but an HTML/SPA/landing page (the shape a
// catch-all redirect lands on) is rejected even when it contains a stray
// "word=" line -- the exact FP that filed two bogus "Exposed .env file"
// HIGH findings on a live amazon.fr scan.
func TestIsDotEnvBody(t *testing.T) {
	realEnv := "APP_ENV=production\nDB_PASSWORD=s3cr3t\nAWS_SECRET_ACCESS_KEY=abcd1234\n"
	if !isDotEnvBody(realEnv) {
		t.Error("expected a genuine multi-line KEY=VALUE .env body to be accepted")
	}
	// HTML landing page with a stray minified-JS assignment line -> rejected.
	htmlPage := "<!doctype html><html><head><title>Amazon</title></head><body>\nwindow=foo\n<script>var a=1</script></body></html>"
	if isDotEnvBody(htmlPage) {
		t.Error("expected an HTML page with a stray assignment line to be rejected")
	}
	// A lone single assignment in prose is not a config file.
	if isDotEnvBody("thanks for visiting, ref=123 and nothing else here") {
		t.Error("expected a lone inline assignment (no real .env shape) to be rejected")
	}
	// Plain text with only one real assignment line -> still below the
	// two-line floor (deliberate: a real .env always has several).
	if isDotEnvBody("ONLY_ONE=value\n") {
		t.Error("expected a single-assignment body to be rejected by the two-line floor")
	}
}
