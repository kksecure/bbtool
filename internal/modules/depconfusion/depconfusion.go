// Package depconfusion checks whether an exposed dependency manifest
// (package.json, requirements.txt, Gemfile.lock) references an
// internal-looking package name that is currently UNCLAIMED on the
// corresponding public registry -- generalized from HackerOne report
// #925585 (PayPal, "RCE via npm misconfig -- installing internal
// libraries from the public registry", reporter Alex Birsan, $30,000
// bounty, the origin of the well-known "dependency confusion"
// research). If a build/install pipeline defaults to the public
// registry (or falls back to it when an internal one is
// unreachable/misconfigured) and the internal package name has never
// been registered publicly, anyone -- including an attacker -- can
// publish a malicious package under that exact name and have it
// installed and executed wherever the real dependency was expected.
//
// A finding here is a real-world reproduction of that exact
// precondition, not a guess: the registry itself is queried for the
// literal name and only a genuine HTTP 404 (name currently unclaimed,
// squattable by anyone) is reported. A scoped npm name ("@org/pkg")
// is never checked -- squatting one requires claiming the entire scope,
// a materially different and much harder attack, out of scope here --
// and a name the registry returns 200 for is already claimed by
// SOMEONE (the org itself, or a prior squatter -- a different risk that
// reads misleadingly if conflated with "currently unclaimed") and is
// never flagged either. A registry error/timeout is inconclusive and
// never flagged either way. Exploited is always false: proving a name
// is squattable is not the same as actually registering it and getting
// the victim to install it, which this project has no authorization to
// do.
package depconfusion

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/modules/cvematch"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const (
	SeverityHigh = "high"

	// maxNamesPerManifest bounds how many unscoped/internal-looking
	// dependency names get checked against a public registry per
	// discovered manifest -- avoids hammering a third-party registry
	// (or stalling a scan) on a pathologically large lockfile-shaped
	// manifest.
	maxNamesPerManifest = 40
)

// registryBase, pypiRegistryBase, and rubygemsRegistryBase are the real
// public registries queried in production; each is a package-level var
// (not a const) so tests can point it at an httptest.Server instead via
// setRegistryBaseForTest/setPyPIRegistryBaseForTest/
// setRubyGemsRegistryBaseForTest, mirroring probe.go's own
// fallbackDNSServers-style test-injection pattern.
var (
	registryBase         = "https://registry.npmjs.org/"
	pypiRegistryBase     = "https://pypi.org/pypi/"
	rubygemsRegistryBase = "https://rubygems.org/api/v1/gems/"
)

func setRegistryBaseForTest(base string)         { registryBase = base }
func setPyPIRegistryBaseForTest(base string)     { pypiRegistryBase = base }
func setRubyGemsRegistryBaseForTest(base string) { rubygemsRegistryBase = base }

// Finding is a single confirmed-squattable dependency name.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// NewClient builds an *http.Client for querying public package
// registries, routed through BBTOOL_PROXY the same way every other
// module's own client is (see bizlogic.newClient/dorking.newHTTPClient
// for the identical pattern).
func NewClient(ctx context.Context) *http.Client {
	transport := &http.Transport{}
	httpproxy.Apply(ctx, transport)
	return &http.Client{Timeout: 10 * time.Second, Transport: ratelimit.WrapTransport(ctx, transport)}
}

// existsOnNpmRegistry queries the real npm registry (registry.npmjs.org
// in production, an httptest.Server in tests via
// setRegistryBaseForTest) for name. checked is false when the query
// itself failed (network error, non-200/404 status) -- that outcome is
// inconclusive and must never be treated as evidence either way.
func existsOnNpmRegistry(ctx context.Context, client *http.Client, name string) (exists, checked bool) {
	return registryHas(ctx, client, registryBase+url.PathEscape(name))
}

func existsOnPyPIRegistry(ctx context.Context, client *http.Client, name string) (exists, checked bool) {
	return registryHas(ctx, client, pypiRegistryBase+url.PathEscape(name)+"/json")
}

func existsOnRubyGemsRegistry(ctx context.Context, client *http.Client, name string) (exists, checked bool) {
	return registryHas(ctx, client, rubygemsRegistryBase+url.PathEscape(name)+".json")
}

func registryHas(ctx context.Context, client *http.Client, targetURL string) (exists, checked bool) {
	if client == nil {
		client = NewClient(ctx)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return false, false
	}
	req.Header.Set("User-Agent", "bbtool")
	resp, err := client.Do(req)
	if err != nil {
		return false, false
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return true, true
	case http.StatusNotFound:
		return false, true
	default:
		return false, false // rate-limited, 5xx, etc -- inconclusive, not evidence of anything
	}
}

// CheckNpmManifest parses an exposed package.json's dependency names
// and checks each unscoped one against the real npm registry.
func CheckNpmManifest(ctx context.Context, client *http.Client, manifestURL, body string) []Finding {
	names := cvematch.DependencyNames(body)
	return checkNames(ctx, client, manifestURL, "npm", names, isScopedNPMName,
		func(ctx context.Context, client *http.Client, name string) (bool, bool) {
			return existsOnNpmRegistry(ctx, client, name)
		})
}

// CheckRequirementsTxt parses an exposed requirements.txt's package
// names and checks each one against the real PyPI registry. PyPI has
// no namespacing/scoping concept, so every name is a candidate.
func CheckRequirementsTxt(ctx context.Context, client *http.Client, manifestURL, body string) []Finding {
	names := parseRequirementsTxt(body)
	return checkNames(ctx, client, manifestURL, "PyPI", names, neverScoped,
		func(ctx context.Context, client *http.Client, name string) (bool, bool) {
			return existsOnPyPIRegistry(ctx, client, name)
		})
}

// CheckGemfileLock parses an exposed Gemfile.lock's "GEM" section
// package names and checks each one against the real RubyGems
// registry. RubyGems has no namespacing/scoping concept either.
func CheckGemfileLock(ctx context.Context, client *http.Client, manifestURL, body string) []Finding {
	names := parseGemfileLock(body)
	return checkNames(ctx, client, manifestURL, "RubyGems", names, neverScoped,
		func(ctx context.Context, client *http.Client, name string) (bool, bool) {
			return existsOnRubyGemsRegistry(ctx, client, name)
		})
}

func isScopedNPMName(name string) bool { return strings.HasPrefix(name, "@") }
func neverScoped(string) bool          { return false }

// checkNames is the shared confirmation logic: for each candidate name
// (deduped, bounded to maxNamesPerManifest, scoped names excluded per
// isScoped), query exists for that exact name and report a finding
// ONLY when it comes back checked=true, exists=false (a genuine
// registry 404) -- any other outcome (exists=true = already claimed by
// someone, or checked=false = inconclusive) is never flagged, per this
// project's absolute no-false-positives-by-design rule.
func checkNames(ctx context.Context, client *http.Client, manifestURL, ecosystem string, names []string, isScoped func(string) bool, exists func(context.Context, *http.Client, string) (bool, bool)) []Finding {
	if client == nil {
		client = NewClient(ctx)
	}
	var out []Finding
	seen := make(map[string]bool)
	checkedCount := 0
	for _, name := range names {
		if checkedCount >= maxNamesPerManifest {
			break
		}
		name = strings.TrimSpace(name)
		if name == "" || seen[name] || isScoped(name) {
			continue
		}
		seen[name] = true
		checkedCount++

		found, checked := exists(ctx, client, name)
		if !checked || found {
			continue
		}

		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
		out = append(out, Finding{
			Title:    fmt.Sprintf("Dependency confusion risk: %s package %q is unclaimed on the public registry", ecosystem, name),
			Severity: SeverityHigh,
			Description: fmt.Sprintf("The dependency manifest at %s references the %s package %q. Querying the real "+
				"public %s registry for this exact name returned HTTP 404 Not Found -- meaning nobody has registered "+
				"it publicly yet. This is the exact precondition behind the well-known \"dependency confusion\" attack "+
				"(HackerOne report #925585, PayPal, reporter Alex Birsan, $30,000 bounty): if any build or install "+
				"step for this project ever defaults to (or falls back to) the public registry instead of an "+
				"internal/private one -- even just once, on one developer's machine or one CI run -- an attacker who "+
				"registers a package under this exact name on the public registry gets their code installed and "+
				"executed wherever this dependency is expected.", manifestURL, ecosystem, name, ecosystem),
			Evidence:   fmt.Sprintf("%s package %q does not exist on the public %s registry (HTTP 404).", ecosystem, name, ecosystem),
			URL:        manifestURL,
			Exploited:  false,
			RawRequest: rawreq.Capture(req),
		})
	}
	return out
}

// requirementNameRe matches a PyPI/pip package name at the start of a
// requirements.txt line -- stops before any version specifier
// ("==", ">=", "~=", ...), extras ("[extra]"), environment marker
// (";"), or inline comment ("#").
var requirementNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*`)

// parseRequirementsTxt extracts plain package names from a
// requirements.txt body: one requirement per line, skipping blank
// lines, comments ("#..."), and pip options ("-r other.txt",
// "--index-url ...", "-e git+https://..."). A VCS/URL-based
// requirement ("git+https://...", "./local-package") simply won't
// match the leading-identifier pattern and is skipped -- there's no
// registry name to check for those anyway.
func parseRequirementsTxt(body string) []string {
	var names []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		m := requirementNameRe.FindString(line)
		if m == "" {
			continue
		}
		names = append(names, strings.ToLower(m))
	}
	return names
}

// gemLineRe matches one dependency line inside a Gemfile.lock's "GEM"
// section's "specs:" block, e.g. "    rails (7.0.4)" -- always exactly
// four leading spaces, name first, version/constraint in parens.
var gemLineRe = regexp.MustCompile(`^\s{4}([A-Za-z0-9._-]+) \(`)

// parseGemfileLock extracts gem names from a Gemfile.lock's "GEM"
// section specs block. Deliberately does not attempt the "GIT"/"PATH"
// sections (those aren't public-registry dependencies at all, so
// there's nothing to check).
func parseGemfileLock(body string) []string {
	var names []string
	inGemSpecs := false
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimRight(line, "\r")
		switch {
		case trimmed == "GEM":
			inGemSpecs = false
		case strings.TrimSpace(trimmed) == "specs:" && strings.HasPrefix(trimmed, "  "):
			inGemSpecs = true
			continue
		case trimmed != "" && !strings.HasPrefix(trimmed, " "):
			inGemSpecs = false // a new top-level section (GIT, PATH, PLATFORMS, ...) started
		}
		if !inGemSpecs {
			continue
		}
		if m := gemLineRe.FindStringSubmatch(trimmed); m != nil {
			names = append(names, strings.ToLower(m[1]))
		}
	}
	return names
}
