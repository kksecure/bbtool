package cvematch

import (
	"encoding/json"
	"regexp"
	"strings"
)

// maxManifestFingerprints bounds how many dependency versions get
// pulled out of a single exposed manifest -- the scan-wide
// maxCVELookupsPerScan dedup cap is the real backstop, but a
// pathologically large lockfile shouldn't build an equally large
// fingerprint slice before that cap even gets a chance to apply.
const maxManifestFingerprints = 30

// versionRe pulls the first plain X.Y[.Z] version number out of an
// npm/semver-style range string ("^4.17.15", ">=14.15.4 <15.0.0",
// "~1.2.3"), which is the best a keyword-based, best-effort correlator
// can do without a real semver range solver. "*", "latest", git/http
// URLs, and workspace references simply won't match and are skipped.
var versionRe = regexp.MustCompile(`\d+(?:\.\d+){1,2}`)

func firstVersion(s string) (string, bool) {
	m := versionRe.FindString(s)
	return m, m != ""
}

// packageJSON is the small subset of package.json's shape this
// package cares about.
type packageJSON struct {
	Engines         map[string]string `json:"engines"`
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

// ExtractFingerprintsFromPackageJSON parses an exposed package.json's
// body and returns a best-effort Fingerprint for its declared Node.js
// engine constraint (Product "Node.js" -- directly relevant to CVEs
// like CVE-2020-8265/HackerOne report #988103, a Node.js core
// use-after-free: detecting it at all requires first knowing the
// target's intended Node version, which bbtool otherwise has no way
// to observe) plus one per listed dependency, up to
// maxManifestFingerprints. A version that's a range rather than a
// single pinned value (the normal case for "dependencies") only
// yields the range's first concrete version number -- a soft, "at
// least/around this version" signal, not proof of the exact deployed
// version. That imprecision is why this feeds the same NVD keyword
// correlation as every other cvematch fingerprint, not a standalone
// "confirmed" claim: verify manually before treating a match as real.
func ExtractFingerprintsFromPackageJSON(body string) []Fingerprint {
	var pkg packageJSON
	if err := json.Unmarshal([]byte(body), &pkg); err != nil {
		return nil
	}

	var out []Fingerprint
	if raw, ok := pkg.Engines["node"]; ok {
		if v, ok := firstVersion(raw); ok {
			out = append(out, Fingerprint{Product: "Node.js", Version: v, Source: "package.json engines.node: " + raw})
		}
	}

	addDeps := func(deps map[string]string) {
		for name, raw := range deps {
			if len(out) >= maxManifestFingerprints {
				return
			}
			v, ok := firstVersion(raw)
			if !ok {
				continue
			}
			out = append(out, Fingerprint{Product: name, Version: v, Source: "package.json " + name + ": " + raw})
		}
	}
	addDeps(pkg.Dependencies)
	addDeps(pkg.DevDependencies)
	return out
}

// DependencyNames returns every package name listed in an exposed
// package.json's "dependencies"/"devDependencies" (deduplicated, up to
// maxManifestFingerprints) -- just the names, no version parsing. Used
// by depconfusion's public-registry-existence check, which cares only
// about whether the name itself is claimed, not what version range was
// requested.
func DependencyNames(body string) []string {
	var pkg packageJSON
	if err := json.Unmarshal([]byte(body), &pkg); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(deps map[string]string) {
		for name := range deps {
			if len(out) >= maxManifestFingerprints || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
	}
	add(pkg.Dependencies)
	add(pkg.DevDependencies)
	return out
}

// npmLockV1 is npm lockfile format v1 (npm 5/6): a flat map of every
// resolved dependency (including transitive ones) with its exact
// version.
type npmLockV1 struct {
	Dependencies map[string]struct {
		Version string `json:"version"`
	} `json:"dependencies"`
}

// npmLockV2Plus is npm lockfile format v2/v3 (npm 7+): a flat map
// keyed by node_modules path, each with its exact resolved version.
type npmLockV2Plus struct {
	Packages map[string]struct {
		Version string `json:"version"`
	} `json:"packages"`
}

// ExtractFingerprintsFromPackageLock parses an exposed
// package-lock.json's body and returns one Fingerprint per resolved
// dependency, up to maxManifestFingerprints. Unlike package.json's
// version ranges, a lockfile's version is the EXACT version that was
// actually installed -- meaningfully more precise, though still a
// declared/installed version rather than proof of what's currently
// deployed and running. Handles both the npm v1 ("dependencies") and
// v2/v3 ("packages") lockfile shapes; a file matching neither yields
// nothing rather than a guess.
func ExtractFingerprintsFromPackageLock(body string) []Fingerprint {
	var out []Fingerprint

	var v2 npmLockV2Plus
	if err := json.Unmarshal([]byte(body), &v2); err == nil && len(v2.Packages) > 0 {
		for path, pkg := range v2.Packages {
			if len(out) >= maxManifestFingerprints {
				break
			}
			if pkg.Version == "" || path == "" {
				continue
			}
			// path is a node_modules tree location, not a package name --
			// "node_modules/foo" for a top-level dep, but a nested/deduped
			// one looks like "node_modules/parent/node_modules/foo" (or,
			// for a package with its own nested override,
			// "some-tool/node_modules/foo"). The real package name is
			// always everything after the LAST "node_modules/" segment.
			name := path
			if i := strings.LastIndex(path, "node_modules/"); i >= 0 {
				name = path[i+len("node_modules/"):]
			} else {
				continue // the root package entry ("") carries no name
			}
			out = append(out, Fingerprint{Product: name, Version: pkg.Version, Source: "package-lock.json: " + name + "@" + pkg.Version})
		}
		return out
	}

	var v1 npmLockV1
	if err := json.Unmarshal([]byte(body), &v1); err == nil {
		for name, pkg := range v1.Dependencies {
			if len(out) >= maxManifestFingerprints {
				break
			}
			if pkg.Version == "" {
				continue
			}
			out = append(out, Fingerprint{Product: name, Version: pkg.Version, Source: "package-lock.json: " + name + "@" + pkg.Version})
		}
	}
	return out
}
