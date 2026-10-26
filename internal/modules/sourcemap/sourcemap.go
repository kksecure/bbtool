// Package sourcemap recovers a JS bundle's own ORIGINAL, pre-build
// source code from its exposed sourcemap (.map) file, when one is
// publicly reachable -- a well-documented, real-world recon technique
// (multiple disclosed HackerOne reports describe finding hardcoded
// secrets and internal API routes this exact way), not a guess. Every
// major JS build tool (webpack, Vite, esbuild, Rollup) appends a
// standardized `//# sourceMappingURL=...` comment to its own compiled
// output by default (Source Map Revision 3 Proposal,
// https://tc39.es/source-map/) and, unless the build is explicitly
// configured to strip it, commonly embeds each original file's FULL,
// unminified text directly inside the map's own "sourcesContent" array.
//
// This matters for detection generally, not just for secrets
// specifically: a minified production bundle mangles variable/function
// names and strips comments, which is exactly what makes a hardcoded
// secret (or an internal API route, or anything else this project's own
// secretscan/jsendpoints packages already look for) harder to spot with
// a regex -- the SAME pattern run against the original, readable source
// a sourcemap hands back finds dramatically more. Found live
// (2026-10-01, a real target): a hardcoded `API_SECRET_KEY` was only
// ever visible in its own original config.ts source, recovered this
// way -- the compiled bundle alone never showed it in a form this
// project's own checks could recognize at all.
package sourcemap

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

// sourceMappingURLRe matches the standard "//# sourceMappingURL=..."
// comment (and its legacy "//@" spelling, still emitted by a few older
// toolchains) every major JS build tool appends to its own compiled
// output -- a real, standardized convention, not a guess. Anchored to
// the end of a line (or string) so it doesn't accidentally match the
// same text appearing mid-sentence inside an unrelated string literal.
var sourceMappingURLRe = regexp.MustCompile(`(?:^|\n)//[#@]\s*sourceMappingURL\s*=\s*(\S+)\s*$`)

// ExtractURL returns the resolved, absolute sourcemap URL referenced by
// content (a JS bundle's own already-fetched body), or "" if none is
// present. A data: URI (an inline, base64-embedded sourcemap -- legal
// per the spec, if uncommon in production) is returned unresolved,
// exactly as written; callers should check for that prefix before
// treating the result as an HTTP(S) URL to fetch.
func ExtractURL(content, scriptURL string) string {
	m := sourceMappingURLRe.FindStringSubmatch(content)
	if m == nil {
		return ""
	}
	raw := strings.TrimSpace(m[1])
	if raw == "" || strings.HasPrefix(raw, "data:") {
		return raw
	}
	base, err := url.Parse(scriptURL)
	if err != nil {
		return ""
	}
	resolved, err := base.Parse(raw)
	if err != nil {
		return ""
	}
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return ""
	}
	return resolved.String()
}

// SourceMap is the small subset of the standard Source Map v3 JSON
// format this package actually uses: Sources holds each original,
// pre-build file's own path/name exactly as the build tool wrote it
// (often a bare filename or a build-tool-specific "webpack://..."-style
// pseudo-path, not a real fetchable URL -- purely descriptive), and
// SourcesContent, when the build tool chose to embed it (the common
// case unless a project explicitly opts out via its own build config),
// holds that same file's full original text, unminified, with real
// variable names and comments intact.
type SourceMap struct {
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"`
}

// IsThirdPartySourcePath reports whether path (one of SourceMap's own
// Sources entries) belongs to a third-party dependency rather than the
// application's own first-party code -- "node_modules" is the
// universal, package-manager-agnostic convention every major JS
// bundler (webpack, Vite, esbuild, Rollup) already uses verbatim in a
// sourcemap's own source paths for a dependency's original location,
// regardless of which package manager (npm/yarn/pnpm) installed it.
// Found live (2026-10-01, a real target): its own react-prop-types
// dependency embeds a literal, famous, PUBLICLY-documented non-secret
// string named exactly "...Secret" purely to detect misuse
// ('SECRET_DO_NOT_PASS_THIS_OR_YOU_WILL_BE_FIRED') -- a textbook false
// positive for any name-based secret heuristic, and not even the
// application's OWN code to begin with (its developers have no control
// over a dependency's own internal constants anyway, making a report
// here pure noise, never actionable). Callers scanning OriginalSources
// for secrets/endpoints should skip any path this reports true for.
func IsThirdPartySourcePath(path string) bool {
	return strings.Contains(path, "node_modules")
}

// maxOriginalSources bounds how many of a sourcemap's own original
// files this package hands back -- a pure safety valve against a
// pathological/huge sourcemap (a large app can legitimately have
// hundreds of source files bundled together), not a coverage limit.
const maxOriginalSources = 100

// Parse decodes body (a fetched .map file's own JSON content) into a
// SourceMap. Returns ok=false on any parse failure or when it carries
// no sources at all -- both common, harmless cases (the "sourcemap" URL
// actually returned an HTML error page, a redirect target, or a
// genuinely empty/malformed map) that callers should treat as "nothing
// to scan," never surfaced as an error.
func Parse(body string) (SourceMap, bool) {
	var sm SourceMap
	if err := json.Unmarshal([]byte(body), &sm); err != nil {
		return SourceMap{}, false
	}
	if len(sm.Sources) == 0 {
		return SourceMap{}, false
	}
	return sm, true
}

// OriginalSources pairs each of sm's Sources entries with its own
// SourcesContent, skipping any index whose content is missing (a
// sourcemap can legitimately embed content for SOME files while
// omitting it for others, e.g. third-party dependencies) or blank.
// Capped at maxOriginalSources, but a first-party (see
// IsThirdPartySourcePath) file is NEVER excluded by that cap unless
// there are more than maxOriginalSources first-party files alone (an
// unlikely edge case for a real app) -- found live (2026-10-01, a real
// target): its own sourcemap lists 680 total Sources, the overwhelming
// majority (93 of the 100 that had any embedded content at all) being
// node_modules dependencies; the OLD position-based cap (first N by
// array index, regardless of content) happened to keep this run's own
// config.ts inside the first 100 purely by luck of where the build
// tool placed it in the array -- a different build, or this same one
// ordered slightly differently, could just as easily have pushed a
// real first-party file (and whatever secret it holds) past the cap in
// favor of vendor library noise that will never matter.
func OriginalSources(sm SourceMap) map[string]string {
	firstParty := map[string]string{}
	thirdParty := map[string]string{}
	for i, path := range sm.Sources {
		if i >= len(sm.SourcesContent) {
			break
		}
		content := sm.SourcesContent[i]
		if strings.TrimSpace(content) == "" {
			continue
		}
		if IsThirdPartySourcePath(path) {
			if len(thirdParty) < maxOriginalSources {
				thirdParty[path] = content
			}
			continue
		}
		if len(firstParty) < maxOriginalSources {
			firstParty[path] = content
		}
	}
	out := firstParty
	for path, content := range thirdParty {
		if len(out) >= maxOriginalSources {
			break
		}
		out[path] = content
	}
	return out
}

