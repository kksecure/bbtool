// Package jslibs detects known-vulnerable JavaScript libraries the same
// way Retire.js does: identify a library + version from a <script>
// file's URL/filename/content (via the same regex-based extractors
// Retire.js ships), then look that version up against a vulnerability
// database for known CVEs affecting that version range.
//
// The database (jsrepository.json, embedded below) is a snapshot of
// Retire.js's own repository/jsrepository.json -- Copyright 2018 Erlend
// Oftedal, Apache License 2.0 (https://github.com/retirejs/retire.js).
// It's a point-in-time copy, not a live feed: new libraries/CVEs added
// to Retire.js after this snapshot was taken won't be detected until
// the embedded file is refreshed.
//
// A handful of Retire.js's content-matching patterns use JS regex
// backreferences (`\1`, `\2`, ...), which Go's RE2-based regexp engine
// cannot compile at all (a deliberate RE2 design limitation, not a bug
// here) -- those specific patterns are skipped at startup rather than
// failing the whole database load; see the "skipped" log line. This
// only affects a small minority of the most complex content-matching
// patterns for a few libraries; filename/URL matching and the vast
// majority of content patterns are unaffected.
package jslibs

import (
	"crypto/sha1"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
)

//go:embed jsrepository.json
var rawRepository []byte

const (
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Finding is one detected vulnerability: a specific library version,
// identified on a specific script, matched against one CVE/advisory.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	RawRequest  string

	// Component, Version, and CVE are the same detected-library-version
	// and matched-CVE data Title/Evidence already render as text, kept
	// here in structured form too -- callers that need to act on WHICH
	// library/version/CVE this is (rather than just display it), like
	// the active-exploitation engine gating a specific runtime hook to
	// only the exact CVE/version range it was built against, would
	// otherwise have to re-parse Title/Evidence's free-form text.
	Component string
	Version   string
	CVE       []string
}

// versionPlaceholder is Retire.js's own placeholder token inside its
// pattern strings, substituted with a permissive version-charset regex
// -- see replaceVersion in retirejs/retire.js's node/lib/retire.js.
const versionPlaceholder = "§§version§§"
const versionPattern = `[0-9][0-9.a-z_\-]+`

type identifiers struct {
	Summary  string   `json:"summary"`
	CVE      []string `json:"CVE"`
	GithubID string   `json:"githubID"`
}

type vulnerability struct {
	Below       string      `json:"below"`
	AtOrAbove   string      `json:"atOrAbove"`
	Excludes    []string    `json:"excludes"`
	Severity    string      `json:"severity"`
	CWE         []string    `json:"cwe"`
	Identifiers identifiers `json:"identifiers"`
	Info        []string    `json:"info"`
}

type rawExtractors struct {
	URI                []string          `json:"uri"`
	Filename           []string          `json:"filename"`
	Filecontent        []string          `json:"filecontent"`
	Filecontentreplace []string          `json:"filecontentreplace"`
	Hashes             map[string]string `json:"hashes"`
}

type rawComponent struct {
	NpmName         string          `json:"npmname"`
	Vulnerabilities []vulnerability `json:"vulnerabilities"`
	Extractors      rawExtractors   `json:"extractors"`
}

// compiledExtractors holds the same patterns as rawExtractors, but
// pre-compiled (with the version placeholder substituted) once at
// startup instead of on every scan.
type compiledExtractors struct {
	uri         []*regexp.Regexp
	filename    []*regexp.Regexp
	filecontent []*regexp.Regexp
	// filecontentreplace pairs a match pattern with its replacement
	// template (Retire.js encodes these as "/pattern/replacement/"
	// strings); the version is extracted by applying the replacement
	// to what the pattern matched, not by a capture group.
	filecontentreplace []replacePattern
	hashes             map[string]string // sha1 hex -> version
}

type replacePattern struct {
	re          *regexp.Regexp
	replacement string
}

type component struct {
	name       string
	npmName    string
	vulns      []vulnerability
	extractors compiledExtractors
}

var (
	components      []component
	skippedPatterns int
)

func init() {
	var raw map[string]rawComponent
	if err := json.Unmarshal(rawRepository, &raw); err != nil {
		log.Printf("jslibs: failed to parse embedded vulnerability database: %v", err)
		return
	}
	for name, rc := range raw {
		c := component{name: name, npmName: rc.NpmName, vulns: rc.Vulnerabilities}
		c.extractors.uri = compileAll(rc.Extractors.URI)
		// Filename patterns are matched whole-string (Retire.js's
		// scanFileName anchors with ^...$ against just the basename --
		// see splitAndMatchAll in node/lib/retire.js) -- anchored once
		// here at compile time rather than on every scan.
		c.extractors.filename = compileAllAnchored(rc.Extractors.Filename)
		c.extractors.filecontent = compileAll(rc.Extractors.Filecontent)
		c.extractors.filecontentreplace = compileReplaceAll(rc.Extractors.Filecontentreplace)
		c.extractors.hashes = rc.Extractors.Hashes
		components = append(components, c)
	}
	if skippedPatterns > 0 {
		log.Printf("jslibs: loaded %d libraries from the embedded database (%d detection pattern(s) skipped: Go's RE2 regex engine doesn't support JS backreferences)",
			len(components), skippedPatterns)
	}
}

func compileAll(patterns []string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		p = strings.ReplaceAll(p, versionPlaceholder, versionPattern)
		re, err := regexp.Compile(p)
		if err != nil {
			skippedPatterns++
			continue
		}
		out = append(out, re)
	}
	return out
}

func compileAllAnchored(patterns []string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		p = strings.ReplaceAll(p, versionPlaceholder, versionPattern)
		re, err := regexp.Compile("^" + p + "$")
		if err != nil {
			skippedPatterns++
			continue
		}
		out = append(out, re)
	}
	return out
}

// filecontentreplaceRe parses Retire.js's "/pattern/replacement/"
// encoding of a substitution-based extractor.
var filecontentreplaceRe = regexp.MustCompile(`^/(.*[^\\])/([^/]+)/$`)

func compileReplaceAll(patterns []string) []replacePattern {
	out := make([]replacePattern, 0, len(patterns))
	for _, p := range patterns {
		m := filecontentreplaceRe.FindStringSubmatch(p)
		if m == nil {
			skippedPatterns++
			continue
		}
		pattern := strings.ReplaceAll(m[1], versionPlaceholder, versionPattern)
		re, err := regexp.Compile(pattern)
		if err != nil {
			skippedPatterns++
			continue
		}
		out = append(out, replacePattern{re: re, replacement: m[2]})
	}
	return out
}

// detection is one identified library+version, before vulnerability lookup.
type detection struct {
	component string
	npmName   string
	version   string
}

// ScanScript identifies the library+version a script file is (from its
// URL and/or its content) and returns a Finding for every known
// vulnerability affecting that version. Detection tries, in order,
// filename matching, URL matching, content matching (including the
// substitution-style patterns), and finally an exact content-hash
// lookup -- mirroring Retire.js's own fallback chain -- and stops at
// the first method that identifies anything for a given library.
func ScanScript(scriptURL string, content []byte, rawReq string) []Finding {
	detections := detect(scriptURL, content)

	var out []Finding
	for _, d := range detections {
		out = append(out, vulnerabilitiesFor(d, scriptURL, rawReq)...)
	}
	return out
}

func detect(scriptURL string, content []byte) []detection {
	seen := map[string]bool{}
	var out []detection
	add := func(ds []detection) {
		for _, d := range ds {
			key := d.component + " " + d.version
			if !seen[key] {
				seen[key] = true
				out = append(out, d)
			}
		}
	}

	filename := scriptURL
	if idx := strings.LastIndexAny(scriptURL, "/\\"); idx >= 0 {
		filename = scriptURL[idx+1:]
	}
	add(matchFilename(filename))
	add(matchURI(scriptURL))

	normalized := strings.ReplaceAll(strings.ReplaceAll(string(content), "\r\n", "\n"), "\r", "\n")
	contentHits := matchFilecontent(normalized)
	if len(contentHits) == 0 {
		contentHits = matchFilecontentReplace(normalized)
	}
	if len(contentHits) == 0 {
		contentHits = matchHash(normalized)
	}
	add(contentHits)

	return out
}

func stripMinSuffix(version string) string {
	return strings.TrimSuffix(strings.TrimSuffix(version, "-min"), ".min")
}

func matchFilename(filename string) []detection {
	var out []detection
	for _, c := range components {
		for _, re := range c.extractors.filename {
			for _, m := range re.FindAllStringSubmatch(filename, -1) {
				if len(m) > 1 {
					out = append(out, detection{component: c.name, npmName: c.npmName, version: stripMinSuffix(m[1])})
				}
			}
		}
	}
	return out
}

func matchURI(uri string) []detection {
	var out []detection
	for _, c := range components {
		for _, re := range c.extractors.uri {
			for _, m := range re.FindAllStringSubmatch(uri, -1) {
				if len(m) > 1 {
					out = append(out, detection{component: c.name, npmName: c.npmName, version: stripMinSuffix(m[1])})
				}
			}
		}
	}
	return out
}

func matchFilecontent(content string) []detection {
	var out []detection
	for _, c := range components {
		for _, re := range c.extractors.filecontent {
			for _, m := range re.FindAllStringSubmatch(content, -1) {
				if len(m) > 1 {
					out = append(out, detection{component: c.name, npmName: c.npmName, version: stripMinSuffix(m[1])})
				}
			}
		}
	}
	return out
}

func matchFilecontentReplace(content string) []detection {
	var out []detection
	for _, c := range components {
		for _, rp := range c.extractors.filecontentreplace {
			for _, whole := range rp.re.FindAllString(content, -1) {
				version := rp.re.ReplaceAllString(whole, rp.replacement)
				out = append(out, detection{component: c.name, npmName: c.npmName, version: stripMinSuffix(version)})
			}
		}
	}
	return out
}

func matchHash(content string) []detection {
	sum := sha1.Sum([]byte(content))
	hexSum := hex.EncodeToString(sum[:])
	var out []detection
	for _, c := range components {
		if version, ok := c.extractors.hashes[hexSum]; ok {
			out = append(out, detection{component: c.name, npmName: c.npmName, version: version})
		}
	}
	return out
}

func vulnerabilitiesFor(d detection, scriptURL, rawReq string) []Finding {
	var comp *component
	for i := range components {
		if components[i].name == d.component {
			comp = &components[i]
			break
		}
	}
	if comp == nil {
		return nil
	}

	var out []Finding
	for _, v := range comp.vulns {
		if v.Below != "" && isAtOrAbove(d.version, v.Below) {
			continue
		}
		if v.AtOrAbove != "" && !isAtOrAbove(d.version, v.AtOrAbove) {
			continue
		}
		if containsString(v.Excludes, d.version) {
			continue
		}
		out = append(out, findingFor(d, v, scriptURL, rawReq))
	}
	return out
}

func findingFor(d detection, v vulnerability, scriptURL, rawReq string) Finding {
	summary := v.Identifiers.Summary
	if summary == "" {
		summary = "Known vulnerability"
	}
	title := fmt.Sprintf("Vulnerable JS library: %s %s -- %s", d.component, d.version, summary)

	var refs []string
	for _, cve := range v.Identifiers.CVE {
		refs = append(refs, "CVE-"+cve)
	}
	if v.Identifiers.GithubID != "" {
		refs = append(refs, v.Identifiers.GithubID)
	}
	refs = append(refs, v.Info...)

	desc := fmt.Sprintf("Detected %s version %s on %s, which matches a known vulnerability range", d.component, d.version, scriptURL)
	if v.Below != "" && v.AtOrAbove != "" {
		desc += fmt.Sprintf(" (%s <= version < %s)", v.AtOrAbove, v.Below)
	} else if v.Below != "" {
		desc += fmt.Sprintf(" (version < %s)", v.Below)
	} else if v.AtOrAbove != "" {
		desc += fmt.Sprintf(" (version >= %s)", v.AtOrAbove)
	}
	desc += ": " + summary + "."

	return Finding{
		Title:       title,
		Severity:    normalizeSeverity(v.Severity),
		Description: desc,
		Evidence:    strings.Join(refs, "\n"),
		URL:         scriptURL,
		RawRequest:  rawReq,
		Component:   d.component,
		Version:     d.version,
		CVE:         v.Identifiers.CVE,
	}
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "low":
		return SeverityLow
	default:
		return SeverityMedium
	}
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// splitVersionRe mirrors Retire.js's own version-segment splitter
// (`version.split(/[.\-]/g)` in node/lib/retire.js).
var splitVersionRe = regexp.MustCompile(`[.\-]`)

var digitsOnlyRe = regexp.MustCompile(`^[0-9]+$`)

// isAtOrAbove faithfully ports Retire.js's own comparator
// (isAtOrAbove in node/lib/retire.js): segments are compared
// numerically when both are purely numeric, lexically otherwise, and a
// numeric segment always outranks a non-numeric one at the same
// position. A missing segment (one version string has fewer parts)
// compares as 0, distinct from a segment that's present but empty.
func isAtOrAbove(version1, version2 string) bool {
	s1 := splitVersionRe.Split(version1, -1)
	s2 := splitVersionRe.Split(version2, -1)
	l := len(s1)
	if len(s2) > l {
		l = len(s2)
	}
	for i := 0; i < l; i++ {
		c1 := toComparable(s1, i)
		c2 := toComparable(s2, i)
		n1, ok1 := c1.(int)
		n2, ok2 := c2.(int)
		if ok1 != ok2 {
			return ok1 // a numeric segment always beats a non-numeric one
		}
		if ok1 {
			if n1 > n2 {
				return true
			}
			if n1 < n2 {
				return false
			}
		} else {
			str1, str2 := c1.(string), c2.(string)
			if str1 > str2 {
				return true
			}
			if str1 < str2 {
				return false
			}
		}
	}
	return true
}

func toComparable(segs []string, i int) any {
	if i >= len(segs) {
		return 0
	}
	s := segs[i]
	if digitsOnlyRe.MatchString(s) {
		n, err := strconv.Atoi(s)
		if err == nil {
			return n
		}
	}
	return s
}
