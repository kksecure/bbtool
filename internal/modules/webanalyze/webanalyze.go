// Package webanalyze wraps the `webanalyze` binary
// (github.com/rverton/webanalyze), a Go-native reimplementation of
// Wappalyzer's own technology fingerprint database, to identify a
// target's real application-level tech stack (CMS, framework, JS
// libraries, analytics, ...) -- far beyond webenum's own
// header/cookie-substring fingerprint() heuristic, which only checks 4
// HTTP headers and ~11 cookie-name substrings and structurally can't
// see anything that only lives in the HTML body (a <meta
// name="generator"> tag, a JS framework's own marker, a bundler's asset
// path convention). Same optional-external-tool pattern already used
// for nmap/sqlmap/wpscan/nuclei in this project: Available() gates
// every call, and a missing binary degrades to "no extra signal", never
// a hard failure.
package webanalyze

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// ErrNotInstalled is returned when the webanalyze binary isn't on PATH.
var ErrNotInstalled = fmt.Errorf("webanalyze: binary not found on PATH")

// Available reports whether the webanalyze binary is installed.
func Available() bool {
	_, err := exec.LookPath("webanalyze")
	return err == nil
}

// appsFilename is webanalyze's OWN default technologies-definition
// filename and lookup convention (current directory, then executable
// directory, then home directory) -- keeping this exact name means
// Scan never needs to pass an explicit -apps flag pointing somewhere
// bbtool-specific; webanalyze finds its own database itself.
const appsFilename = "technologies.json"

// EnsureAppsDatabase downloads webanalyze's technologies.json signature
// database (via its own `-update` flag) into the current working
// directory if a copy isn't already there. Intended to be called once
// at server startup (see wpscan.Configure/dorking.Configure for the
// same one-time-setup pattern) -- failure is never fatal: without a
// database, Scan simply returns no matches, the same honest
// degrade-rather-than-crash behavior every other optional external tool
// in this project already has (wpscan not installed, no NVD key, no
// Google API key, ...).
func EnsureAppsDatabase(ctx context.Context) error {
	if !Available() {
		return ErrNotInstalled
	}
	if _, err := os.Stat(appsFilename); err == nil {
		return nil // already have one
	}
	cmd := exec.CommandContext(ctx, "webanalyze", "-update")
	return cmd.Run()
}

// techMatch/resultLine mirror the subset of webanalyze's own
// `-output json` per-host line schema this package actually consumes.
// Verified directly against the upstream source (webanalyze.go's
// Result/Match structs and cmd/webanalyze/main.go's json output-writing
// code, github.com/rverton/webanalyze), not guessed: each stdout line
// is one JSON object shaped {"hostname":"...","matches":[{"app":{...},
// "app_name":"...","matches":[[...]],"version":"..."}]}.
type techMatch struct {
	AppName string `json:"app_name"`
	Version string `json:"version"`
}

type resultLine struct {
	Hostname string      `json:"hostname"`
	Matches  []techMatch `json:"matches"`
}

// TechMatch is one detected app+version pair, exported for
// ScanDetailed's own callers (cvematch's real-CVE correlation needs the
// version; every other existing consumer only ever wanted the bare
// name, which Scan below still provides unchanged).
type TechMatch struct {
	Name    string
	Version string
}

// parseLineDetailed is parseLine's version-preserving sibling -- found
// live (2026-09-28): webanalyze's own JSON output already carries a
// "version" field per match (this file's own doc comment already
// confirmed it against the upstream schema), but nothing here ever
// extracted it, so cvematch's real-CVE correlation never saw any of
// webanalyze's much broader body-content-based tech+version detections
// (CMS, JS frameworks, generator meta tags) at all -- only whatever a
// handful of HTTP headers (Server/X-Powered-By/...) happened to also
// reveal. A real CVE on a detected-but-header-invisible product/version
// was silently never correlated.
func parseLineDetailed(raw string) []TechMatch {
	var line resultLine
	if err := json.Unmarshal([]byte(raw), &line); err != nil {
		return nil
	}
	var out []TechMatch
	for _, m := range line.Matches {
		if m.AppName != "" {
			out = append(out, TechMatch{Name: m.AppName, Version: strings.TrimSpace(m.Version)})
		}
	}
	return out
}

// parseLine extracts the matched app names from one line of
// webanalyze's `-output json` output. Returns nil (not an error) for a
// line that doesn't parse as this shape -- skipped, not fatal, the same
// tolerant-line-skipping discipline wpscan's own jsonl parsing uses.
func parseLine(raw string) []string {
	var names []string
	for _, m := range parseLineDetailed(raw) {
		names = append(names, m.Name)
	}
	return names
}

// Scan runs webanalyze against one host and returns the deduplicated,
// bare application names it matched (e.g. "WordPress", "React",
// "nginx") -- the same plain-string shape webenum.fingerprint's own
// output already has, so every existing consumer (fuzz.ExtensionsFor's
// exact-name lookup, the asset tech column, the live "N tech signal(s)"
// log line) accepts a merged result with zero changes on their end.
func Scan(ctx context.Context, targetURL string, onEvent func(string)) ([]string, error) {
	detailed, err := ScanDetailed(ctx, targetURL, onEvent)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(detailed))
	for _, m := range detailed {
		if seen[m.Name] {
			continue
		}
		seen[m.Name] = true
		out = append(out, m.Name)
	}
	return out, nil
}

// ScanDetailed is Scan's version-preserving sibling -- see TechMatch's
// own doc comment for why this exists. Deduplicates on the (name,
// version) pair, not name alone: webanalyze can legitimately report the
// same app matched via two different detection rules with the same
// version, which would otherwise show up twice.
func ScanDetailed(ctx context.Context, targetURL string, onEvent func(string)) ([]TechMatch, error) {
	if !Available() {
		return nil, ErrNotInstalled
	}
	if _, err := os.Stat(appsFilename); err != nil {
		return nil, fmt.Errorf("webanalyze: technologies database not found (call EnsureAppsDatabase first): %w", err)
	}

	if onEvent != nil {
		onEvent("running webanalyze against " + targetURL)
	}
	cmd := exec.CommandContext(ctx, "webanalyze", "-host", targetURL, "-output", "json", "-silent")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("webanalyze: stdout pipe: %w", err)
	}
	cmd.Stderr = nil // webanalyze writes "error: {host} {msg}" noise to stderr on a failed fetch -- non-fatal, just means no matches this run

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("webanalyze: start: %w", err)
	}

	type key struct{ name, version string }
	found := map[key]struct{}{}
	var order []TechMatch
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" {
			continue
		}
		for _, m := range parseLineDetailed(raw) {
			k := key{m.Name, m.Version}
			if _, dup := found[k]; dup {
				continue
			}
			found[k] = struct{}{}
			order = append(order, m)
		}
	}
	_ = cmd.Wait() // a non-zero exit doesn't invalidate whatever matches were already parsed from stdout

	return order, nil
}
