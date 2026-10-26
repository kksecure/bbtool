// Package webenum performs native web enumeration on already-probed
// hosts: security header/cookie analysis, lightweight tech
// fingerprinting, and curated sensitive-file/path checks.
package webenum

import "bbtool/internal/modules/probe"

// Finding is a single observation produced by a webenum check.
// Severity is one of: info, low, medium, high.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	RawRequest  string
	Exploited   bool
}

const (
	SeverityInfo   = "info"
	SeverityLow    = "low"
	SeverityMedium = "medium"
	SeverityHigh   = "high"
)

// Analyze runs all native, non-networked checks against an already
// fetched probe.Result (header/cookie analysis + tech fingerprint).
// Sensitive-path checks are separate (CheckSensitivePaths) since they
// require their own outbound requests.
func Analyze(res probe.Result) (findings []Finding, tech []string) {
	findings = append(findings, analyzeHeaders(res)...)
	findings = append(findings, analyzeCookies(res)...)
	tech = fingerprint(res)
	return findings, tech
}
