// Package xpathinjection detects XPath (XQuery predicate) injection: a
// parameter whose value the server splices into an XPath expression --
// almost always a predicate like //user[name/text()='INPUT'] -- without
// escaping the string delimiter, so an attacker can break out of the
// quoted literal and inject boolean logic. PortSwigger has NO lab for
// this class (theory-only topic), so detection is validated against a
// real XPath-predicate evaluator in the package tests.
//
// False positives are designed out by the shared boolinject oracle: a
// matched TRUE/FALSE breakout pair must produce a reproducible response
// differential, reflection is stripped before comparison, and a NEUTRAL
// control (the same payload with its breakout quote removed, so it stays
// inside the string literal and matches nothing) must collapse the
// differential back to the FALSE branch. A plain reflector, a stray
// quote causing a generic 500, or any non-XPath backend cannot satisfy
// all gates at once.
package xpathinjection

import (
	"context"
	"strings"

	"bbtool/internal/boolinject"
	"bbtool/internal/oracle"
)

const SeverityHigh = "high"

// Finding is one confirmed XPath injection.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// Fetcher runs one request with the given raw parameter value (used by
// the package tests; scans go through boolinject.Scan).
type Fetcher func(ctx context.Context, value string) (status int, body string, rawReq string, err error)

// templates cover the single- and double-quote string-literal contexts.
// TRUE breaks out and ORs an always-true comparison; FALSE ORs an
// always-false one; Neutral drops the breakout quote so the whole value
// stays a literal string (matching nothing) -- collapsing to FALSE on a
// genuinely vulnerable target and proving the quote breakout, not the
// characters, is what moved the response.
var templates = []boolinject.Template{
	{
		Name:    "single-quote breakout OR",
		True:    "' or '1'='1",
		False:   "' or '1'='2",
		Neutral: "z or z1z=z1",
	},
	{
		Name:    "double-quote breakout OR",
		True:    `" or "1"="1`,
		False:   `" or "1"="2`,
		Neutral: "z or z1z=z1",
	},
}

// Confirm runs the shared gated boolean-injection oracle against one
// injection point with the XPath templates.
func Confirm(ctx context.Context, fetch Fetcher, onAttempt func(string)) (string, bool) {
	bf := func(ctx context.Context, value string) (oracle.Sample, error) {
		st, body, _, err := fetch(ctx, value)
		if err != nil {
			return oracle.Sample{}, err
		}
		return oracle.Sample{Status: st, Body: body}, nil
	}
	return boolinject.Confirm(ctx, bf, templates, onAttempt)
}

// BuildFinding assembles a standard Finding for a confirmed injection.
func BuildFinding(paramName, pointLabel, confirmedTemplate, testURL, rawReq string) Finding {
	return Finding{
		Title:    "XPath injection via " + pointLabel + " \"" + paramName + "\"",
		Severity: SeverityHigh,
		Description: "The value of " + pointLabel + " \"" + paramName + "\" is spliced into an XPath expression without escaping " +
			"the string delimiter. A matched TRUE/FALSE breakout pair (" + confirmedTemplate + ") produced a reproducible response " +
			"differential, while the same characters with the breakout quote removed did not -- proving the server evaluates " +
			"attacker-controlled XPath syntax. This allows authentication bypass and blind extraction of the backing XML document.",
		Evidence:   "Confirmed boolean XPath injection (template: " + confirmedTemplate + "); neutral control collapsed the differential.",
		URL:        testURL,
		Exploited:  true,
		RawRequest: rawReq,
	}
}

// LooksLikeXPathParam is a cheap optional pre-filter (not required for
// correctness; the gated oracle is the real guard).
func LooksLikeXPathParam(name string) bool {
	n := strings.ToLower(name)
	for _, k := range []string{"user", "name", "search", "query", "id", "lookup", "xml", "node", "path", "login", "email"} {
		if strings.Contains(n, k) {
			return true
		}
	}
	return false
}
