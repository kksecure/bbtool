// Package ldapinjection detects LDAP search-filter injection: a
// parameter whose value the server splices into an LDAP filter string
// (RFC 4515) without escaping the filter metacharacters ( ) * \ & | !
// and NUL. PortSwigger has NO lab for this class (it is a theory-only
// topic), so detection here is validated against a real LDAP-filter
// evaluator in the package tests rather than a lab.
//
// FALSE POSITIVES ARE DESIGNED OUT, the same way blindsqli's boolean
// oracle is: a finding fires ONLY when a matched TRUE/FALSE filter-
// injection pair produces a reproducible response differential AND an
// LDAP-ESCAPED control (identical characters, but with the
// metacharacters percent/backslash-escaped so they are inert as filter
// syntax) collapses that differential back to the FALSE branch. That
// escaped control is the key guard: if a plain string of the same
// characters already changed the response, the change was never driven
// by LDAP filter semantics and nothing is reported. A simple reflected
// "*" that an app happens to treat as a wildcard, a generic 500 on a
// stray ")", or any non-LDAP backend can never satisfy all three gates
// at once.
package ldapinjection

import (
	"context"
	"strings"

	"bbtool/internal/boolinject"
	"bbtool/internal/oracle"
)

const (
	SeverityHigh = "high"
)

// Finding is one confirmed LDAP injection.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// Fetcher runs one request with the given raw parameter value and
// returns a coarse response signature. The caller owns how the value is
// delivered (query param, form field, JSON field); this package only
// decides WHICH values to send and how to interpret the differential.
type Fetcher func(ctx context.Context, value string) (status int, body string, rawReq string, err error)

// templates covers the two dominant real filter shapes: a substring/
// exact search `(attr=...INPUT...)` and a boolean-AND-wrapped filter
// `(&(attr=INPUT)...)`. Each is built so TRUE widens the filter to match
// everything and FALSE narrows it to match nothing; Neutral is the TRUE
// payload with every LDAP metacharacter escaped per RFC 4515 (\2a \28
// \29 \5c), so a correctly-escaping app treats it as a literal string
// and it collapses to the FALSE branch. Every template is independently
// gated by boolinject.Confirm, so an extra template can only ever ADD a
// fully-verified detection, never weaken the others.
var templates = []boolinject.Template{
	{
		Name:    "objectClass widen/narrow",
		True:    "*)(objectClass=*",
		False:   "*)(objectClass=bbtoolNoSuchClass9z7",
		Neutral: `\2a\29\28objectClass=\2a`,
	},
	{
		Name:    "always-true / always-false OR",
		True:    "*))(|(cn=*",
		False:   "*))(|(cn=bbtoolNoSuchCN9z7",
		Neutral: `\2a\29\29\28|\28cn=\2a`,
	},
	{
		Name:    "wildcard vs impossible exact",
		True:    "*",
		False:   "bbtoolNoSuchValue9z7qx",
		Neutral: `\2a`,
	},
}

// Confirm runs the shared gated boolean-injection oracle
// (boolinject.Confirm: reflection-strip, throttle guard, TRUE/FALSE
// split, LDAP-escaped-neutral-collapses-to-FALSE, determinism) against
// one injection point. The caller supplies fetch; this package sends
// only benign probe values (no destructive payloads).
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
		Title:    "LDAP injection via " + pointLabel + " \"" + paramName + "\"",
		Severity: SeverityHigh,
		Description: "The value of " + pointLabel + " \"" + paramName + "\" is spliced into an LDAP search filter without " +
			"escaping the RFC 4515 metacharacters. A matched TRUE/FALSE filter-injection pair (" + confirmedTemplate + ") produced a " +
			"reproducible result-set differential, while the same characters LDAP-escaped did not -- proving the server evaluates " +
			"attacker-controlled filter syntax. This allows authentication bypass and blind extraction of directory contents.",
		Evidence:   "Confirmed boolean LDAP filter injection (template: " + confirmedTemplate + "); escaped-control collapsed the differential.",
		URL:        testURL,
		Exploited:  true,
		RawRequest: rawReq,
	}
}

// LooksLikeLDAPParam is an optional, cheap pre-filter a caller may use
// to prioritise obviously-directory-shaped parameters (username, uid,
// search, cn, mail...). It is NOT required for correctness -- the gated
// oracle is the real guard -- but lets a scan spend its probe budget on
// the likeliest points first.
func LooksLikeLDAPParam(name string) bool {
	n := strings.ToLower(name)
	for _, k := range []string{"user", "uid", "login", "search", "query", "name", "cn", "mail", "email", "account", "member", "group", "ou", "dn"} {
		if strings.Contains(n, k) {
			return true
		}
	}
	return false
}
