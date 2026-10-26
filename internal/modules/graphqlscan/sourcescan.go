// This file covers "Discovering Exposed GraphQL Structures": when
// introspection is disabled, a client-side JS bundle commonly still
// contains the literal query/mutation strings it sends (a bundler
// inlining a .graphql/.gql file, or a hand-written query string in a
// fetch/apollo-client call) -- scanning already-fetched script bodies
// for these costs no extra requests and can reveal operations, and
// therefore fields, an attacker would otherwise have to guess blindly.
package graphqlscan

import (
	"regexp"
	"sort"
)

// operationRe matches a GraphQL operation definition
// (query/mutation/subscription NAME { ... or an anonymous query{...})
// appearing literally in JS source -- the same signal the "Sources"
// tab / "file:* query" search technique looks for manually.
var operationRe = regexp.MustCompile(`\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)\s*[({]`)

// ScanScriptForOperations returns the distinct named GraphQL operations
// (query/mutation/subscription NAME) found literally in content --
// intended to be called on script bodies already fetched for other
// checks (jslibs, cloudstorage, ...), never as a reason to fetch
// anything extra on its own.
func ScanScriptForOperations(content string) []string {
	matches := operationRe.FindAllStringSubmatch(content, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range matches {
		label := m[1] + " " + m[2]
		if !seen[label] {
			seen[label] = true
			out = append(out, label)
		}
	}
	sort.Strings(out)
	return out
}

// FindingForExposedOperations builds an informational Finding when
// ScanScriptForOperations found at least one operation -- kept
// separate from the scan function itself so a caller that wants to
// accumulate operations across many script bodies before reporting
// once per host can do so.
func FindingForExposedOperations(sourceURL string, operations []string) Finding {
	if len(operations) == 0 {
		return Finding{}
	}
	evidence := operations[0]
	for _, o := range operations[1:] {
		evidence += ", " + o
	}
	return Finding{
		Title:    "GraphQL query/mutation names exposed in client-side JavaScript",
		Severity: SeverityInfo, Exploited: true,
		Description: "Client-side script source contains literal GraphQL operation definitions (query/mutation/subscription " +
			"names), independent of whether server-side introspection is enabled. This hands over real operation names -- " +
			"and the field selections used with each -- as a starting point, useful even against an endpoint that has " +
			"introspection fully disabled.",
		Evidence: evidence,
		URL:      sourceURL,
	}
}
