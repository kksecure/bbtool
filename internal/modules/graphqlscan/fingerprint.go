package graphqlscan

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"bbtool/internal/rawreq"
)

// IsGraphQLEndpoint sends the universal query `{__typename}` and confirms
// the response really is `{"data":{"__typename":"Query"}}`-shaped --
// GraphQL's own recommended way to confirm a URL hosts a GraphQL service
// before spending further requests on it (a bare 200/404 from a curated
// path guess alone isn't proof).
func IsGraphQLEndpoint(ctx context.Context, endpointURL string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewBufferString(`{"query":"query{__typename}"}`))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := newClient(ctx).Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
	if err != nil {
		return false
	}
	return strings.Contains(string(body), `"__typename"`) && strings.Contains(string(body), `"Query"`)
}

// engineSignature is one known GraphQL engine's distinctive response to
// the fingerprint probe below.
type engineSignature struct {
	name    string
	matches []string // any one substring appearing in the raw response body confirms this engine
}

// engineSignatures is a compact, extensible table of known engine error
// text for an intentionally-invalid `@deprecated` directive on a QUERY
// operation (`@deprecated` is spec-only valid on FIELD_DEFINITION/
// ENUM_VALUE, never on an operation itself, so every spec-compliant
// engine rejects it -- but each implementation phrases that rejection
// differently, which is exactly what graphw00f/InQL's engine
// fingerprinter keys on).
var engineSignatures = []engineSignature{
	{"Apollo Server", []string{`Directive "@deprecated" may not be used on QUERY`}},
	{"GraphQL Ruby", []string{`'@deprecated' can't be applied to queries`, "can't be applied to queries"}},
	{"graphql-java", []string{"MisplacedDirective", "not allowed to be used on QUERY"}},
	{"Hasura", []string{`"code":"validation-failed"`, "GraphQL-Engine"}},
	{"GraphQL Yoga / Envelop", []string{"GraphQLYogaError", "envelop"}},
	{"Ariadne (Python)", []string{"'deprecated' may not be used on query"}},
	{"Graphene (Python)", []string{"Directive 'deprecated' may not be used on query"}},
	{"WPGraphQL", []string{"wp-graphql", "WPGraphQL"}},
	{"Absinthe (Elixir)", []string{"Unknown directive \\\"deprecated\\\""}},
}

const engineFingerprintQuery = `{"query":"query bbtoolFingerprint @deprecated { __typename }"}`

// FingerprintEngine sends a deliberately invalid directive placement
// (the same technique InQL v6.1+ and graphw00f use) and matches the
// exact error text against a table of known GraphQL engine signatures.
// Knowing the backend engine lets a tester prioritize which known
// CVE-shaped weaknesses (default introspection behavior, depth limits,
// CSRF gaps, ...) are worth trying next. Returns an empty Finding when
// no known signature matched -- an unrecognized engine, or one that
// happens to accept the malformed directive outright, isn't itself
// noteworthy.
func FingerprintEngine(ctx context.Context, endpointURL string) Finding {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewBufferString(engineFingerprintQuery))
	if err != nil {
		return Finding{}
	}
	req.Header.Set("Content-Type", "application/json")
	rawReq := rawreq.Capture(req)
	resp, err := newClient(ctx).Do(req)
	if err != nil {
		return Finding{}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if err != nil {
		return Finding{}
	}
	// Match against the DECODED error text, not the raw wire JSON --
	// the raw bytes have backslash-escaped quotes inside the "message"
	// string (`\"@deprecated\"`), which would never match a signature
	// written with real quote characters.
	text := string(body)
	var parsed struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if json.Unmarshal(body, &parsed) == nil {
		for _, e := range parsed.Errors {
			text += "\n" + e.Message
		}
	}

	for _, sig := range engineSignatures {
		for _, m := range sig.matches {
			if strings.Contains(text, m) {
				return Finding{
					Title:    "GraphQL engine fingerprinted: " + sig.name,
					Severity: SeverityInfo, Exploited: true,
					Description: "Sending a query with an invalid directive placement (`@deprecated` on the operation itself, only ever " +
						"legal on a field/enum value per spec) produced error text matching " + sig.name + "'s known phrasing. Worth " +
						"cross-referencing this engine/version against known CVEs (e.g. the GraphQL Threat Matrix) and its default " +
						"behavior for introspection, depth limits, and CSRF handling.",
					Evidence: text,
					URL:      endpointURL, RawRequest: rawReq,
				}
			}
		}
	}
	return Finding{}
}
