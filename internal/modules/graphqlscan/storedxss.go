// This file closes the XSS half of the gap this package's own doc
// comment and argfuzz.go name explicitly: argfuzz.go's own doc comment
// explains exactly why reflectedxss's existing TestWithFetcher can
// never be reused for a GraphQL response (always application/json,
// never the HTML-ish Content-Type reflectedxss' own confirmation
// requires) -- but the real-world exploit shape for a GraphQL argument
// carrying XSS is almost always the STORED, second-order one anyway: a
// mutation argument saved, then rendered unescaped somewhere else in
// the target's own UI, never the mutation's own JSON response. That is
// exactly the shape storedxss.TestWithSubmitter already proves for a
// REST PUT/PATCH/POST JSON body field (see its own doc comment) --
// nothing GraphQL-specific needs to be re-invented, only a submit
// closure that speaks GraphQL instead of REST JSON.
package graphqlscan

import (
	"context"
	"fmt"
	"net/http"

	"bbtool/internal/modules/storedxss"
	"bbtool/internal/modules/xssverify"
)

// maxStoredXSSTargets bounds how many (mutation field, argument) pairs
// get tried for stored XSS per GraphQL endpoint -- its own budget,
// separate from maxInjectionTargets (argfuzz.go): this check pays an
// extra real page fetch per otherPages entry on top of the mutation
// call itself (storedxss.TestWithSubmitter's own "check everywhere
// else" cost), so a smaller cap keeps per-endpoint cost bounded even
// against a schema with many mutations.
const maxStoredXSSTargets = 8

// TestMutationStoredXSS drives storedxss's own, already-vetted stored/
// second-order XSS engine through every String-scalar-typed GraphQL
// MUTATION argument schema's introspection discovered. Query arguments
// are deliberately NOT tried here (unlike argfuzz.go's SQLi/SSTI/
// command-injection fuzzing, which tries both query and mutation
// arguments): a query argument only ever filters/searches data already
// in the system, it never persists anything new for a stored check to
// later find rendered elsewhere -- that shape is reflected XSS, the
// documented separate gap argfuzz.go's own doc comment names (a
// GraphQL response's Content-Type can never satisfy reflectedxss' own
// HTML-ish check). A MUTATION argument, in contrast, is specifically
// how a GraphQL API persists a value at all -- the exact shape
// storedxss.TestWithSubmitter already proves for a REST body field.
//
// otherPages is the same already-crawled page list every other stored-
// XSS/second-order check in this project reuses (see
// storedxss.Test/TestAPIEndpoint's own callers in scan.go) -- bbtool's
// crawl is a single pass, so this can only check pages already known
// before the mutation runs, the same honestly-scoped limitation
// storedxss's own package doc comment states.
func TestMutationStoredXSS(ctx context.Context, client *http.Client, endpointURL string, schema Schema, otherPages []string, verifier *xssverify.Verifier, onAttempt func(string)) []Finding {
	var out []Finding
	tried := 0
	for field, args := range schema.MutationArgs {
		for _, arg := range args {
			if ctx.Err() != nil {
				return out
			}
			if tried >= maxStoredXSSTargets {
				return out
			}
			tried++

			baselineReqBody := buildArgQuery("mutation", field, arg, argFuzzBaselineValue)
			_, baseRespBody, _, _, err := postJSONWithClient(ctx, client, endpointURL, baselineReqBody)
			if err != nil || !isSuccessfulGraphQLResponse(baseRespBody) {
				continue // wrong selection-set guess or the argument doesn't really exist -- see buildRedosQuery's doc comment
			}

			submit := func(payload string) (status int, rawReq string, err error) {
				status, _, rawReq, _, err = postJSONWithClient(ctx, client, endpointURL, buildArgQuery("mutation", field, arg, payload))
				return status, rawReq, err
			}
			label := fmt.Sprintf("the %q argument of GraphQL mutation %s (every other argument held at a realistic baseline value)", arg, field)
			for _, f := range storedxss.TestWithSubmitter(ctx, client, "GraphQL mutation argument", label, endpointURL, otherPages, verifier, submit, onAttempt) {
				out = append(out, Finding{
					Title: f.Title, Severity: f.Severity, Description: f.Description,
					Evidence: f.Evidence, URL: f.URL, Exploited: f.Exploited, RawRequest: f.RawRequest,
					Screenshot: f.Screenshot,
				})
			}
		}
	}
	return out
}
