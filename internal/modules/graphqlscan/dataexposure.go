// This file wires dataexposure's existing excessive-data-exposure
// classification (see that package's own doc comment for the two-signal
// false-positive-avoidance rule it applies) against GraphQL, which had
// zero coverage: dataexposure's walkJSON was already structurally
// capable of catching a leaking GraphQL response, it was simply never
// invoked against one -- every other call site in this project only
// loops the generic REST apischema.Endpoint list. No new classification
// logic lives here, only the GraphQL-shaped fetch (an ordinary,
// zero-argument read query -- no injection, no mutation) that hands its
// result to dataexposure.ClassifyJSONBody unchanged.
package graphqlscan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"bbtool/internal/modules/dataexposure"
)

// maxNoArgQueriesForDataExposure bounds how many zero-argument
// Query-type fields get probed -- same ceiling and same reasoning as
// nodequery.go's maxNoArgQueriesToProbe.
const maxNoArgQueriesForDataExposure = 15

// TestDataExposure probes a bounded set of the schema's own ordinary,
// zero-argument Query-type fields (schema.NoArgQueries) for excessive
// data exposure. For each one, it first asks only for __typename (safe
// against any field, object or scalar) to learn the real type without
// guessing, then requests that type's own full field list in one
// query. A type whose field list happens to include a nested-object
// field will make that one batched query fail GraphQL validation
// entirely (a pre-existing, accepted limitation this package already
// has elsewhere -- see nodequery.go's own identical tradeoff) -- in
// that case this falls back to requesting ONLY the fields
// dataexposure.LooksSensitiveFieldName flags, which are virtually
// always plain scalars in real-world schemas (nobody models a
// password/token/secret as a nested object type) and so are very
// unlikely to hit the same problem.
//
// Read-only and unauthenticated-safe, like TestIntrospection/
// TestNodeQueryFieldDisclosure -- never gated behind hasAuth.
func TestDataExposure(ctx context.Context, endpointURL string, schema Schema, onAttempt func(string)) []dataexposure.Finding {
	queries := schema.NoArgQueries
	if len(queries) > maxNoArgQueriesForDataExposure {
		queries = queries[:maxNoArgQueriesForDataExposure]
	}
	client := newClient(ctx)
	seenTypes := map[string]bool{}
	var out []dataexposure.Finding

	for _, field := range queries {
		if ctx.Err() != nil {
			break
		}
		typename, ok := probeFieldTypename(ctx, client, endpointURL, field)
		if !ok || typename == "" || seenTypes[typename] {
			continue
		}
		seenTypes[typename] = true

		fields := schema.Types[typename]
		if len(fields) == 0 {
			continue
		}
		if onAttempt != nil {
			onAttempt(fmt.Sprintf("checking %s (type %s) for excessive data exposure", field, typename))
		}

		if findings, ok := fetchAndClassify(ctx, client, endpointURL, field, fields); ok {
			out = append(out, findings...)
			continue
		}

		var sensitive []string
		for _, f := range fields {
			if dataexposure.LooksSensitiveFieldName(f) {
				sensitive = append(sensitive, f)
			}
		}
		if len(sensitive) == 0 {
			continue
		}
		if findings, ok := fetchAndClassify(ctx, client, endpointURL, field, sensitive); ok {
			out = append(out, findings...)
		}
	}
	return out
}

// probeFieldTypename calls field with a `{ __typename }` selection --
// valid GraphQL regardless of whether field resolves to an object or a
// scalar is moot here, since a scalar field simply rejects the
// selection set and the request still succeeds at the HTTP layer with
// a GraphQL-level error, which is indistinguishable from "not an
// object" for this package's purposes: both correctly yield ok=false
// below via the missing data[field] key.
func probeFieldTypename(ctx context.Context, client *http.Client, endpointURL, field string) (string, bool) {
	query := fmt.Sprintf(`{"query":"{ %s { __typename } }"}`, field)
	_, respBody, _, _, err := postJSONWithClient(ctx, client, endpointURL, query)
	if err != nil {
		return "", false
	}
	var parsed struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", false
	}
	raw, present := parsed.Data[field]
	if !present || string(raw) == "null" {
		return "", false
	}
	var obj struct {
		Typename string `json:"__typename"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", false
	}
	return obj.Typename, obj.Typename != ""
}

// fetchAndClassify requests field with the given flat selection set and
// hands the raw per-field response object to dataexposure's own
// classifier. ok is false only when the request/query itself failed
// (network error, or a GraphQL validation error such as a nested-object
// field needing its own sub-selection) -- distinct from "succeeded but
// found nothing" -- so TestDataExposure can tell the two apart and
// decide whether its narrower fallback selection is worth trying.
func fetchAndClassify(ctx context.Context, client *http.Client, endpointURL, field string, selectFields []string) ([]dataexposure.Finding, bool) {
	selection := strings.Join(selectFields, " ")
	query := fmt.Sprintf(`{"query":"{ %s { %s } }"}`, field, selection)
	_, respBody, rawReq, _, err := postJSONWithClient(ctx, client, endpointURL, query)
	if err != nil {
		return nil, false
	}
	var parsed struct {
		Data   map[string]json.RawMessage `json:"data"`
		Errors []json.RawMessage          `json:"errors"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, false
	}
	raw, present := parsed.Data[field]
	if !present {
		return nil, len(parsed.Errors) == 0 // field absent with no GraphQL errors reported is a genuine (if odd) empty result, not a failure
	}
	if string(raw) == "null" {
		return nil, true
	}
	return dataexposure.ClassifyJSONBody(raw, endpointURL, "POST", rawReq), true
}
