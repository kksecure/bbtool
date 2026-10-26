// This file covers a generic Relay-style node(id: ...) resolver
// disclosing a field that requires authorization when reached through
// the SCHEMA'S NORMAL object-graph path, but not when reached through
// this generic id-lookup path instead -- generalized from HackerOne
// #978143 (HackerOne's own GraphQL API): an unauthenticated query
// against `node(id: "...")` for a real SurveyRatingItem ID returned its
// `private_comment` field, which should have required authorization.
// The root cause is architectural, not app-specific: a "node" resolver
// is usually implemented ONCE, generically, dispatching purely on the
// object ID's own encoded type -- it's easy for that one generic
// implementation to never re-apply the field-level authorization
// checks that only live on the "normal", type-specific resolver path.
package graphqlscan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// sensitiveFieldNameRe flags a field name that, by naming convention
// alone, suggests it should require authorization to read -- the same
// curated-keyword approach this project already uses for
// sensitiveMutationRe/sensitiveActionRe, since there's no schema-level
// "this field is private" flag GraphQL introspection exposes generically.
var sensitiveFieldNameRe = regexp.MustCompile(`(?i)private|internal|secret|confidential|restricted|password|credential|token(?:[^a-z]|$)|ssn|salary|apikey|api_key`)

const (
	// maxNoArgQueriesToProbe bounds how many zero-argument Query-type
	// fields get called while harvesting a real (typename, id) pair to
	// test node(id:) against -- most real schemas only have a handful
	// (viewer/me/currentUser-shaped fields), this is a generous ceiling
	// against a pathologically large schema.
	maxNoArgQueriesToProbe = 15
	// maxNodeTypesToTest bounds how many DISTINCT types (harvested from
	// the no-arg queries above) get an actual node(id:) disclosure
	// attempt -- keeps total request volume bounded regardless of how
	// many no-arg queries happen to all return objects of different
	// types.
	maxNodeTypesToTest = 10
)

// typeHarvest is one type this package harvested a genuine id for, plus
// the exact zero-argument query field it came from -- kept so
// TestNodeQueryFieldDisclosure can re-issue that SAME normal-path query
// later with the sensitive fields added, which is the other half of the
// differential check its own doc comment requires (see there).
type typeHarvest struct {
	id         string
	queryField string
}

// harvestTypedIDs calls each of schema.NoArgQueries (bounded) with a
// minimal `{ __typename id }` selection and returns every distinct
// (typename, id) pair actually returned -- a real id this package
// can safely reuse in a node(id:) query next, never a guessed one.
func harvestTypedIDs(ctx context.Context, client *http.Client, endpointURL string, schema Schema) map[string]typeHarvest {
	queries := schema.NoArgQueries
	if len(queries) > maxNoArgQueriesToProbe {
		queries = queries[:maxNoArgQueriesToProbe]
	}
	found := map[string]typeHarvest{} // typename -> {id, originating query field}
	for _, field := range queries {
		if ctx.Err() != nil {
			break
		}
		body := fmt.Sprintf(`{"query":"{ %s { __typename id } }"}`, field)
		_, respBody, _, _, err := postJSONWithClient(ctx, client, endpointURL, body)
		if err != nil {
			continue
		}
		var parsed struct {
			Data map[string]json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(respBody, &parsed); err != nil {
			continue
		}
		raw, ok := parsed.Data[field]
		if !ok || string(raw) == "null" {
			continue
		}
		var obj struct {
			Typename string `json:"__typename"`
			ID       string `json:"id"`
		}
		if err := json.Unmarshal(raw, &obj); err != nil || obj.Typename == "" || obj.ID == "" {
			continue
		}
		if _, have := found[obj.Typename]; !have {
			found[obj.Typename] = typeHarvest{id: obj.ID, queryField: field}
			if len(found) >= maxNodeTypesToTest {
				break
			}
		}
	}
	return found
}

// fetchNormalPathFields re-issues the SAME zero-argument query field a
// (typename, id) pair was harvested through, now asking for candidate
// fields too, and returns which of them come back with a real, non-null
// value on that NORMAL path. ok is false only when the request/parse
// itself failed -- distinct from "no fields disclosed" -- so a caller
// can tell "couldn't build a comparison point" apart from "compared, and
// nothing came back", and withhold judgment rather than misread a
// request failure as this type having no normal-path protection at all.
func fetchNormalPathFields(ctx context.Context, client *http.Client, endpointURL, queryField string, candidates []string) (disclosed map[string]bool, ok bool) {
	query := fmt.Sprintf(`{"query":"{ %s { __typename %s } }"}`, queryField, strings.Join(candidates, " "))
	_, respBody, _, _, err := postJSONWithClient(ctx, client, endpointURL, query)
	if err != nil {
		return nil, false
	}
	var parsed struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, false
	}
	raw, present := parsed.Data[queryField]
	disclosed = map[string]bool{}
	if !present || string(raw) == "null" {
		return disclosed, true // field present in schema, object itself absent this time -- no fields disclosed, still a valid (empty) comparison point
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, false
	}
	for _, f := range candidates {
		if v, has := obj[f]; has && string(v) != "null" {
			disclosed[f] = true
		}
	}
	return disclosed, true
}

// TestNodeQueryFieldDisclosure checks whether a generic node(id:)
// lookup returns a sensitive-looking field's REAL value, for a type
// this package could harvest a genuine id for via one of the schema's
// own zero-argument queries -- see this file's own doc comment for the
// real report this generalizes. Read-only (no mutation, no state
// change), so this runs unauthenticated like TestIntrospection/
// TestBatching, not gated behind any write-test opt-in.
//
// Never flags on the field merely EXISTING in the schema (visible via
// introspection alone) -- only an ACTUAL non-null value returned by a
// real node(id:) query counts. A null value, a GraphQL error, or "node"
// not being in the schema at all all correctly produce no finding.
func TestNodeQueryFieldDisclosure(ctx context.Context, endpointURL string, schema Schema) Finding {
	hasNodeQuery := false
	for _, q := range schema.Queries {
		if q == "node" {
			hasNodeQuery = true
			break
		}
	}
	if !hasNodeQuery {
		return Finding{}
	}

	client := newClient(ctx)
	typedIDs := harvestTypedIDs(ctx, client, endpointURL, schema)

	for typename, harvest := range typedIDs {
		if ctx.Err() != nil {
			break
		}
		var sensitive []string
		for _, f := range schema.Types[typename] {
			if f != "id" && sensitiveFieldNameRe.MatchString(f) {
				sensitive = append(sensitive, f)
			}
		}
		if len(sensitive) == 0 {
			continue
		}

		// The other half of the differential this file's own doc comment
		// requires: a field merely NAMED defensively (e.g. "internalNotes")
		// that was never actually access-controlled is extremely common,
		// and would otherwise misread as a bypass from node(id:) alone.
		// Only a field that's null/absent on this SAME object's normal,
		// type-specific query path but genuinely present via node(id:)
		// is real evidence the generic resolver skipped an authorization
		// check the normal path enforces.
		normalDisclosed, ok := fetchNormalPathFields(ctx, client, endpointURL, harvest.queryField, sensitive)
		if !ok {
			continue // couldn't build a comparison point -- absence of proof isn't presence of a bug
		}

		selection := strings.Join(sensitive, " ")
		query := fmt.Sprintf(`{"query":"{ node(id: %q) { %s } }"}`, harvest.id, selection)
		_, respBody, rawReq, _, err := postJSONWithClient(ctx, client, endpointURL, query)
		if err != nil {
			continue
		}
		var parsed struct {
			Data struct {
				Node map[string]json.RawMessage `json:"node"`
			} `json:"data"`
		}
		if err := json.Unmarshal(respBody, &parsed); err != nil || parsed.Data.Node == nil {
			continue
		}
		var disclosed []string
		for _, f := range sensitive {
			if normalDisclosed[f] {
				continue // already readable on the normal path -- not actually protected, node(id:) isn't bypassing anything
			}
			if raw, ok := parsed.Data.Node[f]; ok && string(raw) != "null" {
				disclosed = append(disclosed, fmt.Sprintf("%s=%s", f, raw))
			}
		}
		if len(disclosed) == 0 {
			continue // every sensitive-looking field came back null/absent via node(id:), or was equally reachable normally
		}

		return Finding{
			Title:    fmt.Sprintf("GraphQL node(id:) query discloses sensitive field(s) on type %s", typename),
			Severity: SeverityHigh, Exploited: true,
			Description: fmt.Sprintf("Querying the generic Relay-style node(id: %q) resolver for a real, harvested %s object "+
				"returned an actual, non-null value for %s -- confirmed absent/null for the SAME object via its normal, "+
				"type-specific query path (%s), so the generic node lookup is skipping a field-level permission check the "+
				"normal path enforces (HackerOne report #978143 is a real-world instance of exactly this: an unauthenticated "+
				"node(id:) query disclosed a SurveyRatingItem's private_comment field). Verify the field's intended access "+
				"level and whether this resolver path is missing an authorization check.",
				harvest.id, typename, strings.Join(disclosed, ", "), harvest.queryField),
			Evidence: strings.Join(disclosed, "; "),
			URL:      endpointURL, RawRequest: rawReq,
		}
	}
	return Finding{}
}
