// This file closes the gap graphqlscan.go's own package doc comment
// names explicitly: deeper per-argument fuzzing for injection classes
// other than ReDoS (redos.go). Rather than inventing new SQLi/SSTI/
// command-injection/NoSQLi detection logic from scratch -- and so a
// second, GraphQL-specific copy of hard-won false-positive safeguards
// to keep in sync with the originals forever -- this drives bbtool's
// existing, independently-vetted blindsqli/ssti/cmdinjection/nosqli
// engines through a GraphQL argument instead of a plain HTTP query
// parameter or JSON-body field. Each of those four packages exports a
// small TestWithFetcher-shaped entry point for exactly this purpose: a
// thin, request-shape-agnostic doorway into the SAME confirmation
// engine (error-based/boolean-blind/time-based for SQLi, payload-
// family-with-WAF-bypass-fallback for SSTI, marker-echo/timing-blind
// for command injection, boolean-blind/time-based MongoDB $where
// injection for nosqli) Test/TestAPIEndpoint already use for a query
// parameter or a documented REST endpoint field.
//
// Stored XSS via a GraphQL mutation argument is handled separately --
// see storedxss.go in this package, which drives storedxss's own
// "submit here, check everywhere else" engine instead of anything in
// this file. Reflected XSS through a GraphQL argument is NOT attempted
// anywhere in this package, and structurally can't be with
// reflectedxss's existing engine: its confirmation requires the
// response's Content-Type to look HTML-ish (a browser must be able to
// parse the marker as real markup) -- a GraphQL response is always
// application/json, so that check can never pass against the GraphQL
// response itself. This is an honest, structural limitation (there is
// no HTML-rendering GraphQL response to reflect into), not a gap to
// close later.
package graphqlscan

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"bbtool/internal/modules/blindsqli"
	"bbtool/internal/modules/cmdinjection"
	"bbtool/internal/modules/nosqli"
	"bbtool/internal/modules/ssti"
	"bbtool/internal/oob"
)

// maxInjectionTargets bounds how many (operation, field, argument)
// triples get run through the full SQLi/SSTI/command-injection battery
// per endpoint -- deliberately its own, separate budget from
// maxRedosTargets (redos.go): this battery costs more real requests per
// target (up to a baseline, 3 technique attempts, each with its own
// reproduction round) than the single-technique ReDoS check does, and
// the two features are independent -- one's budget should never need
// to change because the other's internals did.
const maxInjectionTargets = 10

// argTarget is schemaArgTargets' own flattened (operation, field,
// argument) triple -- deliberately a separate type from redos.go's
// redosTarget (never reused/renamed): coupling two independently-
// budgeted, independently-evolving features to one shared type would
// only ever make a future change to either one riskier for no benefit.
type argTarget struct {
	operation string // "query" or "mutation"
	field     string
	arg       string
}

// schemaArgTargets flattens schema's String-scalar-typed
// query/mutation arguments (see Schema.QueryArgs/MutationArgs' own doc
// comment in graphqlscan.go) into a bounded list of individual triples
// to probe -- the identical flattening redosTargets does for ReDoS,
// kept as its own small function rather than shared: the two features'
// own bounds (maxInjectionTargets vs maxRedosTargets) are independent
// by design, see maxInjectionTargets' own doc comment.
func schemaArgTargets(schema Schema, max int) []argTarget {
	var out []argTarget
	for field, args := range schema.QueryArgs {
		for _, arg := range args {
			out = append(out, argTarget{"query", field, arg})
		}
	}
	for field, args := range schema.MutationArgs {
		for _, arg := range args {
			out = append(out, argTarget{"mutation", field, arg})
		}
	}
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// buildArgQuery is buildRedosQuery's identical query-building shape
// (see that function's own doc comment for the %q-quoting rationale) --
// kept as its own copy rather than shared for the same independent-
// evolution reasoning schemaArgTargets' doc comment gives.
func buildArgQuery(operation, field, arg, value string) string {
	q := fmt.Sprintf(`%s bbtoolArgFuzz { %s(%s: %q) { __typename } }`, operation, field, arg, value)
	body, _ := json.Marshal(map[string]string{"query": q})
	return string(body)
}

// argFuzzBaselineValue is the harmless placeholder sent once per
// target before any real injection payload, both to validate the
// guessed `{ __typename }` selection set actually works for this
// field (see buildRedosQuery's sibling doc comment on the same, known
// limitation: a scalar-returning field rejects this shape outright,
// a possible false NEGATIVE never a false positive) and to serve as
// ssti.TestWithFetcher's own required baseline-response argument.
const argFuzzBaselineValue = "bbtool-argfuzz-baseline"

// TestArgumentInjection runs bbtool's existing SQLi (blindsqli), SSTI
// (ssti), and command-injection (cmdinjection) confirmation engines
// against every String-typed GraphQL query/mutation argument schema's
// introspection discovered -- the exact feature graphqlscan.go's own
// package doc comment names as intentionally not yet built. One
// endpoint-level HTTP client is used throughout (built fresh per call
// via postJSON, matching every other check in this package); extractSQL
// mirrors blindsqli.Test's own identically-named/purposed parameter
// (data extraction is opt-in, since it costs many more requests once a
// boolean-blind oracle is confirmed).
//
// Per target, each injection class is tried in turn and the first one
// to confirm anything stops further testing of THAT target (the same
// "don't keep attacking an already-proven-vulnerable point" discipline
// testInjectionPoint itself already uses internally for error-based/
// boolean-blind/time-based) -- SQLi first (the most common real-world
// shape for a resolver backed by a relational database), then SSTI,
// then command injection, then MongoDB $where (NoSQL) injection (see
// nosqli/wherejs.go's own doc comment for exactly why this -- not the
// bracket-notation technique nosqli.TestLoginBypass/TestAPIEndpoint
// use -- is the one NoSQL-injection technique that actually applies to
// a strictly-typed GraphQL String argument).
func TestArgumentInjection(ctx context.Context, endpointURL string, schema Schema, extractSQL bool, confirmer oob.Confirmer, onAttempt func(string)) []Finding {
	var out []Finding
	for _, t := range schemaArgTargets(schema, maxInjectionTargets) {
		if ctx.Err() != nil {
			return out
		}
		label := fmt.Sprintf("GraphQL %s %s(%s: ...)", t.operation, t.field, t.arg)

		baselineReqBody := buildArgQuery(t.operation, t.field, t.arg, argFuzzBaselineValue)
		_, baseRespBody, _, _, err := postJSON(ctx, endpointURL, baselineReqBody)
		if err != nil || !isSuccessfulGraphQLResponse(baseRespBody) {
			continue // wrong selection-set guess or the argument doesn't really exist -- skip either way, see buildRedosQuery's doc comment
		}

		fetchSQL := func(ctx context.Context, payload string) (status int, body string, rawReq string, err error) {
			status, respBody, rawReq, _, err := postJSON(ctx, endpointURL, buildArgQuery(t.operation, t.field, t.arg, payload))
			return status, string(respBody), rawReq, err
		}
		if f, ok := blindsqli.TestWithFetcher(ctx, argFuzzBaselineValue, label, endpointURL, extractSQL, fetchSQL, onAttempt); ok {
			out = append(out, Finding{
				Title: f.Title, Severity: f.Severity, Description: f.Description,
				Evidence: f.Evidence, URL: f.URL, Exploited: f.Exploited, RawRequest: f.RawRequest,
			})
			continue
		}

		sendSSTI := func(payload string) (respBody, rawReq string, err error) {
			_, body, rawReq, _, err := postJSON(ctx, endpointURL, buildArgQuery(t.operation, t.field, t.arg, payload))
			return string(body), rawReq, err
		}
		if sstiFindings := ssti.TestWithFetcher(ctx, string(baseRespBody), label, endpointURL, sendSSTI, onAttempt); len(sstiFindings) > 0 {
			for _, f := range sstiFindings {
				out = append(out, Finding{
					Title: f.Title, Severity: f.Severity, Description: f.Description,
					Evidence: f.Evidence, URL: f.URL, Exploited: f.Exploited, RawRequest: f.RawRequest,
				})
			}
			continue
		}

		getCmd := func(payload string) (body string, elapsed time.Duration, rawReq string, err error) {
			_, respBody, rawReq, elapsed, err := postJSON(ctx, endpointURL, buildArgQuery(t.operation, t.field, t.arg, payload))
			return string(respBody), elapsed, rawReq, err
		}
		if f := cmdinjection.TestWithFetcher(ctx, fmt.Sprintf("%s(%s: ...)", t.field, t.arg), endpointURL, getCmd, confirmer, onAttempt); f != nil {
			out = append(out, Finding{
				Title: f.Title, Severity: f.Severity, Description: f.Description,
				Evidence: f.Evidence, URL: f.URL, Exploited: f.Exploited, RawRequest: f.RawRequest,
			})
			continue
		}

		fetchNoSQL := func(ctx context.Context, payload string) (status int, body string, rawReq string, err error) {
			status, respBody, rawReq, _, err := postJSON(ctx, endpointURL, buildArgQuery(t.operation, t.field, t.arg, payload))
			return status, string(respBody), rawReq, err
		}
		if f, ok := nosqli.TestWhereInjectionWithFetcher(ctx, argFuzzBaselineValue, label, endpointURL, fetchNoSQL, onAttempt); ok {
			out = append(out, Finding{
				Title: f.Title, Severity: f.Severity, Description: f.Description,
				Evidence: f.Evidence, URL: f.URL, Exploited: f.Exploited, RawRequest: f.RawRequest,
			})
		}
	}
	return out
}
