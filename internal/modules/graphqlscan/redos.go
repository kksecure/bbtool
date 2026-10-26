// This file covers ReDoS (Regular Expression Denial of Service)
// detection via a GraphQL query/mutation argument's VALUE -- a
// distinct technique from dos.go's structural DoS checks (alias/
// batch/directive/field-count overloading, circular fragments), which
// never depend on any particular business-logic field existing. This
// instead needs a real String-typed argument to test (discovered via
// introspection, see Schema.QueryArgs/MutationArgs in graphqlscan.go),
// and probes its VALUE the same way this project's other blind,
// timing-based checks work (cmdinjection's/log4shell's blind probes):
// a server-side regex match/validation/normalization step against
// user input is invisible from the response shape alone, so only an
// abnormal processing delay reveals it.
//
// Matches a real disclosed bug (HackerOne: "ReDoS at wiki.cs.money
// graphQL endpoint") -- a `search(q: "...")`-shaped query argument fed
// into a catastrophically-backtracking regex.
//
// Same false-positive discipline as every other timing-based check in
// this project: an absolute floor on the timing gap (not just a
// ratio), and the identical probe repeated on a fresh request before
// ever reporting Exploited:true, so ordinary server load/GC jitter
// can't produce a false positive on its own.
//
// Known limitation: the probe query always requests `{ __typename }`
// as the field's selection set, which is only valid GraphQL if the
// field's own return type is an object (or a list of objects) -- a
// String-argument field that itself returns a plain scalar (a Boolean
// "found" flag, say) will reject this query shape outright as invalid,
// before the argument's value is ever evaluated. That's a possible
// false NEGATIVE (a genuinely vulnerable scalar-returning field goes
// untested), never a false positive: a rejected/malformed query fails
// validation near-instantly, indistinguishable in timing from a safe
// value.
package graphqlscan

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// minRedosTimingGap is a var, not a const, purely so tests can shrink
// it (a real vulnerable target's own backtracking delay really can
// take several real seconds) without needing a slow multi-second test
// by default -- production code never changes it.
var minRedosTimingGap = 4 * time.Second

// redosBaselineVarianceFloor mirrors blindsqli/timebased.go's
// sqlBaselineVarianceFloor -- see that file's doc comment for the exact
// live false positive this closes (found and fixed in
// cmdinjection.go/blindsqli.go, 2026-09-09): a target whose own baseline
// latency is simply volatile can, by coincidence, make a general
// slowdown look like a reproducible confirmation if the confirmation
// round trusts a STALE baseline sample captured before the probe even
// started. A var, not a const, for the same test-tuning reason as
// minRedosTimingGap.
var redosBaselineVarianceFloor = 2 * time.Second

// maxRedosTargets bounds how many (operation, field, argument) triples
// get probed per endpoint -- each one costs 2-4 real requests (a
// baseline plus one or two payload attempts, doubled again if
// confirming), so this keeps the total request count for a schema with
// many string arguments reasonable.
const maxRedosTargets = 15

// redosPayloads are attack strings well-known (PayloadsAllTheThings'
// Regular Expression Denial of Service cheatsheet) to trigger
// catastrophic/polynomial backtracking against a naive "evil regex"
// shape like (a+)+, ([a-zA-Z]+)*, (a|aa)+, or (a|a?)+: a long run of a
// repeated character, followed by one character that can't possibly
// complete the match, forces the engine to explore an exponential
// number of ways to backtrack before it can conclude the match fails.
var redosPayloads = []string{
	strings.Repeat("a", 40) + "!",
	strings.Repeat("a", 35) + "!" + strings.Repeat("a", 5),
}

type redosTarget struct {
	operation string // "query" or "mutation"
	field     string
	arg       string
}

// redosTargets flattens schema.QueryArgs/MutationArgs into a bounded
// list of individual (operation, field, argument) triples to probe.
func redosTargets(schema Schema) []redosTarget {
	var out []redosTarget
	for field, args := range schema.QueryArgs {
		for _, arg := range args {
			out = append(out, redosTarget{"query", field, arg})
		}
	}
	for field, args := range schema.MutationArgs {
		for _, arg := range args {
			out = append(out, redosTarget{"mutation", field, arg})
		}
	}
	if len(out) > maxRedosTargets {
		out = out[:maxRedosTargets]
	}
	return out
}

func buildRedosQuery(operation, field, arg, value string) string {
	q := fmt.Sprintf(`%s bbtoolRedos { %s(%s: %q) { __typename } }`, operation, field, arg, value)
	body, _ := json.Marshal(map[string]string{"query": q})
	return string(body)
}

func isRedosDelayed(baseline, candidate, gapFloor time.Duration) bool {
	return candidate-baseline >= gapFloor
}

func redosAbsDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// TestArgumentReDoS tests each String-typed query/mutation argument
// schema's introspection discovered (see graphqlscan.go) for
// catastrophic-backtracking regex processing.
func TestArgumentReDoS(ctx context.Context, endpointURL string, schema Schema, onAttempt func(string)) []Finding {
	var out []Finding
	for _, t := range redosTargets(schema) {
		if ctx.Err() != nil {
			return out
		}
		if f := testOneArgReDoS(ctx, endpointURL, t, onAttempt); f != nil {
			out = append(out, *f)
		}
	}
	return out
}

func testOneArgReDoS(ctx context.Context, endpointURL string, t redosTarget, onAttempt func(string)) *Finding {
	baselineBody := buildRedosQuery(t.operation, t.field, t.arg, "bbtool-redos-baseline")
	_, baseRespBody, _, baseElapsed, err := postJSON(ctx, endpointURL, baselineBody)
	if err != nil {
		return nil
	}
	if !isSuccessfulGraphQLResponse(baseRespBody) {
		return nil // wrong shape guess (bad selection set, argument doesn't really exist, etc.) -- skip either way
	}

	for _, payload := range redosPayloads {
		if ctx.Err() != nil {
			return nil
		}
		body := buildRedosQuery(t.operation, t.field, t.arg, payload)
		if onAttempt != nil {
			onAttempt(fmt.Sprintf("trying ReDoS payload in %s %s(%s: ...) at %s", t.operation, t.field, t.arg, endpointURL))
		}
		_, _, rawReq, elapsed, err := postJSON(ctx, endpointURL, body)
		if err != nil {
			continue
		}
		if !isRedosDelayed(baseElapsed, elapsed, minRedosTimingGap) {
			continue
		}

		if onAttempt != nil {
			onAttempt(fmt.Sprintf("trying the same ReDoS payload again against %s %s(%s: ...) to confirm (not a one-off timing fluke)", t.operation, t.field, t.arg))
		}
		confirmed := false
		if ctx.Err() == nil {
			freshBaseBody := buildRedosQuery(t.operation, t.field, t.arg, "bbtool-redos-baseline")
			_, freshBaseRespBody, _, freshBaseElapsed, freshErr := postJSON(ctx, endpointURL, freshBaseBody)
			_, _, _, elapsed2, err2 := postJSON(ctx, endpointURL, body)
			// Both the fresh baseline and the confirmation payload must
			// succeed, AND the fresh baseline must be reasonably consistent
			// with the ORIGINAL baseline (see redosBaselineVarianceFloor's
			// doc comment) before the second delay is trusted as
			// reproducing the SAME vulnerability -- a general slowdown
			// affecting every request equally (server load, GC pause,
			// network jitter) moves the baseline too, and can otherwise
			// fool this round into "confirming" a regex that never actually
			// backtracked.
			if freshErr == nil && err2 == nil && isSuccessfulGraphQLResponse(freshBaseRespBody) &&
				redosAbsDuration(freshBaseElapsed-baseElapsed) < redosBaselineVarianceFloor {
				confirmBaseElapsed := freshBaseElapsed
				if baseElapsed > confirmBaseElapsed {
					confirmBaseElapsed = baseElapsed
				}
				confirmed = isRedosDelayed(confirmBaseElapsed, elapsed2, minRedosTimingGap)
			}
		}

		title := fmt.Sprintf("Possible ReDoS via %s argument on %s.%s(%s: ...)", t.operation, t.operation, t.field, t.arg)
		desc := fmt.Sprintf("Submitting a value shaped to trigger catastrophic regex backtracking (%d characters ending in a "+
			"non-matching one) into the %q argument of %s %s took %s to respond, vs %s for a harmless baseline value -- the "+
			"standard signal that this argument's value is fed into a vulnerable regular expression (validation, normalization, "+
			"a search/matching feature) somewhere in the request pipeline. A single request like this can tie up a worker "+
			"thread/process for seconds to minutes depending on payload length.",
			len(payload), t.arg, t.operation, t.field, elapsed.Round(time.Millisecond), baseElapsed.Round(time.Millisecond))
		if confirmed {
			title = fmt.Sprintf("ReDoS confirmed via %s argument on %s.%s(%s: ...), reproduced twice", t.operation, t.operation, t.field, t.arg)
			desc += " The exact same payload was repeated on a fresh request and delayed again, independently -- an unrelated " +
				"timing fluke (GC pause, network jitter, transient server load) essentially never reproduces deterministically " +
				"like this, so this is real evidence of a vulnerable regex, not a one-off."
		} else {
			desc += " This is best-effort evidence, not a confirmed exploit: the same payload was repeated on a fresh request " +
				"(bracketed by a freshly re-sampled baseline) to rule out a one-off timing fluke, and either did NOT delay the " +
				"second time or the target's own baseline latency had shifted too much by then to trust the comparison -- so " +
				"this single occurrence could just as easily be transient server-side load rather than a real ReDoS."
		}

		return &Finding{
			Title:    title,
			Severity: SeverityHigh, Exploited: confirmed,
			Description: desc,
			Evidence:    fmt.Sprintf("baseline=%s, payload=%s (len %d)", baseElapsed.Round(time.Millisecond), elapsed.Round(time.Millisecond), len(payload)),
			URL:         endpointURL, RawRequest: rawReq,
		}
	}
	return nil
}
