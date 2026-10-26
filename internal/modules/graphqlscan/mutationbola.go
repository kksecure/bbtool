// This file covers GraphQL mutation vertical-BOLA: a mutation
// discovered via introspection gets called using a LOWER-privileged
// role's own authenticated session, and the server genuinely executes
// it rather than rejecting it -- generalized from TWO real HackerOne
// reports sharing this exact root cause (one detector, not two, per
// this project's standing rule for duplicate patterns): #980511
// (Shopify, a zero-permission staff account could call the
// emailSenderConfigurationUpdate mutation and it actually executed,
// changing the store's customer-facing email) and #981472 (Shopify, an
// undocumented fileCopy mutation let a staff account copy file assets
// across stores with no permission check enforced at all).
package graphqlscan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
)

// RoleSession is graphqlscan's own copy of apibola.RoleSession's exact
// shape -- kept independent rather than importing apibola (nothing
// else in this package needs that dependency); scan.go builds both
// slices from the same underlying per-role login sessions.
type RoleSession struct {
	Role   string
	Client *http.Client
}

// sensitiveMutationActionRe excludes a mutation from
// TestMutationVerticalBOLA regardless of how under-permissioned it
// looks -- same real user instruction apibola.sensitiveActionRe
// already applies (payment/financial actions stay off-limits no
// matter what), plus destructive-verb names, since this package's own
// DELETE-never-attempted rule extends to mutation names too (a
// "deleteX"/"removeX"/"destroyX" mutation is exactly the kind of
// action a safe automated probe must never actually perform).
//
// Deliberately narrower than apibola's copy for the email/notification
// half: apibola's regex matches a bare "email"/"mail" substring
// anywhere in a REST *path*, which is fine there, but a GraphQL
// mutation *name* is a camelCase compound where "email" very often
// appears as a plain NOUN describing what's being configured, not a
// verb describing an action that sends mail -- found live while
// writing this file's own tests: a bare substring match would have
// excluded emailSenderConfigurationUpdate itself, the EXACT mutation
// HackerOne report #980511 is about (a configuration change, not a
// message actually being sent). Scoped to SEND-shaped verb prefixes
// instead, which still safely excludes a mutation that would dispatch
// a real message to a real recipient.
// The bare "pay" alternative used to match anywhere as an unanchored
// substring, over-excluding a mutation just because "pay" happened to
// appear inside an unrelated compound word -- confirmed live: a
// "...Payload..."-shaped mutation name (an extremely common GraphQL/
// Relay naming convention, e.g. updateWebhookPayload) was silently
// excluded from testing for no real reason, since "payload" contains
// "pay" as a substring. pay(?:(?-i:[A-Z_])|$) instead only matches "pay"
// standing as its own word/camelCase-prefix: followed by the START of a
// new camelCase word (an upper-case letter -- deliberately scoped OUT
// of the (?i) case-folding above it with (?-i:...), since under plain
// case-insensitive [A-Z] would match lower-case too and defeat the
// point), an underscore (pay_now), or the end of the string (a bare
// "pay") -- never a lower-case continuation like "...payload".
var sensitiveMutationActionRe = regexp.MustCompile(`(?i)^(send|dispatch|trigger|notify)(email|mail|sms|notification)|payment|pay(?:(?-i:[A-Z_])|$)|billing|invoice|charge|refund|crypto|wallet|transfer|withdraw|payout|wire|delete|remove|destroy|deactivate`)

// privilegedRoleLabelRe mirrors apibola.privilegedRoleLabelRe exactly
// -- a role whose OWN label already looks admin-shaped is expected to
// reach privileged mutations; only a role that does NOT look
// privileged succeeding here is a real finding.
var privilegedRoleLabelRe = regexp.MustCompile(`(?i)admin|superuser|root|owner|manager|moderator|staff`)

// maxMutationsToTest bounds how many non-excluded mutations get tried
// per role -- a real write attempt per mutation, so this stays
// conservative even though EnableVerticalBOLAWriteTest is already an
// explicit opt-in.
const maxMutationsToTest = 20

// TestMutationVerticalBOLA performs a REAL write if a mutation is
// actually vulnerable -- the same rule apibola.TestFunctionLevelWriteAccess
// already holds itself to, and why this is only ever called when the
// caller has explicitly opted into scope.EnableVerticalBOLAWriteTest
// (checked by scan.go, not here -- matching apibola's own convention
// of leaving the gate to the caller). sensitiveMutationActionRe-
// matching mutations are always skipped regardless of that opt-in.
//
// Every mutation is called with an EMPTY input -- first with no
// arguments at all, and if that produces a GraphQL error, once more
// with a single empty `input: {}` object (the common Relay-style
// mutation-input convention) -- never a fabricated/guessed real value:
// this still exercises the resolver's real authorization check (which
// must run before argument/body validation in any correctly-ordered
// implementation) without this package inventing business data it has
// no honest way to know, the identical reasoning
// TestFunctionLevelWriteAccess already applies to its own empty-body
// REST calls. A mutation using neither shape (multiple required scalar
// arguments with no wrapping input object) is a known, accepted gap --
// it just produces a GraphQL error either way and is skipped like any
// other rejection, not a false positive risk.
//
// Confirmation is deliberately strict: only a response with NO errors
// at all AND a non-null data value for that exact mutation field
// counts -- any error (a permission rejection, a validation error for
// the empty input, anything else) is treated as "not confirmed,"
// never guessed at. Stricter than merely "not explicitly rejected" on
// purpose: an ambiguous outcome must never become a finding.
func TestMutationVerticalBOLA(ctx context.Context, endpointURL string, schema Schema, roles []RoleSession, onAttempt func(string)) []Finding {
	var candidates []string
	for _, m := range schema.Mutations {
		if !sensitiveMutationActionRe.MatchString(m) {
			candidates = append(candidates, m)
		}
	}
	if len(candidates) > maxMutationsToTest {
		candidates = candidates[:maxMutationsToTest]
	}
	if len(candidates) == 0 {
		return nil
	}

	tryMutation := func(client *http.Client, mutation, argShape string) (data json.RawMessage, rawReq string, ok bool) {
		body := fmt.Sprintf(`{"query":"mutation { %s%s { __typename } }"}`, mutation, argShape)
		_, respBody, raw, _, err := postJSONWithClient(ctx, client, endpointURL, body)
		if err != nil || hasGraphQLErrors(respBody) {
			return nil, raw, false
		}
		var parsed struct {
			Data map[string]json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(respBody, &parsed); err != nil {
			return nil, raw, false
		}
		fieldData, have := parsed.Data[mutation]
		if !have || string(fieldData) == "null" {
			return nil, raw, false
		}
		return fieldData, raw, true
	}

	var out []Finding
	for _, rs := range roles {
		if ctx.Err() != nil {
			break
		}
		if privilegedRoleLabelRe.MatchString(rs.Role) {
			continue // this role is expected to reach privileged mutations
		}
		for _, mutation := range candidates {
			if ctx.Err() != nil {
				break
			}
			if onAttempt != nil {
				onAttempt(fmt.Sprintf("trying role %q's session against mutation %s -- this WILL perform the real action if accepted", rs.Role, mutation))
			}
			data, rawReq, confirmed := tryMutation(rs.Client, mutation, "")
			if !confirmed {
				data, rawReq, confirmed = tryMutation(rs.Client, mutation, "(input: {})")
			}
			if !confirmed {
				continue
			}
			out = append(out, Finding{
				Title: fmt.Sprintf("GraphQL mutation vertical-BOLA: role %q can call %s", rs.Role, mutation),
				// Exploited deliberately false, Severity Medium not High --
				// matching apibola.TestFunctionLevelWriteAccess's own
				// identical evidentiary shape (an accepted, not-rejected
				// call to an admin-shaped write endpoint, with no
				// independent way to verify the real-world side effect):
				// that function holds itself to exactly this same
				// downgrade for the exact same reason, stated in its own
				// comment right above its Finding. An error-free response
				// with non-null data proves the call was ACCEPTED, not
				// that a real side effect actually happened -- an
				// empty-input selection of just __typename has no generic
				// way to check that. Reporting this as a confirmed
				// High/Exploited finding overstated the evidence, and was
				// inconsistent with the sibling REST check for the
				// identical evidentiary shape.
				Severity: SeverityMedium, Exploited: false,
				Description: fmt.Sprintf("Using role %q's own session (a role not labeled as an admin role) to call mutation "+
					"%s with an empty input returned a genuine, error-free response with real data -- this is not a safe "+
					"replay: if this mutation does what its name suggests, it may have now actually been performed by this "+
					"lower-privileged account (HackerOne reports #980511 and #981472 are real-world instances of exactly "+
					"this shape: an under-permissioned staff account able to execute an admin-shaped mutation). This confirms "+
					"ONLY that the call itself was accepted, not that its real-world side effect was independently re-verified "+
					"(an empty-input selection of just __typename can't check that generically). Verify manually what changed "+
					"before treating this as confirmed.", rs.Role, mutation),
				Evidence: string(data), URL: endpointURL, RawRequest: rawReq,
			})
		}
	}
	return out
}
