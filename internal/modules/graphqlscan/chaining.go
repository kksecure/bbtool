// This file covers "Bypass authorization in GraphQL" via operation
// chaining: appending an unrelated second query/mutation after a
// weakly-authenticated one (e.g. a public "forgotPassword" operation
// chained with "register") to smuggle a privileged action past logic
// that only checks the FIRST/expected operation name. Genuinely
// exploiting this requires knowing the target schema's exact argument
// shapes well enough to build a working second call, which is
// app-specific in a way this project's other blind-exploitation checks
// (SQLi, NoSQLi, SSTI, ...) are not -- so this is deliberately scoped
// to the same "flag it, verify manually" pattern already used for
// oauthscan/CSRF: it identifies WHERE the risk shape exists (a
// sensitive-looking, weakly-named mutation, on a server confirmed to
// accept multiple root-level selections in one request) without
// fabricating a fake successful chain.
package graphqlscan

import (
	"context"
	"regexp"
	"strings"
)

// sensitiveMutationRe flags mutation names whose own naming suggests a
// pre-authentication or account-recovery action -- the exact shape
// HackTricks' own example (forgotPassword chained with register) and
// the linked real-world writeup describe.
var sensitiveMutationRe = regexp.MustCompile(`(?i)^(forgot|reset|recover)(password|pass|pwd)$|^(register|signup|create)(user|account)?$`)

// FindSensitiveMutations returns every mutation name in schema.Mutations
// that looks pre-authentication/account-recovery-shaped.
func FindSensitiveMutations(schema Schema) []string {
	var out []string
	for _, m := range schema.Mutations {
		if sensitiveMutationRe.MatchString(m) {
			out = append(out, m)
		}
	}
	return out
}

// TestOperationChaining confirms the server accepts a request naming
// TWO independent root-level selections in one operation (a real,
// verifiable, standard GraphQL capability, not the app-specific part of
// the attack) by requesting `{__typename}` twice with different
// aliases. If the server allows that AND schema.Mutations contains
// something sensitive-looking, both real conditions for the query-
// chaining authorization bypass are present -- reported as evidence to
// verify manually (constructing an actual working chained call needs
// each mutation's exact argument shape, which only a human reviewing
// the schema can safely determine without risking a real, unintended
// side effect like actually registering an account or resetting a
// password).
func TestOperationChaining(ctx context.Context, endpointURL string, schema Schema) Finding {
	sensitive := FindSensitiveMutations(schema)
	if len(sensitive) == 0 {
		return Finding{}
	}

	body := `{"query":"{ a:__typename b:__typename }"}`
	status, respBody, rawReq, _, err := postJSON(ctx, endpointURL, body)
	if err != nil || status == 0 || hasGraphQLErrors(respBody) {
		return Finding{}
	}
	if !strings.Contains(string(respBody), `"a"`) || !strings.Contains(string(respBody), `"b"`) {
		return Finding{}
	}

	return Finding{
		Title:    "GraphQL operation-chaining authorization bypass may be possible",
		Severity: SeverityInfo, Exploited: false,
		Description: "This schema declares at least one pre-authentication/account-recovery-shaped mutation (" +
			strings.Join(sensitive, ", ") + "), and the server confirmed it accepts multiple independent root-level " +
			"selections aliased together in a single request/operation. Some authorization middleware only inspects the " +
			"FIRST/expected operation name and misses one appended after it -- e.g. a public password-reset mutation " +
			"chained with a privileged one. Constructing an actual working chain needs each mutation's exact argument " +
			"shape (from the schema) and risks a real side effect (creating an account, resetting a password) if guessed " +
			"wrong, so this is flagged as evidence to verify manually rather than auto-exploited blindly.",
		Evidence: "sensitive mutation(s): " + strings.Join(sensitive, ", "),
		URL:      endpointURL, RawRequest: rawReq,
	}
}
