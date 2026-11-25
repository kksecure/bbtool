// Package graphqlscan tests a discovered GraphQL endpoint for several
// well-known, non-destructive issues: introspection being enabled
// (lets anyone enumerate the entire schema -- every query, mutation,
// and field name, which is exactly the recon an attacker would
// otherwise have to guess at), query batching being accepted (commonly
// used to bypass per-request rate limiting, e.g. submitting many
// login-mutation attempts in a single HTTP request), the structural
// DoS techniques in dos.go, (redos.go) ReDoS via a discovered
// String-typed argument's value, and (argfuzz.go/storedxss.go) SQLi/
// SSTI/command-injection/MongoDB $where (NoSQL) injection/stored XSS
// through every discovered String-typed query/mutation argument --
// each reusing this project's existing, independently-vetted
// blindsqli/ssti/cmdinjection/nosqli/storedxss confirmation engines via
// their own request-shape-agnostic fetcher entry points, rather than a
// GraphQL-specific reimplementation of any of them (see argfuzz.go's
// own doc comment). Reflected XSS through a GraphQL argument is the one
// class NOT attempted here, and structurally can't be: a GraphQL
// response is always application/json, never the HTML-ish content a
// browser could parse a reflected marker into (see argfuzz.go's own
// doc comment for why this is an honest, structural limitation, not a
// gap to close later).
package graphqlscan

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const (
	SeverityInfo   = "info"
	SeverityLow    = "low"
	SeverityMedium = "medium"
	SeverityHigh   = "high"
)

// Finding is one observation or confirmed result from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
	// Screenshot is a PNG capture of the page at the moment a real
	// headless browser confirmed JS execution -- nil for every check in
	// this package except TestMutationStoredXSS (see its own doc
	// comment), which carries it through from storedxss.Finding.
	Screenshot []byte
}

// Schema is the query/mutation surface discovered via introspection --
// real recon value on its own, and what a future deeper-fuzzing pass
// would need to know what to target.
type Schema struct {
	Queries   []string
	Mutations []string

	// QueryArgs/MutationArgs map a query/mutation field name to its
	// String-scalar-typed arguments only (every other argument type --
	// Int, Boolean, an input object, an enum -- is dropped here, since
	// the one consumer that needs this, TestArgumentReDoS, only ever
	// targets free-text String inputs). A field with no String
	// arguments at all simply has no entry.
	QueryArgs    map[string][]string
	MutationArgs map[string][]string

	// Types maps EVERY discovered type name (not just the Query/
	// Mutation root types) to its own field names -- TestNodeQueryFieldDisclosure
	// needs this to find a sensitive-looking field on a type reached
	// via a generic Relay node(id:) lookup, which has nothing to do
	// with the Query/Mutation root types Queries/Mutations above cover.
	Types map[string][]string

	// NoArgQueries are Query-type fields that take ZERO arguments at
	// all (not just zero String-scalar ones -- any argument of any
	// type still excludes a field here) -- the only ones
	// TestNodeQueryFieldDisclosure can safely call without guessing a
	// value for a required argument this package has no honest way to
	// know.
	NoArgQueries []string
}

const introspectionQuery = `{"query":"query IntrospectionQuery { __schema { queryType { name } mutationType { name } types { name fields { name args { name type { name kind ofType { name kind ofType { name kind } } } } } } } } }"}`

type introspectionResponse struct {
	Data struct {
		Schema struct {
			QueryType    *namedRef `json:"queryType"`
			MutationType *namedRef `json:"mutationType"`
			Types        []struct {
				Name   string `json:"name"`
				Fields []struct {
					Name string          `json:"name"`
					Args []introspectArg `json:"args"`
				} `json:"fields"`
			} `json:"types"`
		} `json:"__schema"`
	} `json:"data"`
}

type introspectArg struct {
	Name string            `json:"name"`
	Type introspectTypeRef `json:"type"`
}

type introspectTypeRef struct {
	Name   string             `json:"name"`
	Kind   string             `json:"kind"`
	OfType *introspectTypeRef `json:"ofType"`
}

// scalarName unwraps up to a few layers of GraphQL's NON_NULL/LIST
// type wrapping (e.g. NonNull(String), or List(NonNull(String))) down
// to the innermost named type, so "String!" and "String" are both
// recognized as the same underlying scalar. Returns "" if it bottoms
// out without ever finding a name (a deeply-nested list-of-lists, or a
// wrapper this doesn't bother unwrapping further than 3 levels).
func (t introspectTypeRef) scalarName() string {
	cur := &t
	for i := 0; i < 3 && cur != nil; i++ {
		if cur.Name != "" {
			return cur.Name
		}
		cur = cur.OfType
	}
	return ""
}

type namedRef struct {
	Name string `json:"name"`
}

func newClient(ctx context.Context) *http.Client {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(ctx, transport)
	return &http.Client{Timeout: 15 * time.Second, Transport: ratelimit.WrapTransport(ctx, transport)}
}

// TestIntrospection posts a standard introspection query to
// endpointURL. If the server answers it (returns actual schema data,
// not a validation/permission error), returns a Finding reporting
// introspection is enabled -- along with every query/mutation name
// discovered as evidence -- and the parsed Schema. ok is false only
// when the request itself failed (network error); a server that
// correctly disables introspection still returns ok=true with an
// empty Schema and no Finding.
func TestIntrospection(ctx context.Context, endpointURL string) (Finding, Schema, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewBufferString(introspectionQuery))
	if err != nil {
		return Finding{}, Schema{}, false
	}
	req.Header.Set("Content-Type", "application/json")
	rawReq := rawreq.Capture(req)
	resp, err := newClient(ctx).Do(req)
	if err != nil {
		return Finding{}, Schema{}, false
	}
	defer resp.Body.Close()

	var parsed introspectionResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return Finding{}, Schema{}, true
	}
	if parsed.Data.Schema.QueryType == nil {
		return Finding{}, Schema{}, true // introspection disabled/blocked -- the correct, common case
	}

	byName := map[string][]string{}
	byNameStringArgs := map[string]map[string][]string{}
	byNameNoArgFields := map[string][]string{}
	for _, t := range parsed.Data.Schema.Types {
		var fields []string
		var noArgFields []string
		fieldArgs := map[string][]string{}
		for _, f := range t.Fields {
			fields = append(fields, f.Name)
			if len(f.Args) == 0 {
				noArgFields = append(noArgFields, f.Name)
			}
			for _, a := range f.Args {
				if a.Type.scalarName() == "String" {
					fieldArgs[f.Name] = append(fieldArgs[f.Name], a.Name)
				}
			}
		}
		byName[t.Name] = fields
		byNameStringArgs[t.Name] = fieldArgs
		byNameNoArgFields[t.Name] = noArgFields
	}
	schema := Schema{Types: byName}
	if parsed.Data.Schema.QueryType != nil {
		schema.Queries = byName[parsed.Data.Schema.QueryType.Name]
		schema.QueryArgs = byNameStringArgs[parsed.Data.Schema.QueryType.Name]
		schema.NoArgQueries = byNameNoArgFields[parsed.Data.Schema.QueryType.Name]
	}
	if parsed.Data.Schema.MutationType != nil {
		schema.Mutations = byName[parsed.Data.Schema.MutationType.Name]
		schema.MutationArgs = byNameStringArgs[parsed.Data.Schema.MutationType.Name]
	}
	if len(schema.Queries) == 0 && len(schema.Mutations) == 0 {
		return Finding{}, schema, true
	}

	finding := Finding{
		Title:    "GraphQL introspection enabled",
		Severity: SeverityLow, Exploited: true,
		Description: "This GraphQL endpoint answers introspection queries -- confirmed by the real schema it returned -- letting anyone " +
			"enumerate its entire schema (every query and mutation name and their fields) without any prior knowledge of the API. Not a " +
			"vulnerability on its own, but it hands an attacker the full attack surface for free; most production deployments disable it.",
		Evidence: "queries: " + strings.Join(schema.Queries, ", ") + " | mutations: " + strings.Join(schema.Mutations, ", "),
		URL:      endpointURL, RawRequest: rawReq,
	}
	return finding, schema, true
}

// TestBatching sends a two-element query batch (a JSON array, per the
// common GraphQL batching convention) and checks whether the server
// processed it as a batch -- returning an array of 2 results -- rather
// than rejecting or ignoring the extra entry. Batching support is
// frequently used to bypass per-request rate limiting (many attempts
// at a sensitive mutation in one HTTP request), so it's worth flagging
// even without demonstrating that bypass here.
func TestBatching(ctx context.Context, endpointURL string) Finding {
	body := `[{"query":"{__typename}"},{"query":"{__typename}"}]`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewBufferString(body))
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

	var arr []json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&arr); err != nil || len(arr) < 2 {
		return Finding{} // not processed as a batch -- the common, safer case
	}
	// The array shape alone isn't proof both entries actually executed --
	// a server rejecting batching outright could still return a 2-element
	// array of per-item error objects, which would otherwise "confirm"
	// batching support that never really happened.
	executed := 0
	for _, item := range arr {
		if isSuccessfulGraphQLResponse(item) {
			executed++
		}
	}
	if executed < 2 {
		return Finding{}
	}
	return Finding{
		Title:    "GraphQL query batching accepted",
		Severity: SeverityLow, Exploited: true,
		Description: "Submitting a two-query batch in one HTTP request returned real results for both -- confirmed, not inferred -- so " +
			"this endpoint processes GraphQL batching. Commonly used to bypass per-request rate limiting (e.g. many login/OTP-guess " +
			"mutations sent in a single request); verify rate limiting also accounts for batched operations, not just request count.",
		Evidence: body,
		URL:      endpointURL, RawRequest: rawReq,
	}
}
