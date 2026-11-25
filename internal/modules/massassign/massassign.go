// Package massassign tests for mass assignment: a write endpoint
// (POST/PUT/PATCH) that accepts and actually applies a field never
// documented in its request-body schema -- classically a privilege-
// shaped one ("isAdmin", "role", "isStaff", ...) slipped into an
// otherwise-ordinary "update my own profile" or "register" request.
//
// Every documented field is replayed with its own current value
// (sourced from a companion GET at the exact same path, the same
// same-value-replay trick apibola uses for its write tests) so a
// tampering attempt can't accidentally corrupt real data through a
// documented field -- only the UNDOCUMENTED candidate field is new.
// An attempt only counts as a Finding when re-fetching the object
// afterward shows the candidate field present with the exact injected
// value: proof the server actually applied it, not just accepted the
// request without complaint (many APIs return 200 while silently
// ignoring unknown JSON keys, which would otherwise read as a false
// positive).
package massassign

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/modules/apischema"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const (
	SeverityHigh = "high"

	maxEndpointsTested = 10
	fetchTimeout       = 15 * time.Second
)

// Finding is one observation from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// candidate is one undocumented, privilege-shaped field worth trying.
// Both camelCase and snake_case spellings of the same concept are
// included since which convention an API uses varies.
type candidate struct {
	field string
	value any
}

var candidates = []candidate{
	{"isAdmin", true}, {"is_admin", true}, {"admin", true},
	{"role", "admin"}, {"userRole", "admin"}, {"user_role", "admin"},
	{"isStaff", true}, {"is_staff", true},
	{"privilege", "admin"}, {"accessLevel", "admin"}, {"access_level", "admin"},
	{"isSuperuser", true}, {"is_superuser", true}, {"superuser", true},
	{"isVerified", true}, {"is_verified", true}, {"verified", true},
	// Ownership-shaped fields added 2026-10-23 (a project self-audit
	// fork review): a documented, real variant of this bug class is
	// IDOR-via-mass-assignment -- an undocumented owner/user-ID field
	// silently reassigning WHICH account a record belongs to, not just
	// escalating the current account's own privilege. "1" is a
	// plausible, low/first-ID value real schemas commonly use, same
	// spirit as every other probe value here.
	//
	// Deliberately NOT adding price/balance/discount/amount-shaped
	// candidates (also suggested by that same audit): confirming one of
	// those here means the write was actually APPLIED, i.e. this scan
	// just changed a real price/balance on whatever live object the
	// endpoint's own normal fields are already replaying -- the exact
	// same real-world financial side-effect risk this project's own
	// apibola vertical-BOLA write-testing already excludes email/
	// payment/crypto fields for. Ownership reassignment is a smaller,
	// more contained side effect (and this package's own doc comment
	// already accepts "the endpoint's normal fields replayed at their
	// current value" as the baseline risk of running this check at
	// all), so it stays in scope; a "safe to leave applied" financial
	// probe would need its own, separately-designed confirm-and-revert
	// mechanism this package doesn't have.
	{"userId", 1}, {"user_id", 1}, {"ownerId", 1}, {"owner_id", 1}, {"accountId", 1}, {"account_id", 1},
}

func hasDocumentedField(bodyFields []string, name string) bool {
	for _, f := range bodyFields {
		if strings.EqualFold(f, name) {
			return true
		}
	}
	return false
}

var pathParamRe = regexp.MustCompile(`\{[^}]+\}`)

func resolveURL(baseURL, path string) string {
	base, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(pathParamRe.ReplaceAllString(path, "1"))
	if err != nil {
		return ""
	}
	return base.ResolveReference(ref).String()
}

func newClient(ctx context.Context) *http.Client {
	transport := &http.Transport{}
	httpproxy.Apply(ctx, transport)
	return &http.Client{Timeout: fetchTimeout, Transport: ratelimit.WrapTransport(ctx, transport)}
}

func fetchJSON(ctx context.Context, client *http.Client, method, u string, body []byte) (parsed map[string]any, raw []byte, status int, rawReq string, err error) {
	var reqBody io.Reader
	if body != nil {
		reqBody = strings.NewReader(string(body))
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reqBody)
	if err != nil {
		return nil, nil, 0, "", err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, 0, "", err
	}
	defer resp.Body.Close()
	respRaw, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	rawReq = rawreq.Capture(req)
	if err != nil {
		return nil, nil, resp.StatusCode, rawReq, err
	}
	_ = json.Unmarshal(respRaw, &parsed) // best-effort; a non-JSON response just means no reflected fields
	return parsed, respRaw, resp.StatusCode, rawReq, nil
}

// reflectsValue reports whether parsed (a GET response, walked
// recursively the same way apibola.HarvestIDs does) contains field
// set to exactly value.
func reflectsValue(node any, field string, value any) bool {
	switch t := node.(type) {
	case map[string]any:
		for k, v := range t {
			if strings.EqualFold(k, field) {
				switch want := value.(type) {
				case bool:
					if b, ok := v.(bool); ok && b == want {
						return true
					}
				case string:
					if s, ok := v.(string); ok && strings.EqualFold(s, want) {
						return true
					}
				}
			}
		}
		for _, v := range t {
			if reflectsValue(v, field, value) {
				return true
			}
		}
	case []any:
		for _, item := range t {
			if reflectsValue(item, field, value) {
				return true
			}
		}
	}
	return false
}

// Test tries every write endpoint (POST/PUT/PATCH) documented in
// endpoints that also has a companion GET at the exact same path
// (the only case this package can safely source real current values
// for its documented fields AND verify whether a candidate field
// actually took effect) using client's session. baseURL resolves
// endpoint paths the same way apischema.FuzzableURLs does.
func Test(ctx context.Context, client *http.Client, baseURL string, endpoints []apischema.Endpoint, onAttempt func(string)) []Finding {
	if client == nil {
		client = newClient(ctx)
	}
	getByPath := map[string]bool{}
	for _, ep := range endpoints {
		if ep.Method == "GET" {
			getByPath[ep.Path] = true
		}
	}

	var out []Finding
	tested := 0
	for _, ep := range endpoints {
		if tested >= maxEndpointsTested || ctx.Err() != nil {
			break
		}
		if ep.Method != "POST" && ep.Method != "PUT" && ep.Method != "PATCH" {
			continue
		}
		if len(ep.BodyFields) == 0 || !getByPath[ep.Path] {
			continue
		}
		tested++

		getURL := resolveURL(baseURL, ep.Path)
		writeURL := resolveURL(baseURL, ep.Path)
		if getURL == "" {
			continue
		}

		current, _, status, _, err := fetchJSON(ctx, client, http.MethodGet, getURL, nil)
		if err != nil || status < 200 || status >= 300 || current == nil {
			continue
		}

		basePayload := map[string]any{}
		for _, f := range ep.BodyFields {
			if v, ok := findValue(current, f); ok {
				basePayload[f] = v
			}
		}
		if len(basePayload) == 0 {
			continue // nothing safe to replay -- skip rather than guess
		}

		for _, cand := range candidates {
			if ctx.Err() != nil {
				break
			}
			if hasDocumentedField(ep.BodyFields, cand.field) {
				continue // a real, documented field -- not "mass assignment" to set it
			}
			if reflectsValue(current, cand.field, cand.value) {
				// Already at this value BEFORE the write attempt (e.g. a
				// test/demo account that's already "isVerified": true by
				// default) -- the post-write GET would trivially "match"
				// too regardless of whether the write did anything, so
				// this candidate can't be attributed to this request.
				continue
			}
			payload := map[string]any{}
			for k, v := range basePayload {
				payload[k] = v
			}
			payload[cand.field] = cand.value

			if onAttempt != nil {
				onAttempt(fmt.Sprintf("trying undocumented field %s=%v against %s %s", cand.field, cand.value, ep.Method, writeURL))
			}
			body, _ := json.Marshal(payload)
			_, _, writeStatus, writeRaw, err := fetchJSON(ctx, client, ep.Method, writeURL, body)
			if err != nil || writeStatus < 200 || writeStatus >= 300 {
				continue
			}

			after, _, status, _, err := fetchJSON(ctx, client, http.MethodGet, getURL, nil)
			if err != nil || status < 200 || status >= 300 || after == nil {
				continue
			}
			if reflectsValue(after, cand.field, cand.value) {
				out = append(out, Finding{
					Title:    "Mass assignment: undocumented field \"" + cand.field + "\" accepted by " + ep.Method + " " + ep.Path,
					Severity: SeverityHigh, Exploited: true,
					Description: fmt.Sprintf("Submitting %s=%v (a field never documented in this endpoint's request-body schema, "+
						"alongside the endpoint's normal fields kept at their own current values) to %s %s was accepted, and "+
						"re-fetching the object via %s afterward confirmed %s is now set to %v -- the server applied an "+
						"undocumented, sensitive field from client input instead of ignoring or rejecting it (privilege "+
						"escalation if this field controls role/access; an IDOR-via-mass-assignment record-ownership "+
						"reassignment if it controls which account the record belongs to).",
						cand.field, cand.value, ep.Method, writeURL, getURL, cand.field, cand.value),
					Evidence: strconv.Quote(string(body)),
					URL:      writeURL, RawRequest: writeRaw,
				})
			}
		}
	}
	return out
}

// findValue looks up fieldName case-insensitively anywhere in node,
// including inside a common {"data": {...}} envelope -- the same
// recursive-search shape apibola.BuildWritePayload uses for the same
// reason (a detail endpoint's real fields are often nested under a
// wrapper key, not top-level).
func findValue(node any, fieldName string) (any, bool) {
	target := strings.ToLower(fieldName)
	var found any
	var ok bool
	var walk func(n any)
	walk = func(n any) {
		if ok {
			return
		}
		switch t := n.(type) {
		case map[string]any:
			for k, v := range t {
				if strings.ToLower(k) == target {
					found, ok = v, true
					return
				}
			}
			for _, v := range t {
				if ok {
					return
				}
				walk(v)
			}
		case []any:
			for _, item := range t {
				if ok {
					return
				}
				walk(item)
			}
		}
	}
	walk(node)
	return found, ok
}
