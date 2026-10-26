// Package apibola does object-level authorization (BOLA/IDOR) testing
// against a documented REST API, using two or more real logins at
// different privilege levels (the same BOLACredentials the browser-
// crawl-based bolacheck package uses) -- but working directly against
// documented endpoints and real harvested object IDs, rather than
// comparing which HTML pages each role's crawl reached. That page-
// comparison approach (bolacheck) has little to test on a bare JSON
// API host with no navigable pages at all, which is exactly the case
// this package is for.
//
// Method:
//  1. Harvest real object IDs: call every documented "list-shaped" GET
//     endpoint (no path parameter) once per role, and scan each JSON
//     response for scalar values under an ID-shaped field name
//     (userId, caseId, _id, ...).
//  2. Group every documented endpoint (any method) by the name of its
//     LAST path parameter (apischema.GroupByLastPathParam) -- routes
//     sharing a param name almost always address the same kind of
//     resource, confirmed against a real 300+-endpoint API.
//  3. For every (owner role, tester role) pair, take an ID harvested
//     under owner but never under tester's own harvest, and fetch a
//     GET endpoint from that param's group using tester's session. A
//     successful, not-"nonexistent"-shaped response is reported as a
//     BOLA read finding.
//  4. If that read succeeds, ALSO try any write endpoint (POST/PUT/
//     PATCH -- never DELETE) in the same group: fetch the object's
//     CURRENT values via owner's own session first (safe -- owner is
//     reading its own data), build a same-value payload from the
//     write endpoint's documented request-body field names
//     (apischema.Endpoint.BodyFields), and submit it via tester's
//     session against the same ID. Resubmitting the owner's own
//     current values means an accepted request proves the
//     authorization gap without actually changing any real data --
//     except for a verb/action-style endpoint (a wallet withdrawal, a
//     payment confirmation), which isn't idempotent just because the
//     submitted fields match current state: resubmitting it can
//     re-trigger a real charge/refund/notification even so, which is
//     why sensitiveActionRe-matching write endpoints are always
//     skipped here regardless. DELETE is never attempted, on any
//     account, under any circumstance -- there's no non-destructive
//     way to test it.
//
// Every step here uses real, already-authenticated role sessions and
// real harvested IDs -- never a guessed/incrementing ID -- so a result
// is evidence about an object that's known to actually exist and
// belong to a specific role, not a blind guess.
package apibola

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"bbtool/internal/modules/apischema"
	"bbtool/internal/rawreq"
)

// rejectionWordRe mirrors bizlogic/racecheck's own heuristic: content
// suggesting a write was actually rejected at the application level
// despite a 2xx status -- many REST frameworks return HTTP 200 with an
// application-level error body (e.g. {"success":false,"error":
// "forbidden"}), which the status-code-only check below used to
// misreport as a successful unauthorized write/admin action.
var rejectionWordRe = regexp.MustCompile(`(?i)"success"\s*:\s*false|invalid|error|denied|forbidden|not allowed|unauthori[sz]ed|permission`)

// idAppearsAsJSONValue reports whether id appears in body bound as an
// actual JSON field VALUE (a quoted string, or a bare number/literal
// immediately followed by a JSON delimiter) rather than as a
// coincidental substring anywhere in the response. A bare
// strings.Contains(body, id) is too loose for a short, common ID (a
// small sequential integer like "1"/"42") -- it can match an unrelated
// field (a "total" count, a foreign key, a page number) in the
// tester's own legitimately-authorized response, misreporting that as
// proof of reading the owner's object.
func idAppearsAsJSONValue(body, id string) bool {
	q := regexp.QuoteMeta(id)
	re := regexp.MustCompile(`:\s*"` + q + `"|:\s*` + q + `\s*[,}\]]`)
	return re.MatchString(body)
}

const (
	SeverityHigh = "high"

	maxListEndpoints    = 20 // how many bare-GET "list" endpoints get called per role to harvest IDs from
	maxGroups           = 15 // how many distinct path-param groups get cross-tested at all
	maxIDsPerGroupPair  = 3  // how many owner-only IDs get tried per (owner, tester, group)
	maxGetsPerGroup     = 3  // how many GET endpoints in a group get tried per ID
	maxWritesPerGroup   = 2  // how many write endpoints in a group get tried once a read succeeds
	fetchTimeout        = 15 * time.Second
	maxResponseBodySize = 128 * 1024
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

// RoleSession is one already-logged-in role's session, reused as-is
// from whatever established it (bolacheck's own per-role login flow).
type RoleSession struct {
	Role   string
	Client *http.Client
}

// idFieldRe matches a JSON field name that looks like an object ID:
// exactly "id"/"_id"/"uuid"/"guid" (any casing), or ending in a
// camelCase/snake_case "Id"/"_id" word boundary (userId, case_id).
// Deliberately case-SENSITIVE for the suffix form -- a case-
// insensitive "ends with id" match would also fire on ordinary English
// words like "valid", "paid", "solid", which don't have a capital "I"
// or underscore marking a separate "id" word.
var idFieldRe = regexp.MustCompile(`(?i:^(id|_id|uuid|guid)$)|[a-z0-9](?:Id|_id|-id)$`)

func normalizeFieldName(name string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
}

// HarvestIDs scans a JSON response body (an object, or an array of
// them, at any nesting depth -- covers a common "{"data": [...]}"
// wrapper as well as a bare array) for scalar values under an ID-
// shaped field name, returning normalizedFieldName -> distinct values
// seen.
func HarvestIDs(body []byte) map[string][]string {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return nil
	}
	sets := map[string]map[string]bool{}
	var walk func(node any)
	walk = func(node any) {
		switch t := node.(type) {
		case map[string]any:
			for k, val := range t {
				if idFieldRe.MatchString(k) {
					if s, ok := scalarString(val); ok {
						nk := normalizeFieldName(k)
						if sets[nk] == nil {
							sets[nk] = map[string]bool{}
						}
						sets[nk][s] = true
					}
				}
				walk(val)
			}
		case []any:
			for _, item := range t {
				walk(item)
			}
		}
	}
	walk(v)

	out := map[string][]string{}
	for k, set := range sets {
		for s := range set {
			out[k] = append(out[k], s)
		}
	}
	return out
}

func scalarString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, t != ""
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10), true
		}
		return strconv.FormatFloat(t, 'f', -1, 64), true
	default:
		return "", false
	}
}

// findFieldValue searches node (a parsed JSON tree) for the first
// value under a key matching fieldName case-insensitively, at any
// depth -- so a detail endpoint's response wrapped in an envelope
// (e.g. {"data": {...}}) still yields its real fields.
func findFieldValue(node any, fieldName string) (any, bool) {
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

// BuildWritePayload builds a same-value replay payload for a write
// endpoint from bodyFields (its documented request-body field names)
// by looking each one up in source (a parsed JSON object, typically
// the owner role's own successful GET of the same resource). Returns
// ok=false if nothing matched -- callers should skip the write
// attempt entirely rather than submit a payload missing every field.
func BuildWritePayload(bodyFields []string, source map[string]any) (map[string]any, bool) {
	if len(bodyFields) == 0 || len(source) == 0 {
		return nil, false
	}
	payload := map[string]any{}
	for _, f := range bodyFields {
		if v, ok := findFieldValue(source, f); ok {
			payload[f] = v
		}
	}
	if len(payload) == 0 {
		return nil, false
	}
	return payload, true
}

var otherPathParamRe = regexp.MustCompile(`\{[^}]+\}`)

// BuildURL resolves path against baseURL, substituting every
// occurrence of {paramName} with value and every OTHER {other} path
// param with a placeholder ("1"), the same convention
// apischema.FuzzableURLs uses for parameters this package doesn't
// have a real value for.
func BuildURL(baseURL, path, paramName, value string) string {
	replaced := regexp.MustCompile(`\{`+regexp.QuoteMeta(paramName)+`\}`).ReplaceAllString(path, url.PathEscape(value))
	replaced = otherPathParamRe.ReplaceAllString(replaced, "1")
	base, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(replaced)
	if err != nil {
		return ""
	}
	return base.ResolveReference(ref).String()
}

func randomMarker() string {
	return strconv.FormatInt(time.Now().UnixNano(), 36)
}

// notFoundBaselineURL builds a "definitely nonexistent" probe URL for
// the SAME route family as ep, not an unrelated top-level path -- the
// same fix TestCrossRole's own baseline already has (see its doc
// comment): a bare JSON API's "not found"/"not yours" response for a
// real endpoint routinely differs in shape from a generic framework 404
// (e.g. `{"error":"not found","data":null}` with status 200), so a
// single root-path baseline shared across every tested endpoint can
// misread that normal per-route shape as a confirmed bypass on every
// endpoint that happens to use it. When ep has its own path parameter,
// the garbage marker is substituted into THAT template, mirroring
// TestCrossRole exactly; otherwise (most admin-shaped endpoints have
// none, e.g. "/admin/users") this falls back to a nonexistent sibling
// path under the same directory -- still far closer to the tested
// endpoint's real routing/framework behavior than a bare root probe.
func notFoundBaselineURL(baseURL string, ep apischema.Endpoint) string {
	if params := otherPathParamRe.FindAllString(ep.Path, -1); len(params) > 0 {
		resolved := strings.Replace(ep.Path, params[0], "bbtool-bola-notfound-"+randomMarker(), 1)
		for _, p := range params[1:] {
			resolved = strings.Replace(resolved, p, "1", 1)
		}
		if u := BuildURL(baseURL, resolved, "", ""); u != "" {
			return u
		}
	}
	dir := path.Dir(ep.Path)
	return BuildURL(baseURL, strings.TrimRight(dir, "/")+"/bbtool-bola-notfound-"+randomMarker(), "", "")
}

func newRequest(ctx context.Context, method, u string, body []byte) (*http.Request, error) {
	if body == nil {
		return http.NewRequestWithContext(ctx, method, u, nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

func do(client *http.Client, req *http.Request) (status int, body []byte, rawReq string, err error) {
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodySize))
	return resp.StatusCode, b, rawreq.Capture(req), nil
}

func closeEnough(a, b int) bool {
	if b == 0 {
		return a == 0
	}
	diff := a - b
	if diff < 0 {
		diff = -diff
	}
	return float64(diff) <= 0.1*float64(b)
}

// harvestAll calls every list-shaped GET endpoint once per role and
// returns roleName -> normalizedFieldName -> distinct harvested ID
// values -- shared by TestCrossRole and TestBodyFieldCrossRole, which
// both need the same real, per-role harvested-ID data (just to
// cross-test object ownership carried differently: a URL path
// parameter for the former, a JSON request-body field for the
// latter).
func harvestAll(ctx context.Context, baseURL string, listEPs []apischema.Endpoint, roles []RoleSession) map[string]map[string][]string {
	harvest := map[string]map[string][]string{}
	for _, rs := range roles {
		roleHarvest := map[string][]string{}
		for _, ep := range listEPs {
			if ctx.Err() != nil {
				break
			}
			u := strings.TrimRight(baseURL, "/") + ep.Path
			req, err := newRequest(ctx, http.MethodGet, u, nil)
			if err != nil {
				continue
			}
			status, body, _, err := do(rs.Client, req)
			if err != nil || status < 200 || status >= 300 {
				continue
			}
			for k, vs := range HarvestIDs(body) {
				roleHarvest[k] = append(roleHarvest[k], vs...)
			}
		}
		harvest[rs.Role] = roleHarvest
	}
	return harvest
}

// TestCrossRole is apibola's entry point: given baseURL, every
// endpoint documented for this host, and 2+ already-logged-in role
// sessions, it harvests real object IDs per role, then cross-tests
// object-level authorization across every role pair. See the package
// doc for the exact method and safety rules (GET/POST/PUT/PATCH only,
// DELETE never attempted, writes only ever replay a role's own
// current values).
func TestCrossRole(ctx context.Context, baseURL string, endpoints []apischema.Endpoint, roles []RoleSession, onAttempt func(string)) []Finding {
	if len(roles) < 2 {
		return nil
	}

	listEPs := apischema.ListEndpoints(endpoints)
	if len(listEPs) > maxListEndpoints {
		listEPs = listEPs[:maxListEndpoints]
	}
	harvest := harvestAll(ctx, baseURL, listEPs, roles)

	groups := apischema.GroupByLastPathParam(endpoints)
	var out []Finding
	groupsTried := 0

	for paramName, group := range groups {
		if ctx.Err() != nil || groupsTried >= maxGroups {
			break
		}
		var gets, writes []apischema.Endpoint
		for _, ep := range group {
			switch ep.Method {
			case "GET":
				gets = append(gets, ep)
			case "POST", "PUT", "PATCH":
				writes = append(writes, ep)
			}
		}
		if len(gets) == 0 {
			continue // nothing safe to cross-test a harvested ID against
		}
		groupsTried++
		if len(gets) > maxGetsPerGroup {
			gets = gets[:maxGetsPerGroup]
		}
		if len(writes) > maxWritesPerGroup {
			writes = writes[:maxWritesPerGroup]
		}

		normParam := normalizeFieldName(paramName)

		for _, owner := range roles {
			for _, tester := range roles {
				if ctx.Err() != nil || owner.Role == tester.Role {
					continue
				}
				ownerIDs := harvest[owner.Role][normParam]
				if len(ownerIDs) == 0 {
					continue
				}
				testerOwned := map[string]bool{}
				for _, id := range harvest[tester.Role][normParam] {
					testerOwned[id] = true
				}
				var candidates []string
				for _, id := range ownerIDs {
					if !testerOwned[id] {
						candidates = append(candidates, id)
					}
				}
				if len(candidates) == 0 {
					continue
				}
				if len(candidates) > maxIDsPerGroupPair {
					candidates = candidates[:maxIDsPerGroupPair]
				}

				for _, getEP := range gets {
					// Baseline built from the SAME route template (garbage
					// ID, same path/paramName), not an unrelated top-level
					// path -- a bare JSON API's own "not found/not yours"
					// response for a real endpoint routinely differs in
					// shape from a generic framework 404 (e.g.
					// `{"error":"not found","data":null}` with status 200),
					// so comparing against the wrong baseline would read
					// that normal shape as a confirmed leak on every
					// tested combination.
					notFoundURL := BuildURL(baseURL, getEP.Path, paramName, "bbtool-bola-notfound-"+randomMarker())
					if notFoundURL == "" {
						continue
					}
					notFoundStatus, notFoundLen, err := fetchStatusLen(ctx, tester.Client, notFoundURL)
					if err != nil {
						continue
					}

					for _, id := range candidates {
						if ctx.Err() != nil {
							break
						}
						getURL := BuildURL(baseURL, getEP.Path, paramName, id)
						if getURL == "" {
							continue
						}
						if onAttempt != nil {
							onAttempt(fmt.Sprintf("trying %s's session against %s's %s object at %s", tester.Role, owner.Role, paramName, getURL))
						}
						req, err := newRequest(ctx, http.MethodGet, getURL, nil)
						if err != nil {
							continue
						}
						testerStatus, testerBody, testerRaw, err := do(tester.Client, req)
						if err != nil {
							continue
						}
						if testerStatus == notFoundStatus && closeEnough(len(testerBody), notFoundLen) {
							continue // rejected the same way a nonexistent object is -- not a bypass
						}
						if testerStatus < 200 || testerStatus >= 300 {
							continue
						}
						// The response must actually contain the harvested
						// object's own ID, bound as a real JSON value (not
						// a bare substring anywhere) -- proof this is
						// real, specific, owner-owned data coming back,
						// not a coincidental match against an unrelated
						// field (a pagination "total", a foreign key) that
						// happens to share a short, common ID value.
						if !idAppearsAsJSONValue(string(testerBody), id) {
							continue
						}

						out = append(out, Finding{
							Title:    fmt.Sprintf("BOLA: %s can read %s's data via %s", tester.Role, owner.Role, getEP.Path),
							Severity: SeverityHigh, Exploited: true,
							Description: fmt.Sprintf("Using role %q's own authenticated session to fetch %s (an object confirmed to belong to role %q via its own harvested data, never seen under %q's own data) returned status %d with that object's own ID present in the response -- a nonexistent-object baseline built the same way for this same endpoint returned %d. This looks like a genuine object-level authorization gap: %q can read data belonging to %q.",
								tester.Role, getURL, owner.Role, tester.Role, testerStatus, notFoundStatus, tester.Role, owner.Role),
							Evidence: getURL, URL: getURL, RawRequest: testerRaw,
						})

						out = append(out, testWriteEndpoints(ctx, baseURL, getURL, paramName, id, owner, tester, writes, onAttempt)...)
					}
				}
			}
		}
	}
	return out
}

func testWriteEndpoints(ctx context.Context, baseURL, getURL, paramName, id string, owner, tester RoleSession, writes []apischema.Endpoint, onAttempt func(string)) []Finding {
	if len(writes) == 0 {
		return nil
	}
	// Source current values from the OWNER's own session -- safe,
	// since owner is only ever reading its own data here.
	req, err := newRequest(ctx, http.MethodGet, getURL, nil)
	if err != nil {
		return nil
	}
	ownerStatus, ownerBody, _, err := do(owner.Client, req)
	if err != nil || ownerStatus < 200 || ownerStatus >= 300 {
		return nil
	}
	var ownerJSON map[string]any
	if json.Unmarshal(ownerBody, &ownerJSON) != nil {
		return nil
	}

	var out []Finding
	for _, writeEP := range writes {
		if ctx.Err() != nil {
			break
		}
		if sensitiveActionRe.MatchString(writeEP.Path) {
			// "Only ever replays the owner's own current values" is not
			// the same thing as idempotent: a verb/action-style endpoint
			// (POST /wallets/{id}/withdraw, .../payments/{id}/confirm)
			// can re-trigger a real charge/refund/notification email just
			// from being called again, even with identical submitted
			// values -- the same real-world consequence
			// TestFunctionLevelWriteAccess/TestBodyFieldCrossRole already
			// refuse to risk, and this follow-up (fired unconditionally
			// from TestCrossRole, with no opt-in gate) must too.
			continue
		}
		payload, ok := BuildWritePayload(writeEP.BodyFields, ownerJSON)
		if !ok {
			continue // no safe values to replay -- skip rather than guess
		}
		writeURL := BuildURL(baseURL, writeEP.Path, paramName, id)
		if writeURL == "" {
			continue
		}
		body, err := json.Marshal(payload)
		if err != nil {
			continue
		}
		if onAttempt != nil {
			onAttempt(fmt.Sprintf("trying %s's session to %s %s's resource at %s (replaying %s's own current values, no data change)",
				tester.Role, writeEP.Method, owner.Role, writeURL, owner.Role))
		}
		wreq, err := newRequest(ctx, writeEP.Method, writeURL, body)
		if err != nil {
			continue
		}
		status, wbody, wraw, err := do(tester.Client, wreq)
		if err != nil {
			continue
		}
		if status < 200 || status >= 300 {
			continue
		}
		// A 2xx status alone isn't proof: many REST frameworks return
		// HTTP 200 with an application-level rejection in the body
		// (e.g. {"success":false,"error":"forbidden"}) -- confirmed as
		// a real false-positive gap here, since this check (unlike the
		// read check just above it) never inspected the response body
		// at all.
		if rejectionWordRe.MatchString(string(wbody)) {
			continue
		}
		out = append(out, Finding{
			Title:    fmt.Sprintf("BOLA: %s can modify %s's data via %s %s", tester.Role, owner.Role, writeEP.Method, writeEP.Path),
			Severity: SeverityHigh, Exploited: true,
			Description: fmt.Sprintf("Submitting %s to %s using role %q's session (against an object confirmed to belong to role %q) returned status %d -- accepted rather than rejected. "+
				"The request replayed %q's own current field values (sourced from %q's own session moments earlier), so no real data was actually changed by this test -- but the request being "+
				"accepted at all proves %q can write to an object it doesn't own.",
				writeEP.Method, writeURL, tester.Role, owner.Role, status, owner.Role, owner.Role, tester.Role),
			Evidence: writeURL, URL: writeURL, RawRequest: wraw,
		})
	}
	return out
}

func fetchStatusLen(ctx context.Context, client *http.Client, u string) (status, length int, err error) {
	req, err := newRequest(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, 0, err
	}
	status, body, _, err := do(client, req)
	if err != nil {
		return 0, 0, err
	}
	return status, len(body), nil
}

// adminPathRe matches a path segment that reads as privileged/admin-
// only -- the candidate surface for function-level (vertical)
// authorization testing, as opposed to TestCrossRole's object-level
// (horizontal) testing.
var adminPathRe = regexp.MustCompile(`(?i)(^|/)(admin|management|internal|superuser|backoffice)(/|$)`)

// privilegedRoleLabelRe matches a role label already expected to carry
// elevated access, so testing it against an admin-shaped endpoint would
// only confirm expected behavior rather than a real vertical-BOLA gap.
// A bare "admin" substring check (this package's original design)
// missed common synonyms real APIs use for the same privilege tier --
// a role literally named "superuser", "root", "owner", "manager", or
// "moderator" is just as expected to reach an admin-shaped path as one
// literally named "admin", and treating it as an ordinary tester would
// misreport its own legitimate access as a finding.
var privilegedRoleLabelRe = regexp.MustCompile(`(?i)admin|superuser|root|owner|manager|moderator|staff`)

// maxFunctionLevelEndpoints bounds how many admin-shaped endpoints get
// tested per call, since every one is tried against every non-admin-
// labeled role.
const maxFunctionLevelEndpoints = 15

// TestFunctionLevelAccess checks vertical (function-level) rather than
// TestCrossRole's horizontal (object-level) authorization: whether a
// role whose OWN label doesn't mention "admin" can successfully call a
// GET endpoint whose path looks admin/management/internal-only. A
// role's own label is used to decide which roles "shouldn't" have
// access -- there's no other way to know a role hierarchy without the
// user telling us via those labels, the same reasoning bolacheck/
// TestCrossRole's doc comments already establish for this package.
// Only GET is tried (unlike TestCrossRole's write-endpoint follow-up)
// -- a function-level gap on a write endpoint isn't safe to confirm
// without knowing what that specific write does.
func TestFunctionLevelAccess(ctx context.Context, baseURL string, endpoints []apischema.Endpoint, roles []RoleSession, onAttempt func(string)) []Finding {
	var adminEndpoints []apischema.Endpoint
	for _, ep := range endpoints {
		if ep.Method == "GET" && adminPathRe.MatchString(ep.Path) {
			adminEndpoints = append(adminEndpoints, ep)
		}
	}
	if len(adminEndpoints) > maxFunctionLevelEndpoints {
		adminEndpoints = adminEndpoints[:maxFunctionLevelEndpoints]
	}
	if len(adminEndpoints) == 0 {
		return nil
	}

	var out []Finding
	for _, tester := range roles {
		if ctx.Err() != nil {
			break
		}
		if privilegedRoleLabelRe.MatchString(tester.Role) {
			continue // this role is expected to reach admin-shaped endpoints
		}

		for _, ep := range adminEndpoints {
			if ctx.Err() != nil {
				break
			}
			testURL := BuildURL(baseURL, ep.Path, "", "")
			if testURL == "" {
				continue
			}
			notFoundStatus, notFoundLen, err := fetchStatusLen(ctx, tester.Client, notFoundBaselineURL(baseURL, ep))
			if err != nil {
				continue
			}
			if onAttempt != nil {
				onAttempt(fmt.Sprintf("trying role %q's session against admin-shaped endpoint %s", tester.Role, ep.Path))
			}
			req, err := newRequest(ctx, http.MethodGet, testURL, nil)
			if err != nil {
				continue
			}
			status, body, raw, err := do(tester.Client, req)
			if err != nil {
				continue
			}
			if status == notFoundStatus && closeEnough(len(body), notFoundLen) {
				continue // rejected the same way a nonexistent resource is -- not a bypass
			}
			if status < 200 || status >= 300 {
				continue
			}
			// A 2xx status alone isn't proof this role actually reached
			// the admin page's real content: many REST frameworks return
			// HTTP 200 with an application-level rejection in the body
			// (the same false-positive class TestFunctionLevelWriteAccess
			// and TestCrossRole's write follow-up already guard against).
			if rejectionWordRe.MatchString(string(body)) {
				continue
			}
			out = append(out, Finding{
				Title: fmt.Sprintf("Function-level BOLA: role %q can reach admin-shaped endpoint %s", tester.Role, ep.Path),
				// Exploited deliberately false -- the description below
				// says outright "verify manually... before treating this
				// as confirmed," which would contradict Exploited:true.
				// Unlike TestCrossRole's object-level check (which proves
				// a SPECIFIC owned object's data came back), this only has
				// a role's own label to infer a privilege hierarchy from
				// -- a role plainly named "admin" that's excluded above,
				// but any other role reaching a path that merely LOOKS
				// admin-shaped isn't proof it's actually meant to be
				// restricted from that role.
				Severity: SeverityHigh, Exploited: false,
				Description: fmt.Sprintf("Using role %q's own session (a role not labeled as an admin role) to fetch %s "+
					"returned status %d -- a nonexistent-endpoint baseline for this role returned %d. This endpoint's path "+
					"looks privileged/admin-only; if that's correct, %q should not be able to reach it at all. Verify "+
					"manually that this role genuinely shouldn't have access before treating this as confirmed.",
					tester.Role, testURL, status, notFoundStatus, tester.Role),
				Evidence: testURL, URL: testURL, RawRequest: raw,
			})
		}
	}
	return out
}

// sensitiveActionRe excludes an admin-shaped write endpoint from
// TestFunctionLevelWriteAccess regardless of how privileged its path
// looks, when that path suggests an action with consequences beyond
// the target system itself: sending an email/notification, or a
// payment/crypto/financial transaction. Requested explicitly by the
// user who asked for this real (non-replay) write testing -- these
// stay off-limits no matter what.
var sensitiveActionRe = regexp.MustCompile(`(?i)(email|mail|notify|notification|sms|payment|pay|billing|invoice|charge|refund|crypto|wallet|transfer|withdraw|payout|wire)`)

// TestFunctionLevelWriteAccess extends TestFunctionLevelAccess's
// vertical/function-level check to admin-shaped WRITE endpoints
// (POST/PUT/PATCH -- DELETE is never attempted, the same rule every
// write test in this package follows). This is fundamentally
// different from TestCrossRole's own write follow-up (testWriteEndpoints),
// which only ever replays a role's own current values back so nothing
// real actually changes: there IS no safe-replay version of "can a
// non-admin role perform this admin action" -- the whole point is
// testing whether the action itself is reachable, so a successful call
// here genuinely performs it. Only ever called when the caller has
// explicitly opted into this (scope.EnableVerticalBOLAWriteTest) --
// never guessed at silently. sensitiveActionRe-matching endpoints are
// always skipped regardless of that opt-in.
//
// A payload is only ever built from real data: for a parameterized
// endpoint, the path parameter is filled with a real ID harvested from
// SOME role's own list-endpoint data (there's no "owner" concept for
// an admin action's target the way TestCrossRole has one for a role's
// own object) -- never a guessed placeholder. A documented request
// body is sent as "{}" rather than fabricated field values: this still
// exercises the endpoint's real authorization check (an auth failure
// happens before body validation in any correctly-ordered
// implementation), without inventing data this package has no honest
// way to know.
func TestFunctionLevelWriteAccess(ctx context.Context, baseURL string, endpoints []apischema.Endpoint, roles []RoleSession, onAttempt func(string)) []Finding {
	var writeEPs []apischema.Endpoint
	for _, ep := range endpoints {
		if ep.Method != "POST" && ep.Method != "PUT" && ep.Method != "PATCH" {
			continue
		}
		if !adminPathRe.MatchString(ep.Path) || sensitiveActionRe.MatchString(ep.Path) {
			continue
		}
		writeEPs = append(writeEPs, ep)
	}
	if len(writeEPs) > maxFunctionLevelEndpoints {
		writeEPs = writeEPs[:maxFunctionLevelEndpoints]
	}
	if len(writeEPs) == 0 {
		return nil
	}

	listEPs := apischema.ListEndpoints(endpoints)
	if len(listEPs) > maxListEndpoints {
		listEPs = listEPs[:maxListEndpoints]
	}
	idsByParam := map[string]string{}
	for _, rs := range roles {
		for _, ep := range listEPs {
			if ctx.Err() != nil {
				break
			}
			req, err := newRequest(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+ep.Path, nil)
			if err != nil {
				continue
			}
			status, body, _, err := do(rs.Client, req)
			if err != nil || status < 200 || status >= 300 {
				continue
			}
			for k, vs := range HarvestIDs(body) {
				if _, have := idsByParam[k]; !have && len(vs) > 0 {
					idsByParam[k] = vs[0]
				}
			}
		}
	}

	var out []Finding
	for _, tester := range roles {
		if ctx.Err() != nil {
			break
		}
		if privilegedRoleLabelRe.MatchString(tester.Role) {
			continue // this role is expected to reach admin-shaped endpoints
		}

		for _, ep := range writeEPs {
			if ctx.Err() != nil {
				break
			}
			notFoundStatus, notFoundLen, err := fetchStatusLen(ctx, tester.Client, notFoundBaselineURL(baseURL, ep))
			if err != nil {
				continue
			}
			pathParams := otherPathParamRe.FindAllString(ep.Path, -1)
			resolvedPath := ep.Path
			missingID := false
			for _, p := range pathParams {
				id, have := idsByParam[normalizeFieldName(strings.Trim(p, "{}"))]
				if !have {
					missingID = true
					break
				}
				resolvedPath = strings.Replace(resolvedPath, p, url.PathEscape(id), 1)
			}
			if missingID {
				continue // no real, harvested ID for this action's target -- skip rather than guess one
			}
			base, err := url.Parse(baseURL)
			if err != nil {
				continue
			}
			ref, err := url.Parse(resolvedPath)
			if err != nil {
				continue
			}
			fullURL := base.ResolveReference(ref).String()

			var reqBody []byte
			if len(ep.BodyFields) > 0 {
				reqBody = []byte("{}")
			}
			if onAttempt != nil {
				onAttempt(fmt.Sprintf("trying role %q's session against admin-shaped write endpoint %s %s -- this WILL perform the real action if accepted", tester.Role, ep.Method, fullURL))
			}
			wreq, err := newRequest(ctx, ep.Method, fullURL, reqBody)
			if err != nil {
				continue
			}
			status, respBody, raw, err := do(tester.Client, wreq)
			if err != nil {
				continue
			}
			if status == notFoundStatus && closeEnough(len(respBody), notFoundLen) {
				continue // rejected the same way a nonexistent endpoint is -- not a bypass
			}
			if status < 200 || status >= 300 {
				continue
			}
			// A 2xx status alone isn't proof the action was actually
			// performed: many REST frameworks return HTTP 200 with an
			// application-level rejection in the body.
			if rejectionWordRe.MatchString(string(respBody)) {
				continue
			}
			out = append(out, Finding{
				Title: fmt.Sprintf("Function-level BOLA: role %q can PERFORM admin-only action %s %s", tester.Role, ep.Method, ep.Path),
				// Exploited deliberately false, matching
				// TestFunctionLevelAccess's own read-only sibling check
				// immediately above -- this is the identical evidentiary
				// shape (2xx, not rejected, doesn't match the not-found
				// baseline) that check explicitly treats as insufficient
				// proof, for the same reason: an admin-shaped PATH being
				// reached isn't proof it was actually meant to be
				// restricted. Compounded here by an empty "{}" body sent
				// for an endpoint with documented BodyFields -- a real API
				// is very likely to reject that with its own 2xx
				// validation response ("no fields provided"), which
				// rejectionWordRe has no reliable way to catch, so a
				// harmless validation no-op could otherwise be misread as
				// a genuinely performed admin action.
				Severity: SeverityHigh, Exploited: false,
				Description: fmt.Sprintf("Using role %q's own session (a role not labeled as an admin role) to call %s %s "+
					"returned status %d, accepted rather than rejected -- a nonexistent-endpoint baseline for this role "+
					"returned %d. This request had a real (not replayed/safe) effect if accepted: if this endpoint does "+
					"what its path suggests, it may have now actually been performed by a non-admin account. Verify "+
					"manually what changed before treating this as confirmed -- an empty request body could also have "+
					"been rejected by the endpoint's own field validation with a 2xx status, which would look identical here.",
					tester.Role, ep.Method, fullURL, status, notFoundStatus),
				Evidence: fullURL, URL: fullURL, RawRequest: raw,
			})
		}
	}
	return out
}

// bodyOwnerFieldRe matches a JSON request-body field name that looks
// like it identifies WHICH user/account a write applies to -- userId,
// user_id, ownerId, accountId, customerId, memberId, clientId, in
// either casing convention. A write endpoint whose documented body
// includes one of these is a candidate for TestBodyFieldCrossRole:
// does the server actually validate this field against the caller's
// own authenticated session, or does it just trust whatever value the
// client sends?
var bodyOwnerFieldRe = regexp.MustCompile(`(?i)^(user|owner|account|customer|member|client)[_-]?id$`)

// maxBodyFieldWriteEndpoints bounds how many owner-field-carrying write
// endpoints get tested, since every one is tried across every
// (tester, victim) role pair.
const maxBodyFieldWriteEndpoints = 15

// TestBodyFieldCrossRole is TestCrossRole's write-side counterpart for
// object ownership carried in a JSON request BODY FIELD rather than a
// URL path parameter -- generalized from HackerOne #983070
// (Streamlabs): an authenticated write request's body contained a
// user_id field the server never validated against the caller's own
// session, letting one user submit a request accepted as if it came
// from a DIFFERENT (victim) user. TestCrossRole's own write follow-up
// (testWriteEndpoints) only ever varies a URL PATH parameter; nothing
// there touches a body field at all, so this is a genuinely distinct
// gap, not a duplicate check.
//
// For each documented write endpoint (POST/PUT/PATCH -- DELETE never
// attempted, the same rule every write check in this package follows)
// whose BodyFields include an owner-identifying name, this submits a
// payload containing ONLY that field, set to a DIFFERENT role's real,
// harvested ID value -- never a guessed/incrementing one -- under the
// TESTER's own authenticated session. An accepted (non-rejected)
// response is the finding.
//
// Exploited is deliberately false here, unlike TestCrossRole's own
// write finding: that check can verify the target object via a
// companion GET under the same path/ID scheme it's already cross-
// testing, but there's no equivalent safe companion read for an
// arbitrary body field alone here -- only that the substituted value
// was ACCEPTED, not visible proof it took effect. This is the same
// honesty standard TestFunctionLevelAccess already holds itself to for
// its own harder-to-verify case.
//
// This performs a REAL write (there's no safe-replay version of "does
// this field get trusted" the way TestCrossRole's own write follow-up
// replays an owner's own current values back) -- callers must gate
// this the same way they already gate TestFunctionLevelWriteAccess,
// behind scope.EnableVerticalBOLAWriteTest, never call it silently.
// sensitiveActionRe-matching endpoints (email/notification/payment/
// financial) are always skipped regardless of that opt-in, same as
// TestFunctionLevelWriteAccess.
func TestBodyFieldCrossRole(ctx context.Context, baseURL string, endpoints []apischema.Endpoint, roles []RoleSession, onAttempt func(string)) []Finding {
	if len(roles) < 2 {
		return nil
	}

	var writeEPs []apischema.Endpoint
	for _, ep := range endpoints {
		if ep.Method != "POST" && ep.Method != "PUT" && ep.Method != "PATCH" {
			continue
		}
		if sensitiveActionRe.MatchString(ep.Path) {
			continue
		}
		for _, f := range ep.BodyFields {
			if bodyOwnerFieldRe.MatchString(f) {
				writeEPs = append(writeEPs, ep)
				break
			}
		}
	}
	if len(writeEPs) > maxBodyFieldWriteEndpoints {
		writeEPs = writeEPs[:maxBodyFieldWriteEndpoints]
	}
	if len(writeEPs) == 0 {
		return nil
	}

	listEPs := apischema.ListEndpoints(endpoints)
	if len(listEPs) > maxListEndpoints {
		listEPs = listEPs[:maxListEndpoints]
	}
	harvest := harvestAll(ctx, baseURL, listEPs, roles)

	var out []Finding
	for _, tester := range roles {
		for _, victim := range roles {
			if ctx.Err() != nil {
				return out
			}
			if tester.Role == victim.Role {
				continue
			}

			for _, ep := range writeEPs {
				if ctx.Err() != nil {
					break
				}
				var ownerField string
				for _, f := range ep.BodyFields {
					if bodyOwnerFieldRe.MatchString(f) {
						ownerField = f
						break
					}
				}
				if ownerField == "" {
					continue
				}
				victimValues := harvest[victim.Role][normalizeFieldName(ownerField)]
				if len(victimValues) == 0 {
					continue // no real, harvested ID for victim under this field name -- nothing safe to substitute
				}
				victimID := victimValues[0]

				fullURL := BuildURL(baseURL, ep.Path, "", "")
				if fullURL == "" {
					continue
				}
				body, err := json.Marshal(map[string]any{ownerField: victimID})
				if err != nil {
					continue
				}

				if onAttempt != nil {
					onAttempt(fmt.Sprintf("trying role %q's session against %s %s with body field %q set to role %q's own real ID (%s)",
						tester.Role, ep.Method, fullURL, ownerField, victim.Role, victimID))
				}
				req, err := newRequest(ctx, ep.Method, fullURL, body)
				if err != nil {
					continue
				}
				status, respBody, raw, err := do(tester.Client, req)
				if err != nil {
					continue
				}
				if status < 200 || status >= 300 {
					continue
				}
				// A 2xx status alone isn't proof: many REST frameworks
				// return HTTP 200 with an application-level rejection in
				// the body, the same false-positive class every other
				// write check in this package already guards against.
				if rejectionWordRe.MatchString(string(respBody)) {
					continue
				}
				out = append(out, Finding{
					Title:    fmt.Sprintf("BOLA: %s's session can submit a write attributed to %s via body field %q at %s %s", tester.Role, victim.Role, ownerField, ep.Method, ep.Path),
					Severity: SeverityHigh, Exploited: false,
					Description: fmt.Sprintf("Using role %q's own authenticated session to call %s %s with the request body's %q "+
						"field set to role %q's own real, harvested identifier (%s) -- rather than %q's own -- returned status %d, "+
						"accepted rather than rejected. This suggests the server does not validate this body field against the "+
						"actual authenticated session, letting one user submit a request the server processes as if it came from a "+
						"different user's account (HackerOne #983070, Streamlabs, is a real-world instance of exactly this bug shape). "+
						"Verify manually whether the substituted identifier actually took effect (e.g. via a companion read of the "+
						"created/modified object).",
						tester.Role, ep.Method, fullURL, ownerField, victim.Role, victimID, tester.Role, status),
					Evidence: fullURL, URL: fullURL, RawRequest: raw,
				})
			}
		}
	}
	return out
}
