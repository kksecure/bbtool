package apischema

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
)

const openapiV3Doc = `{
  "openapi": "3.0.0",
  "paths": {
    "/users/{id}": {
      "get": {
        "parameters": [
          {"name": "id", "in": "path"},
          {"name": "expand", "in": "query"}
        ]
      }
    },
    "/search": {
      "get": {
        "parameters": [
          {"name": "q", "in": "query"},
          {"name": "sort", "in": "query"}
        ]
      }
    },
    "/login": {
      "post": {
        "parameters": []
      }
    }
  }
}`

func TestParse_ExtractsEndpointsAndParams(t *testing.T) {
	endpoints := Parse([]byte(openapiV3Doc))
	if len(endpoints) != 3 {
		t.Fatalf("expected 3 endpoints, got %d: %+v", len(endpoints), endpoints)
	}
}

func TestParse_NotAnOpenAPIDocReturnsNil(t *testing.T) {
	if got := Parse([]byte(`{"hello":"world"}`)); got != nil {
		t.Errorf("expected nil for a non-OpenAPI document, got: %+v", got)
	}
	if got := Parse([]byte(`not even json`)); got != nil {
		t.Errorf("expected nil for invalid JSON, got: %+v", got)
	}
}

// openapiV3DocWithBody mirrors the real shape confirmed against a live
// NestJS/Swagger API: a requestBody referencing a components.schemas
// entry by $ref, whose own properties are the actual field names.
const openapiV3DocWithBody = `{
  "openapi": "3.0.0",
  "paths": {
    "/users/{userId}": {
      "post": {
        "requestBody": {
          "content": {
            "application/json": {
              "schema": {"$ref": "#/components/schemas/UpdateUserDTO"}
            }
          }
        }
      }
    }
  },
  "components": {
    "schemas": {
      "UpdateUserDTO": {
        "type": "object",
        "properties": {
          "firstname": {"type": "string"},
          "email": {"type": "string"}
        }
      }
    }
  }
}`

func TestParse_ResolvesRequestBodyRefIntoBodyFields(t *testing.T) {
	endpoints := Parse([]byte(openapiV3DocWithBody))
	if len(endpoints) != 1 {
		t.Fatalf("expected 1 endpoint, got %d", len(endpoints))
	}
	got := map[string]bool{}
	for _, f := range endpoints[0].BodyFields {
		got[f] = true
	}
	if !got["firstname"] || !got["email"] {
		t.Errorf("expected BodyFields to include firstname and email, got %v", endpoints[0].BodyFields)
	}
}

const swaggerV2DocWithBody = `{
  "swagger": "2.0",
  "paths": {
    "/users/{userId}": {
      "put": {
        "parameters": [
          {"name": "body", "in": "body", "schema": {"$ref": "#/definitions/UpdateUserDTO"}}
        ]
      }
    }
  },
  "definitions": {
    "UpdateUserDTO": {
      "properties": {
        "lastname": {"type": "string"}
      }
    }
  }
}`

// TestParse_SwaggerV2DefinitionsRef confirms the v2 "definitions"
// convention doesn't need a requestBody at all (v2 puts a body
// parameter inside "parameters" instead) -- Parse still succeeds and
// produces the endpoint even though BodyFields stays empty for v2's
// body-in-parameters shape, which is a real, accepted gap (v2 request
// bodies are described differently enough that resolving them isn't
// worth the added complexity when v3 -- what every real target seen
// so far actually uses -- is fully handled).
func TestParse_SwaggerV2DefinitionsRef(t *testing.T) {
	endpoints := Parse([]byte(swaggerV2DocWithBody))
	if len(endpoints) != 1 {
		t.Fatalf("expected 1 endpoint (v2 doc should still parse), got %d", len(endpoints))
	}
}

func TestLastPathParam(t *testing.T) {
	cases := []struct {
		path     string
		wantName string
		wantOK   bool
	}{
		{"/v1/api/experts/expert-details/{expertId}/{caseId}", "caseId", true},
		{"/v1/api/users/{userId}", "userId", true},
		{"/v1/api/search", "", false},
	}
	for _, c := range cases {
		name, ok := LastPathParam(c.path)
		if ok != c.wantOK || name != c.wantName {
			t.Errorf("LastPathParam(%q) = (%q, %v), want (%q, %v)", c.path, name, ok, c.wantName, c.wantOK)
		}
	}
}

func TestGroupByLastPathParam(t *testing.T) {
	endpoints := []Endpoint{
		{Path: "/users/{userId}", Method: "GET"},
		{Path: "/users/update/{userId}", Method: "POST"},
		{Path: "/cases/{caseId}", Method: "GET"},
		{Path: "/search", Method: "GET"},
	}
	groups := GroupByLastPathParam(endpoints)
	if len(groups["userId"]) != 2 {
		t.Errorf("expected 2 endpoints grouped under userId, got %d", len(groups["userId"]))
	}
	if len(groups["caseId"]) != 1 {
		t.Errorf("expected 1 endpoint grouped under caseId, got %d", len(groups["caseId"]))
	}
	if _, ok := groups[""]; ok {
		t.Error("a path with no param should never produce a group")
	}
}

func TestListEndpoints(t *testing.T) {
	endpoints := []Endpoint{
		{Path: "/users", Method: "GET"},
		{Path: "/users/{userId}", Method: "GET"},
		{Path: "/users", Method: "POST"},
	}
	list := ListEndpoints(endpoints)
	if len(list) != 1 || list[0].Path != "/users" {
		t.Fatalf("expected exactly the bare GET /users, got %+v", list)
	}
}

// TestDedupeEndpoints_DropsRepeatMethodPath locks in a real bug found
// via a live scan: an explicit APIDocsSource and webenum's own
// auto-discovery independently parsing the same Swagger doc produced
// literal duplicate endpoints, which made apibola fire the same
// cross-role request more than once for no added evidence.
func TestDedupeEndpoints_DropsRepeatMethodPath(t *testing.T) {
	eps := []Endpoint{
		{Path: "/users/{id}", Method: "GET"},
		{Path: "/users/{id}", Method: "GET"},
		{Path: "/users/{id}", Method: "PUT", BodyFields: []string{"name"}},
		{Path: "/users", Method: "GET"},
	}
	deduped := DedupeEndpoints(eps)
	if len(deduped) != 3 {
		t.Fatalf("expected 3 deduped endpoints, got %d: %+v", len(deduped), deduped)
	}
}

func TestFetchAndParse_RawJSON(t *testing.T) {
	eps := FetchAndParse(context.Background(), http.DefaultClient, openapiV3Doc)
	if len(eps) != 3 {
		t.Fatalf("expected 3 endpoints from raw pasted JSON, got %d", len(eps))
	}
}

func TestFetchAndParse_URLDirectJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(openapiV3Doc))
	}))
	defer srv.Close()

	eps := FetchAndParse(context.Background(), srv.Client(), srv.URL+"/openapi.json")
	if len(eps) != 3 {
		t.Fatalf("expected 3 endpoints, got %d", len(eps))
	}
}

// TestFetchAndParse_URLFallsBackToJSONSuffix locks in the real-world
// fix confirmed against a live NestJS API: a source URL pointing at
// the Swagger UI HTML shell (not the raw JSON) still works, by retrying
// once at "<source>-json".
func TestFetchAndParse_URLFallsBackToJSONSuffix(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/docs-json":
			w.Write([]byte(openapiV3Doc))
		default:
			w.Write([]byte("<html><body>Swagger UI</body></html>"))
		}
	}))
	defer srv.Close()

	eps := FetchAndParse(context.Background(), srv.Client(), srv.URL+"/api/docs")
	if len(eps) != 3 {
		t.Fatalf("expected 3 endpoints via the -json fallback, got %d", len(eps))
	}
}

func TestFuzzableURLs_SynthesizesPathAndQueryParams(t *testing.T) {
	endpoints := Parse([]byte(openapiV3Doc))
	urls := FuzzableURLs("https://api.example.com", endpoints)
	sort.Strings(urls)

	want := map[string]bool{
		"https://api.example.com/users/1?expand=1":  true,
		"https://api.example.com/search?q=1&sort=1": true,
		"https://api.example.com/login":             true,
	}
	if len(urls) != len(want) {
		t.Fatalf("expected %d URLs, got %d: %v", len(want), len(urls), urls)
	}
	for _, u := range urls {
		if !want[u] {
			t.Errorf("unexpected URL: %s", u)
		}
	}
}

// postmanCollectionFixture mirrors a real Postman v2.1 export: nested
// folders, a "{{baseUrl}}" collection variable in the host (never in
// Path, which is why Path -- not Raw -- is what this package actually
// reads), a ":id"-style path variable, a disabled query param that
// must NOT be extracted, and both a raw-JSON body and a urlencoded
// body across different requests.
const postmanCollectionFixture = `{
  "info": { "name": "Example API" },
  "item": [
    {
      "name": "Users",
      "item": [
        {
          "name": "Get user",
          "request": {
            "method": "GET",
            "url": {
              "raw": "{{baseUrl}}/users/:id?expand=profile",
              "host": ["{{baseUrl}}"],
              "path": ["users", ":id"],
              "query": [
                {"key": "expand", "value": "profile"},
                {"key": "debug", "value": "1", "disabled": true}
              ]
            }
          }
        },
        {
          "name": "Create user",
          "request": {
            "method": "POST",
            "url": {
              "raw": "{{baseUrl}}/users",
              "host": ["{{baseUrl}}"],
              "path": ["users"]
            },
            "body": {
              "mode": "raw",
              "raw": "{\"username\": \"alice\", \"role\": \"admin\"}"
            }
          }
        }
      ]
    },
    {
      "name": "Login (form-encoded)",
      "request": {
        "method": "POST",
        "url": { "raw": "{{baseUrl}}/login", "host": ["{{baseUrl}}"], "path": ["login"] },
        "body": {
          "mode": "urlencoded",
          "urlencoded": [
            {"key": "username", "value": "alice"},
            {"key": "password", "value": "hunter2"},
            {"key": "remember", "value": "1", "disabled": true}
          ]
        }
      }
    },
    {
      "name": "Health check (bare string url)",
      "request": { "method": "GET", "url": "{{baseUrl}}/health" }
    }
  ]
}`

// TestParse_PostmanCollection_ExtractsNestedEndpoints locks in the core
// Postman support: folders recurse, path variables normalize to the
// SAME "{param}" shape OpenAPI endpoints already use, a disabled query
// param is dropped, and both a request's structured url object and its
// bare-string form are handled.
func TestParse_PostmanCollection_ExtractsNestedEndpoints(t *testing.T) {
	eps := Parse([]byte(postmanCollectionFixture))
	if len(eps) != 4 {
		t.Fatalf("expected 4 endpoints (folders recursed into), got %d: %+v", len(eps), eps)
	}

	byKey := map[string]Endpoint{}
	for _, ep := range eps {
		byKey[ep.Method+" "+ep.Path] = ep
	}

	getUser, ok := byKey["GET /users/{id}"]
	if !ok {
		t.Fatalf("expected a normalized GET /users/{id} endpoint, got: %+v", eps)
	}
	if len(getUser.Params) != 1 || getUser.Params[0].Name != "expand" {
		t.Errorf("expected only the non-disabled 'expand' query param, got: %+v", getUser.Params)
	}

	if _, ok := byKey["POST /users"]; !ok {
		t.Errorf("expected a POST /users endpoint, got: %+v", eps)
	}
	if _, ok := byKey["POST /login"]; !ok {
		t.Errorf("expected a POST /login endpoint, got: %+v", eps)
	}
	if _, ok := byKey["GET /health"]; !ok {
		t.Errorf("expected a GET /health endpoint from the bare-string url form, got: %+v", eps)
	}
}

// TestParse_PostmanCollection_ExtractsBodyFieldNamesNotValues locks in
// that apibola's own same-value-replay use case gets field NAMES from
// both raw-JSON and urlencoded bodies -- and never the captured
// example's real values (a Postman export often carries a real
// tester's actual credentials/data, which must never leak into a
// generated request).
func TestParse_PostmanCollection_ExtractsBodyFieldNamesNotValues(t *testing.T) {
	eps := Parse([]byte(postmanCollectionFixture))
	var createUser, login Endpoint
	for _, ep := range eps {
		if ep.Method == "POST" && ep.Path == "/users" {
			createUser = ep
		}
		if ep.Method == "POST" && ep.Path == "/login" {
			login = ep
		}
	}

	wantCreateUserFields := map[string]bool{"username": true, "role": true}
	if len(createUser.BodyFields) != len(wantCreateUserFields) {
		t.Fatalf("expected %d raw-JSON body fields, got %d: %v", len(wantCreateUserFields), len(createUser.BodyFields), createUser.BodyFields)
	}
	for _, f := range createUser.BodyFields {
		if !wantCreateUserFields[f] {
			t.Errorf("unexpected body field %q", f)
		}
		if f == "alice" || f == "admin" {
			t.Errorf("a captured example VALUE leaked into BodyFields: %q", f)
		}
	}

	wantLoginFields := map[string]bool{"username": true, "password": true}
	if len(login.BodyFields) != len(wantLoginFields) {
		t.Fatalf("expected %d urlencoded body fields (disabled 'remember' excluded), got %d: %v", len(wantLoginFields), len(login.BodyFields), login.BodyFields)
	}
	for _, f := range login.BodyFields {
		if !wantLoginFields[f] {
			t.Errorf("unexpected urlencoded body field %q", f)
		}
	}
}

// TestParse_PostmanCollection_FeedsFuzzableURLsUnchanged proves the
// whole point of reusing the Endpoint struct: a Postman-sourced
// endpoint flows through FuzzableURLs -- and therefore nuclei's DAST
// engine and apibola's BOLA testing -- exactly like a Swagger-sourced
// one, with no separate code path and no separate false-positive risk.
func TestParse_PostmanCollection_FeedsFuzzableURLsUnchanged(t *testing.T) {
	eps := Parse([]byte(postmanCollectionFixture))
	urls := FuzzableURLs("https://api.example.com", eps)
	sort.Strings(urls)

	want := map[string]bool{
		"https://api.example.com/users/1?expand=1": true,
		"https://api.example.com/users":            true,
		"https://api.example.com/login":            true,
		"https://api.example.com/health":           true,
	}
	if len(urls) != len(want) {
		t.Fatalf("expected %d fuzzable URLs, got %d: %v", len(want), len(urls), urls)
	}
	for _, u := range urls {
		if !want[u] {
			t.Errorf("unexpected URL: %s", u)
		}
	}
}

func TestParse_NotAPostmanCollectionEitherReturnsNil(t *testing.T) {
	if got := Parse([]byte(`{"item": "not an array"}`)); got != nil {
		t.Errorf("expected nil when item isn't a list of requests, got: %+v", got)
	}
	if got := Parse([]byte(`{"item": []}`)); got != nil {
		t.Errorf("expected nil for an empty collection, got: %+v", got)
	}
}

func TestFetchAndParse_PostmanCollectionRawJSON(t *testing.T) {
	eps := FetchAndParse(context.Background(), http.DefaultClient, postmanCollectionFixture)
	if len(eps) != 4 {
		t.Fatalf("expected 4 endpoints from a raw pasted Postman collection, got %d", len(eps))
	}
}

func containsString(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}

// TestBaselineParams_SchemaSourcedEndpointTestsCredentialShapedFields
// is the first of three regression tests locking in the 2026-10-19 fix
// for a real gap (first found live as "JS-mined endpoints with every
// body field credential-shaped get zero SQLi/XSS testing"): a
// schema-sourced Endpoint (apischema.Parse, or identically-shaped
// jsendpoints-mined one) never has a real ExampleBody/ExampleQuery
// value for ANY field -- every baseline value BaselineParams itself
// assigns is already the synthetic "1"/"test" placeholder, so there is
// no real credential value ever at risk, and excluding a credential-
// NAMED field there used to protect nothing. The exact live example
// (network-portal.rain.xyz's /v1/auth/verify-code, whose only two body
// fields are "email" and "code") is used directly.
func TestBaselineParams_SchemaSourcedEndpointTestsCredentialShapedFields(t *testing.T) {
	ep := Endpoint{
		Path: "/v1/auth/verify-code", Method: "POST",
		BodyFields: []string{"email", "code"},
		// ExampleBody deliberately nil/unset -- the real shape of both
		// apischema.Parse and every jsendpoints-mined Endpoint.
	}
	_, bodyTargets, _, _ := BaselineParams(ep)
	if !containsString(bodyTargets, "email") {
		t.Errorf("expected 'email' to be a real test target on a schema-sourced endpoint with no real example value, got targets=%v", bodyTargets)
	}
	if !containsString(bodyTargets, "code") {
		t.Errorf("expected 'code' to be a real test target, got targets=%v", bodyTargets)
	}
}

// TestBaselineParams_RealCapturedCredentialValueStillExcluded is the
// second regression test: a FromRequest-sourced Endpoint built from
// REAL, non-login captured traffic (e.g. an authenticated PUT to
// /api/profile whose body legitimately contains the logged-in
// account's own real email) must keep its protection exactly as
// before -- this is the one row of the three the original exclusion
// was actually built to guard, and the fix must not weaken it.
func TestBaselineParams_RealCapturedCredentialValueStillExcluded(t *testing.T) {
	ep := Endpoint{
		Path: "/api/profile", Method: "PUT",
		BodyFields:  []string{"email", "displayName"},
		ExampleBody: map[string]string{"email": "real.logged.in.user@example.com", "displayName": "Real User"},
		// IsLoginSubmission left false -- this is NOT the captured login
		// request, just an ordinary authenticated page that happens to
		// redisplay the account's own real email.
	}
	_, bodyTargets, _, baselineBody := BaselineParams(ep)
	if containsString(bodyTargets, "email") {
		t.Errorf("expected 'email' (a real captured credential value) to stay excluded, got targets=%v", bodyTargets)
	}
	if !containsString(bodyTargets, "displayName") {
		t.Errorf("expected the ordinary 'displayName' field to still be a real test target, got targets=%v", bodyTargets)
	}
	if baselineBody["email"] != "real.logged.in.user@example.com" {
		t.Errorf("expected the real email value to still be kept in the baseline body map (so the request isn't rejected for a missing field), got %q", baselineBody["email"])
	}
}

// TestBaselineParams_LoginSubmissionStillTestsCredentialFields is the
// third regression test: IsLoginSubmission's own pre-existing exemption
// (2026-10-07, OWASP Juice Shop) must keep working unchanged -- a
// captured login request's email/password fields stay eligible targets
// regardless of hasRealValue, since that's the entire point of testing
// a login endpoint for SQL-injection auth bypass.
func TestBaselineParams_LoginSubmissionStillTestsCredentialFields(t *testing.T) {
	ep := Endpoint{
		Path: "/rest/user/login", Method: "POST",
		BodyFields:        []string{"email", "password"},
		ExampleBody:       map[string]string{"email": "victim@example.com", "password": "hunter2"},
		IsLoginSubmission: true,
	}
	_, bodyTargets, _, _ := BaselineParams(ep)
	if !containsString(bodyTargets, "email") || !containsString(bodyTargets, "password") {
		t.Errorf("expected both email and password to stay eligible targets on a login submission, got targets=%v", bodyTargets)
	}
}

// TestBaselineParams_RealCapturedCredentialQueryValueStillExcluded
// proves the identical fix on the QUERY-parameter loop (not just the
// body-field loop) keeps its own real-value protection too.
func TestBaselineParams_RealCapturedCredentialQueryValueStillExcluded(t *testing.T) {
	ep := Endpoint{
		Path: "/account", Method: "GET",
		Params:       []Param{{Name: "username", In: "query"}, {Name: "sort", In: "query"}},
		ExampleQuery: map[string]string{"username": "real.logged.in.user", "sort": "desc"},
	}
	queryTargets, _, _, _ := BaselineParams(ep)
	if containsString(queryTargets, "username") {
		t.Errorf("expected 'username' (a real captured value) to stay excluded, got targets=%v", queryTargets)
	}
	if !containsString(queryTargets, "sort") {
		t.Errorf("expected the ordinary 'sort' param to still be a real test target, got targets=%v", queryTargets)
	}
}

// TestFieldLooksLikePassword is the regression test for a real
// coverage bug a project self-audit found: making every character of
// "word" independently optional reduced the pattern to matching bare
// "pass" alone, silently misclassifying fields like "passportNumber"
// as credential fields and excluding them from injection testing.
func TestFieldLooksLikePassword(t *testing.T) {
	shouldMatch := []string{"password", "Password", "passwd", "pass_word", "pass-word", "userPassword", "PASSWORD_HASH", "pwd"}
	for _, name := range shouldMatch {
		if !FieldLooksLikePassword.MatchString(name) {
			t.Errorf("expected %q to match FieldLooksLikePassword (it's a real password-shaped field name)", name)
		}
	}

	shouldNotMatch := []string{"passenger", "passport", "passportNumber", "passcode", "passphrase_hint"}
	for _, name := range shouldNotMatch {
		if FieldLooksLikePassword.MatchString(name) {
			t.Errorf("expected %q NOT to match FieldLooksLikePassword (it's a real field name that merely starts with \"pass\")", name)
		}
	}
}
