package apibola

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"bbtool/internal/modules/apischema"
)

func TestHarvestIDs_TruePositivesAndNoFalsePositives(t *testing.T) {
	body := []byte(`{
		"data": [
			{"userId": "u-1", "firstname": "Alice", "valid": true, "paid": 42, "solid": "yes"},
			{"userId": "u-2", "caseId": 7, "_id": "mongo-abc", "avoid": "x"}
		]
	}`)
	got := HarvestIDs(body)

	if !contains(got["userid"], "u-1") || !contains(got["userid"], "u-2") {
		t.Errorf("expected userid values u-1/u-2, got %v", got["userid"])
	}
	if !contains(got["caseid"], "7") {
		t.Errorf("expected caseid value 7, got %v", got["caseid"])
	}
	if !contains(got["id"], "mongo-abc") {
		t.Errorf("expected _id normalized to id with value mongo-abc, got %v", got["id"])
	}
	for _, falsePositiveField := range []string{"valid", "paid", "solid", "avoid"} {
		if _, ok := got[falsePositiveField]; ok {
			t.Errorf("field %q should not be treated as an ID field, got %v", falsePositiveField, got[falsePositiveField])
		}
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func TestBuildURL_SubstitutesNamedParamAndPlaceholdersOthers(t *testing.T) {
	got := BuildURL("https://api.example.com", "/v1/experts/{expertId}/{caseId}", "caseId", "42")
	want := "https://api.example.com/v1/experts/1/42"
	if got != want {
		t.Errorf("BuildURL = %q, want %q", got, want)
	}
}

func TestBuildWritePayload_FindsFieldsInNestedEnvelope(t *testing.T) {
	source := map[string]any{
		"statusCode": float64(200),
		"data": map[string]any{
			"firstname": "Alice",
			"email":     "alice@example.com",
		},
	}
	payload, ok := BuildWritePayload([]string{"firstname", "email", "missingField"}, source)
	if !ok {
		t.Fatal("expected ok=true")
	}
	if payload["firstname"] != "Alice" || payload["email"] != "alice@example.com" {
		t.Errorf("unexpected payload: %+v", payload)
	}
	if _, ok := payload["missingField"]; ok {
		t.Error("missingField should not be in the payload at all")
	}
}

func TestBuildWritePayload_NoMatchReturnsNotOK(t *testing.T) {
	_, ok := BuildWritePayload([]string{"somethingElse"}, map[string]any{"unrelated": "x"})
	if ok {
		t.Error("expected ok=false when nothing matches")
	}
}

// newTestAPI builds a small, realistic REST API with two "case" objects
// -- one per role -- a list endpoint, a GET detail endpoint, a PUT
// update endpoint, and a DELETE endpoint that fails the test if ever
// called (proving apibola never attempts it). guarded controls whether
// cross-role access is actually blocked (the "properly secured" case).
type caseObj struct {
	Owner string
	Name  string
}

func newTestAPI(t *testing.T, guarded bool) (*httptest.Server, map[string]*caseObj) {
	t.Helper()
	cases := map[string]*caseObj{
		"case-owner": {Owner: "owner", Name: "Owner's case"},
		"case-other": {Owner: "tester", Name: "Tester's own case"},
	}
	var mu sync.Mutex
	deleteCalled := false

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/api/cases/my-list", func(w http.ResponseWriter, r *http.Request) {
		role := r.Header.Get("X-Role")
		mu.Lock()
		defer mu.Unlock()
		var out []map[string]any
		for id, c := range cases {
			if c.Owner == role {
				out = append(out, map[string]any{"caseId": id, "name": c.Name})
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"data": out})
	})
	mux.HandleFunc("/v1/api/cases/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/v1/api/cases/")
		if id == "my-list" {
			return
		}
		role := r.Header.Get("X-Role")
		mu.Lock()
		c, exists := cases[id]
		mu.Unlock()

		switch r.Method {
		case http.MethodGet:
			if !exists {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			if guarded && c.Owner != role {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"caseId": id, "name": c.Name, "owner": c.Owner}})
		case http.MethodPut:
			if !exists {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			if guarded && c.Owner != role {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			if name, ok := body["name"].(string); ok {
				c.Name = name
			}
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			deleteCalled = true
			t.Error("DELETE must never be called by apibola")
			w.WriteHeader(http.StatusOK)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(func() {
		srv.Close()
		if deleteCalled {
			t.Error("DELETE was called during this test")
		}
	})
	return srv, cases
}

// roleClient wraps http.DefaultTransport to inject an X-Role header,
// standing in for a real authenticated session's cookie/token -- the
// mechanism differs, but from apibola's point of view a RoleSession is
// just "a client that authenticates as this role", which this
// satisfies just as well as a real cookie jar would.
type roleHeaderTransport struct{ role string }

func (t roleHeaderTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r.Header.Set("X-Role", t.role)
	return http.DefaultTransport.RoundTrip(r)
}

func roleSessions(roles ...string) []RoleSession {
	var out []RoleSession
	for _, r := range roles {
		out = append(out, RoleSession{Role: r, Client: &http.Client{Transport: roleHeaderTransport{role: r}}})
	}
	return out
}

var testEndpoints = []apischema.Endpoint{
	{Path: "/v1/api/cases/my-list", Method: "GET"},
	{Path: "/v1/api/cases/{caseId}", Method: "GET"},
	{Path: "/v1/api/cases/{caseId}", Method: "PUT", BodyFields: []string{"name"}},
	{Path: "/v1/api/cases/{caseId}", Method: "DELETE"},
}

func TestTestCrossRole_FindsRealBOLAOnUnguardedAPI(t *testing.T) {
	srv, cases := newTestAPI(t, false)
	roles := roleSessions("owner", "tester")

	findings := TestCrossRole(context.Background(), srv.URL, testEndpoints, roles, false, nil)

	var sawRead, sawWrite bool
	for _, f := range findings {
		if !f.Exploited {
			continue
		}
		if f.RawRequest == "" {
			t.Errorf("exploited finding %q has no captured raw request", f.Title)
		}
		if strings.Contains(f.Title, "can read") {
			sawRead = true
		}
		if strings.Contains(f.Title, "can modify") {
			sawWrite = true
		}
	}
	if !sawRead {
		t.Errorf("expected a BOLA read finding, got %+v", findings)
	}
	if !sawWrite {
		t.Errorf("expected a BOLA write finding, got %+v", findings)
	}
	if cases["case-owner"].Name != "Owner's case" {
		t.Errorf("write test must replay the SAME value, not corrupt it -- got %q", cases["case-owner"].Name)
	}
}

// TestTestWriteEndpoints_SkipsSensitiveActionEndpoints locks in a real
// safety gap: testWriteEndpoints (TestCrossRole's write follow-up, which
// runs unconditionally, with no opt-in gate) never checked
// sensitiveActionRe at all, unlike its two sibling functions --
// resubmitting even a role's own current values to a verb/action-style
// endpoint like a wallet withdrawal isn't guaranteed side-effect-free.
func TestTestWriteEndpoints_SkipsSensitiveActionEndpoints(t *testing.T) {
	var safeCalls, sensitiveCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/api/accounts/1", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "1", "balance": "100"}})
	})
	mux.HandleFunc("/v1/api/accounts/1/rename", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&safeCalls, 1)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/v1/api/accounts/1/withdraw", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&sensitiveCalls, 1)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	roles := roleSessions("owner", "tester")
	writes := []apischema.Endpoint{
		{Path: "/v1/api/accounts/{id}/rename", Method: "POST", BodyFields: []string{"balance"}},
		{Path: "/v1/api/accounts/{id}/withdraw", Method: "POST", BodyFields: []string{"balance"}},
	}
	getURL := srv.URL + "/v1/api/accounts/1"
	findings := testWriteEndpoints(context.Background(), srv.URL, getURL, "id", "1", roles[0], roles[1], writes, false, nil)

	if atomic.LoadInt32(&sensitiveCalls) != 0 {
		t.Error("expected the sensitive-action (withdraw) endpoint to never be called at all")
	}
	if atomic.LoadInt32(&safeCalls) == 0 {
		t.Error("expected the genuinely safe (rename) endpoint to still be tested")
	}
	var sawSafeFinding bool
	for _, f := range findings {
		if strings.Contains(f.URL, "withdraw") {
			t.Errorf("expected no finding for the sensitive-action endpoint, got %+v", f)
		}
		if strings.Contains(f.URL, "rename") {
			sawSafeFinding = true
		}
	}
	if !sawSafeFinding {
		t.Errorf("expected a finding for the safe endpoint, got %+v", findings)
	}
}

func TestTestCrossRole_NoFindingsOnProperlyGuardedAPI(t *testing.T) {
	srv, _ := newTestAPI(t, true)
	roles := roleSessions("owner", "tester")

	findings := TestCrossRole(context.Background(), srv.URL, testEndpoints, roles, false, nil)
	for _, f := range findings {
		if f.Exploited {
			t.Errorf("expected no exploited findings against a properly-guarded API, got %+v", f)
		}
	}
}

// newAdminPanelAPI builds a real "/v1/api/admin/users" endpoint that
// checks the role header when guarded, or serves anyone when not.
func newAdminPanelAPI(t *testing.T, guarded bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/api/admin/users", func(w http.ResponseWriter, r *http.Request) {
		if guarded && r.Header.Get("X-Role") != "admin" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Write([]byte(`{"data": ["user1", "user2"]}`))
	})
	return httptest.NewServer(mux)
}

var adminEndpointList = []apischema.Endpoint{
	{Path: "/v1/api/admin/users", Method: "GET"},
}

func TestTestFunctionLevelAccess_FindsVerticalEscalationOnUnguardedAPI(t *testing.T) {
	srv := newAdminPanelAPI(t, false)
	defer srv.Close()
	roles := roleSessions("admin", "customer")

	findings := TestFunctionLevelAccess(context.Background(), srv.URL, adminEndpointList, roles, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding (only the non-admin role should be tested/flagged), got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Title, `"customer"`) {
		t.Errorf("expected the finding to name the customer role, got %q", findings[0].Title)
	}
	if findings[0].RawRequest == "" {
		t.Error("expected a captured raw request")
	}
}

func TestTestFunctionLevelAccess_NoFindingsOnProperlyGuardedAPI(t *testing.T) {
	srv := newAdminPanelAPI(t, true)
	defer srv.Close()
	roles := roleSessions("admin", "customer")

	findings := TestFunctionLevelAccess(context.Background(), srv.URL, adminEndpointList, roles, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a properly-guarded API, got %+v", findings)
	}
}

func TestTestFunctionLevelAccess_NeverTestsAdminLabeledRole(t *testing.T) {
	srv := newAdminPanelAPI(t, false)
	defer srv.Close()
	// Only an admin-labeled role -- should be skipped entirely, not
	// flagged just because the endpoint happens to be unguarded.
	roles := roleSessions("admin")

	findings := TestFunctionLevelAccess(context.Background(), srv.URL, adminEndpointList, roles, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when only an admin-labeled role is present, got %+v", findings)
	}
}

// TestTestFunctionLevelAccess_NeverTestsPrivilegedRoleLabelBeyondAdmin
// locks in the fix for a real gap: the privileged-role check was a bare
// "admin" substring match, so a role literally named "superuser" or
// "owner" -- just as expected to reach an admin-shaped endpoint as one
// named "admin" -- would be tested and its own legitimate access
// misreported as a vertical-BOLA finding.
func TestTestFunctionLevelAccess_NeverTestsPrivilegedRoleLabelBeyondAdmin(t *testing.T) {
	srv := newAdminPanelAPI(t, false)
	defer srv.Close()
	roles := roleSessions("superuser", "owner", "root-user")

	findings := TestFunctionLevelAccess(context.Background(), srv.URL, adminEndpointList, roles, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when every tester role is privileged-shaped (superuser/owner/root), got %+v", findings)
	}
}

// TestTestFunctionLevelAccess_NoFindingWhen200WithRejectionBody locks
// in a real gap: unlike its sibling functions, this check had no
// rejectionWordRe filter, so a REST API that returns HTTP 200 with an
// application-level rejection body (a common real-world shape) would
// be misread as "reached the admin endpoint."
func TestTestFunctionLevelAccess_NoFindingWhen200WithRejectionBody(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/api/admin/users", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"success": false, "error": "forbidden"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	roles := roleSessions("customer")

	findings := TestFunctionLevelAccess(context.Background(), srv.URL, adminEndpointList, roles, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding for a 200 response carrying an application-level rejection body, got %+v", findings)
	}
}

// TestTestFunctionLevelAccess_NoFalsePositiveWhenRouteFamilyNotFoundDiffersFromRoot
// locks in a real gap: the baseline used to be a single generic
// root-path probe, but a target can have a DIFFERENT generic "not
// found" shape for its own route family than for the bare server root
// (e.g. a JSON API's consistent {"data": null} fallback under
// /v1/api/admin/* vs. plain-text 404 at the server root). A genuinely
// guarded response shaped like the ROUTE FAMILY's own fallback (not a
// plain error word rejectionWordRe would catch) used to be misread as
// "different from the (wrong) baseline" -- a confirmed bypass.
func TestTestFunctionLevelAccess_NoFalsePositiveWhenRouteFamilyNotFoundDiffersFromRoot(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/api/admin/users", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Role") != "admin" {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"data": null}`))
			return
		}
		w.Write([]byte(`{"data": ["user1", "user2"]}`))
	})
	mux.HandleFunc("/v1/api/admin/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data": null}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	roles := roleSessions("admin", "customer")

	findings := TestFunctionLevelAccess(context.Background(), srv.URL, adminEndpointList, roles, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding when the guarded rejection matches this route family's own not-found shape, got %+v", findings)
	}
}

// newAdminWriteAPI serves a list endpoint to harvest a real user id
// from, an admin-shaped "promote" action gated on guarded, an
// admin-shaped action with an id this API never actually harvests
// anything for (so TestFunctionLevelWriteAccess must skip it rather
// than guess an id), an admin-shaped DELETE endpoint, and an
// admin-shaped endpoint whose path names an email action -- both of
// the latter two must never be called at all, tracked via counters,
// regardless of whether they're guarded (they aren't, deliberately,
// so a call would only be possible if this project's own DELETE-never/
// sensitive-action exclusions had a bug).
func newAdminWriteAPI(t *testing.T, guarded bool) (*httptest.Server, *int32, *int32) {
	t.Helper()
	var deleteCalls, emailCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/api/admin/users", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data": [{"id": "42"}]}`))
	})
	mux.HandleFunc("/v1/api/admin/users/42/promote", func(w http.ResponseWriter, r *http.Request) {
		if guarded && r.Header.Get("X-Role") != "admin" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Write([]byte(`{"promoted": true}`))
	})
	mux.HandleFunc("/v1/api/admin/orders/", func(w http.ResponseWriter, r *http.Request) {
		// Registered so a wrongly-guessed URL wouldn't hit Go's own
		// "not found" text (which could accidentally look like a
		// legitimate 404 baseline match) -- this project's own code
		// should never reach this handler at all for this test.
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"approved": true}`))
	})
	mux.HandleFunc("/v1/api/admin/users/42/delete-account", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&deleteCalls, 1)
		w.Write([]byte(`{"deleted": true}`))
	})
	mux.HandleFunc("/v1/api/admin/send-email", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&emailCalls, 1)
		w.Write([]byte(`{"sent": true}`))
	})
	return httptest.NewServer(mux), &deleteCalls, &emailCalls
}

var adminWriteEndpointList = []apischema.Endpoint{
	{Path: "/v1/api/admin/users", Method: "GET"},
	{Path: "/v1/api/admin/users/{id}/promote", Method: "POST"},
	{Path: "/v1/api/admin/orders/{orderId}/approve", Method: "POST"}, // no role ever harvests an "orderId" -- must be skipped
	{Path: "/v1/api/admin/users/{id}/delete-account", Method: "DELETE"},
	{Path: "/v1/api/admin/send-email", Method: "POST"},
}

// TestTestFunctionLevelWriteAccess_NoFalsePositiveWhenRouteFamilyNotFoundDiffersFromRoot
// is TestTestFunctionLevelAccess_NoFalsePositiveWhenRouteFamilyNotFoundDiffersFromRoot's
// counterpart for the write path, whose baseline had the exact same bug.
func TestTestFunctionLevelWriteAccess_NoFalsePositiveWhenRouteFamilyNotFoundDiffersFromRoot(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/api/admin/users", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data": [{"id": "42"}]}`))
	})
	mux.HandleFunc("/v1/api/admin/users/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/42/promote") && r.Header.Get("X-Role") == "admin" {
			w.Write([]byte(`{"promoted": true}`))
			return
		}
		// Guarded (non-admin) or a nonexistent sibling under this same
		// route family -- both shaped identically, not a plain error word.
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data": null}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	roles := roleSessions("admin", "customer")

	writeEPs := []apischema.Endpoint{
		{Path: "/v1/api/admin/users", Method: "GET"},
		{Path: "/v1/api/admin/users/{id}/promote", Method: "POST"},
	}
	findings := TestFunctionLevelWriteAccess(context.Background(), srv.URL, writeEPs, roles, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding when the guarded rejection matches this route family's own not-found shape, got %+v", findings)
	}
}

func TestTestFunctionLevelWriteAccess_PerformsRealActionAndFindsIt(t *testing.T) {
	srv, deleteCalls, emailCalls := newAdminWriteAPI(t, false)
	defer srv.Close()
	roles := roleSessions("admin", "customer")

	findings := TestFunctionLevelWriteAccess(context.Background(), srv.URL, adminWriteEndpointList, roles, nil)

	var sawPromote bool
	for _, f := range findings {
		if strings.Contains(f.Title, "promote") {
			sawPromote = true
			// Exploited deliberately false -- matching
			// TestFunctionLevelAccess's own read-only sibling check: a
			// 2xx/not-rejected response to an admin-shaped write endpoint
			// isn't proof the action was actually meaningfully performed
			// (an empty {} body could have been rejected by the
			// endpoint's own field validation with a 2xx status), so this
			// always needs a "verify manually" caveat, never a hard
			// Exploited claim from this evidence alone.
			if f.Exploited {
				t.Errorf("expected the promote finding to be Exploited=false (verify-manually caveat), got %+v", f)
			}
			if f.RawRequest == "" {
				t.Error("expected a captured raw request")
			}
		}
		if strings.Contains(f.URL, "orders") {
			t.Errorf("expected no finding for the endpoint with no harvested id, got %+v", f)
		}
	}
	if !sawPromote {
		t.Fatalf("expected a finding for the vulnerable promote action, got %d finding(s): %+v", len(findings), findings)
	}
	if atomic.LoadInt32(deleteCalls) != 0 {
		t.Error("expected the DELETE endpoint to never be called")
	}
	if atomic.LoadInt32(emailCalls) != 0 {
		t.Error("expected the email-shaped endpoint to never be called")
	}
}

func TestTestFunctionLevelWriteAccess_NoFindingWhenGuarded(t *testing.T) {
	srv, _, _ := newAdminWriteAPI(t, true)
	defer srv.Close()
	roles := roleSessions("admin", "customer")

	findings := TestFunctionLevelWriteAccess(context.Background(), srv.URL, adminWriteEndpointList, roles, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "promote") {
			t.Fatalf("expected no finding against a properly-guarded action, got %+v", f)
		}
	}
}

func TestTestFunctionLevelWriteAccess_NeverTestsAdminLabeledRole(t *testing.T) {
	srv, _, _ := newAdminWriteAPI(t, false)
	defer srv.Close()
	roles := roleSessions("admin")

	findings := TestFunctionLevelWriteAccess(context.Background(), srv.URL, adminWriteEndpointList, roles, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when only an admin-labeled role is present, got %+v", findings)
	}
}

// TestTestFunctionLevelWriteAccess_NeverTestsPrivilegedRoleLabelBeyondAdmin
// mirrors the read-only version's fix -- this function performs a REAL
// write action, making a misclassified privileged role the highest-
// stakes version of this bug in the package.
func TestTestFunctionLevelWriteAccess_NeverTestsPrivilegedRoleLabelBeyondAdmin(t *testing.T) {
	srv, _, _ := newAdminWriteAPI(t, false)
	defer srv.Close()
	roles := roleSessions("superuser", "owner")

	findings := TestFunctionLevelWriteAccess(context.Background(), srv.URL, adminWriteEndpointList, roles, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when every tester role is privileged-shaped (superuser/owner), got %+v", findings)
	}
}

// newBodyFieldWriteAPI simulates a real bug shape (HackerOne #983070,
// Streamlabs): a write endpoint's JSON body carries a userId field the
// server either does (guarded) or does not (unguarded) validate
// against the caller's own authenticated session (X-Role, standing in
// for a real cookie/token the same way roleSessions' transport does
// throughout this file).
func newBodyFieldWriteAPI(t *testing.T, guarded bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/api/user/me", func(w http.ResponseWriter, r *http.Request) {
		role := r.Header.Get("X-Role")
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"userId": "id-" + role}})
	})
	mux.HandleFunc("/v1/api/store/whitelist", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		requester := r.Header.Get("X-Role")
		submittedUserID, _ := body["userId"].(string)
		if guarded && submittedUserID != "id-"+requester {
			http.Error(w, `{"success":false,"error":"forbidden"}`, http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"success":true}`))
	})
	return httptest.NewServer(mux)
}

var bodyFieldEndpoints = []apischema.Endpoint{
	{Path: "/v1/api/user/me", Method: "GET"},
	{Path: "/v1/api/store/whitelist", Method: "POST", BodyFields: []string{"userId", "appName"}},
}

func TestTestBodyFieldCrossRole_FindsRealBOLAOnUnguardedAPI(t *testing.T) {
	srv := newBodyFieldWriteAPI(t, false)
	defer srv.Close()
	roles := roleSessions("alice", "bob")

	findings := TestBodyFieldCrossRole(context.Background(), srv.URL, bodyFieldEndpoints, roles, nil)
	if len(findings) == 0 {
		t.Fatal("expected a body-field BOLA finding on an unguarded API")
	}
	for _, f := range findings {
		if f.Exploited {
			t.Error("expected Exploited=false -- no companion verification is attempted for this check, only real acceptance")
		}
		if f.RawRequest == "" {
			t.Error("expected a captured raw request")
		}
	}
}

func TestTestBodyFieldCrossRole_NoFindingsOnProperlyGuardedAPI(t *testing.T) {
	srv := newBodyFieldWriteAPI(t, true)
	defer srv.Close()
	roles := roleSessions("alice", "bob")

	findings := TestBodyFieldCrossRole(context.Background(), srv.URL, bodyFieldEndpoints, roles, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a properly-guarded API, got %+v", findings)
	}
}

// TestTestBodyFieldCrossRole_NoFindingsWithoutOwnerField proves this
// only ever fires when a real candidate owner-identifying field
// actually exists in the endpoint's own documented body schema --
// never a guess.
func TestTestBodyFieldCrossRole_NoFindingsWithoutOwnerField(t *testing.T) {
	srv := newBodyFieldWriteAPI(t, false)
	defer srv.Close()
	roles := roleSessions("alice", "bob")

	noOwnerFieldEndpoints := []apischema.Endpoint{
		{Path: "/v1/api/user/me", Method: "GET"},
		{Path: "/v1/api/store/whitelist", Method: "POST", BodyFields: []string{"appName", "description"}},
	}
	findings := TestBodyFieldCrossRole(context.Background(), srv.URL, noOwnerFieldEndpoints, roles, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when the documented body has no owner-identifying field, got %+v", findings)
	}
}

// TestTestBodyFieldCrossRole_SkipsSensitiveActionPaths locks in the
// same permanent exclusion TestFunctionLevelWriteAccess already
// applies -- this is a real, non-replay write, so a payment/financial-
// shaped path must be skipped regardless of vulnerability.
func TestTestBodyFieldCrossRole_SkipsSensitiveActionPaths(t *testing.T) {
	srv := newBodyFieldWriteAPI(t, false)
	defer srv.Close()
	roles := roleSessions("alice", "bob")

	sensitiveEndpoints := []apischema.Endpoint{
		{Path: "/v1/api/user/me", Method: "GET"},
		{Path: "/v1/api/payment/withdraw", Method: "POST", BodyFields: []string{"userId", "amount"}},
	}
	findings := TestBodyFieldCrossRole(context.Background(), srv.URL, sensitiveEndpoints, roles, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings for a payment/financial-shaped path regardless of vulnerability, got %+v", findings)
	}
}

// newReadBackAPI exposes a companion GET on the same path as the write,
// so TestBodyFieldCrossRole can read the written value back. Each role's
// profile starts owned by its own id; an unguarded PUT stores whatever
// ownerId it's handed. When takesEffect is true the stored value changes
// (so the companion GET reflects it afterward); when false the write is
// still ACCEPTED (200) but silently ignored (so nothing reflects back).
func newReadBackAPI(t *testing.T, takesEffect bool) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	store := map[string]string{"alice": "id-alice", "bob": "id-bob"}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/api/profile", func(w http.ResponseWriter, r *http.Request) {
		role := r.Header.Get("X-Role")
		switch r.Method {
		case http.MethodGet:
			mu.Lock()
			cur, ok := store[role]
			mu.Unlock()
			if !ok {
				cur = "id-" + role
			}
			json.NewEncoder(w).Encode(map[string]any{"ownerId": cur})
		case http.MethodPut:
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			if takesEffect {
				if v, _ := body["ownerId"].(string); v != "" {
					mu.Lock()
					store[role] = v
					mu.Unlock()
				}
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"success":true}`))
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	return httptest.NewServer(mux)
}

var readBackEndpoints = []apischema.Endpoint{
	{Path: "/v1/api/profile", Method: "GET"},
	{Path: "/v1/api/profile", Method: "PUT", BodyFields: []string{"ownerId", "name"}},
}

// TestTestBodyFieldCrossRole_ReadBackConfirmsExploited: when a companion
// GET reflects the substituted victim id after the write (and it was
// absent before), the finding is upgraded to Exploited:true.
func TestTestBodyFieldCrossRole_ReadBackConfirmsExploited(t *testing.T) {
	srv := newReadBackAPI(t, true)
	defer srv.Close()
	roles := roleSessions("alice", "bob")

	findings := TestBodyFieldCrossRole(context.Background(), srv.URL, readBackEndpoints, roles, nil)
	if len(findings) == 0 {
		t.Fatal("expected a body-field BOLA finding on an unguarded API with a companion read")
	}
	var sawExploited bool
	for _, f := range findings {
		if f.Exploited {
			sawExploited = true
			if f.Severity != SeverityHigh {
				t.Errorf("exploited finding severity = %q, want high", f.Severity)
			}
			if f.RawRequest == "" {
				t.Error("expected a captured raw request on the exploited finding")
			}
		}
	}
	if !sawExploited {
		t.Errorf("expected at least one Exploited=true finding once the write is read-back confirmed, got %+v", findings)
	}
}

// TestTestBodyFieldCrossRole_AcceptedButNotReflectedStaysUnexploited: the
// write is ACCEPTED (200) but the companion read never reflects the
// substituted id, so the finding must stay Exploited:false -- acceptance
// alone is not proof the write took effect.
func TestTestBodyFieldCrossRole_AcceptedButNotReflectedStaysUnexploited(t *testing.T) {
	srv := newReadBackAPI(t, false)
	defer srv.Close()
	roles := roleSessions("alice", "bob")

	findings := TestBodyFieldCrossRole(context.Background(), srv.URL, readBackEndpoints, roles, nil)
	if len(findings) == 0 {
		t.Fatal("expected the accepted-write finding to still be reported (as Exploited:false)")
	}
	for _, f := range findings {
		if f.Exploited {
			t.Errorf("expected Exploited=false when the companion read never reflects the substituted id, got %+v", f)
		}
	}
}

// newMutableCaseAPI serves one "case" object with a safe descriptive
// "description" field (plus a sensitive "balance" field that must never be
// touched) a GET detail endpoint reflects, and a PUT that mutates it. mode
// controls behavior: "mutable" applies every write and reflects it;
// "immutable" accepts the write (200) but silently ignores the field;
// "revert-fails" applies the FIRST write but returns 500 on every write
// afterward (so the mutate takes effect but the automatic revert cannot).
func newMutableCaseAPI(t *testing.T, mode string) (*httptest.Server, func() (string, string)) {
	t.Helper()
	var mu sync.Mutex
	writeCount := 0
	store := map[string]map[string]any{
		"case-owner": {"description": "original description", "balance": "500"},
		"case-other": {"description": "tester own description", "balance": "7"},
	}
	ownerOf := map[string]string{"case-owner": "owner", "case-other": "tester"}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/api/cases/my-list", func(w http.ResponseWriter, r *http.Request) {
		role := r.Header.Get("X-Role")
		mu.Lock()
		defer mu.Unlock()
		var out []map[string]any
		for id, owner := range ownerOf {
			if owner == role {
				out = append(out, map[string]any{"caseId": id})
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"data": out})
	})
	mux.HandleFunc("/v1/api/cases/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/v1/api/cases/")
		if id == "my-list" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		obj, exists := store[id]
		switch r.Method {
		case http.MethodGet:
			if !exists {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"caseId": id, "description": obj["description"], "balance": obj["balance"],
			}})
		case http.MethodPut:
			if !exists {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			writeCount++
			if mode == "revert-fails" && writeCount > 1 {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			if mode != "immutable" {
				if d, ok := body["description"].(string); ok {
					obj["description"] = d
				}
				// "balance" is deliberately NOT applied here even if sent --
				// the test asserts it is never changed regardless.
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"success":true}`))
		case http.MethodDelete:
			t.Error("DELETE must never be called by apibola")
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	read := func() (string, string) {
		mu.Lock()
		defer mu.Unlock()
		d, _ := store["case-owner"]["description"].(string)
		b, _ := store["case-owner"]["balance"].(string)
		return d, b
	}
	return srv, read
}

var mutableCaseEndpoints = []apischema.Endpoint{
	{Path: "/v1/api/cases/my-list", Method: "GET"},
	{Path: "/v1/api/cases/{caseId}", Method: "GET"},
	{Path: "/v1/api/cases/{caseId}", Method: "PUT", BodyFields: []string{"description", "balance"}},
	{Path: "/v1/api/cases/{caseId}", Method: "DELETE"},
}

// TestTestCrossRole_AggressiveMutateRevertProvesAndRestores: with the
// aggressive gate ON, a confirmed cross-role write is positively proven by
// changing the safe "description" field, confirming it via the owner's own
// read-back, then reverting it -- Exploited:true, and the object left
// exactly as it was (and the sensitive "balance" never touched).
func TestTestCrossRole_AggressiveMutateRevertProvesAndRestores(t *testing.T) {
	srv, read := newMutableCaseAPI(t, "mutable")
	roles := roleSessions("owner", "tester")

	findings := TestCrossRole(context.Background(), srv.URL, mutableCaseEndpoints, roles, true, nil)

	var sawProof bool
	for _, f := range findings {
		if strings.Contains(f.Title, "mutate-and-revert") {
			sawProof = true
			if !f.Exploited {
				t.Errorf("expected the mutate-and-revert finding to be Exploited=true, got %+v", f)
			}
			if f.RawRequest == "" {
				t.Error("expected a captured raw request on the proof finding")
			}
			if strings.Contains(f.Description, "COULD NOT REVERT") {
				t.Errorf("expected a clean revert, not a COULD NOT REVERT note: %q", f.Description)
			}
		}
	}
	if !sawProof {
		t.Fatalf("expected a mutate-and-revert proof finding with the aggressive gate on, got %+v", findings)
	}
	desc, bal := read()
	if desc != "original description" {
		t.Errorf("object not restored: description = %q, want the original", desc)
	}
	if bal != "500" {
		t.Errorf("sensitive field was touched: balance = %q, want 500 unchanged", bal)
	}
}

// TestTestCrossRole_AggressiveOffIsNoOp: with the gate OFF, behavior is
// identical to before -- no mutate-and-revert finding, and the object is
// never changed (the write follow-up only replays the owner's own values).
func TestTestCrossRole_AggressiveOffIsNoOp(t *testing.T) {
	srv, read := newMutableCaseAPI(t, "mutable")
	roles := roleSessions("owner", "tester")

	findings := TestCrossRole(context.Background(), srv.URL, mutableCaseEndpoints, roles, false, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "mutate-and-revert") {
			t.Errorf("expected no mutate-and-revert finding when the aggressive gate is off, got %+v", f)
		}
	}
	if desc, _ := read(); desc != "original description" {
		t.Errorf("object was changed with the gate off: description = %q", desc)
	}
}

// TestTestCrossRole_AggressiveRevertFailureIsLoudlyNoted: when the mutate
// takes effect but the automatic revert cannot be confirmed, the finding is
// still Exploited:true but carries a loud COULD NOT REVERT note naming the
// left and original values.
func TestTestCrossRole_AggressiveRevertFailureIsLoudlyNoted(t *testing.T) {
	srv, _ := newMutableCaseAPI(t, "revert-fails")
	roles := roleSessions("owner", "tester")

	findings := TestCrossRole(context.Background(), srv.URL, mutableCaseEndpoints, roles, true, nil)

	var sawLoudNote bool
	for _, f := range findings {
		if strings.Contains(f.Title, "mutate-and-revert") {
			if !f.Exploited {
				t.Errorf("expected Exploited=true even when revert fails (the write was proven), got %+v", f)
			}
			if strings.Contains(f.Description, "COULD NOT REVERT") && strings.Contains(f.Evidence, "COULD NOT REVERT") {
				sawLoudNote = true
			}
		}
	}
	if !sawLoudNote {
		t.Fatalf("expected a loud COULD NOT REVERT note when the revert fails, got %+v", findings)
	}
}

// TestTestWriteEndpoints_AggressiveNoSafeFieldIsNoOp: when the write
// endpoint exposes only a sensitive field (no safe descriptive field),
// selectSafeMutableField finds nothing, so the aggressive path is a pure
// no-op and the object is never changed.
func TestTestWriteEndpoints_AggressiveNoSafeFieldIsNoOp(t *testing.T) {
	srv, read := newMutableCaseAPI(t, "mutable")
	roles := roleSessions("owner", "tester")

	sensitiveOnlyWrites := []apischema.Endpoint{
		{Path: "/v1/api/cases/{caseId}", Method: "PUT", BodyFields: []string{"balance"}},
	}
	getURL := srv.URL + "/v1/api/cases/case-owner"
	findings := testWriteEndpoints(context.Background(), srv.URL, getURL, "caseId", "case-owner", roles[0], roles[1], sensitiveOnlyWrites, true, nil)

	for _, f := range findings {
		if strings.Contains(f.Title, "mutate-and-revert") {
			t.Errorf("expected no mutate-and-revert finding when only a sensitive field exists, got %+v", f)
		}
	}
	desc, bal := read()
	if desc != "original description" || bal != "500" {
		t.Errorf("object must be untouched when no safe field exists: description=%q balance=%q", desc, bal)
	}
}

// TestTestWriteEndpoints_AggressiveImmutableNotExploited: the write is
// accepted (200) but silently ignored, so the owner read-back never reflects
// the new value -- no mutate-and-revert Exploited finding is produced.
func TestTestWriteEndpoints_AggressiveImmutableNotExploited(t *testing.T) {
	srv, read := newMutableCaseAPI(t, "immutable")
	roles := roleSessions("owner", "tester")

	writes := []apischema.Endpoint{
		{Path: "/v1/api/cases/{caseId}", Method: "PUT", BodyFields: []string{"description", "balance"}},
	}
	getURL := srv.URL + "/v1/api/cases/case-owner"
	findings := testWriteEndpoints(context.Background(), srv.URL, getURL, "caseId", "case-owner", roles[0], roles[1], writes, true, nil)

	for _, f := range findings {
		if strings.Contains(f.Title, "mutate-and-revert") {
			t.Errorf("expected no mutate-and-revert proof when the write is silently ignored, got %+v", f)
		}
	}
	if desc, _ := read(); desc != "original description" {
		t.Errorf("object changed unexpectedly: description = %q", desc)
	}
}
