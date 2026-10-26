package graphqlscan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

// newFakeGraphQLMutationServer simulates a server whose emailUpdate
// mutation checks the caller's role (via a header the test client sets
// to stand in for "this session's real permission level") -- vulnerable
// controls whether the check actually enforces anything.
func newFakeGraphQLMutationServer(t *testing.T, vulnerable bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role := r.Header.Get("X-Test-Role")
		if !vulnerable && role != "admin" {
			fmt.Fprint(w, `{"errors":[{"message":"permission denied: not authorized"}]}`)
			return
		}
		fmt.Fprint(w, `{"data":{"emailSenderConfigurationUpdate":{"__typename":"EmailSenderConfigurationUpdatePayload"}}}`)
	}))
}

func clientWithRoleHeader(t *testing.T, role string) *http.Client {
	t.Helper()
	return &http.Client{Transport: roleHeaderTransport{role: role}}
}

type roleHeaderTransport struct{ role string }

func (rt roleHeaderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.Header.Set("X-Test-Role", rt.role)
	return http.DefaultTransport.RoundTrip(req)
}

func TestTestMutationVerticalBOLA_ConfirmsWhenLowerRoleMutationSucceeds(t *testing.T) {
	srv := newFakeGraphQLMutationServer(t, true)
	defer srv.Close()

	schema := Schema{Mutations: []string{"emailSenderConfigurationUpdate"}}
	roles := []RoleSession{{Role: "regular-user-no-permissions", Client: clientWithRoleHeader(t, "staff")}}
	findings := TestMutationVerticalBOLA(context.Background(), srv.URL, schema, roles, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %+v", findings)
	}
	// Exploited deliberately false and Severity Medium, not High/true --
	// matching apibola.TestFunctionLevelWriteAccess's own identical
	// evidentiary shape (accepted, not-rejected, but no independent
	// real-world side-effect verification). Locks in a real bug: this
	// used to claim Exploited:true/SeverityHigh from this exact
	// evidence, inconsistent with its own sibling REST check.
	if findings[0].Exploited {
		t.Error("expected Exploited=false -- acceptance alone isn't independently-verified proof of a real side effect")
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("expected Severity=medium (unverified-acceptance evidentiary strength), got %q", findings[0].Severity)
	}
}

func TestTestMutationVerticalBOLA_NoFindingWhenServerEnforcesPermission(t *testing.T) {
	srv := newFakeGraphQLMutationServer(t, false)
	defer srv.Close()

	schema := Schema{Mutations: []string{"emailSenderConfigurationUpdate"}}
	roles := []RoleSession{{Role: "regular-user-no-permissions", Client: clientWithRoleHeader(t, "staff")}}
	findings := TestMutationVerticalBOLA(context.Background(), srv.URL, schema, roles, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the server correctly rejects the lower-privileged role, got %+v", findings)
	}
}

func TestTestMutationVerticalBOLA_NeverTestsSensitiveOrDestructiveMutations(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		fmt.Fprint(w, `{"data":{"x":{"__typename":"X"}}}`)
	}))
	defer srv.Close()

	schema := Schema{Mutations: []string{"sendEmailNotification", "deleteUserAccount", "processPayment"}}
	roles := []RoleSession{{Role: "regular-user", Client: srv.Client()}}
	TestMutationVerticalBOLA(context.Background(), srv.URL, schema, roles, nil)
	if called {
		t.Error("expected sensitive/destructive-named mutations to never be called at all")
	}
}

func TestTestMutationVerticalBOLA_SkipsRolesWithPrivilegedLookingLabel(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		fmt.Fprint(w, `{"data":{"updateSettings":{"__typename":"X"}}}`)
	}))
	defer srv.Close()

	schema := Schema{Mutations: []string{"updateSettings"}}
	roles := []RoleSession{{Role: "admin", Client: srv.Client()}}
	findings := TestMutationVerticalBOLA(context.Background(), srv.URL, schema, roles, nil)
	if called || len(findings) != 0 {
		t.Errorf("expected an admin-labeled role to never be tested at all, called=%v findings=%+v", called, findings)
	}
}

// TestTestMutationVerticalBOLA_FallsBackToInputObjectShape locks in the
// two-shape retry: a mutation that errors on a bare no-argument call
// but succeeds with `(input: {})` must still be confirmed.
func TestTestMutationVerticalBOLA_FallsBackToInputObjectShape(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			fmt.Fprint(w, `{"errors":[{"message":"Field \"fileCopy\" argument \"input\" of type \"FileCopyInput!\" is required"}]}`)
			return
		}
		fmt.Fprint(w, `{"data":{"fileCopy":{"__typename":"File"}}}`)
	}))
	defer srv.Close()

	schema := Schema{Mutations: []string{"fileCopy"}, MutationArgs: map[string][]string{"fileCopy": {"absoluteKey"}}}
	roles := []RoleSession{{Role: "regular-user-no-permissions", Client: srv.Client()}}
	findings := TestMutationVerticalBOLA(context.Background(), srv.URL, schema, roles, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding after the input-object retry, got %+v (calls=%d)", findings, calls)
	}
}

func TestTestMutationVerticalBOLA_NoMutationsReturnsNil(t *testing.T) {
	findings := TestMutationVerticalBOLA(context.Background(), "http://example.invalid", Schema{}, []RoleSession{{Role: "x", Client: http.DefaultClient}}, nil)
	if findings != nil {
		t.Errorf("expected nil for a schema with no mutations, got %+v", findings)
	}
}

func TestTestMutationVerticalBOLA_BoundedToMaxMutations(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		fmt.Fprint(w, `{"errors":[{"message":"denied"}]}`)
	}))
	defer srv.Close()

	var mutations []string
	for i := 0; i < maxMutationsToTest+10; i++ {
		mutations = append(mutations, "mutation"+strconv.Itoa(i))
	}
	schema := Schema{Mutations: mutations}
	roles := []RoleSession{{Role: "regular-user", Client: srv.Client()}}
	TestMutationVerticalBOLA(context.Background(), srv.URL, schema, roles, nil)
	// Each candidate can trigger up to 2 requests (bare + input-object retry).
	if calls > maxMutationsToTest*2 {
		t.Errorf("expected calls bounded by maxMutationsToTest, got %d calls for %d mutations", calls, len(mutations))
	}
}

// TestSensitiveMutationActionRe_PayDoesNotOvermatchAsBareSubstring locks
// in a real over-match: the bare "pay" alternative had no word
// boundary, so it matched "pay" as an arbitrary substring anywhere in a
// mutation name. The names this bug was originally reported against --
// "replayEvent"/"displayPreference" -- don't actually contain a literal
// "pay" substring at all ("replay"/"display" both contain "play", not
// "pay") and were already unmatched; included below anyway since they
// must obviously stay that way. The real, live false-match this fix
// closes is a "...Payload..."-shaped mutation name: an extremely common
// GraphQL/Relay naming convention (mutation payload types/fields) that
// happens to contain "pay" as a substring, silently excluding a
// perfectly testable, unrelated mutation.
func TestSensitiveMutationActionRe_PayDoesNotOvermatchAsBareSubstring(t *testing.T) {
	for _, name := range []string{"replayEvent", "displayPreference", "updateWebhookPayload", "setPayloadFormat", "payloadValidationUpdate"} {
		if sensitiveMutationActionRe.MatchString(name) {
			t.Errorf("expected %q to NOT be excluded as a sensitive/payment-shaped mutation, but it matched", name)
		}
	}
	for _, name := range []string{"processPayment", "pay_now", "payNow", "payoutRequest", "withdrawFunds", "pay"} {
		if !sensitiveMutationActionRe.MatchString(name) {
			t.Errorf("expected genuinely payment-related mutation %q to still be excluded, but it did not match", name)
		}
	}
}

// TestTestMutationVerticalBOLA_NoLongerExcludesPayloadShapedMutation is
// the same fix's behavioral counterpart: a "...Payload..."-shaped
// mutation must actually get called now, not silently skipped.
func TestTestMutationVerticalBOLA_NoLongerExcludesPayloadShapedMutation(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		fmt.Fprint(w, `{"errors":[{"message":"denied"}]}`)
	}))
	defer srv.Close()

	schema := Schema{Mutations: []string{"updateWebhookPayload"}}
	roles := []RoleSession{{Role: "regular-user", Client: srv.Client()}}
	TestMutationVerticalBOLA(context.Background(), srv.URL, schema, roles, nil)
	if !called {
		t.Error("expected updateWebhookPayload to actually be tested, not silently excluded as payment-shaped")
	}
}
