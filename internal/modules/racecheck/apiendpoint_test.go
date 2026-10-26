package racecheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"bbtool/internal/modules/apischema"
)

func couponEndpoint() apischema.Endpoint {
	return apischema.Endpoint{
		Path:       "/coupon/redeem",
		Method:     "POST",
		BodyFields: []string{"code"},
	}
}

func TestIsCandidateEndpoint(t *testing.T) {
	cases := []struct {
		path      string
		bodyNames []string
		want      bool
	}{
		{"/coupon/redeem", []string{"code"}, true},
		{"/checkout/pay", []string{"code"}, false},
		{"/account/delete", []string{"claim"}, false},
		{"/contact", []string{"message"}, false},
	}
	for _, c := range cases {
		got := IsCandidateEndpoint(c.path, c.bodyNames)
		if got != c.want {
			t.Errorf("IsCandidateEndpoint(%q, %v) = %v, want %v", c.path, c.bodyNames, got, c.want)
		}
	}
}

func TestHasCredentialShapedBodyField(t *testing.T) {
	if !HasCredentialShapedBodyField(map[string]string{"password": "hunter2"}) {
		t.Error("expected a password-shaped field to be flagged")
	}
	if !HasCredentialShapedBodyField(map[string]string{"email": "real.user@example.com"}) {
		t.Error("expected a populated email-shaped field to be flagged")
	}
	if HasCredentialShapedBodyField(map[string]string{"code": "SAVE10"}) {
		t.Error("expected an ordinary coupon-code field not to be flagged")
	}
}

func TestTestAPIEndpoint_UnguardedServerRaces(t *testing.T) {
	srv := newRaceServer(false)
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, couponEndpoint(), 10, nil)
	if len(findings) != 1 || findings[0].Exploited {
		t.Fatalf("expected a non-exploited race-condition finding against the unguarded server, got %+v", findings)
	}
	if !strings.Contains(findings[0].Title, "race condition") {
		t.Errorf("unexpected title: %q", findings[0].Title)
	}
	if findings[0].RawRequest == "" {
		t.Error("expected a captured raw request")
	}
}

func TestTestAPIEndpoint_GuardedServerDoesNotRace(t *testing.T) {
	srv := newRaceServer(true)
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, couponEndpoint(), 10, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding against the properly-guarded server, got %+v", findings)
	}
}

// TestTestAPIEndpoint_NeverFiresAgainstCredentialShapedField is the
// real gap this file's own doc comment closes against, inverted into a
// regression test: an endpoint whose path/field names happen to match
// isCandidateEndpoint but ALSO carries a credential-shaped body field
// (a hypothetical "redeem" endpoint that also requires re-entering a
// password) must never be concurrently fired at all, regardless of the
// server's own behavior.
func TestTestAPIEndpoint_NeverFiresAgainstCredentialShapedField(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	ep := apischema.Endpoint{
		Path:       "/coupon/redeem",
		Method:     "POST",
		BodyFields: []string{"code", "password"},
		ExampleBody: map[string]string{
			"code":     "SAVE10",
			"password": "the-real-logged-in-password",
		},
	}
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, ep, 10, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding when the endpoint carries a credential-shaped field, got %+v", findings)
	}
	if got := calls.Load(); got != 0 {
		t.Errorf("expected zero requests to ever be sent, got %d", got)
	}
}

func TestTestAPIEndpoint_NonStateChangingMethodReportsNothing(t *testing.T) {
	srv := newRaceServer(false)
	defer srv.Close()

	ep := couponEndpoint()
	ep.Method = "GET"
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, ep, 10, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding for a GET endpoint, got %+v", findings)
	}
}
