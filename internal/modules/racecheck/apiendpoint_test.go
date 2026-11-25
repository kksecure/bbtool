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

// TestTestAPIEndpoint_NoCounterYieldsNoFinding is the FP-kill for the API
// path: newRaceServer exposes no JSON counter, so a racy-but-unmeasurable
// endpoint no longer produces the old look-alike "possible race" High
// (successCount >= 2). Without a measured counter double-effect, nothing
// actionable is reported.
func TestTestAPIEndpoint_NoCounterYieldsNoFinding(t *testing.T) {
	srv := newRaceServer(false)
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, couponEndpoint(), 10, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding without a measurable counter, got %+v", findings)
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

// TestTestAPIEndpoint_MeasuredDoubleEffectIsExploited mirrors the form
// path's counter test for the JSON/API entry point: a companion GET on
// the resource reads the usage counter before and after the burst, and a
// measured delta of >= 2 is reported as Exploited:true.
func TestTestAPIEndpoint_MeasuredDoubleEffectIsExploited(t *testing.T) {
	srv := newCounterServer(false, false)
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, couponEndpoint(), 10, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited:true for a measured double-effect, got %+v", findings[0])
	}
	if !strings.Contains(findings[0].Title, "confirmed") {
		t.Errorf("expected a 'confirmed' title, got %q", findings[0].Title)
	}
}

// TestTestAPIEndpoint_DedupedCounterSuppressesFalsePositive: a deduped
// backend that still returns a success-looking body to the duplicate
// (old heuristic would raise a High) but increments its counter once ->
// measured delta 1 -> no finding.
func TestTestAPIEndpoint_DedupedCounterSuppressesFalsePositive(t *testing.T) {
	srv := newCounterServer(true, true)
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, couponEndpoint(), 10, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding (measured single-effect proves no race), got %+v", findings)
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
