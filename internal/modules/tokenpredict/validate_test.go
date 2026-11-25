package tokenpredict

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"bbtool/internal/modules/apischema"
)

// sequentialSamples are three consecutive integer tokens (delta 1), the
// classic predictable-generator case. The next value is 100048.
func sequentialSamples() []Sample {
	return []Sample{
		{Value: "100045", Account: "tester@example.invalid"},
		{Value: "100046", Account: "tester@example.invalid"},
		{Value: "100047", Account: "tester@example.invalid"},
	}
}

func TestPredictNextValue_Sequential(t *testing.T) {
	predicted, control, method, ok := PredictNextValue(sequentialSamples(), KindSecurityToken)
	if !ok || method != "sequential" {
		t.Fatalf("expected a sequential prediction, got ok=%v method=%q", ok, method)
	}
	if len(predicted) != 1 || predicted[0] != "100048" {
		t.Fatalf("expected predicted [100048], got %v", predicted)
	}
	if control == "100048" || control == "" {
		t.Fatalf("control must be a distinct, non-empty off-sequence value, got %q", control)
	}
}

// TestPredictAndValidate_AcceptedPredictionIsExploited stands up a server
// whose /validate endpoint accepts ONLY the correctly-predicted next token
// (100048) and rejects everything else. The differential must fire:
// predicted accepted, control rejected -> finding upgraded to Exploited.
func TestPredictAndValidate_AcceptedPredictionIsExploited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			// verify-only guarantee: this test fails loudly if a
			// state-changing method were ever used.
			t.Errorf("validation must be GET-only, got %s", r.Method)
		}
		if r.URL.Query().Get("token") == "100048" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"token valid","reset_form":"loaded"}`))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid or expired token"}`))
	}))
	defer srv.Close()

	finding, ok := AnalyzeTokenPredictability(sequentialSamples(), KindSecurityToken, "resetToken", srv.URL+"/api/reset")
	if !ok || finding == nil {
		t.Fatalf("expected a statistical finding to validate against")
	}
	eps := []apischema.Endpoint{{Path: "/validate", Method: http.MethodGet}}

	validated := PredictAndValidate(context.Background(), srv.Client(), finding, sequentialSamples(), KindSecurityToken, srv.URL, eps, true, nil)
	if !validated {
		t.Fatalf("expected the predicted token to validate (accepted vs rejected control)")
	}
	if !finding.Exploited {
		t.Errorf("expected Exploited=true after positive validation")
	}
	if finding.Severity != SeverityHigh {
		t.Errorf("expected High severity after validation, got %s", finding.Severity)
	}
}

// TestPredictAndValidate_RejectedPredictionIsNotExploited stands up a
// server that rejects EVERY token (a non-predictable/robust validator).
// Nothing must be claimed: validated=false and the finding keeps exactly
// the Exploited state the statistical analysis gave it.
func TestPredictAndValidate_RejectedPredictionIsNotExploited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid token"}`))
	}))
	defer srv.Close()

	finding, ok := AnalyzeTokenPredictability(sequentialSamples(), KindSecurityToken, "resetToken", srv.URL+"/api/reset")
	if !ok || finding == nil {
		t.Fatalf("expected a statistical finding")
	}
	before := finding.Exploited
	eps := []apischema.Endpoint{{Path: "/validate", Method: http.MethodGet}}

	validated := PredictAndValidate(context.Background(), srv.Client(), finding, sequentialSamples(), KindSecurityToken, srv.URL, eps, true, nil)
	if validated {
		t.Fatalf("expected no validation when the server rejects the prediction")
	}
	if finding.Exploited != before {
		t.Errorf("finding Exploited state must be untouched when validation fails (was %v, now %v)", before, finding.Exploited)
	}
}

// TestPredictAndValidate_NotAggressiveIsNoOp verifies aggressive=false is
// a strict no-op even against a server that WOULD accept the prediction.
func TestPredictAndValidate_NotAggressiveIsNoOp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"token valid"}`))
	}))
	defer srv.Close()

	finding, _ := AnalyzeTokenPredictability(sequentialSamples(), KindSecurityToken, "resetToken", srv.URL+"/api/reset")
	descBefore, evBefore := finding.Description, finding.Evidence
	eps := []apischema.Endpoint{{Path: "/validate", Method: http.MethodGet}}

	if PredictAndValidate(context.Background(), srv.Client(), finding, sequentialSamples(), KindSecurityToken, srv.URL, eps, false, nil) {
		t.Fatalf("aggressive=false must be a no-op")
	}
	if finding.Description != descBefore || finding.Evidence != evBefore {
		t.Errorf("aggressive=false must not mutate the finding")
	}
}

// TestPredictAndValidate_EndpointAcceptsEverythingIsNotAClaim guards the
// control half of the differential: an endpoint that accepts the control
// too (accepts anything) is not a real validator and must not be claimed.
func TestPredictAndValidate_EndpointAcceptsEverythingIsNotAClaim(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	finding, _ := AnalyzeTokenPredictability(sequentialSamples(), KindSecurityToken, "resetToken", srv.URL+"/api/reset")
	eps := []apischema.Endpoint{{Path: "/validate", Method: http.MethodGet}}
	if PredictAndValidate(context.Background(), srv.Client(), finding, sequentialSamples(), KindSecurityToken, srv.URL, eps, true, nil) {
		t.Fatalf("an endpoint that accepts the control too must not be reported as a validation")
	}
}
