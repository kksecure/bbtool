package ratelimitcheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"bbtool/internal/modules/apischema"
)

func reviewEndpoint() apischema.Endpoint {
	return apischema.Endpoint{
		Path:       "/api/product-reviews",
		Method:     "POST",
		BodyFields: []string{"text", "rating"},
	}
}

func TestTestAPIEndpoint_AllSucceedNoThrottle_Flags(t *testing.T) {
	var count int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&count, 1)
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, reviewEndpoint(), nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Exploited {
		t.Error("expected Exploited=false (absence-of-control signal, not a proven exploit)")
	}
	if findings[0].Severity != SeverityInfo {
		t.Errorf("expected Info severity (absence-of-control is un-provable, must not be a Medium vuln), got %q", findings[0].Severity)
	}
	if got := atomic.LoadInt32(&count); got != burstSize {
		t.Errorf("expected exactly %d requests sent, got %d", burstSize, got)
	}
}

func TestTestAPIEndpoint_429MidBurst_DoesNotFlag(t *testing.T) {
	var count int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&count, 1)
		if n == 4 {
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, reviewEndpoint(), nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding once a 429 appears mid-burst, got %d", len(findings))
	}
	if got := atomic.LoadInt32(&count); got != 4 {
		t.Errorf("expected burst to stop immediately at the 429 (4 requests), got %d", got)
	}
}

func TestTestAPIEndpoint_CaptchaMarkerInBody_DoesNotFlag(t *testing.T) {
	var count int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&count, 1)
		if n == 3 {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"error":"Please complete the reCAPTCHA challenge"}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, reviewEndpoint(), nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding once a CAPTCHA marker appears in the body, got %d", len(findings))
	}
	if got := atomic.LoadInt32(&count); got != 3 {
		t.Errorf("expected burst to stop immediately at the CAPTCHA response (3 requests), got %d", got)
	}
}

func TestTestAPIEndpoint_GetMethod_NeverTested(t *testing.T) {
	var count int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&count, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ep := reviewEndpoint()
	ep.Method = "GET"
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding for a GET endpoint, got %d", len(findings))
	}
	if got := atomic.LoadInt32(&count); got != 0 {
		t.Errorf("expected zero requests sent for a GET endpoint, got %d", got)
	}
}

func TestTestAPIEndpoint_NonSensitivePath_NeverTested(t *testing.T) {
	var count int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&count, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/api/users/profile", Method: "POST", BodyFields: []string{"displayName"}}
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding for a non-sensitive-looking path, got %d", len(findings))
	}
	if got := atomic.LoadInt32(&count); got != 0 {
		t.Errorf("expected zero requests sent for a non-sensitive-looking path, got %d", got)
	}
}

func TestTestAPIEndpoint_LoginShapedPath_ExcludedEvenIfKeywordMatches(t *testing.T) {
	var count int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&count, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Path contains "order" (a sensitive keyword) but also "login" --
	// excludedActionKeywords must win, since login endpoints are covered
	// by the dedicated brute-force module instead.
	ep := apischema.Endpoint{Path: "/api/login/order-session", Method: "POST", BodyFields: []string{"token"}}
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding for a login-shaped path, got %d", len(findings))
	}
	if got := atomic.LoadInt32(&count); got != 0 {
		t.Errorf("expected zero requests sent for a login-shaped path, got %d", got)
	}
}
