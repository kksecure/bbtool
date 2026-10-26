package rscdos

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFingerprintPayloadFormat(t *testing.T) {
	expected := `0=["$F1"]&1={"id":"x","bound":null}`
	if fingerprintPayload != expected {
		t.Errorf("Payload mismatch:\nGot:      %s\nExpected: %s", fingerprintPayload, expected)
	}
}

func TestDetectRSCEndpoint(t *testing.T) {
	// A real RSC Server Function endpoint answers an unrecognized
	// action id with this exact 404 shape, regardless of patch level
	// (see package doc comment) -- this is what the probe must match.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Next-Action") == "x" && r.Header.Get("Accept") == "text/x-component" {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("Server action not found"))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	ctx := context.Background()
	findings := TestURL(ctx, server.URL, "POST", nil)

	if len(findings) == 0 {
		t.Fatal("Expected to detect RSC Server Function endpoint, got no findings")
	}
	if findings[0].Exploited {
		t.Error("Fingerprint-only match must never set Exploited:true (see package doc comment)")
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("Expected Severity=%s, got %s", SeverityMedium, findings[0].Severity)
	}
}

func TestNonRSCServer(t *testing.T) {
	// An ordinary server (no Flight protocol support) must not match --
	// a generic 404 page is NOT enough; all three matcher conditions
	// are required.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	defer server.Close()

	ctx := context.Background()
	findings := TestURL(ctx, server.URL, "POST", nil)

	if len(findings) > 0 {
		t.Errorf("Expected no findings for a non-RSC server, got %d", len(findings))
	}
}

func TestGeneric404DoesNotMatch(t *testing.T) {
	// A plain 404 with no "Server action not found" body and no
	// text/plain content-type (e.g. a generic SPA catch-all) must not
	// be mistaken for the real fingerprint.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("<html>Not Found</html>"))
	}))
	defer server.Close()

	ctx := context.Background()
	findings := TestURL(ctx, server.URL, "POST", nil)

	if len(findings) > 0 {
		t.Errorf("Expected no findings for a generic 404 page, got %d", len(findings))
	}
}
