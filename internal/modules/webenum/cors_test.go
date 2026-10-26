package webenum

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckCORS_ReflectedOriginWithCredentialsIsHigh(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	findings := CheckCORS(context.Background(), srv.Client(), srv.URL)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("severity = %q, want high for reflected-origin-with-credentials", findings[0].Severity)
	}
	if !findings[0].Exploited {
		t.Error("expected reflected-origin + credentials:true (real cross-origin data theft) to be marked Exploited")
	}
}

func TestCheckCORS_ReflectedOriginNoCredentialsIsMedium(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	findings := CheckCORS(context.Background(), srv.Client(), srv.URL)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want medium for reflected-origin without credentials", findings[0].Severity)
	}
	if findings[0].Exploited {
		t.Error("expected reflected-origin without credentials (no cookie theft demonstrated) to NOT be marked Exploited")
	}
}

func TestCheckCORS_WildcardOriginNotFlaggedHere(t *testing.T) {
	// A literal "*" is analyzeHeaders' job (it can't carry credentials
	// per the CORS spec anyway) -- CheckCORS should stay silent since
	// it only reacts to a REFLECTED arbitrary origin.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	findings := CheckCORS(context.Background(), srv.Client(), srv.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for a literal wildcard, got: %+v", findings)
	}
}

func TestCheckCORS_NoCORSHeaderIsSilent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	findings := CheckCORS(context.Background(), srv.Client(), srv.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings when no CORS header is sent at all, got: %+v", findings)
	}
}
