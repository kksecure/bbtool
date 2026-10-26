package dataexposure

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/modules/apischema"
)

func newFakeJSONTarget(t *testing.T, body string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(body))
	}))
}

func TestTestAPIEndpoint_FindsPasswordHashInOwnProfileResponse(t *testing.T) {
	srv := newFakeJSONTarget(t, `{"status":"success","data":{"id":1,"email":"a@b.com","passwordHash":"$2b$10$abcdefghijklmnopqrstuvwxyzABCDEF123456"}}`)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/api/Users/1", Method: "GET"}
	findings := TestAPIEndpoint(context.Background(), &http.Client{}, srv.URL, ep, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Error("expected Exploited=true for a populated passwordHash field")
	}
	if f.Severity != SeverityHigh {
		t.Errorf("expected High severity, got %q", f.Severity)
	}
	if !strings.Contains(f.Evidence, "passwordHash") {
		t.Errorf("expected evidence to mention passwordHash, got %q", f.Evidence)
	}
	if strings.Contains(f.Evidence, "$2b$10$abcdefghijklmnopqrstuvwxyzABCDEF123456") {
		t.Errorf("expected the real hash value to be masked, not embedded verbatim: %q", f.Evidence)
	}
}

func TestTestAPIEndpoint_NoFindingWhenPasswordFieldIsNullOrRedacted(t *testing.T) {
	srv := newFakeJSONTarget(t, `{"id":1,"email":"a@b.com","password":null,"passwordHash":"***","salt":""}`)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/api/Users/1", Method: "GET"}
	findings := TestAPIEndpoint(context.Background(), &http.Client{}, srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when every sensitive field is null/redacted/empty, got %+v", findings)
	}
}

func TestTestAPIEndpoint_NoFindingForOwnTokenInLoginResponse(t *testing.T) {
	// A single top-level object (not an array of sibling records) -- the
	// caller's OWN login response legitimately carries its own token.
	srv := newFakeJSONTarget(t, `{"status":"success","data":{"id":1,"email":"a@b.com","token":"eyJhbGciOiJIUzI1NiJ9.realjwt.sig"}}`)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/rest/user/login", Method: "POST", BodyFields: []string{"accountId"}}
	findings := TestAPIEndpoint(context.Background(), &http.Client{}, srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings for the caller's own token in a single-object login response, got %+v", findings)
	}
}

func TestTestAPIEndpoint_FindsTokenLeakInOtherUsersRecordsList(t *testing.T) {
	// An array of 2+ sibling objects -- a GET /api/Users-style listing --
	// each carrying a token field that belongs to a DIFFERENT account
	// than the caller's own.
	srv := newFakeJSONTarget(t, `{"status":"success","data":[
		{"id":1,"email":"alice@example.com","token":"eyJhbGciOiJIUzI1NiJ9.alice.sig"},
		{"id":2,"email":"bob@example.com","token":"eyJhbGciOiJIUzI1NiJ9.bob.sig"}
	]}`)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/api/Users", Method: "GET"}
	findings := TestAPIEndpoint(context.Background(), &http.Client{}, srv.URL, ep, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Exploited {
		t.Error("expected Exploited=false for the lower-confidence token-in-collection bucket")
	}
	if f.Severity != SeverityMedium {
		t.Errorf("expected Medium severity, got %q", f.Severity)
	}
	if !strings.Contains(f.Evidence, "[0]") || !strings.Contains(f.Evidence, "[1]") {
		t.Errorf("expected evidence to reference both sibling records, got %q", f.Evidence)
	}
}

func TestTestAPIEndpoint_NoFindingForCSRFTokenField(t *testing.T) {
	srv := newFakeJSONTarget(t, `{"status":"success","data":[
		{"id":1,"csrfToken":"abc123"},
		{"id":2,"csrfToken":"def456"}
	]}`)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/api/Users", Method: "GET"}
	findings := TestAPIEndpoint(context.Background(), &http.Client{}, srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings for a CSRF token field, got %+v", findings)
	}
}

func TestTestAPIEndpoint_NoFindingForPaginationTokenInCollection(t *testing.T) {
	srv := newFakeJSONTarget(t, `{"nextPageToken":"abc123","data":[
		{"id":1,"email":"alice@example.com"},
		{"id":2,"email":"bob@example.com"}
	]}`)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/api/Users", Method: "GET"}
	findings := TestAPIEndpoint(context.Background(), &http.Client{}, srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings for a pagination cursor token, got %+v", findings)
	}
}

func TestTestAPIEndpoint_NonJSONResponseSkipped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`<html>not json</html>`))
	}))
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/", Method: "GET"}
	findings := TestAPIEndpoint(context.Background(), &http.Client{}, srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings for a non-JSON response, got %+v", findings)
	}
}
