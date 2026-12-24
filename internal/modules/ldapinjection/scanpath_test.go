package ldapinjection

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/modules/apischema"
)

// vulnJSONLoginAPI is a JSON login endpoint whose "username" flows
// unsanitised into an LDAP search filter -- the single most common
// real-world LDAP injection point (auth bypass), reached only through
// the API-endpoint path, never an HTML form.
func vulnJSONLoginAPI() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		filter := "(&(objectClass=person)(uid=" + in["username"] + "))"
		matched, err := evalFilter(filter, directory)
		if err != nil || len(matched) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
}

func TestTestAPIEndpoint_EndToEndOnVulnerableLoginAPI(t *testing.T) {
	srv := vulnJSONLoginAPI()
	defer srv.Close()
	ep := apischema.Endpoint{
		Method:            http.MethodPost,
		Path:              "/api/login",
		BodyFields:        []string{"username"},
		ExampleBody:       map[string]string{"username": "carol"},
		IsLoginSubmission: true,
	}
	findings := TestAPIEndpoint(context.Background(), nil, srv.URL, ep, nil)
	if len(findings) == 0 {
		t.Fatal("TestAPIEndpoint found no LDAP injection on the vulnerable JSON login API (API path broken)")
	}
	if !strings.Contains(findings[0].Title, "username") {
		t.Fatalf("expected the username JSON field flagged, got %q", findings[0].Title)
	}
}

// Exercises the REAL scan path: Test -> boolinject.Scan (query-param
// discovery + HTTP fetchers + Confirm), not just Confirm in isolation.
func TestTest_EndToEndOnVulnerableLDAP(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	// uid is an existing query param -> Scan must discover and test it.
	findings := Test(context.Background(), nil, srv.URL+"/search?uid=x", "", nil)
	if len(findings) == 0 {
		t.Fatal("Test() found no LDAP injection on the vulnerable server (scan-path broken)")
	}
	if !strings.Contains(findings[0].Title, "uid") {
		t.Fatalf("expected the uid param flagged, got %q", findings[0].Title)
	}
}

func TestTest_EndToEndNoFPOnEscaping(t *testing.T) {
	srv := safeServer()
	defer srv.Close()
	if f := Test(context.Background(), nil, srv.URL+"/search?uid=x", "", nil); len(f) != 0 {
		t.Fatalf("Test() false-positived on escaping server: %d findings", len(f))
	}
}
