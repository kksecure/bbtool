package massassign

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"bbtool/internal/modules/apischema"
)

// newFakeProfileAPI builds a real GET/PUT "/v1/api/profile" pair.
// vulnerable controls whether the PUT handler blindly merges the
// entire request body into the stored profile (a real mass-assignment
// bug) or only ever applies the documented "name" field.
func newFakeProfileAPI(t *testing.T, vulnerable bool) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	profile := map[string]any{"name": "Alice", "email": "alice@example.com"}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/api/profile", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			json.NewEncoder(w).Encode(map[string]any{"data": profile})
		case http.MethodPut:
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			if vulnerable {
				for k, v := range body {
					profile[k] = v
				}
			} else if name, ok := body["name"].(string); ok {
				profile["name"] = name
			}
			w.WriteHeader(http.StatusOK)
		}
	})
	return httptest.NewServer(mux)
}

var profileEndpoints = []apischema.Endpoint{
	{Path: "/v1/api/profile", Method: "GET"},
	{Path: "/v1/api/profile", Method: "PUT", BodyFields: []string{"name"}},
}

func TestTest_FindsMassAssignmentOnVulnerableAPI(t *testing.T) {
	srv := newFakeProfileAPI(t, true)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL, profileEndpoints, nil)
	if len(findings) == 0 {
		t.Fatal("expected at least 1 finding")
	}
	found := false
	for _, f := range findings {
		if f.Exploited && strings.Contains(f.Title, "isAdmin") {
			found = true
			if f.RawRequest == "" {
				t.Error("expected a captured raw request for the exploited isAdmin finding")
			}
		}
	}
	if !found {
		t.Errorf("expected an Exploited isAdmin finding, got %+v", findings)
	}
}

func TestTest_NoFindingsOnProperlyFilteringAPI(t *testing.T) {
	srv := newFakeProfileAPI(t, false)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL, profileEndpoints, nil)
	for _, f := range findings {
		if f.Exploited {
			t.Errorf("expected no exploited findings against a properly-filtering API, got %+v", f)
		}
	}
}

// newFakeProfileAPIAlreadyVerified simulates a real, common false-
// positive risk: a test/demo account whose "isVerified" field is
// already true by default, on a properly-filtering (non-vulnerable)
// API that ignores undocumented fields entirely. Without a before/
// after comparison, the post-write GET would trivially "reflect"
// isVerified:true regardless of whether the PUT did anything at all.
func newFakeProfileAPIAlreadyVerified(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	profile := map[string]any{"name": "Alice", "isVerified": true}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/api/profile", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			json.NewEncoder(w).Encode(map[string]any{"data": profile})
		case http.MethodPut:
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			if name, ok := body["name"].(string); ok {
				profile["name"] = name // only the documented field is ever applied
			}
			w.WriteHeader(http.StatusOK)
		}
	})
	return httptest.NewServer(mux)
}

func TestTest_NoFindingWhenCandidateFieldAlreadyTrueBeforeWrite(t *testing.T) {
	srv := newFakeProfileAPIAlreadyVerified(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL, profileEndpoints, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "isVerified") {
			t.Errorf("expected no isVerified finding when the account was already verified before the write, got %+v", f)
		}
	}
}

func TestTest_NeverTouchesDocumentedFieldAsCandidate(t *testing.T) {
	// "role" is deliberately in both BodyFields and the candidate list --
	// confirms a documented field is never treated as a mass-assignment
	// candidate (that's just normal, intended usage of the API).
	endpoints := []apischema.Endpoint{
		{Path: "/v1/api/profile", Method: "GET"},
		{Path: "/v1/api/profile", Method: "PUT", BodyFields: []string{"name", "role"}},
	}
	srv := newFakeProfileAPI(t, true)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL, endpoints, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "\"role\"") {
			t.Errorf("role is documented, should never be reported as a mass-assignment candidate: %+v", f)
		}
	}
}
