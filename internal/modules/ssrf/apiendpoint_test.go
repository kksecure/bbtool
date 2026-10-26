package ssrf

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/modules/apischema"
)

// newFakeJSONURLFetcher is newFakeURLFetcher's JSON-body sibling --
// simulates a real app whose documented API endpoint reads a URL out
// of a JSON body field (field) and "fetches" it server-side, the exact
// real-world shape (a webhook/avatar/callback URL in a POST/PUT/PATCH
// JSON body) TestAPIEndpoint exists to cover.
func newFakeJSONURLFetcher(t *testing.T, field string, vulnerableTo map[string]string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.Write([]byte("bad request"))
			return
		}
		if resp, ok := vulnerableTo[body[field]]; ok {
			w.Write([]byte(resp))
			return
		}
		w.Write([]byte("no such data"))
	}))
}

func TestTestAPIEndpoint_ConfirmsFileReadViaJSONBodyField(t *testing.T) {
	srv := newFakeJSONURLFetcher(t, "webhookUrl", map[string]string{
		"file:///etc/passwd": fakePasswdBody,
	})
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/hooks", Method: "POST", BodyFields: []string{"webhookUrl"}}
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, ep, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "local file read") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a local-file-read finding via the JSON body field, got %+v", findings)
	}
	if !found.Exploited {
		t.Errorf("expected Exploited=true, got %+v", found)
	}
	if !strings.Contains(found.RawRequest, "POST") {
		t.Errorf("expected the raw request to be a POST, got: %q", found.RawRequest)
	}
}

func TestTestAPIEndpoint_GETMethodEndpointSkipped(t *testing.T) {
	ep := apischema.Endpoint{Path: "/", Method: "GET", Params: []apischema.Param{{Name: "url", In: "query"}}}
	findings := TestAPIEndpoint(context.Background(), newClient(context.Background()), "http://example.invalid", ep, nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected GET-method endpoints to be skipped (already covered by Test), got %+v", findings)
	}
}

func TestTestAPIEndpoint_SafeJSONBodyFieldProducesNoFindings(t *testing.T) {
	srv := newFakeJSONURLFetcher(t, "webhookUrl", nil)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/hooks", Method: "POST", BodyFields: []string{"webhookUrl"}}
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, ep, nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a safe app, got %+v", findings)
	}
}
