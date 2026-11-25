package ssti

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/modules/apischema"

	"context"
)

// newFakeJSONTarget mirrors newFakeTarget for a documented API endpoint
// that reads a JSON body field (field) and renders it into its own
// response the same vulnerable/safe way -- the real-world shape (a
// templated "reportName"/"subject" field in a JSON body) TestAPIEndpoint
// exists to cover, which has no <form> equivalent at all.
func newFakeJSONTarget(t *testing.T, field string, vulnerable bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.Write([]byte("bad request"))
			return
		}
		value := body[field]
		if vulnerable {
			out, _ := evalIfExpression(value)
			w.Write([]byte(`{"status":"ok","result":"` + out + `"}`))
			return
		}
		w.Write([]byte(`{"status":"ok","result":"` + value + `"}`))
	}))
}

func TestTestAPIEndpoint_FindsSSTIInJSONBodyField(t *testing.T) {
	srv := newFakeJSONTarget(t, "reportName", true)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/reports", Method: "POST", BodyFields: []string{"reportName"}}
	findings := TestAPIEndpoint(context.Background(), newClient(context.Background()), srv.URL, ep, false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true")
	}
	if !strings.Contains(findings[0].Title, "JSON field reportName") {
		t.Errorf("unexpected title: %q", findings[0].Title)
	}
	if !strings.Contains(findings[0].RawRequest, "POST") {
		t.Errorf("expected the raw request to be a POST, got: %q", findings[0].RawRequest)
	}
}

func TestTestAPIEndpoint_NoFindingAgainstProperlyEscapingJSONEndpoint(t *testing.T) {
	srv := newFakeJSONTarget(t, "reportName", false)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/reports", Method: "POST", BodyFields: []string{"reportName"}}
	findings := TestAPIEndpoint(context.Background(), newClient(context.Background()), srv.URL, ep, false, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a properly-escaping endpoint, got %+v", findings)
	}
}

func TestTestAPIEndpoint_GETMethodEndpointSkipped(t *testing.T) {
	ep := apischema.Endpoint{Path: "/", Method: "GET", Params: []apischema.Param{{Name: "q", In: "query"}}}
	findings := TestAPIEndpoint(context.Background(), newClient(context.Background()), "http://example.invalid", ep, false, nil)
	if len(findings) != 0 {
		t.Errorf("expected GET-method endpoints to be skipped (already covered by Test), got %+v", findings)
	}
}
