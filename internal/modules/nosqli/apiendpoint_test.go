package nosqli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"context"

	"bbtool/internal/modules/apischema"
)

// nosqliAPIFixtureMode controls how newFakeNoSQLAPITarget decides
// whether a nested bracket-notation field "matches" -- see each test
// using it for what real-world server shape each mode stands in for.
type nosqliAPIFixtureMode int

const (
	// nosqliAPIVulnerable: a real operator ($ne/$gt/$regex) matches
	// (simulating an actual unsanitized MongoDB query), but
	// nosqliControlOperator -- not a real operator -- does not.
	nosqliAPIVulnerable nosqliAPIFixtureMode = iota
	// nosqliAPISafe: ANY nested/bracket-notation field is rejected
	// identically to a literal miss, real operator or not -- a
	// properly-parameterized query.
	nosqliAPISafe
	// nosqliAPIAlwaysSuccess: every request succeeds regardless of
	// field value or shape -- an endpoint that never signals "no
	// match" via an explicit 4xx at all.
	nosqliAPIAlwaysSuccess
	// nosqliAPIAnyBracketMatches: ANY nested/bracket-notation field
	// matches, including the fake control operator -- a parser that
	// chokes on any unexpected nested field name, not a real NoSQL bug.
	nosqliAPIAnyBracketMatches
)

// newFakeNoSQLAPITarget mirrors ssti's own newFakeJSONTarget for a
// documented API endpoint that filters by a JSON body field -- the
// real-world shape (a "find by email"/"admin search" endpoint with no
// <form> equivalent at all) TestAPIEndpoint exists to cover.
func newFakeNoSQLAPITarget(t *testing.T, field string, mode nosqliAPIFixtureMode) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if mode == nosqliAPIAlwaysSuccess {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"status":"ok"}`))
			return
		}
		raw, ok := body[field]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		nested, isNested := raw.(map[string]any)
		if !isNested {
			// A plain literal value (the baseline/control's own probe
			// value) never matches this fixture's one fake "record".
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch mode {
		case nosqliAPISafe:
			w.WriteHeader(http.StatusNotFound)
		case nosqliAPIAnyBracketMatches:
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"status":"ok"}`))
		case nosqliAPIVulnerable:
			if _, isControl := nested[nosqliControlOperator]; isControl {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"status":"ok","match":true}`))
		}
	}))
}

func TestTestAPIEndpoint_FindsNoSQLBypassInJSONBodyField(t *testing.T) {
	// accountId, not username/email -- a credential-shaped field name is
	// deliberately excluded from ever becoming an injection target by
	// apischema.BaselineParams (shared by every TestAPIEndpoint in this
	// project), independent of NoSQL injection specifically; see its own
	// doc comment.
	srv := newFakeNoSQLAPITarget(t, "accountId", nosqliAPIVulnerable)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/users/search", Method: "POST", BodyFields: []string{"accountId"}}
	findings := TestAPIEndpoint(context.Background(), newClient(context.Background()), srv.URL, ep, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
	if f.Severity != SeverityHigh {
		t.Errorf("expected High severity, got %q", f.Severity)
	}
	if !strings.Contains(f.Title, "JSON field accountId") {
		t.Errorf("unexpected title: %q", f.Title)
	}
	if !strings.Contains(f.RawRequest, "POST") {
		t.Errorf("expected the raw request to be a POST, got: %q", f.RawRequest)
	}
}

func TestTestAPIEndpoint_NoFindingAgainstProperlyParameterizedEndpoint(t *testing.T) {
	srv := newFakeNoSQLAPITarget(t, "accountId", nosqliAPISafe)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/users/search", Method: "POST", BodyFields: []string{"accountId"}}
	findings := TestAPIEndpoint(context.Background(), newClient(context.Background()), srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a properly-parameterized endpoint, got %+v", findings)
	}
}

func TestTestAPIEndpoint_NoFindingWhenEndpointNeverSignalsNotFoundWith4xx(t *testing.T) {
	// Deliberately conservative per this func's own doc comment: an
	// endpoint that always returns 200 (e.g. "no match" means an empty
	// body/array, not an explicit 4xx) produces no finding here rather
	// than guessing from body content/length differences alone.
	srv := newFakeNoSQLAPITarget(t, "accountId", nosqliAPIAlwaysSuccess)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/users/search", Method: "POST", BodyFields: []string{"accountId"}}
	findings := TestAPIEndpoint(context.Background(), newClient(context.Background()), srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when the endpoint never signals not-found via 4xx, got %+v", findings)
	}
}

func TestTestAPIEndpoint_ParserAcceptsAnyBracketFieldReportsNoExploit(t *testing.T) {
	// The fresh negative-control recheck must catch this: a parser that
	// chokes on (or specially handles) ANY nested/bracket-notation field
	// name, not specifically a real MongoDB operator, is not a NoSQL
	// injection bug.
	srv := newFakeNoSQLAPITarget(t, "accountId", nosqliAPIAnyBracketMatches)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/users/search", Method: "POST", BodyFields: []string{"accountId"}}
	findings := TestAPIEndpoint(context.Background(), newClient(context.Background()), srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when any bracket-notation field (including the fake control) succeeds, got %+v", findings)
	}
}

func TestTestAPIEndpoint_GETMethodEndpointSkipped(t *testing.T) {
	ep := apischema.Endpoint{Path: "/", Method: "GET", Params: []apischema.Param{{Name: "q", In: "query"}}}
	findings := TestAPIEndpoint(context.Background(), newClient(context.Background()), "http://example.invalid", ep, nil)
	if len(findings) != 0 {
		t.Errorf("expected GET-method endpoints to be skipped, got %+v", findings)
	}
}
