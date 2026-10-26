package graphqlscan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newFakeDataExposureServer simulates a schema with one no-arg query
// ("me") returning a "User" object -- its field list (harvested from
// the schema, not guessed) includes a damning passwordHash field and a
// clean displayName field. leakPassword controls whether the server
// actually populates passwordHash's value or correctly nulls it out.
func newFakeDataExposureServer(t *testing.T, leakPassword bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, r.ContentLength)
		r.Body.Read(body)
		q := string(body)
		switch {
		case strings.Contains(q, "__typename"):
			fmt.Fprint(w, `{"data":{"me":{"__typename":"User"}}}`)
		case strings.Contains(q, "passwordHash"):
			if leakPassword {
				fmt.Fprint(w, `{"data":{"me":{"id":"u1","displayName":"Alice","passwordHash":"$2a$10$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO"}}}`)
			} else {
				fmt.Fprint(w, `{"data":{"me":{"id":"u1","displayName":"Alice","passwordHash":null}}}`)
			}
		default:
			fmt.Fprint(w, `{"data":{}}`)
		}
	}))
}

func testSchemaWithDataExposureField() Schema {
	return Schema{
		Queries:      []string{"me"},
		NoArgQueries: []string{"me"},
		Types: map[string][]string{
			"User": {"id", "displayName", "passwordHash"},
		},
	}
}

func TestTestDataExposure_ConfirmsRealLeakedPassword(t *testing.T) {
	srv := newFakeDataExposureServer(t, true)
	defer srv.Close()

	findings := TestDataExposure(context.Background(), srv.URL, testSchemaWithDataExposureField(), nil)
	if len(findings) == 0 {
		t.Fatal("expected a data-exposure finding")
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a damning passwordHash field with a real, non-null value")
	}
	if !strings.Contains(findings[0].Evidence, "passwordHash") {
		t.Errorf("expected evidence to name the leaked field, got: %s", findings[0].Evidence)
	}
}

func TestTestDataExposure_NoFindingWhenFieldIsNull(t *testing.T) {
	srv := newFakeDataExposureServer(t, false)
	defer srv.Close()

	findings := TestDataExposure(context.Background(), srv.URL, testSchemaWithDataExposureField(), nil)
	if len(findings) != 0 {
		t.Errorf("expected no finding when passwordHash is null, got %+v", findings)
	}
}

func TestTestDataExposure_NoNoArgQueriesReportsNothing(t *testing.T) {
	srv := newFakeDataExposureServer(t, true)
	defer srv.Close()

	schema := Schema{Queries: []string{"me"}, Types: map[string][]string{"User": {"passwordHash"}}}
	findings := TestDataExposure(context.Background(), srv.URL, schema, nil)
	if len(findings) != 0 {
		t.Errorf("expected no finding when the schema has no zero-argument queries to probe, got %+v", findings)
	}
}

// TestTestDataExposure_FallsBackToSensitiveFieldsWhenFullSelectionFails
// covers the nested-object-sibling-field limitation this file's own
// doc comment documents: a flat selection containing a field GraphQL
// requires its own sub-selection for fails the WHOLE query, and
// TestDataExposure must fall back to requesting only the
// sensitive-looking fields (virtually always plain scalars) rather than
// silently reporting nothing for that type.
func TestTestDataExposure_FallsBackToSensitiveFieldsWhenFullSelectionFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, r.ContentLength)
		r.Body.Read(body)
		q := string(body)
		switch {
		case strings.Contains(q, "__typename"):
			fmt.Fprint(w, `{"data":{"me":{"__typename":"User"}}}`)
		case strings.Contains(q, "profile"):
			// The full field list includes "profile", a nested object
			// requiring its own sub-selection -- this batched query is
			// invalid GraphQL and the server rejects the whole document.
			fmt.Fprint(w, `{"errors":[{"message":"Field \"profile\" of type \"Profile\" must have a sub selection."}]}`)
		case strings.Contains(q, "passwordHash"):
			fmt.Fprint(w, `{"data":{"me":{"passwordHash":"$2a$10$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO"}}}`)
		default:
			fmt.Fprint(w, `{"data":{}}`)
		}
	}))
	defer srv.Close()

	schema := Schema{
		Queries:      []string{"me"},
		NoArgQueries: []string{"me"},
		Types: map[string][]string{
			"User": {"id", "profile", "passwordHash"},
		},
	}
	findings := TestDataExposure(context.Background(), srv.URL, schema, nil)
	if len(findings) == 0 {
		t.Fatal("expected the sensitive-field fallback to still find the leaked passwordHash")
	}
	if !strings.Contains(findings[0].Evidence, "passwordHash") {
		t.Errorf("expected evidence to name the leaked field, got: %s", findings[0].Evidence)
	}
}
