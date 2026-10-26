package graphqlscan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newFakeNodeQueryServer simulates a server exposing a "me" no-arg
// query (returning a real SurveyRatingItem id) and a generic node(id:)
// resolver -- vulnerable controls whether that resolver actually
// returns the sensitive private_comment field or correctly nulls it
// out for an unauthorized caller.
func newFakeNodeQueryServer(t *testing.T, vulnerable bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, r.ContentLength)
		r.Body.Read(body)
		q := string(body)
		switch {
		case strings.Contains(q, "me {"):
			fmt.Fprint(w, `{"data":{"me":{"__typename":"SurveyRatingItem","id":"srv-123"}}}`)
		case strings.Contains(q, "node("):
			if vulnerable {
				fmt.Fprint(w, `{"data":{"node":{"private_comment":"this should never be visible"}}}`)
			} else {
				fmt.Fprint(w, `{"data":{"node":{"private_comment":null}}}`)
			}
		default:
			fmt.Fprint(w, `{"data":{}}`)
		}
	}))
}

func testSchemaWithSensitiveField() Schema {
	return Schema{
		Queries:      []string{"node", "me"},
		NoArgQueries: []string{"me"},
		Types: map[string][]string{
			"SurveyRatingItem": {"id", "rating", "private_comment", "public_comment"},
		},
	}
}

func TestTestNodeQueryFieldDisclosure_ConfirmsRealDisclosedValue(t *testing.T) {
	srv := newFakeNodeQueryServer(t, true)
	defer srv.Close()

	f := TestNodeQueryFieldDisclosure(context.Background(), srv.URL, testSchemaWithSensitiveField())
	if f.Title == "" {
		t.Fatal("expected a disclosure finding")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true -- a real value was actually returned")
	}
	if !strings.Contains(f.Evidence, "this should never be visible") {
		t.Errorf("expected evidence to include the disclosed value, got: %s", f.Evidence)
	}
}

func TestTestNodeQueryFieldDisclosure_NoFindingWhenFieldIsNull(t *testing.T) {
	srv := newFakeNodeQueryServer(t, false)
	defer srv.Close()

	f := TestNodeQueryFieldDisclosure(context.Background(), srv.URL, testSchemaWithSensitiveField())
	if f.Title != "" {
		t.Errorf("expected no finding when the sensitive field is correctly null, got %+v", f)
	}
}

func TestTestNodeQueryFieldDisclosure_NoNodeQueryReportsNothing(t *testing.T) {
	srv := newFakeNodeQueryServer(t, true)
	defer srv.Close()

	schema := Schema{Queries: []string{"me"}, NoArgQueries: []string{"me"}, Types: testSchemaWithSensitiveField().Types}
	f := TestNodeQueryFieldDisclosure(context.Background(), srv.URL, schema)
	if f.Title != "" {
		t.Errorf("expected no finding when the schema has no generic node query at all, got %+v", f)
	}
}

func TestTestNodeQueryFieldDisclosure_NoSensitiveFieldOnTypeReportsNothing(t *testing.T) {
	srv := newFakeNodeQueryServer(t, true)
	defer srv.Close()

	schema := Schema{
		Queries:      []string{"node", "me"},
		NoArgQueries: []string{"me"},
		Types:        map[string][]string{"SurveyRatingItem": {"id", "rating", "public_comment"}},
	}
	f := TestNodeQueryFieldDisclosure(context.Background(), srv.URL, schema)
	if f.Title != "" {
		t.Errorf("expected no finding when no field on the harvested type looks sensitive, got %+v", f)
	}
}

func TestTestNodeQueryFieldDisclosure_NoHarvestableIDReportsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":{"me":null}}`)
	}))
	defer srv.Close()

	f := TestNodeQueryFieldDisclosure(context.Background(), srv.URL, testSchemaWithSensitiveField())
	if f.Title != "" {
		t.Errorf("expected no finding when no zero-arg query returns a usable id, got %+v", f)
	}
}

// TestTestNodeQueryFieldDisclosure_FieldAlsoPublicOnNormalPathReportsNothing
// locks in the differential-check fix: a field merely NAMED defensively
// (matches sensitiveFieldNameRe) but that was never actually access-
// controlled -- readable just as well through the schema's normal,
// type-specific query path -- must NOT be flagged just because node(id:)
// also returns it. Before this fix, the name-only heuristic reported
// this as a confirmed authorization bypass regardless.
func TestTestNodeQueryFieldDisclosure_FieldAlsoPublicOnNormalPathReportsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, r.ContentLength)
		r.Body.Read(body)
		q := string(body)
		switch {
		case strings.Contains(q, "__typename id"):
			fmt.Fprint(w, `{"data":{"me":{"__typename":"SurveyRatingItem","id":"srv-123"}}}`)
		case strings.Contains(q, "me {") && strings.Contains(q, "private_comment"):
			// The SAME object, same field, via the NORMAL query path --
			// genuinely public here, unlike the vulnerable-server fixture.
			fmt.Fprint(w, `{"data":{"me":{"__typename":"SurveyRatingItem","private_comment":"not actually secret"}}}`)
		case strings.Contains(q, "node("):
			fmt.Fprint(w, `{"data":{"node":{"private_comment":"not actually secret"}}}`)
		default:
			fmt.Fprint(w, `{"data":{}}`)
		}
	}))
	defer srv.Close()

	f := TestNodeQueryFieldDisclosure(context.Background(), srv.URL, testSchemaWithSensitiveField())
	if f.Title != "" {
		t.Errorf("expected no finding when the field is equally readable via the normal query path, got %+v", f)
	}
}
