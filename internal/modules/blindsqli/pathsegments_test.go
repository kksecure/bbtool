package blindsqli

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// pathSegmentVulnerableHandler is a real, textbook SQL injection
// against a genuine database, but reachable through a REST-style URL
// PATH segment (e.g. /orders/1/items) rather than a query-string
// parameter or form field -- the exact shape repeatedly disclosed on
// HackerOne as "SQL injection in URI path", which testQueryParams and
// testForm alone cannot see at all since there's no name=value pair to
// find.
func pathSegmentVulnerableHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 2 {
			http.NotFound(w, r)
			return
		}
		id := parts[1] // /orders/<id>
		rows, err := db.Query("SELECT id, name FROM users WHERE id = " + id)
		if err != nil {
			http.Error(w, "query error", http.StatusInternalServerError)
			return
		}
		w.Write([]byte(rowsToBody(rows)))
	}
}

func pathSegmentSafeHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("static page, no path-segment-driven query at all"))
	}
}

func TestTestPathSegments_VulnerableRESTPathConfirmsInjection(t *testing.T) {
	db := setupDB(t)
	srv := httptest.NewServer(pathSegmentVulnerableHandler(db))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/orders/1", "", nil, false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding for the vulnerable path segment, got %+v", findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Errorf("expected Exploited=true, got %+v", f)
	}
	if !strings.Contains(f.Title, "via URL path segment") {
		t.Errorf("unexpected title: %q", f.Title)
	}
}

func TestTestPathSegments_SafeHandlerProducesNoFindings(t *testing.T) {
	srv := httptest.NewServer(pathSegmentSafeHandler())
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/orders/1", "", nil, false, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a safe path, got %+v", findings)
	}
}

func TestCandidateSegmentRe_OnlyMatchesIDShapedSegments(t *testing.T) {
	cases := map[string]bool{
		"123":                                  true,
		"550e8400-e29b-41d4-a716-446655440000": true,
		"orders":                               false,
		"api":                                  false,
		"v1":                                   false,
		"":                                     false,
		"123abc":                               false,
	}
	for seg, want := range cases {
		if got := candidateSegmentRe.MatchString(seg); got != want {
			t.Errorf("candidateSegmentRe.MatchString(%q) = %v, want %v", seg, got, want)
		}
	}
}
