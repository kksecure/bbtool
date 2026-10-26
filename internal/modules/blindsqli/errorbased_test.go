package blindsqli

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// errorBasedVulnerableHandler builds its WHERE clause via raw string
// concatenation on a single-quoted string context and reflects the
// REAL underlying database driver's own error text back to the client
// on a query failure -- exactly what a real (badly-behaved, debug-mode)
// app leaking a stack trace/driver error does, and the only way to
// verify this package's sqlErrorSignatures regexes against genuine
// driver output rather than a guessed string.
func errorBasedVulnerableHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		rows, err := db.Query("SELECT id, name FROM users WHERE name = '" + name + "'")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Write([]byte(rowsToBody(rows)))
	}
}

// errorBasedWAFHandler simulates a WAF/input validator that blocks ANY
// single or double quote outright, regardless of whether it would
// actually break SQL syntax -- the exact false-positive scenario
// testErrorBasedSQLi's negative control exists to rule out. It emits
// the SAME driver-shaped error text for ANY request containing a quote
// character, including one that would have been syntactically valid.
func errorBasedWAFHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if strings.ContainsAny(name, `'"`) {
			http.Error(w, `SQL logic error: near ")": syntax error`, http.StatusInternalServerError)
			return
		}
		w.Write([]byte("ok"))
	}
}

func TestTestErrorBasedSQLi_RealSQLiteDriverErrorConfirms(t *testing.T) {
	db := setupDB(t)
	srv := httptest.NewServer(errorBasedVulnerableHandler(db))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?name=alice", "", nil, false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Errorf("expected Exploited=true, got %+v", f)
	}
	if !strings.Contains(f.Title, "Error-based SQL injection confirmed") {
		t.Errorf("unexpected title: %q", f.Title)
	}
	if !strings.Contains(f.Evidence, "SQLite") {
		t.Errorf("expected SQLite to be identified as the engine, got evidence %q", f.Evidence)
	}
}

func TestTestErrorBasedSQLi_BlanketQuoteFilterDoesNotFalsePositive(t *testing.T) {
	srv := httptest.NewServer(errorBasedWAFHandler())
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?name=alice", "", nil, false, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "Error-based SQL injection") {
			t.Errorf("expected no error-based finding when a blanket quote filter -- not real SQL-context breakage -- produces the error for both the break and the syntactically-valid control payload, got %+v", f)
		}
	}
}

func TestTestErrorBasedSQLi_PreExistingErrorInBaselineDoesNotFalsePositive(t *testing.T) {
	// A page that always shows this exact error text, even for the
	// untouched original request, must not be treated as caused by us.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `SQL logic error: near ")": syntax error`, http.StatusInternalServerError)
	}))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?name=alice", "", nil, false, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "Error-based SQL injection") {
			t.Errorf("expected no error-based finding when the baseline itself already shows this error, got %+v", f)
		}
	}
}
