package graphqlscan

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// graphqlReq/graphqlResp mirror the real wire shape every mock server
// below needs to parse/produce -- {"query": "..."} in, {"data": ...}
// or {"errors": [...]} out, exactly what buildArgQuery/postJSON
// already assume.
type graphqlReq struct {
	Query string `json:"query"`
}

func parseGraphQLArg(query, argName string) (string, bool) {
	// Query shape is always `op opName { field(argName: "value") { __typename } }`
	// (see buildArgQuery) -- a plain, deliberately-simple extraction,
	// not a real GraphQL parser, since every fixture below only ever
	// needs to recover the one quoted string value buildArgQuery itself
	// produces.
	re := regexp.MustCompile(regexp.QuoteMeta(argName) + `:\s*"((?:[^"\\]|\\.)*)"`)
	m := re.FindStringSubmatch(query)
	if m == nil {
		return "", false
	}
	var unquoted string
	if err := json.Unmarshal([]byte(`"`+m[1]+`"`), &unquoted); err == nil {
		return unquoted, true
	}
	return m[1], true
}

// --- SQLi fixture: a real SQLite-backed "search" query/mutation argument ---

func setupArgFuzzDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE products (id INTEGER, name TEXT); INSERT INTO products VALUES (1,'apple'),(2,'banana')`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// vulnerableSQLiGraphQLHandler builds its SQL query via raw string
// concatenation of the "search" argument's real value -- a genuine,
// textbook SQL injection reachable only through a GraphQL argument,
// never a plain HTTP query parameter.
func vulnerableSQLiGraphQLHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req graphqlReq
		json.NewDecoder(r.Body).Decode(&req)
		val, ok := parseGraphQLArg(req.Query, "search")
		if !ok {
			http.Error(w, `{"errors":[{"message":"missing argument"}]}`, http.StatusOK)
			return
		}
		rows, err := db.Query("SELECT id, name FROM products WHERE name = '" + val + "'")
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"errors": []map[string]string{{"message": "SQLITE_ERROR: " + err.Error()}},
			})
			return
		}
		defer rows.Close()
		var names []string
		for rows.Next() {
			var id int
			var name string
			rows.Scan(&id, &name)
			names = append(names, name)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"bbtoolArgFuzz": map[string]any{"__typename": "Product", "names": names}}})
	}
}

func TestTestArgumentInjection_ConfirmsSQLiViaGraphQLArgument(t *testing.T) {
	db := setupArgFuzzDB(t)
	srv := httptest.NewServer(vulnerableSQLiGraphQLHandler(db))
	defer srv.Close()

	schema := Schema{
		Queries:   []string{"search"},
		QueryArgs: map[string][]string{"search": {"search"}},
	}
	findings := TestArgumentInjection(context.Background(), srv.URL, schema, false, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "SQL injection") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a SQL injection finding via the GraphQL argument, got %+v", findings)
	}
	if !found.Exploited {
		t.Errorf("expected Exploited=true, got %+v", found)
	}
}

func TestTestArgumentInjection_NoFindingOnParameterizedGraphQLArgument(t *testing.T) {
	db := setupArgFuzzDB(t)
	safeHandler := func(w http.ResponseWriter, r *http.Request) {
		var req graphqlReq
		json.NewDecoder(r.Body).Decode(&req)
		val, _ := parseGraphQLArg(req.Query, "search")
		rows, err := db.Query("SELECT id, name FROM products WHERE name = ?", val)
		if err != nil {
			http.Error(w, "query error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		var names []string
		for rows.Next() {
			var id int
			var name string
			rows.Scan(&id, &name)
			names = append(names, name)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"bbtoolArgFuzz": map[string]any{"__typename": "Product", "names": names}}})
	}
	srv := httptest.NewServer(http.HandlerFunc(safeHandler))
	defer srv.Close()

	schema := Schema{
		Queries:   []string{"search"},
		QueryArgs: map[string][]string{"search": {"search"}},
	}
	findings := TestArgumentInjection(context.Background(), srv.URL, schema, false, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a parameterized-query backend, got %+v", findings)
	}
}

// --- SSTI fixture: a "notify" mutation argument fed into a template engine ---

var sstiTemplateRe = regexp.MustCompile(`\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}`)

func vulnerableSSTIGraphQLHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req graphqlReq
		json.NewDecoder(r.Body).Decode(&req)
		val, _ := parseGraphQLArg(req.Query, "message")
		rendered := val
		if m := sstiTemplateRe.FindStringSubmatch(val); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			rendered = sstiTemplateRe.ReplaceAllString(val, strconv.Itoa(a*b))
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"bbtoolArgFuzz": map[string]any{"__typename": "Notification", "rendered": rendered}}})
	}
}

func TestTestArgumentInjection_ConfirmsSSTIViaGraphQLArgument(t *testing.T) {
	srv := httptest.NewServer(vulnerableSSTIGraphQLHandler())
	defer srv.Close()

	schema := Schema{
		Mutations:    []string{"notify"},
		MutationArgs: map[string][]string{"notify": {"message"}},
	}
	findings := TestArgumentInjection(context.Background(), srv.URL, schema, false, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "Template Injection") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an SSTI finding via the GraphQL argument, got %+v", findings)
	}
	if !found.Exploited {
		t.Errorf("expected Exploited=true, got %+v", found)
	}
}

// --- Command injection fixture: a "ping" query argument fed into a shell ---

var argFuzzArithExprRe = regexp.MustCompile(`\$\(\((\d+)\*(\d+)\)\)`)

// simulateShell mimics a real shell: if input contains the arithmetic-
// marker injection shape cmdinjection's own markerEchoPayloads produce,
// "runs" it and returns the real computed product -- the identical
// simulation technique cmdinjection's own test fixtures use (see
// internal/modules/cmdinjection/markerecho_test.go's findEchoedMarker),
// kept as an independent copy here rather than shared/exported: this is
// test-only fixture logic, not production behavior either package
// needs to keep in sync.
func simulateShell(input string) (string, bool) {
	if m := argFuzzArithExprRe.FindStringSubmatch(input); m != nil {
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		return strconv.Itoa(a * b), true
	}
	return "", false
}

func vulnerableCmdInjectionGraphQLHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req graphqlReq
		json.NewDecoder(r.Body).Decode(&req)
		val, _ := parseGraphQLArg(req.Query, "host")
		output := "ping statistics for " + val
		if echoed, ok := simulateShell(val); ok {
			output = echoed
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"bbtoolArgFuzz": map[string]any{"__typename": "PingResult", "output": output}}})
	}
}

func TestTestArgumentInjection_ConfirmsCommandInjectionViaGraphQLArgument(t *testing.T) {
	srv := httptest.NewServer(vulnerableCmdInjectionGraphQLHandler())
	defer srv.Close()

	schema := Schema{
		Queries:   []string{"ping"},
		QueryArgs: map[string][]string{"ping": {"host"}},
	}
	findings := TestArgumentInjection(context.Background(), srv.URL, schema, false, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "command injection") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a command injection finding via the GraphQL argument, got %+v", findings)
	}
	if !found.Exploited {
		t.Errorf("expected Exploited=true, got %+v", found)
	}
}

// --- Negative control: a fully safe endpoint across all three classes ---

func TestTestArgumentInjection_NoFindingsOnFullySafeEndpoint(t *testing.T) {
	safeHandler := func(w http.ResponseWriter, r *http.Request) {
		var req graphqlReq
		json.NewDecoder(r.Body).Decode(&req)
		val, _ := parseGraphQLArg(req.Query, "q")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"bbtoolArgFuzz": map[string]any{"__typename": "Result", "echo": val}}})
	}
	srv := httptest.NewServer(http.HandlerFunc(safeHandler))
	defer srv.Close()

	schema := Schema{
		Queries:   []string{"lookup"},
		QueryArgs: map[string][]string{"lookup": {"q"}},
	}
	findings := TestArgumentInjection(context.Background(), srv.URL, schema, false, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a fully safe endpoint, got %+v", findings)
	}
}

// --- Selection-set-guessing false-negative-not-false-positive guard ---

func TestTestArgumentInjection_SkipsTargetWhenBaselineSelectionSetInvalid(t *testing.T) {
	// Mirrors a scalar-returning field: `{ __typename }` is invalid
	// GraphQL for a field whose own return type is a plain scalar (a
	// Boolean/String/Int, not an object) -- every request, baseline
	// included, gets a GraphQL validation error, never real data. This
	// must be skipped silently rather than ever being treated as
	// evidence of anything.
	alwaysInvalidHandler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"message": "Field \"bbtoolArgFuzz\" must not have a selection since type \"Boolean\" has no subfields."}}})
	}
	srv := httptest.NewServer(http.HandlerFunc(alwaysInvalidHandler))
	defer srv.Close()

	schema := Schema{
		Queries:   []string{"isValid"},
		QueryArgs: map[string][]string{"isValid": {"code"}},
	}
	findings := TestArgumentInjection(context.Background(), srv.URL, schema, false, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected the target to be silently skipped (invalid baseline selection set), got %+v", findings)
	}
}

func TestSchemaArgTargets_RespectsMaxBound(t *testing.T) {
	schema := Schema{
		QueryArgs: map[string][]string{
			"a": {"x", "y"},
			"b": {"z"},
			"c": {"w", "v", "u"},
		},
	}
	targets := schemaArgTargets(schema, 3)
	if len(targets) != 3 {
		t.Fatalf("expected exactly 3 targets (the bound), got %d: %+v", len(targets), targets)
	}
}
