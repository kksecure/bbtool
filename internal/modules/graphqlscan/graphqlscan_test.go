package graphqlscan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTestIntrospection_EnabledServerReportsSchema(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "IntrospectionQuery") {
			w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},
				"types":[{"name":"Query","fields":[{"name":"user"},{"name":"listUsers"}]},
				        {"name":"Mutation","fields":[{"name":"deleteUser"},{"name":"resetPassword"}]}]}}}`))
			return
		}
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	finding, schema, ok := TestIntrospection(context.Background(), srv.URL)
	if !ok {
		t.Fatal("expected ok=true")
	}
	if finding.Title == "" {
		t.Fatal("expected a finding when introspection is enabled")
	}
	if len(schema.Queries) != 2 || len(schema.Mutations) != 2 {
		t.Errorf("expected 2 queries and 2 mutations, got queries=%v mutations=%v", schema.Queries, schema.Mutations)
	}
	if !strings.Contains(finding.Evidence, "deleteUser") {
		t.Errorf("expected evidence to list discovered mutation names, got: %s", finding.Evidence)
	}
	if !strings.Contains(finding.RawRequest, "IntrospectionQuery") {
		t.Errorf("expected the captured raw request to carry the introspection query, got: %s", finding.RawRequest)
	}
	if !finding.Exploited {
		t.Error("expected a real returned schema to be marked Exploited")
	}
}

func TestTestIntrospection_ExtractsStringArguments(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":null,
			"types":[{"name":"Query","fields":[
				{"name":"search","args":[
					{"name":"q","type":{"name":null,"kind":"NON_NULL","ofType":{"name":"String","kind":"SCALAR","ofType":null}}},
					{"name":"limit","type":{"name":"Int","kind":"SCALAR","ofType":null}}
				]},
				{"name":"__typename","args":[]}
			]}]}}}`))
	}))
	defer srv.Close()

	_, schema, ok := TestIntrospection(context.Background(), srv.URL)
	if !ok {
		t.Fatal("expected ok=true")
	}
	args := schema.QueryArgs["search"]
	if len(args) != 1 || args[0] != "q" {
		t.Fatalf("expected search's only String argument (%q) to be found, got %v", "q", args)
	}
	if len(schema.QueryArgs["__typename"]) != 0 {
		t.Errorf("expected no String arguments for __typename, got %v", schema.QueryArgs["__typename"])
	}
}

func TestTestIntrospection_DisabledServerReportsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"errors":[{"message":"introspection is disabled"}]}`))
	}))
	defer srv.Close()

	finding, schema, ok := TestIntrospection(context.Background(), srv.URL)
	if !ok {
		t.Fatal("expected ok=true even when introspection is disabled")
	}
	if finding.Title != "" {
		t.Errorf("expected no finding when introspection is properly disabled, got: %+v", finding)
	}
	if len(schema.Queries) != 0 {
		t.Errorf("expected an empty schema, got: %+v", schema)
	}
}

func TestTestBatching_BatchingAcceptedFlagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch []json.RawMessage
		body, _ := io.ReadAll(r.Body)
		if json.Unmarshal(body, &batch) == nil {
			w.Write([]byte(`[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]`))
			return
		}
		w.Write([]byte(`{"data":{"__typename":"Query"}}`))
	}))
	defer srv.Close()

	finding := TestBatching(context.Background(), srv.URL)
	if finding.Title == "" {
		t.Fatal("expected a finding when batching is accepted")
	}
	if finding.RawRequest == "" {
		t.Error("expected a captured raw request for the batching probe")
	}
	if !finding.Exploited {
		t.Error("expected 2 real batched results to be marked Exploited")
	}
}

func TestTestBatching_NoBatchingReportsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"errors":[{"message":"batching not supported, expected an object"}]}`))
	}))
	defer srv.Close()

	finding := TestBatching(context.Background(), srv.URL)
	if finding.Title != "" {
		t.Errorf("expected no finding when the server rejects batching, got: %+v", finding)
	}
}
