package graphqlscan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFindSensitiveMutations_MatchesKnownShapes(t *testing.T) {
	schema := Schema{Mutations: []string{"updateProfile", "forgotPassword", "register", "deletePost"}}
	got := FindSensitiveMutations(schema)
	if len(got) != 2 {
		t.Fatalf("expected 2 sensitive mutations, got %d: %v", len(got), got)
	}
}

func TestTestOperationChaining_FlagsWhenAliasedMultiSelectAcceptedAndSensitiveMutationExists(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":{"a":"Query","b":"Query"}}`)
	}))
	defer srv.Close()

	schema := Schema{Mutations: []string{"forgotPassword"}}
	f := TestOperationChaining(context.Background(), srv.URL, schema)
	if f.Title == "" {
		t.Fatal("expected an operation-chaining evidence finding")
	}
}

func TestTestOperationChaining_NoSensitiveMutationReportsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":{"a":"Query","b":"Query"}}`)
	}))
	defer srv.Close()

	schema := Schema{Mutations: []string{"updateProfile", "deletePost"}}
	f := TestOperationChaining(context.Background(), srv.URL, schema)
	if f.Title != "" {
		t.Errorf("expected no finding when no sensitive-shaped mutation exists, got %+v", f)
	}
}

func TestTestOperationChaining_MultiSelectRejectedReportsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"errors":[{"message":"only one operation allowed per request"}]}`)
	}))
	defer srv.Close()

	schema := Schema{Mutations: []string{"forgotPassword"}}
	f := TestOperationChaining(context.Background(), srv.URL, schema)
	if f.Title != "" {
		t.Errorf("expected no finding when the server rejects multi-selection, got %+v", f)
	}
}
