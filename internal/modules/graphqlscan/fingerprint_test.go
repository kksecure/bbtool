package graphqlscan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIsGraphQLEndpoint_RealTypenameResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
	}))
	defer srv.Close()

	if !IsGraphQLEndpoint(context.Background(), srv.URL) {
		t.Error("expected true for a real GraphQL universal-query response")
	}
}

func TestIsGraphQLEndpoint_NonGraphQLServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body>404 not found</body></html>`)
	}))
	defer srv.Close()

	if IsGraphQLEndpoint(context.Background(), srv.URL) {
		t.Error("expected false for a plain HTML server")
	}
}

func TestFingerprintEngine_MatchesApolloSignature(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "@deprecated") {
			fmt.Fprint(w, `{"errors":[{"message":"Directive \"@deprecated\" may not be used on QUERY."}]}`)
			return
		}
		fmt.Fprint(w, `{"data":{}}`)
	}))
	defer srv.Close()

	f := FingerprintEngine(context.Background(), srv.URL)
	if f.Title == "" {
		t.Fatal("expected a fingerprint finding")
	}
	if !strings.Contains(f.Title, "Apollo Server") {
		t.Errorf("expected Apollo Server to be identified, got %q", f.Title)
	}
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
}

func TestFingerprintEngine_UnknownEngineReportsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"errors":[{"message":"some totally custom, unrecognized error format"}]}`)
	}))
	defer srv.Close()

	f := FingerprintEngine(context.Background(), srv.URL)
	if f.Title != "" {
		t.Errorf("expected no finding for an unrecognized engine, got %+v", f)
	}
}
