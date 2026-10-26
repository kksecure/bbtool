package wpscan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckRESTUserEnumeration_DetectsRealUserList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/wp-json/wp/v2/users" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[{"id":1,"slug":"admin","name":"Admin User"},{"id":2,"slug":"jsmith","name":"John Smith"}]`))
	}))
	defer srv.Close()

	f, ok := CheckRESTUserEnumeration(context.Background(), srv.URL)
	if !ok {
		t.Fatal("expected a confirmed user enumeration finding")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
	if !strings.Contains(f.Evidence, "admin") || !strings.Contains(f.Evidence, "jsmith") {
		t.Errorf("expected both usernames in evidence, got %q", f.Evidence)
	}
}

func TestCheckRESTUserEnumeration_NoFalsePositiveOnEmptyArray(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	_, ok := CheckRESTUserEnumeration(context.Background(), srv.URL)
	if ok {
		t.Error("expected no finding when the endpoint returns an empty user array (disabled/no users exposed)")
	}
}

func TestCheckRESTUserEnumeration_NoFalsePositiveOnSoft404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A soft-404 app: 200 status for anything, generic HTML body,
		// not real JSON.
		w.Write([]byte("<html><body>nothing here</body></html>"))
	}))
	defer srv.Close()

	_, ok := CheckRESTUserEnumeration(context.Background(), srv.URL)
	if ok {
		t.Error("expected no finding against a soft-404 app returning generic HTML with 200 status")
	}
}

func TestCheckRESTUserEnumeration_NoFalsePositiveOnRealNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	_, ok := CheckRESTUserEnumeration(context.Background(), srv.URL)
	if ok {
		t.Error("expected no finding when the endpoint genuinely doesn't exist")
	}
}
