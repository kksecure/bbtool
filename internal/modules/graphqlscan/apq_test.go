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

// newAPQServer simulates a real Apollo-style APQ deployment: an
// unknown hash alone gets PersistedQueryNotFound, but the SAME request
// resent with a full `query` string attached executes it anyway.
func newAPQServer(t *testing.T, treatAsSafelist bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		text := string(body)
		hasQuery := strings.Contains(text, `"query"`)
		if !hasQuery {
			fmt.Fprint(w, `{"errors":[{"message":"PersistedQueryNotFound"}]}`)
			return
		}
		if treatAsSafelist {
			fmt.Fprint(w, `{"errors":[{"message":"PersistedQueryNotFound"}]}`)
			return
		}
		fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
	}))
}

func TestTestPersistedQueryBypass_APQNotASafelist(t *testing.T) {
	srv := newAPQServer(t, false)
	defer srv.Close()

	f := TestPersistedQueryBypass(context.Background(), srv.URL)
	if f.Title == "" {
		t.Fatal("expected a finding confirming APQ is not a safelist")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
}

func TestTestPersistedQueryBypass_RealSafelistReportsNothing(t *testing.T) {
	srv := newAPQServer(t, true)
	defer srv.Close()

	f := TestPersistedQueryBypass(context.Background(), srv.URL)
	if f.Title != "" {
		t.Errorf("expected no finding when the full-query retry is ALSO rejected (a real safelist), got %+v", f)
	}
}

func TestTestPersistedQueryBypass_NonAPQServerReportsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"errors":[{"message":"query is required"}]}`)
	}))
	defer srv.Close()

	f := TestPersistedQueryBypass(context.Background(), srv.URL)
	if f.Title != "" {
		t.Errorf("expected no finding against a server that doesn't speak APQ, got %+v", f)
	}
}
