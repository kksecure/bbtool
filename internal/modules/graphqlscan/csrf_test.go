package graphqlscan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// authClientFor builds a client that carries a "session" cookie set to
// the given value against srv -- used so a fake server can genuinely
// GATE its response on that cookie, the same real session-boundary
// proof TestCSRF's own anonymousGraphQLSucceeds check now requires
// (an unconditionally-successful fake server, with no auth check at
// all, is no longer a valid true-positive fixture post-fix).
func authClientFor(t *testing.T, srv *httptest.Server, cookieValue string) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(u, []*http.Cookie{{Name: "session", Value: cookieValue}})
	return &http.Client{Jar: jar}
}

func TestTestCSRF_GetAndFormPostBothVulnerable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("session"); err == nil && c.Value == "real-session-token" {
			fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"errors":[{"message":"unauthenticated"}]}`)
	}))
	defer srv.Close()

	findings := TestCSRF(context.Background(), authClientFor(t, srv, "real-session-token"), srv.URL)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings (GET + form POST), got %d: %+v", len(findings), findings)
	}
	var sawGet, sawForm bool
	for _, f := range findings {
		if strings.Contains(f.Title, "GET") {
			sawGet = true
		}
		if strings.Contains(f.Title, "form-urlencoded") {
			sawForm = true
		}
		if !f.Exploited {
			t.Errorf("expected Exploited=true, got %+v", f)
		}
	}
	if !sawGet || !sawForm {
		t.Errorf("expected both GET and form-urlencoded findings, got %+v", findings)
	}
}

func TestTestCSRF_JSONOnlyServerReportsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ct := r.Header.Get("Content-Type")
		if r.Method == http.MethodPost && strings.Contains(ct, "application/json") {
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), "__typename") {
				fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
				return
			}
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
		fmt.Fprint(w, `{"errors":[{"message":"only POST with application/json is accepted"}]}`)
	}))
	defer srv.Close()

	findings := TestCSRF(context.Background(), srv.Client(), srv.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a JSON-only endpoint, got %+v", findings)
	}
}
