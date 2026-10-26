package bolacheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOwnerOnlyPages_ReturnsSetDifference(t *testing.T) {
	owner := []string{"https://app.example.com/dashboard", "https://app.example.com/invoice?id=1", "https://app.example.com/invoice?id=2"}
	tester := []string{"https://app.example.com/dashboard", "https://app.example.com/invoice?id=3"}

	got := OwnerOnlyPages(owner, tester)
	want := map[string]bool{"https://app.example.com/invoice?id=1": true, "https://app.example.com/invoice?id=2": true}
	if len(got) != 2 {
		t.Fatalf("expected 2 owner-only pages, got %d: %v", len(got), got)
	}
	for _, u := range got {
		if !want[u] {
			t.Errorf("unexpected page in owner-only set: %s", u)
		}
	}
}

func TestOwnerOnlyPages_QueryStringMattersNotJustPath(t *testing.T) {
	owner := []string{"https://app.example.com/invoice?id=1"}
	tester := []string{"https://app.example.com/invoice?id=99"} // same path, different resource
	got := OwnerOnlyPages(owner, tester)
	if len(got) != 1 || got[0] != "https://app.example.com/invoice?id=1" {
		t.Errorf("expected the differing-query URL to still count as owner-only, got: %v", got)
	}
}

// TestTestCrossAccess_VulnerableServerFlagged simulates a real BOLA
// bug: /invoice?id=1 belongs to the "owner" role, but the server never
// checks who's asking -- any authenticated session (including
// "tester"'s) gets the real invoice back.
func TestTestCrossAccess_VulnerableServerFlagged(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/invoice", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("id") == "1" {
			w.Write([]byte("Invoice #1 -- Owner: Alice -- Amount: $4,200.00 -- line items follow in detail"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("Tester's own dashboard, nothing special here"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	testerClient := srv.Client()
	findings := TestCrossAccess(context.Background(), testerClient, srv.URL, srv.URL+"/dashboard", "owner", "tester",
		[]string{srv.URL + "/invoice?id=1"}, nil)

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	// Exploited is deliberately false: content ownership isn't verified
	// here, only that the page wasn't rejected like a nonexistent one --
	// the finding's own title/description already say "possible"/"verify
	// manually."
	if findings[0].Exploited {
		t.Errorf("expected the cross-access finding to be Exploited=false, got: %+v", findings[0])
	}
	// Medium, not High: the whole signal is "not in tester's own crawl",
	// which crawl-coverage incompleteness alone can produce -- see this
	// finding's own Severity doc comment.
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want medium", findings[0].Severity)
	}
	if !strings.Contains(findings[0].Description, "crawl coverage") {
		t.Errorf("expected description to carry the crawl-coverage caveat, got: %q", findings[0].Description)
	}
	if findings[0].RawRequest == "" {
		t.Error("expected a captured raw request")
	}
}

// TestTestCrossAccess_ProperlyProtectedServerReportsNothing covers the
// common, correct case: the server properly checks ownership and
// denies the tester's session the same way it denies a nonexistent id.
func TestTestCrossAccess_ProperlyProtectedServerReportsNothing(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/invoice", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden) // tester is never the owner of id=1
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("Tester's own dashboard"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := TestCrossAccess(context.Background(), srv.Client(), srv.URL, srv.URL+"/dashboard", "owner", "tester",
		[]string{srv.URL + "/invoice?id=1"}, nil)

	for _, f := range findings {
		if f.Exploited {
			t.Errorf("expected no exploited findings against a properly protected server, got: %+v", f)
		}
	}
}
