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

// TestTestCrossAccess_CoverageOnlySignalNotFlagged is the FP-kill: the
// owner-only page is fetchable by the tester with a non-not-found 2xx, but
// it carries NO foreign-identifying data (no email absent from the
// tester's own page) -- the signal is purely "present in the owner's crawl,
// not the tester's," which crawl nondeterminism alone can produce. The old
// coverage-only Medium finding was removed; this must now produce zero
// findings. Only the confirmed foreign-PII leak (next test) is reported.
func TestTestCrossAccess_CoverageOnlySignalNotFlagged(t *testing.T) {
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

	if len(findings) != 0 {
		t.Fatalf("expected no finding for a coverage-only signal with no leaked foreign PII, got %d: %+v", len(findings), findings)
	}
}

// TestTestCrossAccess_ForeignEmailConfirmsExploited: the owner-only page
// returned to the tester's session contains another user's email that is
// absent from the tester's own baseline page -- real foreign-identifying
// data, so the content-ownership proof upgrades the finding to
// High/Exploited:true.
func TestTestCrossAccess_ForeignEmailConfirmsExploited(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/invoice", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("id") == "1" {
			w.Write([]byte("Invoice #1 -- Owner: Alice <alice@victim-corp.com> -- Amount: $4,200.00"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("Tester's own dashboard -- signed in as bob@tester.example"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := TestCrossAccess(context.Background(), srv.Client(), srv.URL, srv.URL+"/dashboard", "owner", "tester",
		[]string{srv.URL + "/invoice?id=1"}, nil)

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited=true when a foreign email is leaked, got: %+v", findings[0])
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("severity = %q, want high", findings[0].Severity)
	}
	if !strings.Contains(findings[0].Description, "alice@victim-corp.com") {
		t.Errorf("expected the leaked foreign email in the description, got: %q", findings[0].Description)
	}
}

// TestTestCrossAccess_SitewideEmailNotFlagged: the only email on the
// owner-only page is a sitewide support address that ALSO appears on the
// tester's own baseline page -- the baseline exclusion rules it out, so
// there is no leaked foreign PII. With the coverage-only Medium fallback
// removed, this must now produce zero findings (no same-account/footer FP,
// and no coverage-only noise).
func TestTestCrossAccess_SitewideEmailNotFlagged(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/invoice", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("id") == "1" {
			w.Write([]byte("Invoice #1 -- questions? contact support@site.com -- line items follow in detail"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("Tester's own dashboard -- need help? support@site.com -- nothing special here"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := TestCrossAccess(context.Background(), srv.Client(), srv.URL, srv.URL+"/dashboard", "owner", "tester",
		[]string{srv.URL + "/invoice?id=1"}, nil)

	if len(findings) != 0 {
		t.Fatalf("expected no finding when the only email is a sitewide constant (no leaked foreign PII), got %d: %+v", len(findings), findings)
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
