package bolacheck

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// recordServer serves /users/<id> as JSON containing that id's own
// email from records, or 404 if the id isn't in records -- simulates a
// real per-object endpoint whose ownership check may or may not be
// enforced server-side by the vulnerable flag.
func recordServer(t *testing.T, records map[int]string, vulnerable bool, loggedInID int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var id int
		if _, err := fmt.Sscanf(r.URL.Path, "/users/%d", &id); err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		email, exists := records[id]
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !vulnerable && id != loggedInID {
			// A safe app enforces ownership: any id other than the
			// caller's own is rejected regardless of whether a record
			// exists.
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, `{"id":%d,"email":"%s","bio":"hello from user %d"}`, id, email, id)
	}))
}

func TestTestSingleAccountIDEnumeration_FindsRealCrossAccountLeak(t *testing.T) {
	records := map[int]string{42: "me@example.com", 43: "victim@othercorp.com"}
	srv := recordServer(t, records, true, 42)
	defer srv.Close()

	findings := TestSingleAccountIDEnumeration(context.Background(), srv.Client(), "me@example.com", []string{srv.URL + "/users/42"}, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
	if f.Severity != SeverityHigh {
		t.Errorf("expected High severity, got %q", f.Severity)
	}
	if !strings.Contains(f.Evidence, "victim@othercorp.com") {
		t.Errorf("expected evidence to show the leaked email, got %q", f.Evidence)
	}
}

func TestTestSingleAccountIDEnumeration_SafeAppProducesNoFindings(t *testing.T) {
	records := map[int]string{42: "me@example.com", 43: "victim@othercorp.com"}
	srv := recordServer(t, records, false, 42)
	defer srv.Close()

	findings := TestSingleAccountIDEnumeration(context.Background(), srv.Client(), "me@example.com", []string{srv.URL + "/users/42"}, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against an app that enforces ownership, got %+v", findings)
	}
}

func TestTestSingleAccountIDEnumeration_DifferentContentButNoPIIIsNotReported(t *testing.T) {
	// A public catalog: every id returns different-but-equally-public
	// content with no PII at all -- must NOT be flagged just because
	// the content differs. This is the core false-positive guard this
	// check exists to hold (see this package's own doc comment on why
	// a single account can't normally prove this class of bug at all).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var id int
		fmt.Sscanf(r.URL.Path, "/users/%d", &id)
		fmt.Fprintf(w, `{"id":%d,"productName":"Widget #%d","price":%d}`, id, id, id*10)
	}))
	defer srv.Close()

	findings := TestSingleAccountIDEnumeration(context.Background(), srv.Client(), "me@example.com", []string{srv.URL + "/users/42"}, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when substituted ids differ but leak no PII, got %+v", findings)
	}
}

func TestTestSingleAccountIDEnumeration_SitewideFooterEmailIsNotReported(t *testing.T) {
	// A constant "contact support@site.com" footer present on every
	// response, baseline and substituted alike, must not be mistaken
	// for a leaked foreign identity.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var id int
		fmt.Sscanf(r.URL.Path, "/users/%d", &id)
		fmt.Fprintf(w, `{"id":%d,"bio":"user %d profile","footer":"contact support@site.com"}`, id, id)
	}))
	defer srv.Close()

	findings := TestSingleAccountIDEnumeration(context.Background(), srv.Client(), "me@example.com", []string{srv.URL + "/users/42"}, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when the only email present is a sitewide constant already in the baseline, got %+v", findings)
	}
}

func TestTestSingleAccountIDEnumeration_NonEmailIdentityDeclinesToTest(t *testing.T) {
	records := map[int]string{42: "me@example.com", 43: "victim@othercorp.com"}
	srv := recordServer(t, records, true, 42)
	defer srv.Close()

	findings := TestSingleAccountIDEnumeration(context.Background(), srv.Client(), "plain-username", []string{srv.URL + "/users/42"}, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when ownIdentity isn't email-shaped (no comparable PII signal), got %+v", findings)
	}
}

func TestExtractNumericID_PrefersLastNumericPathSegment(t *testing.T) {
	id, rebuild, ok := extractNumericID("https://example.com/api/orders/42/invoice")
	if !ok {
		t.Fatal("expected a numeric id to be found")
	}
	if id != 42 {
		t.Errorf("expected id 42, got %d", id)
	}
	got := rebuild(99)
	if got != "https://example.com/api/orders/99/invoice" {
		t.Errorf("unexpected rebuilt URL: %q", got)
	}
}

func TestExtractNumericID_FallsBackToQueryParam(t *testing.T) {
	id, rebuild, ok := extractNumericID("https://example.com/view?id=42&tab=info")
	if !ok {
		t.Fatal("expected a numeric id to be found")
	}
	if id != 42 {
		t.Errorf("expected id 42, got %d", id)
	}
	got := rebuild(99)
	gotURL := strings.ReplaceAll(got, "%3D", "=")
	if !strings.Contains(gotURL, "id=99") {
		t.Errorf("expected rebuilt URL to contain id=99, got %q", got)
	}
}

func TestExtractNumericID_NoNumericIDFound(t *testing.T) {
	_, _, ok := extractNumericID("https://example.com/profile/my-account")
	if ok {
		t.Error("expected no numeric id to be found for a non-numeric slug")
	}
}

func TestTestSingleAccountIDEnumeration_NegativeOffsetSkipped(t *testing.T) {
	// id=0 substituted from a small origID (e.g. origID=1, offset -2)
	// must not attempt a negative id.
	records := map[int]string{1: "me@example.com"}
	srv := recordServer(t, records, true, 1)
	defer srv.Close()

	findings := TestSingleAccountIDEnumeration(context.Background(), srv.Client(), "me@example.com", []string{srv.URL + "/users/1"}, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings (all neighboring ids 404 or negative), got %+v", findings)
	}
}

func TestTestSingleAccountIDEnumeration_CandidateWithoutNumericIDSkipped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer srv.Close()

	findings := TestSingleAccountIDEnumeration(context.Background(), srv.Client(), "me@example.com", []string{srv.URL + "/profile/my-account"}, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings for a candidate URL with no numeric id, got %+v", findings)
	}
}

func TestTestSingleAccountIDEnumeration_BaselineFetchFailureSkipsCandidate(t *testing.T) {
	findings := TestSingleAccountIDEnumeration(context.Background(), http.DefaultClient, "me@example.com", []string{"http://127.0.0.1:1/users/" + strconv.Itoa(42)}, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when the baseline fetch itself fails, got %+v", findings)
	}
}
