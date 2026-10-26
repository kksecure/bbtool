package storedxss

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"bbtool/internal/htmlform"
)

// TestTest_HiddenFieldRealValueSurvivesUnmodified locks in that wiring
// SyntheticValue into submitAndCheck's structural-field branch
// (submit/button/file/hidden/checkbox/radio) is a true no-op: like
// blindsqli/bizlogic/reflectedxss, storedxss now tests ONE visible field
// at a time against a realistic baseline of the others (see
// buildSubmissionData's own doc comment) -- but a hidden field
// (routinely a CSRF token or session-bound state) must still submit its
// own real value unchanged, never a synthesized/bystander one, in every
// one of those per-field attempts.
func TestTest_HiddenFieldRealValueSurvivesUnmodified(t *testing.T) {
	var gotToken string
	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		// submitAndCheck also re-fetches pageURL itself via GET afterward
		// to check for the marker's persistence -- only a POST here is
		// the actual form submission this test cares about; a GET has no
		// form body to parse at all.
		if r.Method == http.MethodPost {
			r.ParseForm()
			gotToken = r.FormValue("csrf_token")
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := htmlform.Form{
		Action: "/post", Method: "POST",
		Inputs: []htmlform.Input{
			{Name: "message", Type: "textarea", Value: ""},
			{Name: "csrf_token", Type: "hidden", Value: "real-token-xyz"},
		},
	}
	Test(context.Background(), srv.Client(), srv.URL+"/post", form, nil, nil, nil)
	if gotToken != "real-token-xyz" {
		t.Errorf("expected the hidden field's real value to survive unmodified, got %q", gotToken)
	}
}

// TestTest_StillFindsStoredXSSWithHiddenFieldPresent is a basic
// regression check that a real stored-XSS bug is still found once a
// hidden field is present alongside the visible message field.
func TestTest_StillFindsStoredXSSWithHiddenFieldPresent(t *testing.T) {
	srv := newFakeGuestbook(t, true)
	defer srv.Close()

	form := htmlform.Form{
		Action: "/post", Method: "POST",
		Inputs: []htmlform.Input{
			{Name: "message", Type: "textarea", Value: ""},
			{Name: "csrf_token", Type: "hidden", Value: "abc123"},
		},
	}
	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", form, []string{srv.URL + "/view"}, nil, nil)
	if len(findings) == 0 {
		t.Fatal("expected a stored-XSS finding, got none")
	}
}

// TestTest_FindsStoredXSSPastAValidatedBystanderField is a live-bug
// regression test: reproduces PortSwigger's own "Stored XSS into HTML
// context with nothing encoded" lab comment form shape exactly --
// comment (the actually-vulnerable field), name, email (server rejects
// with 400 unless it looks like a real email address), and website
// (server rejects with 400 unless the value starts with http:/https:,
// enforced entirely server-side -- its type is plain "text", nothing in
// its Type says it's a URL at all).
//
// Before the fix, buildSubmissionData put the SAME payload into every
// visible field in one request -- so the payload landed in "email" and
// "website" too, the server rejected the whole submission with 400
// before anything was ever stored, and the genuinely vulnerable
// "comment" field was never actually tested. This is exactly what
// happened live against the real lab: the scan ran to completion and
// reported no stored XSS on a lab whose entire point is that bug.
func TestTest_FindsStoredXSSPastAValidatedBystanderField(t *testing.T) {
	var mu sync.Mutex
	var comments []string
	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		email := r.FormValue("email")
		if !strings.Contains(email, "@") || !strings.Contains(email, ".") {
			http.Error(w, "Invalid email address: "+email, http.StatusBadRequest)
			return
		}
		website := r.FormValue("website")
		if website != "" && !strings.HasPrefix(website, "http:") && !strings.HasPrefix(website, "https:") {
			http.Error(w, "Invalid website.", http.StatusBadRequest)
			return
		}
		mu.Lock()
		comments = append(comments, r.FormValue("comment"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprint(w, "<html><body>")
		for _, c := range comments {
			fmt.Fprintf(w, "<p>%s</p>", c) // vulnerable: not HTML-escaped
		}
		fmt.Fprint(w, "</body></html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := htmlform.Form{
		Action: "/post", Method: "POST",
		Inputs: []htmlform.Input{
			{Name: "comment", Type: "textarea"},
			{Name: "name", Type: "text"},
			{Name: "email", Type: "email"},
			{Name: "website", Type: "text"}, // no type="url" -- only the NAME hints it's a URL
		},
	}
	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", form, []string{srv.URL + "/view"}, nil, nil)
	if len(findings) == 0 {
		t.Fatal("expected a stored-XSS finding via the comment field even though email/website are server-validated, got none")
	}
}
