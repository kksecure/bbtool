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

// newNaiveFilterServer blocks any request whose raw query text contains
// the literal substring "__schema{" or "__schema " (a naive regex a
// real-but-lazy developer might actually write), but doesn't account
// for a newline in between -- the exact gap TestIntrospectionBypass
// exploits.
func newNaiveFilterServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		text := string(body)
		if strings.Contains(text, "__schema{") || strings.Contains(text, "__schema ") {
			fmt.Fprint(w, `{"errors":[{"message":"introspection is disabled"}]}`)
			return
		}
		fmt.Fprint(w, `{"data":{"__schema":{"queryType":{"name":"Query"}}}}`)
	}))
}

func TestTestIntrospectionBypass_BypassesNaiveFilter(t *testing.T) {
	srv := newNaiveFilterServer(t)
	defer srv.Close()

	f := TestIntrospectionBypass(context.Background(), srv.URL)
	if f.Title == "" {
		t.Fatal("expected a bypass finding against a naive keyword filter")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
}

func TestTestIntrospectionBypass_NoFindingWhenGenuinelyDisabled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"errors":[{"message":"introspection is disabled"}]}`)
	}))
	defer srv.Close()

	f := TestIntrospectionBypass(context.Background(), srv.URL)
	if f.Title != "" {
		t.Errorf("expected no finding against a server with introspection genuinely disabled, got %+v", f)
	}
}

// newSchemaReconServer simulates a server with introspection fully
// blocked, but whose validation errors leak real field names via
// "Did you mean" suggestions and via non-"field doesn't exist" errors
// for fields that need arguments -- real Query fields are "user" and
// "search".
func newSchemaReconServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		text := string(body)
		switch {
		case strings.Contains(text, `{users}`):
			// close to a real field "user" -- suggest it
			fmt.Fprint(w, `{"errors":[{"message":"Cannot query field 'users' on type 'Query'. Did you mean \"user\"?"}]}`)
		case strings.Contains(text, `{search}`):
			// real field, but needs an argument
			fmt.Fprint(w, `{"errors":[{"message":"Field 'search' argument 'term' of type 'String!' is required, but it was not provided."}]}`)
		default:
			fmt.Fprint(w, `{"errors":[{"message":"Cannot query field on type 'Query'."}]}`)
		}
	}))
}

func TestReconstructSchemaFromErrors_FindsFieldsViaSuggestionsAndArgErrors(t *testing.T) {
	srv := newSchemaReconServer(t)
	defer srv.Close()

	// Override with a small, deterministic wordlist so the test doesn't
	// depend on iteration order landing on the right guesses by luck.
	orig := candidateFieldWords
	candidateFieldWords = []string{"users", "search", "nonexistentfield"}
	defer func() { candidateFieldWords = orig }()

	f := ReconstructSchemaFromErrors(context.Background(), srv.URL)
	if f.Title == "" {
		t.Fatal("expected a schema-reconstruction finding")
	}
	if !strings.Contains(f.Evidence, "user") {
		t.Errorf("expected the suggested real field name 'user' in evidence, got %q", f.Evidence)
	}
	if !strings.Contains(f.Evidence, "search") {
		t.Errorf("expected 'search' (needs argument, so it exists) in evidence, got %q", f.Evidence)
	}
}

// TestReconstructSchemaFromErrors_WAFBlockPageProducesNoFakeFields
// covers a real false-positive risk: a WAF/CDN block page (not valid
// JSON at all) that happens to contain the literal word "errors"
// somewhere in its prose ("...errors like this are logged...", say)
// must not be misread as a genuine "field exists, needs argument(s))"
// GraphQL validation error for every single candidate word tried once
// the target starts blocking mid-scan.
func TestReconstructSchemaFromErrors_WAFBlockPageProducesNoFakeFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "<html><body>Request blocked. If you believe this is a mistake, note that similar errors are logged and reviewed by our security team.</body></html>")
	}))
	defer srv.Close()

	orig := candidateFieldWords
	candidateFieldWords = []string{"users", "search", "admin"}
	defer func() { candidateFieldWords = orig }()

	f := ReconstructSchemaFromErrors(context.Background(), srv.URL)
	if f.Title != "" {
		t.Errorf("expected no finding against a non-JSON WAF block page that merely contains the word \"errors\" in prose, got %+v", f)
	}
}

// TestReconstructSchemaFromErrors_RateLimitMidScanDoesNotFabricateFields
// covers the real false-positive scenario this fix closes: the target
// behaves normally for the first request, then falls into a generic
// rate-limit error (valid JSON, has an "errors" array, but shaped like
// NEITHER a real field-doesn't-exist error NOR a real argument-required
// error) for every request after that -- including the fresh negative-
// control probe this fix fires before trusting the catch-all branch.
// Before this fix, every one of the remaining guessed words would be
// misreported as "exists, needs argument(s))"; after this fix, the
// control probe itself hits the same generic shape, latches the
// blanket-error state, and none of them are recorded.
func TestReconstructSchemaFromErrors_RateLimitMidScanDoesNotFabricateFields(t *testing.T) {
	var requestCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++
		switch requestCount {
		case 1:
			// The real "search" field's own guess: a genuine
			// argument-required error.
			fmt.Fprint(w, `{"errors":[{"message":"Field 'search' argument 'term' of type 'String!' is required, but it was not provided."}]}`)
		case 2:
			// The fresh negative-control probe this fix fires to confirm
			// "search" is real: still behaves normally at this point, so
			// a guaranteed-fake field genuinely gets a "doesn't exist"
			// error, confirming "search" was a real catch-all hit.
			fmt.Fprint(w, `{"errors":[{"message":"Cannot query field on type 'Query'."}]}`)
		default:
			// From here on -- including every subsequent guess AND its
			// own control probe -- the server has fallen into a generic
			// rate-limit error: valid JSON, has errors, but shaped like
			// neither a real field-doesn't-exist error nor a real
			// argument-required one.
			fmt.Fprint(w, `{"errors":[{"message":"rate limit exceeded, please try again later"}]}`)
		}
	}))
	defer srv.Close()

	orig := candidateFieldWords
	candidateFieldWords = []string{"search", "ratelimited1", "ratelimited2", "ratelimited3"}
	defer func() { candidateFieldWords = orig }()

	f := ReconstructSchemaFromErrors(context.Background(), srv.URL)
	if f.Title == "" {
		t.Fatal("expected a finding (the real 'search' field was still discovered before the rate limit kicked in)")
	}
	if !strings.Contains(f.Evidence, "search") {
		t.Errorf("expected 'search' (discovered before the rate limit) in evidence, got %q", f.Evidence)
	}
	for _, fake := range []string{"ratelimited1", "ratelimited2", "ratelimited3"} {
		if strings.Contains(f.Evidence, fake) {
			t.Errorf("expected %q to NOT be fabricated as a real field once the rate limit was detected, evidence: %q", fake, f.Evidence)
		}
	}
}

func TestReconstructSchemaFromErrors_NothingFoundReportsNoFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"errors":[{"message":"Cannot query field on type 'Query'."}]}`)
	}))
	defer srv.Close()

	orig := candidateFieldWords
	candidateFieldWords = []string{"nonexistentfield1", "nonexistentfield2"}
	defer func() { candidateFieldWords = orig }()

	f := ReconstructSchemaFromErrors(context.Background(), srv.URL)
	if f.Title != "" {
		t.Errorf("expected no finding when nothing is discovered, got %+v", f)
	}
}
