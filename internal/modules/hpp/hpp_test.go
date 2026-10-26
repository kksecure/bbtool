package hpp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"bbtool/internal/htmlform"
)

// newLastValueWinsServer simulates a real, common backend behavior:
// when a query parameter is duplicated, it reflects only the LAST
// occurrence -- the exact PHP-style precedence this package's repeated-
// key check is designed to catch.
func newLastValueWinsServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		vals := q["email"]
		if len(vals) == 0 {
			w.Write([]byte("no email given"))
			return
		}
		w.Write([]byte("a reset link was sent to " + vals[len(vals)-1]))
	}))
}

// newFirstValueWinsServer simulates the common, correct-for-this-check
// case: Go's own url.Values.Get()-style first-occurrence semantics,
// consistently, for every request -- must NOT be flagged.
func newFirstValueWinsServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		email := r.URL.Query().Get("email") // Get() always returns the FIRST value
		if email == "" {
			w.Write([]byte("no email given"))
			return
		}
		w.Write([]byte("a reset link was sent to " + email))
	}))
}

// TestTestForm_NeverSynthesizesCredentialFieldBaseline locks in a real,
// live-confirmed gap (2026-09-28 re-audit): the IsCredentialField check
// in testForm only ever gated whether a field's name was ADDED to the
// HPP-pollution target list -- it did nothing to stop the baseline
// value (submitted, unchanged, on EVERY attempt against every OTHER
// field on the same form) from already being synthesized for a
// password field. Uses a form whose only HPP-testable field is "email"
// (empty, matching the real Mars/HackerOne #2341038 precedent this
// package exists for) so testForm actually runs an attempt, and
// asserts the co-submitted password field was empty in every real
// request the server received, never SyntheticValue()'s literal test
// string.
func TestTestForm_NeverSynthesizesCredentialFieldBaseline(t *testing.T) {
	var mu sync.Mutex
	var sawNonEmptyPassword bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		mu.Lock()
		if r.FormValue("password") != "" {
			sawNonEmptyPassword = true
		}
		mu.Unlock()
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	form := htmlform.Form{Action: "/", Method: "POST", Inputs: []htmlform.Input{
		{Name: "email", Type: "email"},       // empty -- the real Mars-precedent HPP target
		{Name: "password", Type: "password"}, // empty -- must never be synthesized
	}}
	testForm(context.Background(), srv.Client(), srv.URL, form, nil)

	mu.Lock()
	defer mu.Unlock()
	if sawNonEmptyPassword {
		t.Error("expected the password field to stay empty across every HPP attempt -- " +
			"a non-empty synthesized value would become the account's real password once submitted")
	}
}

func TestTestQueryParams_DetectsLastValueWinsPollution(t *testing.T) {
	srv := newLastValueWinsServer(t)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?email=victim@example.com", "", nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	// Severity/Exploited: Medium/false, not High/true -- this check only
	// ever observes ONE layer (this origin app's own duplicate-key
	// handling), never a second, differently-behaving layer, so it can't
	// claim a full two-layer HPP attack was demonstrated. See
	// TestBuildFinding_DowngradedToUnverifiedPrecondition below.
	if f.Exploited {
		t.Error("expected Exploited=false -- only one layer's handling was ever observed")
	}
	if !strings.Contains(f.Title, "email") {
		t.Errorf("expected the finding to name the email field, got %q", f.Title)
	}
	if f.Severity != SeverityMedium {
		t.Errorf("expected Medium severity (only one layer observed), got %q", f.Severity)
	}
}

func TestTestQueryParams_NoFalsePositiveOnFirstValueWinsServer(t *testing.T) {
	srv := newFirstValueWinsServer(t)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?email=victim@example.com", "", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a server that consistently uses the first occurrence, got %+v", findings)
	}
}

func TestTestQueryParams_NoFindingWhenParamNotReflected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("generic response, never echoes any parameter"))
	}))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?email=victim@example.com", "", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the baseline value never reflects at all, got %+v", findings)
	}
}

// newRejectsDuplicatesServer simulates a real false-positive scenario:
// a strict validator/WAF that rejects a request the moment it sees a
// duplicated parameter, with a 400 error page that happens to echo
// back the LAST-seen value (a common "here's what you sent us" style
// error message) -- this must NOT be reported as HTTP Parameter
// Pollution, since the duplicate never reached real application logic
// at all; it was rejected outright at a different status code than the
// legitimate single-value baseline.
func newRejectsDuplicatesServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vals := r.URL.Query()["email"]
		if len(vals) > 1 {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte("validation error: duplicate parameter value: " + vals[len(vals)-1]))
			return
		}
		if len(vals) == 0 {
			w.Write([]byte("no email given"))
			return
		}
		w.Write([]byte("a reset link was sent to " + vals[0]))
	}))
}

func TestTestQueryParams_NoFalsePositiveWhenDuplicateRejectedWithDifferentStatus(t *testing.T) {
	srv := newRejectsDuplicatesServer(t)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?email=victim@example.com", "", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the duplicate-value request is rejected with a different status code than the baseline, got %+v", findings)
	}
}

func TestTestForm_DetectsLastValueWinsPollution(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		vals := r.Form["email"]
		if len(vals) == 0 {
			w.Write([]byte("no email given"))
			return
		}
		w.Write([]byte("a reset link was sent to " + vals[len(vals)-1]))
	}))
	defer srv.Close()

	formHTML := `<form action="/reset" method="POST"><input type="text" name="email" value=""></form>`
	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/reset", formHTML, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Exploited {
		t.Error("expected Exploited=false -- only one layer's handling was ever observed")
	}
}

// TestTestForm_SynthesizesRealisticValueForOtherRequiredFields locks in
// a real coverage gap: every OTHER field in the form used to be
// submitted with its own blank default value, so a form with a
// required, format-validated field (an email field, say) would have
// the WHOLE request rejected by that validation before the duplicated
// field's own injection point was ever reached -- a false negative.
// SyntheticValue() now fills it with a realistic value instead.
func TestTestForm_SynthesizesRealisticValueForOtherRequiredFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.FormValue("contact_email") == "" {
			w.Write([]byte("rejected: contact_email is required"))
			return
		}
		vals := r.Form["account_token"]
		if len(vals) == 0 {
			w.Write([]byte("no account_token given"))
			return
		}
		w.Write([]byte("applied token " + vals[len(vals)-1]))
	}))
	defer srv.Close()

	formHTML := `<form action="/checkout" method="POST">
		<input type="text" name="account_token" value="">
		<input type="email" name="contact_email">
	</form>`
	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/checkout", formHTML, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding once contact_email is synthesized non-empty (the server rejects the whole request otherwise), got %d: %+v", len(findings), findings)
	}
	if findings[0].Exploited {
		t.Error("expected Exploited=false -- only one layer's handling was ever observed")
	}
}

// TestTestQueryParams_NoFalsePositiveOnNonSensitiveField locks in a real
// false positive found live against mydukaan.io: a WordPress blog's
// plain `?s=` search-box parameter reflects the last of two duplicated
// values in its "search results for" heading, exactly like any last-
// write-wins query parser, but a search box has no security boundary
// for that mismatch to ever be abused across -- see the package doc
// comment. Only security-sensitive-looking field names are tested.
func TestTestQueryParams_NoFalsePositiveOnNonSensitiveField(t *testing.T) {
	srv := newLastValueWinsServerNamed(t, "s")
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?s=search+term", "", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings for a non-sensitive field name (a search box), got %+v", findings)
	}
}

// TestTestQueryParams_NoFalsePositiveOnRedirectShapedName locks in a
// second live false positive found against mydukaan.io/blog/: a
// WordPress pagination widget carries forward EVERY unrecognized query
// parameter (redirect-shaped names like "dest"/"return_to"/"window"
// included) verbatim into its own same-page pagination links, with no
// server-side use of the parameter at all. Reflected-in-an-href is not
// proof it was ever consumed as a redirect destination -- see the
// package doc comment and sensitiveFieldNeedles' doc comment for why
// redirect-shaped names are deliberately NOT in the tested gate.
func TestTestQueryParams_NoFalsePositiveOnRedirectShapedName(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b strings.Builder
		b.WriteString(`<a href="/page/2/?`)
		b.WriteString(r.URL.RawQuery)
		b.WriteString(`">next</a>`)
		w.Write([]byte(b.String()))
	}))
	defer srv.Close()

	for _, name := range []string{"dest", "return_to", "window", "next", "redirect_url"} {
		findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?"+name+"=x", "", nil)
		if len(findings) != 0 {
			t.Errorf("expected no findings for redirect-shaped field %q (name alone isn't proof of a real redirect sink), got %+v", name, findings)
		}
	}
}

// TestTestQueryParams_NoFalsePositiveWhenOnlyReflectedInsideLink locks
// in a third live false positive found against mydukaan.io/blog/: even
// a sensitive field name (email) false-positived, because a WordPress
// pagination widget echoes the ENTIRE current query string verbatim
// into its own `<a href="...">` pagination links regardless of
// parameter name -- PHP's query parser already resolves the duplicate
// to its last occurrence before any page code runs, so this happens
// for every duplicated parameter, security-sensitive or not. Only a
// value reflected OUTSIDE any href/src/action attribute counts.
func TestTestQueryParams_NoFalsePositiveWhenOnlyReflectedInsideLink(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		email := r.URL.Query().Get("email")
		w.Write([]byte(`<a href="/page/2/?email=` + email + `">next page</a>`))
	}))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?email=victim@example.com", "", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the value only ever appears inside a link's href, got %+v", findings)
	}
}

func newLastValueWinsServerNamed(t *testing.T, param string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vals := r.URL.Query()[param]
		if len(vals) == 0 {
			w.Write([]byte("no results"))
			return
		}
		w.Write([]byte("search results for " + vals[len(vals)-1]))
	}))
}

// TestBuildFinding_DowngradedToUnverifiedPrecondition locks in the fix
// for a real overclaim bug: buildFinding used to report Severity:High,
// Exploited:true unconditionally whenever this ONE layer (the origin
// app's own duplicate-key parsing) showed a precedence mismatch, even
// though the real-world impact this package cites (HackerOne
// #2341038) requires a SECOND, differently-behaving layer to exist --
// something this check never observes at all. The finding must now
// read as an unverified precondition, not a demonstrated two-layer
// attack.
func TestBuildFinding_DowngradedToUnverifiedPrecondition(t *testing.T) {
	f := buildFinding("email", "repeated-key", "markerA", "markerB", "https://example.com/reset", "GET /reset HTTP/1.1")

	if f.Exploited {
		t.Error("expected Exploited=false -- only one layer's handling of the duplicate was ever observed")
	}
	if f.Severity != SeverityMedium {
		t.Errorf("expected Medium severity, got %q", f.Severity)
	}
	if strings.Contains(f.Description, "which is the exact precondition HTTP Parameter Pollution attacks exploit") {
		t.Error("description still unconditionally claims a full two-layer attack was demonstrated")
	}
	if !strings.Contains(f.Description, "has NOT been verified") && !strings.Contains(f.Description, "has not been verified") {
		t.Error("expected the description to explicitly say the second-layer disagreement was not verified")
	}
	if strings.Contains(f.Title, "Pollution:") {
		t.Errorf("expected the title to describe a precondition, not a confirmed HPP finding, got %q", f.Title)
	}
}

func TestLooksSensitive(t *testing.T) {
	if !looksSensitive("email") || !looksSensitive("reset_token") {
		t.Error("expected email/reset_token to be flagged sensitive")
	}
	if looksSensitive("comment") {
		t.Error("expected a plain comment field to NOT be flagged sensitive")
	}
}
