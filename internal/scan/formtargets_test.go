package scan

import (
	"testing"

	"bbtool/internal/htmlform"
)

// TestFormQueryURLs_SynthesizesFuzzableURL locks in the fix for the
// real reason nuclei's -dast engine was finding nothing: it only
// mutates parameters already present in a target URL's query string,
// never crawling links or reading <form> fields itself (confirmed by
// running nuclei directly against a known-vulnerable local endpoint
// with and without a query string). formQueryURLs must turn a
// discovered form into a URL nuclei can actually fuzz.
func TestFormQueryURLs_SynthesizesFuzzableURL(t *testing.T) {
	body := `<html><body>
		<form method="GET" action="/search">
			<input type="text" name="q">
			<input type="submit" value="Go">
		</form>
	</body></html>`
	got := formQueryURLs("https://example.com/", body)
	if len(got) != 1 {
		t.Fatalf("expected 1 synthesized URL, got %d: %v", len(got), got)
	}
	if got[0] != "https://example.com/search?q=1" {
		t.Errorf("got %q, want https://example.com/search?q=1", got[0])
	}
}

func TestFormQueryURLs_KeepsHiddenFieldRealValue(t *testing.T) {
	body := `<html><body>
		<form method="POST" action="/transfer">
			<input type="hidden" name="csrf" value="abc123">
			<input type="text" name="amount">
		</form>
	</body></html>`
	got := formQueryURLs("https://example.com/account", body)
	if len(got) != 1 {
		t.Fatalf("expected 1 synthesized URL, got %d: %v", len(got), got)
	}
	if got[0] != "https://example.com/transfer?amount=1&csrf=abc123" {
		t.Errorf("got %q, want the hidden csrf value preserved and amount fuzzable", got[0])
	}
}

func TestFormQueryURLs_SkipsFormWithOnlyHiddenAndButtonFields(t *testing.T) {
	body := `<html><body>
		<form method="POST" action="/logout">
			<input type="hidden" name="csrf" value="abc123">
			<input type="submit" value="Log out">
		</form>
	</body></html>`
	got := formQueryURLs("https://example.com/", body)
	if len(got) != 0 {
		t.Errorf("expected no synthesized URL for a form with nothing fuzzable, got: %v", got)
	}
}

func TestFormQueryURLs_NoFormsReturnsNil(t *testing.T) {
	got := formQueryURLs("https://example.com/", `<html><body>no forms here</body></html>`)
	if len(got) != 0 {
		t.Errorf("expected no URLs when there are no forms, got: %v", got)
	}
}

// TestFormsToQueryURLs_HashRouteKeepsQueryInsideFragment locks in the
// fix for a live-caught bug (2026-10-07, Juice Shop): a hash-routed
// SPA's Router (Angular/Vue/React Router in hash mode) only ever reads
// params from location.hash, never location.search. A form with no
// real <form action> resolves to pageURL itself (fragment included,
// see htmlform.Form.ResolveAction's own doc comment), so blindly
// setting u.RawQuery put the synthesized query BEFORE the fragment --
// "https://host/?field=1#/contact" -- a URL whose params the app can
// never see, instead of "https://host/#/contact?field=1", where a real
// browser navigation would actually put them.
func TestFormsToQueryURLs_HashRouteKeepsQueryInsideFragment(t *testing.T) {
	forms := []htmlform.Form{{
		Action: "",
		Method: "",
		Inputs: []htmlform.Input{
			{Name: "message", Type: "textarea"},
		},
	}}
	got := formsToQueryURLs("http://localhost:3001/#/contact", forms)
	if len(got) != 1 {
		t.Fatalf("expected 1 synthesized URL, got %d: %v", len(got), got)
	}
	want := "http://localhost:3001/#/contact?message=1"
	if got[0] != want {
		t.Errorf("got %q, want %q (query must stay INSIDE the route fragment)", got[0], want)
	}
}

// TestFormsToQueryURLs_HashRouteReplacesExistingFragmentQuery confirms
// a page already visited with its own query inside the fragment (e.g.
// from a real crawled link) gets that query REPLACED by the
// synthesized one, not appended alongside it.
func TestFormsToQueryURLs_HashRouteReplacesExistingFragmentQuery(t *testing.T) {
	forms := []htmlform.Form{{
		Inputs: []htmlform.Input{{Name: "q", Type: "text"}},
	}}
	got := formsToQueryURLs("http://localhost:3001/#/search?q=old-value", forms)
	if len(got) != 1 {
		t.Fatalf("expected 1 synthesized URL, got %d: %v", len(got), got)
	}
	want := "http://localhost:3001/#/search?q=1"
	if got[0] != want {
		t.Errorf("got %q, want %q", got[0], want)
	}
}

// TestFormsToQueryURLs_PlainURLStillUsesRealQueryString confirms a
// page with a real (non-fragment) action is completely unaffected by
// the hash-route handling added alongside it.
func TestFormsToQueryURLs_PlainURLStillUsesRealQueryString(t *testing.T) {
	forms := []htmlform.Form{{
		Action: "/search",
		Inputs: []htmlform.Input{{Name: "q", Type: "text"}},
	}}
	got := formsToQueryURLs("https://example.com/", forms)
	if len(got) != 1 {
		t.Fatalf("expected 1 synthesized URL, got %d: %v", len(got), got)
	}
	want := "https://example.com/search?q=1"
	if got[0] != want {
		t.Errorf("got %q, want %q", got[0], want)
	}
}

func TestIsSuppressedNucleiTemplate(t *testing.T) {
	if !isSuppressedNucleiTemplate("js-libraries-detect") {
		t.Error("expected js-libraries-detect (pure fingerprinting, no vulnerability signal) to be suppressed")
	}
	if isSuppressedNucleiTemplate("CVE-2025-29927") {
		t.Error("expected a real CVE template to NOT be suppressed")
	}
}
