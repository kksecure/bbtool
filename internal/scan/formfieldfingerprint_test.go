package scan

import (
	"testing"

	"bbtool/internal/htmlform"
)

// TestFormFieldFingerprint_DistinguishesFormShapes locks in the fix for
// a live-caught coverage bug (2026-10-12, sipower.us): two pages
// sharing the identical pageTestSignature ("/?id") can still carry
// completely different forms -- a product page's own "contact about
// this product" inquiry form (Name/CompanyName/Telephone/Email/
// Message, with a real reflected-XSS vulnerability) only rendered for
// some product ids, not others. The old dedup trusted path+query-
// parameter-names alone and silently skipped every id after whichever
// one the crawler reached first, even when that first one had no form
// at all. formFieldFingerprint gives the dedup a second, content-aware
// signal to check before treating two same-signature pages as truly
// interchangeable.
func TestFormFieldFingerprint_DistinguishesFormShapes(t *testing.T) {
	noForm := []htmlform.Form{}
	inquiryForm := []htmlform.Form{{
		Action: "/contact", Method: "POST",
		Inputs: []htmlform.Input{{Name: "Name"}, {Name: "CompanyName"}, {Name: "Telephone"}, {Name: "Email"}, {Name: "Message"}},
	}}

	fpNone := formFieldFingerprint(noForm)
	fpInquiry := formFieldFingerprint(inquiryForm)

	if fpNone == fpInquiry {
		t.Errorf("a page with no form and a page with a real 5-field inquiry form must not produce the same fingerprint, both got %q", fpNone)
	}
	if fpNone != "" {
		t.Errorf("a page with no form at all should fingerprint to the empty string, got %q", fpNone)
	}
}

// TestFormFieldFingerprint_FieldOrderAndFormOrderDontMatter ensures the
// fingerprint is a true SET comparison -- the same set of fields
// presented in a different order (within one form, or split across
// multiple forms) must still collapse to the identical fingerprint, so
// this doesn't accidentally reintroduce the exact crawler-trap re-
// testing explosion pageTestSignature was built to avoid.
func TestFormFieldFingerprint_FieldOrderAndFormOrderDontMatter(t *testing.T) {
	a := []htmlform.Form{{Inputs: []htmlform.Input{{Name: "q"}, {Name: "page"}}}}
	b := []htmlform.Form{{Inputs: []htmlform.Input{{Name: "page"}, {Name: "q"}}}}
	if formFieldFingerprint(a) != formFieldFingerprint(b) {
		t.Errorf("field order within a form must not affect the fingerprint: %q vs %q", formFieldFingerprint(a), formFieldFingerprint(b))
	}

	oneForm := []htmlform.Form{{Inputs: []htmlform.Input{{Name: "x"}, {Name: "y"}}}}
	twoForms := []htmlform.Form{{Inputs: []htmlform.Input{{Name: "y"}}}, {Inputs: []htmlform.Input{{Name: "x"}}}}
	if formFieldFingerprint(oneForm) != formFieldFingerprint(twoForms) {
		t.Errorf("splitting the same field set across multiple forms must not affect the fingerprint: %q vs %q", formFieldFingerprint(oneForm), formFieldFingerprint(twoForms))
	}
}

// TestFormFieldFingerprint_DuplicateAndUnnamedFieldsIgnored covers two
// edge cases that must not leak into the comparable fingerprint: the
// same field name repeated (a hidden CSRF token mirrored in two forms
// on the same page is common) and a nameless input (not a real,
// testable surface at all).
func TestFormFieldFingerprint_DuplicateAndUnnamedFieldsIgnored(t *testing.T) {
	forms := []htmlform.Form{
		{Inputs: []htmlform.Input{{Name: "email"}, {Name: ""}, {Name: "csrf_token"}}},
		{Inputs: []htmlform.Input{{Name: "csrf_token"}, {Name: "message"}}},
	}
	got := formFieldFingerprint(forms)
	want := "csrf_token,email,message"
	if got != want {
		t.Errorf("formFieldFingerprint = %q, want %q", got, want)
	}
}
