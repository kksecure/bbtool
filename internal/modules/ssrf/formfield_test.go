package ssrf

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/htmlform"
)

func TestTest_ConfirmsSSRFViaFormFieldMatchingCandidateName(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.PostFormValue("webhook") == "http://169.254.169.254/latest/meta-data/" {
			fmt.Fprint(w, fakeAWSMetadataBody)
			return
		}
		fmt.Fprint(w, "<html><body>webhook saved</body></html>")
	}))
	defer srv.Close()

	form := htmlform.Form{
		Action: "/",
		Method: "POST",
		Inputs: []htmlform.Input{
			{Name: "webhook", Type: "text", Value: "https://example.com/callback"},
			{Name: "name", Type: "text", Value: "my integration"},
		},
	}
	findings := Test(context.Background(), srv.Client(), srv.URL+"/", &form, nil, nil)
	var found bool
	for _, f := range findings {
		if strings.Contains(f.Title, "AWS") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected an AWS metadata finding via the 'webhook' form field, got %+v", findings)
	}
}

func TestTest_ConfirmsSSRFViaFormFieldWithURLShapedValue(t *testing.T) {
	// A field name that ISN'T in the candidate list, but its CURRENT
	// value already looks like a URL -- should still be tried.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.PostFormValue("thumbnailSource") == "http://169.254.169.254/latest/meta-data/" {
			fmt.Fprint(w, fakeAWSMetadataBody)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	form := htmlform.Form{
		Action: "/",
		Method: "POST",
		Inputs: []htmlform.Input{
			{Name: "thumbnailSource", Type: "text", Value: "https://cdn.example.com/thumb.png"},
		},
	}
	findings := Test(context.Background(), srv.Client(), srv.URL+"/", &form, nil, nil)
	var found bool
	for _, f := range findings {
		if strings.Contains(f.Title, "AWS") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a finding via a URL-shaped-value field despite its name not being a known candidate, got %+v", findings)
	}
}

// TestTest_ConfirmsSSRFViaFormFieldWithRequiredOtherField locks in a
// real coverage gap: this module used to submit every OTHER field in
// the form with its raw (often blank) HTML value while only the tested
// field carried a payload. A form with a REQUIRED, format-validated
// field (an email field, say) alongside the tested one would have the
// whole request rejected by that validation before the payload's own
// injection point was ever reached. htmlform.Input.SyntheticValue now
// fills such fields with a plausible value instead of leaving them
// blank.
func TestTest_ConfirmsSSRFViaFormFieldWithRequiredOtherField(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if !strings.Contains(r.PostFormValue("contact"), "@") {
			http.Error(w, "contact must be a real email address", http.StatusBadRequest)
			return
		}
		if r.PostFormValue("webhook") == "http://169.254.169.254/latest/meta-data/" {
			fmt.Fprint(w, fakeAWSMetadataBody)
			return
		}
		fmt.Fprint(w, "<html><body>webhook saved</body></html>")
	}))
	defer srv.Close()

	form := htmlform.Form{
		Action: "/",
		Method: "POST",
		Inputs: []htmlform.Input{
			{Name: "webhook", Type: "text", Value: "https://example.com/callback"},
			{Name: "contact", Type: "email", Value: ""},
		},
	}
	findings := Test(context.Background(), srv.Client(), srv.URL+"/", &form, nil, nil)
	var found bool
	for _, f := range findings {
		if strings.Contains(f.Title, "AWS") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected an AWS metadata finding even with a required email field present, got %+v", findings)
	}
}

func TestTest_NoFormFieldFindingWhenFieldsAreOrdinary(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "saved")
	}))
	defer srv.Close()

	form := htmlform.Form{
		Action: "/",
		Method: "POST",
		Inputs: []htmlform.Input{
			{Name: "firstname", Type: "text", Value: "Alice"},
			{Name: "lastname", Type: "text", Value: "Smith"},
		},
	}
	findings := Test(context.Background(), srv.Client(), srv.URL+"/", &form, nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when no field name matches and no value looks like a URL, got %+v", findings)
	}
}
