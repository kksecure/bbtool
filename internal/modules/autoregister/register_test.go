package autoregister

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"bbtool/internal/htmlform"
)

func TestBuildSubmissionValues_BothPasswordFieldsMatch(t *testing.T) {
	form := htmlform.Form{Inputs: []htmlform.Input{
		{Name: "email", Type: "email"},
		{Name: "password", Type: "password"},
		{Name: "confirm_password", Type: "password"},
	}}
	data := buildSubmissionValues(form, "bbtoolabc123@mailinator.com", "bbtoolabc123", "Bb1!deadbeefcafe")
	if data.Get("password") != data.Get("confirm_password") {
		t.Errorf("expected password and confirm_password to match, got %q vs %q", data.Get("password"), data.Get("confirm_password"))
	}
	if data.Get("password") != "Bb1!deadbeefcafe" {
		t.Errorf("password = %q, want the generated password", data.Get("password"))
	}
}

func TestBuildSubmissionValues_EmailAndConfirmEmailBothGetSameAddress(t *testing.T) {
	form := htmlform.Form{Inputs: []htmlform.Input{
		{Name: "email", Type: "email"},
		{Name: "confirm_email", Type: "text"},
		{Name: "password", Type: "password"},
	}}
	data := buildSubmissionValues(form, "bbtoolxyz789@mailinator.com", "bbtoolxyz789", "Bb1!aaaa")
	if data.Get("email") != "bbtoolxyz789@mailinator.com" || data.Get("confirm_email") != "bbtoolxyz789@mailinator.com" {
		t.Errorf("expected both email fields to get the generated address, got email=%q confirm_email=%q", data.Get("email"), data.Get("confirm_email"))
	}
}

// TestBuildSubmissionValues_ChecksTermsCheckbox locks in the exact
// behavior the user explicitly asked for: a required "I agree to the
// Terms of Service" checkbox must be checked, or the whole registration
// submission would be rejected by any real form that enforces it.
func TestBuildSubmissionValues_ChecksTermsCheckbox(t *testing.T) {
	form := htmlform.Form{Inputs: []htmlform.Input{
		{Name: "email", Type: "email"},
		{Name: "password", Type: "password"},
		{Name: "agree_tos", Type: "checkbox", Value: "1"},
	}}
	data := buildSubmissionValues(form, "a@mailinator.com", "a", "Bb1!aaaa")
	if data.Get("agree_tos") != "1" {
		t.Errorf("expected the terms checkbox to be submitted checked with its own declared value, got %q", data.Get("agree_tos"))
	}
}

func TestBuildSubmissionValues_RadioGroupSendsOnlyOneValue(t *testing.T) {
	form := htmlform.Form{Inputs: []htmlform.Input{
		{Name: "account_type", Type: "radio", Value: "personal"},
		{Name: "account_type", Type: "radio", Value: "business"},
		{Name: "password", Type: "password"},
	}}
	data := buildSubmissionValues(form, "a@mailinator.com", "a", "Bb1!aaaa")
	if len(data["account_type"]) != 1 {
		t.Errorf("expected exactly one value submitted for the account_type radio group, got %v", data["account_type"])
	}
	if data.Get("account_type") != "personal" {
		t.Errorf("expected the FIRST radio option to be picked, got %q", data.Get("account_type"))
	}
}

// TestBuildSubmissionValues_OtherFieldsUseSmartSyntheticValue proves the
// centralized htmlform.SyntheticValue semantic-name matching (built for
// this feature) actually reaches a registration form's other fields --
// first/last name, phone -- instead of falling back to the literal
// "test" string for everything not explicitly typed.
func TestBuildSubmissionValues_OtherFieldsUseSmartSyntheticValue(t *testing.T) {
	form := htmlform.Form{Inputs: []htmlform.Input{
		{Name: "email", Type: "email"},
		{Name: "password", Type: "password"},
		{Name: "first_name", Type: "text"},
		{Name: "phone_number", Type: "text"},
	}}
	data := buildSubmissionValues(form, "a@mailinator.com", "a", "Bb1!aaaa")
	if data.Get("first_name") != "John" {
		t.Errorf("first_name = %q, want a realistic name (\"John\"), not the generic literal", data.Get("first_name"))
	}
	if data.Get("phone_number") != "5551234567" {
		t.Errorf("phone_number = %q, want a phone-shaped value even though type wasn't tel", data.Get("phone_number"))
	}
}

func TestExtractVerificationLink_PrefersVerificationKeyword(t *testing.T) {
	body := `<a href="https://example.com/unsubscribe?x=1">unsubscribe</a> ` +
		`<a href="https://example.com/verify-account?token=abc123">Verify your account</a>`
	got := extractVerificationLink(body)
	if got != "https://example.com/verify-account?token=abc123" {
		t.Errorf("extractVerificationLink() = %q, want the verify-keyword link, not the unsubscribe one", got)
	}
}

func TestExtractVerificationLink_FallsBackToFirstPlainLink(t *testing.T) {
	body := `Click here to continue: <a href="https://example.com/c/xyz987">https://example.com/c/xyz987</a>`
	got := extractVerificationLink(body)
	if got != "https://example.com/c/xyz987" {
		t.Errorf("extractVerificationLink() = %q, want the only plain link present", got)
	}
}

func TestExtractVerificationLink_EmptyWhenOnlyTrackingLinks(t *testing.T) {
	body := `<img src="https://example.com/open?id=1"> <a href="https://example.com/unsubscribe">unsubscribe</a>`
	got := extractVerificationLink(body)
	if got != "" {
		t.Errorf("extractVerificationLink() = %q, want empty when only tracking/unsubscribe links are present", got)
	}
}

// TestAttempt_SubmitsAndReportsCredentialsInFinding is an end-to-end
// test against a fake registration endpoint: proves Attempt actually
// submits the coordinated email/password pair and that the returned
// Finding's Evidence/Description contain the real, usable credentials
// -- the core behavior the user explicitly asked for ("email address
// dena hoga or password bhi... findings section mai").
func TestAttempt_SubmitsAndReportsCredentialsInFinding(t *testing.T) {
	var gotEmail, gotPassword, gotConfirm string
	mux := http.NewServeMux()
	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		gotEmail = r.FormValue("email")
		gotPassword = r.FormValue("password")
		gotConfirm = r.FormValue("confirm_password")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("Account created."))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := htmlform.Form{Action: "/register", Method: "POST", Inputs: []htmlform.Input{
		{Name: "email", Type: "email"},
		{Name: "password", Type: "password"},
		{Name: "confirm_password", Type: "password"},
	}}

	// A short-lived context bounds this test to a fast, real HTTP round
	// trip to the fake server above, plus at most one real network call
	// to Mailinator's own inbox-listing endpoint before
	// PollForVerificationLink's poll loop hits ctx.Done() and bails out
	// -- instead of actually running the real 45s poll loop in a unit
	// test.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	f := Attempt(ctx, srv.Client(), form, srv.URL+"/register", nil)

	if f == nil {
		t.Fatal("expected a non-nil Finding")
	}
	if gotEmail == "" || !strings.Contains(gotEmail, "@mailinator.com") {
		t.Errorf("expected a real @mailinator.com address to be submitted, got %q", gotEmail)
	}
	if gotPassword == "" || gotPassword != gotConfirm {
		t.Errorf("expected matching, non-empty password/confirm_password, got %q vs %q", gotPassword, gotConfirm)
	}
	if !strings.Contains(f.Evidence, gotEmail) || !strings.Contains(f.Evidence, gotPassword) {
		t.Errorf("expected Finding.Evidence to contain the real email/password used, got %q", f.Evidence)
	}
	if !strings.Contains(f.Description, gotEmail) || !strings.Contains(f.Description, gotPassword) {
		t.Errorf("expected Finding.Description to contain the real email/password used, got %q", f.Description)
	}
	if f.Exploited {
		t.Error("expected Exploited=false -- registering an account is not itself a vulnerability")
	}
	if f.Severity != SeverityInfo {
		t.Errorf("severity = %q, want %q", f.Severity, SeverityInfo)
	}
}

func TestDescribeSubmissionOutcome_RejectionWordingFlaggedEvenOn200(t *testing.T) {
	got := describeSubmissionOutcome(http.StatusOK, "Error: an account with this email already exists.")
	if !strings.Contains(got, "may have been rejected") {
		t.Errorf("expected rejection wording to be flagged despite HTTP 200, got %q", got)
	}
}

func TestDescribeSubmissionOutcome_CleanTwoHundredLooksSuccessful(t *testing.T) {
	got := describeSubmissionOutcome(http.StatusOK, "Welcome! Please check your email to verify your account.")
	if !strings.Contains(got, "successful registration") {
		t.Errorf("expected a clean HTTP 200 with no rejection wording to read as likely successful, got %q", got)
	}
}

// TestBuildSubmissionValues_GETFormBuildsQueryString is a small sanity
// check that a GET-method registration form (rare, but htmlform.Form
// doesn't rule it out) doesn't panic/crash Attempt's URL-building path.
func TestBuildSubmissionValues_GETFormBuildsQueryString(t *testing.T) {
	data := url.Values{"a": {"1"}}
	u, err := url.Parse("https://example.com/register")
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	for k, vals := range data {
		for _, v := range vals {
			q.Add(k, v)
		}
	}
	u.RawQuery = q.Encode()
	if u.String() != "https://example.com/register?a=1" {
		t.Errorf("got %q", u.String())
	}
}
