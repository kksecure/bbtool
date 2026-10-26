package emailinject

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/htmlform"
	"bbtool/internal/modules/apischema"
)

// fakeConfirmer is a scripted oob.Confirmer for tests -- never talks to
// a real Burp instance. Mirrors ssrf/xxe/cmdinjection's identical test
// helper (see ssrf/blindoob_test.go) since every package consuming
// oob.Confirmer uses the same one.
type fakeConfirmer struct {
	confirmed bool
	detail    string
	err       error
	calls     int
}

func (f *fakeConfirmer) Confirm(ctx context.Context, send func(host string) error) (bool, string, error) {
	f.calls++
	if f.err != nil {
		return false, "", f.err
	}
	if err := send("fake-collab-host.oastify.com"); err != nil {
		return false, "", err
	}
	return f.confirmed, f.detail, nil
}

func contactForm() htmlform.Form {
	return htmlform.Form{Action: "/contact", Method: "POST", Inputs: []htmlform.Input{
		{Name: "name", Type: "text"},
		{Name: "email", Type: "email"},
		{Name: "message", Type: "text"},
	}}
}

func TestIsCandidateForm(t *testing.T) {
	cases := []struct {
		form htmlform.Form
		want bool
	}{
		{htmlform.Form{Action: "/contact"}, true},
		{htmlform.Form{Action: "/feedback"}, true},
		{htmlform.Form{Action: "/checkout"}, false},
		{htmlform.Form{Action: "/search"}, false},
	}
	for _, c := range cases {
		if got := IsCandidateForm(c.form); got != c.want {
			t.Errorf("IsCandidateForm(%+v) = %v, want %v", c.form, got, c.want)
		}
	}
}

func TestIsCandidateEndpoint(t *testing.T) {
	cases := []struct {
		path      string
		bodyNames []string
		want      bool
	}{
		{"/api/contact", []string{"name", "email", "message"}, true},
		{"/api/orders", []string{"items"}, false},
		{"/api/users", []string{"notifyEmail"}, true},
	}
	for _, c := range cases {
		if got := IsCandidateEndpoint(c.path, c.bodyNames); got != c.want {
			t.Errorf("IsCandidateEndpoint(%q, %v) = %v, want %v", c.path, c.bodyNames, got, c.want)
		}
	}
}

func TestTest_NilConfirmer_NoBehaviorChange(t *testing.T) {
	if f := Test(context.Background(), http.DefaultClient, "http://target/contact", contactForm(), nil, nil); f != nil {
		t.Errorf("expected nil confirmer to skip the check entirely, got %+v", f)
	}
}

func TestTest_NonCandidateForm_NeverAttempts(t *testing.T) {
	confirmer := &fakeConfirmer{confirmed: true, detail: "should never be reached"}
	form := htmlform.Form{Action: "/search", Inputs: []htmlform.Input{{Name: "q", Type: "text"}}}
	if f := Test(context.Background(), http.DefaultClient, "http://target/search", form, confirmer, nil); f != nil {
		t.Errorf("expected a non-candidate form to never be tested, got %+v", f)
	}
	if confirmer.calls != 0 {
		t.Errorf("expected the confirmer to never be called for a non-candidate form, got %d calls", confirmer.calls)
	}
}

func TestTest_RealInteraction_ReturnsConfirmedExploitedFinding(t *testing.T) {
	var receivedBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		receivedBody = r.Form.Encode()
		w.Write([]byte("<html><body>Thanks for contacting us!</body></html>"))
	}))
	defer srv.Close()

	confirmer := &fakeConfirmer{confirmed: true, detail: "real SMTP interaction from 203.0.113.7 at 2026-10-24T12:00:00Z"}
	f := Test(context.Background(), srv.Client(), srv.URL+"/contact", contactForm(), confirmer, nil)
	if f == nil {
		t.Fatal("expected a finding when the OOB provider reports a real interaction")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true -- a real observed OOB interaction is definitive proof")
	}
	if f.Severity != SeverityCritical {
		t.Errorf("severity = %q, want %q", f.Severity, SeverityCritical)
	}
	if confirmer.calls != 1 {
		t.Errorf("expected exactly one Confirm call (all fields in one submission), got %d", confirmer.calls)
	}
	if !strings.Contains(receivedBody, "Bcc%3A+bbtool-test%40fake-collab-host.oastify.com") {
		t.Errorf("expected the submitted body to carry the Bcc-injection payload, got %q", receivedBody)
	}
}

func TestTest_NoInteraction_SuppressesEntirely(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>Thanks for contacting us!</body></html>"))
	}))
	defer srv.Close()

	confirmer := &fakeConfirmer{confirmed: false}
	if f := Test(context.Background(), srv.Client(), srv.URL+"/contact", contactForm(), confirmer, nil); f != nil {
		t.Errorf("expected no finding when the OOB provider observed no interaction, got %+v", f)
	}
}

func TestTest_ConfirmerUnreachable_ReturnsNil(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>Thanks for contacting us!</body></html>"))
	}))
	defer srv.Close()

	confirmer := &fakeConfirmer{err: errors.New("burp mcp connection lost")}
	if f := Test(context.Background(), srv.Client(), srv.URL+"/contact", contactForm(), confirmer, nil); f != nil {
		t.Errorf("expected no finding when the OOB provider itself is unreachable, got %+v", f)
	}
}

// TestTest_NeverInjectsIntoPrefilledCredentialField locks in the
// project-wide credential-field protection: a pre-filled email field
// (the logged-in account's own identity) must keep its real captured
// value, never the injection payload.
func TestTest_NeverInjectsIntoPrefilledCredentialField(t *testing.T) {
	var receivedEmail string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		receivedEmail = r.FormValue("email")
		w.Write([]byte("<html><body>ok</body></html>"))
	}))
	defer srv.Close()

	form := htmlform.Form{Action: "/contact", Method: "POST", Inputs: []htmlform.Input{
		{Name: "name", Type: "text"},
		{Name: "email", Type: "email", Value: "real.user@example.com"},
		{Name: "message", Type: "text"},
	}}
	confirmer := &fakeConfirmer{confirmed: true, detail: "real SMTP interaction observed"}
	f := Test(context.Background(), srv.Client(), srv.URL+"/contact", form, confirmer, nil)
	if f == nil {
		t.Fatal("expected a finding (the other fields still carry the payload)")
	}
	if receivedEmail != "real.user@example.com" {
		t.Errorf("expected the pre-filled email field to keep its real value, got %q", receivedEmail)
	}
}

func TestTestAPIEndpoint_RealInteraction_ReturnsConfirmedExploitedFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	ep := apischema.Endpoint{
		Path:       "/api/contact",
		Method:     "POST",
		BodyFields: []string{"name", "email", "message"},
	}
	confirmer := &fakeConfirmer{confirmed: true, detail: "real SMTP interaction observed"}
	f := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, ep, confirmer, nil)
	if f == nil {
		t.Fatal("expected a finding when the OOB provider reports a real interaction")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
}

func TestTestAPIEndpoint_NonCandidateEndpoint_NeverAttempts(t *testing.T) {
	confirmer := &fakeConfirmer{confirmed: true}
	ep := apischema.Endpoint{Path: "/api/orders", Method: "POST", BodyFields: []string{"items"}}
	if f := TestAPIEndpoint(context.Background(), http.DefaultClient, "http://target", ep, confirmer, nil); f != nil {
		t.Errorf("expected a non-candidate endpoint to never be tested, got %+v", f)
	}
	if confirmer.calls != 0 {
		t.Errorf("expected the confirmer to never be called, got %d calls", confirmer.calls)
	}
}

func TestTestAPIEndpoint_GetMethodNeverAttempts(t *testing.T) {
	confirmer := &fakeConfirmer{confirmed: true}
	ep := apischema.Endpoint{Path: "/api/contact", Method: "GET", BodyFields: []string{"name", "email"}}
	if f := TestAPIEndpoint(context.Background(), http.DefaultClient, "http://target", ep, confirmer, nil); f != nil {
		t.Errorf("expected a GET endpoint to never be tested, got %+v", f)
	}
}
