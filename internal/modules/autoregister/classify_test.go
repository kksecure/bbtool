package autoregister

import (
	"testing"

	"bbtool/internal/htmlform"
)

func TestIsRegistrationForm_TwoPasswordFieldsIsRegister(t *testing.T) {
	form := htmlform.Form{Action: "/users", Method: "POST", Inputs: []htmlform.Input{
		{Name: "email", Type: "email"},
		{Name: "password", Type: "password"},
		{Name: "confirm_password", Type: "password"},
	}}
	if !IsRegistrationForm(form, "https://example.com/account") {
		t.Error("expected a form with 2 password fields to be classified as registration")
	}
}

func TestIsRegistrationForm_RegisterWordingWithConfirmFieldNameIsRegister(t *testing.T) {
	form := htmlform.Form{Action: "/register", Method: "POST", Inputs: []htmlform.Input{
		{Name: "username", Type: "text"},
		{Name: "pass", Type: "password"},
	}}
	if !IsRegistrationForm(form, "https://example.com/register") {
		t.Error("expected /register action wording alone to classify as registration")
	}
}

func TestIsRegistrationForm_ConfirmPasswordFieldNameAloneIsRegister(t *testing.T) {
	form := htmlform.Form{Action: "/api/account", Method: "POST", Inputs: []htmlform.Input{
		{Name: "email", Type: "email"},
		{Name: "pwd", Type: "password"},
		{Name: "retype_pwd", Type: "text"}, // some markup declares the confirm field type=text, not password
	}}
	if !IsRegistrationForm(form, "https://example.com/join") {
		t.Error("expected a retype-password-named field to classify as registration even with a bare REST action")
	}
}

// TestIsRegistrationForm_PlainLoginIsNotRegister locks in the most
// important negative case: a plain login form (1 password field, no
// register wording, no confirm field) must NEVER be misclassified --
// this is by far the most common password-collecting form shape on the
// web, and misfiring here would mean creating junk accounts on every
// login page a scan crawls.
func TestIsRegistrationForm_PlainLoginIsNotRegister(t *testing.T) {
	form := htmlform.Form{Action: "/login", Method: "POST", Inputs: []htmlform.Input{
		{Name: "email", Type: "email"},
		{Name: "password", Type: "password"},
	}}
	if IsRegistrationForm(form, "https://example.com/login") {
		t.Error("expected a plain login form to NOT be classified as registration")
	}
}

// TestIsRegistrationForm_ChangePasswordFlowIsNotRegister locks in the
// second most important negative case: an authenticated change-password
// form routinely has 2+ password fields (new + confirm) -- the exact
// same field-count shape as a real register form -- so wording/the
// current-password field are what must tell them apart.
func TestIsRegistrationForm_ChangePasswordFlowIsNotRegister(t *testing.T) {
	form := htmlform.Form{Action: "/account/change-password", Method: "POST", Inputs: []htmlform.Input{
		{Name: "current_password", Type: "password"},
		{Name: "new_password", Type: "password"},
		{Name: "confirm_new_password", Type: "password"},
	}}
	if IsRegistrationForm(form, "https://example.com/account/settings") {
		t.Error("expected a change-password form (has a current_password field) to NOT be classified as registration")
	}
}

// TestIsRegistrationForm_PasswordResetWithTwoFieldsIsNotRegister covers
// the case with NO current-password field (a "reset via emailed link"
// flow only ever asks for the new password twice, never the old one) --
// action/page wording is the only signal left to tell it apart from a
// real registration form with the identical 2-password-field shape.
func TestIsRegistrationForm_PasswordResetWithTwoFieldsIsNotRegister(t *testing.T) {
	form := htmlform.Form{Action: "/reset-password", Method: "POST", Inputs: []htmlform.Input{
		{Name: "new_password", Type: "password"},
		{Name: "confirm_password", Type: "password"},
	}}
	if IsRegistrationForm(form, "https://example.com/reset-password?token=abc123") {
		t.Error("expected a password-reset form to NOT be classified as registration")
	}
}

func TestIsRegistrationForm_NoPasswordFieldIsNotRegister(t *testing.T) {
	form := htmlform.Form{Action: "/contact", Method: "POST", Inputs: []htmlform.Input{
		{Name: "email", Type: "email"},
		{Name: "message", Type: "textarea"},
	}}
	if IsRegistrationForm(form, "https://example.com/contact") {
		t.Error("expected a passwordless contact form to NOT be classified as registration")
	}
}
