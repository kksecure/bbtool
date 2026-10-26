package htmlform

import (
	"strconv"
	"testing"
)

func TestParse_FindsInputsAndDefaultsTypeToText(t *testing.T) {
	forms := Parse(`<form action="/submit" method="post">
		<input type="hidden" name="csrf" value="xyz">
		<input name="q">
		<input type="file" name="attachment">
	</form>`)
	if len(forms) != 1 {
		t.Fatalf("expected 1 form, got %d", len(forms))
	}
	f := forms[0]
	if f.Action != "/submit" || f.Method != "post" {
		t.Errorf("action/method = %q/%q, want /submit,post", f.Action, f.Method)
	}
	if !f.HasInputType("file") {
		t.Error("expected HasInputType(file) = true")
	}
	q := f.InputsOfType("text")
	if len(q) != 1 || q[0].Name != "q" {
		t.Errorf("expected a text input named q (default type when omitted), got %v", q)
	}
}

// TestParse_FindsTextareaFields locks in a real bug: <textarea> was
// completely invisible to Parse (only <input> was matched), so every
// form-based check in this project (CSRF-token presence, NoSQLi login
// bypass, business-logic tampering, race-condition candidate forms,
// SSTI) silently never tested a <textarea> field -- common for a
// contact/comment/message box.
func TestParse_FindsTextareaFields(t *testing.T) {
	forms := Parse(`<form action="/contact" method="post">
		<input type="text" name="name" value="Guest">
		<textarea name="message">Hello &amp; welcome</textarea>
		<input type="submit" value="Send">
	</form>`)
	if len(forms) != 1 {
		t.Fatalf("expected 1 form, got %d", len(forms))
	}
	var found bool
	for _, in := range forms[0].Inputs {
		if in.Name == "message" {
			found = true
			if in.Type != "textarea" {
				t.Errorf("expected type textarea, got %q", in.Type)
			}
			if in.Value != "Hello & welcome" {
				t.Errorf("expected decoded inner text %q, got %q", "Hello & welcome", in.Value)
			}
		}
	}
	if !found {
		t.Error("expected a Form.Inputs entry named \"message\" from the <textarea>")
	}
}

// TestParse_FindsSelectFieldsWithRealOptions locks in the closed
// <select>/<option> gap this package's own doc comment previously
// flagged as open -- needed for SyntheticValue to submit a value the
// backend's own enumerated option list will actually accept, instead
// of an arbitrary guess.
func TestParse_FindsSelectFieldsWithRealOptions(t *testing.T) {
	forms := Parse(`<form action="/order" method="post">
		<select name="country">
			<option value="us">United States</option>
			<option value="ca">Canada</option>
		</select>
		<select name="noopts"></select>
	</form>`)
	if len(forms) != 1 {
		t.Fatalf("expected 1 form, got %d", len(forms))
	}
	var country, noopts *Input
	for i := range forms[0].Inputs {
		switch forms[0].Inputs[i].Name {
		case "country":
			country = &forms[0].Inputs[i]
		case "noopts":
			noopts = &forms[0].Inputs[i]
		}
	}
	if country == nil {
		t.Fatal("expected a select input named country")
	}
	if country.Type != "select" {
		t.Errorf("expected Type=select, got %q", country.Type)
	}
	if len(country.Options) != 2 || country.Options[0] != "us" || country.Options[1] != "ca" {
		t.Errorf("expected Options=[us ca], got %v", country.Options)
	}
	if country.Value != "us" {
		t.Errorf("expected Value to default to the first real option %q, got %q", "us", country.Value)
	}
	if noopts == nil {
		t.Fatal("expected a select input named noopts even with zero options")
	}
	if noopts.Value != "" {
		t.Errorf("expected empty Value when a select has no options, got %q", noopts.Value)
	}
}

// TestParse_SelectOptionWithoutValueAttributeUsesInnerText covers
// HTML's own submission rule: an <option> with no value attribute
// submits its inner text instead.
func TestParse_SelectOptionWithoutValueAttributeUsesInnerText(t *testing.T) {
	forms := Parse(`<form><select name="size"><option>Small</option><option>Large</option></select></form>`)
	sel := forms[0].Inputs[0]
	if len(sel.Options) != 2 || sel.Options[0] != "Small" || sel.Options[1] != "Large" {
		t.Errorf("expected Options=[Small Large], got %v", sel.Options)
	}
}

// TestParse_CapturesMaxLengthMinMax covers the new validation-relevant
// attributes SyntheticValue depends on.
func TestParse_CapturesMaxLengthMinMax(t *testing.T) {
	forms := Parse(`<form>
		<input type="text" name="username" maxlength="12">
		<input type="number" name="qty" min="1" max="10">
	</form>`)
	var username, qty Input
	for _, in := range forms[0].Inputs {
		if in.Name == "username" {
			username = in
		}
		if in.Name == "qty" {
			qty = in
		}
	}
	if username.MaxLength != 12 {
		t.Errorf("expected MaxLength=12, got %d", username.MaxLength)
	}
	if qty.Min != "1" || qty.Max != "10" {
		t.Errorf("expected Min=1 Max=10, got Min=%q Max=%q", qty.Min, qty.Max)
	}
}

func TestSyntheticValue_KeepsRealNonEmptyValueUnchanged(t *testing.T) {
	in := Input{Type: "text", Value: "Guest"}
	if got := in.SyntheticValue(); got != "Guest" {
		t.Errorf("got %q, want the real existing value preserved", got)
	}
}

// TestSyntheticValue_NeverInventsValuesForStructuralTypes covers the
// types where synthesizing a value would be actively wrong -- most
// importantly hidden, which routinely carries a CSRF token or
// session-bound state that must survive unmodified.
func TestSyntheticValue_NeverInventsValuesForStructuralTypes(t *testing.T) {
	for _, typ := range []string{"hidden", "checkbox", "radio", "file", "submit", "button", "image", "reset"} {
		in := Input{Type: typ, Value: ""}
		if got := in.SyntheticValue(); got != "" {
			t.Errorf("type %q: expected SyntheticValue to stay empty (never invented), got %q", typ, got)
		}
	}
}

func TestSyntheticValue_TypeSpecificPlausibleValues(t *testing.T) {
	cases := []struct {
		typ  string
		want string
	}{
		{"email", "bbtool.test@example.com"},
		{"url", "https://example.com"},
		{"date", "2024-01-01"},
		{"color", "#000000"},
	}
	for _, tc := range cases {
		in := Input{Type: tc.typ}
		if got := in.SyntheticValue(); got != tc.want {
			t.Errorf("type %q: got %q, want %q", tc.typ, got, tc.want)
		}
	}
}

func TestSyntheticValue_RespectsMaxLength(t *testing.T) {
	in := Input{Type: "email", MaxLength: 5}
	if got := in.SyntheticValue(); len(got) != 5 {
		t.Errorf("expected a 5-char truncated value, got %q (len %d)", got, len(got))
	}
}

func TestSyntheticValue_NumberRespectsMinMax(t *testing.T) {
	in := Input{Type: "number", Min: "50", Max: "60"}
	got := in.SyntheticValue()
	n, err := strconv.Atoi(got)
	if err != nil || n < 50 || n > 60 {
		t.Errorf("expected a number between 50 and 60, got %q", got)
	}
}

func TestSyntheticValue_SelectUsesItsOwnFirstRealOption(t *testing.T) {
	forms := Parse(`<form><select name="plan"><option value="basic">Basic</option><option value="pro">Pro</option></select></form>`)
	if got := forms[0].Inputs[0].SyntheticValue(); got != "basic" {
		t.Errorf("expected the select's own first real option %q, got %q", "basic", got)
	}
}

// TestIsCredentialField locks in the fix for a real, live-confirmed
// risk (2026-09-28): a form-field-injection module must never target
// the CURRENTLY LOGGED-IN account's own username/email/password field
// with a test/attack payload -- doing so can silently change the
// scan's own login credentials mid-scan.
func TestIsCredentialField(t *testing.T) {
	cases := []struct {
		name string
		in   Input
		want bool
	}{
		{"empty password field", Input{Type: "password"}, true},
		{"pre-filled password field", Input{Type: "password", Value: "123456"}, true},
		{"pre-filled email field", Input{Type: "email", Value: "bharat@example.com"}, true},
		{"empty email field (contact form, no existing identity)", Input{Type: "email"}, false},
		{"pre-filled username-named text field", Input{Type: "text", Name: "username", Value: "bharat"}, true},
		{"empty username-named text field", Input{Type: "text", Name: "username"}, false},
		{"pre-filled text field with unrelated name", Input{Type: "text", Name: "city", Value: "Springfield"}, false},
		{"pre-filled full-name field (not a credential, just a name)", Input{Type: "text", Name: "full_name", Value: "John Doe"}, false},
		{"hidden CSRF token (unrelated)", Input{Type: "hidden", Name: "csrf_token", Value: "abc123"}, false},
		// Real-world field-naming conventions a bare \blogin\b/\buid\b
		// regex misses entirely (2026-09-28 re-audit, verified live by
		// direct execution before the fix): Go's \b treats "_" as an
		// ordinary word character (no boundary break there at all), and
		// has no way to see a bare lowercase-to-uppercase case change as
		// a boundary either.
		{"snake_case login field", Input{Type: "text", Name: "login_id", Value: "bharat"}, true},
		{"camelCase login field", Input{Type: "text", Name: "loginId", Value: "bharat"}, true},
		{"login as a word-prefix in a snake_case name", Input{Type: "text", Name: "my_login", Value: "bharat"}, true},
		{"camelCase uid field", Input{Type: "text", Name: "accountUid", Value: "bharat"}, true},
	}
	for _, tc := range cases {
		if got := tc.in.IsCredentialField(); got != tc.want {
			t.Errorf("%s: IsCredentialField() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestSyntheticValue_SemanticNameFallback locks in the fix for a real,
// project-wide gap: every field NOT covered by an explicit HTML5 type
// (the overwhelming majority of real-world "edit profile"/"register"/
// "checkout" form fields, which are almost always declared bare
// type="text" or omit type entirely) used to fall through to the single
// literal string "test" regardless of what the field's own name/id/
// placeholder said it actually was -- a real server-side format check
// (storedxss.go's own urlLikeBystanderName/bystanderValue found and
// patched exactly this, but only for URL-shaped names and only inside
// that one package) commonly rejects "test" for a first-name/phone/zip/
// etc. field, failing the whole submission before whatever field is
// actually under test is ever reached. Covers real-world separator
// variance (snake_case, kebab-case, camelCase) and the id/placeholder
// fallback path, not just a literal space-separated name match.
func TestSyntheticValue_SemanticNameFallback(t *testing.T) {
	cases := []struct {
		name string
		in   Input
		want string
	}{
		{"snake_case name", Input{Type: "text", Name: "first_name"}, "John"},
		{"camelCase name", Input{Type: "text", Name: "lastName"}, "Doe"},
		{"kebab-case name", Input{Type: "text", Name: "phone-number"}, "5551234567"},
		{"semantic hint only in id, not name", Input{Type: "text", Name: "field_7", ID: "company_name"}, "Acme Corp"},
		{"semantic hint only in placeholder", Input{Type: "text", Name: "f2", Placeholder: "Enter your city"}, "Springfield"},
		{"textarea message field", Input{Type: "textarea", Name: "comment"}, "This is a test message submitted by an authorized security assessment (bbtool)."},
		{"unrecognized name falls back to plain test", Input{Type: "text", Name: "widget_color_code"}, "test"},
	}
	for _, tc := range cases {
		if got := tc.in.SyntheticValue(); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestSyntheticValue_ExplicitTypeStillWinsOverName proves the semantic
// name matching is reached ONLY from the default (unrecognized/text)
// branch, never overriding an explicit HTML5 type's own existing,
// already-tested behavior -- a field literally named "email" but typed
// tel, say, must still get a phone-shaped value, not the email one.
func TestSyntheticValue_ExplicitTypeStillWinsOverName(t *testing.T) {
	in := Input{Type: "tel", Name: "email"}
	if got := in.SyntheticValue(); got != "5551234567" {
		t.Errorf("expected the explicit tel type to win over the semantic name match, got %q", got)
	}
}

func TestResolveAction_DefaultsToPageURLWhenEmpty(t *testing.T) {
	f := Form{Action: ""}
	got, err := f.ResolveAction("https://example.com/login")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://example.com/login" {
		t.Errorf("got %q, want the page URL itself", got)
	}
}

func TestResolveAction_ResolvesRelativePath(t *testing.T) {
	f := Form{Action: "/do-login"}
	got, err := f.ResolveAction("https://example.com/account/login")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://example.com/do-login" {
		t.Errorf("got %q, want https://example.com/do-login", got)
	}
}

// TestSubmitFieldValue_ReturnsFirstSubmitInput locks in a real, live gap
// (2026-09-28, a real DVWA target): DVWA's own SQL-injection page gates
// query execution entirely behind `isset($_GET['Submit'])` -- an
// extremely common real-world PHP pattern, not DVWA-specific -- so a
// caller that resubmits a parsed Form without this value reaches the
// action URL but the handler never actually runs.
func TestSubmitFieldValue_ReturnsFirstSubmitInput(t *testing.T) {
	f := Form{Inputs: []Input{
		{Name: "id", Type: "text", Value: ""},
		{Name: "Submit", Type: "submit", Value: "Submit"},
	}}
	name, value, ok := f.SubmitFieldValue()
	if !ok || name != "Submit" || value != "Submit" {
		t.Errorf("got (%q, %q, %v), want (\"Submit\", \"Submit\", true)", name, value, ok)
	}
}

// TestSubmitFieldValue_NoneWhenNoSubmitInput covers the common case of a
// form with no submit button at all (e.g. a JS-only submission) -- must
// report false, not a zero-value name/value pair mistaken for a real
// (empty-named) field.
func TestSubmitFieldValue_NoneWhenNoSubmitInput(t *testing.T) {
	f := Form{Inputs: []Input{{Name: "id", Type: "text"}}}
	if _, _, ok := f.SubmitFieldValue(); ok {
		t.Error("expected ok=false when the form has no submit input")
	}
}

// TestSubmitFieldValue_IgnoresUnnamedSubmitButton covers a submit input
// with no name attribute at all -- HTML never includes an unnamed
// control's value in a real submission, so this must not be returned as
// if it were a usable name=value pair.
func TestSubmitFieldValue_IgnoresUnnamedSubmitButton(t *testing.T) {
	f := Form{Inputs: []Input{
		{Name: "", Type: "submit", Value: "Go"},
		{Name: "Login", Type: "submit", Value: "Login"},
	}}
	name, _, ok := f.SubmitFieldValue()
	if !ok || name != "Login" {
		t.Errorf("got (%q, %v), want (\"Login\", true) -- should skip the unnamed submit control", name, ok)
	}
}

// TestParse_HandlesUnquotedAttributes locks in a real, live bug: PortSwigger
// Academy's own reflected-XSS lab renders its search form with every
// attribute unquoted --
//
//	<form action=/ method=GET>
//	    <input type=text placeholder='Search the blog...' name=search>
//
// -- and the old attrRe only matched name="value"/name='value', so
// name=search parsed as a nameless field and Parse's own "if name == ”
// { continue }" guard silently dropped it. reflectedxss (and every other
// form-based check) never got a field to submit a payload into at all.
func TestParse_HandlesUnquotedAttributes(t *testing.T) {
	forms := Parse(`<section class=search>
		<form action=/ method=GET>
			<input type=text placeholder='Search the blog...' name=search>
			<button type=submit class=button>Search</button>
		</form>
	</section>`)
	if len(forms) != 1 {
		t.Fatalf("expected 1 form, got %d", len(forms))
	}
	f := forms[0]
	if f.Action != "/" || f.Method != "GET" {
		t.Errorf("action/method = %q/%q, want /,GET", f.Action, f.Method)
	}
	q := f.InputsOfType("text")
	if len(q) != 1 || q[0].Name != "search" {
		t.Errorf("expected a text input named search, got %v", q)
	}
}

// TestParse_SelfClosingInputUnquotedName guards the trailing-"/" trim:
// a self-closing <input .../> with an unquoted last attribute must not
// have that "/" swallowed into the attribute's value.
func TestParse_SelfClosingInputUnquotedName(t *testing.T) {
	forms := Parse(`<form action=/submit method=post>
		<input type=text name=q/>
	</form>`)
	q := forms[0].InputsOfType("text")
	if len(q) != 1 || q[0].Name != "q" {
		t.Errorf("expected a text input named exactly q (no trailing slash), got %v", q)
	}
}

// TestParse_UnquotedActionPathPreservesSlash guards against the
// self-closing-slash trim over-firing on an unquoted attribute that
// legitimately isn't the tag's last attribute -- action=/ here is
// followed by method=post, so its own trailing "/" must survive.
func TestParse_UnquotedActionPathPreservesSlash(t *testing.T) {
	forms := Parse(`<form action=/ method=post>
		<input type=text name=q>
	</form>`)
	if forms[0].Action != "/" {
		t.Errorf("action = %q, want /", forms[0].Action)
	}
}
