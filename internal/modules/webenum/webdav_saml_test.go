package webenum

import "testing"

func TestIsWebDAVMultistatus(t *testing.T) {
	davBody := `<?xml version="1.0"?><D:multistatus xmlns:D="DAV:"><D:response>...</D:response></D:multistatus>`
	cases := []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"real 207 multistatus", 207, davBody, true},
		{"207 but unrelated body", 207, `{"ok":true}`, false},
		{"200 with the word multistatus in prose", 200, "see the multistatus spec", false},
		{"405 method not allowed (no WebDAV)", 405, "", false},
	}
	for _, c := range cases {
		if got := isWebDAVMultistatus(c.status, c.body); got != c.want {
			t.Errorf("%s: isWebDAVMultistatus=%v want %v", c.name, got, c.want)
		}
	}
}

func TestSAMLRegexes(t *testing.T) {
	// SSO handoff carriers that must match.
	for _, s := range []string{
		`<input type="hidden" name="SAMLRequest" value="PHNhbWxw...">`,
		`https://idp.example.com/sso?SAMLResponse=PHNhbWxw`,
	} {
		if !samlRequestRe.MatchString(s) {
			t.Errorf("samlRequestRe should match %q", s)
		}
	}
	// Ordinary content that must NOT match.
	for _, s := range []string{
		`<p>We support SAML single sign-on.</p>`,
		`var samlRequestHandler = ...`,
	} {
		if samlRequestRe.MatchString(s) {
			t.Errorf("samlRequestRe should NOT match %q", s)
		}
	}
	// Metadata confirmation: a real EntityDescriptor vs a keyword page.
	if !samlEntityDescriptorRe.MatchString(`<md:EntityDescriptor entityID="https://sp.example.com">`) {
		t.Error("samlEntityDescriptorRe should match a real EntityDescriptor")
	}
	if samlEntityDescriptorRe.MatchString(`<html><body>SAML metadata is not here</body></html>`) {
		t.Error("samlEntityDescriptorRe should NOT match prose mentioning metadata")
	}
}
