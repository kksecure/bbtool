package autoregister

import (
	"regexp"
	"strings"

	"bbtool/internal/htmlform"
)

// registerWordRe matches wording that plausibly labels a page/form
// action as a registration/signup flow.
var registerWordRe = regexp.MustCompile(`(?i)regist|sign[\s_-]?up|create[\s_-]?account|join[\s_-]?now|new[\s_-]?account|get[\s_-]?started`)

// excludeWordRe matches wording that means this is some OTHER
// password-collecting flow, never a fresh registration -- a plain login
// form, or an authenticated change-password/reset/edit-profile flow
// (which routinely has 2+ password fields too -- "new password" +
// "confirm new password" -- the exact same shape a real register form
// has, so wording is what tells them apart when the field-count signal
// alone can't).
var excludeWordRe = regexp.MustCompile(`(?i)reset|forgot|change[\s_-]?password|edit[\s_-]?profile|account[\s_-]?settings|update[\s_-]?password|\blogin\b|\bsign[\s_-]?in\b`)

// pwdWord matches "password" or its extremely common real-world
// abbreviation "pwd" (e.g. "confirm_pwd", "retype_pwd") -- real markup
// uses both interchangeably, and matching only the spelled-out word
// would silently miss a common slice of real forms. Deliberately
// excludes the shorter "pass" on its own: too generic a fragment
// (passenger, passport, bypass, compass) to safely match without a
// false hit.
const pwdWord = `(?:password|pwd)`

// confirmPasswordFieldRe matches a field name/id/placeholder that reads
// as a "repeat your password" confirmation field -- a strong
// registration signal on its own even when the page/action wording
// gives no hint (a bare "/account" or "/users" REST-shaped action, say).
var confirmPasswordFieldRe = regexp.MustCompile(`(?i)confirm.?` + pwdWord + `|` + pwdWord + `.?confirm|repeat.?` + pwdWord + `|retype.?` + pwdWord + `|verify.?` + pwdWord + `|` + pwdWord + `2|re-?enter.?` + pwdWord)

// currentPasswordFieldRe matches a field that only ever belongs to a
// change-password/edit-profile/reset flow -- a fresh account
// registration has no "current" password to ask for at all, so this is
// an unambiguous exclusion regardless of any other signal (unlike
// excludeWordRe, which depends on the action/page URL actually
// containing recognizable wording; a field name is real, structural
// evidence that can't be missing the way wording sometimes is).
var currentPasswordFieldRe = regexp.MustCompile(`(?i)current.?` + pwdWord + `|old.?` + pwdWord)

// IsRegistrationForm reports whether form (found at pageURL) looks like
// a real account-registration/signup form worth actively completing --
// deliberately conservative: a false negative here just means one
// register form doesn't get auto-completed (the same page still gets
// every other check this project runs), while a false positive would
// mean autoregister.Attempt submits real, disposable-identity data
// through a form that isn't actually a registration flow at all (most
// dangerously, a login form -- which would just fail harmlessly, since
// a login form's own action doesn't create anything -- or a genuine
// password-reset/change-password flow, which is why
// currentPasswordFieldRe/excludeWordRe both exist as hard exclusions
// checked FIRST, before any positive signal is even considered).
func IsRegistrationForm(form htmlform.Form, pageURL string) bool {
	passwordFields := form.InputsOfType("password")
	if len(passwordFields) == 0 {
		return false
	}
	for _, in := range form.Inputs {
		if currentPasswordFieldRe.MatchString(fieldHaystack(in)) {
			return false
		}
	}
	wording := strings.ToLower(form.Action + " " + pageURL)
	if excludeWordRe.MatchString(wording) {
		return false
	}

	// Two (or more) password fields on the same form -- almost always
	// "password" + "confirm password" -- is a shape a plain login form
	// essentially never has, so this alone is trusted even with no
	// wording signal at all (a bare REST-shaped action like "/users" or
	// "/api/account", say).
	if len(passwordFields) >= 2 {
		return true
	}
	if registerWordRe.MatchString(wording) {
		return true
	}
	for _, in := range form.Inputs {
		if confirmPasswordFieldRe.MatchString(fieldHaystack(in)) {
			return true
		}
	}
	return false
}

// fieldHaystack combines an input's name/id/placeholder into one
// lowercased string to match a field-semantic regex against -- the same
// "whichever attribute actually carries the hint" reasoning
// htmlform.Input.ID/Placeholder's own doc comment already covers for
// SyntheticValue's semantic matching, applied here to the
// registration-specific field patterns above instead.
func fieldHaystack(in htmlform.Input) string {
	return strings.ToLower(in.Name + " " + in.ID + " " + in.Placeholder)
}
