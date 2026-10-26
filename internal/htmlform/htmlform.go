// Package htmlform does minimal, regex-based HTML <form> extraction --
// enough to find and resubmit a login form or a file-upload form
// without pulling in a full HTML parser. It's deliberately simple: only
// forms and their direct <input> children are modeled, nothing nested
// or JS-rendered.
package htmlform

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Input is one <input> (or <textarea>/<select>, both normalized into
// this same shape) element inside a form.
type Input struct {
	Name  string
	Type  string // lowercased; "text" if the attribute was omitted; "select" for a <select>
	Value string

	// ID/Placeholder mirror the input's own id/placeholder attributes --
	// used alongside Name by SyntheticValue's semantic field-name
	// matching (below) for the (very common) real-world markup where the
	// element's OWN "name" attribute is a generic/framework-generated
	// token (name="field_7", name="ctl00$txt1") but its id or
	// placeholder still carries the human-readable semantic hint
	// ("id=firstName", placeholder="Enter your phone number").
	ID          string
	Placeholder string

	// MaxLength/Min/Max mirror the input's own maxlength/min/max
	// attributes (0/"" when absent or unparseable) -- used by
	// SyntheticValue to keep a synthesized value within the same bounds
	// the real form itself would enforce client-side.
	MaxLength int
	Min       string
	Max       string

	// Options holds every real <option value="..."> (or, if an option
	// has no value attribute, its inner text, per HTML's own submission
	// rule) for a "select" Input -- so a caller filling in a plausible
	// value can pick one of the form's OWN real choices instead of an
	// arbitrary guess a backend validating against the enumerated list
	// would reject outright.
	Options []string
}

// credentialFieldNameRe matches a field name/id/placeholder that
// identifies the ACCOUNT ITSELF -- a username/login/screen-name field
// -- as opposed to any other free-text field that merely happens to
// contain a person's name. Deliberately narrower than
// semanticFieldNamePatterns' own "full name"/"first name" entries:
// filling in a plausible "John Doe" for a genuinely unrelated "your
// name" field on a contact form is safe, but overwriting the logged-in
// account's own username is not -- these are different fields with
// different risk profiles even though both are "name"-shaped.
//
// Matched against camelBoundaryNormalize's output, not the raw
// name/id/placeholder directly -- \blogin\b/\buid\b's own \b anchors
// do NOT break on "_" (Go's RE2 treats underscore as an ordinary word
// character, same as a letter) and have no way to see a bare
// lowercase-to-uppercase case change as a boundary either. Found live
// (2026-09-28 re-audit): "login_id", "my_login", and "accountUid" --
// all realistic real-world field names -- silently matched NEITHER
// this pattern before the fix, verified by direct execution, not
// assumed.
var credentialFieldNameRe = regexp.MustCompile(`(?i)user[\s_-]*name|\blogin\b|\buid\b|screen[\s_-]*name|account[\s_-]*name`)

// camelBoundaryRe finds a lowercase-letter-then-uppercase-letter
// transition ("loginId" -> the "n"/"I" pair) -- camelFieldNameNormalize
// inserts a space there so a \b-anchored word regex sees "login" and
// "Id" as two separate tokens, the same way it already would for
// "login_id" or "login-id" once underscores/hyphens are ALSO replaced
// with spaces.
var camelBoundaryRe = regexp.MustCompile(`([a-z])([A-Z])`)

// normalizeFieldNameForBoundaryMatch rewrites s so every snake_case
// underscore, kebab-case hyphen, AND camelCase case-transition becomes
// a real space character -- the one normalization that makes a plain
// \bword\b regex correctly recognize "login"/"uid" as their own whole
// token regardless of which of the three common joining conventions a
// real field's name happens to use, none of which Go's RE2 \b anchor
// can see through on its own (no underscore-is-a-boundary support, and
// no case-change lookaround at all). Scoped to IsCredentialField's own
// haystack construction only, not semanticFieldValue's (that one's own
// patterns already use `[\s_-]*` BETWEEN two word roots, which already
// handles all three joining conventions without needing this).
func normalizeFieldNameForBoundaryMatch(s string) string {
	s = camelBoundaryRe.ReplaceAllString(s, "$1 $2")
	return strings.Map(func(r rune) rune {
		if r == '_' || r == '-' {
			return ' '
		}
		return r
	}, s)
}

// IsCredentialField reports whether in is one of the fields that
// together identify a real user ACCOUNT -- password, or a pre-filled
// username/email -- as opposed to any other ordinary field a form might
// have. Every module that picks ONE field at a time to submit a test/
// attack payload into (storedxss, reflectedxss, blindsqli,
// cmdinjection, ssti, uploadtest's own field-XSS check, ...) should
// skip a field this reports true for as a candidate TARGET: on a page
// reached during an AUTHENTICATED crawl, a field shaped like this is
// overwhelmingly likely to be the CURRENTLY LOGGED-IN account's own
// edit-profile/change-password/account-settings field -- overwriting it
// with a test payload risks silently changing the scan's own login
// credentials mid-scan (breaking every subsequent authenticated request
// for the rest of that host) or, on a real target, changing a real
// account's real email/password outside anything the scan was actually
// testing for. Found live (2026-09-28): a real "Update Account" form
// (email/username/password fields alongside an unrelated file-upload
// widget) had its password field's own pre-filled value submitted back
// unchanged only by coincidence (nothing yet explicitly protected it);
// a payload-injection module targeting the SAME shape of field would
// not have been so lucky.
//
// A password field is ALWAYS reported true, regardless of whether it
// currently holds a value -- unlike a text-shaped identity field, an
// EMPTY password input on an edit-account form is routinely a "new
// password" field, and setting a test/attack string into it would
// still mean the account's real password just got changed to that
// string. A username/email-shaped field is only reported true when it
// already carries a real, non-empty value: that's the concrete signal
// it represents an EXISTING identity being redisplayed by the server,
// as opposed to a genuinely blank, unrelated field (a newsletter
// signup, a contact form) that has no existing identity to damage and
// remains perfectly safe to test as before.
func (in Input) IsCredentialField() bool {
	if in.Type == "password" {
		return true
	}
	if in.Value == "" {
		return false
	}
	if in.Type == "email" {
		return true
	}
	haystack := strings.ToLower(normalizeFieldNameForBoundaryMatch(in.Name + " " + in.ID + " " + in.Placeholder))
	if strings.Contains(haystack, "email") {
		return true
	}
	return credentialFieldNameRe.MatchString(haystack)
}

// SyntheticValue returns a plausible value for this input based on its
// HTML5 type/attributes -- meant for filling in every OTHER field in a
// form with something realistic while one specific field gets a test
// payload, so basic server-side format validation (a required email
// field, a numeric field with a min/max range, a <select> only
// accepting its own enumerated options) doesn't reject the whole
// submission before the payload's own injection point is ever reached.
//
// Returns in.Value unchanged whenever it's already non-empty -- a real
// default the server itself provided (this also covers "select", whose
// Value is always populated by Parse from the field's own first real
// option) -- and never invents a value for a type where doing so would
// be actively wrong: hidden fields routinely carry a CSRF token or
// session-bound state that must survive unmodified, and
// checkbox/radio/file/submit/button/image/reset don't take free-text
// input at all.
//
// Deliberately does NOT attempt to satisfy an arbitrary "pattern"
// attribute -- generating a string that matches an arbitrary regex is
// a different, much harder problem than picking a type-plausible
// value, and a half-satisfied attempt would be worse than an honest
// type-based guess.
func (in Input) SyntheticValue() string {
	if in.Value != "" {
		return in.Value
	}
	switch in.Type {
	case "hidden", "checkbox", "radio", "file", "submit", "button", "image", "reset":
		return in.Value
	case "email":
		return truncateValue("bbtool.test@example.com", in.MaxLength)
	case "tel":
		return truncateValue("5551234567", in.MaxLength)
	case "url":
		return truncateValue("https://example.com", in.MaxLength)
	case "number", "range":
		return plausibleNumber(in.Min, in.Max)
	case "date":
		return "2024-01-01"
	case "datetime-local":
		return "2024-01-01T00:00"
	case "month":
		return "2024-01"
	case "week":
		return "2024-W01"
	case "time":
		return "12:00"
	case "color":
		return "#000000"
	case "password":
		return truncateValue("Bbtool-Test-1!", in.MaxLength)
	default: // text, search, textarea, tel-less free text, and any unrecognized type
		if v := semanticFieldValue(in.Name, in.ID, in.Placeholder); v != "" {
			return truncateValue(v, in.MaxLength)
		}
		return truncateValue("test", in.MaxLength)
	}
}

// semanticFieldNamePatterns maps a field-name/id/placeholder REGEX to a
// realistic value for it -- reached only from SyntheticValue's default
// case (text/search/textarea/unrecognized types), so every HTML5-typed
// field above (email/tel/url/number/date/password/...) keeps its exact
// existing behavior unchanged. HTML5 input TYPES only cover a small,
// fixed set of semantics; real-world forms overwhelmingly declare
// everything else as a bare type="text" (or omit type entirely) and
// rely on the field's NAME/id/placeholder and/or a client-side-only
// "pattern" attribute (which SyntheticValue's own doc comment already
// says it deliberately never tries to satisfy) to say what actually
// belongs there. Before this, every one of those fields fell through to
// the single literal string "test" -- which a real server-side format
// check (a "first name can't contain digits" rule, a website field
// requiring an http(s) prefix, a phone-number-shaped validator) commonly
// rejects outright, failing the WHOLE submission before whatever field
// is actually under test is ever reached. storedxss.go's own
// urlLikeBystanderName/bystanderValue is exactly this problem, found and
// fixed once already but only for URL-shaped names and only inside that
// one package (see its own doc comment) -- every other one of the 18
// packages calling SyntheticValue() had the identical gap, unfixed.
// Centralizing here, instead of every package re-discovering and
// re-patching its own narrow slice of it, is the whole point.
//
// Ordered: more specific patterns are listed before broader ones they'd
// otherwise be shadowed by (e.g. "first ?name" before a bare "name"
// catch-all), and matching stops at the first hit -- see
// semanticFieldValue below.
var semanticFieldNamePatterns = []struct {
	re    *regexp.Regexp
	value string
}{
	// A bare "id" or "*_id"-shaped field name (id, user_id, account_id,
	// product_id, record_id, ...) represents a database row's own
	// numeric identifier -- a common, general real-world convention, not
	// specific to any one target. Found live (2026-09-30, a real DVWA
	// target): this project's own blindsqli package needs a REALISTIC
	// synthetic value for a bare "id" field with no pre-filled value at
	// all (a "change your ID" settings-style form, not the identifier's
	// own display page), so its boolean-blind TRUE/FALSE differential
	// technique has a real, likely-matching row to diff against -- the
	// previous fallback ("test", the generic default every unmatched
	// field name got) matches zero real rows in any real numeric-PK
	// table, silently breaking that technique's own core assumption
	// (see blindsqli's own contexts' wrap functions: `original + "'
	// AND (...)"` only produces a useful TRUE/FALSE split when
	// `original` alone already matches some real row). Ordered before
	// the "uid" pattern right below so a bare "id" is never mistaken for
	// that pattern's own, deliberately different, STRING-shaped
	// username-style "uid" meaning.
	{regexp.MustCompile(`(?i)\bid\b|_id\b`), "1"},
	{regexp.MustCompile(`(?i)user[\s_-]*name|\blogin\b|\buid\b`), "bbtooluser123"},
	{regexp.MustCompile(`(?i)nick[\s_-]*name`), "bbtooluser"},
	{regexp.MustCompile(`(?i)first[\s_-]*name|\bfname\b|given[\s_-]*name`), "John"},
	{regexp.MustCompile(`(?i)last[\s_-]*name|\blname\b|surname|family[\s_-]*name`), "Doe"},
	{regexp.MustCompile(`(?i)middle[\s_-]*name|\bmname\b`), "A"},
	{regexp.MustCompile(`(?i)full[\s_-]*name|display[\s_-]*name|your[\s_-]*name|^name$|\bcontact[\s_-]*person\b`), "John Doe"},
	{regexp.MustCompile(`(?i)company|organi[sz]ation|business[\s_-]*name|employer`), "Acme Corp"},
	{regexp.MustCompile(`(?i)job[\s_-]*title|position|designation|occupation`), "QA Engineer"},
	{regexp.MustCompile(`(?i)address[\s_-]*(line)?[\s_-]*1\b|street[\s_-]*address|\baddr1\b|^street$`), "123 Main St"},
	{regexp.MustCompile(`(?i)address[\s_-]*(line)?[\s_-]*2\b|\baddr2\b|\bapt\b|\bsuite\b|\bunit\b`), "Apt 4B"},
	{regexp.MustCompile(`(?i)\bcity\b|\btown\b`), "Springfield"},
	{regexp.MustCompile(`(?i)\bstate\b|\bprovince\b|region`), "CA"},
	{regexp.MustCompile(`(?i)zip|postal|post[\s_-]*code`), "94105"},
	{regexp.MustCompile(`(?i)\bcountry\b`), "United States"},
	{regexp.MustCompile(`(?i)fax`), "5551234568"},
	{regexp.MustCompile(`(?i)phone|mobile|cell|contact[\s_-]*number|telephone`), "5551234567"},
	{regexp.MustCompile(`(?i)website|home[\s_-]*page|\burl\b|\blink\b`), "https://example.com"},
	{regexp.MustCompile(`(?i)birth|\bdob\b`), "1990-01-01"},
	{regexp.MustCompile(`(?i)\bage\b`), "30"},
	{regexp.MustCompile(`(?i)gender|\bsex\b`), "Other"},
	{regexp.MustCompile(`(?i)social[\s_-]*security|\bssn\b`), "000-00-0000"},
	{regexp.MustCompile(`(?i)\bbio\b|about[\s_-]*me|\bsummary\b`), "Test bio for authorized security testing."},
	{regexp.MustCompile(`(?i)\bmessage\b|\bcomment\b|feedback|inquiry|\bquery\b`), "This is a test message submitted by an authorized security assessment (bbtool)."},
	{regexp.MustCompile(`(?i)\bsubject\b|\btopic\b`), "Test inquiry"},
	{regexp.MustCompile(`(?i)coupon|promo[\s_-]*code|discount[\s_-]*code`), "TESTCODE"},
	{regexp.MustCompile(`(?i)referral|referrer[\s_-]*code`), "TESTREF"},
	{regexp.MustCompile(`(?i)search|keyword`), "test search query"},
	{regexp.MustCompile(`(?i)quantity|\bqty\b`), "1"},
}

// semanticFieldValue returns the first semanticFieldNamePatterns match
// against name/id/placeholder combined (whichever attribute actually
// carries the semantic hint -- see Input.ID/Placeholder's own doc
// comment), or "" when nothing matches (SyntheticValue's caller falls
// back to the plain "test" literal in that case, unchanged from before
// this existed).
func semanticFieldValue(name, id, placeholder string) string {
	haystack := name + " " + id + " " + placeholder
	if strings.TrimSpace(haystack) == "" {
		return ""
	}
	for _, p := range semanticFieldNamePatterns {
		if p.re.MatchString(haystack) {
			return p.value
		}
	}
	return ""
}

func truncateValue(s string, maxLen int) string {
	if maxLen > 0 && len(s) > maxLen {
		return s[:maxLen]
	}
	return s
}

// plausibleNumber picks a value respecting min/max when they parse as
// real integers, falling back to "1" when neither does -- honors
// min-only or max-only bounds too, rather than requiring both.
func plausibleNumber(min, max string) string {
	minN, minOK, maxN, maxOK := 0, false, 0, false
	if n, err := strconv.Atoi(min); err == nil {
		minN, minOK = n, true
	}
	if n, err := strconv.Atoi(max); err == nil {
		maxN, maxOK = n, true
	}
	switch {
	case minOK && maxOK:
		mid := minN + (maxN-minN)/2
		return strconv.Itoa(mid)
	case minOK:
		return strconv.Itoa(minN + 1)
	case maxOK:
		return strconv.Itoa(maxN - 1)
	default:
		return "1"
	}
}

func parsePositiveInt(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// Form is one parsed <form>...</form> block.
type Form struct {
	Action string
	Method string
	Inputs []Input
}

// HasInputType reports whether the form has an input of the given type
// (e.g. "password", "file").
func (f Form) HasInputType(typ string) bool {
	for _, in := range f.Inputs {
		if in.Type == typ {
			return true
		}
	}
	return false
}

// InputsOfType returns every input of the given type.
func (f Form) InputsOfType(typ string) []Input {
	var out []Input
	for _, in := range f.Inputs {
		if in.Type == typ {
			out = append(out, in)
		}
	}
	return out
}

// SubmitFieldValue returns the form's first real submit control's own
// name=value pair (input[type="submit"] -- the only submit-control
// shape Parse itself can see; a <button> element isn't modeled at all,
// see Parse's own doc comment) and whether one exists at all with a
// non-empty name. A real browser submission always includes exactly
// this one activated control's name/value in the request, and an
// extremely common server-side pattern --
// `if (isset($_POST['submit']))`/`if (isset($_GET['Submit']))` in PHP,
// or equivalent -- gates ALL form processing on that name being present.
// Found live (2026-09-28, a real DVWA target): confirmed directly that
// omitting it produces a request that reaches the form's own action URL
// but the handler never runs at all, returning IDENTICAL (often empty)
// content regardless of whatever payload was in the other fields -- so
// every injection-testing module that resubmits a parsed Form without
// this looks like it tested the page, but never actually reached the
// vulnerable code path, on any target using this pattern (not
// DVWA-specific: this is one of the most common legacy-PHP form-gating
// idioms). Every caller that builds a baseline/attempt field set from
// Form.Inputs should include this alongside its own test fields, the
// same way uploadtest's own live-DOM extraction (jsupload.go's
// extractLiveFormJS) already does for the browser-driven path.
func (f Form) SubmitFieldValue() (name, value string, ok bool) {
	for _, in := range f.Inputs {
		if in.Type == "submit" && in.Name != "" {
			return in.Name, in.Value, true
		}
	}
	return "", "", false
}

// ResolveAction resolves the form's action against pageURL (the page
// the form was found on), defaulting to pageURL itself if action is
// empty (submit to the same page, per HTML spec).
func (f Form) ResolveAction(pageURL string) (string, error) {
	action := f.Action
	if action == "" {
		action = pageURL
	}
	base, err := url.Parse(pageURL)
	if err != nil {
		return "", err
	}
	ref, err := url.Parse(action)
	if err != nil {
		return "", err
	}
	return base.ResolveReference(ref).String(), nil
}

var (
	formRe     = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	inputRe    = regexp.MustCompile(`(?is)<input\b([^>]*)/?>`)
	textAreaRe = regexp.MustCompile(`(?is)<textarea\b([^>]*)>(.*?)</textarea>`)
	selectRe   = regexp.MustCompile(`(?is)<select\b([^>]*)>(.*?)</select>`)
	optionRe   = regexp.MustCompile(`(?is)<option\b([^>]*)>(.*?)</option>`)
	attrRe     = regexp.MustCompile(`([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*"([^"]*)"|([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*'([^']*)'|([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*([^\s"'=<>` + "`" + `]+)`)
)

// Parse extracts every <form>...</form> block from body, including
// <textarea> fields as Inputs with Type "textarea" (its Value is the
// element's inner text, decoded from the handful of HTML entities
// that commonly appear in a textarea's default content) -- a real,
// previously-missed gap: every form-based check in this project reads
// Form.Inputs, so a <textarea> (common for a contact/comment/message
// field) was invisible to all of them until this was found and fixed.
// <select>/<option> was the same kind of gap and is now closed too:
// every <option> under a <select> is captured into that Input's own
// Options (using the option's inner text when it has no value
// attribute, per HTML's own submission rule), with Value defaulting to
// the first real option -- needed for SyntheticValue (below) to submit
// one of the field's OWN enumerated choices instead of an arbitrary
// guess a backend validating against that list would reject.
func Parse(body string) []Form {
	var out []Form
	for _, m := range formRe.FindAllStringSubmatch(body, -1) {
		formAttrs, inner := parseAttrs(m[1]), m[2]
		form := Form{Action: formAttrs["action"], Method: formAttrs["method"]}
		for _, im := range inputRe.FindAllStringSubmatch(inner, -1) {
			ia := parseAttrs(im[1])
			name := ia["name"]
			if name == "" {
				continue
			}
			typ := strings.ToLower(ia["type"])
			if typ == "" {
				typ = "text" // HTML default when the type attribute is omitted
			}
			form.Inputs = append(form.Inputs, Input{
				Name: name, Type: typ, Value: ia["value"],
				ID: ia["id"], Placeholder: ia["placeholder"],
				MaxLength: parsePositiveInt(ia["maxlength"]), Min: ia["min"], Max: ia["max"],
			})
		}
		for _, tm := range textAreaRe.FindAllStringSubmatch(inner, -1) {
			ta := parseAttrs(tm[1])
			name := ta["name"]
			if name == "" {
				continue
			}
			form.Inputs = append(form.Inputs, Input{
				Name: name, Type: "textarea", Value: decodeHTMLEntities(strings.TrimSpace(tm[2])),
				ID: ta["id"], Placeholder: ta["placeholder"],
				MaxLength: parsePositiveInt(ta["maxlength"]),
			})
		}
		for _, sm := range selectRe.FindAllStringSubmatch(inner, -1) {
			sa := parseAttrs(sm[1])
			name := sa["name"]
			if name == "" {
				continue
			}
			var options []string
			for _, om := range optionRe.FindAllStringSubmatch(sm[2], -1) {
				oa := parseAttrs(om[1])
				val := oa["value"]
				if val == "" {
					// No value attribute -- HTML submits the option's own
					// inner text in that case.
					val = decodeHTMLEntities(strings.TrimSpace(om[2]))
				}
				options = append(options, val)
			}
			// selected is a bare boolean attribute (<option selected>,
			// no "="), which parseAttrs' "=" -requiring regex can't see --
			// defaulting to the first option matches real browser
			// behavior whenever no option is explicitly marked selected,
			// which covers the common case.
			value := ""
			if len(options) > 0 {
				value = options[0]
			}
			form.Inputs = append(form.Inputs, Input{Name: name, Type: "select", Value: value, Options: options})
		}
		out = append(out, form)
	}
	return out
}

var htmlEntityReplacer = strings.NewReplacer(
	"&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'", "&apos;", "'",
)

func decodeHTMLEntities(s string) string {
	return htmlEntityReplacer.Replace(s)
}

// parseAttrs reads name="value" and name='value' pairs, plus HTML's
// third, unquoted form -- name=value, terminated by whitespace or '>'.
// Real-world markup (e.g. PortSwigger Academy's own lab pages) routinely
// omits quotes entirely; without this, <input name=search> parses as a
// nameless field and gets silently skipped by every caller, which is
// exactly what happened here and left the field completely untested.
//
// An unquoted value that runs all the way to the end of tag has a
// single trailing "/" trimmed off, since at that position it's
// virtually always a self-closing void element's own "/>" bleeding into
// the value (<input name=search/>) rather than a value that
// legitimately ends in "/".
func parseAttrs(tag string) map[string]string {
	out := map[string]string{}
	for _, m := range attrRe.FindAllStringSubmatchIndex(tag, -1) {
		var key, val string
		switch {
		case m[2] != -1:
			key, val = tag[m[2]:m[3]], tag[m[4]:m[5]]
		case m[6] != -1:
			key, val = tag[m[6]:m[7]], tag[m[8]:m[9]]
		default:
			key, val = tag[m[10]:m[11]], tag[m[12]:m[13]]
			if m[13] == len(tag) {
				val = strings.TrimSuffix(val, "/")
			}
		}
		out[strings.ToLower(key)] = val
	}
	return out
}
