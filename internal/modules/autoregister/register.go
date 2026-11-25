package autoregister

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"bbtool/internal/htmlform"
	"bbtool/internal/rawreq"
)

const SeverityInfo = "info"

// Finding is one registration attempt's outcome. Always Severity Info
// and Exploited=false -- successfully registering a test account isn't
// itself a vulnerability, it's a reconnaissance/access artifact (the
// same honest framing this project's other non-exploit-but-notable
// findings already use, e.g. uploadtest's "uploaded a test file, please
// verify" findings) -- but Evidence/Description always carry the real
// email+username+password used, per explicit user request, so the
// account is immediately usable for further authenticated testing
// (e.g. as an AuthCredentials entry on a follow-up scan).
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// emailFieldRe/usernameFieldRe pick out a registration form's OWN
// identity fields by name/id/placeholder -- deliberately kept local to
// this package (not htmlform's shared SyntheticValue matching) since
// the value they need isn't a generic plausible-looking placeholder,
// it's THIS registration attempt's own generated identity, reused
// consistently across every field that asks for it (an "email" +
// "confirm email" pair, say) -- a per-registration-flow coordination
// concern SyntheticValue's own general-purpose per-field matching has
// no way to know about.
var (
	emailFieldRe    = regexp.MustCompile(`(?i)e-?mail`)
	usernameFieldRe = regexp.MustCompile(`(?i)user\s*name|\blogin\b|\buid\b`)
)

// randomPassword generates a fresh password that satisfies the
// complexity rules most real registration forms enforce (upper+lower
// case, a digit, a symbol, reasonable length) -- "Bb1!" fixes those four
// classes up front, the random hex suffix (12 chars from 6 bytes of
// crypto/rand, the same entropy this project's other per-attempt
// markers use) makes it unique and unguessable per attempt.
func randomPassword() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "Bb1!" + hex.EncodeToString(b)
}

// buildSubmissionValues fills every field in form with a realistic
// value: EVERY password-type field gets the SAME generated password
// (a register form's "password"+"confirm password" pair must match, or
// the whole submission is rejected before anything is created), EVERY
// email-shaped field gets the SAME generated disposable address, a
// username-shaped field gets a username derived from that same address
// (a coordinated, plausible identity rather than unrelated random
// tokens in each), a checkbox is checked (the HTML default value "on"
// when it declares none of its own) -- required for the extremely
// common "I agree to the Terms of Service" checkbox every real
// registration form has, without which the whole submission would
// otherwise be rejected client/server-side -- a radio group gets its
// first option (deduplicated by name, so only ONE value is ever sent
// per group, never several contradictory ones), and every other visible
// field falls through to htmlform.Input.SyntheticValue()'s own
// type-and-now-semantic-name-aware guess (first/last name, phone,
// company, DOB, ... -- see htmlform.go's semanticFieldNamePatterns).
func buildSubmissionValues(form htmlform.Form, email, username, password string) url.Values {
	data := url.Values{}
	seenRadioGroup := map[string]bool{}
	for _, in := range form.Inputs {
		switch in.Type {
		case "password":
			data.Set(in.Name, password)
			continue
		case "checkbox":
			v := in.Value
			if v == "" {
				v = "on"
			}
			data.Set(in.Name, v)
			continue
		case "radio":
			if seenRadioGroup[in.Name] {
				continue
			}
			seenRadioGroup[in.Name] = true
			v := in.Value
			if v == "" {
				v = "on"
			}
			data.Set(in.Name, v)
			continue
		}
		haystack := fieldHaystack(in)
		switch {
		case in.Type == "email" || emailFieldRe.MatchString(haystack):
			data.Set(in.Name, email)
		case usernameFieldRe.MatchString(haystack):
			data.Set(in.Name, username)
		default:
			data.Set(in.Name, in.SyntheticValue())
		}
	}
	return data
}

// registrationFailureMarkerRe catches common post-submit wording that
// means the registration likely did NOT succeed even on an HTTP 2xx/3xx
// (a client-side-validated form that still returns 200 with an inline
// error, say) -- the same "don't just trust the status code" discipline
// authcrawl's own loginFailureMarkerRe already applies to a login
// attempt's outcome.
var registrationFailureMarkerRe = regexp.MustCompile(`(?i)already (exists|registered|taken|in use)|invalid (email|password|username)|passwords? (do not|don't) match|please (correct|fix)|captcha|too many requests|rate.?limit(ed)?`)

// describeSubmissionOutcome gives an honest, best-effort read on
// whether the registration attempt looks like it succeeded -- never a
// hard guarantee either way, since this package has no way to actually
// log in and confirm without a genuine round trip the caller doesn't
// have time to wait on here.
func describeSubmissionOutcome(status int, body string) string {
	switch {
	case status >= 500:
		return fmt.Sprintf("The submission returned a server error (HTTP %d), so it likely did NOT succeed.", status)
	case status >= 400:
		return fmt.Sprintf("The submission was rejected (HTTP %d), so it likely did NOT succeed -- check the form's own validation requirements manually.", status)
	case registrationFailureMarkerRe.MatchString(body):
		return fmt.Sprintf("The submission returned HTTP %d, but the response contains wording suggesting it may have been rejected (a validation error, an existing-account conflict, or a CAPTCHA challenge) -- verify manually.", status)
	default:
		return fmt.Sprintf("The submission returned HTTP %d with no obvious rejection wording, consistent with a successful registration.", status)
	}
}

// Attempt fills form (already confirmed by IsRegistrationForm) with a
// fresh disposable @mailinator.com address, a freshly generated
// password, and realistic values for every other field (see
// buildSubmissionValues), submits it, and best-effort polls that inbox
// for a verification email to follow its confirmation link. Always
// returns a Finding -- even when the disposable inbox never receives a
// verification email, or the submission itself looks rejected -- so the
// generated credentials are reported either way: many registration
// flows activate the account immediately, with email verification only
// gating some LATER feature, so even an unconfirmed-verification
// account may already be perfectly usable. Returns nil only when the
// form's own action URL can't even be resolved/requested at all (an
// honest "couldn't attempt this one"), not as a signal about the
// registration's own success.
func Attempt(ctx context.Context, client *http.Client, form htmlform.Form, pageURL string, onEvent func(string)) *Finding {
	actionURL, err := form.ResolveAction(pageURL)
	if err != nil {
		return nil
	}
	localPart, email := NewDisposableEmail()
	username := localPart
	password := randomPassword()

	data := buildSubmissionValues(form, email, username, password)

	method := strings.ToUpper(form.Method)
	if method == "" {
		method = http.MethodPost
	}
	if onEvent != nil {
		onEvent(fmt.Sprintf("registering a test account (%s) via the form at %s", email, pageURL))
	}

	var req *http.Request
	if method == http.MethodGet {
		u, perr := url.Parse(actionURL)
		if perr != nil {
			return nil
		}
		q := u.Query()
		for k, vals := range data {
			for _, v := range vals {
				q.Add(k, v)
			}
		}
		u.RawQuery = q.Encode()
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, actionURL, strings.NewReader(data.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "bbtool/0.1 (authorized-scan)")
	rawReq := rawreq.Capture(req)

	resp, err := client.Do(req)
	if err != nil {
		return &Finding{
			Title:    "Auto-registration attempt failed",
			Severity: SeverityInfo,
			Description: fmt.Sprintf("Tried to register a test account via the form at %s using %s, but the submission request failed: %v.",
				pageURL, email, err),
			URL: pageURL, RawRequest: rawReq,
		}
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	submissionOutcome := describeSubmissionOutcome(resp.StatusCode, string(respBody))

	verifyLink, _, foundVerification := PollForVerificationLink(ctx, client, localPart, onEvent)
	var verificationNote string
	// verificationFollowed is the ONLY hard confirmation this package can
	// obtain that the account actually exists and was activated: a real
	// verification email arrived at the disposable inbox AND its confirmation
	// link was successfully followed. Without it, the only "success" signal
	// is a 2xx submission with no rejection wording (describeSubmissionOutcome's
	// default), which is not proof an account was created -- so the finding's
	// title stays "Attempted ... (unconfirmed)".
	verificationFollowed := false
	switch {
	case foundVerification:
		if onEvent != nil {
			onEvent("found a verification email, following its confirmation link: " + verifyLink)
		}
		vreq, verr := http.NewRequestWithContext(ctx, http.MethodGet, verifyLink, nil)
		if verr != nil {
			verificationNote = fmt.Sprintf(" A verification email arrived with confirmation link %s, but it couldn't be requested: %v.", verifyLink, verr)
			break
		}
		vreq.Header.Set("User-Agent", "bbtool/0.1 (authorized-scan)")
		vresp, verr := client.Do(vreq)
		if verr != nil {
			verificationNote = fmt.Sprintf(" A verification email arrived with confirmation link %s, but visiting it failed: %v.", verifyLink, verr)
			break
		}
		vresp.Body.Close()
		verificationFollowed = true
		verificationNote = fmt.Sprintf(" A verification email arrived and its confirmation link (%s) was followed (HTTP %d).", verifyLink, vresp.StatusCode)
	default:
		verificationNote = fmt.Sprintf(" No verification email arrived at %s within the polling window -- the account may already be usable without email verification, or verification may simply take longer than this scan waited; check the inbox manually (mailinator.com) if needed.", email)
	}

	// Honest title: only claim the account was actually registered when a
	// verification link was genuinely followed. Otherwise the submission
	// merely returned a non-rejecting 2xx, which is not confirmation an
	// account exists -- so the title says "attempted" and "unconfirmed".
	title := "Attempted auto-registration (unconfirmed) via a discovered registration form"
	if verificationFollowed {
		title = "Auto-registered a test account via a discovered registration form (verification link followed)"
	}

	return &Finding{
		Title:    title,
		Severity: SeverityInfo,
		Description: fmt.Sprintf("Found a registration form at %s and submitted it with a fresh, disposable email address, a freshly generated password, and realistic values for every other field, to enable further authenticated testing. %s%s\n\nEmail: %s\nUsername: %s\nPassword: %s\n\nIf registration succeeded this is a real account created on the target -- verify it manually, and remove/deactivate it when testing is done if the application supports that.",
			pageURL, submissionOutcome, verificationNote, email, username, password),
		Evidence:   fmt.Sprintf("email=%s username=%s password=%s", email, username, password),
		URL:        pageURL,
		Exploited:  false,
		RawRequest: rawReq,
	}
}
