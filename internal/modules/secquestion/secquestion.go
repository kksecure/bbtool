// Package secquestion tests an app's forgot-password/security-question
// recovery flow for two real, generic vulnerability classes neither of
// which depends on any one app's specific route shape:
//
//  1. Account enumeration via differential response: does the
//     "which security question does this email use" (or equivalent
//     "does this email exist" probe a recovery flow almost always has)
//     answer differently for a REAL, known-registered email than for
//     an obviously-fake one? A different status code, a different
//     response shape, or a meaningfully different body length all
//     leak the same thing -- whether an account/recovery-option exists
//     for that address -- the same differential-response oracle class
//     this project's own blindsqli/timing checks already generalize
//     from SQL-specific true/false signals to.
//  2. Security-answer brute force: once a question is known, a real
//     security question's answer space is tiny compared to a real
//     password's (a pet's name, a mother's maiden name, a favourite
//     colour) -- this package tries a short, curated list of the
//     overwhelmingly common real-world answers for exactly this
//     reason, the same "a human attacker would just guess these"
//     logic a real pentest report for this vulnerability class
//     documents (see this package's own doc comment reference in
//     project memory for the live research this was built from).
//
// Deliberately generic: this package never hardcodes a specific app's
// route path, parameter name, or response shape. It recognizes a
// CANDIDATE recovery endpoint by its SHAPE (a GET query param or JSON
// body field that is email-shaped, on a path whose own text suggests
// "forgot"/"reset"/"recover"/"security question" -- the overwhelming
// real-world naming convention for this feature across unrelated
// frameworks and languages) and verifies every claim against the
// target's OWN observed behavior before reporting anything, never
// assuming a specific field name exists.
package secquestion

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"bbtool/internal/httpcheck"
	"bbtool/internal/httpproxy"
	"bbtool/internal/modules/apischema"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const SeverityHigh = "high"
const SeverityCritical = "critical"

// Finding is one observation from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// recoveryPathRe matches a URL path that names itself as a password-
// recovery/account-identification flow -- the near-universal naming
// convention across real-world apps regardless of language/framework
// (forgot-password, reset-password, security-question, account-
// recovery, and their singular/plural and separator variants).
var recoveryPathRe = regexp.MustCompile(`(?i)forgot[-_]?password|reset[-_]?password|security[-_]?questions?|account[-_]?recovery|password[-_]?recovery`)

// emailParamNameRe matches a query/body field name that plausibly
// carries an email address -- deliberately broader than an exact
// "email" match (userEmail, emailAddress, user_email, login are all
// real-world names for the same field).
var emailParamNameRe = regexp.MustCompile(`(?i)e[-_]?mail|^login$|^username$|^user$`)

// answerFieldNameRe matches a body field name that plausibly carries a
// security-question ANSWER (as opposed to the question itself, a new
// password, or an unrelated field on the same form).
var answerFieldNameRe = regexp.MustCompile(`(?i)answer|response`)

// RecoveryPath reports whether path names itself as a password-
// recovery/account-identification flow -- the scan.go-facing gate
// callers use before deciding this endpoint is even a candidate, so
// the expensive differential-response/brute-force checks below never
// run against an unrelated endpoint that merely happens to have an
// email-shaped parameter (a newsletter signup, a contact form).
func RecoveryPath(path string) bool {
	return recoveryPathRe.MatchString(path)
}

// HasEmailParam reports whether ep has a QUERY parameter that
// plausibly carries an email address -- the shape TestAPIEndpoint
// itself requires.
func HasEmailParam(ep apischema.Endpoint) bool {
	for _, p := range ep.Params {
		if p.In == "query" && emailParamNameRe.MatchString(p.Name) {
			return true
		}
	}
	return false
}

// HasAnswerField reports whether ep has a BODY field that plausibly
// carries a security-question answer -- the shape SubmitAnswer itself
// requires.
func HasAnswerField(ep apischema.Endpoint) bool {
	for _, name := range ep.BodyFields {
		if answerFieldNameRe.MatchString(name) {
			return true
		}
	}
	return false
}

// fetch mirrors every other module's own identical helper (blindsqli,
// ssrf, ...) -- same proxy-aware client construction, same bounded
// body read, same rawreq.Capture for evidence.
func fetch(ctx context.Context, client *http.Client, method, targetURL string, body io.Reader, contentType string) (status int, respBody string, rawReq string, err error) {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
	if err != nil {
		return 0, "", "", err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return 0, "", "", err
	}
	return resp.StatusCode, string(raw), rawreq.Capture(req), nil
}

func newClient(ctx context.Context) *http.Client {
	transport := &http.Transport{}
	httpproxy.Apply(ctx, transport)
	return &http.Client{Timeout: 20 * time.Second, Transport: ratelimit.WrapTransport(ctx, transport)}
}

// fakeEmail is a syntactically valid, never-real address used as the
// "definitely doesn't exist" half of the differential-response
// comparison -- a fresh random local-part each call so a target that
// (unusually) caches/memoizes per-address responses can't mask the
// real behavior by coincidentally having seen this exact address
// before. Deliberately reads as an ORDINARY address (a common "user" +
// random hex prefix at a huge, legitimate mail provider), not a
// bot-flagged one -- found in the 2026-10-19 codebase audit that the
// previous version (`bbtool-nonexistent-<nanos>@example.invalid`)
// embedded this project's own name and the RFC 2606 `.invalid`
// reserved TLD right in the probe value itself, exactly the kind of
// anomalous-looking input a WAF/bot-management rule is built to flag
// differently from ordinary traffic -- which would make THAT, not the
// target's own account-existence logic, the thing driving a
// differential response. The random hex suffix still guarantees
// freshness/uniqueness the same as before; collision with a real
// gmail.com account is astronomically unlikely and irrelevant anyway
// (this only needs to not exist in the TARGET's own user database, not
// at gmail.com itself).
func fakeEmail() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return fmt.Sprintf("user%s@gmail.com", hex.EncodeToString(b))
}

// fakeUsername is the username-shaped counterpart to fakeEmail -- a
// fresh, random, never-real bare identifier (no "@") used as the
// "definitely doesn't exist" half of the differential-response
// comparison when the KNOWN-valid credential is itself a username
// rather than an email address. Same freshness/uniqueness guarantee as
// fakeEmail (random hex suffix), same "reads as an ordinary value, not
// a bot-flagged one" shape -- see Upgrade-2's guard in TestAPIEndpoint
// for why this exists: comparing a username against an email-shaped fake
// would let a pure FORMAT difference drive a false "account exists"
// verdict.
func fakeUsername() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "user" + hex.EncodeToString(b)
}

// identifierShapeRe recognizes an email-shaped identifier (a local part,
// an "@", and a dotted domain) -- deliberately conservative, only used
// to decide whether the real and fake halves of the enumeration
// comparison share a shape, never to validate an address for any other
// purpose.
var identifierShapeRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

// usernameShapeRe recognizes a bare-username-shaped identifier (ordinary
// account-name characters, no "@", no whitespace) -- the other shape the
// enumeration comparison knows how to synthesize a matching fake for.
var usernameShapeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)

// isEmailShaped / isUsernameShaped classify a known-valid credential so
// the enumeration comparison can pair it with a SAME-shape fake (Upgrade
// 2). A value that is neither (contains whitespace, is empty, or is some
// other opaque token shape) can't be given a same-shape fake safely, so
// the caller skips the comparison rather than risk a format-driven FP.
func isEmailShaped(s string) bool    { return identifierShapeRe.MatchString(s) }
func isUsernameShaped(s string) bool { return !isEmailShaped(s) && usernameShapeRe.MatchString(s) }

// bodiesLookSimilar reports whether a and b are close enough to be the
// SAME underlying response shape -- content-aware (prefix+suffix
// coverage via httpcheck.GroupSimilarCounts), not a bare byte-length
// comparison, for the same reason ssrf/cachedeception's own identical
// helper exists: two JSON messages can land within any fixed length
// tolerance of each other while being semantically OPPOSITE (a real,
// live-caught case building this package: {"status":"error","message":
// "Wrong answer to security question."} is 68 bytes, a plausible
// {"status":"success","message":"Password has been reset"} success
// shape is 58 -- comfortably inside a naive 15%-of-length tolerance
// despite meaning the exact opposite thing).
func bodiesLookSimilar(a, b string) bool {
	if a == b {
		return true
	}
	counts := httpcheck.GroupSimilarCounts([]int{len(a), len(b)}, []string{a, b})
	return counts[0] >= 2
}

// TestAPIEndpoint checks a captured/documented GET endpoint for the
// account-enumeration class described in this package's own doc
// comment. ep must have a query parameter that looks email-shaped
// (emailParamNameRe) and a path that looks like a recovery flow
// (recoveryPathRe) -- the caller (scan.go) is expected to have already
// gated on both before calling this, exactly like every other
// TestAPIEndpoint in this project gates on its own method/shape
// preconditions before doing real work.
//
// knownValidEmail MUST be an email the caller has already independently
// confirmed is a real, registered account on this target (the same
// credential the scan's own authenticated crawl successfully logged in
// with) -- this package never guesses at whether an email is real,
// only compares the target's own behavior for a KNOWN-real one against
// an obviously-fake one.
func TestAPIEndpoint(ctx context.Context, client *http.Client, baseURL string, ep apischema.Endpoint, knownValidEmail string, onAttempt func(string)) []Finding {
	if client == nil {
		client = newClient(ctx)
	}
	fullURL, err := apischema.ResolveURL(baseURL, ep)
	if err != nil {
		return nil
	}
	emailParam := ""
	for _, p := range ep.Params {
		if p.In == "query" && emailParamNameRe.MatchString(p.Name) {
			emailParam = p.Name
			break
		}
	}
	if emailParam == "" {
		return nil
	}

	// Upgrade-2 guard: the real-vs-fake existence comparison is only
	// meaningful when BOTH identifiers share the same SHAPE. emailParamNameRe
	// deliberately also matches login/username/user fields, so the known-
	// valid credential may be a bare username rather than an email address.
	// The default fake is an email (fakeEmail) -- comparing a username
	// against an email-shaped fake would let a pure FORMAT difference (how
	// the app parses/validates an email vs a bare username: a 400 "invalid
	// email" for one and a real lookup for the other) drive a "different
	// response" verdict that has nothing to do with whether the account
	// exists -- a false positive by design. So pair like with like: an
	// email-shaped known value gets an email-shaped fake, a username-shaped
	// one gets a username-shaped fake, and anything that fits neither shape
	// (an opaque token, a value with whitespace) is skipped rather than
	// compared across a format mismatch.
	var fakeIdentifier string
	switch {
	case isEmailShaped(knownValidEmail):
		fakeIdentifier = fakeEmail()
	case isUsernameShaped(knownValidEmail):
		fakeIdentifier = fakeUsername()
	default:
		return nil
	}

	build := func(email string) string {
		u, uerr := url.Parse(fullURL)
		if uerr != nil {
			return fullURL
		}
		vals := u.Query()
		vals.Set(emailParam, email)
		u.RawQuery = vals.Encode()
		return u.String()
	}

	if onAttempt != nil {
		onAttempt("testing account enumeration via differential response in parameter " + emailParam + " at " + fullURL)
	}

	realURL := build(knownValidEmail)
	realStatus, realBody, realRaw, err := fetch(ctx, client, http.MethodGet, realURL, nil, "")
	if err != nil {
		return nil
	}
	fakeURL := build(fakeIdentifier)
	fakeStatus, fakeBody, _, err := fetch(ctx, client, http.MethodGet, fakeURL, nil, "")
	if err != nil {
		return nil
	}

	// A WAF/edge block page or client-redirect interstitial on EITHER
	// side means the comparison below is comparing edge noise, not the
	// target's own account-existence logic -- found in the 2026-10-19
	// codebase audit as the same confound class that hit blindsqli/
	// nosqli live that same evening: a probe that LOOKS different from
	// an ordinary request (which a never-seen-before email address
	// always does, by definition) is exactly the shape a bot-management
	// rule flags inconsistently between two otherwise-equivalent
	// requests.
	if httpcheck.LooksLikeBlockPage(realBody) || httpcheck.LooksLikeClientRedirect(realBody) ||
		httpcheck.LooksLikeBlockPage(fakeBody) || httpcheck.LooksLikeClientRedirect(fakeBody) {
		return nil
	}

	// Reproduce once more before trusting a one-off difference -- the
	// same "don't trust a single sample" discipline blindsqli's own
	// boolean-blind confirmation already applies, guarding against a
	// page that's simply non-deterministic for reasons having nothing
	// to do with which email was submitted (a rotating banner, a
	// request-scoped nonce in an otherwise-identical error page).
	// Reproduced on BOTH the real and fake side -- found in the same
	// audit that only the real side was ever re-verified, leaving a
	// one-off fluke on the fake side (a transient WAF challenge, a
	// momentary rate-limit) just as able to drive a false "different"
	// verdict as an unverified real side would.
	realStatus2, realBody2, _, err := fetch(ctx, client, http.MethodGet, realURL, nil, "")
	if err != nil {
		return nil
	}
	if realStatus2 != realStatus || !bodiesLookSimilar(realBody2, realBody) {
		return nil // the "known real" response isn't even stable against itself -- can't trust a comparison built on it
	}
	fakeStatus2, fakeBody2, _, err := fetch(ctx, client, http.MethodGet, fakeURL, nil, "")
	if err != nil {
		return nil
	}
	if fakeStatus2 != fakeStatus || !bodiesLookSimilar(fakeBody2, fakeBody) {
		return nil // the "known fake" response isn't stable against itself either -- same risk, other side
	}
	if httpcheck.LooksLikeBlockPage(realBody2) || httpcheck.LooksLikeClientRedirect(realBody2) ||
		httpcheck.LooksLikeBlockPage(fakeBody2) || httpcheck.LooksLikeClientRedirect(fakeBody2) {
		return nil
	}

	sameStatus := realStatus == fakeStatus
	sameShape := bodiesLookSimilar(realBody, fakeBody)
	if sameStatus && sameShape {
		// No observable difference -- this endpoint doesn't leak account
		// existence this way. Found live (2026-10-23, a project self-audit
		// fork review): the previous "&& realBody != \"\"" clause made this
		// guard backwards for the one case where BOTH the real and fake
		// probe return a genuinely empty body with the same status (e.g.
		// a 204, or a redirect with no body) -- bodiesLookSimilar("", "")
		// is trivially true, so sameStatus/sameShape already correctly say
		// "no difference" on their own; requiring realBody to ALSO be
		// non-empty instead skipped this early-return and fell through to
		// report a false "account enumeration" finding on an endpoint that
		// demonstrably returns the identical empty response either way.
		return nil
	}

	var out []Finding
	desc := fmt.Sprintf("Querying %s with a KNOWN-REGISTERED email (%s) produced a response (status %d, %d bytes) "+
		"that differs from the response for an email that doesn't exist (status %d, %d bytes). An attacker can use this "+
		"difference to enumerate every registered account on the target by submitting a list of candidate email "+
		"addresses and checking which ones match the 'exists' shape -- the same account-takeover reconnaissance step "+
		"that makes every OTHER credential-stuffing/password-reset attack against this target dramatically more "+
		"efficient, since the attacker now only needs to try passwords against emails already confirmed to exist.",
		fullURL, knownValidEmail, realStatus, len(realBody), fakeStatus, len(fakeBody))
	out = append(out, Finding{
		Title:    "Account enumeration via differential response on password-recovery endpoint",
		Severity: SeverityHigh, Exploited: true,
		Description: desc,
		Evidence:    fmt.Sprintf("known-real: HTTP %d, %d bytes | fake: HTTP %d, %d bytes", realStatus, len(realBody), fakeStatus, len(fakeBody)),
		URL:         realURL, RawRequest: realRaw,
	})

	// If the known-real response reveals the actual security QUESTION
	// text (a very common shape: the recovery flow's whole point is to
	// show the user WHICH question to answer), surface it as a finding
	// of its own -- knowing the exact question narrows a human/wordlist
	// attacker's job even before SubmitAnswer tries anything.
	if q, ok := extractQuestionText(realBody); ok {
		out = append(out, Finding{
			Title:    "Security question text disclosed for a known account",
			Severity: SeverityHigh, Exploited: true,
			Description: fmt.Sprintf("Querying %s for %s discloses the account's own security question before any "+
				"authentication at all: %q. Combined with a weak/guessable answer (see this scan's other findings) or "+
				"public information about this specific person, this is frequently enough to fully reset the account's "+
				"password with no credentials.", fullURL, knownValidEmail, q),
			Evidence: q, URL: realURL, RawRequest: realRaw,
		})
	}
	return out
}

// questionFieldNameRe matches a JSON key that plausibly holds the
// security question's own TEXT (as opposed to its numeric id).
var questionFieldNameRe = regexp.MustCompile(`(?i)question`)

// commonSecurityAnswers is a short, curated list of the overwhelmingly
// common real-world answers to the handful of security questions
// almost every recovery flow asks (a pet's name, a favourite colour, a
// school mascot, a childhood best friend, a maiden name, ...) -- a
// human attacker's actual first move against this vulnerability class
// in practice, not an exhaustive dictionary attack. Deliberately small:
// this package's whole point is that a REAL security-answer space is
// tiny compared to a real password's, not that trying every word in a
// dictionary would eventually work against anything.
var commonSecurityAnswers = []string{
	"test", "password", "123456", "none", "admin", "unknown",
	"max", "bella", "charlie", "buddy", "lucy", "daisy", "molly", "rocky", "jack", "duke", "sadie",
	"smith", "jones", "johnson", "williams", "brown", "miller", "davis", "garcia", "wilson", "taylor",
	"blue", "red", "green", "black", "white", "yellow", "purple", "pink",
	"london", "paris", "newyork", "chicago", "dallas", "mumbai", "delhi", "toronto",
	"tigers", "lions", "eagles", "bulldogs", "wildcats", "panthers",
	"john", "mary", "mike", "sarah", "david", "susan",
}

// SubmitAnswer tries commonSecurityAnswers against a captured/
// documented POST endpoint that asks for a security-question answer
// (ep.BodyFields includes something matching answerFieldNameRe
// alongside something email-shaped) -- the caller is expected to have
// already gated on that shape, same discipline as TestAPIEndpoint.
//
// knownValidEmail/knownPassword MUST be the scan's OWN confirmed-real
// account and its ACTUAL current password. This matters for a reason
// specific to this check, not just plausibility: a real "submit the
// answer" endpoint overwhelmingly also sets a NEW password as part of
// the same request (that's the entire point of a password-recovery
// flow) -- any field in the body that looks like a new/repeat password
// gets set to knownPassword, the account's own REAL, UNCHANGED
// password, specifically so a SUCCESSFUL guess here resets the
// account's password to the exact value it already had rather than
// locking the scan's own configured credential out of the account it
// needs for the rest of this same scan. This is the identical
// discipline htmlform.IsCredentialField()'s own doc comment establishes
// project-wide (2026-09-28) -- extended here to a field this package
// itself must synthesize a value for, not just avoid overwriting.
func SubmitAnswer(ctx context.Context, client *http.Client, baseURL string, ep apischema.Endpoint, knownValidEmail, knownPassword string, onAttempt func(string)) []Finding {
	if client == nil {
		client = newClient(ctx)
	}
	fullURL, err := apischema.ResolveURL(baseURL, ep)
	if err != nil {
		return nil
	}

	answerField := ""
	emailField := ""
	for _, name := range ep.BodyFields {
		if answerFieldNameRe.MatchString(name) {
			answerField = name
		}
		if emailParamNameRe.MatchString(name) {
			emailField = name
		}
	}
	if answerField == "" {
		return nil
	}

	buildBody := func(answer string) ([]byte, error) {
		fields := map[string]string{}
		for _, name := range ep.BodyFields {
			switch {
			case name == answerField:
				fields[name] = answer
			case name == emailField:
				fields[name] = knownValidEmail
			case newPasswordFieldNameRe.MatchString(name):
				fields[name] = knownPassword
			default:
				if v, ok := ep.ExampleBody[name]; ok && v != "" {
					fields[name] = v
				} else {
					fields[name] = "test"
				}
			}
		}
		return json.Marshal(fields)
	}

	// Establish what a WRONG answer's response actually looks like
	// first -- the real, target-specific "no" shape to compare every
	// candidate against, rather than assuming any particular status
	// code or body text in advance.
	if onAttempt != nil {
		onAttempt("establishing the wrong-answer baseline for field " + answerField + " at " + fullURL)
	}
	wrongBody, berr := buildBody(fmt.Sprintf("bbtool-wrong-%d", time.Now().UnixNano()))
	if berr != nil {
		return nil
	}
	wrongStatus, wrongRespBody, _, err := fetch(ctx, client, strings.ToUpper(ep.Method), fullURL, bytes.NewReader(wrongBody), "application/json")
	if err != nil {
		return nil
	}

	var out []Finding
	for _, answer := range commonSecurityAnswers {
		if ctx.Err() != nil {
			break
		}
		if onAttempt != nil {
			onAttempt("trying common security answer " + fmt.Sprintf("%q", answer) + " at " + fullURL)
		}
		reqBody, berr := buildBody(answer)
		if berr != nil {
			continue
		}
		status, respBody, rawReq, err := fetch(ctx, client, strings.ToUpper(ep.Method), fullURL, bytes.NewReader(reqBody), "application/json")
		if err != nil {
			continue
		}
		if status == wrongStatus && bodiesLookSimilar(respBody, wrongRespBody) {
			continue // same shape as a known-wrong answer -- this guess failed too
		}

		// Reproduce once with the SAME candidate before trusting a
		// one-off difference, identical discipline to
		// TestAPIEndpoint's own re-confirmation.
		status2, respBody2, rawReq2, err := fetch(ctx, client, strings.ToUpper(ep.Method), fullURL, bytes.NewReader(reqBody), "application/json")
		if err != nil || status2 != status || !bodiesLookSimilar(respBody2, respBody) {
			continue
		}

		// A real false-positive risk this guards against: a server-side
		// STATE CHANGE unrelated to this specific guess being correct --
		// a rate-limit/lockout triggering partway through this loop (a
		// real, expected server behavior after enough wrong answers) --
		// would otherwise look identical to a real bypass: it's
		// different from the ORIGINAL wrong-answer baseline, and it
		// reproduces (the lockout state persists across both of the
		// above fetches). Re-submitting a FRESH, definitely-wrong answer
		// right now confirms the baseline itself hasn't shifted -- if a
		// wrong answer no longer gets the original "wrong" shape either,
		// something changed server-side that has nothing to do with
		// this candidate being correct, and this guess must not be
		// trusted as a bypass.
		freshWrongBody, berr := buildBody(fmt.Sprintf("bbtool-wrong-%d", time.Now().UnixNano()))
		if berr != nil {
			continue
		}
		freshWrongStatus, freshWrongRespBody, _, err := fetch(ctx, client, strings.ToUpper(ep.Method), fullURL, bytes.NewReader(freshWrongBody), "application/json")
		if err != nil || freshWrongStatus != wrongStatus || !bodiesLookSimilar(freshWrongRespBody, wrongRespBody) {
			continue
		}

		// Upgrade 1: turn the strong three-layer differential into a
		// POSITIVE auth-outcome confirmation. The differential above proves
		// the accepted answer's response DIFFERS from every wrong answer's,
		// reproduces, and survives a fresh-wrong re-baseline (lockout guard)
		// -- but a "different but not actually a bypass" response could
		// still theoretically clear all three. So Exploited:true is kept
		// ONLY when the accepted response ALSO carries a positive reset-/
		// auth-success marker (a password-reset/success status or a real
		// session token) that the wrong-answer baseline did NOT. If the
		// differential holds but no such marker is present, the finding is
		// still reported -- but downgraded to Exploited:false, as a strong
		// differential rather than a proven bypass, to avoid overclaiming.
		// Read-only parsing of already-fetched bodies -- no extra requests.
		markerConfirmed := hasResetSuccessMarker(respBody2) && !hasResetSuccessMarker(wrongRespBody)
		if markerConfirmed {
			out = append(out, Finding{
				Title:    "Security question answer brute-forced -- account recovery bypassed with a common guess",
				Severity: SeverityCritical, Exploited: true,
				Description: fmt.Sprintf("Submitting the common answer %q to %s for account %s produced a response "+
					"(status %d, %d bytes) that differs from every WRONG answer's response (status %d, %d bytes), "+
					"reproduced twice, AND carries a positive reset-/auth-success marker (a password-reset/success "+
					"status or a real session token) that every wrong answer's response lacked -- a positively "+
					"confirmed auth outcome, not merely a different response shape. This account's security-question-"+
					"based recovery can be bypassed by anyone who simply tries a short list of common answers -- no "+
					"access to the real account holder's personal information, social-media research, or any credential "+
					"at all is needed.",
					answer, fullURL, knownValidEmail, status, len(respBody), wrongStatus, len(wrongRespBody)),
				Evidence:   fmt.Sprintf("guessed answer: %q | wrong-answer baseline: HTTP %d, %d bytes | this guess: HTTP %d, %d bytes | positive auth-success marker present in accepted response, absent from wrong-answer baseline", answer, wrongStatus, len(wrongRespBody), status, len(respBody)),
				URL:        fullURL,
				RawRequest: rawReq2,
			})
		} else {
			out = append(out, Finding{
				Title:    "Security question recovery: strong accepted-vs-rejected differential (auth success not positively confirmed)",
				Severity: SeverityHigh, Exploited: false,
				Description: fmt.Sprintf("Submitting the common answer %q to %s for account %s produced a response "+
					"(status %d, %d bytes) that differs from every WRONG answer's response (status %d, %d bytes), "+
					"reproduced twice and surviving a fresh-wrong re-baseline. However, the accepted response did not "+
					"expose a positive reset-/auth-success marker (a password-reset/success status, or a real session "+
					"token present here and absent from every wrong answer), so a completed account-recovery outcome "+
					"could not be positively confirmed from the response alone. Reported as a strong differential worth "+
					"manual verification rather than a proven bypass, to avoid overclaiming.",
					answer, fullURL, knownValidEmail, status, len(respBody), wrongStatus, len(wrongRespBody)),
				Evidence:   fmt.Sprintf("guessed answer: %q | wrong-answer baseline: HTTP %d, %d bytes | this guess: HTTP %d, %d bytes | strong differential, auth-success not positively confirmed", answer, wrongStatus, len(wrongRespBody), status, len(respBody)),
				URL:        fullURL,
				RawRequest: rawReq2,
			})
		}
		_ = rawReq
		break // one confirmed bypass is enough -- stop guessing against an account this check has already proven compromised
	}
	return out
}

// newPasswordFieldNameRe matches a body field that plausibly carries
// the NEW password a recovery flow sets as part of the same request --
// see SubmitAnswer's own doc comment for why these always get
// knownPassword, never a synthesized value.
var newPasswordFieldNameRe = regexp.MustCompile(`(?i)new|repeat|confirm`)

// resetSuccessContentRe matches body text that POSITIVELY names a
// completed recovery/auth outcome -- a password actually being reset/
// changed, an explicit success status, an account being recovered. Kept
// specific (not a bare "ok"): it exists to turn the brute-force
// differential into a POSITIVE confirmation, and is only ever trusted
// when it is ALSO absent from the wrong-answer baseline (see
// hasResetSuccessMarker's use in SubmitAnswer), so a loose match that
// happened to appear in both the success and the wrong response proves
// nothing and is correctly ignored.
var resetSuccessContentRe = regexp.MustCompile(`(?i)password.{0,30}(reset|chang|updat)|reset.{0,30}success|successfully.{0,30}(reset|chang|updat|recover)|"?status"?\s*:\s*"?success|account.{0,20}(recovered|restored)`)

// authTokenFieldNameRe matches a JSON key that plausibly carries a real,
// COMPLETED-authentication artifact -- a session/auth token or JWT handed
// back when a recovery flow logs the user straight in. Distinct from any
// pending/challenge token: this is the positive "you are now
// authenticated" signal.
var authTokenFieldNameRe = regexp.MustCompile(`(?i)^(authentication|token|jwt|bearer)$|access[-_]?token|auth[-_]?token|id[-_]?token|refresh[-_]?token|session[-_]?(token|id)|bearer[-_]?token`)

// hasResetSuccessMarker reports whether body carries a POSITIVE auth-/
// reset-success marker -- either explicit success content (resetSuccessContentRe)
// or a real auth/session token field anywhere in the JSON. Read-only
// parsing of an already-fetched body; no network traffic.
func hasResetSuccessMarker(body string) bool {
	if resetSuccessContentRe.MatchString(body) {
		return true
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(body), &raw); err != nil {
		return false
	}
	return scanForAuthToken(raw, 0)
}

func scanForAuthToken(m map[string]any, depth int) bool {
	if depth > 4 {
		return false
	}
	for k, v := range m {
		if s, ok := v.(string); ok && authTokenFieldNameRe.MatchString(k) && s != "" {
			return true
		}
		if nested, ok := v.(map[string]any); ok {
			if scanForAuthToken(nested, depth+1) {
				return true
			}
		}
	}
	return false
}

// extractQuestionText does a shallow, generic walk of a JSON object
// looking for a string value under a "question"-shaped key -- works
// for both a flat {"question": "..."} shape and a one-level-nested
// {"question": {"question": "...", "id": 2}} shape (the latter is a
// real, observed shape: a question OBJECT carrying metadata alongside
// its own text field, not just a bare string) without hardcoding
// either specific structure.
func extractQuestionText(body string) (string, bool) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(body), &raw); err != nil {
		return "", false
	}
	for k, v := range raw {
		if s, ok := v.(string); ok && questionFieldNameRe.MatchString(k) && len(s) > 3 {
			return s, true
		}
		if nested, ok := v.(map[string]any); ok {
			for nk, nv := range nested {
				if s, ok := nv.(string); ok && questionFieldNameRe.MatchString(nk) && len(s) > 3 {
					return s, true
				}
			}
		}
	}
	return "", false
}
