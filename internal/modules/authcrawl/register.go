// Package authcrawl (this file): a browser-driven attempt to find and
// submit a REGISTRATION form, mirroring Login's own fill/submit/capture
// machinery for the opposite case -- creating a brand-new account
// rather than authenticating an existing one.
//
// Why this exists: a modern SPA's registration form (Angular/React/Vue)
// almost never does a classic full-page <form action=...> POST --
// submitting fires an in-page fetch()/XHR to the real JSON API
// underneath, which is the ONLY way apischema.FromRequest ever learns
// that endpoint's real shape (see Login's own CapturedRequest doc
// comment for the identical reasoning already established there for
// the login endpoint). Without this, the registration endpoint is
// simply never captured at all, so TestAPIEndpoint's generic "submit a
// stored-XSS/SQLi/... payload into a documented JSON body field" never
// gets a chance to reach it -- a real, common gap: client-side-only
// form validation can reject a dangerous value in the browser while
// the raw API underneath applies no such restriction (confirmed live,
// 2026-10-22, OWASP Juice Shop's own "Client-side XSS Protection"
// challenge: POSTing an unescaped <iframe src="javascript:...">
// directly to /api/Users's email field succeeds outright, with
// zero sanitization, while the Angular registration form's own client-
// side email-format validation would have rejected typing it there).
package authcrawl

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
)

// RegistrationResult mirrors LoginResult's captured-request shape for a
// browser-driven registration-form submission -- see that type's own
// doc comment for why CapturedRequest/RawRequest matter.
type RegistrationResult struct {
	Attempted       bool
	Success         bool
	RegisterURL     string
	Reason          string
	RawRequest      string
	CapturedRequest CapturedRequest
}

// registerPathCandidates mirrors loginPathCandidates for the
// registration case -- a short, curated guess list tried in addition
// to discoveredLinks and the homepage-link fallback, covering a
// classic server-rendered app with no discoverable "Sign up" link on
// whatever page Login() happened to see.
var registerPathCandidates = []string{"/register", "/signup", "/sign-up", "/registration", "/create-account", "/join"}

// registerLinkWordPattern mirrors loginLinkWordPattern for the
// registration case. Deliberately excludes bare "account" (unlike
// login's pattern): a generic "My Account" link is far more likely to
// lead to an existing-account/profile page than a NEW-account signup
// flow, and loginLinkExcludeWordRe already guards the dangerous half of
// that word for login's own pattern -- reusing it here too, rather
// than inventing a parallel exclusion list, since "Delete Account"/
// "Close Account" are exactly as dangerous a false match here.
const registerLinkWordPattern = `sign[\s_-]?up|regist(er|ration)|create[\s_-]?(an?[\s_-]?)?account|new[\s_-]?account|\bjoin\b`

var registerLinkWordRe = regexp.MustCompile(`(?i)` + registerLinkWordPattern)

func registerLinkJSRegexLiteral() string {
	return "/" + registerLinkWordPattern + "/i"
}

// maxMatSelectsPerForm bounds fillMatSelects' own loop -- a real
// registration form has at most a small handful of dropdown-shaped
// required fields (Juice Shop has exactly one, its security question);
// this is pure safety-valve insurance against an unexpected page shape
// looping indefinitely, never expected to bind in practice.
const maxMatSelectsPerForm = 3

// sensitiveSelectWordPattern mirrors apibola.sensitiveActionRe's own
// word list exactly (kept as an independent copy, not a shared import
// -- authcrawl and apibola share no other internals by design, same as
// headerxss/storedxss elsewhere in this project). Found live (2026-10-23,
// a project self-audit fork review): fillOtherRequiredFields/
// fillMatSelects blindly picked the FIRST option of any required
// dropdown with zero semantic awareness -- on a real registration/
// feedback page with an adjacent required "subscription plan"/"account
// type"/payment-method dropdown, that could silently select and submit
// a paid tier or an unintended privilege level, not just a harmless
// default. A dropdown whose own name/id/aria-label matches this pattern
// is skipped entirely (left unfilled) rather than guessed at -- if that
// then blocks the whole submission, that's the same honest "couldn't
// satisfy this form" outcome as any other unmet requirement, never a
// silent wrong guess.
const sensitiveSelectWordPattern = `email|mail|notify|notification|sms|payment|pay|billing|invoice|charge|refund|crypto|wallet|transfer|withdraw|payout|wire`

func sensitiveSelectJSRegexLiteral() string {
	return "/" + sensitiveSelectWordPattern + "/i"
}

// hasTwoPasswordFields is the on-page SIGNAL this file uses to decide
// "this looks like a registration (or password-change) form, not a
// login form": a login page overwhelmingly has exactly ONE password
// field, while a registration form overwhelmingly has a password field
// AND its own confirmation field. Deliberately URL/wording-independent
// -- it works identically whether the page is reached via a guessed
// path, a discovered link, or a clicked homepage control, and whether
// the app itself is a classic server-rendered form or an Angular/React
// SPA route.
func hasTwoPasswordFields(page *rod.Page) bool {
	res, err := page.Timeout(5 * time.Second).Eval(`() => document.querySelectorAll('input[type="password"]').length >= 2`)
	return err == nil && res.Value.Bool()
}

// hasRegistrationFormWithRetry mirrors hasPasswordFieldWithRetry's own
// retry shape (same rationale: a client-rendered form can take a
// moment to appear) but for hasTwoPasswordFields' signal instead.
func hasRegistrationFormWithRetry(page *rod.Page, target string) bool {
	if hasTwoPasswordFields(page) {
		return true
	}
	time.Sleep(passwordFieldRetryDelay)
	if hasTwoPasswordFields(page) {
		return true
	}
	if err := navigate(page, target); err != nil {
		return false
	}
	time.Sleep(1 * time.Second)
	return hasTwoPasswordFields(page)
}

// locateRegisterPage resolves which page to attempt a registration
// against: first any already-discovered link (from Login's own
// DiscoveredLinks -- cheapest, since Login already paid for that page
// load) whose URL reads as registration-shaped, then a short guessed
// path list, then -- last resort -- a homepage visit followed by
// clicking a "Sign up"/"Register" worded control. Mirrors
// locateLoginPage/findLoginPage's own three-tier fallback shape.
func locateRegisterPage(ctx context.Context, page *rod.Page, baseURL string, discoveredLinks []string) (target string, found bool) {
	for _, link := range discoveredLinks {
		if ctx.Err() != nil {
			return "", false
		}
		if !registerLinkWordRe.MatchString(link) || loginLinkExcludeWordRe.MatchString(link) {
			continue
		}
		if err := navigateWithRetry(page, link); err != nil {
			continue
		}
		if hasRegistrationFormWithRetry(page, link) {
			return currentURL(page, link), true
		}
	}

	for _, path := range registerPathCandidates {
		if ctx.Err() != nil {
			return "", false
		}
		t := baseURL + path
		if err := navigateWithRetry(page, t); err != nil {
			continue
		}
		if hasRegistrationFormWithRetry(page, t) {
			return currentURL(page, t), true
		}
	}

	if ctx.Err() != nil {
		return "", false
	}
	if err := navigateWithRetry(page, baseURL); err != nil {
		return "", false
	}
	clicked, err := page.Timeout(pageTimeout).Eval(fmt.Sprintf(`() => {
		const wordRe = %s;
		const dangerWordRe = %s;
		const text = (el) => el.innerText || el.value || el.getAttribute('aria-label') || '';
		const candidates = Array.from(document.querySelectorAll('a, button, input[type="submit"], input[type="button"]'));
		const target = candidates.find(el => {
			const t = text(el);
			return wordRe.test(t) && !dangerWordRe.test(t);
		});
		if (target) { target.click(); return true; }
		return false;
	}`, registerLinkJSRegexLiteral(), loginLinkExcludeJSRegexLiteral()))
	if err != nil || !clicked.Value.Bool() {
		return "", false
	}
	deadline := time.Now().Add(loginOutcomeTimeout)
	for {
		if hasTwoPasswordFields(page) {
			return currentURL(page, baseURL), true
		}
		if time.Now().After(deadline) {
			return "", false
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// randomRegSuffix is a small, unique-enough-per-attempt string for the
// throwaway email/password this file generates -- crypto/rand (not
// time.Now, which could collide across two hosts attempted in the same
// scan within the same timer tick) following this project's existing
// wpplugincve.randomHex precedent, reimplemented locally rather than
// importing an unrelated vuln-module package into authcrawl.
func randomRegSuffix() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// fillMatSelects best-effort fills every Angular Material <mat-select>
// dropdown on the current page with its first real option -- a MAT-
// SELECT is not a native <select> (it's a styled custom element backed
// by an overlay panel of <mat-option> elements appended elsewhere in
// the DOM on open), so a plain `.value = ...` JS assignment can never
// drive it; a real click-to-open, click-the-option sequence is the
// only way. Split into two separate page.Eval calls with a real sleep
// between them -- not one combined call -- because Angular's own
// change-detection/zone.js scheduling needs a genuine event-loop tick
// between "open the panel" and "the options exist in the DOM to click",
// the exact same timing bug authcrawl.TriggerSearchBox's own doc
// comment already documents and fixes for an analogous set-then-act
// sequence. This is real, generic Angular Material handling -- that
// library is used by a large number of real production SPAs, not
// something specific to any one target.
func fillMatSelects(page *rod.Page) {
	for i := 0; i < maxMatSelectsPerForm; i++ {
		opened, err := page.Timeout(3 * time.Second).Eval(fmt.Sprintf(`() => {
			const sensitiveRe = %s;
			const sel = Array.from(document.querySelectorAll('mat-select')).find(s =>
				!s.classList.contains('bbtool-filled') && s.getAttribute('aria-disabled') !== 'true');
			if (!sel) return false;
			sel.classList.add('bbtool-filled');
			const label = sel.id + ' ' + (sel.getAttribute('aria-label') || '') + ' ' + (sel.getAttribute('name') || '');
			if (sensitiveRe.test(label)) return false;
			sel.click();
			return true;
		}`, sensitiveSelectJSRegexLiteral()))
		if err != nil {
			return
		}
		if !opened.Value.Bool() {
			// Either no more unfilled mat-selects at all, or the one just
			// found was skipped for being sensitive-labeled (classList
			// already marks it "bbtool-filled" either way, so the NEXT
			// iteration moves on to a different one rather than retrying
			// the same sensitive one forever) -- keep looping until the
			// cap, not returning immediately, so a sensitive select
			// doesn't block filling OTHER, safe ones after it.
			continue
		}
		time.Sleep(300 * time.Millisecond)
		_, _ = page.Timeout(3 * time.Second).Eval(`() => {
			const opt = document.querySelector('mat-option');
			if (opt) { opt.click(); return true; }
			return false;
		}`)
		time.Sleep(200 * time.Millisecond)
	}
}

// fillOtherRequiredFields generically fills any text input/textarea on
// the page that isn't the email/password fields already handled
// separately -- a registration form's own extra required field (a
// security question's free-text answer, a display name, ...) varies
// per app; a short, honest placeholder string is enough to satisfy a
// "required, non-empty" check without needing to know that field's
// real-world meaning. Real input/change events are dispatched
// (bubbles: true) so an Angular/React/Vue reactive form's own
// validity state actually updates, not just the DOM's raw .value.
func fillOtherRequiredFields(page *rod.Page) {
	_, _ = page.Timeout(pageTimeout).Eval(fmt.Sprintf(`() => {
		const skip = /email|pass(word)?/i;
		const sensitiveRe = %s;
		// isVisible excludes a HIDDEN app-managed field (Juice Shop's own
		// "userId" field -- type="text" with the separate boolean HIDDEN
		// attribute, not type="hidden" -- is the real, live-confirmed case
		// that surfaced this: a plain input[type="text"] selector matched
		// and overwrote it with this function's own placeholder text,
		// turning a valid (often empty-for-anonymous) app-managed value
		// into garbage the backend then rejected, silently killing the
		// whole submission). offsetParent also catches a CSS
		// display:none-hidden field the HTML attribute alone wouldn't.
		const isVisible = (el) => !el.hidden && el.offsetParent !== null;
		document.querySelectorAll('input[type="text"]:not([readonly]):not([disabled]), textarea:not([readonly]):not([disabled])').forEach(el => {
			if (!isVisible(el)) return;
			if (el.value) return;
			if (skip.test(el.name || '') || skip.test(el.id || '')) return;
			el.value = 'bbtool-test-answer';
			el.dispatchEvent(new Event('input', {bubbles: true}));
			el.dispatchEvent(new Event('change', {bubbles: true}));
		});
		document.querySelectorAll('select').forEach(s => {
			if (!isVisible(s)) return;
			if (s.value) return;
			const label = (s.name || '') + ' ' + (s.id || '') + ' ' + (s.getAttribute('aria-label') || '');
			if (sensitiveRe.test(label)) return;
			for (const o of s.options) {
				if (o.value) { s.value = o.value; s.dispatchEvent(new Event('change', {bubbles: true})); break; }
			}
		});
	}`, sensitiveSelectJSRegexLiteral()))
}

// attemptRegistration fills in the registration form found on page
// (email + every password-type field, plus any other required field --
// see fillOtherRequiredFields/fillMatSelects) and submits by clicking
// its form's real submit button, capturing the resulting network
// request exactly the way attemptLogin does for login. The email/
// password used are a throwaway, uniquely-marked pair (randomRegSuffix)
// -- this creates a brand-new, unrelated account, never touches an
// existing session's own credentials, so it carries none of the risk
// htmlform.Input.IsCredentialField's guard exists to prevent elsewhere.
func attemptRegistration(page *rod.Page, registerURL string) (ok bool, reason string, rawRequest string, capturedReq CapturedRequest) {
	if !hasTwoPasswordFields(page) {
		return false, "no registration form (2+ password fields) found when revisiting the register page", "", CapturedRequest{}
	}

	suffix := randomRegSuffix()
	email := fmt.Sprintf("bbtool-reg-%s@bbtool.test", suffix)
	password := "Bb7!" + suffix

	pwEls, err := page.Timeout(pageTimeout).Elements(`input[type="password"]`)
	if err != nil || len(pwEls) < 2 {
		return false, "couldn't locate the password fields to fill", "", CapturedRequest{}
	}
	formScope := func(sel string) (bool, *rod.Element, error) {
		return page.Timeout(5 * time.Second).Has(sel)
	}
	if formEl, ferr := pwEls[0].Timeout(2 * time.Second).ElementByJS(rod.Eval(`() => this.closest('form')`)); ferr == nil && formEl != nil {
		formScope = func(sel string) (bool, *rod.Element, error) {
			return formEl.Timeout(5 * time.Second).Has(sel)
		}
	}
	emailFilled := false
	for _, sel := range usernameSelectors {
		has, el, err := formScope(sel)
		if err != nil || !has {
			continue
		}
		if err := el.Timeout(pageTimeout).Input(email); err == nil {
			emailFilled = true
			break
		}
	}
	if !emailFilled {
		return false, "couldn't find/fill an email field on the registration page", "", CapturedRequest{}
	}

	for _, el := range pwEls {
		if err := el.Timeout(pageTimeout).Input(password); err != nil {
			return false, "couldn't type into a password field: " + err.Error(), "", CapturedRequest{}
		}
	}

	fillMatSelects(page)
	fillOtherRequiredFields(page)

	var captured string
	var liveCaptured CapturedRequest
	var captureMu sync.Mutex
	router := page.HijackRequests()
	router.MustAdd("*", func(h *rod.Hijack) {
		method := h.Request.Method()
		captureMu.Lock()
		already := captured != ""
		captureMu.Unlock()
		if already || method == http.MethodGet || method == http.MethodOptions {
			h.ContinueRequest(&proto.FetchContinueRequest{})
			return
		}
		raw := captureLoginRequest(h.Request)
		captureMu.Lock()
		if captured == "" {
			captured = raw
			liveCaptured = CapturedRequest{
				Method:      method,
				URL:         h.Request.URL().String(),
				ContentType: hijackContentType(h.Request),
				Body:        h.Request.Body(),
			}
		}
		captureMu.Unlock()
		h.ContinueRequest(&proto.FetchContinueRequest{})
	})
	go router.Run()
	defer func() { _ = router.Stop() }()

	// Prefer clicking a real submit button over the form's own submit()
	// -- same reasoning as attemptLogin's identical choice (a JS-driven
	// SPA's onSubmit handler never runs from a bare form.submit() call).
	submitted, err := page.Timeout(pageTimeout).Eval(`() => {
		const pwFields = document.querySelectorAll('input[type="password"]');
		if (pwFields.length < 2) return false;
		const form = pwFields[0].form;
		const belongsToForm = (b) => form && (b.form === form || (form.id && b.getAttribute('form') === form.id));
		const wordRe = /sign\s?up|regist(er|ration)|create\s?an?\s?account|\bjoin\b/i;
		const candidates = Array.from(document.querySelectorAll('button, input[type="submit"]'));
		let target = candidates.find(b => belongsToForm(b) && wordRe.test(b.innerText || b.value || '') && !b.disabled);
		if (!target) target = candidates.find(b => belongsToForm(b) && !b.disabled);
		if (!target) target = candidates.find(b => wordRe.test(b.innerText || b.value || ''));
		if (target) { target.click(); return true; }
		if (form) { form.requestSubmit ? form.requestSubmit() : form.submit(); return true; }
		return false;
	}`)
	if err != nil {
		return false, "couldn't submit the form: " + err.Error(), "", CapturedRequest{}
	}
	if !submitted.Value.Bool() {
		return false, "no registration submit button/form found", "", CapturedRequest{}
	}

	// No reliable post-submit DOM signal (unlike login's own password-
	// field-disappears heuristic): a successful registration commonly
	// just shows a toast and redirects to the login page, which varies
	// far more across real apps -- poll for the capture itself landing
	// instead, bounded the same as login's own outcome wait.
	deadline := time.Now().Add(loginOutcomeTimeout)
	for {
		captureMu.Lock()
		done := captured != ""
		captureMu.Unlock()
		if done || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	captureMu.Lock()
	raw := captured
	reqOut := liveCaptured
	captureMu.Unlock()

	if raw == "" {
		return false, "submitted the registration form but no network request was observed", "", CapturedRequest{}
	}
	return true, "registration form submitted, request captured", raw, reqOut
}

// AttemptRegistration opens its own tab, locates a registration page
// (preferring discoveredLinks -- typically Login's own
// LoginResult.DiscoveredLinks -- over a guessed search), and submits a
// throwaway account. See the package doc comment at the top of this
// file for why this exists: feeding the captured request into
// apischema (with IsRegistrationSubmission=true) is what lets the
// scan's injection-testing battery reach a modern SPA's real
// registration API at all.
func (b *Browser) AttemptRegistration(ctx context.Context, baseURL string, discoveredLinks []string) RegistrationResult {
	page, release, err := b.openPage(ctx)
	if err != nil {
		return RegistrationResult{}
	}
	defer release()

	target, found := locateRegisterPage(ctx, page, baseURL, discoveredLinks)
	if !found {
		return RegistrationResult{Attempted: false, Reason: "no registration page found"}
	}

	ok, reason, rawRequest, capturedReq := attemptRegistration(page, target)
	return RegistrationResult{
		Attempted:       true,
		Success:         ok,
		RegisterURL:     target,
		Reason:          reason,
		RawRequest:      rawRequest,
		CapturedRequest: capturedReq,
	}
}
