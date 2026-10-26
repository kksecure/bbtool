// Package authcrawl (this file): a browser-driven attempt to find and
// submit a free-text MESSAGE form (a contact/feedback/review form's own
// comment/message field) -- the same architectural gap register.go
// closes for account registration, applied to the other common "an
// Angular/React/Vue reactive form fires its own JSON XHR on submit"
// shape: a stored-XSS-testable comment field this project's crawl would
// otherwise never see a real captured endpoint for at all.
//
// Also handles the one extra obstacle this form shape commonly has that
// a plain registration form doesn't: a "weak" CAPTCHA whose own
// challenge is rendered as plain, readable DOM text (a short arithmetic
// expression, e.g. "2-9+2") rather than an actual image/audio puzzle --
// solved generically by reading that text and evaluating it, never by
// anything specific to one target. A REAL captcha (an opaque image with
// no human-readable text anywhere in the DOM) correctly yields nothing
// here, and this capture attempt then correctly fails rather than
// guessing -- the same honest-absence convention every other best-
// effort check in this project already follows.
package authcrawl

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
)

// MessageFormResult mirrors RegistrationResult's captured-request shape
// for a browser-driven message-form submission.
type MessageFormResult struct {
	Attempted       bool
	Success         bool
	FormURL         string
	Reason          string
	RawRequest      string
	CapturedRequest CapturedRequest
}

// messageFormPathCandidates mirrors registerPathCandidates for this
// form shape.
var messageFormPathCandidates = []string{"/contact", "/feedback", "/support", "/contact-us", "/get-in-touch", "/reviews"}

// messageFormLinkWordPattern mirrors registerLinkWordPattern for this
// form shape -- a contact/feedback/support/review-worded link.
const messageFormLinkWordPattern = `contact|feedback|support|get[\s_-]?in[\s_-]?touch|\breview`

var messageFormLinkWordRe = regexp.MustCompile(`(?i)` + messageFormLinkWordPattern)

func messageFormLinkJSRegexLiteral() string {
	return "/" + messageFormLinkWordPattern + "/i"
}

// weakCaptchaExprRe matches a short, all-positive arithmetic expression
// (e.g. "2-9+2", "7*3-1") -- the shape of a classic "solve this to
// prove you're human" math CAPTCHA challenge when its own text is
// readable in the DOM. Deliberately only positive terms (no leading/
// embedded unary minus): a real-world weak-math-captcha generator
// overwhelmingly produces this shape (confirmed directly against OWASP
// Juice Shop's own real generator, routes/captcha.ts: random terms 1-10
// joined by +/-/* -- never a negative term), and handling signed terms
// too would need a meaningfully more complex tokenizer for a case this
// project has no real evidence ever occurs.
var weakCaptchaExprRe = regexp.MustCompile(`^\s*\d+(\s*[-+*/]\s*\d+){1,8}\s*$`)

var weakCaptchaTokenRe = regexp.MustCompile(`\d+|[-+*/]`)

// evalSimpleArithmetic evaluates a weakCaptchaExprRe-validated left-to-
// right arithmetic expression with standard operator precedence (*//
// before +-) -- the same semantics a classic math CAPTCHA's own
// generator expects (confirmed against Juice Shop's own `eval(expression)`
// -- a flat left-to-right expression, standard JS/arithmetic precedence
// applies). Deliberately NOT a general expression evaluator: the caller
// MUST validate the input against weakCaptchaExprRe first (attemptMessageForm
// does, via fillWeakCaptchaIfPresent), so this only ever tokenizes
// digits/whitespace/+-*/ characters from already-validated text -- never
// arbitrary untrusted input evaluated unsafely.
// maxSafeIntermediateValue bounds every intermediate/final value this
// function ever produces to float64's own exact-integer range (2^53) --
// a real weak-math-captcha generator only ever uses small, few-term
// values (confirmed against Juice Shop's own: terms 1-10), but
// weakCaptchaExprRe's own up-to-8-chained-operators ceiling allows a
// pathological input (e.g. 8 chained multiplications of 5-digit terms)
// to exceed that range -- int(math.Round(x)) on an out-of-range float is
// implementation-defined per the Go spec, not a panic, but a silently
// wrong answer, which would then get typed into the real captcha field
// as garbage. Rejecting (returning false) rather than guessing is the
// same honest-absence convention every other best-effort check in this
// file already follows.
const maxSafeIntermediateValue = 1 << 53

func evalSimpleArithmetic(expr string) (int, bool) {
	if !weakCaptchaExprRe.MatchString(expr) {
		return 0, false
	}
	tokens := weakCaptchaTokenRe.FindAllString(expr, -1)
	if len(tokens) == 0 || len(tokens)%2 == 0 {
		return 0, false
	}
	nums := make([]float64, 0, (len(tokens)+1)/2)
	ops := make([]byte, 0, len(tokens)/2)
	for i, tok := range tokens {
		if i%2 == 0 {
			n, err := strconv.ParseFloat(tok, 64)
			if err != nil || math.Abs(n) > maxSafeIntermediateValue {
				return 0, false
			}
			nums = append(nums, n)
		} else {
			ops = append(ops, tok[0])
		}
	}
	for i := 0; i < len(ops); {
		switch ops[i] {
		case '*':
			nums[i] = nums[i] * nums[i+1]
		case '/':
			if nums[i+1] == 0 {
				return 0, false
			}
			nums[i] = nums[i] / nums[i+1]
		default:
			i++
			continue
		}
		if math.Abs(nums[i]) > maxSafeIntermediateValue {
			return 0, false
		}
		nums = append(nums[:i+1], nums[i+2:]...)
		ops = append(ops[:i], ops[i+1:]...)
	}
	total := nums[0]
	for i, op := range ops {
		if op == '+' {
			total += nums[i+1]
		} else {
			total -= nums[i+1]
		}
		if math.Abs(total) > maxSafeIntermediateValue {
			return 0, false
		}
	}
	return int(math.Round(total)), true
}

// hasTextareaFormWithRetry is this file's on-page SIGNAL for "this looks
// like a message/comment form" -- a visible, non-hidden <textarea> is a
// strong, generic marker for a free-text comment/message/review field,
// independent of URL/wording and of whether the app is a classic
// server-rendered form or an Angular/React/Vue SPA route.
func hasVisibleTextarea(page *rod.Page) bool {
	res, err := page.Timeout(5 * time.Second).Eval(`() => Array.from(document.querySelectorAll('textarea')).some(t => {
		const r = t.getBoundingClientRect();
		return r.width > 0 && r.height > 0 && !t.disabled && !t.readOnly;
	})`)
	return err == nil && res.Value.Bool()
}

func hasTextareaFormWithRetry(page *rod.Page, target string) bool {
	if hasVisibleTextarea(page) {
		return true
	}
	time.Sleep(passwordFieldRetryDelay)
	if hasVisibleTextarea(page) {
		return true
	}
	if err := navigate(page, target); err != nil {
		return false
	}
	time.Sleep(1 * time.Second)
	return hasVisibleTextarea(page)
}

// locateMessageFormPage mirrors locateRegisterPage's own three-tier
// fallback shape (discoveredLinks, then a guessed path list, then a
// homepage click) for this form shape.
func locateMessageFormPage(ctx context.Context, page *rod.Page, baseURL string, discoveredLinks []string) (target string, found bool) {
	for _, link := range discoveredLinks {
		if ctx.Err() != nil {
			return "", false
		}
		if !messageFormLinkWordRe.MatchString(link) || loginLinkExcludeWordRe.MatchString(link) {
			continue
		}
		if err := navigateWithRetry(page, link); err != nil {
			continue
		}
		if hasTextareaFormWithRetry(page, link) {
			return currentURL(page, link), true
		}
	}

	for _, path := range messageFormPathCandidates {
		if ctx.Err() != nil {
			return "", false
		}
		t := baseURL + path
		if err := navigateWithRetry(page, t); err != nil {
			continue
		}
		if hasTextareaFormWithRetry(page, t) {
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
	}`, messageFormLinkJSRegexLiteral(), loginLinkExcludeJSRegexLiteral()))
	if err != nil || !clicked.Value.Bool() {
		return "", false
	}
	deadline := time.Now().Add(loginOutcomeTimeout)
	for {
		if hasVisibleTextarea(page) {
			return currentURL(page, baseURL), true
		}
		if time.Now().After(deadline) {
			return "", false
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// fillRangeSliders best-effort "touches" every visible, enabled native
// range slider on the page (a rating widget being the common real-world
// case -- Angular Material's own mat-slider, confirmed live, wraps a
// REAL input[type="range"] under matSliderThumb) by dispatching real
// input/change events at its current value. This matters even when the
// slider's OWN displayed value already looks fine (e.g. sitting at its
// declared min): a framework's two-way binding (Angular's [(ngModel)],
// confirmed live against OWASP Juice Shop's own rating control, which
// defaults its OWN internal model to 0 regardless of what the native
// element's min attribute happens to display) only updates its
// internal state in response to a REAL input/change event, never by
// reading the DOM element's value on its own -- a slider that LOOKS
// already at a valid value can still leave required state un-set,
// exactly the live-confirmed cause of a stuck-disabled submit button
// this fixes. The native value setter (not a bare assignment) is used
// so a framework that overrides the plain .value property (React's own
// synthetic input tracking is the well-known case) still sees the
// update -- harmless, and already correct, for Angular/Vue either way.
func fillRangeSliders(page *rod.Page) {
	_, _ = page.Timeout(pageTimeout).Eval(`() => {
		const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
		document.querySelectorAll('input[type="range"]').forEach(el => {
			if (el.disabled || el.hidden || el.offsetParent === null) return;
			const min = el.min !== '' ? Number(el.min) : 0;
			const value = el.value !== '' ? Number(el.value) : min;
			setter.call(el, String(value || min || 1));
			el.dispatchEvent(new Event('input', {bubbles: true}));
			el.dispatchEvent(new Event('change', {bubbles: true}));
		});
	}`)
}

// fillWeakCaptchaIfPresent best-effort reads any CAPTCHA-labeled
// element's own text (matched generically by aria-label/id/class
// containing "captcha", not any one app's exact markup), and -- only
// when that text is itself a readable arithmetic expression (see
// weakCaptchaExprRe) -- evaluates it and fills the paired CAPTCHA-
// labeled <input>/<textarea> with the answer. No-op (silently) when no
// such element exists, or its text isn't a plain arithmetic expression
// (a real CAPTCHA's own image/audio challenge has no readable text at
// all) -- this never blocks or fails the caller, only helps when it
// safely can.
func fillWeakCaptchaIfPresent(page *rod.Page) {
	// Collects EVERY candidate element's text (not just the first match)
	// -- a captcha-labeled page commonly ALSO has a plain descriptive
	// label (e.g. a "CAPTCHA:" caption) whose own id/class/aria-label
	// also contains "captcha" but whose text obviously isn't the
	// expression itself. Found live (2026-10-22, OWASP Juice Shop's real
	// contact form): its own ".captcha-label" caption element (text
	// "CAPTCHA:") sorts BEFORE the real "#captcha" expression element in
	// DOM order, so returning on the first non-input match picked the
	// caption, not the expression -- silently never solving a real,
	// solvable captcha. Deciding which candidate text is actually an
	// expression is done in Go (evalSimpleArithmetic/weakCaptchaExprRe),
	// not by guessing further in JS.
	res, err := page.Timeout(3 * time.Second).Eval(`() => {
		const els = Array.from(document.querySelectorAll('[aria-label*="captcha" i], [id*="captcha" i], [class*="captcha" i]'));
		const texts = [];
		for (const el of els) {
			const tag = el.tagName.toLowerCase();
			if (tag === 'input' || tag === 'textarea') continue;
			const t = (el.innerText || el.textContent || '').trim();
			if (t) texts.push(t);
		}
		return JSON.stringify(texts);
	}`)
	if err != nil {
		return
	}
	var candidates []string
	if jsonErr := json.Unmarshal([]byte(res.Value.Str()), &candidates); jsonErr != nil {
		return
	}
	var answer int
	found := false
	for _, c := range candidates {
		if a, ok := evalSimpleArithmetic(strings.TrimSpace(c)); ok {
			answer, found = a, true
			break
		}
	}
	if !found {
		return
	}
	_, _ = page.Timeout(3*time.Second).Eval(`(ans) => {
		const els = Array.from(document.querySelectorAll('[aria-label*="captcha" i], [id*="captcha" i], [class*="captcha" i]'));
		const el = els.find(e => e.tagName.toLowerCase() === 'input' || e.tagName.toLowerCase() === 'textarea');
		if (!el) return false;
		el.value = ans;
		el.dispatchEvent(new Event('input', {bubbles: true}));
		el.dispatchEvent(new Event('change', {bubbles: true}));
		return true;
	}`, strconv.Itoa(answer))
}

// attemptMessageForm fills in the message/comment textarea found on
// page (plus any other required field -- fillMatSelects/
// fillOtherRequiredFields, both already generic and shared with
// register.go -- and a weak, DOM-readable CAPTCHA if present) and
// submits by clicking its form's real submit button, capturing the
// resulting network request exactly the way attemptRegistration does.
func attemptMessageForm(page *rod.Page, formURL string) (ok bool, reason string, rawRequest string, capturedReq CapturedRequest) {
	if !hasVisibleTextarea(page) {
		return false, "no message/comment form (textarea) found when revisiting the page", "", CapturedRequest{}
	}

	message := "bbtool test message " + randomRegSuffix()
	filled, err := page.Timeout(pageTimeout).Eval(`(msg) => {
		const ta = Array.from(document.querySelectorAll('textarea')).find(t => {
			const r = t.getBoundingClientRect();
			return r.width > 0 && r.height > 0 && !t.disabled && !t.readOnly;
		});
		if (!ta) return false;
		ta.value = msg;
		ta.dispatchEvent(new Event('input', {bubbles: true}));
		ta.dispatchEvent(new Event('change', {bubbles: true}));
		return true;
	}`, message)
	if err != nil || !filled.Value.Bool() {
		return false, "couldn't find/fill a message/comment field", "", CapturedRequest{}
	}

	fillMatSelects(page)
	fillRangeSliders(page)
	fillWeakCaptchaIfPresent(page)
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

	submitted, err := page.Timeout(pageTimeout).Eval(`() => {
		const ta = Array.from(document.querySelectorAll('textarea')).find(t => {
			const r = t.getBoundingClientRect();
			return r.width > 0 && r.height > 0;
		});
		if (!ta) return false;
		const form = ta.form;
		const belongsToForm = (b) => form && (b.form === form || (form.id && b.getAttribute('form') === form.id));
		const wordRe = /submit|send\b|post\b/i;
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
		return false, "no submit button/form found", "", CapturedRequest{}
	}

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
		return false, "submitted the message form but no network request was observed", "", CapturedRequest{}
	}
	return true, "message form submitted, request captured", raw, reqOut
}

// AttemptMessageForm opens its own tab, locates a message/comment form
// page (preferring discoveredLinks over a guessed search, same as
// AttemptRegistration), and submits a harmless test message. See the
// package doc comment at the top of this file for why.
func (b *Browser) AttemptMessageForm(ctx context.Context, baseURL string, discoveredLinks []string) MessageFormResult {
	page, release, err := b.openPage(ctx)
	if err != nil {
		return MessageFormResult{}
	}
	defer release()

	target, found := locateMessageFormPage(ctx, page, baseURL, discoveredLinks)
	if !found {
		return MessageFormResult{Attempted: false, Reason: "no message/comment form found"}
	}

	ok, reason, rawRequest, capturedReq := attemptMessageForm(page, target)
	return MessageFormResult{
		Attempted:       true,
		Success:         ok,
		FormURL:         target,
		Reason:          reason,
		RawRequest:      rawRequest,
		CapturedRequest: capturedReq,
	}
}
