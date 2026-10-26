package authcrawl

import (
	"time"

	"github.com/go-rod/rod"
)

// maxActionButtonClicksPerPage bounds how many generic candidate
// buttons get clicked per page -- a pure resource/blast-radius valve
// (every click potentially fires a real network request this scan then
// has to process), not a precision mechanism; the actual safety
// filtering is the dangerous-word exclusion inside
// triggerActionButtonsJS itself.
const maxActionButtonClicksPerPage = 8

// triggerActionButtonsJS finds and clicks every GENERIC clickable
// element on the page, not just ones matching a specific, finite set of
// expected action words. Found live (2026-10-19, the real Intigriti
// "Halloween Store" challenge): this app's own "Add to bag" and
// "Apply" [coupon] buttons are both bare <button type="button">
// elements with no <form> ancestor at all, driven purely by a JS click
// listener -- the identical "doesn't exist in any form-submission shape
// at all" gap TriggerSearchBox/revealFileInputJS already solved for a
// search icon and an upload-reveal button specifically. Rather than add
// yet another narrow word-list for THIS one app's own wording (the same
// gap would just recur for the next site's own "Join the waitlist"/
// "RSVP"/"Follow"/"Claim" button), this clicks EVERY visible, enabled
// element that LOOKS clickable -- either structurally (a real
// button/[role=button]/bare-anchor/[onclick]-attribute element) OR
// purely visually (ANY other element -- a <div>/<span>/<li> a framework
// styled with CSS cursor:pointer and wired up with a plain
// addEventListener, which carries none of those structural markers at
// all) -- that isn't already covered by another mechanism (inside a
// <form> -- FillAndSubmitForms already handles that shape; wrapping a
// MORE specific native-clickable descendant -- clicking that descendant
// directly is more precise and avoids double-firing the same logical
// action twice) and isn't in the page's own shared chrome (header/nav/
// footer/aside -- see revealFileInputJS's own isChrome reasoning),
// excluding only a short list of genuinely destructive/irreversible/
// session-ending action words (delete, pay, checkout, logout, ...) that
// must never be clicked blind. Safety here comes from the EXCLUSION
// list, not a required inclusion match -- the opposite of every other
// trigger-finder in this package, deliberately: an open-ended "click
// anything that looks clickable" sweep is what's actually needed to
// reach a modern SPA's bare, non-<form>, framework-click-handler-driven
// actions in general (structurally marked OR purely CSS-styled), not
// just the specific ones this project has happened to see before.
const triggerActionButtonsJS = `(maxClicks) => {
	const isChrome = e => !!e.closest('header, nav, footer, aside, [role="banner"], [role="navigation"], [role="contentinfo"], [role="complementary"]');
	const dangerousRe = /delete|remove|cancel|checkout|\bpay\b|payment|purchase|buy\s*now|place\s*order|confirm\s*order|submit\s*order|order\s*now|log\s*-?out|sign\s*-?out|unsubscribe|deactivat|close\s*account|withdraw|transfer|donate|\bcharge\b|refund/i;
	const isUsable = (el) => {
		if (!el || el.disabled) return false;
		const r = el.getBoundingClientRect();
		if (r.width <= 0 || r.height <= 0) return false;
		const style = window.getComputedStyle(el);
		return style.visibility !== 'hidden' && style.display !== 'none';
	};
	// Found live (2026-10-20, the real Intigriti "Halloween Store"
	// challenge): this app's own coupon-code <input> sits right next to
	// its formless "Apply" button (the exact shape this file's own doc
	// comment already documents for the button itself), and the button's
	// own click handler no-ops when that input is still empty -- so a
	// blind click never fires a real network request at all, and the
	// coupon-apply endpoint's shape never gets captured for anything
	// downstream (couponabuse included) to test. Generic, not specific
	// to a "coupon" field: fills EVERY empty, visible, enabled, formless
	// text-like input on the page with a plausible throwaway value
	// BEFORE the click sweep below runs, so whichever one of them a
	// nearby button's handler actually reads is non-empty when clicked.
	// Never touches a field that already has a value (a real session's
	// own pre-filled data, or one FillAndSubmitForms already handled
	// inside a <form>) -- same "never overwrite a real value" discipline
	// htmlform.SyntheticValue() already follows. The exact value doesn't
	// need to be realistic (downstream HTTP-level modules like
	// couponabuse retry the real endpoint shape this discovers with
	// their own real logic/codes) -- it only needs to be non-empty so
	// the button's OWN client-side guard lets the real request through.
	const fillableInputs = Array.from(document.querySelectorAll('input, textarea')).filter(el => {
		if (el.closest('form')) return false;
		if (isChrome(el)) return false;
		if (!isUsable(el)) return false;
		if (el.value) return false;
		const type = (el.tagName === 'TEXTAREA') ? 'textarea' : (el.getAttribute('type') || 'text').toLowerCase();
		return type === 'text' || type === 'search' || type === 'textarea';
	});
	for (const el of fillableInputs) {
		try {
			el.value = 'test';
			el.dispatchEvent(new Event('input', {bubbles: true}));
			el.dispatchEvent(new Event('change', {bubbles: true}));
		} catch (err) {}
	}
	const textOf = e => {
		const own = (e.innerText || e.getAttribute('aria-label') || e.title || '').toString();
		const data = Array.from(e.attributes).filter(a => a.name.startsWith('data-')).map(a => a.name + '=' + a.value).join(' ');
		const cls = (e.className && e.className.toString) ? e.className.toString() : '';
		return own + ' ' + data + ' ' + cls;
	};
	const isStructurallyClickable = e => {
		const tag = e.tagName;
		return tag === 'BUTTON' || tag === 'A' || e.getAttribute('role') === 'button' || e.hasAttribute('onclick');
	};
	// Every element on the page is the candidate pool -- not just a
	// fixed tag list -- since a framework can make literally any
	// element clickable via CSS + an attached listener with zero
	// structural marker of its own. isStructurallyClickable above is
	// tried first (cheap, no style computation); getComputedStyle (the
	// one per-element cost that matters at scale) only runs for an
	// element that didn't already qualify that way.
	const candidates = Array.from(document.querySelectorAll('*')).filter(e => {
		if (!isStructurallyClickable(e) && window.getComputedStyle(e).cursor !== 'pointer') return false;
		if (!isUsable(e)) return false;
		if (isChrome(e)) return false;
		if (e.closest('form')) return false;
		// A container that merely WRAPS a more specific native-clickable
		// descendant (e.g. a cursor:pointer <div> around its own real
		// <button>) is skipped in favor of that descendant -- clicking
		// the descendant directly is more precise and avoids firing the
		// same logical action twice from one visual control.
		if (e.querySelector('button, a, [role="button"], [onclick]')) return false;
		if (dangerousRe.test(textOf(e))) return false;
		if (e.tagName === 'A') {
			const href = (e.getAttribute('href') || '').trim().toLowerCase();
			if (!(href === '' || href === '#' || href.startsWith('javascript:'))) return false;
		}
		return true;
	});
	let clicked = 0;
	for (const e of candidates) {
		if (clicked >= maxClicks) break;
		try { e.click(); clicked++; } catch (err) {}
	}
	return clicked;
}`

// TriggerActionButtons clicks up to maxActionButtonClicksPerPage
// generic, non-<form>, non-chrome, non-destructive-sounding buttons/
// links/role=button elements on page -- see triggerActionButtonsJS's
// own doc comment for the full reasoning. Every click happens inside
// the SAME in-page eval (not one Go-side Eval call per candidate), so
// an element a PREVIOUS click in the same sweep already caused to
// disappear/rerender doesn't throw a stale-reference error. Any
// resulting real POST/fetch call is picked up automatically by this
// page's already-active network hijack (see Crawl's own CapturedRequest
// plumbing), exactly like FillAndSubmitForms/TriggerSearchBox. Returns
// the number of elements actually clicked, purely for a caller's own
// logging.
func TriggerActionButtons(page *rod.Page) int {
	res, err := page.Timeout(5*time.Second).Eval(triggerActionButtonsJS, maxActionButtonClicksPerPage)
	if err != nil {
		return 0
	}
	n := res.Value.Int()
	if n > 0 {
		// A real app-level HTTP call takes a moment to actually fire and
		// be seen by the hijack router -- same best-effort settle wait
		// FillAndSubmitForms/TriggerSearchBox already use.
		time.Sleep(1500 * time.Millisecond)
	}
	return n
}
