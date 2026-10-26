package authcrawl

import (
	"time"

	"github.com/go-rod/rod"
)

// revealSearchBoxJS finds a usable search-shaped <input> if one is
// already visible on the page, or reveals one by clicking a plausible
// "open search" icon trigger otherwise -- the identical "doesn't exist
// in the DOM's effective, usable state until you click something"
// pattern uploadtest.revealFileInputJS already handles for file-upload
// triggers (a styled icon button that unhides a native control rather
// than one sitting in the DOM already). Returns "already-usable",
// "clicked-trigger", or "no-trigger-found" so the Go caller knows
// whether a settle-wait is needed before the input can actually be
// filled.
//
// Confirmed live (2026-10-14) against OWASP Juice Shop's own
// mat-search-bar component: a <button aria-label="Open search"> with
// no visible text at all (just a <mat-icon>search</mat-icon> child)
// reveals a <input> with NO <form> ancestor whatsoever -- before this,
// this project had no way to discover or interact with that input at
// all, for ANY target using this extremely common "icon reveals a
// hidden search box" UI convention, not just Juice Shop. See
// TriggerSearchBox's own doc comment for what firing the resulting
// search actually unlocks.
const revealSearchBoxJS = `() => {
	const isUsable = (el) => {
		if (!el || el.disabled) return false;
		const r = el.getBoundingClientRect();
		if (r.width <= 0 || r.height <= 0) return false;
		const style = window.getComputedStyle(el);
		return style.visibility !== 'hidden' && style.display !== 'none';
	};
	const looksLikeSearchInput = (el) => {
		const type = (el.type || '').toLowerCase();
		if (type === 'hidden' || type === 'password' || type === 'file' || type === 'submit' || type === 'button') return false;
		if (type === 'search') return true;
		const hint = ((el.name || '') + ' ' + (el.id || '') + ' ' + (el.placeholder || '') + ' ' + (el.getAttribute('aria-label') || '')).toLowerCase();
		return /search|\bq\b|query|\bfind\b|lookup/.test(hint);
	};
	const already = Array.from(document.querySelectorAll('input')).find(el => isUsable(el) && looksLikeSearchInput(el));
	if (already) return 'already-usable';

	const wordRe = /\bsearch\b|\bfind\b|\blookup\b|magnify|magnifier/i;
	const textOf = (e) => {
		const own = (e.innerText || e.getAttribute('aria-label') || e.title || '').toString();
		const imgAlts = Array.from(e.querySelectorAll('img[alt]')).map(i => i.getAttribute('alt') || '').join(' ');
		const iconText = Array.from(e.querySelectorAll('mat-icon, i, svg, span')).map(i => i.textContent || '').join(' ');
		const cls = (e.className && e.className.toString) ? e.className.toString() : '';
		return own + ' ' + imgAlts + ' ' + iconText + ' ' + cls;
	};
	const candidates = Array.from(document.querySelectorAll('button, a, [role="button"]')).filter(e => {
		if (e.tagName !== 'A') return true;
		const href = (e.getAttribute('href') || '').trim().toLowerCase();
		return href === '' || href === '#' || href.startsWith('javascript:');
	});
	const trigger = candidates.find(e => wordRe.test(textOf(e)));
	if (!trigger) return 'no-trigger-found';
	trigger.click();
	return 'clicked-trigger';
}`

// findSearchInputJS is shared by setSearchValueJS/submitSearchBoxJS so
// both locate the exact same element the exact same way.
//
// relaxed, when true (TriggerSearchBox's own caller only ever sets
// this after revealSearchBoxJS itself just clicked a search-labeled
// trigger, never for an input that was "already usable" with no click
// at all), falls back to ANY visible input at all when no input's own
// name/id/placeholder/aria-label looks search-shaped -- the strict
// name-hint match is tried FIRST regardless and always wins when it
// matches; this is a fallback, not a replacement. Found live
// (2026-10-14): OWASP Juice Shop's own real search <input> (confirmed
// directly via a live DOM dump, not assumed) carries NO name, id,
// placeholder, or aria-label at all -- it's identifiable only by
// CONTEXT (revealed by the one button whose own aria-label/icon text
// says "search"), not by any attribute of its own. Requiring a strict
// hint on the fill step as well as the reveal step made this -- and
// any other real-world input following the identical "icon triggers
// a context-only input" convention -- completely invisible to this
// package even though the reveal half worked correctly.
const findSearchInputJS = `
	const isUsable = (el) => {
		if (!el || el.disabled) return false;
		const r = el.getBoundingClientRect();
		if (r.width <= 0 || r.height <= 0) return false;
		const style = window.getComputedStyle(el);
		return style.visibility !== 'hidden' && style.display !== 'none';
	};
	const looksLikeSearchInput = (el) => {
		const type = (el.type || '').toLowerCase();
		if (type === 'hidden' || type === 'password' || type === 'file' || type === 'submit' || type === 'button') return false;
		if (type === 'search') return true;
		const hint = ((el.name || '') + ' ' + (el.id || '') + ' ' + (el.placeholder || '') + ' ' + (el.getAttribute('aria-label') || '')).toLowerCase();
		return /search|\bq\b|query|\bfind\b|lookup/.test(hint);
	};
	const inputs = Array.from(document.querySelectorAll('input'));
	let searchInput = inputs.find(i => isUsable(i) && looksLikeSearchInput(i));
	if (!searchInput && relaxed) {
		searchInput = inputs.find(i => isUsable(i) && (i.type || '').toLowerCase() !== 'hidden' && (i.type || '').toLowerCase() !== 'password' && (i.type || '').toLowerCase() !== 'file');
	}
`

// setSearchValueJS fills the (by now usable) search input the exact
// same way fillOtherFormFields already fills every other synthetic
// form field -- native property setter + input/change events, so a
// framework's own two-way binding (Angular's [(ngModel)], React's
// controlled-input setState, Vue's v-model) picks up the change
// identically to a real keystroke. Deliberately does NOT also dispatch
// a keyup Enter here -- see submitSearchBoxJS's own doc comment for
// why that must be a SEPARATE call, not appended to this same one.
// Takes term/relaxed as real JS arguments (go-rod's Eval call passes
// them through, not interpolated into the script source).
var setSearchValueJS = `(term, relaxed) => {` + findSearchInputJS + `
	if (!searchInput) return false;
	searchInput.focus();
	const proto = Object.getPrototypeOf(searchInput);
	const desc = Object.getOwnPropertyDescriptor(proto, 'value');
	if (desc && desc.set) { desc.set.call(searchInput, term); } else { searchInput.value = term; }
	searchInput.dispatchEvent(new Event('input', { bubbles: true }));
	searchInput.dispatchEvent(new Event('change', { bubbles: true }));
	return true;
}`

// submitSearchBoxJS dispatches a keyup Enter (then blur) on the same
// search input setSearchValueJS just filled, covering an app that only
// searches on explicit submit rather than live-as-you-type.
//
// Found live (2026-10-14, OWASP Juice Shop): this MUST be its own,
// separate page.Eval call, made only after yielding back to the
// browser's own event loop (TriggerSearchBox's own brief sleep between
// the two calls) -- confirmed directly: dispatching 'input'/'change'
// and the keyup Enter back-to-back inside ONE synchronous script
// (the original, single-call version of this function) reliably
// produced a navigation to "/#/search?q=" (EMPTY query) even though
// the DOM input's own .value was correctly "apple" a moment later.
// Root cause: Juice Shop's real (keyup.enter)="onEnterring(input.value)"
// handler's own value read apparently observes a stale/pre-update
// state when the two events are dispatched synchronously in the same
// call stack, but reads the correct, just-set value once a real
// browser event-loop tick (zone.js's own change-detection scheduling)
// has had a chance to run in between -- exactly the class of
// synchronous-dispatch assumption this project has been burned by
// before (see fillOtherFormFields' own various dispatch-ordering notes).
var submitSearchBoxJS = `(relaxed) => {` + findSearchInputJS + `
	if (!searchInput) return false;
	searchInput.dispatchEvent(new KeyboardEvent('keyup', { bubbles: true, key: 'Enter', code: 'Enter', keyCode: 13, which: 13 }));
	searchInput.dispatchEvent(new Event('blur', { bubbles: true }));
	return true;
}`

// TriggerSearchBox reveals (if needed) and fires an icon-triggered
// search box on page with term, so whatever real request the app's own
// live-search/search-submit logic makes gets captured by the existing
// CDP XHR/Fetch hijack -- feeding every downstream vuln check (blind
// SQLi, reflected/stored XSS, SSRF, SSTI, ...) exactly like any other
// captured request, with zero further plumbing needed. Returns
// whether a usable search input was found and filled at all; it does
// NOT itself wait for or confirm that a real network request actually
// followed -- that's the existing capture pipeline's job, same as
// every other real interaction this package drives.
//
// Found live (2026-10-14, OWASP Juice Shop): its own product-search
// endpoint (/rest/products/search) -- and the real, confirmed UNION-
// based SQL injection and reflected-content vulnerabilities on it --
// had ZERO coverage from anything in this project, because the search
// <input> has no <form> ancestor at all and sits invisible until an
// icon button is clicked; this is a common real-world UI convention,
// not Juice-Shop-specific, so the gap applied to any target using it.
func TriggerSearchBox(page *rod.Page, term string) bool {
	res, err := page.Timeout(3 * time.Second).Eval(revealSearchBoxJS)
	if err != nil {
		return false
	}
	relaxed := false
	switch res.Value.Str() {
	case "no-trigger-found":
		return false
	case "clicked-trigger":
		relaxed = true
		_ = page.Timeout(3 * time.Second).WaitStable(300 * time.Millisecond)
	}
	fillRes, ferr := page.Timeout(3 * time.Second).Eval(setSearchValueJS, term, relaxed)
	if ferr != nil || !fillRes.Value.Bool() {
		return false
	}
	// A real browser event-loop tick between setting the value and
	// submitting it -- see submitSearchBoxJS's own doc comment for the
	// live-confirmed reason this can't be the same synchronous script.
	time.Sleep(300 * time.Millisecond)
	submitRes, serr := page.Timeout(3 * time.Second).Eval(submitSearchBoxJS, relaxed)
	if serr != nil {
		return false
	}
	return submitRes.Value.Bool()
}
