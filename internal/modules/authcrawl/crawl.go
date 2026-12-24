package authcrawl

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"bbtool/internal/ratelimit"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
	"golang.org/x/net/html"
)

// NetworkCookieParams converts login cookies (as returned by Login,
// via httpCookies) into the CDP shape Page.SetCookies expects. forURL
// anchors each cookie so cookies with no explicit Domain still resolve
// to the crawl's own host. Exported so demobrowser can inject the same
// session cookies into its own tab before navigating an authenticated
// page there (see its Show doc comment for why this matters).
func NetworkCookieParams(cookies []*http.Cookie, forURL string) []*proto.NetworkCookieParam {
	if len(cookies) == 0 {
		return nil
	}
	out := make([]*proto.NetworkCookieParam, 0, len(cookies))
	for _, c := range cookies {
		owner, c := cookieOwner(c, forURL) // a cookie for another host (www.x vs x) is rejected if anchored to forURL
		p := &proto.NetworkCookieParam{
			Name:     c.Name,
			Value:    c.Value,
			URL:      owner,
			Domain:   c.Domain,
			Path:     c.Path,
			Secure:   c.Secure,
			HTTPOnly: c.HttpOnly,
		}
		// Preserve SameSite so a cross-subdomain SSO session cookie keeps
		// being sent on the app's own cross-site auth/API XHRs. Omitting it
		// makes Chromium treat the cookie as SameSite=Lax and withhold it
		// cross-site -- the replayed browser then silently acts logged-out.
		// Chromium requires Secure alongside SameSite=None or it drops the
		// cookie, so set it in that case (http.Cookie parsing already forces
		// Secure for a None cookie too). An unspecified SameSite is left
		// empty so the browser applies its own default -- never a downgrade.
		switch c.SameSite {
		case http.SameSiteNoneMode:
			p.SameSite = proto.NetworkCookieSameSiteNone
			p.Secure = true
		case http.SameSiteLaxMode:
			p.SameSite = proto.NetworkCookieSameSiteLax
		case http.SameSiteStrictMode:
			p.SameSite = proto.NetworkCookieSameSiteStrict
		}
		out = append(out, p)
	}
	return out
}

// sessionVerifyWindow / sessionVerifyPollInterval bound VerifyCookieSession's
// wait for a client-side auth guard to bounce the page to a login page.
// A modern SPA can ACCEPT the pasted cookie (the document loads 200) yet
// still redirect to /login a second or two later, once its own token-
// refresh/XHR handshake fails on a replayed session -- so a single check
// right after load misses it. Polled across this window instead; sized a
// little above the ~4s real bounce observed live on a Next.js target.
// var (not const) only so tests can shrink the window; production always
// uses these values.
var sessionVerifyWindow = 9 * time.Second
var sessionVerifyPollInterval = 1 * time.Second

// VerifyCookieSession loads baseURL in a real browser tab with cookies
// applied and reports whether the app actually stays logged in, rather
// than bouncing to a login page. It exists because a supplied session
// cookie can be accepted at the HTTP layer (and even by /api/auth/session)
// yet still leave the SPA logged out: a client-side token-issue/refresh
// handshake that fails on a replayed (rotated) session redirects the
// browser to /login, so an authenticated crawl silently sees only public
// pages. Confirmed live (2026-11-12, arkenone.arken.legal): valid session
// cookie, /api/auth/session 200, but /api/auth/issue-token 400 -> every
// /api/proxy call 401 -> client bounced to /auth/login ~4s after load.
//
// Fails OPEN: any error opening/navigating the tab returns authed=true so
// a transient browser hiccup never wrongly blocks a genuinely-working
// crawl. Only a positively-observed login bounce returns false. landedURL
// is the page's final URL, for the log/finding.
func (b *Browser) VerifyCookieSession(ctx context.Context, baseURL string, cookies []*http.Cookie) (authed bool, landedURL string) {
	page, release, err := b.openPage(ctx)
	if err != nil {
		return true, ""
	}
	defer release()
	if len(cookies) > 0 {
		_ = page.SetCookies(NetworkCookieParams(cookies, baseURL))
	}
	if err := navigateWithRetry(page, baseURL); err != nil {
		return true, ""
	}
	// Judge by the state at the END of a short window, not the first
	// dead-looking sample. A client-side auth guard can bounce to a login
	// page a second or two AFTER load (it waits on an XHR/token call to
	// fail first -- the real arken case), and conversely a legit SSO
	// handshake can transit a login-shaped URL mid-flight before landing
	// authenticated; waiting out the window and judging the final state
	// handles both.
	//
	// SessionLooksDead is given the page's CURRENT URL as the "expected"
	// one, deliberately NOT baseURL. Passing baseURL would turn the ordinary
	// root->/dashboard redirect that almost every app does on login into the
	// "redirected to a different URL carrying a password field" signal the
	// moment ANY password field exists on the landed page (a change-password
	// widget, a hidden re-auth input) -- a false "dead" that would wrongly
	// block a perfectly good authenticated crawl. With the current URL as
	// expected, that URL-change signal stays off on the normal redirect, and
	// detection rests on the reliable login-FORM shape (a password field AND
	// a username/email field in the same form), which is exactly what a real
	// bounce-to-login page has. Fail-open everywhere else keeps a working
	// crawl safe.
	deadCheck := func() bool {
		landedURL = currentURL(page, baseURL)
		return SessionLooksDead(page, landedURL)
	}
	deadline := time.Now().Add(sessionVerifyWindow)
	dead := deadCheck()
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return true, landedURL // fail open on cancellation
		case <-time.After(sessionVerifyPollInterval):
		}
		dead = deadCheck()
	}
	return !dead, landedURL
}

// dangerousLinkRe matches link paths that likely trigger a state change
// (logging the crawler's own session out, deleting something) rather
// than just showing a page. The crawler follows links to look at pages,
// never to submit forms, but a plain navigation to one of these is
// common enough (e.g. "/logout") to be worth skipping explicitly -- an
// authenticated crawl that logs itself out three pages in defeats the
// point.
var dangerousLinkRe = regexp.MustCompile(`(?i)log[_-]?out|sign[_-]?out|/delete|/remove|/destroy|/deactivate|/uninstall|/cancel|/unsubscribe|/purge`)

// staticAssetExtensions are file types with no HTML/DOM/form surface at
// all -- navigating the crawl's own browser to one just shows a bare
// image/media viewer (or raw CSS/font bytes), so queuing it as a "page"
// wastes a full page load plus the entire domxss/JS-rendered-forms/
// upload-test battery against something that structurally can never
// have any of those. Found live (2026-10-26, 37.27.30.183): a
// /images/ directory listing, reached via the directory-fuzz worklist,
// linked to dozens of plain .jpg files -- every one of them got the
// full per-page vulnerability battery run against it, each sub-check
// burning real time for a page that's just a photo. Same vetted list
// wayback.go already uses for the identical reason, kept identical
// here for consistency rather than drifting into a second list.
var staticAssetExtensions = map[string]bool{
	".css": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".webp": true, ".ico": true, ".bmp": true, ".woff": true, ".woff2": true, ".ttf": true,
	".eot": true, ".otf": true, ".mp4": true, ".mp3": true, ".webm": true, ".avi": true,
	".mov": true, ".wav": true, ".ogg": true,
}

func isStaticAssetPath(p string) bool {
	p = strings.ToLower(p)
	idx := strings.LastIndex(p, ".")
	if idx == -1 {
		return false
	}
	return staticAssetExtensions[p[idx:]]
}

// dangerousActionWordRe is dangerousLinkRe's counterpart for a
// clickable element's visible TEXT rather than a URL path (no leading
// "/" required, since "Delete Account" or "Log Out" as button text
// never has one) -- used before clicking a menu toggle below, so
// expanding a dropdown never risks clicking a "Logout"/"Delete
// account" entry that happens to itself look like a toggle.
var dangerousActionWordRe = regexp.MustCompile(`(?i)log\s?out|sign\s?out|delete|remove|destroy|deactivate|uninstall|cancel|unsubscribe|purge`)

// IsDangerousURL reports whether rawURL's path or query looks like a
// logout/delete/deactivate-shaped state-changing action rather than a
// page to look at -- the exact same check the live crawl loop above
// applies before ever navigating a link (see dangerousLinkRe's own doc
// comment for why). Exported so every OTHER source that feeds a raw,
// unbrowsed URL straight into scan.go's hostPages/extraTargets --
// Wayback Machine mining, JS-bundle endpoint mining, and any future one
// -- can apply the identical guard. Those sources never went through
// this file's own queueLink, so without this a "/logout" URL merely
// archived by the Wayback Machine or referenced in a JS bundle's
// fetch('/api/session/logout') call would sail straight into the
// authenticated per-page vulnerability battery and actually invalidate
// the scan's own session on a plain GET -- repeatedly, once per such
// URL variant found, which is exactly what an authenticated crawl
// avoiding these links in the first place was meant to prevent.
func IsDangerousURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return dangerousLinkRe.MatchString(u.Path) || dangerousLinkRe.MatchString(u.RawQuery)
}

// realtimeTransportPathRe matches a realtime-messaging library's own
// transport-negotiation endpoint path -- Socket.IO's "/socket.io/" and
// SockJS's "/sockjs/" are the two overwhelmingly common conventions
// (both libraries' own documented defaults, used by thousands of real
// Node/Express apps, not just one target) -- never the application's
// own business logic.
var realtimeTransportPathRe = regexp.MustCompile(`(?i)/(socket\.io|sockjs)/`)

// IsRealtimeTransportURL reports whether rawURL is a realtime-
// messaging library's own transport/handshake endpoint rather than
// real application surface -- see realtimeTransportPathRe's own doc
// comment. Exported for the same reason IsDangerousURL is: every
// source that feeds a raw, unbrowsed URL straight into scan.go's
// hostPages/extraTargets needs the identical guard, not just the live
// crawl's own link-queueing.
//
// Found live (2026-10-08, OWASP Juice Shop): a captured GET request to
// this exact path (query params "EIO"/"transport"/"sid"/"t", all
// supplied by the Socket.IO/Engine.IO CLIENT library itself, consumed
// entirely inside that library before the application's own code ever
// runs) got folded into hostPages the same as any other captured
// backend request -- but "sid" is a fresh per-connection session ID
// and "t" a cache-busting timestamp, both changing on literally every
// single poll, and a real app's own socket reconnects throughout a
// long authenticated crawl, sometimes picking up still MORE
// incidental query params along the way (a redirect-tracking
// "continue" param, seen live) depending on exactly how/when the
// reconnect happened. Each such variant collapses to the SAME real
// request as far as the actual Engine.IO protocol is concerned, but
// every one of them is still a textually distinct URL, each one
// becoming its own full per-page vulnerability-testing battery
// (SSRF/blindsqli/cmdinjection/ssti/...) -- consumed over 20% of one
// real scan's total vuln-phase logging, stalling it for 2+ hours
// before it ever reached the actual, high-value JSON-body login
// endpoint test this whole battery exists to run. There is no real
// vulnerability surface to find here regardless: every one of these
// query params is parsed and consumed entirely by the Socket.IO/
// Engine.IO library's own well-audited internals, never reaching any
// application code (a SQL query, a template, a shell command) at all.
func IsRealtimeTransportURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return realtimeTransportPathRe.MatchString(u.Path)
}

// menuToggleSelector matches elements that look like a dropdown/menu
// toggle rather than a direct navigation control: real ARIA markup
// (aria-haspopup, aria-expanded) or a common dropdown/menu class name.
// This exists because a React/Vue-style menu -- e.g. a "User ▾"
// toggle revealing "Update Profile"/"Update Password"/... -- commonly
// renders its menu items into the DOM only once opened, and its own
// click handling is a framework synthetic event that never appears
// as an HTML onclick="..." attribute at all, unlike the plain
// onclick-attribute idioms jsOpenerRe already catches. Without
// actually opening it, links inside are a genuine, invisible blind
// spot -- not something any attribute-reading pass can ever see.
// Broadened beyond dropdown/menu toggles on explicit user instruction
// ("koi bhi page ho chahe via ajax open ho raha ho" -- any page,
// including one that only opens via AJAX, must be reached): [role="tab"]
// covers tab panels that swap their content in via AJAX/client-side
// routing on click rather than navigating anywhere, and the load-more/
// show-more/pagination class-name patterns cover the other extremely
// common "more content loads only after this exact click" idiom (an
// infinite-scroll or paginated list's own "Load More" button). A real
// <a rel="next"> pagination link doesn't need this at all -- jsOpenerRe/
// the plain href-reading pass already follows it like any other link.
// [class*="pagination" i] a is deliberately NOT included here (removed
// after a live-found bug): a pagination control built from a real <a
// href> is a genuine navigating link the plain href-extraction pass
// above already reads and enqueues correctly. Clicking it as if it were
// a JS-only reveal mechanism navigates this SHARED tab to that page
// immediately, out from under the href pass that already ran against
// the OLD page -- any further DOM reads in this same toggle loop (and
// revealedHrefs' own enqueue(base, href) calls) then resolve the NEW
// page's relative links against the now-stale base URL, silently
// queuing corrupted URLs, while the real destination itself was never
// actually enqueued via the normal path at all (queued/visited never
// learns about it independently of that corrupted resolution). A
// pagination BUTTON (below) has no href for the href-extraction pass to
// ever see, so that one still genuinely needs a click.
const menuToggleSelector = `[aria-haspopup], [aria-expanded], [role="tab"], ` +
	`[class*="dropdown" i], [class*="menu-toggle" i], [class*="user-menu" i], ` +
	`[class*="load-more" i], [class*="show-more" i], [class*="pagination" i] button`

// navButtonSelector matches a clickable element that LOOKS like primary
// site navigation (lives inside a real <nav> or an ARIA
// role="navigation" container -- both standard, framework-agnostic web
// conventions, not a guess at any one framework's own class-naming
// style) but has no real href for the plain href-extraction pass above
// to ever see at all: a <button>, or an <a> with no href attribute (or
// a bare "#"), or any element carrying role="button"/role="link".
// Deliberately SEPARATE from menuToggleSelector above (see its own doc
// comment): a toggle is assumed to reveal MORE content on the SAME
// page in place, while a real navigation click is expected to actually
// leave the page -- two different follow-up behaviors below, so
// they're treated as two different candidate sets.
//
// Found live (2026-10-01, a real production SPA target): its own
// bottom navigation bar is exactly `<nav role="navigation"><button
// aria-label="Profile">...</button>...</nav>` -- three primary nav
// destinations (Home/Profile/History), each a real React Router
// client-side route change triggered by a React synthetic click
// handler that leaves zero trace in the static HTML (no href, no
// onclick="..." attribute at all) -- completely invisible to every
// other discovery mechanism in this file. This is not an edge case:
// rendering primary navigation as non-anchor clickable elements wired
// up entirely in JS is a well-documented, common pattern across modern
// React/Vue/Angular SPAs (bottom tab bars, mobile-app-shaped nav being
// the single most common instance), not specific to any one target.
// navButtonSelector is built from every (navigation container x clickable
// shape) pair. The containers are a semantic <nav>/role="navigation" AND
// the equally-common SIDEBAR conventions -- <aside>, or an element whose
// class name contains "sidebar"/"side-nav" -- that a large share of
// dashboard SPAs use for their PRIMARY navigation instead of a <nav>
// element. Confirmed needed by a real dashboard target (arken.legal): its
// left-hand primary nav (Client Manager, Analytics, Arken Solutions, ...)
// lives in a sidebar, not a <nav>, so a <nav>/role=navigation-only
// selector would never click-discover any of it if those items are
// JS-only (no real href). Widening the container set is FP-safe by design:
// the click loop below only ever enqueues a candidate whose click
// ACTUALLY changed the route (routeAwareKey before != after), so a
// non-navigating sidebar control (a collapse toggle, a theme switch) is
// clicked at most once and contributes no page.
var navButtonSelector = buildNavButtonSelector()

func buildNavButtonSelector() string {
	containers := []string{`nav`, `[role="navigation"]`, `aside`, `[class*="sidebar" i]`, `[class*="side-nav" i]`}
	clickables := []string{`button`, `a:not([href])`, `a[href="#"]`, `[role="button"]`, `[role="link"]`}
	parts := make([]string, 0, len(containers)*len(clickables))
	for _, c := range containers {
		for _, cl := range clickables {
			parts = append(parts, c+" "+cl)
		}
	}
	return strings.Join(parts, ", ")
}

// maxNavButtonClicksPerPage bounds how many navButtonSelector candidates
// get tried per page -- each one that DOES navigate costs a full extra
// page reload (return to the original page) to try the next candidate
// from a clean DOM, the most expensive per-candidate cost anywhere in
// this crawler (see the loop below for why: unlike a toggle, a real
// navigation click can't be "closed again" to try the next one in
// place). Kept modest -- real primary nav bars rarely have more than a
// handful of top-level destinations -- mirroring maxMenuTogglesPerPage's
// own "small, bounded number of clicks instead of an unbounded spree"
// reasoning.
const maxNavButtonClicksPerPage = 15

// maxMenuTogglesPerPage bounds how many dropdown/menu/tab/load-more
// toggles get clicked open per page -- this is real DOM interaction
// (click + wait-for-DOM-to-settle + re-scan for revealed links per
// toggle), not just attribute reading, so an unbounded page full of
// toggle-shaped elements can turn one page visit into a very long
// click spree. Lowered from 200 back down to this on explicit user
// instruction, after live measurement: a modern React/Next.js SPA
// (staging.expertwitnessgateway.co.uk) has enough real aria-expanded/
// aria-haspopup elements once hydrated that 200 toggles turned its
// single homepage visit into several minutes of active (not hung --
// genuinely CPU-busy) clicking. 30 still catches the overwhelming
// majority of real dropdown/tab/load-more content on a normal page --
// it's a rare page that has more than 30 distinct toggle-shaped
// navigation elements -- while capping the worst case on an
// accessibility-heavy SPA to a small, bounded number of clicks instead
// of hundreds.
const maxMenuTogglesPerPage = 30

// blockingModalCloseSelector matches a close/dismiss control specifically
// INSIDE a dialog/modal/popup/overlay-shaped container -- found live on
// a real client's ems.dotsquares.com HR portal: after login, a
// mandatory "Hi <name>, select your current project status" popup sits
// on top of the whole dashboard, and nothing in this crawler previously
// knew how to get past it. Plain attribute/link reads still work fine
// through such an overlay (DOM traversal doesn't care about z-index),
// but anything needing a real click -- menuToggleSelector's dropdown-
// opening just below, or any future form-interaction module reusing
// this same page -- would hit the modal's own backdrop instead of the
// real page underneath.
//
// Deliberately narrow to a close/dismiss CONTROL, scoped inside a
// dialog-shaped container: never the modal's own radio buttons,
// dropdown, or "GO"/submit button. Requiring the container match too
// (rather than a bare page-wide "[class*=close]") avoids ever clicking
// an unrelated same-page control that merely has "close" in its own
// name (a "close ticket" button, say) -- attribute-based, not text-
// matching, the same reasoning as menuToggleSelector, since a modal's
// exact branding/wording varies by site.
const blockingModalCloseSelector = `:is([role="dialog"], [class*="modal" i], [class*="dialog" i], [class*="popup" i], [class*="overlay" i]) ` +
	`:is([aria-label="close" i], [aria-label="dismiss" i], [class*="close" i])`

// maxBlockingModalDismissAttempts bounds how many modal-close clicks
// dismissBlockingModal tries per page visit -- one dismiss covers the
// common case, but a page that chains a second overlay right after the
// first closes (a cookie-consent banner, then a separate business
// popup) gets a couple of follow-up tries rather than only ever
// handling the first one.
const maxBlockingModalDismissAttempts = 3

// dismissBlockingModal best-effort closes a modal/dialog overlay that
// might be covering the current page (see blockingModalCloseSelector's
// doc comment) -- never touching the modal's own form controls, only
// ever its close/dismiss button. Closing an overlay is read-only
// navigation housekeeping, not a form submission; this project never
// submits real state-changing form data without an explicit scope.go
// opt-in (see EnableStoredXSSTest/EnableFileUploadTest), and a
// mandatory business form embedded in someone's real account is
// exactly the write this must never attempt.
//
// Called after every successful navigation in Crawl's main loop, not
// just once after login: whether a dismissed modal stays gone for the
// rest of the session (a cookie/localStorage flag the site sets) or
// reappears on every fresh page load can't be known from source alone,
// so this assumes the worst case -- a cheap no-op once nothing matches.
func dismissBlockingModal(page *rod.Page) {
	for i := 0; i < maxBlockingModalDismissAttempts; i++ {
		els, err := page.Timeout(2 * time.Second).Elements(blockingModalCloseSelector)
		if err != nil || len(els) == 0 {
			return
		}
		if !clickWithHardTimeout(els[0], proto.InputMouseButtonLeft, 2*time.Second) {
			return
		}
		_ = page.Timeout(2 * time.Second).WaitStable(200 * time.Millisecond)
	}
}

// jsOpenerRe matches the common JS-driven navigation idioms used in
// onclick handlers and javascript: href values -- window.open(...),
// location.href = "...", location.replace(...)/.assign(...), and the
// document./self./top.location variants -- capturing the literal URL
// string argument. This is a best-effort heuristic: it can't discover
// a target built at runtime from a variable or fetched dynamically,
// but it covers the vast majority of real-world "click to open another
// page via JS" markup, which a plain href-attribute read (the only
// thing this crawler did before) completely misses.
var jsOpenerRe = regexp.MustCompile(`(?i)(?:window\.open|location\.(?:href|replace|assign)|(?:document|self|top)\.location(?:\.href)?)\s*[=(]\s*['"]([^'"]+)['"]`)

// jsGenericOpenerCallRe is jsOpenerRe's broader sibling: real sites
// commonly route window.open() through their OWN custom-named helper
// function instead of calling it inline -- e.g. DVWA's own
// dvwaPage.js: `function popUp(URL) { window.open(URL, ...); }`, called
// via `onclick="javascript:popUp('session-input.php');return false;"`.
// jsOpenerRe's own pattern list can never enumerate every possible
// helper function name a real target might define (popUp, openWindow,
// showModal, launchPopup, ...) -- the ACTUAL window.open() call these
// wrappers make lives in a separate .js file entirely, invisible to any
// regex scanning just this one onclick attribute's text. Found live
// (2026-09-30, a real DVWA target): its own SQL Injection challenge at
// High security level has NO form/input on the page that actually
// renders results at all -- the one injectable field lives behind
// exactly this popUp('session-input.php') pattern, on a page a plain
// href-or-jsOpenerRe-only crawler would never even discover existed.
//
// Matches ANY `identifier(...)` call whose first argument is a quoted
// string, capturing both the callee name (group 1) and the string
// argument (group 2) -- deliberately not scoped to a specific callee
// name (that would just be a different, still-incomplete guess list).
// isLikelyURLPath below is the first filter keeping this from matching
// every unrelated function call on a page (validate('id'), confirm('Are
// you sure?'), trackEvent('click'), ...); jsNonNavigationCallRe is the
// second, NARROWER one -- found live (via this project's own existing
// test suite, TestCrawl_ModalCloseSelectorIgnoresUnrelatedCloseLabeledControl):
// isLikelyURLPath alone isn't enough, since `fetch('/ping')` -- an
// ordinary same-page AJAX call, not a navigation -- has a first argument
// that legitimately looks exactly like a URL path too. Unlike a custom
// popup-helper's name (genuinely unbounded, DVWA's own "popUp" among
// countless possible names a real site could pick), the set of common
// built-in/library async and event-registration functions IS a small,
// well-known, stable list across the whole JS ecosystem -- safe to
// exclude by name rather than trying to also guess at every site's own
// possible non-navigation helper names.
var jsGenericOpenerCallRe = regexp.MustCompile(`(?i)\b([a-zA-Z_$][\w$.]*)\s*\(\s*['"]([^'"]+)['"]`)

// jsNonNavigationCallRe matches callee names that take a URL-shaped
// string argument for a reason OTHER than navigating the browser --
// fetch/XHR/jQuery-style AJAX calls (the first argument is a request
// URL, not a page to open), event registration (addEventListener), and
// scheduling (setTimeout/setInterval, whose first argument is sometimes
// a stringified callback, never a URL). Matched against the FULL
// dotted callee text (e.g. "xhr.open", "$.ajax") so a member-call form
// is excluded the same as a bare one.
var jsNonNavigationCallRe = regexp.MustCompile(`(?i)(^|\.)(fetch|ajax|get|post|put|patch|delete|send|open|addeventlistener|removeeventlistener|settimeout|setinterval|dispatchevent)$`)

// isLikelyURLPath reports whether s looks enough like a URL or relative
// path to be worth treating as a discovered link -- deliberately
// conservative (a real absolute/relative path, or a filename carrying a
// common web-page extension) so jsGenericOpenerCallRe's much broader
// "any function call" match doesn't flood the crawl queue with false
// targets extracted from unrelated string arguments (a confirm()
// message, a validation field name, an analytics event label, ...),
// none of which contain a "/" or a page-file extension the way a real
// navigation target does.
func isLikelyURLPath(s string) bool {
	if s == "" || strings.ContainsAny(s, " \t\n") {
		return false
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(s, "/") || strings.Contains(s, "/") {
		return true
	}
	for _, ext := range []string{".php", ".html", ".htm", ".aspx", ".ashx", ".jsp", ".jspx", ".asp", ".cfm", ".cgi"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

// jsOpenerTargets extracts every URL-like string literal passed to a
// JS navigation call inside raw (an onclick handler body, or the part
// of a javascript: href after the scheme) -- both jsOpenerRe's own
// direct window.open/location.* idioms AND jsGenericOpenerCallRe's
// broader custom-helper-function idiom (see its own doc comment),
// merged and deduplicated.
func jsOpenerTargets(raw string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range jsOpenerRe.FindAllStringSubmatch(raw, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	for _, m := range jsGenericOpenerCallRe.FindAllStringSubmatch(raw, -1) {
		callee, arg := m[1], m[2]
		if jsNonNavigationCallRe.MatchString(callee) || !isLikelyURLPath(arg) || seen[arg] {
			continue
		}
		seen[arg] = true
		out = append(out, arg)
	}
	return out
}

// navigateRetries/navigateRetryBackoff bound how many extra attempts a
// single page load gets before being counted as a real failure and
// dropped from the crawl for good -- a page a failed navigate() drops
// is never seen again by anything else in the scan (no vuln-testing,
// no findings, nothing), with no more visible trace in the Live
// Activity log than a bare "crawling X" line and no follow-up. Found
// live (2026-09-22): 3 consecutive page loads on the same host failed
// within about a second of each other -- most likely a brief server-
// side or WAF-level blip, since the very next page load right after
// succeeded fine -- and silently lost 3 real pages (one of them the
// scan's own deliberately-planted reflected-XSS page) for the rest of
// the entire scan. Kept short (a couple of quick retries, not the full
// hang-prevention budget elsewhere in this project) since this guards
// against a brief blip, not a genuinely dead page.
const (
	navigateRetries      = 2
	navigateRetryBackoff = 2 * time.Second
)

// navigateWithRetry is navigate plus navigateRetries extra attempts
// (with navigateRetryBackoff between each) before giving up -- see
// navigateRetries' own doc comment for why.
func navigateWithRetry(page *rod.Page, target string) error {
	var err error
	for attempt := 0; attempt <= navigateRetries; attempt++ {
		if attempt > 0 {
			time.Sleep(navigateRetryBackoff)
		}
		if err = navigate(page, target); err == nil {
			return nil
		}
	}
	return err
}

// queueGrowthCap is a pure memory-safety valve on how many pending
// links a single crawl can queue up, independent of maxPages -- there
// is no intended limit on how many pages get crawled (the time budget
// the caller wraps ctx in is what actually bounds that); this only
// stops a pathologically link-heavy page (e.g. a faceted-search grid)
// from building an unbounded in-memory queue before that budget hits.
const queueGrowthCap = 50000

// maxPagesConsideredSinglePage identifies scan.go's own single-page mode
// (maxPages passed as 1) so the main crawl loop's popup-follow exception
// (see viaOpener's own doc comment) only ever activates there, never for
// an ordinary crawl with a real, much larger page budget.
const maxPagesConsideredSinglePage = 1

// maxSinglePagePopupFollows bounds how many JS-opener-discovered popup
// pages single-page mode may visit beyond its own maxPages=1 -- kept
// small and deliberately NOT unbounded (unlike this project's general
// "no crawl limits" philosophy elsewhere): single-page mode's entire
// point is testing exactly the one page a person asked for, tightly
// bounded scope and cost; a handful of popups genuinely opened FROM
// that one page (DVWA's own "SQL Injection" High-level challenge needs
// exactly one) is still that same scope, while unbounded popup-
// following would let a single page with many popup-shaped onclick
// handlers balloon single-page mode back into something close to a
// full host crawl.
const maxSinglePagePopupFollows = 5

// CrawlResult is what a crawl found: the pages it visited, and every
// distinct external script URL (<script src="...">) referenced by any
// of them -- read from the rendered DOM, so a script injected by JS
// after load is seen just like one written directly in the HTML.
//
// ScriptPages is the reverse index: for each script URL, every page
// (of the ones in Pages) that actually references it. Requested
// directly by the user, for a real reason -- a script is often shared
// across many pages of the same site (a common layout/header include,
// a site-wide analytics/vendor bundle), and when jslibs flags that
// script as a known-vulnerable library version, "found on script URL
// S" alone doesn't answer "where does this actually show up on the
// site" -- ScriptPages lets a finding list every page it was actually
// seen loaded on, not just the one script file's own URL.
// CapturedRequest is one real HTTP request this crawl's own live
// browser session actually made (observed passively via CDP request
// hijacking -- see maxCapturedRequests' doc comment for how -- and
// always allowed through to the real server unmodified), as opposed to
// a URL/form merely crawled from static HTML. For a JS-rendered SPA
// (React/Angular/Vue/...), this is often the ONLY way to ever see the
// app's real request shape at all: its method/body are serialized
// entirely by client-side JS (fetch/XHR) calling its own backend API,
// never present as a classic HTML <form>'s declared method/action, and
// invisible to every other discovery mechanism this project has
// (static HTML form parsing, JS-bundle static analysis, a published
// OpenAPI/Postman doc) -- found live (2026-10-07, OWASP Juice Shop):
// blindsqli/reflectedxss/storedxss/ssti/hpp all had ZERO coverage of
// 37 real, authenticated, discovered pages precisely because none of
// those mechanisms ever saw this app's actual backend calls.
//
// Method/URL/Body are exactly what the browser itself sent -- not
// guessed or synthesized -- which is what lets apischema.FromRequest
// hand TestAPIEndpoint (blindsqli/reflectedxss/ssrf/ssti) a REAL
// example value for every other field while one is fuzzed, instead of
// the hardcoded "test"/"1" placeholder a backend doing any real input
// validation (an email-shaped field, a numeric rating, a specific
// enum) would otherwise reject outright -- masking the actual
// injection point before a single payload was ever tried.
type CapturedRequest struct {
	Method      string
	URL         string // full URL, including query string, exactly as requested
	ContentType string // the request's own Content-Type header, "" if none
	Body        string // raw request body, "" if none (GET, or no body)
}

// maxCapturedRequests is a pure memory-safety valve on how many
// distinct request shapes one crawl records -- same role as
// queueGrowthCap, just for captured traffic instead of the link queue.
// Kept far smaller than queueGrowthCap because every captured request
// later drives a full per-field injection-testing pass (blindsqli/
// reflectedxss/ssrf/ssti's own TestAPIEndpoint, one HTTP round-trip per
// field per payload) rather than a single page fetch, so even a few
// hundred distinct shapes is already a meaningful request budget for
// the rest of the scan.
const maxCapturedRequests = 300

// hijackContentType returns a hijacked request's own Content-Type
// header value, matched case-insensitively -- rod.HijackRequest.Header
// does an exact-case map lookup against whatever casing CDP reported
// the header with (HTTP/2, which Chrome negotiates with most real
// servers, lower-cases every header name on the wire per its own spec;
// a plain HTTP/1.1 server/dev-tool, or JS code that set the header
// with its own casing, might not), so a literal "Content-Type" lookup
// can silently miss a real, present header depending on the target.
func hijackContentType(h *rod.HijackRequest) string {
	for k, v := range h.Headers() {
		if strings.EqualFold(k, "Content-Type") {
			return v.String()
		}
	}
	return ""
}

// hijackAuthorizationHeader returns a hijacked request's own real
// "Authorization" header value, exactly as the live browser session
// sent it (whatever scheme -- Bearer/Token/JWT/Basic/anything else --
// and whatever the real, current token value is), matched case-
// insensitively for the identical reason hijackContentType's own doc
// comment explains. Found live (2026-10-14, OWASP Juice Shop): its own
// login never sets a Set-Cookie at all -- the JWT lives in localStorage
// and gets attached as a real "Authorization: Bearer <token>" header
// by the app's own HTTP interceptor on every XHR/Fetch call -- a
// perfectly ordinary, common real-world SPA auth pattern this
// project's own cookie-only session-carrying (CrawlResult.Cookies)
// had no way to see or replicate at all, silently leaving every later,
// non-browser-driven check (blindsqli, storedxss, headerxss, xxe,
// ssrf, ...) running completely UNAUTHENTICATED against any such app,
// each individually misreporting that as "nothing found" rather than
// "never actually tested as a logged-in user."
func hijackAuthorizationHeader(h *rod.HijackRequest) string {
	for k, v := range h.Headers() {
		if strings.EqualFold(k, "Authorization") {
			return v.String()
		}
	}
	return ""
}

// capturableResourceType reports whether t is a resource type worth
// passively capturing at all -- an XHR or Fetch call is how a modern
// SPA talks to its own backend API; every other resource type CDP
// would otherwise pause-and-resume for (images, fonts, stylesheets,
// the documents the crawl already walks on its own) is deliberately
// left alone entirely, both to avoid the interception overhead on
// every static asset a page loads and because none of those are ever
// a realistic injection-point source in the first place.
func capturableResourceType(t proto.NetworkResourceType) bool {
	return t == proto.NetworkResourceTypeXHR || t == proto.NetworkResourceTypeFetch
}

// requestShapeKey identifies a captured request's SHAPE (method + path
// + which field names it carries), not its exact values -- used to
// dedupe repeated calls to the same endpoint with different data (a
// live-search box firing one request per keystroke against the same
// "/rest/products/search" path with a different "q" each time is one
// shape worth testing once, not dozens of near-identical captures
// burning the same maxCapturedRequests budget).
func requestShapeKey(method, rawURL string, bodyFieldNames []string) string {
	u, err := url.Parse(rawURL)
	path := rawURL
	var queryNames []string
	if err == nil {
		path = u.Path
		for name := range u.Query() {
			queryNames = append(queryNames, name)
		}
	}
	sort.Strings(queryNames)
	sort.Strings(bodyFieldNames)
	return strings.ToUpper(method) + " " + path + "?" + strings.Join(queryNames, ",") + "#" + strings.Join(bodyFieldNames, ",")
}

// jsonTopLevelFieldNames returns the top-level field names of body if
// it parses as a JSON object, nil otherwise (not JSON, or a JSON
// array/scalar at the top level) -- used only to build requestShapeKey
// without fully parsing the body twice; apischema.FromRequest does its
// own real parsing of the fields this later feeds into testing.
func jsonTopLevelFieldNames(contentType, body string) []string {
	if body == "" || !strings.Contains(strings.ToLower(contentType), "json") {
		return nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &obj); err != nil {
		return nil
	}
	names := make([]string, 0, len(obj))
	for name := range obj {
		names = append(names, name)
	}
	return names
}

type CrawlResult struct {
	Pages       []string
	Scripts     []string
	ScriptPages map[string][]string

	// PopupPages is the subset of Pages that were reached via a JS-
	// opener/popup call (see viaOpener's own doc comment) rather than an
	// ordinary href -- read by scan.go's own single-page-mode filter
	// (filterSinglePage), which otherwise discards every page except the
	// literal, exact URL a person configured. Without this, the popup-
	// follow exception the main crawl loop above already grants single-
	// page mode (maxSinglePagePopupFollows) would still be silently
	// undone one layer up: the popup page gets visited and its own
	// in-crawl checks (domxss, JS-rendered-form extraction, ...) run
	// fine, but every LATER per-page battery that reads from scan.go's
	// own hostPages (blindsqli, storedxss, reflectedxss's own form-
	// based checks, ...) would never see it at all, since those read
	// from hostPages, not this CrawlResult directly. Found live
	// (2026-09-30, a real DVWA target): exactly this gap, one call site
	// beyond the crawl-discovery fix that made this field necessary in
	// the first place -- session-input.php was correctly crawled and
	// domxss-tested, but blindsqli's own coverage log still read
	// "blindsqli=0 (of 1 discovered page(s))" because scan.go's single-
	// page filter had already silently dropped it before blindsqli's
	// own loop ever saw it.
	PopupPages []string

	// NavigateFailures counts how many navigate() calls in this crawl
	// errored (blocked/timed out/refused) -- without this, a host whose
	// every page load is blocked by bot-detection/a WAF returns
	// Pages==nil identically to a host that genuinely has zero links, and
	// the caller (and every downstream module reading hostPages) can't
	// tell "the site has nothing" apart from "the site was never actually
	// seen." Found live: divd.fund (WordPress + Wordfence) crawled to 0
	// pages with no error surfaced anywhere, silently starving every
	// deep-testing module that depends on hostPages.
	NavigateFailures int

	// FailedURLs is every URL that failed all of navigateWithRetry's
	// attempts and was dropped from this crawl for good -- NavigateFailures
	// alone is just a count, which is enough to notice something failed on
	// this host overall but not which specific page was lost. Found live
	// (2026-09-22): a host whose crawl otherwise succeeded (dozens of pages
	// found fine) still silently lost 3 real pages this way -- including
	// one deliberately containing the site's own labeled reflected-XSS test
	// case -- with no trace beyond a bare "crawling X" log line, because the
	// caller only ever logged NavigateFailures when Pages ended up empty
	// (see scan.go's own use of this field), which a PARTIAL failure like
	// this one never triggers.
	FailedURLs []string

	// Cookies is this crawl's own tab's FINAL cookie jar state, right
	// before its page closes -- NOT necessarily identical to the
	// loginCookies this same crawl was seeded with. Found live
	// (2026-09-25, dssectrainer.24livehost.com): uploadtest.TestViaBrowser
	// (driven from this crawl's own onPageLoaded callback, see its doc
	// comment) submits a page's real <form> to test its file input --
	// and when that form ALSO carries other account fields (email/
	// password/username on the SAME <form>, a common shape for an
	// "update profile + upload photo" page), the server can regenerate/
	// invalidate the session ID as an ordinary security reaction to an
	// account-data change, same as it would for a real logged-in user
	// changing their own password. The scan's own separate static
	// *http.Client (built once from Login's own pre-crawl cookie
	// snapshot, see scan.go's hostAuthClient) never learns about this --
	// it keeps sending the NOW-DEAD pre-crawl session for the rest of
	// the scan, so every later check using it (blindsqli, reflectedxss,
	// ssti, hpp, ...) silently receives an anonymous/rejected response
	// with no form/content to test at all, while the crawl's own LIVE
	// browser tab (which auto-tracks whatever cookie the server issues)
	// stayed authenticated the entire time. The caller should apply this
	// back onto that same *http.Client's cookie jar after Crawl returns
	// so later checks pick up whatever session is ACTUALLY still alive,
	// not a stale snapshot from before the crawl ever touched the site.
	Cookies []*http.Cookie

	// CapturedAuthHeader is the latest real "Authorization" header
	// value this crawl's own live browser session was OBSERVED sending
	// on a real XHR/Fetch call (see hijackAuthorizationHeader's own doc
	// comment for the live gap this closes) -- "" when the crawl never
	// saw one at all (a cookie-only app, or one with no authenticated
	// API traffic during this crawl). The caller should apply this
	// alongside Cookies wherever a plain *http.Client needs to replicate
	// this crawl's own authenticated session afterward (authcrawl.
	// HTTPClient's own authHeader parameter) -- a cookie-based app and a
	// header-based app are both covered this way without either
	// mechanism needing to know which one a given target actually uses.
	CapturedAuthHeader string

	// SessionRecoveries counts how many times this crawl detected an
	// unexpected mid-crawl login-page redirect (see SessionLooksDead)
	// and successfully re-authenticated in place (see Relogin) to keep
	// going, rather than silently continuing to "crawl" the login page
	// for every remaining URL in the queue. Purely informational --
	// callers use it to log that recovery happened, the same role
	// NavigateFailures already plays for a different failure class.
	SessionRecoveries int

	// CapturedRequests is every distinct real XHR/Fetch request shape
	// (see CapturedRequest's own doc comment) this crawl's live browser
	// session observed itself making while logging in and interacting
	// with the site -- deduped by requestShapeKey, capped at
	// maxCapturedRequests. nil for a crawl that made no such requests
	// (a pure server-rendered site with no client-side API calls at
	// all), same as every other CrawlResult slice field's convention.
	CapturedRequests []CapturedRequest
}

// CrawlResumeState carries a previous, interrupted crawl attempt's own
// BFS progress back into a fresh Crawl() call -- the page-granular
// counterpart to scan.go's host-granular scan_host_progress tracking.
// Found live (2026-09-28): a scan cancelled/hung partway through one
// host's crawl (a hang on a single page, in that incident) had NO way
// to resume anywhere but that host's own root -- every page already
// crawled, and every domxss/uploadtest check already run against them,
// got silently redone from scratch, on a host that can easily have
// hundreds of pages. Zero value (both fields nil) makes Crawl behave
// exactly as it did before this existed: empty visited set, queue
// seeded with just startURL.
type CrawlResumeState struct {
	// Visited is the set of page URLs (exact string match, same
	// stripFragment'd key Crawl's own visited map uses internally)
	// already FULLY processed by an earlier attempt -- navigated to,
	// every onPageLoaded check already run, its own links already
	// discovered. Crawl skips these entirely: never re-navigated,
	// never re-run through onPage/onPageLoaded.
	Visited map[string]bool

	// Queue is the pending BFS frontier an earlier attempt had
	// discovered but not yet reached, in original discovery order --
	// seeded as Crawl's own starting queue instead of the bare
	// []string{startURL} a first-ever attempt uses.
	Queue []string

	// OnVisited and OnQueued, if non-nil, are called synchronously as
	// THIS attempt makes its own new progress -- a page finishing all
	// its checks, or a new link being discovered -- so a caller can
	// persist it (a DB write) and this attempt's own progress survives
	// even if it, too, gets interrupted before the whole crawl finishes.
	// Every callback runs before its corresponding queue/visited-set
	// mutation is used elsewhere, but errors are the caller's own
	// problem to handle (or ignore) -- a persistence failure should
	// reduce THIS attempt's future resume value, never abort a crawl
	// that's otherwise proceeding fine.
	OnVisited func(url string)
	OnQueued  func(url string, position int)
}

// Crawl performs a same-host breadth-first crawl starting at startURL,
// in a real browser tab. loginCookies, if non-empty, are seeded onto
// this tab before the first navigation -- found live: a brand-new
// page/target opened via CDP does NOT inherit cookies from whatever
// page Login() ran on, even in the same Browser, even though both are
// nominally "the same browser" (the doc comment here used to claim
// cookies live at the browser level, not per-tab -- confirmed false:
// against a demo target, Login() reported success and a real session
// cookie, but the very next line, on a fresh page opened for Crawl(),
// page.Cookies() came back empty, and the crawl proceeded entirely
// unauthenticated -- silently visiting only the public homepage/login
// page and missing every real authenticated page, while a plain
// net/http client fed the identical cookie value worked fine). Pass
// nil for an intentionally-anonymous/public crawl. onPage, if
// non-nil, is called with each URL right before it's navigated to,
// for progress logging.
//
// Every <a href> is followed, and so is every JS-driven "opener" link
// this crawler can recognize: a javascript: href or an onclick handler
// containing window.open(...), location.href = ..., location.replace/
// assign(...), or the document./self./top.location variants, on <a>
// tags and on any other element (button, div, ...) that has an
// onclick handler. There is no cap on how many pages get visited --
// maxPages is only a backstop against a degenerate/infinite site; the
// real bound is ctx, which the caller wraps in a time budget.
//
// onPageLoaded, if non-nil, is called with the live page and its URL
// right after each successful navigation, before link extraction --
// the only point at which a caller can inspect or interact with that
// page's actually-rendered DOM (JS-injected content included) before
// the crawl moves on and the element handles go stale. This is how
// JS-only file-upload testing (uploadtest.TestViaBrowser) gets a
// chance to run: there's no static HTML / action URL to hand a plain
// HTTP client for a form-less upload widget, so it has to happen here,
// synchronously, while the page is still live.
//
// extraSeeds are additional URLs queued alongside startURL before the
// crawl begins (deduped against startURL and each other the same way
// as every other discovered link) -- variadic and optional so every
// existing caller/test that only ever passed one seed keeps compiling
// and behaving identically with zero changes. Added for a real case
// (2026-09-23): Login() opens its own tab and, on success, that tab
// has actually navigated to wherever the site's post-login redirect
// goes (e.g. a login POST that 302s to "/users.php") -- but Crawl
// always opens a brand-new tab and starts fresh at startURL (typically
// the bare "scheme://host" root). On a site where that root is NOT the
// application itself (confirmed live: dssectrainer.24livehost.com's
// "/" is an unrelated static hosting-provider placeholder page with no
// links at all), the crawl found 1 page and stopped -- the entire real
// app behind the login was never reached by link-following, only the
// handful of paths webenum's directory fuzzing happened to guess.
// Seeding the actual post-login URL alongside the root fixes that
// without removing the root from the crawl (a site where "/" already
// IS the dashboard keeps getting exactly the same coverage it always
// has -- the two seeds simply dedupe to one).
func (b *Browser) Crawl(ctx context.Context, startURL string, maxPages int, loginCookies []*http.Cookie, onPage func(string), onPageLoaded func(*rod.Page, string), cred ReloginCredentials, resume CrawlResumeState, extraSeeds ...string) CrawlResult {
	start, err := url.Parse(startURL)
	if err != nil {
		return CrawlResult{}
	}

	page, release, err := b.openPage(ctx)
	if err != nil {
		return CrawlResult{}
	}
	defer release()

	if len(loginCookies) > 0 {
		_ = page.SetCookies(NetworkCookieParams(loginCookies, startURL))
	}

	// Seed BFS state from a previous, interrupted attempt's own progress
	// (see CrawlResumeState's own doc comment) rather than always
	// starting fresh from just startURL -- visited pages are skipped
	// entirely below (never re-navigated, never re-run through
	// onPage/onPageLoaded), and the queue below picks up the exact
	// pending frontier that attempt had discovered but not yet reached,
	// in its original order. resume's zero value (both nil) behaves
	// identically to every pre-existing caller: visited empty, queue
	// seeded with just startURL, same as before this existed.
	visited := map[string]bool{}
	for u := range resume.Visited {
		visited[u] = true
		visited[routeAwareKey(u)] = true
	}
	visitedScripts := map[string]bool{}
	queued := map[string]bool{}
	var queue []string
	if len(resume.Queue) > 0 {
		for _, u := range resume.Queue {
			if visited[u] || queued[u] {
				continue
			}
			queued[u] = true
			queue = append(queue, u)
		}
	}
	if len(queue) == 0 && !visited[startURL] {
		queued[startURL] = true
		queue = append(queue, startURL)
	}
	// queuePosition continues counting from wherever the resumed
	// frontier's own discovery order left off, so a NEWLY discovered
	// link (found during THIS attempt) still sorts after every link the
	// earlier attempt had already queued, keeping persisted queue order
	// meaningful across repeated interrupt/resume cycles.
	queuePosition := len(resume.Queue)

	var pages, scripts, popupPages []string
	var navigateFailures int
	var sessionRecoveries int
	var failedURLs []string
	scriptPages := map[string][]string{}
	scriptPageSeen := map[string]map[string]bool{}

	// effectiveHost is what every discovered link's host actually gets
	// compared against -- starts as the requested host, but a plain
	// apex-domain-redirects-to-www (or vice versa) response updates it
	// to wherever the FIRST page actually landed (see below). Without
	// this, a site that 301s "example.com" -> "www.example.com" would
	// have every single link on that (www) page rejected forever as
	// "different host" -- start.Host never changes, so the crawl gets
	// stuck on page 1 no matter how many real links the site has. Found
	// live: produccionvegetalunrc.org does exactly this, and its crawl
	// was stopping at 1 page despite the homepage linking to a dozen+
	// other same-site pages.
	effectiveHost := start.Host

	// Passively capture every real XHR/Fetch request this crawl's own
	// live browser session makes from here until it returns -- the one
	// way to ever see a JS-rendered SPA's real backend API calls (see
	// CapturedRequest's own doc comment for the live bug this closes).
	// Every intercepted request is allowed through to the real server
	// completely unmodified (ContinueRequest below, on every single
	// one) -- this observes, it never alters a single byte of what the
	// crawl itself sends or receives.
	var (
		capturedMu    sync.Mutex
		captured      []CapturedRequest
		capturedShape = map[string]bool{}

		// capturedAuthHeader is the latest real "Authorization" header
		// value this crawl's own live browser session has been OBSERVED
		// sending on a real XHR/Fetch call -- see CrawlResult.
		// CapturedAuthHeader's own doc comment for why this matters at
		// all (a plain net/http.Client, unlike this real browser, has no
		// way of knowing to attach this on its own afterward).
		capturedAuthHeader string
	)
	hijackRouter := page.HijackRequests()
	// The scan-wide rate limiter (scope MaxRPS) also governs THIS live
	// browser's own requests when a cap is set -- otherwise a single page
	// load (its document + dozens of scripts/images/fonts/XHRs) would burst
	// far past the cap the Go-side HTTP clients already respect. lim is nil
	// when no cap is set, in which case only XHR/Fetch are intercepted (for
	// capture, exactly as before) and nothing is throttled.
	lim := ratelimit.FromContext(ctx)
	handle := func(h *rod.Hijack) {
		method := h.Request.Method()
		reqURL := h.Request.URL()
		// Same scope discipline enqueue (below) already applies to
		// discovered LINKS: a request to a third-party host (a CDN,
		// an analytics/ads beacon, an embedded widget's own backend)
		// observed only because the page happened to load it must
		// never become an injection-testing TARGET later -- that
		// would silently send attack payloads at infrastructure
		// this scan was never authorized to touch. Third-party requests
		// are also NOT counted against the target's own rate budget.
		if reqURL == nil || !strings.EqualFold(reqURL.Host, effectiveHost) {
			h.ContinueRequest(&proto.FetchContinueRequest{})
			return
		}
		// In-scope request to the target host: spend one token from the
		// scan-wide budget before it goes out (no-op when lim is nil). On
		// cancellation Wait returns an error we ignore and still continue,
		// so a tearing-down browser never leaves a request hung.
		_ = lim.Wait(ctx)
		// Capture only the request types worth replaying as API endpoints
		// (XHR/Fetch); the other resource types are intercepted solely so
		// they draw from the rate budget above.
		if capturableResourceType(h.Request.Type()) {
			contentType := hijackContentType(h.Request)
			body := h.Request.Body()
			authHeader := hijackAuthorizationHeader(h.Request)
			shape := requestShapeKey(method, reqURL.String(), jsonTopLevelFieldNames(contentType, body))
			capturedMu.Lock()
			if !capturedShape[shape] && len(captured) < maxCapturedRequests {
				capturedShape[shape] = true
				captured = append(captured, CapturedRequest{
					Method:      method,
					URL:         reqURL.String(),
					ContentType: contentType,
					Body:        body,
				})
			}
			if authHeader != "" {
				capturedAuthHeader = authHeader
			}
			capturedMu.Unlock()
		}
		h.ContinueRequest(&proto.FetchContinueRequest{})
	}
	// Always intercept XHR/Fetch (needed for SPA API capture). When a rate
	// cap is active, also intercept every other ordinary resource type so
	// the browser's WHOLE request stream is throttled, not just its API
	// calls -- handler matching is by URL pattern only ("*" matches all),
	// so one shared handler serves every registered resource type and the
	// first match wins (go-rod HijackRouter dispatch); the extra entries
	// only widen which types Chrome pauses.
	interceptTypes := []proto.NetworkResourceType{
		proto.NetworkResourceTypeXHR,
		proto.NetworkResourceTypeFetch,
	}
	if lim != nil {
		interceptTypes = append(interceptTypes,
			proto.NetworkResourceTypeDocument,
			proto.NetworkResourceTypeStylesheet,
			proto.NetworkResourceTypeImage,
			proto.NetworkResourceTypeMedia,
			proto.NetworkResourceTypeFont,
			proto.NetworkResourceTypeScript,
			proto.NetworkResourceTypeTextTrack,
			proto.NetworkResourceTypeManifest,
			proto.NetworkResourceTypePing,
			proto.NetworkResourceTypeCSPViolationReport,
			proto.NetworkResourceTypePreflight,
			proto.NetworkResourceTypeOther,
		)
	}
	for _, rt := range interceptTypes {
		_ = hijackRouter.Add("*", rt, handle)
	}
	go hijackRouter.Run()
	// Stop, not MustStop: see login.go's identical attemptLogin fix --
	// MustStop() panics if ctx's deadline already passed, which would
	// crash the whole server from inside this deferred cleanup call
	// alone.
	defer func() { _ = hijackRouter.Stop() }()

	// viaOpener records every queued link that was discovered through a
	// JS-driven "opener" call (jsOpenerTargets -- window.open/location.*
	// idioms, or a custom-named helper function wrapping one, see that
	// function's own doc comment) rather than an ordinary href. See the
	// main crawl loop below (single-page mode's own popup-follow
	// exception) for why this distinction matters: a popup this tightly
	// coupled to the ONE page single-page mode was asked to test is
	// conceptually part of testing that page, not general site
	// crawling -- found live (2026-09-30, a real DVWA target): its own
	// "SQL Injection" challenge at High security level has NO form on
	// the page itself at all, only a popUp('session-input.php') link;
	// single-page mode's own maxPages=1 budget used to make it
	// structurally impossible to ever reach that page, silently
	// guaranteeing single-page mode could never find this (or any
	// similarly-shaped) real vulnerability no matter how the rest of
	// this project's own detection logic improved.
	viaOpener := map[string]bool{}

	enqueue := func(base, href string, isPopup bool) {
		if len(queue) >= queueGrowthCap {
			return // memory-safety valve only, see queueGrowthCap
		}
		resolved := resolveHref(base, href)
		if resolved == "" {
			return
		}
		linkKey := routeAwareKey(resolved)
		if visited[linkKey] || queued[linkKey] {
			return
		}
		u, err := url.Parse(resolved)
		if err != nil || u.Host != effectiveHost {
			return // stay on the same host this session was authenticated against
		}
		if isStaticAssetPath(u.Path) {
			return // see staticAssetExtensions' own doc comment
		}
		if dangerousLinkRe.MatchString(u.Path) || dangerousLinkRe.MatchString(u.RawQuery) {
			return
		}
		if isPopup {
			viaOpener[linkKey] = true
		}
		queued[linkKey] = true
		queue = append(queue, resolved)
		if resume.OnQueued != nil {
			queuePosition++
			resume.OnQueued(resolved, queuePosition)
		}
	}

	// Additional seeds (see extraSeeds' own doc comment above), queued
	// right after startURL, before the crawl loop below ever runs --
	// routed through this SAME enqueue() the crawl itself uses for
	// every other discovered link, not just fragment-based dedup. Found
	// live: a cross-origin post-login redirect (a real, common pattern
	// -- login on accounts.example.com redirecting to app.example.com,
	// or to a third-party identity provider entirely) was previously
	// added directly to queue with no host-scope check at all, handing
	// the full vulnerability-testing battery to a page genuinely outside
	// the scan's intended scope. enqueue's own host-scope/dangerous-link
	// checks now apply identically, so an out-of-scope extraSeed is
	// silently skipped exactly like an out-of-scope link discovered
	// during the crawl itself would be, while a same-scope extraSeed
	// (the common case: most sites' post-login landing page stays on
	// the same host, often literally "/") is still added normally.
	for _, seed := range extraSeeds {
		seed = strings.TrimSpace(seed)
		if seed == "" {
			continue
		}
		enqueue(startURL, seed, false)
	}

	// popupFollowBudget bounds how many JS-opener-discovered ("popup")
	// pages the main loop below may visit BEYOND maxPages -- see
	// viaOpener's own doc comment for why this exception exists at all
	// (single-page mode's real-world SQLi-behind-a-popup gap) and
	// maxSinglePagePopupFollows' own doc comment for why this number.
	// Left at 0 for an ordinary (non-single-page) crawl: maxPages there
	// is already generous enough that hitting it AND still having an
	// un-visited popup queued is a rare edge case, not worth a special
	// exception -- only single-page mode's own maxPages==1 makes this
	// exception load-bearing.
	popupFollowBudget := 0
	if maxPages <= maxPagesConsideredSinglePage {
		popupFollowBudget = maxSinglePagePopupFollows
	}
	popupPagesVisited := 0

	for len(queue) > 0 {
		if ctx.Err() != nil {
			break
		}
		next, rest := queue[0], queue[1:]
		queue = rest

		key := routeAwareKey(next)
		if visited[key] {
			continue
		}
		withinBudget := len(pages) < maxPages
		popupException := !withinBudget && viaOpener[key] && popupPagesVisited < popupFollowBudget
		if !withinBudget && !popupException {
			continue // budget exhausted, and this link isn't a popup-follow exception
		}
		if popupException {
			popupPagesVisited++
		}
		visited[key] = true

		if onPage != nil {
			onPage(next)
		}
		if err := navigateWithRetry(page, next); err != nil {
			navigateFailures++
			failedURLs = append(failedURLs, next)
			continue
		}
		// A real, scripted username/password login is on file for this
		// host (cred.Username != "") AND next isn't the login page
		// itself (a "Login"/nav link discovered and queued like any
		// other -- visiting THAT is supposed to show a login form, not
		// evidence anything died) AND the page landed on unexpectedly
		// looks like a login page: the session died sometime between the
		// last page and this one. Recover right here, in place, on this
		// SAME tab -- see relogin.go's own doc comment for why this is
		// the only mechanism that can see (and fix) this at all; without
		// it, every remaining URL in queue gets "crawled" as the login
		// page for the rest of this call, and onPageLoaded below (domxss/
		// uploadtest/JS-form-extraction) runs against that login page
		// instead of the real one, over and over.
		if cred.Username != "" && !sameLoginTarget(cred.LoginURL, next) && SessionLooksDead(page, next) {
			if ok, _ := Relogin(page, cred, next); ok {
				sessionRecoveries++
			}
		}
		dismissBlockingModal(page)
		base := currentURL(page, next)
		if bu, err := url.Parse(base); err == nil && bu.Host != "" {
			if len(pages) == 0 && (b.allowedHost == nil || b.allowedHost(bu.Host)) {
				effectiveHost = bu.Host
			}
			if bu.Host != effectiveHost {
				// Landed on a host this crawl was never scoped to reach
				// -- most commonly a same-host URL (a "discovered
				// directory", a queued link) that itself redirects
				// externally: a stale/expired path bouncing to a parked
				// domain, a logout link hitting an SSO provider, etc.
				// Treated exactly like navigateWithRetry failing
				// outright: never handed to onPageLoaded (domxss/JS-
				// form-extraction/upload-test), never counted as a
				// crawled page, its scripts/links never harvested. See
				// SetAllowedHost's own doc comment for the live incident
				// (a "discovered directory" seed on server.vulnapp.id
				// redirecting to www.irongeek.com, an entirely unrelated
				// external site, which then got the FULL per-page
				// testing battery run against it) this closes.
				navigateFailures++
				failedURLs = append(failedURLs, next)
				continue
			}
		}
		// The page the browser actually LANDED on (after redirects) is
		// marked visited too, not just the URL that was asked for. Found
		// live (globe.gov, 2026-12-04): start URL https://globe.gov
		// redirected to https://www.globe.gov/, which was never marked, so
		// the same homepage was crawled -- and given the full ~8-minute
		// domxss/JS-form battery -- again via "/#main-content" and again
		// via "https://www.globe.gov". When the landing page was ALREADY
		// fully processed, next is still recorded as a crawled page
		// (pages/onVisited unchanged, so later phases see exactly the URLs
		// they saw before), but the in-browser battery and link harvest are
		// not repeated on a page they already ran on.
		landedKey := routeAwareKey(base)
		alreadyProcessed := landedKey != key && visited[landedKey]
		visited[landedKey] = true
		pages = append(pages, next)
		if popupException {
			popupPages = append(popupPages, next)
		}
		if alreadyProcessed {
			if resume.OnVisited != nil {
				resume.OnVisited(next)
			}
			continue
		}

		if onPageLoaded != nil {
			onPageLoaded(page, base)
		}

		dom := extractPageDOM(page)

		for _, src := range resolveScriptSources(base, dom.ScriptSrcs) {
			if !visitedScripts[src] {
				visitedScripts[src] = true
				scripts = append(scripts, src)
			}
			if scriptPageSeen[src] == nil {
				scriptPageSeen[src] = map[string]bool{}
			}
			if !scriptPageSeen[src][base] {
				scriptPageSeen[src][base] = true
				scriptPages[src] = append(scriptPages[src], base)
			}
		}

		// <a> tags (href + onclick) and every other onclick-bearing
		// element -- see extractPageDOM's doc comment for why this is
		// one JS round-trip instead of the two Elements() queries + a
		// separate Attribute() call per element this used to be.
		for _, l := range dom.Links {
			href := strings.TrimSpace(l.Href)
			lower := strings.ToLower(href)
			switch {
			case href == "" || strings.HasPrefix(lower, "mailto:") || strings.HasPrefix(lower, "tel:"):
				// nothing to follow
			case strings.HasPrefix(lower, "javascript:"):
				for _, target := range jsOpenerTargets(href) {
					enqueue(base, target, true)
				}
			default:
				enqueue(base, href, false)
			}
			for _, target := range jsOpenerTargets(l.Onclick) {
				enqueue(base, target, true)
			}
		}
		for _, onclick := range dom.Onclicks {
			for _, target := range jsOpenerTargets(onclick) {
				enqueue(base, target, true)
			}
		}

		// Dropdown/menu toggles: actually click each one open, harvest
		// any <a href> that appears as a result (a real DOM read, so
		// it catches menu items rendered by any framework, not just
		// ones with a literal href already present), then click again
		// to close before trying the next -- so opening one menu can't
		// shadow another further down the same page. Skipped entirely
		// for a submit button (clicking it could actually submit a
		// form) or any toggle whose own visible text looks like a
		// state-changing action -- see dangerousActionWordRe.
		if toggles, err := page.Timeout(10 * time.Second).Elements(menuToggleSelector); err == nil {
			if len(toggles) > maxMenuTogglesPerPage {
				toggles = toggles[:maxMenuTogglesPerPage]
			}
			for _, toggle := range toggles {
				if ctx.Err() != nil {
					break
				}
				if typeAttr, _ := toggle.Timeout(2 * time.Second).Attribute("type"); typeAttr != nil && strings.EqualFold(*typeAttr, "submit") {
					continue
				}
				if text, err := toggle.Timeout(2 * time.Second).Text(); err == nil && dangerousActionWordRe.MatchString(text) {
					continue
				}

				if !clickWithHardTimeout(toggle, proto.InputMouseButtonLeft, 3*time.Second) {
					continue
				}
				_ = page.Timeout(2 * time.Second).WaitStable(200 * time.Millisecond)

				// Bulk-read every <a> href in ONE JS round-trip instead
				// of an Elements("a") query plus a separate Attribute()
				// call per link (same fix as extractPageDOM elsewhere in
				// this file, applied here too). Found live: this ran
				// after EVERY toggle click -- up to 30 times per page --
				// so on a real content page with dozens of links, that
				// used to be 30x(1 query + N per-element calls), one of
				// the largest remaining costs in the whole crawl.
				for _, href := range revealedHrefs(page) {
					href = strings.TrimSpace(href)
					lower := strings.ToLower(href)
					if href == "" || strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "mailto:") || strings.HasPrefix(lower, "tel:") {
						continue
					}
					enqueue(base, href, false)
				}

				// Most toggles are click-to-open/click-to-close --
				// close it again so it doesn't cover the next
				// candidate. Harmless if this one doesn't toggle that
				// way (worst case, it's still open for the next click,
				// which just won't find anything new).
				_ = clickWithHardTimeout(toggle, proto.InputMouseButtonLeft, 3*time.Second)
				_ = page.Timeout(2 * time.Second).WaitStable(200 * time.Millisecond)
			}
		}

		// Primary navigation rendered as non-anchor clickable elements
		// (a <nav>/role="navigation" button/role="button" with no real
		// href) -- see navButtonSelector's own doc comment for the real,
		// live gap this closes. Unlike a toggle above (assumed to reveal
		// more content on the SAME page in place, closed again
		// afterward), a real navigation click actually LEAVES the page,
		// so each candidate needs its own fresh reload of next to click
		// from -- tried by INDEX, not by keeping the original element
		// handle (go-rod invalidates that the instant a navigation
		// replaces the DOM it belonged to).
		//
		// Queried against the CURRENT page (already on next -- no
		// forced reload here) and the whole block skipped entirely when
		// nothing matches: found live (2026-10-01) that unconditionally
		// reloading next first, THEN once more to restore it afterward,
		// cost every single crawled page 2 extra real HTTP requests
		// regardless of whether it had any nav-button candidates at
		// all -- the overwhelming majority of ordinary pages, which
		// silently TRIPLED total request volume project-wide for zero
		// benefit on any page that never needed this at all.
		if els, elErr := page.Timeout(10 * time.Second).Elements(navButtonSelector); elErr == nil && len(els) > 0 {
			navCandidateCount := len(els)
			if navCandidateCount > maxNavButtonClicksPerPage {
				navCandidateCount = maxNavButtonClicksPerPage
			}
			for i := 0; i < navCandidateCount; i++ {
				if ctx.Err() != nil {
					break
				}
				if i > 0 {
					// Every candidate after the first needs its own
					// fresh reload: the previous one's click, if it
					// navigated, left the page somewhere else entirely,
					// and even one that didn't navigate may have
					// shifted element indices via an in-place DOM/state
					// change.
					if err := navigateWithRetry(page, next); err != nil {
						break
					}
					_ = page.Timeout(2 * time.Second).WaitStable(200 * time.Millisecond)
					var reErr error
					els, reErr = page.Timeout(10 * time.Second).Elements(navButtonSelector)
					if reErr != nil {
						break
					}
				}
				if i >= len(els) {
					continue
				}
				el := els[i]
				if typeAttr, _ := el.Timeout(2 * time.Second).Attribute("type"); typeAttr != nil && strings.EqualFold(*typeAttr, "submit") {
					continue
				}
				if text, err := el.Timeout(2 * time.Second).Text(); err == nil && dangerousActionWordRe.MatchString(text) {
					continue
				}
				beforeURL := currentURL(page, next)
				if !clickWithHardTimeout(el, proto.InputMouseButtonLeft, 3*time.Second) {
					continue
				}
				_ = page.Timeout(3 * time.Second).WaitStable(300 * time.Millisecond)
				afterURL := currentURL(page, next)
				if routeAwareKey(afterURL) == routeAwareKey(beforeURL) {
					continue // didn't actually navigate anywhere -- an in-place state change, not primary navigation
				}
				enqueue(base, afterURL, false)
			}
			// Restore next as this iteration's own current page before
			// moving on -- the next queue iteration's own dead-session
			// check (SessionLooksDead, above) assumes page is still
			// showing SOME page from this same authenticated crawl, not
			// wherever the last nav-button candidate happened to leave
			// it. Only reached when at least one candidate existed
			// above (and therefore only ever cost a real navigation
			// when this whole mechanism actually did something).
			_ = navigateWithRetry(page, next)
		}

		// Persisted only now, after every check this loop iteration runs
		// against next (onPageLoaded's domxss/uploadtest battery
		// included) has actually finished -- see CrawlResumeState's own
		// doc comment for why "visited" has to mean "fully done", not
		// merely "navigated to".
		if resume.OnVisited != nil {
			resume.OnVisited(next)
		}
	}
	capturedMu.Lock()
	capturedOut := captured
	capturedAuthHeaderOut := capturedAuthHeader
	capturedMu.Unlock()
	return CrawlResult{Pages: pages, Scripts: scripts, ScriptPages: scriptPages, PopupPages: popupPages, NavigateFailures: navigateFailures, FailedURLs: failedURLs, Cookies: httpCookies(page), CapturedAuthHeader: capturedAuthHeaderOut, SessionRecoveries: sessionRecoveries, CapturedRequests: capturedOut}
}

// pageLink is one <a> tag's href+onclick, as bulk-extracted by extractPageDOM.
type pageLink struct {
	Href    string `json:"href"`
	Onclick string `json:"onclick"`
}

// pageDOM is everything extractPageDOM pulls out of a page in one shot:
// every <a> tag's href+onclick, every other onclick-bearing element's
// onclick, and every <script src="...">.
type pageDOM struct {
	Links      []pageLink `json:"links"`
	Onclicks   []string   `json:"onclicks"`
	ScriptSrcs []string   `json:"scriptSrcs"`
}

// extractPageDOM bulk-extracts links, onclick handlers, and script
// sources in ONE JS round-trip -- these used to be 3 separate Eval()
// calls (one per data type), each independently paying go-rod's own
// retry cost if the page's JS execution context isn't fully ready yet
// right after navigation (Eval automatically retries with backoff on
// ErrCtxNotFound). Found live: a completely trivial page ("0 scripts,
// 0 links found") was still taking ~20+ seconds for exactly this
// step -- 3 separate calls each potentially paying that context-not-
// ready retry tax independently, on TOP of the real per-page work.
// Collapsing to 1 call pays that tax (if it's paid at all) once
// instead of up to 3 times.
// clickWithHardTimeout clicks el, never blocking the CALLER longer than
// roughly timeout regardless of whether el.Click() itself actually
// honors its own rod.Timeout() the way it's supposed to. Found live
// (2026-10-19, the real Intigriti "Halloween Store" challenge, via a
// real pprof goroutine dump -- not a guess): a `toggle.Timeout(3*time.
// Second).Click(...)` call stayed blocked in go-rod's own underlying
// CDP round-trip (lib/cdp.(*Client).Call) for 7+ minutes under this
// target's already-confirmed connection-reuse desync flakiness --
// rod's own per-call Timeout wrapper evidently doesn't reliably bound
// Click()'s full internal work in every case, silently hanging the
// entire scan on ONE click instead of failing fast the way every OTHER
// timeout-wrapped call in this project reliably does.
//
// The underlying goroutine is deliberately ABANDONED (not cancelled)
// if it doesn't finish within the grace period -- CDP multiplexes
// concurrent calls on the same page by request ID over one websocket,
// so a late, discarded response from this goroutine arriving after the
// caller has moved on is harmless; nothing ever reads it. Returns false
// on a timeout OR a real click error, exactly like checking a plain
// Click() call's own error return would otherwise look to a caller.
func clickWithHardTimeout(el *rod.Element, button proto.InputMouseButton, timeout time.Duration) bool {
	done := make(chan error, 1)
	go func() {
		done <- el.Timeout(timeout).Click(button, 1)
	}()
	select {
	case err := <-done:
		return err == nil
	case <-time.After(timeout + 2*time.Second):
		return false
	}
}

// ClickWithHardTimeout is clickWithHardTimeout for other packages
// (xssverify) that drive their own rod pages and hit the same
// Click()-ignores-its-own-Timeout hang.
func ClickWithHardTimeout(el *rod.Element, button proto.InputMouseButton, timeout time.Duration) bool {
	return clickWithHardTimeout(el, button, timeout)
}

func extractPageDOM(page *rod.Page) pageDOM {
	res, err := page.Timeout(10 * time.Second).Eval(`() => JSON.stringify({
		links: Array.from(document.querySelectorAll('a')).map(a => ({
			href: a.getAttribute('href') || '',
			onclick: a.getAttribute('onclick') || '',
		})),
		onclicks: Array.from(document.querySelectorAll('[onclick]')).map(el => el.getAttribute('onclick') || ''),
		scriptSrcs: Array.from(document.querySelectorAll('script[src]')).map(el => el.getAttribute('src') || ''),
	})`)
	if err != nil {
		return pageDOM{}
	}
	var out pageDOM
	_ = json.Unmarshal([]byte(res.Value.Str()), &out)
	return out
}

// revealedHrefs bulk-reads every <a> tag's href on the page in one JS
// round-trip -- used after clicking open a menu/dropdown/tab toggle,
// where only the plain href (not onclick, not script srcs) matters.
// Kept separate from extractPageDOM/pageDOM since re-querying the full
// combined payload there for just this one field would cost the same
// single round-trip anyway but parse a heavier JSON shape for no
// reason, called up to maxMenuTogglesPerPage times per page.
func revealedHrefs(page *rod.Page) []string {
	res, err := page.Timeout(5 * time.Second).Eval(`() => JSON.stringify(
		Array.from(document.querySelectorAll('a')).map(a => a.getAttribute('href') || '')
	)`)
	if err != nil {
		return nil
	}
	var out []string
	_ = json.Unmarshal([]byte(res.Value.Str()), &out)
	return out
}

// resolveScriptSources resolves extractPageDOM's raw script src strings
// to absolute URLs against base, dropping anything that fails to parse.
func resolveScriptSources(base string, rawSrcs []string) []string {
	var out []string
	for _, src := range rawSrcs {
		src = strings.TrimSpace(src)
		if src == "" {
			continue
		}
		if resolved := resolveHref(base, src); resolved != "" {
			out = append(out, resolved)
		}
	}
	return out
}

func resolveHref(base, href string) string {
	b, err := url.Parse(base)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(href)
	if err != nil {
		return ""
	}
	resolved := b.ResolveReference(ref)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return ""
	}
	return resolved.String()
}

// fallbackCrawlMaxPages caps FallbackLinkCrawl's own discovered-page
// count, seed page included -- this is a last-resort discovery pass
// for when the real browser crawl got blocked entirely, not a
// replacement crawler, so it deliberately stays small and single-pass
// (no recursion into whatever it finds).
const fallbackCrawlMaxPages = 25

// FallbackLinkCrawl is a plain net/http GET + static <a href>
// extraction of startURL -- no JS execution, no headless-Chromium
// fingerprint at all -- used only when Browser.Crawl's own
// CrawlResult.NavigateFailures shows the real browser crawl was
// blocked (bot-detection/a WAF fingerprinting the headless browser
// specifically, as confirmed live against divd.fund's Wordfence),
// so hostPages/formchecks aren't left completely empty just because
// the BROWSER couldn't get through. Discovery-only: the pages this
// returns are never used to claim or influence any Exploited/
// vulnerability verdict by themselves.
//
// allowedHost, if non-nil, gates whether startURL's own first-response
// redirect target is trusted as the crawl's effective host -- same
// purpose, same live incident, as Browser.SetAllowedHost; nil trusts
// any redirect target, matching this function's original behavior.
func FallbackLinkCrawl(ctx context.Context, client *http.Client, startURL string, allowedHost func(string) bool) []string {
	start, err := url.Parse(startURL)
	if err != nil {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, startURL, nil)
	if err != nil {
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
	if err != nil {
		return nil
	}

	base := startURL
	effectiveHost := start.Host
	if resp.Request != nil && resp.Request.URL != nil {
		base = resp.Request.URL.String()
		if h := resp.Request.URL.Host; h != "" && (allowedHost == nil || allowedHost(h)) {
			effectiveHost = h
		}
	}

	out := []string{startURL}
	seen := map[string]bool{stripFragment(startURL): true}

	tokenizer := html.NewTokenizer(bytes.NewReader(body))
	for len(out) < fallbackCrawlMaxPages {
		if tokenizer.Next() == html.ErrorToken {
			break
		}
		tok := tokenizer.Token()
		if tok.Data != "a" {
			continue
		}
		for _, attr := range tok.Attr {
			if attr.Key != "href" {
				continue
			}
			href := strings.TrimSpace(attr.Val)
			lower := strings.ToLower(href)
			if href == "" || strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "mailto:") || strings.HasPrefix(lower, "tel:") {
				break
			}
			resolved := resolveHref(base, href)
			if resolved == "" {
				break
			}
			key := stripFragment(resolved)
			if seen[key] {
				break
			}
			u, err := url.Parse(resolved)
			if err != nil || u.Host != effectiveHost {
				break
			}
			if dangerousLinkRe.MatchString(u.Path) || dangerousLinkRe.MatchString(u.RawQuery) {
				break
			}
			seen[key] = true
			out = append(out, resolved)
			break
		}
	}
	return out
}

func stripFragment(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.Fragment = ""
	u.RawFragment = ""
	normalizeKeyURL(u)
	return u.String()
}

// normalizeKeyURL makes URLs that are the same request compare equal as
// crawl dedup keys: an empty path IS "/" (https://www.globe.gov and
// https://www.globe.gov/ fetch the identical resource -- the globe.gov
// crawl visited both), and the host is case-insensitive.
func normalizeKeyURL(u *url.URL) {
	u.Host = strings.ToLower(u.Host)
	if u.Path == "" && u.RawPath == "" && u.Opaque == "" && u.Host != "" {
		u.Path = "/"
	}
}

// routeAwareKey returns the key the main crawl loop uses to decide
// whether rawURL is "the same page" as one already seen -- stripFragment's
// own plain origin+path+query, UNLESS the fragment itself is ROUTE-shaped
// (starts with "/", e.g. "#/search", "#/contact") rather than a plain
// in-page anchor (e.g. "#section2", "#top"). Hash-based client-side
// routing (Angular/Vue/React Router's hash mode, among others) uses
// exactly this "#/path" convention to mean a genuinely different view
// with different content -- entirely distinct from a traditional anchor
// that just scrolls to a position on the SAME rendered page, which is
// all stripFragment's unconditional behavior was ever written for.
// Collapsing both cases down to the bare origin+path means this
// crawler could never discover more than the FIRST hash-route of any
// hash-routed SPA at all: every other route looks like an
// already-visited duplicate the instant the first one is seen. Found
// live (2026-10-07, OWASP Juice Shop -- an Angular app using hash-mode
// routing, confirmed directly by reading its own built main.js): true
// regardless of single-page mode being on or off, since this dedup
// logic sits underneath both.
//
// Deliberately NOT applied to FallbackLinkCrawl's own identical-looking
// dedup (stripFragment used directly there): that function fetches
// pages with a plain HTTP client, never executing any client-side JS,
// so every hash-route of a given page would return byte-identical HTML
// regardless of fragment -- there is no additional content a
// route-aware key could ever actually reach there.
func routeAwareKey(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return stripFragment(rawURL)
	}
	if strings.HasPrefix(u.Fragment, "/") {
		normalizeKeyURL(u)
		return u.String()
	}
	return stripFragment(rawURL)
}

