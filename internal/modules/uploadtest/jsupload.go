// jsupload.go handles file-upload cases FindUploadForms structurally
// can never see, which turns out to be broader than just "no <form>
// at all": on a real JS-framework (React/Vue/Next.js) site, the page
// a plain HTTP GET returns is often just the initial server-sent
// shell -- the actual form, upload widget included, only exists after
// client-side rendering. FindUploadForms operates on that static HTML
// and has no way to see anything client-rendered, EVEN IF that
// rendered markup technically includes a normal <form> wrapper.
// Confirmed directly against a real site's profile-picture upload:
// its file input has a real <form> ancestor in the live DOM, but
// FindUploadForms still can't see it at all. So this package doesn't
// limit itself to form-less inputs -- it drives the real browser for
// ANY live file input found while crawling: attach a payload file via
// the DOM, click whatever actually submits it, and observe the
// resulting multipart request on the page's own network traffic --
// then hand the result to the exact same classify* functions the
// HTTP-based path already uses, so both paths report findings
// identically once a submission happens. A page whose form-based
// input IS visible to a plain GET (a traditional server-rendered
// site) gets tested twice, once by each path -- redundant but
// harmless, and far safer than trying to guess which case applies.
package uploadtest

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/input"
	"github.com/go-rod/rod/lib/proto"

	"bbtool/internal/htmlform"
	"bbtool/internal/httpcheck"
	"bbtool/internal/httpproxy"
	"bbtool/internal/modules/authcrawl"
	"bbtool/internal/ratelimit"
)

// captureBrowserRequest builds a raw HTTP/1.1 request (the same shape
// rawreq.Capture produces for net/http-based requests) from a go-rod
// intercepted request, so a browser-driven upload/submission is just as
// replayable in Burp Repeater as every other module's findings.
// go-rod's own hijack API only exposes method/URL/headers/body
// individually (no raw-wire-bytes accessor), so this is built by hand
// rather than via httputil.DumpRequestOut.
func captureBrowserRequest(req *rod.HijackRequest) string {
	u := req.URL()
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", req.Method(), path)
	hostWritten := false
	for k, v := range req.Headers() {
		if strings.EqualFold(k, "host") {
			hostWritten = true
		}
		fmt.Fprintf(&b, "%s: %s\r\n", k, v.Str())
	}
	if !hostWritten {
		fmt.Fprintf(&b, "Host: %s\r\n", u.Host)
	}
	b.WriteString("\r\n")
	b.WriteString(req.Body())
	return b.String()
}

// hijackClient performs the real network request for a browser upload
// submission go-rod intercepted (Page.HijackRequests) -- this IS the
// actual multipart upload attempt reaching the target, not a mocked
// response, so it gets the same InsecureSkipVerify + proxy treatment
// as every other outbound client in this project rather than using
// http.DefaultClient.
func hijackClient(ctx context.Context) *http.Client {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(ctx, transport)
	return &http.Client{Transport: ratelimit.WrapTransport(ctx, transport)}
}

// clickLikelySubmitJS finds and clicks whatever control looks like it
// submits the file input's form -- shared between submitViaBrowser
// and TestFormFieldXSS, which both need to actually submit the same
// way after filling in whatever they're testing.
const clickLikelySubmitJS = `() => {
	const input = document.querySelector('input[type="file"]');
	if (!input) return false;
	const uploadWordRe = /upload|submit|save|send|attach|continue|update|confirm|apply|done|ok\b/i;
	const isAfterInput = (b) => Boolean(input.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
	const candidates = Array.from(document.querySelectorAll('button, input[type="submit"], input[type="button"], [role="button"]'));
	// Prefer a word-matching control that comes AFTER the file input in
	// document order: a real submit/send button is almost always the
	// last thing in the form, while a "reveal" trigger that shares a
	// word with this list (e.g. an "Attach file" button, itself
	// matched by "attach" here too) sits BEFORE the input it reveals.
	// Re-clicking that one instead of the real submit control is a
	// real bug this fixes -- confirmed by a fixture with distinct
	// Attach/Upload buttons where the naive first-match approach kept
	// re-clicking the (by-then inert) Attach button.
	let target = candidates.find(b => isAfterInput(b) && uploadWordRe.test(b.innerText || b.value || ''));
	if (!target) target = candidates.find(b => uploadWordRe.test(b.innerText || b.value || ''));
	if (!target) {
		// Last resort: the nearest button that comes after the file
		// input in document order (covers icon-only "go" buttons).
		const all = Array.from(document.querySelectorAll('button, input[type="submit"], [role="button"]'));
		const idx = all.findIndex(isAfterInput);
		target = idx >= 0 ? all[idx] : undefined;
	}
	if (target) { target.click(); return true; }
	return false;
}`

// revealFileInputJS clicks a plausible "Attach"/"Upload"/"Browse"/
// avatar-edit trigger if no <input type="file"> exists on the page
// yet. This is the same "doesn't exist until you click something"
// pattern already found and fixed for dropdown menus (crawl.go's
// menuToggleSelector handling) and for the login button (login.go) --
// a common upload widget is a styled button/icon (a paperclip, an
// "Attach file" label) that only creates or unhides the real, native
// file input on click, rather than having one sitting in the DOM
// already. Skipping straight to "no file input found" without trying
// this first silently misses exactly that kind of widget.
//
// textOf deliberately looks past the candidate's OWN visible text:
// confirmed live (2026-10-01, aaa-commetgastemp.24livehost.com, a real
// driver-profile page) against a profile-picture "edit" button that is
// ENTIRELY icon-only -- `<button class="btn-edit"><img alt="edit"
// src="edit-icon.svg"></button>`, no innerText, no aria-label, no
// title at all. The original version only ever looked at those three
// text sources, so a perfectly ordinary icon-button convention (an
// edit/camera/pencil glyph sitting next to an avatar, identified only
// by its child <img>'s alt text and/or its own CSS class) was
// completely invisible to it -- the file input this button reveals
// never got found, so the whole upload-test battery silently never
// ran against that page at all. Folding in nested <img alt="...">
// values and the candidate's own className string (both still just
// text, so the existing wordRe match -- now also widened to cover the
// icon vocabulary itself -- applies identically either way) closes
// that gap without changing anything about how a match gets used
// afterward: a click still only counts as a real reveal if a genuine
// <input type="file"> actually appears afterward (see
// ensureFileInputVisible), so a wrongly-matched "Edit" button that
// opens something unrelated costs nothing beyond a harmless click.
const revealFileInputJS = `() => {
	if (document.querySelector('input[type="file"]')) return 'already-present';
	const wordRe = /attach|upload|browse|add\s*(file|document|attachment)|avatar|photo|picture|camera|pencil|\bpic\b|\bedit\b/i;
	// Excludes any candidate living inside the page's own persistent
	// site-wide CHROME -- its header/nav/footer/aside landmark regions
	// (by tag, or by the equivalent ARIA role for a div-based layout) --
	// rather than the page's own distinct content. Found live
	// (stagingadmin.expertwitnessgateway.co.uk, 2026-10-19): this
	// trigger fired, clicked, and ran a FULL file-upload test battery
	// against a genuine "404, this page doesn't exist" error page --
	// the only thing on it that could possibly have matched wordRe was
	// the site's own shared header/nav chrome (an "edit profile
	// picture" icon or similar), rendered identically on literally
	// every page by the app's shared layout, with nothing to do with
	// THIS page's own (nonexistent) content at all. A real upload
	// feature this trigger is meant to find (the original incident that
	// justified building it at all, staging.expertwitnessgateway.co.uk's
	// own case-conversation page) lives in the page's own main content
	// area, never in shared chrome, so this loses no real coverage for
	// that case while cutting the site-wide noise this exact client
	// complained about.
	const isChrome = e => !!e.closest('header, nav, footer, aside, [role="banner"], [role="navigation"], [role="contentinfo"], [role="complementary"]');
	// A plain <a> whose href points somewhere real is an ordinary
	// navigational link, not a "reveal a hidden input" trigger -- its
	// text alone (e.g. "Upload your resume", a nav-menu link to an
	// upload PAGE) can trivially match wordRe by coincidence. Clicking
	// one navigates the browser away from the page this is supposed to
	// be testing entirely, silently losing whatever this page's own
	// links/forms were (found live: a homepage with nothing but an
	// ordinary "<a href=/upload>Upload</a>" nav link got navigated away
	// from before its OTHER links could be crawled). Only an <a> with
	// no real destination (no href, or a bare "#"/"javascript:" one --
	// the shape a JS-only styled-button trigger actually has) is a
	// legitimate candidate.
	const candidates = Array.from(document.querySelectorAll('button, a, [role="button"], label')).filter(e => {
		if (isChrome(e)) return false;
		if (e.tagName !== 'A') return true;
		const href = (e.getAttribute('href') || '').trim().toLowerCase();
		return href === '' || href === '#' || href.startsWith('javascript:');
	});
	const textOf = e => {
		const own = (e.innerText || e.getAttribute('aria-label') || e.title || '').toString();
		const imgAlts = Array.from(e.querySelectorAll('img[alt]')).map(i => i.getAttribute('alt') || '').join(' ');
		const cls = (e.className && e.className.toString) ? e.className.toString() : '';
		return own + ' ' + imgAlts + ' ' + cls;
	};
	const target = candidates.find(e => wordRe.test(textOf(e)));
	if (target) { target.click(); return 'clicked-trigger'; }
	return 'no-trigger-found';
}`

// ensureFileInputVisible makes sure page has a usable <input
// type="file"> before the caller tries to use one -- clicking a
// reveal trigger first if needed (see revealFileInputJS) -- and
// reports whether one is present afterward either way. Presses
// Escape afterward as a best-effort attempt to close whatever the
// click might have opened (a modal, an expanded panel) if it didn't
// actually contain a file input, so it doesn't linger open and
// confuse whatever runs on the page next.
func ensureFileInputVisible(page *rod.Page) bool {
	res, err := page.Timeout(5 * time.Second).Eval(revealFileInputJS)
	if err != nil {
		return false
	}
	if res.Value.Str() == "clicked-trigger" {
		_ = page.Timeout(3 * time.Second).WaitStable(300 * time.Millisecond)
	}
	has, err := page.Timeout(5 * time.Second).Eval(`() => document.querySelectorAll('input[type="file"]').length > 0`)
	found := err == nil && has.Value.Bool()
	if res.Value.Str() == "clicked-trigger" && !found {
		_ = page.Keyboard.Type(input.Escape)
	}
	return found
}

// ensureFileInputVisibleOrRecover is ensureFileInputVisible with one
// extra fallback: if no file input is found AND the page unexpectedly
// looks like a login page (authcrawl.SessionLooksDead), the session
// died mid-battery -- a real, confirmed case (2026-09-28,
// server.vulnapp.id, a DVWA target: the very first payload's own upload
// succeeded, but the session died sometime before the next one, and
// every remaining payload in the same battery then silently failed with
// this exact "no file input present" error, when the true story was "you
// got logged out"). Recovering here -- re-login on this SAME tab via
// authcrawl.Relogin, then retry the file-input check once -- is what
// lets the REST of the battery keep running normally instead of
// cascading into ~30 honest-but-misleading failures. cred.Username == ""
// (no credentials on file -- a CookieCredential/OTP session bbtool never
// scripted a login for) skips straight to the original behavior,
// unchanged.
func ensureFileInputVisibleOrRecover(page *rod.Page, pageURL string, cred authcrawl.ReloginCredentials) (found bool, recovered bool) {
	if ensureFileInputVisible(page) {
		return true, false
	}
	if cred.Username == "" || !authcrawl.SessionLooksDead(page, pageURL) {
		return false, false
	}
	if ok, _ := authcrawl.Relogin(page, cred, pageURL); !ok {
		return false, false
	}
	return ensureFileInputVisible(page), true
}

// FindJSFileInput reports whether page's live, rendered DOM has ANY
// <input type="file"> at all -- form-wrapped or not, and whether it
// was already present or only appeared after clicking a plausible
// reveal trigger (see ensureFileInputVisible).
//
// This deliberately does NOT limit itself to form-less inputs the way
// an earlier version did (reasoning: "a form-having input is already
// handled by FindUploadForms against the page's static HTML"). That
// reasoning breaks on a real SPA: confirmed directly against a real
// React site's profile-picture upload -- the file input DOES have a
// real <form> ancestor in the live, JS-rendered DOM, but FindUploadForms
// (which only ever sees whatever a plain HTTP GET returns, i.e. the
// server-sent shell before any client-side rendering happens) never
// sees that form at all. A form technically existing is not the same
// as it being visible to a static-HTML reader -- so any live file
// input found here is worth testing via the browser, whether or not
// it happens to have a <form> ancestor; TestViaBrowser's click-based
// submission works the same way regardless.
func FindJSFileInput(page *rod.Page) bool {
	return ensureFileInputVisible(page)
}

// browserSubmitResult is what one browser-driven upload attempt
// observed, or nothing if no matching network request showed up.
// requestURL is the upload endpoint itself (evidence/reporting only);
// resolvedURL -- found the same way submit()'s HTTP-based path finds
// it (a redirect Location header or a body link naming the uploaded
// file) -- is what actually gets fetched back to verify exploitation,
// same honesty rule as the HTTP path: never guess a location the
// response gave no real evidence for.
type browserSubmitResult struct {
	found       bool
	requestURL  string
	resolvedURL string
	status      int
	body        string
	contentType string
	rawReq      string

	// recovered is true when ensureFileInputVisibleOrRecover had to
	// re-login mid-attempt (the page unexpectedly looked logged-out) to
	// find this attempt's file input at all -- purely informational, so
	// TestViaBrowser's caller can log that a session-death recovery
	// happened, the same visibility crawl.go's own CrawlResult.SessionRecoveries
	// gives the main authenticated crawl.
	recovered bool
}

// fetchHeaderValue looks up a header (case-insensitively) in a Fetch
// domain response-header list -- the shape proto.FetchRequestPaused's
// own ResponseHeaders uses, which (unlike proto.NetworkHeaders) is a
// plain slice of name/value pairs, not a map.
func fetchHeaderValue(headers []*proto.FetchHeaderEntry, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// captureBrowserRequestFromPaused is captureBrowserRequest's counterpart
// for a Response-stage proto.FetchRequestPaused event (see
// submitViaBrowser's own doc comment for why this function's caller
// intercepts at the Response stage now, rather than Request). The body
// text is still built from e.Request.PostData, which inherits the exact
// same CDP limitation captureBrowserRequest's own doc comment already
// covers for a real multipart file upload -- confirmed authoritative,
// not just go-rod's own comment: proto.NetworkGetRequestPostData's
// generated doc comment (lib/proto/network.go) literally says "Request
// body string, omitting files from multipart requests", i.e. Chrome's
// DevTools Protocol has NO API anywhere -- Fetch OR Network domain --
// that exposes a real uploaded file's binary content back out to an
// intercepting client, by design. Unlike before, this is now purely
// cosmetic (the "Send to Repeater" raw-text convenience button): what
// actually reaches the target server is the browser's own natively-built
// request, untouched by any of this -- see submitViaBrowser.
func captureBrowserRequestFromPaused(e *proto.FetchRequestPaused) string {
	path := "/"
	if u, err := url.Parse(e.Request.URL); err == nil {
		if p := u.RequestURI(); p != "" {
			path = p
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", e.Request.Method, path)
	hostWritten := false
	for k, v := range e.Request.Headers {
		if strings.EqualFold(k, "host") {
			hostWritten = true
		}
		fmt.Fprintf(&b, "%s: %s\r\n", k, v.Str())
	}
	if !hostWritten {
		if u, err := url.Parse(e.Request.URL); err == nil {
			fmt.Fprintf(&b, "Host: %s\r\n", u.Host)
		}
	}
	b.WriteString("\r\n")
	b.WriteString(e.Request.PostData)
	return b.String()
}

// submitViaBrowser attaches localFilePath to page's form-less file
// input, clicks whatever control looks like it submits it, and
// captures the resulting multipart/form-data request's response over
// the page's own network traffic. Navigates back to pageURL first, so
// each attempt starts from the same clean state regardless of what a
// previous attempt's submission did to the page (many SPAs stay on
// the same route and just show a toast, but not all).
//
// Intercepts at the RESPONSE stage, not the default Request stage, and
// NEVER modifies or replays the request -- found live (2026-09-28,
// dssectrainer.24livehost.com): every uploaded file resolved to its
// correct on-server location (confirming this package's own location-
// resolution fix works) but with a genuinely empty body, even though the
// server visibly processed it as PHP (X-Powered-By header present). Root
// cause, confirmed directly against go-rod's own source (not guessed):
// the OLD version of this function intercepted at the default Request
// stage and called Hijack.LoadResponse(hijackClient(ctx), true), which
// REPLAYS the request through a completely separate Go http.Client built
// from HijackRequest.Body() -- whose own doc comment says outright "the
// devtools API doesn't support binary data yet, only string can be
// captured". Confirmed this isn't merely a size-threshold quirk either:
// proto.NetworkGetRequestPostData (the CDP command that exists
// specifically to recover post data too large for the inline field) has
// a generated doc comment that says "omitting files from multipart
// requests" explicitly -- Chrome deliberately never exposes a real
// uploaded file's bytes back out to ANY interception API, by design (a
// real go-rod SetFiles()-attached file is bytes read to fresh memory
// on the browser's own C++ side, no HTTP body ever reified into GC'd,
// devtools-visible bytes at all). So replaying it was ALWAYS going to
// silently upload the correct filename with 0 bytes of the real payload
// -- every "not exploitable" result this package has ever produced for
// a payload that should have executed was potentially this bug talking,
// not the target's own defenses. Pausing at Response stage instead lets
// the browser's own natively-built request (its real, correct, full
// binary body -- assembled entirely inside the browser process, never
// serialized through CDP's string-only postData field at all) reach the
// target server completely unmodified; this only pauses AFTER that real
// response has already come back, purely to read it back
// (Fetch.getResponseBody -- base64-safe both ways, no binary-loss risk
// reading the RESPONSE either) before letting it continue on to the
// page. See captureBrowserRequestFromPaused's own doc comment for the
// one remaining (now purely cosmetic) gap this doesn't fix.
// boundedContext derives a context bounded by BOTH d and ctx's own
// cancellation, from ctx directly -- NOT the page.Timeout(d).Context(ctx)
// chaining pattern every call site in this file used to use, which is
// NOT equivalent and silently discards d entirely: confirmed directly
// against go-rod's own source (context.go), Page.Context(ctx)
// unconditionally does `newObj.ctx = ctx`, OVERWRITING whatever context
// Page.Timeout(d) had just built via context.WithTimeout, one line
// earlier in the very same chain. So page.Timeout(d).Context(ctx) ends
// up IDENTICAL to a bare page.Context(ctx) -- the stated timeout is a
// complete no-op, and the operation is instead bounded only by
// whatever ctx itself allows. Traced back through this package's own
// caller (scan.go), that's hostCtx's hostHangCircuitBreaker -- sized in
// HOURS, not seconds. Confirmed live (2026-09-28, a real TWiki page on
// server.vulnapp.id): this hung a real scan for 10+ minutes straight on
// a single EachEvent wait stated as 10 seconds, immune to cancellation
// by anything shorter than the whole scan's own outer context -- the
// exact symptom (every internal Timeout() looking like it's being
// ignored) this fixes at the root, project-wide.
func boundedContext(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, d)
}

func submitViaBrowser(ctx context.Context, page *rod.Page, pageURL, filename, localFilePath string, cred authcrawl.ReloginCredentials) (browserSubmitResult, error) {
	navCtx, navCancel := boundedContext(ctx, 15*time.Second)
	defer navCancel()
	if err := page.Context(navCtx).Navigate(pageURL); err != nil {
		return browserSubmitResult{}, err
	}
	_ = page.Timeout(10 * time.Second).WaitStable(300 * time.Millisecond)
	found, recovered := ensureFileInputVisibleOrRecover(page, pageURL, cred)
	if !found {
		return browserSubmitResult{}, fmt.Errorf("no file input present, even after trying a reveal trigger")
	}

	el, err := page.Timeout(10 * time.Second).Element(`input[type="file"]`)
	if err != nil {
		return browserSubmitResult{}, fmt.Errorf("re-locating file input: %w", err)
	}
	// A fresh, independent timeout -- NOT el.SetFiles() called bare,
	// which would silently inherit whatever's LEFT of the Element()
	// call's own 10-second window above. Found live (2026-09-24,
	// dssectrainer.24livehost.com -- a real, non-local target with real
	// network latency): a slow-to-render page can spend most of that
	// 10 seconds just locating the element, leaving SetFiles (a real
	// CDP round-trip: DOM.setFileInputFiles) too little of the SAME
	// window to complete, failing with "context deadline exceeded" even
	// though the element itself was found just fine. Every local-fixture
	// test in this file's own test suite is fast enough that this never
	// surfaced there at all.
	if err := el.Timeout(15 * time.Second).SetFiles([]string{localFilePath}); err != nil {
		return browserSubmitResult{}, fmt.Errorf("attaching file: %w", err)
	}
	fillOtherFormFields(page)
	selectReactSelectDropdowns(page, nil)

	var resultMu sync.Mutex
	var result browserSubmitResult

	waitCtx, waitCancel := boundedContext(ctx, 10*time.Second)
	defer waitCancel()
	wait := page.Context(waitCtx).EachEvent(func(e *proto.FetchRequestPaused) bool {
		ct := ""
		if e.Request != nil {
			ct = strings.ToLower(e.Request.Headers["Content-Type"].Str())
		}
		if !strings.Contains(ct, "multipart/form-data") {
			_ = proto.FetchContinueResponse{RequestID: e.RequestID}.Call(page)
			return false
		}

		reqURL := e.Request.URL
		body := ""
		if bres, gerr := (proto.FetchGetResponseBody{RequestID: e.RequestID}).Call(page); gerr == nil {
			if bres.Base64Encoded {
				if decoded, derr := base64.StdEncoding.DecodeString(bres.Body); derr == nil {
					body = string(decoded)
				}
			} else {
				body = bres.Body
			}
		}

		resolved := ""
		if location := fetchHeaderValue(e.ResponseHeaders, "Location"); location != "" && containsAsBoundedToken(location, filename) {
			if abs, aerr := (htmlform.Form{Action: location}).ResolveAction(reqURL); aerr == nil {
				resolved = abs
			}
		}
		if resolved == "" {
			resolved = findLinkTo(reqURL, body, filename)
		}

		status := 0
		if e.ResponseStatusCode != nil {
			status = *e.ResponseStatusCode
		}

		resultMu.Lock()
		result = browserSubmitResult{
			found:       true,
			requestURL:  reqURL,
			resolvedURL: resolved,
			status:      status,
			body:        body,
			contentType: fetchHeaderValue(e.ResponseHeaders, "Content-Type"),
			rawReq:      captureBrowserRequestFromPaused(e),
		}
		resultMu.Unlock()

		_ = proto.FetchContinueResponse{RequestID: e.RequestID}.Call(page)
		return true
	})

	// This pattern override has to happen AFTER EachEvent, not before:
	// EachEvent's own internal auto-enable-domain step (go-rod's private
	// eachEvent, browser.go) unconditionally re-issues a bare, pattern-
	// less Fetch.enable (default Request-stage, catch-all) the instant
	// it's called, which would silently overwrite a custom pattern
	// passed in earlier. Nothing races this: no click has fired yet at
	// this point, so there's no in-flight traffic that could be paused
	// under the momentarily-wrong default pattern.
	if err := (proto.FetchEnable{
		Patterns: []*proto.FetchRequestPattern{{RequestStage: proto.FetchRequestStageResponse}},
	}).Call(page); err != nil {
		return browserSubmitResult{}, fmt.Errorf("enabling response-stage network interception: %w", err)
	}

	_, evalErr := page.Timeout(5 * time.Second).Eval(clickLikelySubmitJS)
	if evalErr != nil {
		_ = proto.FetchDisable{}.Call(page)
		return browserSubmitResult{}, fmt.Errorf("clicking submit control: %w", evalErr)
	}

	wait()
	_ = proto.FetchDisable{}.Call(page)

	resultMu.Lock()
	defer resultMu.Unlock()
	result.recovered = recovered
	return result, nil
}

// fillOtherFormFields fills in every OTHER control sharing the file
// input's form (text/email/tel/number/url/date/textarea inputs get a
// type-appropriate placeholder value, a select gets its first real
// option, checkboxes get checked, one radio per name-group gets
// picked) -- real sites very often gate the whole form's submission
// behind client-side "required field" validation, so an upload
// attempt with every other field left empty frequently never actually
// submits at all, silently, with nothing to show it failed for that
// reason rather than because the upload itself was rejected. Fields
// that already have a value (a profile-edit form pre-filled with the
// account's real data, say) are left alone.
//
// Setting .value directly doesn't reliably register with a React-
// controlled input -- React overrides the native property setter to
// track changes itself, so a plain assignment can be silently ignored
// by its own re-render. The fix (the same one testing-library/RTL
// uses) is calling the ORIGINAL prototype's setter explicitly before
// dispatching the input event, bypassing React's override so its
// change-tracking still sees a real update.
// fillOtherFormFields NEVER sets a value into a password-type field
// (see the JS `type === 'password'` exclusion below), regardless of
// whether it's already empty or pre-filled -- found live (2026-09-28):
// a real "Update Account" form's password field happened to already
// have a value (an insecure training app that redisplays the current
// password), so it accidentally survived unchanged via this function's
// own pre-existing `if (el.value) continue` guard -- but that guard
// does NOTHING for the far more common real-world case (almost every
// real edit-account/change-password form leaves password fields
// genuinely EMPTY, never redisplaying a value for security reasons):
// an empty password field would otherwise fall through to this
// function's generic guessValue() fallback and get filled with a
// literal test string, which -- once the form submits -- becomes the
// account's REAL new password. This function only ever runs on pages
// reached during the AUTHENTICATED crawl (a file-upload widget's own
// SIBLING form fields), so "the field belongs to the currently
// logged-in account" is the safe default assumption for every page it
// touches, not a per-page guess -- password is excluded unconditionally
// rather than only when non-empty, unlike every other field type this
// function fills.
func fillOtherFormFields(page *rod.Page) {
	_, _ = page.Timeout(5 * time.Second).Eval(`() => {
		const fileInput = document.querySelector('input[type="file"]');
		const scope = (fileInput && fileInput.form) ? fileInput.form : document;
		const setNativeValue = (el, value) => {
			const proto = Object.getPrototypeOf(el);
			const desc = Object.getOwnPropertyDescriptor(proto, 'value');
			if (desc && desc.set) { desc.set.call(el, value); } else { el.value = value; }
		};
		const guessValue = (el) => {
			const hint = ((el.name || '') + ' ' + (el.id || '') + ' ' + (el.placeholder || '') + ' ' + el.type).toLowerCase();
			if (el.type === 'email' || /email/.test(hint)) return 'bbtool-test@example.com';
			if (el.type === 'tel' || /phone|mobile/.test(hint)) return '1234567890';
			if (el.type === 'number') return '1';
			if (el.type === 'date') return '2020-01-01';
			if (el.type === 'url' || /website/.test(hint)) return 'https://example.com';
			if (/name/.test(hint)) return 'bbtool test';
			return 'bbtool-test';
		};
		const controls = Array.from(scope.querySelectorAll('input, textarea, select'));
		for (const el of controls) {
			if (el === fileInput || el.disabled) continue;
			// react-select's own typeahead input is handled separately
			// (selectReactSelectDropdowns) by a real keyboard interaction --
			// typing a placeholder value into it here would FILTER its
			// option list down to zero matches (confirmed directly against
			// a real site: an async-loaded dropdown that normally offers
			// several real choices showed none at all once a generic
			// 'bbtool-test' string had been typed into its search box),
			// which would make that keyboard-based selection impossible
			// regardless of call order.
			if (el.id && el.id.startsWith('react-select-')) continue;
			const type = (el.type || '').toLowerCase();
			// 'password' excluded unconditionally (even when empty) --
			// see this function's own doc comment for why an empty
			// password field is the dangerous case a bare "already has a
			// value" guard can't catch.
			if (type === 'file' || type === 'submit' || type === 'button' || type === 'hidden' || type === 'reset' || type === 'image' || type === 'password') continue;
			// A username/login-shaped field that's ALREADY pre-filled
			// (the account's own current username, redisplayed by the
			// server) is left untouched even though the generic
			// "if (el.value) continue" below would already skip it too --
			// this is the explicit, load-bearing version of that same
			// rule, matching htmlform.Input.IsCredentialField's identical
			// Go-side logic, so the two never drift apart. Case-boundary
			// normalized BEFORE lowercasing (a camelCase transition is
			// only visible while the original casing survives) -- see
			// htmlform.normalizeFieldNameForBoundaryMatch's own doc
			// comment for why \blogin\b/\buid\b alone miss "login_id"/
			// "accountUid"-shaped real field names otherwise.
			const rawHintForCred = (el.name || '') + ' ' + (el.id || '') + ' ' + (el.placeholder || '');
			const hintForCred = rawHintForCred.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_-]/g, ' ').toLowerCase();
			const looksLikeUsername = /user[\s_-]*name|\blogin\b|\buid\b|screen[\s_-]*name|account[\s_-]*name/.test(hintForCred);
			if (el.value && (type === 'email' || hintForCred.indexOf('email') !== -1 || looksLikeUsername)) continue;
			if (el.tagName === 'SELECT') {
				if (el.value) continue;
				const opt = Array.from(el.options).find(o => o.value && !o.disabled);
				if (opt) { el.value = opt.value; el.dispatchEvent(new Event('change', {bubbles: true})); }
				continue;
			}
			if (type === 'checkbox') {
				if (!el.checked) { el.checked = true; el.dispatchEvent(new Event('change', {bubbles: true})); el.dispatchEvent(new Event('click', {bubbles: true})); }
				continue;
			}
			if (type === 'radio') {
				if (el.name && !scope.querySelector('input[type="radio"][name="' + CSS.escape(el.name) + '"]:checked')) {
					el.checked = true;
					el.dispatchEvent(new Event('change', {bubbles: true}));
				}
				continue;
			}
			if (el.value) continue;
			setNativeValue(el, guessValue(el));
			el.dispatchEvent(new Event('input', {bubbles: true}));
			el.dispatchEvent(new Event('change', {bubbles: true}));
			el.dispatchEvent(new Event('blur', {bubbles: true}));
		}
	}`)
}

// maxReactSelectDropdownsPerForm bounds how many react-select-shaped
// dropdowns selectReactSelectDropdowns interacts with on one form --
// this real-world catalyst (a CRM's "Add Lead" form) had ~10, so this
// leaves comfortable headroom without risking a pathological page with
// many more stalling a single upload attempt.
const maxReactSelectDropdownsPerForm = 20

// selectReactSelectDropdowns picks the first option of every
// react-select-shaped dropdown on the page (or, when a file input's
// form is known, only those inside that form) by focusing its
// typeahead input and sending a real ArrowDown then Enter keypress.
//
// This exists because of a real, confirmed gap: react-select (one of
// the most widely used custom-dropdown libraries in production React
// apps) renders its selectable control as a plain text `<input>` used
// only for filtering -- setting that input's .value (what
// fillOtherFormFields does for ordinary fields) never actually selects
// anything, since react-select tracks the chosen option in its own
// internal state, not the input's value. Confirmed directly against a
// real site (a CRM's multi-dropdown "Add Lead" form): submitting with
// every ordinary field filled but every react-select left untouched
// was blocked client-side with "Please fill all required details" on
// every single payload attempt, so bbtool never observed a matching
// request for ANY of them -- not a payload problem, a field-filling
// gap. A real ArrowDown+Enter (react-select's own standard keyboard
// interaction: open the menu, or move to the first option if already
// open, then choose it) resolved the block in direct testing; setting
// the input's value via JS, or dispatching synthetic (non-native)
// keyboard events, does not -- react-select's keydown handling only
// responds to real key input, the same reason attemptLogin has to
// click a real button rather than call form.submit().
//
// react-select's own generated id convention (`react-select-N-input`
// for its Nth instance on the page) has been stable across major
// versions for years, so this needs no CSS-class matching (which
// varies per app/build, unlike a hardcoded convention this library
// itself guarantees).
func selectReactSelectDropdowns(page *rod.Page, formScope *rod.Element) {
	// Collect just the ids up front (plain strings, immune to DOM
	// churn) rather than holding element handles across the whole
	// loop. Confirmed as a real, necessary distinction against a real
	// site: this form's dropdowns load their own option data
	// asynchronously and progressively re-render as each one arrives
	// (observed placeholders like "Loading Owner...", "Loading
	// Source..."), which detaches any element handle grabbed before
	// that -- a plain property read on a handle grabbed early enough
	// timed out entirely (2s) for most of a 10-dropdown form once
	// enough of the page had re-rendered underneath it. Re-locating
	// each input fresh by id, right before touching it, sidesteps
	// staleness regardless of how many times the page re-renders.
	idsJS := `() => JSON.stringify(Array.from(document.querySelectorAll('input[id^="react-select-"][id$="-input"]')).map(e => e.id))`
	var idsRes *proto.RuntimeRemoteObject
	var err error
	if formScope != nil {
		idsRes, err = formScope.Timeout(5 * time.Second).Eval(idsJS)
	} else {
		idsRes, err = page.Timeout(5 * time.Second).Eval(idsJS)
	}
	if err != nil {
		return
	}
	var ids []string
	if err := json.Unmarshal([]byte(idsRes.Value.Str()), &ids); err != nil || len(ids) == 0 {
		return
	}
	if len(ids) > maxReactSelectDropdownsPerForm {
		ids = ids[:maxReactSelectDropdownsPerForm]
	}

	for _, id := range ids {
		el, err := page.Timeout(3 * time.Second).ElementX(fmt.Sprintf(`//input[@id=%q]`, id))
		if err != nil {
			continue // no longer present -- a re-render removed or renumbered it; nothing to select
		}
		// react-select's rendered options share its input's id as a
		// prefix (e.g. "react-select-2-input" -> options named
		// "react-select-2-option-0", "...-option-1", ...) -- another
		// stable, version-spanning convention from the library itself.
		optionPrefix := strings.TrimSuffix(id, "-input") + "-option"

		if el.Timeout(3*time.Second).Focus() != nil {
			continue
		}
		_ = el.Timeout(2 * time.Second).Type(input.ArrowDown)

		// Some of these dropdowns load their option list asynchronously
		// (confirmed directly against a real site: a "Loading Owner..."/
		// "Loading Source..." placeholder before options actually
		// arrive) -- poll for a real option to exist rather than a
		// blind fixed delay, bounded so a dropdown that never loads (or
		// genuinely has no options) doesn't stall the rest of the form.
		hasOption := false
		deadline := time.Now().Add(6 * time.Second)
		for time.Now().Before(deadline) {
			res, err := page.Timeout(1*time.Second).Eval(`(prefix) => document.querySelectorAll('[id^="' + prefix + '"]').length > 0`, optionPrefix)
			if err == nil && res.Value.Bool() {
				hasOption = true
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		if !hasOption {
			continue
		}
		_ = el.Timeout(2 * time.Second).Type(input.Enter)
		time.Sleep(150 * time.Millisecond)
	}
}

// hasFormAncestor reports whether page's file input is wrapped in a
// real <form> element right now -- purely informational, used only to
// make TestViaBrowser's own per-attempt log line honest about which
// case actually applies. It never changes how the upload itself gets
// submitted: submitViaBrowser already clicks whatever looks like a
// submit control regardless (see FindJSFileInput's own doc comment for
// why this path runs for ANY live file input, form-wrapped or not),
// which naturally triggers the real form's own native submission
// whenever one exists. Found live (2026-09-22): the log line
// unconditionally said "(no <form> to POST to directly)" even against
// a page with a completely standard, server-rendered <form> wrapping
// the file input -- worded as if bbtool had checked and found no form,
// when it had never checked at all. Best-effort: an eval failure is
// treated as "no form" (the historical wording), never a reason to
// fail the attempt itself.
// tmpDirEntryNamed reports whether dir currently contains a file whose
// name is EXACTLY filename -- not merely "some file exists at the path
// bbtool asked os.WriteFile to write to", which can silently succeed
// even when the OS altered the actual stored name (see this function's
// only call site's own doc comment for the real, confirmed case: a
// trailing dot/space or NTFS "::$data" suffix silently stripped on
// Windows, with os.WriteFile itself returning no error at all).
// Reading the directory back, rather than os.Stat-ing the intended path
// directly, is deliberate: Stat would resolve through the exact same OS
// path-normalization that caused the problem, and so would just as
// happily "confirm" the wrong file's existence.
func tmpDirEntryNamed(dir, filename string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.Name() == filename {
			return true
		}
	}
	return false
}

// extractLiveFormJS reads the live, rendered DOM's own file input and
// its real form ancestor directly -- action URL, method, the file
// input's own name attribute, and every OTHER field's current
// name/value -- exactly the metadata UploadForm needs to submit a raw
// HTTP multipart request. This is the ONLY way to recover that metadata
// for a form that's entirely client-rendered (FindUploadForms' static-
// HTML parser never sees it at all, per this file's own top-of-file doc
// comment) -- reading it straight from the DOM sidesteps needing to
// reverse-engineer whatever JS framework rendered it.
//
// Deliberately captures every input/textarea/select's CURRENT value --
// not just <input type="hidden"> -- and resends them all alongside the
// file. Found live (2026-09-24, dssectrainer.24livehost.com): a real
// "update profile" form's server-side handler silently no-ops the whole
// update (photo included) when submitted without its OTHER, ordinary
// (non-hidden) fields -- email/password/username here -- resent
// alongside it; a version of this that only captured hidden fields
// produced a request that looked successful (HTTP 200, no error) but
// silently changed nothing at all, exactly the kind of false "it
// worked" this project's own false-positives-by-design discipline
// exists to catch.
//
// Also deliberately includes the form's own FIRST real submit control's
// name=value pair (input[type=submit]/button[type=submit], defaulting
// to type=submit for a bare <button>, per the HTML spec) -- a real
// browser submission includes exactly that one activated control's
// name/value in the POST body, and a common server-side pattern
// (`if (isset($_POST['submit'])) { ... }` in PHP, or equivalent) gates
// ALL form processing on that name being present at all. Found live
// (same target): omitting it produced a request that also looked
// successful but changed nothing, for the same root-cause reason as
// the other-fields fix above -- the server-side handler never even
// entered its own update branch.
const extractLiveFormJS = `() => {
	const input = document.querySelector('input[type="file"]');
	if (!input) return null;
	const form = input.closest('form');
	if (!form) return null;
	const fields = {};
	form.querySelectorAll('input, textarea, select').forEach(el => {
		if (el === input || !el.name) return;
		const type = (el.type || '').toLowerCase();
		if (type === 'submit' || type === 'button' || type === 'reset' || type === 'image' || type === 'file') return;
		if ((type === 'checkbox' || type === 'radio') && !el.checked) return;
		fields[el.name] = el.value;
	});
	const submitControl = Array.from(form.querySelectorAll('input, button')).find(el => {
		const type = (el.type || 'submit').toLowerCase();
		return type === 'submit' && el.name;
	});
	if (submitControl) fields[submitControl.name] = submitControl.value || '';
	return JSON.stringify({
		action: form.getAttribute('action') || '',
		method: (form.getAttribute('method') || 'POST').toUpperCase(),
		fieldName: input.name || '',
		hidden: fields,
	});
}`

// liveFormMeta is extractLiveFormJS's own JSON shape.
type liveFormMeta struct {
	Action    string            `json:"action"`
	Method    string            `json:"method"`
	FieldName string            `json:"fieldName"`
	Hidden    map[string]string `json:"hidden"`
}

// extractLiveForm reads the live DOM's real form metadata (see
// extractLiveFormJS) and turns it into an UploadForm ready for submit()
// -- a direct, raw HTTP multipart request that goes straight to the
// server, completely bypassing whatever client-side JavaScript
// validation gates the page's own click-driven submission (a real click
// respects a "only .jpg/.png allowed" guard implemented in JS; a direct
// HTTP request to the exact same endpoint never runs that JS at all,
// and never sees it). ok is false when there's no live file input at
// all, it has no form ancestor, the form has no usable field name, or
// its action URL can't be resolved -- any of which means there's
// nothing here to build a direct request from.
// commonUploadFieldNames are the multipart field names real-world JS
// upload libraries fall back to when a developer doesn't explicitly
// configure one -- used only as a last-resort guess when the real
// destination URL is known (lastSuccessfulRequestURL, see its own doc
// comment) but the real field name genuinely can't be read from
// anywhere. "file" is first because it's the single most common
// default across multiple real libraries -- confirmed directly against
// ng2-file-upload's own source (`uploader.options.itemAlias || 'file'`,
// file-item.class.ts) rather than assumed, per this project's research-
// before-shipping rule -- not just Juice Shop's own choice of library.
var commonUploadFieldNames = []string{"file", "upload", "attachment", "document"}

func extractLiveForm(page *rod.Page, pageURL string) (UploadForm, bool) {
	res, err := page.Timeout(5 * time.Second).Eval(extractLiveFormJS)
	if err != nil || res.Value.Nil() {
		return UploadForm{}, false
	}
	var meta liveFormMeta
	if err := json.Unmarshal([]byte(res.Value.Str()), &meta); err != nil || meta.FieldName == "" {
		return UploadForm{}, false
	}
	actionURL, err := (htmlform.Form{Action: meta.Action}).ResolveAction(pageURL)
	if err != nil {
		return UploadForm{}, false
	}
	method := strings.ToUpper(meta.Method)
	if method == "" {
		method = http.MethodPost
	}
	return UploadForm{PageURL: pageURL, ActionURL: actionURL, Method: method, FieldName: meta.FieldName, Hidden: meta.Hidden}, true
}

func hasFormAncestor(page *rod.Page) bool {
	res, err := page.Timeout(3 * time.Second).Eval(`() => {
		const el = document.querySelector('input[type="file"]');
		return !!(el && el.closest('form'));
	}`)
	if err != nil {
		return false
	}
	return res.Value.Bool()
}

// browserCookiesForURL reads page's CURRENT cookies and converts them
// to the plain net/http shape -- the same conversion authcrawl's own
// (unexported) httpCookies does for its Login result, duplicated here
// rather than exported/imported across packages for a few-line helper.
// Deliberately called fresh right before EVERY verification fetch (see
// that call site's own doc comment) rather than once: a session cookie
// can rotate mid-crawl (anti-fixation behavior) just as easily as it
// can simply expire, so "current" has to mean "read again this exact
// moment", not "read once and reuse".
func browserCookiesForURL(page *rod.Page) []*http.Cookie {
	raw, err := page.Cookies(nil)
	if err != nil {
		return nil
	}
	out := make([]*http.Cookie, 0, len(raw))
	for _, c := range raw {
		out = append(out, &http.Cookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path})
	}
	return out
}

// TestViaBrowser is the browser-driven counterpart to Test(), run
// against ANY live file input found via FindJSFileInput -- whether or
// not it happens to have a real <form> ancestor (see that function's
// own doc comment for why this path is used either way: a static HTML
// reader like FindUploadForms can miss a form that only exists after
// client-side rendering, so "the input has a form" and "that form is
// visible to a plain HTTP GET" are two different things). httpClient is
// used only for classify*'s own follow-up GET (confirming whether an
// uploaded file is reachable/executes) -- the upload submission itself
// always goes through the real browser (a real click on whatever
// control submits it), which naturally uses the page's own <form> when
// one exists, or a script-driven submission when it doesn't.
//
// seedDir/the returned learnedDir mirror Test()'s own (see its doc
// comment for why): scan.go calls this once per page with a live file
// input, which for a host with several such pages means several
// independent calls -- passing a per-host cache in and out here is what
// lets a directory confirmed against page A actually help page B's own
// battery instead of starting from zero every time.
func TestViaBrowser(ctx context.Context, httpClient *http.Client, page *rod.Page, pageURL string, tech []string, seedDir string, cred authcrawl.ReloginCredentials, onAttempt func(string)) (findings []Finding, learnedDir string) {
	tmpDir, err := os.MkdirTemp("", "bbtool-jsupload-*")
	if err != nil {
		return []Finding{{Title: "Could not test JS-driven file upload", Severity: SeverityInfo,
			Description: "Creating a temp directory for payload files failed: " + err.Error(), URL: pageURL}}, ""
	}
	defer os.RemoveAll(tmpDir)

	var out []Finding

	// mechanismSuccesses/mechanismFailures track whether the CLICK-based
	// browser submission mechanism itself ever actually works on this
	// page at all, across every payload -- see the fallback after the
	// main loop below for why this distinction (mechanism failure vs.
	// an individual payload being legitimately rejected) matters.
	var mechanismSuccesses, mechanismFailures int
	recordAttempt := func(found bool, err error) {
		if err == nil && found {
			mechanismSuccesses++
		} else {
			mechanismFailures++
		}
	}

	// lastSuccessfulRequestURL remembers the REAL destination URL of the
	// most recent browser-driven attempt that actually produced a
	// request -- see its one read site (the extractLiveForm fallback,
	// after the main loop) for why: a JS upload library with no native
	// <form action>/<input name> (ng2-file-upload et al. -- confirmed
	// live, 2026-10-13, Juice Shop's own /#/complain page: its file
	// input carries no `name` attribute at all, the library reads
	// `input.files[0]` directly instead of relying on native form
	// submission) makes extractLiveForm's static DOM read fail even
	// though a form genuinely exists and genuinely works. The browser's
	// own natively-built request already proves the REAL action URL
	// the instant any ONE payload's click-submit mechanism succeeds
	// (bres.requestURL) -- that's strictly better evidence than a
	// static attribute read, so it's worth capturing opportunistically
	// even on a page where extractLiveForm will go on to succeed too
	// (harmless, just unused then).
	var lastSuccessfulRequestURL string
	rememberSuccessfulRequestURL := func(bres browserSubmitResult) {
		if bres.found && bres.requestURL != "" {
			lastSuccessfulRequestURL = bres.requestURL
		}
	}

	// Computed once per page, not once per payload (up to ~27 of them) --
	// this is a real DOM query, and the answer can't meaningfully change
	// between one payload attempt and the next on the same page.
	formNote := "no <form> to POST to directly"
	if hasFormAncestor(page) {
		formNote = "submitting through the page's own <form>"
	}

	// Same "once per page, not per payload" reasoning as formNote above,
	// applied to resolveUploadedFile's own location-finding: before is
	// this page's pre-upload baseline (see snapshotPage's doc comment),
	// hostBaseline lets its directory-guess fuzz fallback tell a real
	// hit apart from a soft-404 page.
	before := snapshotPage(ctx, httpClient, pageURL)
	if seedDir != "" && before.learnedDir != nil {
		*before.learnedDir = seedDir
		// seedDir only ever reaches here as a PREVIOUSLY CONFIRMED
		// directory -- see confirmedLearnedDir's own doc comment, which
		// this function's every return path (and Test()'s) is gated
		// through for exactly this reason.
		if before.learnedDirConfirmed != nil {
			*before.learnedDirConfirmed = true
		}
	}
	var hostBaseline httpcheck.Baseline
	if root, rerr := hostRootURL(pageURL); rerr == nil {
		hostBaseline = httpcheck.FetchBaseline(ctx, httpClient, root)
	}
	// See pageLooksStable's own doc comment -- a second independent
	// pre-upload snapshot, so resolveUploadedFile's renamed-with-no-trace
	// fallback knows whether this page can be trusted to have zero
	// natural churn of its own.
	pageIsStable := pageLooksStable(ctx, httpClient, pageURL, before)

	// browserSubmit adapts submitViaBrowser into submitFunc's shape --
	// see that type's own doc comment for the real, live-confirmed bug
	// this exists to fix: bombProbe/imageTragickProbe/mimeSniffProbe
	// each submit one or more DIFFERENT payload variants themselves (a
	// control upload, then the real payload, sometimes several escalating
	// rounds of it), so unlike every other payload kind in this loop --
	// which only ever needs pageloadsFor's own already-written localPath
	// once -- these three need a fresh local file written for whatever
	// specific variant they're asking to submit right now.
	browserSubmit := func(pp payload) (submitResult, error) {
		localPath := filepath.Join(tmpDir, pp.filename)
		if err := os.WriteFile(localPath, pp.content, 0o600); err != nil {
			return submitResult{}, err
		}
		bres, err := submitViaBrowser(ctx, page, pageURL, pp.filename, localPath, cred)
		recordAttempt(bres.found, err)
		rememberSuccessfulRequestURL(bres)
		if bres.recovered && onAttempt != nil {
			onAttempt("the session appeared to have died mid-battery -- automatically re-logged in and resumed")
		}
		if err != nil {
			return submitResult{}, err
		}
		if !bres.found {
			return submitResult{}, fmt.Errorf("attached %s and clicked the likely submit control, but no multipart/form-data request was seen on the page's network traffic within the wait window", pp.filename)
		}
		return submitResult{url: bres.resolvedURL, status: bres.status, body: bres.body, contentType: bres.contentType, rawReq: bres.rawReq}, nil
	}

	// See retryUnresolvedLocations' own doc comment (uploadtest.go) for
	// why this exists: a payload's own location can only ever be
	// resolved using whatever this run has ALREADY learned at the
	// moment it's tried, so the payloads that ran before anything taught
	// bbtool the real upload directory need a second chance once the
	// whole battery is done. The browser-driven path needs this exact
	// same fix as the plain-HTTP Test() function does -- it hits the
	// identical resolveUploadedFile/pageSnapshot.learnedDir machinery.
	var pending []pendingRelocation

	for _, p := range payloadsFor(tech, pageURL) {
		if ctx.Err() != nil {
			return out, confirmedLearnedDir(before)
		}

		form := UploadForm{PageURL: pageURL, Method: http.MethodPost}

		// Found live (2026-09-28, a real dssectrainer.24livehost.com
		// scan): the upload ITSELF goes through the real browser (its
		// own live, always-current session), but the follow-up
		// verification GET that decides whether it actually executed
		// goes through httpClient -- a PLAIN net/http client whose
		// cookie jar was populated ONCE, back at login time, and never
		// refreshed since. A session cookie that's rotated (common
		// anti-fixation behavior) or that simply expired during the
		// (often many-minute) gap between login and this exact payload
		// -- webenum's directory fuzzing and hidden-param discovery both
		// run before authcrawl's own uploadtest step reaches this file
		// input -- makes every verification fetch effectively
		// unauthenticated, even though the browser's own session (and
		// therefore the upload itself) is still perfectly valid at this
		// exact moment. Confirmed exactly this shape live: fetching the
		// resolved URL back returned a real `X-Powered-By: PHP` header
		// (the file genuinely exists and IS being processed by PHP) but
		// an empty body -- consistent with the app's own session-gated
		// file-serving/access-control silently returning nothing to an
		// unauthenticated request rather than a clear 401/403. Refreshing
		// httpClient's cookie jar from the browser's OWN current cookies
		// -- necessarily still valid, since the browser just used them to
		// submit the PREVIOUS payload successfully -- right at the top of
		// EVERY iteration (before the bombBased/imageTragickBased/
		// mimeSniffBased special cases too, which have their own
		// resolveUploadedFile-based verification just like the default
		// case does) keeps it from ever going stale, for every payload
		// kind uniformly.
		if pu, perr := url.Parse(pageURL); perr == nil && httpClient.Jar != nil {
			httpClient.Jar.SetCookies(pu, browserCookiesForURL(page))
		}

		// Found live (2026-09-24): without these three, EVERY one of
		// these payload kinds silently fell through to this loop's own
		// generic single-submit-then-classifyStored default branch
		// below -- which submits exactly ONCE and expects a p.classify
		// closure, neither of which a bomb/imageTragick/mimeSniff-based
		// payload sets -- so a browser-driven form's ImageTragick RCE
		// probe (the one CRITICAL check in this whole package) NEVER
		// ran its real 3-round timing confirmation via this path,
		// silently reporting a meaningless "Uploaded a test file"
		// instead on every single scan that reached it this way. These
		// three write their own local file(s) per round inside
		// browserSubmit, so (unlike the general case below) there's no
		// upfront local-write check to gate the "trying..." log line on.
		if p.bombBased {
			if onAttempt != nil {
				onAttempt(fmt.Sprintf("trying %s: uploading %s via the browser (%s)", p.category, p.filename, formNote))
			}
			out = append(out, bombProbe(ctx, form, p, browserSubmit))
			continue
		}
		if p.imageTragickBased {
			if onAttempt != nil {
				onAttempt(fmt.Sprintf("trying %s: uploading %s via the browser (%s)", p.category, p.filename, formNote))
			}
			out = append(out, imageTragickProbe(ctx, form, p, browserSubmit))
			continue
		}
		if p.mimeSniffBased {
			if onAttempt != nil {
				onAttempt(fmt.Sprintf("trying %s: uploading %s via the browser (%s)", p.category, p.filename, formNote))
			}
			f, msRes := mimeSniffProbe(ctx, httpClient, form, p, before, hostBaseline, pageIsStable, browserSubmit)
			out = append(out, f)
			if locationFindingIsUnresolved(f) {
				pending = append(pending, pendingRelocation{idx: len(out) - 1, form: form, p: p, res: msRes, kind: relocationMimeSniff})
			}
			continue
		}

		localPath := filepath.Join(tmpDir, p.filename)
		if err := os.WriteFile(localPath, p.content, 0o600); err != nil {
			// Some payload filenames (path-traversal segments, reserved
			// device names like "con"/"prn" on Windows, trailing dots)
			// can't exist as a real local file on the machine running
			// bbtool at all -- unlike the HTTP-based path, which only
			// ever puts these in a multipart Content-Disposition
			// header, this path needs a real file for the browser's
			// file picker to attach. Skip rather than fail the whole
			// pass; every other payload with a writable filename still
			// runs.
			//
			// Found live (2026-10-13): this used to `continue` with NO
			// finding and NO recordAttempt call at all -- invisible, and
			// (worse) it silently shrank BOTH sides of the mechanism-
			// success-ratio fallback below. A page where several
			// payloads happen to need an OS-uncreatable local filename
			// (e.g. "."/".."/invalid-Windows-char names) could have its
			// genuinely-low success ratio mask itself as "mostly
			// working" purely because the denominator shrank, silently
			// suppressing the one fallback that actually re-tests
			// everything via a direct HTTP request bypassing client-side
			// JS validation -- the ONLY path that ever exercises
			// server-side validation at all for a pure-SPA upload form
			// with no static <form> a plain HTTP GET can see (confirmed
			// live: Juice Shop's Angular-rendered /#/complain upload
			// never got server-side-bypass coverage for exactly this
			// reason). Counting it as a mechanism failure is honest --
			// the browser-driven mechanism genuinely failed to even
			// attempt this payload -- and surfacing it as a finding
			// (instead of fully silent) matches the sibling case just
			// below for a name the filesystem silently ALTERED instead
			// of rejecting outright.
			recordAttempt(false, nil)
			out = append(out, Finding{
				Title:    "Couldn't test this filename technique via the browser (not a creatable local filename)",
				Severity: SeverityInfo,
				Description: fmt.Sprintf("The payload's filename (%q) can't exist as a real local file on the machine running "+
					"bbtool (a reserved device name, \".\"/\"..\", or a character invalid in a local path on this OS) -- the "+
					"browser's file picker needs a real on-disk file to attach, so this specific technique was never attempted "+
					"here. It's still exercised by this package's separate HTTP-based upload path, which builds the multipart "+
					"request directly with no local file involved, whenever that path runs against this same form.", p.filename),
				URL: pageURL,
			})
			continue
		}

		// Found live (2026-09-24): os.WriteFile can SUCCEED while still
		// silently normalizing the requested name -- confirmed directly:
		// on Windows, a trailing dot ("shell.php."), a trailing space
		// ("shell.php "), and NTFS alternate-data-stream syntax
		// ("shell.php::$data") all get silently stripped down to plain
		// "shell.php" on disk, with NO error returned. A real browser's
		// file picker reads the file's ACTUAL on-disk name -- not
		// whatever bbtool intended -- so these three extension-bypass
		// techniques would otherwise silently get downgraded into a
		// no-op re-test of the plain filename, and any "not exploitable"/
		// "couldn't locate" result reported would be dishonestly implying
		// the real technique was tried when it never actually reached the
		// browser at all. tmpDirEntryNamed checks what's REALLY there
		// before trusting this attempt.
		if !tmpDirEntryNamed(tmpDir, p.filename) {
			// Same mechanism-success-ratio fix as the os.WriteFile-error
			// branch just above (2026-10-13) -- this used to skip
			// recordAttempt entirely too, for the identical reason.
			recordAttempt(false, nil)
			out = append(out, Finding{
				Title:    "Couldn't test this filename-bypass technique via the browser (local filesystem altered it)",
				Severity: SeverityInfo,
				Description: fmt.Sprintf("The payload's filename (%q) needs a locally-created file with that EXACT name for "+
					"the browser's file picker to attach, but the machine running bbtool silently altered it while writing "+
					"the temporary file (a known OS filesystem behavior for trailing dots/spaces and \"::$data\"-style NTFS "+
					"alternate-data-stream syntax) -- so the browser would have uploaded a different, weaker filename than "+
					"intended, without any error to signal it. This technique is still fully tested against any form visible "+
					"to a plain HTTP GET via bbtool's separate HTTP-based upload path, which builds the multipart request "+
					"directly with no local file involved.", p.filename),
				URL: pageURL,
			})
			continue
		}

		if onAttempt != nil {
			onAttempt(fmt.Sprintf("trying %s: uploading %s via the browser (%s)", p.category, p.filename, formNote))
		}

		if p.timingBased {
			// Same fix as bombBased/imageTragickBased just above: this
			// needs browserSubmit (which writes a FRESH local file per
			// round from the round's own payload) rather than the
			// single, already-written localPath/p.filename captured once
			// at the top of this loop iteration -- the old version here
			// re-submitted that SAME original file on every "round" it
			// tried instead of a new one per requested sleep duration, on
			// top of never actually trying more than one round at all
			// (see filenameTimingProbeWithParams's own doc comment for
			// the live false positive this whole fix addresses).
			out = append(out, filenameTimingProbe(ctx, form, p, browserSubmit))
			continue
		}

		bres, err := submitViaBrowser(ctx, page, pageURL, p.filename, localPath, cred)
		recordAttempt(bres.found, err)
		rememberSuccessfulRequestURL(bres)
		if bres.recovered && onAttempt != nil {
			onAttempt("the session appeared to have died mid-battery -- automatically re-logged in and resumed")
		}
		if err != nil {
			out = append(out, failedFinding(p, form, err, bres.rawReq))
			continue
		}
		if !bres.found {
			out = append(out, Finding{
				Title:       "Uploaded via browser, but no matching upload request was observed",
				Severity:    SeverityInfo,
				Description: "Attached " + p.filename + " and clicked the likely submit control, but no multipart/form-data request was seen on the page's network traffic within the wait window -- the widget may need a different interaction this heuristic didn't find.",
				URL:         pageURL,
			})
			continue
		}
		res := submitResult{url: bres.resolvedURL, status: bres.status, body: bres.body, contentType: bres.contentType, rawReq: bres.rawReq}
		form.ActionURL = bres.requestURL

		// The real browser has, by now, already followed whatever
		// navigation the upload triggered (a redirect to a "my
		// uploads"/success page, say) -- reading its CURRENT rendered
		// HTML gives resolveUploadedFile a real shot at finding the
		// file named on that landed-on page, which bres.body (only the
		// upload POST's own immediate response) never captures. See
		// TestFormFieldXSS's own doc comment for why page.HTML() is
		// otherwise avoided elsewhere in this file -- that concern
		// (attribute-quoting normalization hiding an exact payload
		// match) doesn't apply here, since this is a plain filename/
		// marker substring search, not an exact-string XSS check.
		extraBody, _ := page.HTML()

		switch {
		case p.checkImmediateResponse:
			out = append(out, classifyImmediate(p, form, res))
		case p.isEicar:
			f := eicarFinding(ctx, httpClient, p, form, res, before, hostBaseline, extraBody, pageIsStable)
			out = append(out, f)
			if locationFindingIsUnresolved(f) {
				pending = append(pending, pendingRelocation{idx: len(out) - 1, form: form, p: p, res: res, kind: relocationEicar})
			}
		case p.observationalTitle != "":
			out = append(out, Finding{
				Title:       p.observationalTitle,
				Severity:    p.severity,
				Description: p.observationalDesc + fmt.Sprintf(" (upload request returned HTTP %d)", res.status),
				URL:         orFallback(res.url, form.PageURL), RawRequest: res.rawReq,
			})
		default:
			f := classifyStored(ctx, httpClient, p, form, res, before, hostBaseline, extraBody, pageIsStable)
			out = append(out, f)
			if locationFindingIsUnresolved(f) {
				pending = append(pending, pendingRelocation{idx: len(out) - 1, form: form, p: p, res: res})
			}
		}
	}

	retryUnresolvedLocations(ctx, httpClient, before, hostBaseline, pageIsStable, out, pending, onAttempt)

	// Found live (2026-09-24, dssectrainer.24livehost.com): a page whose
	// EVERY SINGLE payload attempt reports "no matching upload request
	// was observed" or an outright failure -- never even ONE real
	// multipart request captured -- is a different failure mode than an
	// individual payload being legitimately rejected: it means the
	// click-based submission mechanism itself never actually reaches the
	// network for this page at all. The most common real cause is
	// client-side-only JavaScript validation (an "only allow
	// .jpg/.png/.pdf in the file picker" guard that blocks the click
	// handler, or a check inside the upload handler itself, before any
	// request is ever built) -- exactly the kind of check that only
	// exists in the BROWSER'S execution of the page's JS, and that a
	// direct HTTP request to the same endpoint never passes through at
	// all. mechanismSuccesses == 0 (never once true, out of at least one
	// real attempt) is what distinguishes this from the ordinary case
	// (some payloads succeed, some legitimately don't) -- only then is
	// it worth extracting the live form's real destination and retrying
	// the WHOLE battery as a direct, un-gated HTTP request, the same way
	// a tester manually bypassing client-side validation would craft the
	// request by hand in Burp Repeater instead of using the page's own
	// upload widget.
	// mechanismSuccesses == 0 (literally never once true) would miss the
	// realistic partial-blocking case: an accept=".jpg,.png" file-picker
	// guard lets the PNG-bomb/GIF-bomb/ImageTragick payloads' own
	// legitimate image extensions through (a few real successes) while
	// blocking every PHP/SVG/TXT-named technique -- exactly the
	// techniques this fallback exists for -- and a strict "==0" check
	// would see those few successes and never trigger it at all. Found
	// via a dedicated audit (2026-09-24, before this project's first
	// live bug-bounty use). mechanismSuccessRatioFloor requires
	// successes to be a small minority (under 20%) of all attempts, not
	// literally zero, before concluding the mechanism itself is
	// systemically blocked and worth bypassing wholesale -- still
	// requires at least one real failure, so a page where everything
	// works normally never triggers this at all.
	total := mechanismSuccesses + mechanismFailures
	const mechanismSuccessRatioFloor = 5 // successes must be < 1/5 of total attempts
	if mechanismFailures > 0 && total > 0 && mechanismSuccesses*mechanismSuccessRatioFloor < total {
		// Re-navigate to a known-fresh copy of the page and fill it the
		// same way every real submission attempt already does (see
		// fillOtherFormFields/selectReactSelectDropdowns) BEFORE reading
		// its state -- extractLiveForm only resends whatever value a
		// field CURRENTLY has, and by this point in the loop the page
		// may be sitting wherever the last attempt's own submission left
		// it. Found via a dedicated audit (2026-09-24): without this, an
		// unselected radio-button group (fillOtherFormFields' own JS
		// picks one per group when nothing's checked yet) would resend
		// nothing for it at all, silently no-oping server-side
		// processing that gates on that field the exact same way the
		// original missing-fields bug did.
		reNavCtx, reNavCancel := boundedContext(ctx, 15*time.Second)
		_ = page.Context(reNavCtx).Navigate(pageURL)
		reNavCancel()
		_ = page.Timeout(10 * time.Second).WaitStable(300 * time.Millisecond)
		ensureFileInputVisible(page)
		fillOtherFormFields(page)
		selectReactSelectDropdowns(page, nil)
		if liveForm, ok := extractLiveForm(page, pageURL); ok {
			if onAttempt != nil {
				onAttempt(fmt.Sprintf("%d of %d browser-driven upload attempts on this page failed to produce a real request -- likely "+
					"blocked by client-side JavaScript validation; extracted the form's real destination (%s) directly from the page "+
					"and retrying the full payload battery as a direct HTTP request that bypasses it",
					mechanismFailures, total, liveForm.ActionURL))
			}
			directOnAttempt := func(msg string) {
				if onAttempt != nil {
					onAttempt("client-side-validation bypass: " + msg)
				}
			}
			// Pass along whatever real, confirmed upload directory THIS
			// battery already learned (a minority of browser attempts can
			// still have succeeded before this fallback triggered -- see
			// Test's own seedDir doc comment) instead of letting the
			// fallback battery start over from nothing but its own guess.
			fallbackSeed := confirmedLearnedDir(before)
			fallbackFindings, fallbackDir := Test(ctx, httpClient, liveForm, tech, fallbackSeed, directOnAttempt)
			out = append(out, fallbackFindings...)
			// The fallback battery's own result is never WEAKER evidence
			// than what this function started it with (fallbackSeed, if
			// any, was already folded into ITS OWN pageSnapshot before it
			// ran) -- so its returned directory always wins when present.
			// Test()'s own return is already gated to a CONFIRMED
			// directory only (confirmedLearnedDir), so a non-empty
			// fallbackDir here is always safe to mark confirmed too.
			if fallbackDir != "" && before.learnedDir != nil {
				*before.learnedDir = fallbackDir
				if before.learnedDirConfirmed != nil {
					*before.learnedDirConfirmed = true
				}
			}
		} else if lastSuccessfulRequestURL != "" {
			// extractLiveForm needs BOTH a <form> ancestor AND the file
			// input's own `name` attribute -- but a JS upload library
			// that handles everything itself (ng2-file-upload et al.)
			// commonly omits `name` entirely, since it never relies on
			// native form submission; confirmed live, 2026-10-13, Juice
			// Shop's own /#/complain page. The REAL destination URL is
			// still recoverable -- lastSuccessfulRequestURL came straight
			// off the browser's own natively-built request for whatever
			// payload's mechanism DID succeed (con/prn/aux-style
			// extension-less names routinely slip past a MIME-type
			// allowlist even when every extension-bearing payload gets
			// blocked) -- but the real multipart FIELD name is not: CDP
			// has no API that exposes a real uploaded file's POST body
			// back out (see submitViaBrowser's own doc comment), and a
			// field-less `name`-attribute DOM read is exactly the thing
			// that already failed here. Rather than giving up, try the
			// small set of field names real-world JS upload libraries
			// default to when a developer doesn't override it -- a wrong
			// guess just costs one harmless extra request the server
			// ignores/rejects (a possible missed finding, never a
			// fabricated one, the correct tradeoff per this project's
			// false-positives-by-design rule).
			if onAttempt != nil {
				onAttempt(fmt.Sprintf("%d of %d browser-driven upload attempts on this page failed to produce a real request -- likely "+
					"blocked by client-side JavaScript validation; the live page's own file input has no usable name/form-action "+
					"attributes to read (common for JS libraries like ng2-file-upload that handle uploads entirely themselves), but an "+
					"earlier attempt's own real request revealed the true destination (%s) -- retrying the full payload battery as a "+
					"direct HTTP request there, trying this package's list of common upload field names since the real one can't be "+
					"read back from a successful browser submission either", mechanismFailures, total, lastSuccessfulRequestURL))
			}
			directOnAttempt := func(msg string) {
				if onAttempt != nil {
					onAttempt("client-side-validation bypass (guessed field name): " + msg)
				}
			}
			fallbackSeed := confirmedLearnedDir(before)
			// Found live (2026-10-13, Juice Shop /#/complain): trying the
			// WRONG field name doesn't reject individual payloads on
			// their own merits -- a multipart middleware (multer et al.)
			// validates the field name before ever looking at file
			// content, so every one of the ~14-18 payloads in a SINGLE
			// wrong-guess battery hits the IDENTICAL generic rejection/
			// error. Across commonUploadFieldNames' several guesses, that
			// multiplies into dozens of near-identical findings (e.g. 31
			// separate "discloses an internal file-system path" findings
			// for what is really ONE underlying disclosure, confirmed
			// live) -- real, not false positives, but exactly the finding-
			// count-explosion shape this project has fixed before (see
			// the webenum:fuzz wildcard-hit-cap precedent). Deduping by
			// (Title, Evidence) here -- scoped to just this new guessed-
			// field-name loop, not touching Test()'s own pre-existing
			// per-payload behavior elsewhere, which has its own valid
			// reason to check every payload's response independently.
			seenFinding := map[string]bool{}
			for _, fieldName := range commonUploadFieldNames {
				liveForm := UploadForm{PageURL: pageURL, ActionURL: lastSuccessfulRequestURL, Method: http.MethodPost, FieldName: fieldName}
				fallbackFindings, fallbackDir := Test(ctx, httpClient, liveForm, tech, fallbackSeed, directOnAttempt)
				for _, f := range fallbackFindings {
					key := f.Title + "\x00" + f.Evidence
					if seenFinding[key] {
						continue
					}
					seenFinding[key] = true
					out = append(out, f)
				}
				if fallbackDir != "" && before.learnedDir != nil {
					*before.learnedDir = fallbackDir
					if before.learnedDirConfirmed != nil {
						*before.learnedDirConfirmed = true
					}
					fallbackSeed = fallbackDir
				}
			}
		} else if onAttempt != nil {
			onAttempt(fmt.Sprintf("%d of %d browser-driven upload attempts on this page failed to produce a real request, but the live "+
				"page's own form action/field name couldn't be read either, and no earlier attempt's real request revealed a usable "+
				"destination -- please verify manually whether client-side validation is blocking uploads here", mechanismFailures, total))
		}
	}

	if onAttempt != nil {
		onAttempt("checking this form's other fields for reflected XSS")
	}
	out = append(out, TestFormFieldXSS(ctx, page, pageURL)...)

	// Found live (2026-10-13, Juice Shop /#/complain): the main per-
	// payload loop above and the guessed-field-name fallback can BOTH
	// independently confirm the identical special-filename payload (a
	// payload like "con" that slips past the client MIME filter
	// succeeds via the real browser mechanism FIRST, then the fallback's
	// own Test() battery retests the same standard payload set
	// regardless of what already succeeded) -- producing the same
	// Title+URL+Evidence finding twice. A final whole-function dedup
	// pass, keeping the first (real-browser-mechanism) occurrence over
	// a later (direct-HTTP-fallback) one, closes this generically for
	// whatever future payload/path combination hits the same overlap,
	// not just con/prn/aux specifically.
	return dedupeFindingsByTitleURLEvidence(out), confirmedLearnedDir(before)
}

// dedupeFindingsByTitleURLEvidence keeps only the first occurrence of
// each distinct (Title, URL, Evidence) combination, preserving order --
// see TestViaBrowser's own call site for why.
func dedupeFindingsByTitleURLEvidence(in []Finding) []Finding {
	seen := make(map[string]bool, len(in))
	out := make([]Finding, 0, len(in))
	for _, f := range in {
		key := f.Title + "\x00" + f.URL + "\x00" + f.Evidence
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

// maxFormFieldXSSFields bounds how many of a form's other text-like
// fields get the reflected-XSS check -- each one is a full page
// reload + fill + submit cycle, so this stays small.
const maxFormFieldXSSFields = 5

var (
	jsUploadScriptBlockRe   = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script\s*>`)
	jsUploadStyleBlockRe    = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style\s*>`)
	jsUploadTextareaBlockRe = regexp.MustCompile(`(?is)<textarea\b[^>]*>.*?</textarea\s*>`)
	jsUploadHTMLCommentRe   = regexp.MustCompile(`(?s)<!--.*?-->`)
)

// reflectsInExecutableContext reports whether payload -- the exact,
// attribute-breakout-shaped string this check submits -- appears
// verbatim in a position a browser would actually render as markup,
// not merely as a substring anywhere in the response. Without this
// (found live as a real false-positive gap: reflectedxss.go's
// equivalent check already has it), a field that redisplays its raw
// value inside a <textarea> (a common "edit this value" pattern) or a
// JS hydration blob would satisfy a bare strings.Contains and get
// reported as confirmed XSS even though a browser never parses it as
// markup there -- same technique reflectedxss.go's stripNonExecutable
// Regions/reflectedConfirmed already use.
func reflectsInExecutableContext(body, payload string) bool {
	stripped := jsUploadScriptBlockRe.ReplaceAllString(body, "")
	stripped = jsUploadStyleBlockRe.ReplaceAllString(stripped, "")
	stripped = jsUploadTextareaBlockRe.ReplaceAllString(stripped, "")
	stripped = jsUploadHTMLCommentRe.ReplaceAllString(stripped, "")
	return strings.Contains(stripped, payload)
}

// formFieldNamesJS returns the name (or, failing that, id) of every
// text-like control sharing the file input's form, as a JSON array --
// these are the fields TestFormFieldXSS tries one at a time. Excludes
// password fields outright and any pre-filled email/login-shaped field
// -- the same htmlform.Input.IsCredentialField rule, replicated in JS
// since this runs inside the browser page, not Go -- so the reflected-
// XSS payload this drives (setFieldValueJS) never overwrites the
// logged-in account's own password/email/username on an edit-profile
// form reached during the authenticated crawl.
const formFieldNamesJS = `() => {
	const fileInput = document.querySelector('input[type="file"]');
	const scope = (fileInput && fileInput.form) ? fileInput.form : document;
	const textTypes = ['text', 'email', 'tel', 'url', 'search', ''];
	const credNameRe = /user[\s_-]*name|\blogin\b|\buid\b|screen[\s_-]*name|account[\s_-]*name/i;
	const controls = Array.from(scope.querySelectorAll('input, textarea'));
	const names = [];
	for (const el of controls) {
		if (el === fileInput || el.disabled) continue;
		const tag = el.tagName.toLowerCase();
		const type = (el.type || '').toLowerCase();
		if (type === 'password') continue;
		if (tag !== 'textarea' && !textTypes.includes(type)) continue;
		// Case-boundary normalized (camelCase split, then underscore/
		// hyphen -> space) BEFORE testing credNameRe -- see
		// htmlform.normalizeFieldNameForBoundaryMatch's own doc comment
		// for why \blogin\b/\buid\b alone miss "login_id"/"accountUid"-
		// shaped real field names otherwise (Go/JS regex \b both treat
		// "_" as an ordinary word character, and neither sees a bare
		// case change as a boundary at all).
		const rawHint = (el.name || '') + ' ' + (el.id || '') + ' ' + (el.placeholder || '');
		const hint = rawHint.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_-]/g, ' ');
		if (el.value && (type === 'email' || hint.toLowerCase().indexOf('email') !== -1 || credNameRe.test(hint))) continue;
		const name = el.name || el.id;
		if (name) names.push(name);
	}
	return JSON.stringify(names);
}`

// setFieldValueJS sets one field (matched by name or id) to a given
// value the React-safe way (see fillOtherFormFields) and fires the
// events a framework's change handler needs to see it.
const setFieldValueJS = `(name, value) => {
	const el = document.querySelector('[name="' + CSS.escape(name) + '"], #' + CSS.escape(name));
	if (!el) return false;
	const proto = Object.getPrototypeOf(el);
	const desc = Object.getOwnPropertyDescriptor(proto, 'value');
	if (desc && desc.set) { desc.set.call(el, value); } else { el.value = value; }
	el.dispatchEvent(new Event('input', {bubbles: true}));
	el.dispatchEvent(new Event('change', {bubbles: true}));
	return true;
}`

// TestFormFieldXSS fills each of a form's other text-like fields, one
// at a time, with the same reflected-XSS marker filenameXSSPayload
// already proves works -- everything else on the form auto-filled
// with a safe default via fillOtherFormFields so the submission isn't
// blocked by unrelated required-field validation -- then submits and
// checks whether that exact marker comes back UNESCAPED in the RAW
// response captured off the page's network traffic. This deliberately
// does NOT check page.HTML() after submission: that returns the
// browser's own re-serialized DOM, and a browser that parses
// `<svg onload=alert(x)>` out of the response as a real element will
// normalize its attribute quoting when serializing it back
// (`onload=alert(x)` becomes `onload="alert(x)"`), which silently
// never matches the exact marker string even when the injection
// genuinely fired -- confirmed by hitting exactly this false negative
// against a deliberately vulnerable test fixture. Reading the raw
// captured response body sidesteps that entirely, the same way
// submit()'s HTTP-based path already does.
//
// This generalizes the same signal classifyImmediate already uses for
// a payload's filename to any of the form's other fields, since a
// form gating a file upload commonly has several (a caption, a
// description, a category dropdown, ...) that get real user-
// controlled data of their own. Bounded to the first
// maxFormFieldXSSFields fields found.
func TestFormFieldXSS(ctx context.Context, page *rod.Page, pageURL string) []Finding {
	ensureFileInputVisible(page)
	fieldsRes, err := page.Timeout(5 * time.Second).Eval(formFieldNamesJS)
	if err != nil {
		return nil
	}
	var fieldNames []string
	if err := json.Unmarshal([]byte(fieldsRes.Value.Str()), &fieldNames); err != nil || len(fieldNames) == 0 {
		return nil
	}
	if len(fieldNames) > maxFormFieldXSSFields {
		fieldNames = fieldNames[:maxFormFieldXSSFields]
	}

	var out []Finding
	for _, name := range fieldNames {
		if ctx.Err() != nil {
			break
		}
		fieldNavCtx, fieldNavCancel := boundedContext(ctx, 15*time.Second)
		err := page.Context(fieldNavCtx).Navigate(pageURL)
		fieldNavCancel()
		if err != nil {
			continue
		}
		_ = page.Timeout(10 * time.Second).WaitStable(300 * time.Millisecond)
		ensureFileInputVisible(page)
		fillOtherFormFields(page)
		selectReactSelectDropdowns(page, nil)

		marker := randomMarker()
		payloadValue := `"'><svg onload=alert(` + marker + `)>`
		setRes, err := page.Timeout(5*time.Second).Eval(setFieldValueJS, name, payloadValue)
		if err != nil || !setRes.Value.Bool() {
			continue
		}

		// See submitViaBrowser's identical resultMu -- confirmed live
		// (2026-09-28 re-audit, via `go test -race`) as the exact same
		// data-race shape in this function too: the hijack handler runs
		// on its own goroutine while this function's own polling loop
		// below reads `captured` on a different one, with no
		// synchronization.
		var capturedMu sync.Mutex
		var capturedBody, capturedRawReq string
		var captured bool
		router := page.HijackRequests()
		// Add, not MustAdd -- see submitViaBrowser's identical fix and
		// its own doc comment for why a panic here would take down the
		// entire bbtool server, not just this one field check.
		if err := router.Add("*", "", func(h *rod.Hijack) {
			capturedMu.Lock()
			alreadyCaptured := captured
			capturedMu.Unlock()
			if alreadyCaptured || h.Request.Method() == http.MethodGet {
				h.ContinueRequest(&proto.FetchContinueRequest{})
				return
			}
			if err := h.LoadResponse(hijackClient(ctx), true); err != nil {
				h.ContinueRequest(&proto.FetchContinueRequest{})
				return
			}
			capturedMu.Lock()
			captured = true
			capturedBody = h.Response.Body()
			capturedRawReq = captureBrowserRequest(h.Request)
			capturedMu.Unlock()
		}); err != nil {
			continue
		}
		go router.Run()

		_, _ = page.Timeout(5 * time.Second).Eval(clickLikelySubmitJS)
		deadline := time.Now().Add(8 * time.Second)
		for {
			capturedMu.Lock()
			done := captured
			capturedMu.Unlock()
			if done || !time.Now().Before(deadline) {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		_ = router.Stop() // see the other router.Stop() in this package for why not MustStop

		// Re-read under the lock one last time rather than trusting the
		// polling loop's own last snapshot directly -- the loop can give
		// up right as the deadline passes at the exact moment the hijack
		// goroutine is mid-write; re-acquiring the lock here forces a
		// proper happens-before sync with whatever it last completed,
		// instead of risking an unsynchronized read of these three
		// variables immediately below.
		capturedMu.Lock()
		finalCaptured, finalBody, finalRawReq := captured, capturedBody, capturedRawReq
		capturedMu.Unlock()

		if !finalCaptured {
			out = append(out, Finding{
				Title:       "Tried reflected XSS via form field " + name + "; no submission observed",
				Severity:    SeverityInfo,
				Description: fmt.Sprintf("Field %q was set to a script-injection payload, but no matching request was observed after clicking the likely submit control -- couldn't verify either way.", name),
				URL:         pageURL,
			})
			continue
		}

		if reflectsInExecutableContext(finalBody, payloadValue) {
			out = append(out, Finding{
				Title:    "Reflected XSS via form field: " + name,
				Severity: SeverityHigh, Exploited: true,
				Description: fmt.Sprintf("Field %q was set to a script-injection payload and the form submitted; the exact, "+
					"unescaped payload appears in the raw response -- it's rendered back without HTML-escaping.", name),
				Evidence: payloadValue, URL: pageURL, RawRequest: finalRawReq,
			})
		} else {
			out = append(out, Finding{
				Title:    "Tried reflected XSS via form field " + name + "; not exploitable",
				Severity: SeverityInfo,
				Description: fmt.Sprintf("Field %q was set to a script-injection payload and the form submitted; it did not "+
					"come back unescaped in the raw response.", name),
				URL: pageURL, RawRequest: finalRawReq,
			})
		}
	}
	return out
}
