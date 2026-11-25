package xssverify

import (
	"bytes"
	"context"
	"fmt"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// screenshotHasContent decodes a captured PNG and reports whether it
// shows more than one uniform color -- a blank/white capture (the real
// bug this guards against: a screenshot taken before the real target
// page finished navigating/painting) samples as a single solid color
// across the whole image, while any real rendered page (even a plain
// "you said: ..." response) does not.
func screenshotHasContent(t *testing.T, data []byte) bool {
	t.Helper()
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decoding screenshot PNG: %v", err)
	}
	b := img.Bounds()
	fr, fg, fb, fa := img.At(b.Min.X, b.Min.Y).RGBA()
	for y := b.Min.Y; y < b.Max.Y; y += 7 {
		for x := b.Min.X; x < b.Max.X; x += 7 {
			r, g, bl, a := img.At(x, y).RGBA()
			if r != fr || g != fg || bl != fb || a != fa {
				return true
			}
		}
	}
	return false
}

func launchOrSkip(t *testing.T) *Verifier {
	t.Helper()
	v, err := Launch(context.Background(), 2)
	if err != nil {
		t.Skip("could not launch a real browser in this environment: " + err.Error())
	}
	t.Cleanup(v.Close)
	return v
}

// TestConfirmGET_RealExecutionIsDetected proves the core mechanism
// against a real launched browser: a page that reflects the execution
// payload unescaped, with no CSP, actually sets its own token's
// execution flag.
func TestConfirmGET_RealExecutionIsDetected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>results for %s</body></html>", r.URL.Query().Get("q"))
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	token := NewToken()
	confirmed, screenshot := v.ConfirmGET(context.Background(), srv.URL+"/?q="+ExecutionScript(token), token)
	if !confirmed {
		t.Error("expected the execution flag to be set for an unescaped, script-executable reflection")
	}
	if len(screenshot) == 0 {
		t.Error("expected a non-empty screenshot to be captured alongside a confirmed execution")
	}
}

// TestConfirmGET_HarmlessValueIsNotConfirmed is the negative control:
// a page reflecting ordinary text must never report as confirmed --
// this is what proves the check isn't a tautology/always-true.
func TestConfirmGET_HarmlessValueIsNotConfirmed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>results for %s</body></html>", r.URL.Query().Get("q"))
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	confirmed, screenshot := v.ConfirmGET(context.Background(), srv.URL+"/?q=harmless", NewToken())
	if confirmed {
		t.Error("expected no confirmation for a harmless, non-executing value")
	}
	if screenshot != nil {
		t.Error("expected no screenshot when execution wasn't confirmed")
	}
}

// TestConfirmGET_ClickRequiredHandlerIsDetected locks in
// clickInjectedProbeIfPresent: an onclick (or similar) event-handler
// attribute never fires automatically on page load the way a <script>
// block does -- found live (2026-09-24) testing a real onclick-context
// stored-XSS bypass, where a genuinely successful breakout kept
// reporting Exploited:false purely because nothing ever clicked the
// element the probe was injected into. ExecutionScript itself is
// HTML-tag-shaped (<script>...), not attribute-shaped, so this uses
// ExecutionScriptJS's bare flag-assignment form directly as the onclick
// body -- the exact shape reflectedxss/storedxss's own JS-context
// variants (jsExecPayload/deriveExecPayload) actually produce.
func TestConfirmGET_ClickRequiredHandlerIsDetected(t *testing.T) {
	token := NewToken()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><body><button onclick="%s">Reply</button></body></html>`, ExecutionScriptJS(token))
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	confirmed, screenshot := v.ConfirmGET(context.Background(), srv.URL+"/", token)
	if !confirmed {
		t.Error("expected the click-required onclick handler to be found and clicked, setting the execution flag")
	}
	if len(screenshot) == 0 {
		t.Error("expected a non-empty screenshot to be captured alongside a confirmed execution")
	}
}

// TestConfirmGET_ClickProbeClicksAllMatchesNotJustFirst locks in a real
// bug found live: an EARLIER, non-functional candidate element (an
// inert probe from an earlier technique attempt still sitting on the
// same page, e.g. a stored-XSS check that already tried and failed a
// different variant) sitting BEFORE the real, working one in document
// order must not stop the real one from ever being clicked --
// clickInjectedProbeIfPresent must click every matching element, not
// return after the first.
func TestConfirmGET_ClickProbeClicksAllMatchesNotJustFirst(t *testing.T) {
	token := NewToken()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w,
			`<html><body>`+
				`<button onclick="void('%s not a real assignment')">Inert earlier attempt</button>`+
				`<button onclick="%s">Real probe</button>`+
				`</body></html>`,
			executionFlagName(token), ExecutionScriptJS(token))
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	confirmed, _ := v.ConfirmGET(context.Background(), srv.URL+"/", token)
	if !confirmed {
		t.Error("expected the second, real probe to be clicked and confirmed even though an earlier, inert element also matched")
	}
}

// TestClickInjectedProbeIfPresent_SkipsDangerousControls locks in the
// safety guard fix that stops clickInjectedProbeIfPresent from ever
// clicking a real, state-changing control: an injection point can
// genuinely land inside an existing "Delete Account"/"Log Out"/
// "Unsubscribe"/"Confirm Payment" button's own attribute, and a real
// CDP mouse click there would trigger the real action on a live scan
// target -- not a hypothetical, since this function clicks every
// matching element unconditionally otherwise. Because the button is
// left un-clicked, its own execution flag never gets set, so ConfirmGET
// must correctly report unconfirmed rather than confirming execution
// through a click this package must never actually perform.
func TestClickInjectedProbeIfPresent_SkipsDangerousControls(t *testing.T) {
	token := NewToken()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><body><button onclick="%s">Delete Account</button></body></html>`, ExecutionScriptJS(token))
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	if confirmed, _ := v.ConfirmGET(context.Background(), srv.URL+"/", token); confirmed {
		t.Error("expected the dangerous 'Delete Account' control to be left un-clicked, never confirming execution via this path")
	}
}

// TestClickInjectedProbeIfPresent_SkipsDangerousAriaLabel is the
// aria-label sibling of the visible-text case above: the button's own
// VISIBLE text is innocuous, but its aria-label names a dangerous
// action -- the same real control a screen-reader user would be warned
// about -- so this must be skipped exactly the same way.
func TestClickInjectedProbeIfPresent_SkipsDangerousAriaLabel(t *testing.T) {
	token := NewToken()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><body><button aria-label="Log out of your account" onclick="%s">X</button></body></html>`, ExecutionScriptJS(token))
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	if confirmed, _ := v.ConfirmGET(context.Background(), srv.URL+"/", token); confirmed {
		t.Error("expected a control with a dangerous aria-label to be left un-clicked, never confirming execution via this path")
	}
}

// TestClickInjectedProbeIfPresent_StillClicksHarmlessControls is the
// negative control proving the safety guard doesn't just disable
// clicking altogether: a genuinely harmless matched element (no
// dangerous wording anywhere) must still be found and clicked exactly
// as before.
func TestClickInjectedProbeIfPresent_StillClicksHarmlessControls(t *testing.T) {
	token := NewToken()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><body><button onclick="%s">Reply</button></body></html>`, ExecutionScriptJS(token))
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	if confirmed, _ := v.ConfirmGET(context.Background(), srv.URL+"/", token); !confirmed {
		t.Error("expected a harmless matched control (no dangerous wording) to still be clicked and confirmed exactly as before")
	}
}

// TestConfirmMarkerRendered_FindsLiveDOMElementFromClientSideFetch
// locks in the core mechanism ConfirmMarkerRendered exists for: a
// custom-element-shaped tag that's ONLY inserted via client-side JS
// (fetching separate JSON data, mirroring storedxss's own "Stored DOM
// XSS" use case) after the page has already loaded -- absent from the
// raw HTML source entirely -- must still be found via a real, live DOM
// check.
func TestConfirmMarkerRendered_FindsLiveDOMElementFromClientSideFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><div id="out"></div>
<script>
document.getElementById('out').innerHTML = '<bbtool-marker-test></bbtool-marker-test>';
</script>
</body></html>`)
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	if !v.ConfirmMarkerRendered(context.Background(), srv.URL+"/", "bbtool-marker-test") {
		t.Error("expected the client-side-inserted custom element to be found in the live DOM")
	}
}

// TestConfirmMarkerRendered_NoFalsePositiveWhenTagOnlyInSourceText is
// the negative control: a tag-shaped string sitting inertly as
// ESCAPED text (never parsed as a real element) must not be found.
func TestConfirmMarkerRendered_NoFalsePositiveWhenTagOnlyInSourceText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><p>&lt;bbtool-marker-test&gt; is just escaped text here, never real markup</p></body></html>`)
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	if v.ConfirmMarkerRendered(context.Background(), srv.URL+"/", "bbtool-marker-test") {
		t.Error("expected no confirmation for a tag name that only ever appears as escaped, non-executable text")
	}
}

// TestConfirmGET_CSPBlocksInlineScript locks in the exact honesty
// requirement this package exists for: a real Content-Security-Policy
// that blocks inline scripts means the injected payload does NOT
// execute, even though it's reflected completely unescaped -- this
// must report false, not true, or every CSP-protected site would get a
// false "confirmed execution" claim.
func TestConfirmGET_CSPBlocksInlineScript(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "script-src 'none'")
		fmt.Fprintf(w, "<html><body>results for %s</body></html>", r.URL.Query().Get("q"))
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	token := NewToken()
	if confirmed, _ := v.ConfirmGET(context.Background(), srv.URL+"/?q="+ExecutionScript(token), token); confirmed {
		t.Error("expected CSP to block the inline script -- confirming execution here would be a false positive")
	}
}

// TestConfirmFormSubmit_RealPostExecutionIsDetected proves the auto-
// submitting-form technique (needed since go-rod's Navigate has no
// direct "POST with a body" primitive) actually delivers the payload
// to the real target via a genuine cross-origin POST and observes real
// execution in the response.
func TestConfirmFormSubmit_RealPostExecutionIsDetected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		fmt.Fprintf(w, "<html><body>you said: %s</body></html>", r.FormValue("comment"))
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	token := NewToken()
	confirmed, screenshot := v.ConfirmFormSubmit(context.Background(), srv.URL+"/", "POST", map[string]string{"comment": ExecutionScript(token)}, token)
	if !confirmed {
		t.Error("expected the execution flag to be set after a real POST reflecting the payload unescaped")
	}
	if len(screenshot) == 0 {
		t.Error("expected a non-empty screenshot to be captured alongside a confirmed execution")
	}
	if len(screenshot) > 0 && !screenshotHasContent(t, screenshot) {
		t.Error("expected the screenshot to show real rendered page content, got a blank/uniform-color image -- the auto-submit harness's own inline script can trigger the real navigation before a screenshot is captured (see waitForRealSubmission's own doc comment)")
	}
}

// TestConfirmFormSubmit_HarmlessValueIsNotConfirmed is
// ConfirmFormSubmit's negative control.
func TestConfirmFormSubmit_HarmlessValueIsNotConfirmed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		fmt.Fprintf(w, "<html><body>you said: %s</body></html>", r.FormValue("comment"))
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	if confirmed, _ := v.ConfirmFormSubmit(context.Background(), srv.URL+"/", "POST", map[string]string{"comment": "hello"}, NewToken()); confirmed {
		t.Error("expected no confirmation for a harmless POST field value")
	}
}

// TestConfirmGET_StaleFlagFromEarlierAttemptDoesNotContaminateLaterAttempt
// reproduces the exact global-flag-contamination bug this per-attempt
// token design fixes: a real, live target (a guestbook/forum/shared
// feed page re-scanned, or two forms feeding one shared page) can
// genuinely still have an EARLIER, unrelated verification attempt's own
// flag-setting <script> permanently sitting in its stored content, long
// after that attempt finished. This fixture models exactly that: the
// first request's own "q" value gets stored PERMANENTLY (an append-only
// guestbook, never cleared), so a SECOND, later request that submits
// nothing new still gets served the first attempt's own script verbatim.
// If every attempt shared one single, hardcoded flag name (the original
// bug), the second attempt's own checkFlag would see that stale flag
// already set to true and wrongly report a candidate that never
// actually executed. With per-attempt tokens, the second attempt's own
// distinct token was never set by anything, so it must correctly report
// unconfirmed.
func TestConfirmGET_StaleFlagFromEarlierAttemptDoesNotContaminateLaterAttempt(t *testing.T) {
	var mu sync.Mutex
	var stored string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if q := r.URL.Query().Get("q"); q != "" {
			stored = q
		}
		body := stored
		mu.Unlock()
		fmt.Fprintf(w, "<html><body>%s</body></html>", body)
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	firstToken := NewToken()
	firstConfirmed, _ := v.ConfirmGET(context.Background(), srv.URL+"/?q="+ExecutionScript(firstToken), firstToken)
	if !firstConfirmed {
		t.Fatal("expected the first attempt's own payload to confirm execution")
	}

	// SECOND, unrelated verification attempt against the SAME page,
	// submitting nothing new of its own -- the only script the browser
	// ever loads here is the FIRST attempt's own flag-setting script,
	// permanently still present in this page's "stored" content, exactly
	// as a real re-scanned guestbook/shared-feed page would serve it.
	secondToken := NewToken()
	secondConfirmed, _ := v.ConfirmGET(context.Background(), srv.URL+"/", secondToken)
	if secondConfirmed {
		t.Error("expected the second, unrelated attempt to NOT be fooled by the first attempt's stale flag-setting script still present in stored content")
	}
}

// TestNilVerifier_ConfirmMethodsAreSafeNoOps proves every call site can
// call these methods unconditionally on a nil *Verifier (e.g. Launch
// failed for this scan) without a nil check first, matching
// demobrowser.Demo.Show's identical convention.
func TestNilVerifier_ConfirmMethodsAreSafeNoOps(t *testing.T) {
	var v *Verifier
	if confirmed, _ := v.ConfirmGET(context.Background(), "http://example.invalid/", NewToken()); confirmed {
		t.Error("expected false from a nil Verifier")
	}
	if confirmed, _ := v.ConfirmFormSubmit(context.Background(), "http://example.invalid/", "POST", nil, NewToken()); confirmed {
		t.Error("expected false from a nil Verifier")
	}
}

// newFakeAuthGatedPage simulates the overwhelmingly common real-world
// shape for stored XSS specifically: the affected page requires a
// session cookie to view at all -- no cookie (or the wrong one) gets a
// login page instead, with no trace of whatever payload is actually
// stored server-side.
func newFakeAuthGatedPage(t *testing.T, sessionCookieValue string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil || c.Value != sessionCookieValue {
			fmt.Fprint(w, `<html><body><form>please log in</form></body></html>`)
			return
		}
		fmt.Fprintf(w, "<html><body>%s</body></html>", r.URL.Query().Get("q"))
	}))
}

// TestConfirmGET_WithoutSessionCookieSeesLoginPageNotThePayload is the
// negative control for the fix below: proves this test's own premise
// is real by confirming that, exactly like every Confirm* method
// before SetCookies existed, an unauthenticated navigation to an
// auth-gated page never sees the execution payload at all.
func TestConfirmGET_WithoutSessionCookieSeesLoginPageNotThePayload(t *testing.T) {
	srv := newFakeAuthGatedPage(t, "s3cr3t")
	defer srv.Close()
	v := launchOrSkip(t)

	token := NewToken()
	confirmed, _ := v.ConfirmGET(context.Background(), srv.URL+"/?q="+ExecutionScript(token), token)
	if confirmed {
		t.Fatal("test setup issue: expected an anonymous request to see the login page, not the payload")
	}
}

// TestConfirmGET_SetCookiesLetsVerificationSeeAnAuthGatedPayload locks
// in a real, live-caught bug (2026-09-30, a real DVWA stored-XSS
// target): every Confirm*/Screenshot/VisitForSideEffect navigation was
// completely anonymous, with no way to carry the session a
// heuristically-confirmed candidate's own page required to even view
// -- a genuinely exploitable stored XSS (the payload verified, directly
// in the database, to have landed unescaped) still came back
// Severity:Medium/Exploited:false, because re-verification navigated
// logged OUT and saw a login wall instead of the stored payload. Not
// DVWA-specific: stored XSS overwhelmingly lives behind a login (a
// profile field, a private message, an internal comment), so this
// silently downgraded proof of a real Critical exploit down to
// "unconfirmed" on the single most common real-world shape the whole
// package exists to verify. SetCookies(host, cookies), called once
// with the same session cookie a real caller's authenticated
// *http.Client already holds, must make the SAME target URL that just
// failed above now correctly see the real, stored, authenticated page.
func TestConfirmGET_SetCookiesLetsVerificationSeeAnAuthGatedPayload(t *testing.T) {
	srv := newFakeAuthGatedPage(t, "s3cr3t")
	defer srv.Close()
	v := launchOrSkip(t)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parsing test server URL: %v", err)
	}
	v.SetCookies(u.Hostname(), []*http.Cookie{{Name: "session", Value: "s3cr3t", Domain: u.Hostname(), Path: "/"}})

	token := NewToken()
	confirmed, screenshot := v.ConfirmGET(context.Background(), srv.URL+"/?q="+ExecutionScript(token), token)
	if !confirmed {
		t.Fatal("expected SetCookies to let ConfirmGET see the authenticated page and confirm real execution, got not-confirmed")
	}
	if len(screenshot) == 0 {
		t.Error("expected a non-empty screenshot alongside a confirmed execution")
	}
}

// TestSetCookies_DifferentHostsGetOnlyTheirOwnSession locks in why
// SetCookies is keyed by host rather than applied globally: one shared
// Verifier is reused across an entire scan (see Launch's own doc
// comment), which can span multiple hosts, each with a DIFFERENT
// session -- host A's cookie must never leak onto a navigation to host
// B.
func TestSetCookies_DifferentHostsGetOnlyTheirOwnSession(t *testing.T) {
	srv := newFakeAuthGatedPage(t, "cookie-for-a")
	defer srv.Close()
	v := launchOrSkip(t)

	// One real server, reached via two DIFFERENT hostname strings
	// (127.0.0.1 and localhost both resolve to the same loopback
	// address) -- registering a cookie for one must never authenticate
	// a navigation that names the other, proving the per-host map
	// isolation without needing two separate listeners.
	uA, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parsing test server URL: %v", err)
	}
	urlB := strings.Replace(srv.URL, uA.Hostname(), "localhost", 1)
	v.SetCookies(uA.Hostname(), []*http.Cookie{{Name: "session", Value: "cookie-for-a", Domain: uA.Hostname(), Path: "/"}})
	// Deliberately never call SetCookies for "localhost".

	tokenA := NewToken()
	confirmedA, _ := v.ConfirmGET(context.Background(), srv.URL+"/?q="+ExecutionScript(tokenA), tokenA)
	if !confirmedA {
		t.Error("expected the registered cookie to authenticate a request naming that same host")
	}

	tokenB := NewToken()
	confirmedB, _ := v.ConfirmGET(context.Background(), urlB+"/?q="+ExecutionScript(tokenB), tokenB)
	if confirmedB {
		t.Error("\"localhost\" never had a cookie registered -- it must NOT have been authenticated by the OTHER hostname's leftover session")
	}
}

// TestConfirmMarkerRenderedAfterReveal_ClicksSafeLabeledTriggerToFindMarker
// mirrors OWASP Juice Shop's own real restfulXssChallenge shape
// exactly: the marker only ever enters the DOM after clicking an
// element labeled "Click for more information" (a role="button",
// read-only reveal, matching the product-details dialog's own real
// trigger) -- plain ConfirmMarkerRendered alone must find nothing here
// (locked in by the next test), while ConfirmMarkerRenderedAfterReveal
// must find it after clicking through.
func TestConfirmMarkerRenderedAfterReveal_ClicksSafeLabeledTriggerToFindMarker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body>
<div role="button" aria-label="Click for more information about the product" onclick="document.getElementById('out').innerHTML = '&lt;bbtool-reveal-test&gt;&lt;/bbtool-reveal-test&gt;'">Apple Juice</div>
<div id="out"></div>
</body></html>`)
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	if !v.ConfirmMarkerRenderedAfterReveal(context.Background(), srv.URL+"/", "bbtool-reveal-test") {
		t.Error("expected ConfirmMarkerRenderedAfterReveal to click the safe-labeled trigger and find the revealed marker")
	}
}

// TestConfirmMarkerRenderedAfterReveal_ClicksSeeMoreAndLearnMoreLabels
// covers the vocabulary widening added 2026-10-23 (a project self-audit
// fork review): "see more"/"see details"/"learn more" are at least as
// common on real product/content pages as "read more"/"show more", and
// a click-gated stored XSS behind a control labeled this way was
// previously silently missed.
func TestConfirmMarkerRenderedAfterReveal_ClicksSeeMoreAndLearnMoreLabels(t *testing.T) {
	cases := []struct {
		name  string
		label string
	}{
		{"see more", "See more"},
		{"see details", "See details"},
		{"learn more", "Learn more"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			marker := "bbtool-reveal-" + strings.ReplaceAll(c.name, " ", "")
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, `<html><body>
<div role="button" aria-label="%s" onclick="document.getElementById('out').innerHTML = '&lt;%s&gt;&lt;/%s&gt;'">Apple Juice</div>
<div id="out"></div>
</body></html>`, c.label, marker, marker)
			}))
			defer srv.Close()
			v := launchOrSkip(t)

			if !v.ConfirmMarkerRenderedAfterReveal(context.Background(), srv.URL+"/", marker) {
				t.Errorf("expected ConfirmMarkerRenderedAfterReveal to click the %q-labeled trigger and find the revealed marker", c.label)
			}
		})
	}
}

// TestConfirmMarkerRendered_NeverFindsClickGatedMarkerWithoutReveal
// proves the plain, non-clicking method genuinely finds nothing for
// the identical fixture above -- the gap ConfirmMarkerRenderedAfterReveal
// exists to close is real, not already covered by the simpler method.
func TestConfirmMarkerRendered_NeverFindsClickGatedMarkerWithoutReveal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body>
<div role="button" aria-label="Click for more information about the product" onclick="document.getElementById('out').innerHTML = '&lt;bbtool-reveal-test2&gt;&lt;/bbtool-reveal-test2&gt;'">Apple Juice</div>
<div id="out"></div>
</body></html>`)
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	if v.ConfirmMarkerRendered(context.Background(), srv.URL+"/", "bbtool-reveal-test2") {
		t.Error("expected plain ConfirmMarkerRendered to find nothing before any click happens")
	}
}

// TestConfirmMarkerRenderedAfterReveal_NeverClicksDangerLabeledElement
// proves the danger-vocabulary exclusion actually works: an element
// labeled with BOTH a safe word ("details") and a dangerous one
// ("Delete") must never be clicked, even though clicking it would
// reveal the marker -- the danger check must take precedence.
func TestConfirmMarkerRenderedAfterReveal_NeverClicksDangerLabeledElement(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body>
<div role="button" aria-label="Delete this item (view details)" onclick="document.getElementById('out').innerHTML = '&lt;bbtool-reveal-test3&gt;&lt;/bbtool-reveal-test3&gt;'">Remove</div>
<div id="out"></div>
</body></html>`)
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	if v.ConfirmMarkerRenderedAfterReveal(context.Background(), srv.URL+"/", "bbtool-reveal-test3") {
		t.Error("expected the danger-labeled element to never be clicked, even though a safe word also appears in its label")
	}
}

// TestConfirmAnchorClick_RealClickExecutionIsDetected proves the core
// mechanism storedxss's unrestricted-link-scheme technique now relies on:
// a real, unescaped <a href="javascript:window.<flag>=true"> never fires
// on page load (locked in by the next test), but a simulated real victim
// click on it genuinely executes, setting this attempt's own flag. The
// href value is exactly what TestDangerousSchemeLink now stores:
// "javascript:" + ExecutionScriptJS(token).
func TestConfirmAnchorClick_RealClickExecutionIsDetected(t *testing.T) {
	token := NewToken()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><body><a href="javascript:%s">more info</a></body></html>`, ExecutionScriptJS(token))
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	confirmed, screenshot := v.ConfirmAnchorClick(context.Background(), srv.URL+"/", token)
	if !confirmed {
		t.Error("expected a real click on the javascript: anchor to execute and set the per-attempt flag")
	}
	if len(screenshot) == 0 {
		t.Error("expected a non-empty screenshot to be captured alongside a confirmed click-execution")
	}
}

// TestConfirmAnchorClick_HarmlessAnchorIsNotConfirmed is the negative
// control: an ordinary, non-javascript: anchor must never confirm -- what
// proves the check isn't a tautology and that only a real flag-setting
// execution counts.
func TestConfirmAnchorClick_HarmlessAnchorIsNotConfirmed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><a href="/somewhere-safe">more info</a></body></html>`)
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	confirmed, screenshot := v.ConfirmAnchorClick(context.Background(), srv.URL+"/", NewToken())
	if confirmed {
		t.Error("expected no confirmation for a harmless, non-javascript: anchor")
	}
	if screenshot != nil {
		t.Error("expected no screenshot when click-execution wasn't confirmed")
	}
}

// TestConfirmAnchorClick_SkipsDangerousLabeledAnchor locks in that the
// shared dangerousActionWords guard still protects this path: a
// javascript: anchor whose own visible text names a dangerous action must
// be left un-clicked (so its flag never fires), even though the href
// would otherwise execute -- this package must never itself trigger a
// real "Delete account"-style action during a scan.
func TestConfirmAnchorClick_SkipsDangerousLabeledAnchor(t *testing.T) {
	token := NewToken()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><body><a href="javascript:%s">Delete account</a></body></html>`, ExecutionScriptJS(token))
	}))
	defer srv.Close()
	v := launchOrSkip(t)

	if confirmed, _ := v.ConfirmAnchorClick(context.Background(), srv.URL+"/", token); confirmed {
		t.Error("expected the dangerous 'Delete account' anchor to be left un-clicked, never confirming via this path")
	}
}

// TestConfirmAnchorClick_NilVerifierIsSafeNoOp mirrors the nil-safety
// convention every other Confirm* method here follows.
func TestConfirmAnchorClick_NilVerifierIsSafeNoOp(t *testing.T) {
	var v *Verifier
	if confirmed, _ := v.ConfirmAnchorClick(context.Background(), "http://example.invalid/", NewToken()); confirmed {
		t.Error("expected a nil Verifier to report not-confirmed")
	}
}
