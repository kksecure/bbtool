// Package xssverify provides a single, shared, headless browser
// instance for confirming that a heuristically-detected reflected/
// stored XSS candidate actually EXECUTES JavaScript in a real browser
// -- not merely that a marker tag survived unescaped in the response
// bytes. reflectedxss/storedxss's own primary technique (see their doc
// comments) proves a sink doesn't HTML-escape user input, which is
// real, unambiguous proof of THAT fact -- but it never proves a real
// browser actually parses/executes anything at that position: the
// context might be inert (CSP blocks the injected inline script), or
// the heuristic's own non-executable-region stripping might have a
// gap this project hasn't found yet. This package closes that gap with
// a real, minimal, safe execution probe.
//
// One Verifier is launched per scan and reused for every candidate
// across every host/page (see Launch), mirroring
// authcrawl.Browser's own shared-instance-with-bounded-concurrent-tabs
// pattern -- never a fresh Chromium process per candidate, which would
// be wildly wasteful across a scan that might test hundreds of
// parameters.
//
// A confirmed candidate is only ever used to ESCALATE a finding the
// source-level heuristic already independently confirmed (Exploited:
// true, higher severity) -- this package is never the sole basis for a
// finding. When verification is unavailable (no browser could launch,
// e.g. the OOM-crash-avoidance case authcrawl.Launch already documents)
// or inconclusive (CSP blocks the script, a bounded per-call timeout
// elapses on a slow/hung page, the context turns out not to be
// script-executable after all), every Confirm* method below simply
// returns false -- callers fall back to the existing, more
// conservative heuristic-only result. Never silently claim a higher-
// confidence result than what was actually observed.
package xssverify

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	gohtml "html"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"

	"bbtool/internal/browserlaunch"
	"bbtool/internal/modules/authcrawl"
)

// NewToken returns a fresh, random per-verification-attempt token for
// use with ExecutionScript/ExecutionScriptJS and the token argument
// every Confirm* method below takes. A caller that already generates
// its own random per-candidate marker (reflectedxss/storedxss's own
// randomMarker) should reuse THAT marker directly instead of calling
// this -- either is equally safe (both are crypto/rand-sourced hex),
// this exists purely for a caller with no marker of its own already in
// hand.
func NewToken() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "fallback"
	}
	return hex.EncodeToString(b)
}

// executionFlagName derives the per-attempt window property name a
// verification payload sets, from token. Deliberately NOT a single
// hardcoded global name: a stale flag-setting script left behind in
// stored content by an EARLIER, unrelated verification attempt (a
// guestbook/forum re-scan, two forms feeding one shared feed page) must
// never be mistaken for proof that THIS attempt's own payload executed
// -- found live as a real false-positive risk. checkFlag/
// clickInjectedProbeIfPresent below only ever look for this exact,
// attempt-specific name, never any name matching a shared prefix.
//
// identifierSafe(token), not token verbatim: storedxss's own
// randomMarker() (a realistic token to reuse here -- see NewToken's own
// doc comment) produces tokens shaped like "bbtool-stored-<hex>", whose
// embedded hyphen would otherwise land inside a bare `window.NAME=true`
// dot-notation access -- a SYNTAX ERROR there (parsed as a subtraction
// expression, not an identifier), found live as a real false-negative
// this exact way. A bracket-notation `window['NAME']=true` alternative
// was tried and reverted: it embeds a literal quote character into
// ExecutionScriptJS's own output, which then breaks whenever that
// fragment is itself substituted into an ALREADY-quoted JS context (the
// AngularJS sandbox-escape gadget's own single-quoted string argument;
// a target app's own naive quote-escaper corrupting the flag name's own
// quotes right alongside the breakout it was meant to defeat) --
// several real, live-found regressions this exact way. Sanitizing the
// token into a safe bare identifier instead keeps every character
// dot-notation-safe AND introduces no new quote character into the
// payload text at all.
func executionFlagName(token string) string {
	return "__bbtool_xss_confirmed_" + identifierSafe(token) + "__"
}

// identifierSafe replaces every character of s that isn't a plain ASCII
// letter, digit, or underscore with "_" -- keeps a token usable as a
// bare JS identifier segment regardless of what a caller's own marker
// happens to contain (a hyphen, most commonly -- see executionFlagName's
// own doc comment), while still preserving enough of the original
// randomness for per-attempt uniqueness.
func identifierSafe(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// stealthUserAgent mirrors authcrawl.Launch's identical constant (kept
// as its own copy here rather than an import, since these two packages
// otherwise have no dependency on each other) -- replaces go-rod/
// Chromium's own default UA, which carries a "HeadlessChrome" token
// bot-detection commonly checks for, with a plain, current desktop
// Chrome UA.
const stealthUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// ExecutionScript is the literal payload that sets this token's own
// execution flag -- callers substitute this in place of their own inert
// tag-shaped marker (in the exact same position/context that already
// proved unescaped survival) to turn an already-heuristically-confirmed
// candidate into a real, minimal, safe execution probe: no alert()/
// no native dialog (which would otherwise block further CDP calls to
// the tab -- see authcrawl's own autoDismissDialogs for the identical
// concern), no external network callout. token must be the SAME token
// passed to the corresponding Confirm* call below, so that call only
// ever recognizes ITS OWN payload's flag, never a stale one left behind
// by a different, earlier verification attempt. Dot notation, with
// executionFlagName's own identifierSafe sanitization doing the work of
// keeping this valid regardless of what token contains -- see that
// function's own doc comment for why bracket notation was tried and
// reverted here.
func ExecutionScript(token string) string {
	return `<script>window.` + executionFlagName(token) + `=true</script>`
}

// ExecutionScriptCandidates returns every bare-HTML-position execution
// probe shape this package knows for token, in order of general
// applicability -- a caller re-verifying a candidate whose injection
// point is plain HTML markup (not already inside a JS/attribute
// context -- see ExecutionScriptJS/ExecutionScriptJSBareGlobal for
// those) should try each in turn (via ConfirmGET etc.) until one
// confirms, rather than assuming the first (a plain <script> tag) is
// the only one that could ever apply.
//
// This isn't a DVWA-specific list: it's the general, well-documented
// principle that an output filter targeting one recognizable dangerous
// shape often has no equivalent check for an equally-dangerous
// DIFFERENT shape. Confirmed live (2026-09-30) against a real,
// concrete example: DVWA's own "High" security level for stored XSS
// strips any tag whose name loosely matches s-c-r-i-p-t via a
// letter-by-letter regex (`/<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i`), but
// applies NO equivalent check to any other tag or event-handler
// attribute at all -- so a heuristically-confirmed candidate (a bare
// marker tag, proven to survive completely unescaped) would get its
// own re-verification probe SILENTLY STRIPPED by that same filter
// purely because ExecutionScript's default shape happens to be a
// <script> tag, downgrading a fully real, exploitable bug to
// "unconfirmed" for a reason that has nothing to do with whether it
// actually executes -- while a payload built from any of the OTHER
// shapes here proves the exact same real exploit cleanly. The
// technique generalizes to any filter shaped this way, not just that
// one target.
func ExecutionScriptCandidates(token string) []string {
	flag := executionFlagName(token)
	return []string{
		`<script>window.` + flag + `=true</script>`,
		`<img src=x onerror=window.` + flag + `=true>`,
		`<svg onload=window.` + flag + `=true>`,
		`<body onload=window.` + flag + `=true>`,
	}
}

// ExecutionScriptJS is ExecutionScript's bare-statement sibling, for a
// candidate whose injection point is already INSIDE a live JS context
// (a broken-out `<script>` string literal, a template-literal `${...}`
// interpolation, an event-handler attribute's own JS body) rather than
// plain HTML markup -- there, wrapping the probe in its own <script>
// tags would either do nothing (the surrounding JS just evaluates it as
// a syntax error or a no-op string) or, worse, never even reach a
// position a browser parses as a tag at all. Sets the exact same
// token-specific flag, checked by the exact same checkFlag/ConfirmGET/
// ConfirmFormSubmit path below -- only the SHAPE of the probe text
// differs, never how it's verified. No quote characters anywhere in
// this output (see executionFlagName's own doc comment) -- this exact
// fragment is routinely substituted into an ALREADY-quoted JS string
// context (a JS-string-context breakout variant's own payload) or
// nested inside another quoted wrapper (AngularJS's own
// constructor.constructor('...') sandbox-escape gadget), either of
// which a stray quote in this fragment would corrupt.
func ExecutionScriptJS(token string) string {
	return `window.` + executionFlagName(token) + `=true`
}

// ExecutionScriptJSBareGlobal is ExecutionScriptJS's sibling for a
// context that specifically filters/blocks the literal word "window" --
// found live (2026-09-25) testing PortSwigger Web Security Academy's
// AngularJS "sandbox escape without strings" lab: AngularJS's own
// ensureSafeObject check rejects any expression that resolves to the
// real window object (obj.window === obj), a SEPARATE check from the
// ensureSafeMemberName one a corrupted String.prototype.charAt defeats,
// so `window.<flag>=true` gets silently blocked there even after the
// sandbox's "constructor" check has been bypassed -- while a working
// `alert(1)` gadget proves arbitrary code IS executing, since "alert"
// is referenced as a bare identifier, never "window.alert". A bare,
// undeclared assignment (`<flag>=true`, no receiver at all) creates an
// implicit global exactly like `window.<flag>=true` does in a browser's
// non-strict global execution context, without ever spelling out
// "window" for a check like this one to catch.
func ExecutionScriptJSBareGlobal(token string) string {
	return executionFlagName(token) + `=true`
}

const (
	navigateTimeout = 8 * time.Second
	settleTimeout   = 2 * time.Second
	evalTimeout     = 3 * time.Second
	// perCallBudget bounds a whole Confirm* call (navigate + settle +
	// eval) so one slow/hung page can never stall the caller past this,
	// regardless of ctx's own deadline -- the explicit per-page timeout
	// budget this package's own design requires.
	perCallBudget = navigateTimeout + settleTimeout + evalTimeout + 2*time.Second
)

// Verifier wraps one shared headless Chromium instance, bounded to a
// small number of concurrent tabs -- see authcrawl.Browser's identical
// pattern (openPage/release).
type Verifier struct {
	rod *rod.Browser
	sem chan struct{}
	// launcher started this browser; Close deletes its temp profile dir
	// once the process has exited.
	launcher *launcher.Launcher

	// cookiesByHost holds each authenticated host's session cookies
	// (registered via SetCookies), keyed by lowercased hostname -- see
	// SetCookies' own doc comment for why a real, previously-undetected
	// bug made this necessary: every Confirm*/Screenshot/
	// VisitForSideEffect navigation below used to be completely
	// anonymous, with no session of any kind, regardless of whether the
	// heuristic-level finding it's re-verifying required a login to even
	// SEE. Found live (2026-09-30, a real DVWA stored-XSS target): a
	// genuinely exploitable stored XSS (independently confirmed -- the
	// exact payload landed unescaped in the database, verified directly)
	// still came back Severity:Medium/Exploited:false from this
	// package, because ConfirmGET navigated to the guestbook page
	// logged OUT, saw a login wall instead of the stored payload, and
	// correctly (given what it could see) found no execution flag set.
	// This is not DVWA-specific: ANY stored-XSS candidate on ANY site
	// that requires authentication to view the affected page -- the
	// overwhelmingly common case for stored XSS, which almost always
	// lives behind a login (a profile field, a private message, an
	// internal comment) -- was silently downgraded from a fully proven
	// Critical exploit to an unconfirmed Medium one the exact same way.
	cookiesMu     sync.Mutex
	cookiesByHost map[string][]*http.Cookie
}

// SetCookies registers cookies as host's authenticated session, applied
// to every future page this Verifier navigates to a URL on that host --
// keyed by host (not stored globally) because ONE Verifier is shared
// across an entire scan (see Launch's own doc comment), which can span
// multiple hosts each with their own, different, session. Call this
// once per host, as soon as that host's authenticated *http.Client
// exists (storedxss/reflectedxss/domxss's own callers already hold
// exactly that client, cookie jar included) -- every Confirm*/
// Screenshot/VisitForSideEffect call below applies whatever's
// registered for the target URL's own host automatically, with no
// further change needed at any of those call sites. Nil-safe; a no-op
// for an unauthenticated target (nothing was ever registered for that
// host), which is the common case and costs nothing extra.
func (v *Verifier) SetCookies(host string, cookies []*http.Cookie) {
	if v == nil || host == "" || len(cookies) == 0 {
		return
	}
	v.cookiesMu.Lock()
	defer v.cookiesMu.Unlock()
	if v.cookiesByHost == nil {
		v.cookiesByHost = map[string][]*http.Cookie{}
	}
	v.cookiesByHost[strings.ToLower(host)] = cookies
}

// applyCookies sets whatever session cookies SetCookies registered for
// targetURL's own host onto page, if any -- called right after a page
// opens and BEFORE it navigates anywhere, so the very first request
// already carries the session (exactly how authcrawl's own crawl loop
// seeds cookies before its first navigation too). Best-effort: a
// SetCookies failure here is no worse than the pre-existing, always-
// anonymous behavior every call site already tolerated.
func (v *Verifier) applyCookies(page *rod.Page, targetURL string) {
	u, err := url.Parse(targetURL)
	if err != nil || u.Hostname() == "" {
		return
	}
	v.cookiesMu.Lock()
	cookies := v.cookiesByHost[strings.ToLower(u.Hostname())]
	v.cookiesMu.Unlock()
	if len(cookies) == 0 {
		return
	}
	_ = page.SetCookies(authcrawl.NetworkCookieParams(cookies, targetURL))
}

// Launch starts one headless Chromium instance, reusing whatever
// go-rod/nuclei/authcrawl has already cached locally. Deliberately
// skips bbtool's own configured proxy (BBTOOL_PROXY/Burp), for the same
// reason authcrawl.Launch does: a real page load pays a real proxy's
// per-request interception overhead across every subresource, and this
// runs once per XSS candidate across a whole scan -- routing it through
// Burp would reproduce the exact "authcrawl phase takes forever"
// problem that made authcrawl skip the proxy in the first place. Burp
// visibility into this traffic isn't needed: every Confirm* call below
// only ever re-requests a URL/submission bbtool's own real HTTP client
// already sent (and which Burp already saw) moments earlier.
func Launch(ctx context.Context, maxTabs int) (*Verifier, error) {
	if maxTabs < 1 {
		maxTabs = 1
	}
	// Always headless (see this package's own doc comment: it never
	// needs to be watched) -- these flags trim real memory a real page's
	// analytics/tracker/image weight otherwise adds per tab, mirroring
	// authcrawl.Launch's identical headless-only flag set.
	// user-agent + hideWebdriverFlag (in openPage) mirror authcrawl.
	// Launch's identical stealth patch -- see its own doc comment for
	// why: a stock headless-Chromium fingerprint gets blocked by bot-
	// detection/WAFs before this package ever gets to check whether its
	// payload executed.
	l := browserlaunch.New().Headless(true).Leakless(false).Set("ignore-certificate-errors").
		Set("user-agent", stealthUserAgent).
		Set("disable-gpu").
		Set("disable-extensions").
		Set("disable-background-networking").
		Set("disable-default-apps").
		Set("disable-sync").
		Set("metrics-recording-only").
		Set("mute-audio").
		Set("disable-background-timer-throttling").
		Set("disable-backgrounding-occluded-windows").
		Set("disable-renderer-backgrounding")
		// Deliberately NOT "blink-settings=imagesEnabled=false": found
		// live (2026-09-21) that disabling image loading also silently
		// suppresses the "error" event on a broken <img>, which is the
		// single most common real-world XSS execution vector
		// (onerror="..." on a deliberately-broken image src) -- with
		// images disabled, that event never fires, so ConfirmGET/
		// ConfirmFormSubmit would report "not confirmed" for a payload
		// that executes perfectly in any real victim's browser. A false
		// NEGATIVE on the verification step is worse than the bandwidth
		// this flag saved, since a caller only reaches this step after
		// its own heuristic already found a real unescaped-injection
		// candidate -- see this package's own doc comment on never
		// under-claiming, and [[feedback_no_false_positives_by_design]]'s
		// sibling concern about false negatives.
	if bin, ok := launcher.LookPath(); ok {
		// See authcrawl.Launch's identical check: avoids go-rod's own
		// auto-download path, whose in-memory unzip has fatally crashed
		// the whole bbtool process with an out-of-memory error on a
		// machine with no browser already cached.
		l = l.Bin(bin)
	}
	u, err := browserlaunch.Launch(l)
	if err != nil {
		browserlaunch.Release(l)
		return nil, fmt.Errorf("xssverify: launching browser: %w", err)
	}
	b := rod.New().ControlURL(u).Context(ctx)
	if err := b.Connect(); err != nil {
		l.Kill()
		browserlaunch.Release(l)
		return nil, fmt.Errorf("xssverify: connecting to browser: %w", err)
	}
	return &Verifier{rod: b, sem: make(chan struct{}, maxTabs), launcher: l}, nil
}

// Close shuts down the shared browser. Safe to call on a nil receiver
// (a scan where Launch itself failed, or was never attempted).
func (v *Verifier) Close() {
	if v == nil {
		return
	}
	_ = v.rod.Close()
	browserlaunch.Release(v.launcher)
}

func (v *Verifier) openPage(ctx context.Context) (*rod.Page, func(), error) {
	// Process-wide tab ceiling first: this Verifier's own v.sem bounds
	// THIS browser's tabs, but a scan can hold several browsers at once
	// (authcrawl's, demobrowser's) -- browserlaunch.AcquireTab caps the
	// total across all of them so open-page memory stays flat. Acquired
	// before v.sem (and released after it) so the two nest cleanly with no
	// cross-locking.
	releaseGlobal, err := browserlaunch.AcquireTab(ctx)
	if err != nil {
		return nil, func() {}, err
	}
	select {
	case v.sem <- struct{}{}:
	case <-ctx.Done():
		releaseGlobal()
		return nil, func() {}, ctx.Err()
	}
	page, err := v.rod.Context(ctx).Page(proto.TargetCreateTarget{})
	if err != nil {
		<-v.sem
		releaseGlobal()
		return nil, func() {}, err
	}
	autoDismissDialogs(page)
	autoDismissFileChoosers(page)
	hideWebdriverFlag(page)
	return page, func() {
		_ = page.Close()
		<-v.sem
		releaseGlobal()
	}, nil
}

// hideWebdriverFlag mirrors authcrawl's identical patch -- see its own
// doc comment. Best-effort: a failure here never fails the page open.
func hideWebdriverFlag(page *rod.Page) {
	_, _ = page.EvalOnNewDocument(`Object.defineProperty(navigator, 'webdriver', {get: () => undefined})`)
}

// autoDismissDialogs makes page immediately dismiss any native JS
// dialog (alert/confirm/prompt/beforeunload) instead of leaving it
// open -- an open native dialog blocks further CDP calls to that tab,
// including a call already wrapped in its own page.Timeout(...),
// because the response those calls wait on never arrives while the
// dialog is up. Found live (2026-09-14): a storedxss check page can
// genuinely already have an EARLIER real alert()-based payload sitting
// in storage (this package's own prior submission during the SAME
// verification run, in an append-only guestbook/comment-thread-shaped
// target -- or, on a real production target, someone else's unrelated
// stored content) that fires its own dialog the instant the page
// loads, before this run's own execution probe ever gets a chance to
// run -- without this listener, ConfirmGET/ConfirmFormSubmit would
// time out and wrongly report "not confirmed" purely because of that
// unrelated stray dialog. Mirrors authcrawl's own identical
// autoDismissDialogs exactly. Dismiss (not accept) so a stray
// confirm() never actually triggers whatever state-changing action it
// was guarding.
func autoDismissDialogs(page *rod.Page) {
	go page.EachEvent(func(e *proto.PageJavascriptDialogOpening) {
		_ = proto.PageHandleJavaScriptDialog{Accept: false}.Call(page)
	})()
}

// autoDismissFileChoosers mirrors authcrawl's identical patch -- see its
// own doc comment for the real, live-confirmed hang this prevents (a
// page's own JS re-clicking a file input to open its native OS picker,
// which nothing responds to in a headless environment, permanently
// hanging the whole tab). This package clicks arbitrary injected-probe
// elements on real crawled pages (clickInjectedProbeIfPresent), so it's
// exposed to the identical risk if one of those pages happens to have
// an upload widget shaped this way.
func autoDismissFileChoosers(page *rod.Page) {
	if err := (proto.PageSetInterceptFileChooserDialog{Enabled: true}).Call(page); err != nil {
		return
	}
	go page.EachEvent(func(e *proto.PageFileChooserOpened) {
		_ = proto.DOMSetFileInputFiles{Files: []string{}, BackendNodeID: e.BackendNodeID}.Call(page)
	})()
}

// dangerousActionWords are checked against a matched element's (and its
// nearest interactive ancestor's) own visible text/aria-label/title/
// value before clickInjectedProbeIfPresent ever clicks it -- see that
// function's own doc comment for why. Lowercase, matched as a plain
// substring: real button copy is never adversarially obfuscated against
// a scanner the way an actual attacker might evade a WAF, so a simple,
// generous substring check is the right amount of caution here, not a
// gap to close later.
var dangerousActionWords = []string{
	"delete", "remove", "logout", "log out", "sign out", "unsubscribe",
	"deactivate", "cancel account", "cancel subscription", "pay",
	"purchase", "confirm payment", "submit payment", "close account",
}

// clickInjectedProbeIfPresent best-effort finds and clicks every
// element on page whose own attribute value contains token's execution
// flag name -- i.e., an element this package's OWN caller just injected
// the execution probe into (an onclick/onmouseover/... handler an
// already-heuristically-confirmed candidate substituted the probe
// into), never a real, pre-existing site element: no genuine page
// coincidentally contains this exact, per-attempt-random-token-derived
// string in one of its own attributes. Clicking it therefore carries
// none of the "might trigger a real, unintended action" risk a generic
// click-everything approach would -- EXCEPT for the one real risk this
// function's own construction can't rule out on its own: the injection
// point this probe substituted itself into might happen to sit inside a
// real, PRE-EXISTING, genuinely dangerous control the target page
// already had (a "Delete Account"/"Log Out"/"Unsubscribe"/"Confirm
// Payment" button whose own onclick/similar attribute is exactly where
// the vulnerable sink lives) -- clicking THAT for real, on a live scan
// target, would trigger the real action. dangerousActionWords below is
// this function's own local safety guard against exactly that: any
// matched element (or its nearest interactive ancestor) whose own text/
// aria-label/title/value contains a dangerous action word is left
// un-clicked, exactly as if it had never matched at all -- a real
// click-required dangerous action can then no longer be verified via
// this path (Exploited:false/unconfirmed instead of a confirmed
// exploit), which is the correct, safe tradeoff: this package must
// never itself be the thing that deletes a real account or issues a
// real payment during an automated scan.
//
// Needed because a real, common class of XSS sink -- an onclick (or
// other) event-handler attribute -- only ever fires on a real user
// interaction, never automatically on page load the way a <script>
// block, an SVG <animate onbegin>, or a template-literal interpolation
// does. Found live (2026-09-24) testing PortSwigger's own "Stored XSS
// into onclick event" lab shape: a genuinely successful breakout
// (independently confirmed correct via direct JS-engine testing) still
// reported Exploited:false, because ConfirmGET/ConfirmFormSubmit only
// ever navigated and checked the flag -- nothing ever clicked the
// button the payload sat in. Best-effort and silent on any failure
// (element not found, click blocked, ...): a payload that turns out not
// to be click-required simply has nothing to click here, and the
// ordinary auto-execution path (already confirmed before this function
// is ever reached, or checked right after it returns) covers that case
// exactly as before.
// ClickInjectedProbeIfPresent is clickInjectedProbeIfPresent's exported
// form, taking the already-computed flag name directly instead of a
// raw token -- so a caller with its own flag-naming convention (e.g.
// domxss's javascript:-URI redirect-parameter check, whose href-
// attribute-sink case needs the exact same real-click simulation this
// function already provides) can reuse it without going through this
// package's own token->flag-name scheme. The two internal callers
// below just pass executionFlagName(token) explicitly; behavior for
// them is unchanged. A caller checking several distinct flags on the
// SAME page in one go (more than one injection point live at once)
// should use ClickInjectedProbesIfPresent instead -- see its own doc
// comment for why looping this single-flag form is wasteful there.
func ClickInjectedProbeIfPresent(page *rod.Page, flagName string) {
	ClickInjectedProbesIfPresent(page, []string{flagName})
}

func clickInjectedProbeIfPresent(page *rod.Page, flagName string) {
	ClickInjectedProbesIfPresent(page, []string{flagName})
}

// ClickInjectedProbesIfPresent is ClickInjectedProbeIfPresent's batched
// form: checks ALL of flagNames in a single DOM scan/click/settle pass
// instead of one full-page pass per flag. Found live (2026-09-26,
// domxss's TestRedirectParamScheme testing the exact PortSwigger
// jQuery-href-sink lab): that check injects up to 6 distinct flags into
// one page in a single batch (see testRedirectParamBatch's own doc
// comment) and was calling ClickInjectedProbeIfPresent once per flag --
// each call independently re-ran the full document.querySelectorAll('*')
// scan below AND its own 200ms WaitStable settle, so 6 flags cost 6x the
// scan work plus 6x200ms=1.2s of pure waiting per batch for coverage
// this single combined pass already gives in one scan + one settle.
// Across the 24 batches that check runs per page, that redundant
// looping alone accounted for a large share of its ~64s-per-page cost,
// with zero coverage benefit -- every flag was bbtool's own synthetic
// marker either way, so matching them together changes nothing about
// which elements get clicked or skipped.
func ClickInjectedProbesIfPresent(page *rod.Page, flagNames []string) {
	if len(flagNames) == 0 {
		return
	}
	// Finds EVERY matching element, not just the first -- a page can
	// genuinely carry more than one (a stored-XSS check re-submits the
	// same form once per technique tried, so an earlier technique's own,
	// now-inert probe attempt can still be sitting on the same page
	// alongside the real one currently being verified; clicking only
	// the first one found risks clicking a stale, non-functional element
	// and wrongly concluding nothing executes). Safe to click all of
	// them unconditionally (dangerous ones filtered out first -- see
	// dangerousActionWords above): every one, by construction, is
	// bbtool's own synthetic injected content for THIS attempt's own
	// token(s) (see this function's own doc comment for why that's the
	// whole safety argument here).
	//
	// el.closest('a') climbs to the nearest ANCHOR ancestor (or el
	// itself, if el IS one) before returning it -- needed for
	// PortSwigger's "event handlers and href attributes blocked"
	// technique (svgAnimateHrefBuild): an SVG <animate
	// attributeName="href" values="javascript:...">, nested INSIDE a
	// real <a>, carries the flag text in its OWN "values" attribute,
	// but the <animate> element itself isn't what needs clicking -- it's
	// the enclosing <a> whose href it's animating that actually
	// navigates on click. closest() matches an SVG <a> by local name
	// exactly like an HTML one, and falls through to el itself whenever
	// there's no anchor ancestor at all, e.g. the plain onclick-button
	// case this function was originally built for. The dangerous-word
	// check below runs against BOTH el itself and this climbed-to
	// target, since either one might be the real, pre-existing control
	// carrying the dangerous wording.
	//
	// The actual click is a REAL Element.Click (a genuine CDP mouse-
	// down/up dispatch), NOT a plain JS el.click() call -- found live
	// (2026-09-24) testing svgAnimateHrefBuild: el.click() silently does
	// NOTHING on an SVGAElement (unlike HTMLAnchorElement, the SVG <a>
	// element has no .click() method in any browser's DOM
	// implementation at all), so the earlier plain-JS version of this
	// function never actually triggered the SVG anchor's own
	// javascript:-URI navigation, even though the animated href was
	// genuinely, correctly set. A real synthesized mouse click works
	// identically for both element types.
	els, err := page.Timeout(evalTimeout).ElementsByJS(rod.Eval(`(flagNames, dangerousWords) => {
		const isDangerous = (el) => {
			if (!el) return false;
			const parts = [
				el.textContent || '',
				el.getAttribute('aria-label') || '',
				el.getAttribute('title') || '',
				el.getAttribute('value') || ''
			].join(' ').toLowerCase();
			return dangerousWords.some((w) => parts.indexOf(w) !== -1);
		};
		const all = document.querySelectorAll('*');
		const out = [];
		for (const el of all) {
			let matched = false;
			for (const attr of el.attributes) {
				if (attr.value && flagNames.some((f) => attr.value.indexOf(f) !== -1)) {
					matched = true;
					break;
				}
			}
			if (!matched) continue;
			const target = el.closest('a') || el;
			const button = el.closest('button');
			if (isDangerous(el) || isDangerous(target) || isDangerous(button)) continue;
			out.push(target);
		}
		return out;
	}`, flagNames, dangerousActionWords).ByObject())
	if err != nil {
		return
	}
	for _, el := range els {
		// Hard-bounded: a plain el.Timeout().Click() hung a live scan for
		// 40+ min (2026-12-08, pprof: stuck in Click->WaitInteractable->
		// WaitRepaint's CDP eval) -- rod's Timeout doesn't bound it.
		authcrawl.ClickWithHardTimeout(el, proto.InputMouseButtonLeft, evalTimeout)
	}
	_ = page.Timeout(settleTimeout).WaitStable(200 * time.Millisecond)
}

// checkFlag reports whether page's current document has token's own
// execution flag set true -- the one, uniform signal every Confirm*
// method checks for, regardless of how the payload actually got there.
// Checking token's OWN specific flag name (not any name matching a
// shared prefix) is what keeps a stale flag left behind by an earlier,
// unrelated verification attempt from ever being mistaken for proof
// that THIS attempt's payload executed -- see executionFlagName's own
// doc comment.
func checkFlag(page *rod.Page, token string) bool {
	res, err := page.Timeout(evalTimeout).Eval(`(name) => window[name] === true`, executionFlagName(token))
	if err != nil || res == nil {
		return false
	}
	return res.Value.Bool()
}

// captureScreenshot best-effort PNG-captures page as visible proof of
// the execution a Confirm* method just confirmed -- called only after
// checkFlag already returned true. nil on any capture failure (a
// closing tab, a CDP hiccup): proof capture is purely additive
// evidence, so a failure here must never be mistaken for "execution
// wasn't confirmed" by a caller.
//
// A short, unmissable red banner is injected into the live DOM first --
// checkFlag's own confirmation mechanism (a silent window property
// assignment, deliberately never a native alert()/confirm() dialog: see
// ExecutionScript's own doc comment for why a real dialog would hang
// this package's own CDP automation) has NO visual effect on the page
// at all, so a screenshot taken without this banner would show nothing
// different from a completely unexploited page -- worthless as human-
// facing proof. Independent of whatever payload/technique actually
// fired, so it works uniformly for every caller. Best-effort: a failure
// here (try/catch inside the page, plus the Go error check below) never
// blocks the screenshot itself from still being attempted.
func captureScreenshot(page *rod.Page) []byte {
	_, _ = page.Timeout(evalTimeout).Eval(`() => {
		try {
			var d = document.createElement('div');
			d.textContent = 'XSS CONFIRMED (bbtool)';
			d.style.cssText = 'position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#e11;color:#fff;font:bold 18px monospace;padding:8px;text-align:center';
			(document.body || document.documentElement).appendChild(d);
		} catch (e) {}
	}`)
	data, err := page.Screenshot(true, &proto.PageCaptureScreenshot{Format: proto.PageCaptureScreenshotFormatPng})
	if err != nil {
		return nil
	}
	return data
}

// ConfirmMarkerRendered navigates to targetURL and reports whether tag
// (a distinctive, non-existent custom-element tag name -- e.g.
// storedxss's own "bbtool-stored-XXXXXX" marker) exists as a REAL,
// rendered element in the LIVE DOM after this page's own JavaScript has
// finished running (including any AJAX/fetch calls it makes on load) --
// not merely present somewhere in the raw HTML source, which a plain
// HTTP client already checks on its own.
//
// This is the one way to catch "stored DOM XSS" (PortSwigger Web
// Security Academy's own lab of that name): a value stored server-side
// (a profile field, a comment) that the INITIAL HTML response of some
// OTHER page never contains at all, because that page's own client-side
// JS fetches it separately (a JSON API call) and renders it into the
// DOM unsanitized only AFTER the page has already loaded. storedxss's
// own plain-HTTP-client check (storedConfirmed et al.) is structurally
// blind to this entire bug class -- it only ever sees the same static
// HTML bytes a curl request would, never what the page's own JS does
// with a separately-fetched value.
//
// document.getElementsByTagName is used rather than a plain substring
// search of the rendered HTML precisely because it only ever matches
// something the browser's OWN HTML parser actually turned into a real
// DOM element -- never a tag-shaped string sitting inertly inside a
// JSON blob, a <script> variable, or HTML-escaped ("&lt;tag&gt;") text
// the parser correctly left as plain text. A custom-element-shaped tag
// name (containing a hyphen, per the HTML5 custom-element naming rule)
// still parses as a real, renderable HTMLUnknownElement in every
// browser even though nothing defines it -- the same "fake tag proves
// real markup" technique reflectedxss/storedxss's own static checks
// already rely on, just verified against the live DOM instead of raw
// response bytes.
func (v *Verifier) ConfirmMarkerRendered(ctx context.Context, targetURL, tag string) bool {
	if v == nil || targetURL == "" || tag == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, perCallBudget)
	defer cancel()
	page, release, err := v.openPage(ctx)
	if err != nil {
		return false
	}
	defer release()
	v.applyCookies(page, targetURL)
	if err := page.Timeout(navigateTimeout).Navigate(targetURL); err != nil {
		return false
	}
	_ = page.Timeout(settleTimeout).WaitStable(300 * time.Millisecond)
	res, err := page.Timeout(evalTimeout).Eval(`(tag) => document.getElementsByTagName(tag).length > 0`, tag)
	if err != nil || res == nil {
		return false
	}
	return res.Value.Bool()
}

// maxRevealClickAttempts bounds how many candidate elements
// ConfirmMarkerRenderedAfterReveal will click through looking for the
// one that actually reveals tag -- never unbounded, same "small, fixed
// cap" discipline as every other probe-attempt loop in this project.
const maxRevealClickAttempts = 5

// revealClickSettle is how long to wait after a click before
// re-checking the DOM -- found live (2026-10-14, OWASP Juice Shop's
// own search-box) that a framework's change-detection/rendering cycle
// needs a real event-loop tick after a click/value-set before its
// effect is actually reflected in the DOM; the same gap
// authcrawl.TriggerSearchBox's own fix for an identical symptom
// documents.
const revealClickSettle = 400 * time.Millisecond

// findSafeRevealTargetJS returns, for a given 0-based attemptIndex, a
// JSON object {"total": N, "clicked": bool} describing whether a
// SAFE-looking "reveal more content" element existed at that index in
// DOM order and was clicked. "Safe" is deliberately narrow and
// allowlist-based, never a blanket "click anything clickable": the
// element's own accessible label (aria-label, title, or visible text,
// whichever is present) must match an explicit read-only "show me
// more" vocabulary (detail/details/more info/view/preview/expand/read
// more/show more) AND must NOT also match a dangerous-action
// vocabulary (delete/remove/buy/purchase/checkout/confirm/submit/pay/
// cancel/logout/unsubscribe/deactivate/disable) -- a real target's
// own "Delete this item (view details)"-shaped label, however unlikely,
// still gets excluded by the danger check taking precedence. This
// mirrors authcrawl.TriggerSearchBox's own narrowly-scoped
// aria-label-based reveal-trigger heuristic, just generalized from
// "open a search box" to "open a read-only details view" -- the exact
// real-world shape OWASP Juice Shop's own product-details dialog
// (opened only via a "Click for more information about the product"
// aria-label'd, role="button" element, never a direct URL) requires to
// ever render its own unsanitized description field at all.
const findSafeRevealTargetJS = `(attemptIndex) => {
	// "see more"/"see details"/"learn more" added 2026-10-23 (a project
	// self-audit fork review): at least as common on real product/
	// content pages as "read more"/"show more", and a click-gated
	// stored XSS behind a control labeled this way was previously
	// silently missed (a false negative) even though this exact
	// mechanism exists to catch it. Deliberately did NOT add bare
	// "info"/"toggle" (also suggested) -- both are common labels for
	// controls that aren't a read-only "reveal more content" action at
	// all (a settings/preference toggle, an unrelated "Info" nav tab),
	// a meaningfully broader risk than the three additions above.
	const safeRe = /\b(detail|details|more info|more information|view|preview|read more|show more|see more|see details|learn more|expand)\b/i;
	const dangerRe = /\b(delete|remove|buy|purchase|checkout|confirm|submit|pay|cancel|logout|log out|sign out|unsubscribe|deactivate|disable)\b/i;
	const candidates = Array.from(document.querySelectorAll('[role="button"], button, a, [tabindex]')).filter((el) => {
		const label = ((el.getAttribute('aria-label') || '') + ' ' + (el.getAttribute('title') || '') + ' ' + (el.innerText || '')).trim().slice(0, 160);
		if (!label || dangerRe.test(label) || !safeRe.test(label)) {
			return false;
		}
		const rect = el.getBoundingClientRect();
		return rect.width > 0 && rect.height > 0;
	});
	if (attemptIndex >= candidates.length) {
		return JSON.stringify({total: candidates.length, clicked: false});
	}
	candidates[attemptIndex].click();
	return JSON.stringify({total: candidates.length, clicked: true});
}`

// ConfirmMarkerRenderedAfterReveal is ConfirmMarkerRendered plus one
// extra fallback for a real, common shape it alone cannot see: content
// that only ever enters the live DOM after a safe, read-only "view
// more" interaction (a modal/dialog opened by clicking a product card,
// an accordion row, etc.), never on initial page load. Tries the plain
// ConfirmMarkerRendered check first (the common, cheaper case); only if
// that finds nothing does it attempt clicking through up to
// maxRevealClickAttempts safe-looking reveal elements (see
// findSafeRevealTargetJS's own doc comment on exactly how "safe" is
// defined and why), re-checking tag's presence after each one and
// stopping at the first hit. Deliberately NOT the default behavior
// callers reach for everywhere ConfirmMarkerRendered already is (most
// callers have no reason to risk even a narrowly-scoped click) -- only
// wired in where a caller has a specific, justified reason to believe
// the target content might be gated behind exactly this kind of
// reveal.
func (v *Verifier) ConfirmMarkerRenderedAfterReveal(ctx context.Context, targetURL, tag string) bool {
	if v == nil || targetURL == "" || tag == "" {
		return false
	}
	budget := perCallBudget + time.Duration(maxRevealClickAttempts)*(revealClickSettle+evalTimeout+settleTimeout)
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	page, release, err := v.openPage(ctx)
	if err != nil {
		return false
	}
	defer release()
	v.applyCookies(page, targetURL)
	if err := page.Timeout(navigateTimeout).Navigate(targetURL); err != nil {
		return false
	}
	_ = page.Timeout(settleTimeout).WaitStable(300 * time.Millisecond)

	checkTag := func() bool {
		res, err := page.Timeout(evalTimeout).Eval(`(tag) => document.getElementsByTagName(tag).length > 0`, tag)
		return err == nil && res != nil && res.Value.Bool()
	}
	if checkTag() {
		return true
	}

	for attempt := 0; attempt < maxRevealClickAttempts; attempt++ {
		res, err := page.Timeout(evalTimeout).Eval(findSafeRevealTargetJS, attempt)
		if err != nil || res == nil {
			break
		}
		var outcome struct {
			Total   int  `json:"total"`
			Clicked bool `json:"clicked"`
		}
		if perr := json.Unmarshal([]byte(res.Value.Str()), &outcome); perr != nil || !outcome.Clicked {
			break
		}
		time.Sleep(revealClickSettle)
		_ = page.Timeout(settleTimeout).WaitStable(300 * time.Millisecond)
		if checkTag() {
			return true
		}
	}
	return false
}

// ConfirmTextRendered navigates to targetURL and reports whether
// expectedText appears in the page's rendered, VISIBLE text content
// (document.body.innerText) after all client-side JS has finished
// running. Built for detecting client-side template injection
// (AngularJS CSTI, PortSwigger Web Security Academy's own lab
// category): a page reflecting a harmless math expression like
// "{{7*7}}" from user input, if AngularJS live-templates it, renders
// the real, COMPUTED text "49" where the literal "{{7*7}}" string was
// -- direct, unambiguous proof the value is evaluated as a live
// template expression rather than shown as static text, with no
// dependency on any specific AngularJS version or sandbox-escape gadget
// (unlike the exec-flag-based Confirm* methods above, which need a
// concrete, version-specific exploit payload to already be built).
func (v *Verifier) ConfirmTextRendered(ctx context.Context, targetURL, expectedText string) bool {
	if v == nil || targetURL == "" || expectedText == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, perCallBudget)
	defer cancel()
	page, release, err := v.openPage(ctx)
	if err != nil {
		return false
	}
	defer release()
	v.applyCookies(page, targetURL)
	if err := page.Timeout(navigateTimeout).Navigate(targetURL); err != nil {
		return false
	}
	_ = page.Timeout(settleTimeout).WaitStable(300 * time.Millisecond)
	res, err := page.Timeout(evalTimeout).Eval(`(text) => document.body && document.body.innerText.indexOf(text) !== -1`, expectedText)
	if err != nil || res == nil {
		return false
	}
	return res.Value.Bool()
}

// ConfirmGET navigates to targetURL (a plain GET, exactly what a
// victim clicking a crafted link would do) and reports whether token's
// own execution flag ended up set -- real proof the injected script
// actually ran in a real browser parsing this exact response, not
// merely that its text survived unescaped -- plus a PNG screenshot of
// that same confirmed page (nil when not confirmed, or when capture
// itself failed). token must be the SAME token embedded in the payload
// via ExecutionScript(token)/ExecutionScriptJS(token) that produced
// targetURL -- checking that exact, per-attempt token (rather than any
// shared/global flag name) is what stops a stale flag left behind by a
// DIFFERENT, earlier verification attempt (e.g. against a re-scanned
// guestbook page still carrying an old confirmed payload's own
// flag-setting script) from ever being mistaken for proof that THIS
// call's own candidate executed. A nil receiver (no verifier available
// for this scan) is a deliberate, silent "not confirmed" so every call
// site can call this unconditionally, matching demobrowser.Demo.Show's
// identical nil-safety convention.
func (v *Verifier) ConfirmGET(ctx context.Context, targetURL, token string) (bool, []byte) {
	if v == nil || targetURL == "" {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, perCallBudget)
	defer cancel()
	page, release, err := v.openPage(ctx)
	if err != nil {
		return false, nil
	}
	defer release()
	v.applyCookies(page, targetURL)
	if err := page.Timeout(navigateTimeout).Navigate(targetURL); err != nil {
		return false, nil
	}
	_ = page.Timeout(settleTimeout).WaitStable(300 * time.Millisecond)
	if !checkFlag(page, token) {
		// A click-required sink (an onclick/similar event-handler
		// attribute the probe was substituted into) never auto-fires --
		// see clickInjectedProbeIfPresent's own doc comment. Harmless,
		// silent no-op when there's nothing click-shaped to find.
		clickInjectedProbeIfPresent(page, executionFlagName(token))
		if !checkFlag(page, token) {
			return false, nil
		}
	}
	return true, captureScreenshot(page)
}

// ConfirmAnchorClick is ConfirmGET's sibling for a sink that can ONLY
// ever fire on a real click and never auto-executes on load: a
// javascript:/vbscript: URI sitting in an <a href> (storedxss's own
// unrestricted-link-scheme technique, TestDangerousSchemeLink). It
// navigates to targetURL (the stored page already carrying the injected
// anchor), then simulates a real victim click on that exact anchor via
// ClickInjectedProbesIfPresent -- which matches only the element whose
// own attribute value contains THIS attempt's execution flag name (the
// anchor whose href is "javascript:" + ExecutionScriptJS(token), i.e.
// window.<flag>=true), never a pre-existing site element, and still
// applies the dangerousActionWords guard so a pre-existing dangerous
// control the href might have landed in is left un-clicked. It then
// checks this exact per-attempt flag (checkFlag, same stale-flag-proof
// token discipline ConfirmGET documents) and, on a hit, returns a PNG
// screenshot of the executed page.
//
// token must be the SAME marker whose ExecutionScriptJS(token) output
// was embedded in the href that produced targetURL -- the one, uniform
// contract every exec-flag Confirm* method shares. Unlike ConfirmGET,
// this never bothers with a pre-click flag check: a javascript: href
// provably cannot have fired before a click, so the click is always the
// first and only thing worth attempting. Nil receiver is a deliberate,
// silent "not confirmed", matching every other Confirm* method here.
func (v *Verifier) ConfirmAnchorClick(ctx context.Context, targetURL, token string) (bool, []byte) {
	if v == nil || targetURL == "" {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, perCallBudget)
	defer cancel()
	page, release, err := v.openPage(ctx)
	if err != nil {
		return false, nil
	}
	defer release()
	v.applyCookies(page, targetURL)
	if err := page.Timeout(navigateTimeout).Navigate(targetURL); err != nil {
		return false, nil
	}
	_ = page.Timeout(settleTimeout).WaitStable(300 * time.Millisecond)
	ClickInjectedProbesIfPresent(page, []string{executionFlagName(token)})
	if !checkFlag(page, token) {
		return false, nil
	}
	return true, captureScreenshot(page)
}

// ConfirmAlertDialog navigates to targetURL and reports whether a real
// native JS dialog (alert/confirm/prompt) fired whose message contains
// token -- proof of actual code execution for a technique that calls a
// real global function (alert, confirm, ...) as its side effect rather
// than setting a window flag property. Needed when the execution
// context blocks ordinary assignment to a global identifier but still
// lets a bare CALL to a known global function through -- found live
// (2026-09-25) testing PortSwigger Web Security Academy's AngularJS
// "sandbox escape without strings" lab: `alert(1)` fires for real even
// after the sandbox's "constructor" check has been bypassed via a
// corrupted String.prototype.charAt, but a plain `window.x=true` (or
// even a bare, unqualified `x=true`) assignment does not -- Angular's
// expression evaluator resolves an unrecognized identifier used in a
// FUNCTION-CALL position against the real global scope, but resolves
// the SAME identifier used as an ASSIGNMENT TARGET only against the
// scope object passed to the parsed expression, never falling through
// to a real global there. checkFlag-based ConfirmGET/ConfirmFormSubmit
// can never observe this class of execution proof, since nothing ever
// becomes a window property to read back.
//
// The dialog is always dismissed (never left blocking the page).
// Navigation itself runs in a separate goroutine since a page that
// synchronously opens a dialog during its own initial script execution
// stalls Navigate's load-completion wait until that dialog is
// dismissed -- this function's own dialog listener is what actually
// dismisses it, so Navigate must not be blocking that same goroutine
// while waiting.
func (v *Verifier) ConfirmAlertDialog(ctx context.Context, targetURL, token string) bool {
	if v == nil || targetURL == "" || token == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, perCallBudget)
	defer cancel()
	page, release, err := v.openPage(ctx)
	if err != nil {
		return false
	}
	defer release()
	v.applyCookies(page, targetURL)

	var messageHasToken bool
	wait := page.EachEvent(func(e *proto.PageJavascriptDialogOpening) (stop bool) {
		messageHasToken = strings.Contains(e.Message, token)
		_ = proto.PageHandleJavaScriptDialog{Accept: true}.Call(page)
		return true
	})

	go func() {
		_ = page.Timeout(navigateTimeout).Navigate(targetURL)
	}()

	done := make(chan struct{})
	go func() { wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	case <-time.After(navigateTimeout):
	}
	return messageHasToken
}

// ConfirmGlobalPrototypeMutation navigates to targetURL and reports
// whether Array.prototype[flagName] === true afterward -- proof of real
// code execution in an environment where NEITHER checkFlag's
// window[flag]=true NOR ConfirmAlertDialog's alert(...) can ever be
// reached at all. Found live (2026-09-25) reading AngularJS 1.4.4's own
// (minified) source for its CSP/ng-csp INTERPRETED expression
// evaluator, used specifically when a strict CSP blocks Function-
// constructor-based code generation: every BARE identifier (alert,
// window, eval, ...) resolves ONLY against the expression's own local
// scope object in this mode -- it NEVER falls through to the real
// global object the way the DEFAULT (non-CSP, Function-constructor-
// compiled) evaluator's generated code naturally does. This makes
// alert/window/eval permanently unreachable here regardless of any
// sandbox bypass (a corrupted String.prototype.charAt, say) -- the
// bypass only defeats the SECURITY CHECK, it can't invent a code path
// to the global object that was never wired up in the first place.
//
// A plain property ASSIGNMENT on a built-in prototype -- reached via
// [].constructor.prototype (Array.prototype), a genuine, always-
// reachable real object -- sidesteps this entirely: Angular's own
// ensureSafeObject only rejects an object that IS its own .constructor
// (i.e. reaching Function itself), IS window, looks like a DOM node, or
// IS the literal Object global -- Array.prototype trips none of those,
// so setting an arbitrary property on it is real, observable, global
// JavaScript state mutation that needs no window/alert/eval reference
// anywhere in the payload.
func (v *Verifier) ConfirmGlobalPrototypeMutation(ctx context.Context, targetURL, flagName string) bool {
	if v == nil || targetURL == "" || flagName == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, perCallBudget)
	defer cancel()
	page, release, err := v.openPage(ctx)
	if err != nil {
		return false
	}
	defer release()
	v.applyCookies(page, targetURL)
	if err := page.Timeout(navigateTimeout).Navigate(targetURL); err != nil {
		return false
	}
	_ = page.Timeout(settleTimeout).WaitStable(300 * time.Millisecond)
	res, err := page.Timeout(evalTimeout).Eval(`(name) => Array.prototype[name] === true`, flagName)
	if err != nil || res == nil {
		return false
	}
	return res.Value.Bool()
}

// ConfirmObjectPrototypePollution navigates to targetURL (which carries a
// prototype-pollution SOURCE payload in its query/fragment, e.g.
// `?__proto__[key]=value`) and checks, in the real loaded page, whether a
// freshly-created empty object `({})` has acquired that exact key with
// that exact value. If it has, the page's OWN client-side JavaScript
// unsafely merged attacker-controlled URL input into Object.prototype --
// a confirmed client-side prototype-pollution source, independent of any
// specific gadget. FP-safe: key and value are unique per call and the
// check reads a brand-new object's inherited property via real JS
// execution, so only a genuine Object.prototype mutation satisfies it (an
// ordinary app can never make `({})[randomKey]` equal a random value).
func (v *Verifier) ConfirmObjectPrototypePollution(ctx context.Context, targetURL, key, value string) bool {
	if v == nil || targetURL == "" || key == "" || value == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, perCallBudget)
	defer cancel()
	page, release, err := v.openPage(ctx)
	if err != nil {
		return false
	}
	defer release()
	v.applyCookies(page, targetURL)
	if err := page.Timeout(navigateTimeout).Navigate(targetURL); err != nil {
		return false
	}
	_ = page.Timeout(settleTimeout).WaitStable(300 * time.Millisecond)
	res, err := page.Timeout(evalTimeout).Eval(`(k, val) => { try { return ({})[k] === val; } catch (e) { return false; } }`, key, value)
	if err != nil || res == nil {
		return false
	}
	return res.Value.Bool()
}

// ConfirmFormSubmit performs an actual GET or POST submission of
// fields to actionURL exactly the way a victim's browser would if
// lured into a crafted page -- a real, auto-submitting cross-origin
// form is the standard real-world delivery mechanism for a POST-based
// reflected/stored XSS finding, and the same technique this project's
// own webenum.GenerateCSRFPoC already produces as a client-facing
// deliverable. go-rod's Page.Navigate has no direct "POST with a body"
// primitive, so this builds a tiny, self-submitting HTML document (a
// base64 data: URL, sidestepping any percent-encoding edge cases) with
// one <form> matching method/actionURL/fields and a script that calls
// .submit() the instant it loads, then checks token's own execution
// flag on whatever page the browser ends up on after that submission
// completes -- the real target's own response, since the browser
// actually follows the form's real action/method against the real
// server, cross-origin, exactly like a real attack page would.
func (v *Verifier) ConfirmFormSubmit(ctx context.Context, actionURL, method string, fields map[string]string, token string) (bool, []byte) {
	if v == nil || actionURL == "" {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, perCallBudget)
	defer cancel()
	page, release, err := v.openPage(ctx)
	if err != nil {
		return false, nil
	}
	defer release()
	v.applyCookies(page, actionURL)

	harness := buildAutoSubmitForm(actionURL, method, fields)
	dataURL := "data:text/html;base64," + base64.StdEncoding.EncodeToString([]byte(harness))

	// Registered BEFORE Navigate so no lifecycle event from either
	// navigation is missed -- see waitForRealSubmission's own doc
	// comment for why a plain WaitStable call right after Navigate
	// isn't enough (found live, 2026-09-22: every POST-based
	// reflected-XSS screenshot came back blank white).
	tp := page.Timeout(navigateTimeout)
	waitReal := waitForRealSubmission(tp, proto.PageLifecycleEventNameNetworkAlmostIdle)
	if err := tp.Navigate(dataURL); err != nil {
		return false, nil
	}
	waitReal()

	waitPagePainted(page)
	if !checkFlag(page, token) {
		// Same click-required-sink handling as ConfirmGET -- see
		// clickInjectedProbeIfPresent's own doc comment.
		clickInjectedProbeIfPresent(page, executionFlagName(token))
		if !checkFlag(page, token) {
			return false, nil
		}
	}
	return true, captureScreenshot(page)
}

// ConfirmTextRenderedFormSubmit is ConfirmTextRendered's real-form-
// submission sibling, mirroring ConfirmFormSubmit's own auto-submitting-
// form delivery mechanism (see its doc comment for why a real
// cross-origin form submission, not a plain GET, is needed for a
// POST-only injection point) but checking for LITERAL RENDERED TEXT
// (document.body.innerText) rather than a token's own execution flag --
// built for detecting client-side template injection (AngularJS CSTI)
// delivered through an HTML FORM field rather than a query parameter
// already present in the page's own URL: reflectedxss.testAngularCSTI's
// own query-parameter-only path can only ever test parameters the
// crawled URL already carries, missing every CSTI reachable purely
// through a form field (a search box submitting via its own <form>, not
// a bookmarked/linked query string) -- exactly the shape PortSwigger Web
// Security Academy's "DOM XSS in AngularJS expression..." lab family
// uses (a GET-method search form whose own action carries no query
// string at all until submitted).
func (v *Verifier) ConfirmTextRenderedFormSubmit(ctx context.Context, actionURL, method string, fields map[string]string, expectedText string) bool {
	if v == nil || actionURL == "" || expectedText == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, perCallBudget)
	defer cancel()
	page, release, err := v.openPage(ctx)
	if err != nil {
		return false
	}
	defer release()
	v.applyCookies(page, actionURL)

	harness := buildAutoSubmitForm(actionURL, method, fields)
	dataURL := "data:text/html;base64," + base64.StdEncoding.EncodeToString([]byte(harness))

	tp := page.Timeout(navigateTimeout)
	waitReal := waitForRealSubmission(tp, proto.PageLifecycleEventNameNetworkAlmostIdle)
	if err := tp.Navigate(dataURL); err != nil {
		return false
	}
	waitReal()
	_ = page.Timeout(settleTimeout).WaitStable(300 * time.Millisecond)

	res, err := page.Timeout(evalTimeout).Eval(`(text) => document.body && document.body.innerText.indexOf(text) !== -1`, expectedText)
	if err != nil || res == nil {
		return false
	}
	return res.Value.Bool()
}

// ConfirmGlobalPrototypeMutationFormSubmit is ConfirmGlobalPrototypeMutation's
// form-submission sibling, exactly as ConfirmTextRenderedFormSubmit is to
// ConfirmTextRendered -- the CSP-safe AngularJS sandbox-escape gadget
// re-verification path, for a CSTI candidate reached through a form
// field rather than a query parameter already present in the page's own
// URL.
func (v *Verifier) ConfirmGlobalPrototypeMutationFormSubmit(ctx context.Context, actionURL, method string, fields map[string]string, flagName string) bool {
	if v == nil || actionURL == "" || flagName == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, perCallBudget)
	defer cancel()
	page, release, err := v.openPage(ctx)
	if err != nil {
		return false
	}
	defer release()
	v.applyCookies(page, actionURL)

	harness := buildAutoSubmitForm(actionURL, method, fields)
	dataURL := "data:text/html;base64," + base64.StdEncoding.EncodeToString([]byte(harness))

	tp := page.Timeout(navigateTimeout)
	waitReal := waitForRealSubmission(tp, proto.PageLifecycleEventNameNetworkAlmostIdle)
	if err := tp.Navigate(dataURL); err != nil {
		return false
	}
	waitReal()
	_ = page.Timeout(settleTimeout).WaitStable(300 * time.Millisecond)

	res, err := page.Timeout(evalTimeout).Eval(`(name) => Array.prototype[name] === true`, flagName)
	if err != nil || res == nil {
		return false
	}
	return res.Value.Bool()
}

// Screenshot navigates to targetURL and best-effort PNG-captures it,
// with the SAME visible red banner captureScreenshot injects -- for a
// candidate whose own proof is purely STRUCTURAL (a real, unescaped
// dangerous-scheme <a href="javascript:...">, an injected <base> tag --
// see deriveExecPayload's own doc comment for why these have no
// execution-verification mechanism at all: a javascript: href only
// fires on a real user CLICK, never automatically on page load, so
// there is nothing this package's window-flag-based Confirm* methods
// could ever observe here). This project's own screenshot policy is
// unconditional -- every Exploited:true finding gets one, with no
// "but this technique can't be execution-verified" exception -- so a
// plain screenshot (no flag check, since there is no flag to check for
// this candidate shape) is still captured as visible proof of the
// structural bug. nil on any failure (nil receiver, empty URL, capture
// failure): purely additive evidence, same as every other Confirm*
// method's own failure handling.
func (v *Verifier) Screenshot(ctx context.Context, targetURL string) []byte {
	if v == nil || targetURL == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, perCallBudget)
	defer cancel()
	page, release, err := v.openPage(ctx)
	if err != nil {
		return nil
	}
	defer release()
	v.applyCookies(page, targetURL)
	if err := page.Timeout(navigateTimeout).Navigate(targetURL); err != nil {
		return nil
	}
	_ = page.Timeout(settleTimeout).WaitStable(300 * time.Millisecond)
	return captureScreenshot(page)
}

// VisitForSideEffect navigates to targetURL and gives the page a moment
// to settle, WITHOUT checking any execution flag or rendered content --
// built for a technique whose real proof arrives entirely OUT of this
// package, via an independent out-of-band channel (a real network
// callback an oob.Confirmer elsewhere observes -- see reflectedxss's
// own testDanglingMarkup), not anything a page.Eval here could ever
// see. A dangling-markup payload's entire mechanism depends on a REAL
// browser's HTML parser treating an unterminated attribute as
// capturing everything up to the next quote and then issuing the
// resulting subresource fetch -- a plain net/http GET never parses
// HTML into a DOM at all, so this method exists purely to make that
// real browser-side fetch actually happen.
//
// Returns false only when navigation itself could not even be
// attempted (no verifier, no page could be opened) -- a slow or
// failing subresource fetch the navigated page triggers is exactly
// what a caller is trying to give time to happen, never treated as
// this call's own failure; a caller's OWN out-of-band check is what
// actually decides success or failure here.
func (v *Verifier) VisitForSideEffect(ctx context.Context, targetURL string) bool {
	if v == nil || targetURL == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, perCallBudget)
	defer cancel()
	page, release, err := v.openPage(ctx)
	if err != nil {
		return false
	}
	defer release()
	v.applyCookies(page, targetURL)
	if err := page.Timeout(navigateTimeout).Navigate(targetURL); err != nil {
		return false
	}
	_ = page.Timeout(settleTimeout).WaitStable(300 * time.Millisecond)
	return true
}

// waitPagePainted gives the real target page's compositor time to
// actually paint after navigation settles -- distinct from
// waitForRealSubmission (which only proves the right navigation has
// STARTED) and checkFlag (which only proves the injected script RAN):
// a script executing and setting its own execution flag can happen before the
// browser has painted the resulting DOM, especially on a real,
// asset-heavy remote page over real network latency. Found live
// (2026-09-22), replaying against a real deployed target: even after
// fixing waitForRealSubmission to correctly catch the second
// navigation's own lifecycle event, screenshots still came back blank
// intermittently. Retries WaitStable instead of swallowing its error
// (the original single, best-effort call): a navigation still
// settling can transiently invalidate the very JS execution context
// WaitStable's readyState check runs in, which is exactly the
// retry-worthy case, not a real failure.
func waitPagePainted(page *rod.Page) {
	deadline := time.Now().Add(settleTimeout)
	for {
		if err := page.Timeout(500 * time.Millisecond).WaitStable(200 * time.Millisecond); err == nil {
			return
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// waitForRealSubmission returns a wait function that blocks until the
// browser has navigated AWAY from the harness's own data: URL and
// reached lifecycle stage name on the real target page. The harness's
// inline <script> calls .submit() synchronously while the harness
// document is still being parsed -- well before the harness's own
// "load" event -- so by the time a generic stability wait even
// starts, the SECOND, real navigation (to actionURL) may already be
// mid-flight; a screenshot taken then captures a not-yet-painted
// blank page rather than the real target's rendered response. Must be
// registered on p BEFORE Navigate is called (p should already be
// Page.Timeout-bounded), so no lifecycle event from either navigation
// -- the harness's own, or the real target's -- is missed regardless
// of which order they actually arrive in.
//
// Distinguishes the two navigations by each event's own LoaderID (a
// fresh one is assigned per navigation) rather than by separately
// querying the page's "current URL" at callback time: found live
// (2026-09-22) that a URL query races against the CDP event stream --
// by the time it runs, the browser can already be further along than
// the event it was meant to describe, so it can mistake the harness's
// OWN lifecycle event for proof the real navigation has settled and
// resolve too early, capturing a still-blank page. LoaderID has no
// such race: it's part of the event itself, not a live query.
func waitForRealSubmission(p *rod.Page, name proto.PageLifecycleEventName) func() {
	_ = proto.PageSetLifecycleEventsEnabled{Enabled: true}.Call(p)
	var harnessLoader proto.NetworkLoaderID
	var gotHarnessLoader bool
	wait := p.EachEvent(func(e *proto.PageLifecycleEvent) bool {
		if !gotHarnessLoader {
			// The very first lifecycle event seen (registered before
			// Navigate is even called) can only belong to the harness's
			// own (data:) navigation -- remember its LoaderID so any
			// later event carrying a DIFFERENT LoaderID is recognizable
			// as the real, form-submitted navigation.
			harnessLoader = e.LoaderID
			gotHarnessLoader = true
		}
		return e.Name == name && e.LoaderID != harnessLoader
	})
	return func() {
		wait()
		_ = proto.PageSetLifecycleEventsEnabled{Enabled: false}.Call(p)
	}
}

// buildAutoSubmitForm renders a minimal HTML document that submits
// fields to actionURL via method the instant it loads. Every field
// name/value is HTML-attribute-escaped purely so the HARNESS document
// itself parses correctly (a payload value containing '"' or '<' must
// not be allowed to break out of the harness's own value="..."
// attribute before the browser ever gets to submit it) -- the browser's
// own form-submission mechanism always sends the real, decoded string
// as the request body regardless of how it was written in the source
// HTML, so the target still receives the exact, unescaped payload.
func buildAutoSubmitForm(actionURL, method string, fields map[string]string) string {
	var b strings.Builder
	b.WriteString(`<!doctype html><form id="f" method="`)
	b.WriteString(gohtml.EscapeString(strings.ToLower(method)))
	b.WriteString(`" action="`)
	b.WriteString(gohtml.EscapeString(actionURL))
	b.WriteString(`">`)
	for name, value := range fields {
		b.WriteString(`<input type="hidden" name="`)
		b.WriteString(gohtml.EscapeString(name))
		b.WriteString(`" value="`)
		b.WriteString(gohtml.EscapeString(value))
		b.WriteString(`">`)
	}
	b.WriteString(`</form><script>document.getElementById("f").submit()</script>`)
	return b.String()
}
