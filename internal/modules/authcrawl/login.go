// Package authcrawl detects login pages on a host, makes a best-effort
// attempt to log in with a single provided username/password, and
// crawls what's reachable -- before and after login -- using a real
// (headless) browser rather than raw HTTP requests. A plain HTTP client
// can't see JS-rendered forms/links and can't be watched or trusted the
// way an actual page load can; driving a real browser (the same
// go-rod/Chromium engine this project's nuclei -headless mode already
// uses) opens every page the way a person would, so what gets checked
// is what's actually there.
//
// Every host's work happens in the SAME shared browser process (many
// tabs, never many processes) with a bounded number of concurrent tabs
// and a hard timeout on every navigation/element operation, so a single
// slow or hung page can never stall the whole scan or exhaust the
// machine it's running on.
//
// This is deliberately best-effort: login forms vary enormously across
// real sites, so both "found a login page" and "logged in successfully"
// are heuristics, not guarantees. A failed attempt is reported plainly
// and the scan continues rather than treating it as an error.
package authcrawl

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/input"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"

	"bbtool/internal/browserlaunch"
	"bbtool/internal/captcha"
	"bbtool/internal/httpproxy"
)

// pageTimeout bounds every individual browser operation (navigation,
// element lookup, typing) so one unresponsive page fails that one step
// and moves on, instead of hanging the scan.
const pageTimeout = 20 * time.Second

// pageSettleTimeout bounds ONLY the post-navigation WaitStable call in
// navigate() below -- deliberately much shorter than pageTimeout.
// WaitStable succeeds early (typically well under a second) on a
// normal page, but a real, extremely common class of page -- one with
// a rotating image carousel, a ticking clock, lazy-load/analytics
// polling, or any other setInterval-driven DOM mutation -- never goes
// 300ms without a change at all, so WaitStable(pageTimeout) was
// guaranteed to burn the FULL 20 seconds on every single visit to such
// a page, on top of navigation time. Found live: produccionvegetalunrc.
// org's real content pages (prettyPhoto gallery, setInterval-driven)
// were taking ~69s each -- almost exactly the sum of every sequential
// per-page Timeout ceiling (20s navigate + 20s wait-stable + 10s+10s+
// 10s DOM reads), meaning every one of them was maxing out rather than
// returning quickly. This alone cuts ~16s off every such page for a
// grace period that was never buying anything real (the page was never
// going to actually stabilize within pageTimeout either).
const pageSettleTimeout = 4 * time.Second

// loginOutcomeTimeout bounds how long waitForLoginOutcome polls for the
// password field to disappear after submitting. Deliberately shorter
// than pageTimeout: a genuinely wrong password resolves the password
// field's continued presence instantly (nothing async needs to
// happen), so a wrong-credentials host shouldn't have to wait the full
// operation budget to be reported as failed. 8s comfortably covers a
// real, confirmed case (a Next.js app chaining a login API call,
// broadcasting auth, and several data fetches before navigating away,
// observed taking ~2.2s end to end) with margin for a slower network.
const loginOutcomeTimeout = 8 * time.Second

// LoginResult describes the outcome of one login attempt against a host.
type LoginResult struct {
	Attempted bool   // a login page was found and an attempt was made
	Success   bool   // only meaningful if Attempted
	LoginURL  string // the page the login form was found on
	Reason    string // human-readable outcome, for logging

	// RawRequest is the actual login submission captured off the
	// page's own network traffic (the first non-GET/OPTIONS request
	// that fired after clicking submit) -- present whenever the
	// login's own client-side handler made a real network request
	// bbtool could observe (a plain server-rendered form.submit()
	// navigation has no such request to capture; a JS/fetch-driven SPA
	// login almost always does). "" when nothing was captured, same
	// honest-absence convention every other module's RawRequest uses.
	RawRequest string

	// CapturedRequest is the same login submission as RawRequest, but
	// structured (method/URL/Content-Type/body) rather than a raw
	// HTTP/1.1 string -- feeds the SAME apischema.FromRequest conversion
	// Crawl's own CapturedRequests do, letting the scan's injection-
	// testing battery (blindsqli/reflectedxss/ssrf/ssti's
	// TestAPIEndpoint) reach the real login endpoint itself (NoSQLi/SQLi
	// login-bypass's single highest-value target) with the real email/
	// password this login actually sent as every other field's
	// baseline. Zero value (empty Method) when nothing was captured,
	// same as RawRequest=="".
	CapturedRequest CapturedRequest

	// Cookies carries the session forward for callers that still want a
	// plain net/http client after a browser-driven login -- the
	// file-upload tester submits multipart forms directly rather than
	// driving a browser file dialog.
	Cookies []*http.Cookie

	// LocalStorage is the page's localStorage contents right after a
	// successful login, keyed by entry name -- many SPA apps put an
	// auth/JWT token here instead of (or as well as) a cookie, which a
	// plain cookie jar would never see.
	LocalStorage map[string]string

	// PreLoginCookies is whatever cookies were present right before
	// credentials were submitted (set whenever a login page was found,
	// regardless of whether the attempt succeeded) -- callers checking
	// for session fixation compare these against Cookies to see whether
	// the pre-authentication session identifier survived login unchanged.
	PreLoginCookies []*http.Cookie

	// PostLoginURL is the page this tab actually ended up on right
	// after a successful login submission (post-redirect) -- "" whenever
	// Success is false. This is NOT necessarily the same as LoginURL
	// (which is where the login FORM was found, e.g. "/login.php"): a
	// plain server-rendered login commonly 302-redirects somewhere else
	// entirely (e.g. "/users.php" or "/dashboard") once credentials are
	// accepted, and that redirect target is exactly what a real user
	// would land on and start clicking around from. Crawl() opens its
	// own brand-new tab rather than reusing this one (see Crawl's own
	// doc comment on why cookies alone have to carry the session across
	// that boundary), so without this field the crawl that follows has
	// no way to know where login actually landed and always starts over
	// from the bare host root instead -- confirmed live (2026-09-23) as
	// the reason a real app was never reached at all: the root of that
	// particular host is an unrelated static placeholder page with no
	// links, so the crawl stopped after 1 page while the real
	// application sat one redirect away, entirely unlinked from "/".
	PostLoginURL string

	// DiscoveredLinks are every same-host link (real <a href>, or a
	// JS-driven "opener" onclick/javascript: href, exactly what Crawl's
	// own BFS follows) found on the login page itself, resolved to
	// absolute URLs -- set whenever a login page was found, regardless
	// of whether the attempt succeeded. Login() is the ONLY point in a
	// whole scan where this page's real, unauthenticated content is
	// ever loaded in a browser: the general public Crawl() pass may
	// never reach it on its own (found live, 2026-09-22: a login page
	// linked only from the homepage's nav still never got crawled), and
	// an authenticated Crawl() pass sees a DIFFERENT page here (the
	// login form is typically gone/redirected once logged in). Without
	// this, any link that exists ONLY on the login page (a "Signup"/
	// "Register" link was the real case that surfaced this) is never
	// discovered anywhere in the scan.
	DiscoveredLinks []string
}

// Browser wraps one shared headless Chromium instance for a scan's
// authenticated-crawl phase. Launch it once per scan and Close it when
// done; every host's Login/Crawl call reuses this same browser process,
// each in its own tab, bounded to a small number running at once.
type Browser struct {
	rod *rod.Browser
	sem chan struct{}

	// allowedHost, if set, is consulted before Crawl() lets a first-page
	// redirect (see Crawl's own doc comment) establish a NEW host as
	// that call's effectiveHost. nil (the default -- every pre-existing
	// caller/test) means unrestricted: trust any first-page redirect
	// target, the original behavior. Set via SetAllowedHost.
	allowedHost func(string) bool
}

// SetAllowedHost restricts which host a Crawl() call's first-page
// redirect is allowed to establish as that call's effectiveHost,
// deferring to the scan's own configured scope.Matcher.Allowed instead
// of guessing at it from the URL shape alone. Without this, Crawl()
// trusts ANY host its first page happens to land on after a redirect
// -- fine for the common, intended case (a plain apex<->www
// canonicalization) but found live (2026-09-29, server.vulnapp.id) to
// also accept a "discovered directory" seed's first page redirecting
// to www.irongeek.com, an entirely unrelated external site with zero
// relation to the scan's actual target, which then received the FULL
// per-page testing battery (domxss/JS-form-extraction/upload-test) as
// if it were in scope. scan.go calls this once, right after Launch,
// with matcher.Allowed itself -- the same authority every other
// scope check in the scan already defers to (see jsendpoints'
// identical matcher.Allowed(u.Hostname()) check for the established
// pattern), so a normal scan's legitimate apex/www leniency and a
// SingleHostOnly scan's stricter "no subdomain variant either" policy
// both carry over here automatically, with no separate heuristic to
// keep in sync.
func (b *Browser) SetAllowedHost(f func(string) bool) { b.allowedHost = f }

// stealthUserAgent replaces go-rod/Chromium's own default UA (which
// carries a "HeadlessChrome" token bot-detection commonly checks for)
// with a plain, current desktop Chrome UA -- shared with xssverify's
// identical launcher flag, since both packages hit the same real-world
// bot-detection problem.
const stealthUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// visible controls whether Launch starts Chromium headless (default) or
// with a real, watchable window -- set once at process startup via
// Configure, the same pattern dorking/wpscan use for their own opt-in
// env vars. This is a machine/runtime setting (whoever runs the server
// process can watch), not a per-scan scope choice, so it isn't exposed
// as a New Scan option.
var visible bool

// Configure sets whether future Browser.Launch calls run Chromium with
// a visible window instead of headless. Call once at startup, before
// any scan runs.
func Configure(v bool) { visible = v }

// Visible reports the current setting (used for startup logging).
func Visible() bool { return visible }

// Launch starts one Chromium instance -- reusing whatever go-rod has
// already cached locally (nuclei's -headless mode downloads the same
// browser to the same cache, so this typically needs no separate
// download) -- bounded to maxTabs concurrent tabs. Headless unless
// Configure(true) was called (see BBTOOL_VISIBLE_BROWSER in cmd/server)
// OR forceVisible is true (a per-scan opt-in, scope.EnableVisibleBrowserDemo
// -- see cmd/server's own doc comment on why the process-wide Configure
// setting alone isn't enough for that).
func Launch(ctx context.Context, maxTabs int, forceVisible bool) (*Browser, error) {
	if maxTabs < 1 {
		maxTabs = 1
	}
	showWindow := visible || forceVisible
	// Leakless(false): go-rod's "leakless" helper process (which force-
	// kills the browser if the Go process dies unexpectedly) is
	// misidentified as a virus/PUA by some antivirus configurations
	// (observed with Windows Defender). We already close the browser
	// deterministically via Browser.Close() and propagate ctx
	// cancellation, so the extra babysitter isn't needed for normal
	// operation.
	// Headless mode selection: the NEW headless (--headless=new) runs a
	// near-complete Chrome instead of the old stripped-down headless
	// shell, exposing far fewer of the fingerprint signals Cloudflare
	// Turnstile and similar bot-detection read (real WebGL, a full
	// window.chrome, proper navigator surfaces) -- the practical
	// difference between a managed Turnstile challenge auto-verifying and
	// refusing an automated login outright (confirmed live: arken.legal's
	// login sits behind Turnstile and old headless never got past it).
	l := browserlaunch.New().Leakless(false)
	if showWindow {
		l = l.Headless(false)
	} else {
		l = l.HeadlessNew(true)
	}
	if bin, ok := launcher.LookPath(); ok {
		// Prefer an already-installed Chrome/Edge/Chromium over go-rod's
		// own auto-download: on a machine with no browser cached yet
		// under go-rod's own download dir, that download (a fresh
		// Chromium build fetched and unzipped entirely in memory) has
		// been observed to fatal-crash the WHOLE bbtool process with
		// "out of memory" (Windows' virtual-memory commit limit, not
		// necessarily low physical RAM) -- taking down every running
		// scan at once, not just this one launch. Using a real local
		// install sidesteps that download path entirely and is faster
		// besides. Falls through to the (unchanged) auto-download
		// behavior on a machine with no browser installed at all.
		l = l.Bin(bin)
	}
	if showWindow {
		// go-rod's defaults set "no-startup-window" unconditionally (to
		// suppress the blank init window in the normal headless case) --
		// Headless(false) alone doesn't remove it, so a "visible" browser
		// would otherwise still launch with no window shown at all. This
		// mirrors what go-rod's own NewAppMode preset does to get a real,
		// watchable window.
		l = l.Delete("no-startup-window")
	}
	// The authcrawl browser deliberately never routes through
	// httpproxy's configured proxy (BBTOOL_PROXY/Burp), unlike every
	// other HTTP client in bbtool. Found live: a full page load is
	// dozens of requests (doc + every CSS/JS/image/XHR), and each one
	// pays Burp's own interception/passive-scan overhead individually
	// (measured ~2-3s/request even with Burp healthy and idle) -- that
	// turns a near-instant page load into 30-90+ seconds, times every
	// page, times every host, which is what made a 14-host authcrawl
	// phase take many minutes and read as "stuck." Burp visibility into
	// this phase's traffic isn't needed for HtoH-E (sqlmap) or "Send to
	// Repeater" -- both use entirely separate mechanisms (sqlmap
	// optionally proxies itself; Repeater goes through Burp's own MCP
	// connection, burpMCPAddr) -- so turning this off costs nothing
	// there. ignore-certificate-errors is still set unconditionally: a
	// real target can itself have a self-signed/invalid cert regardless
	// of any proxy, same InsecureSkipVerify tradeoff every other bbtool
	// HTTP client already makes for recon/exploitation traffic.
	l = l.Set("ignore-certificate-errors")
	// A stock go-rod/Chromium headless launch is trivially fingerprinted
	// by any bot-detection/WAF that checks navigator.webdriver or the
	// UA's own "HeadlessChrome" token -- confirmed live as the actual
	// cause of a 0-page crawl against a real Wordfence-protected target
	// (divd.fund): the browser never got past the WAF's challenge at
	// all, and Crawl's own navigate() failure was previously silent (see
	// CrawlResult.NavigateFailures). navigator.webdriver is patched per-
	// page in openPage below, since launcher flags alone can't touch JS
	// globals.
	l = l.Set("user-agent", stealthUserAgent)
	if !showWindow {
		// Found live: a real-world target's page (analytics, ad/tracker
		// scripts, hero images, fonts) can push a single headless tab to
		// 200-300+MB -- none of which authcrawl's own job (finding
		// links/forms, submitting logins) needs, since it never inspects
		// rendered pixels. Skipped entirely when showWindow (the cosmetic
		// "Watch it happen" feature, or BBTOOL_VISIBLE_BROWSER) is on --
		// that tab exists specifically to be looked at, so disabling image
		// rendering there would defeat its whole purpose.
		l = l.Set("disable-gpu").
			Set("disable-extensions").
			Set("disable-background-networking").
			Set("disable-default-apps").
			Set("disable-sync").
			Set("metrics-recording-only").
			Set("mute-audio").
			Set("disable-background-timer-throttling").
			Set("disable-backgrounding-occluded-windows").
			Set("disable-renderer-backgrounding").
			Set("blink-settings", "imagesEnabled=false")
	}
	u, err := l.Launch()
	if err != nil {
		return nil, fmt.Errorf("authcrawl: launching browser: %w", err)
	}
	b := rod.New().ControlURL(u).Context(ctx)
	if err := b.Connect(); err != nil {
		return nil, fmt.Errorf("authcrawl: connecting to browser: %w", err)
	}
	return &Browser{rod: b, sem: make(chan struct{}, maxTabs)}, nil
}

// Close shuts down the shared browser process. Call once per scan.
func (b *Browser) Close() {
	_ = b.rod.Close()
}

// openPage blocks until a tab slot is free (bounding concurrent tabs),
// opens a new blank tab, and returns it with a release function that
// must always be called (closes the tab, frees the slot).
func (b *Browser) openPage(ctx context.Context) (*rod.Page, func(), error) {
	return b.openPageOpt(ctx, true, true)
}

// openPageManual opens a page for a HUMAN manual login: it keeps the
// anti-fingerprint stealth (so Turnstile still treats the browser as a
// real one and renders normally) but SKIPS the turnstile.render hook. That
// hook exists only to capture a widget's params for an automated solve;
// for a human solving the widget by hand it's pure risk -- overriding
// turnstile.render can stop the real widget from rendering at all, which
// showed up live as "the Cloudflare captcha never loaded" in the manual-
// login window.
func (b *Browser) openPageManual(ctx context.Context) (*rod.Page, func(), error) {
	return b.openPageOpt(ctx, false, false)
}

// openPageOpt opens a tab. stealth applies the anti-fingerprint JS patches
// (for automated crawling/solving); turnstileHook adds the render override.
// A HUMAN manual login wants NEITHER: the stealth patches (notably the
// spoofed WebGL vendor) create fingerprint INCONSISTENCIES that make a
// hardened Cloudflare Turnstile report "Verification failed" even though a
// real person is solving it. A genuine, unpatched browser is what passes,
// so openPageManual leaves the page completely vanilla.
func (b *Browser) openPageOpt(ctx context.Context, stealth, turnstileHook bool) (*rod.Page, func(), error) {
	select {
	case b.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, func() {}, ctx.Err()
	}
	page, err := b.rod.Context(ctx).Page(proto.TargetCreateTarget{})
	if err != nil {
		<-b.sem
		return nil, func() {}, err
	}
	autoDismissDialogs(page)
	autoDismissFileChoosers(page)
	if stealth {
		applyStealthOpt(page, turnstileHook)
	}
	return page, func() {
		_ = page.Close()
		<-b.sem
	}, nil
}

// applyStealth masks the signals a bot-detection engine or WAF
// (Cloudflare Turnstile in particular) reads to decide whether to serve a
// challenge instead of the real page -- applied to every document this
// page loads, BEFORE the page's own scripts run (EvalOnNewDocument).
// CDP-controlled Chrome leaks several of these by default: navigator.
// webdriver=true, no window.chrome object, an empty navigator.plugins
// list, and a "Google SwiftShader" WebGL renderer under --disable-gpu.
// Each is individually enough for a managed Turnstile challenge to refuse
// an automated login (confirmed live, arken.legal: old headless with only
// the webdriver patch never cleared Turnstile at all). Paired with the
// new-headless launch above, this is what gives the managed challenge a
// real chance to auto-verify.
//
// Best-effort and defensive: every patch is wrapped so a non-configurable
// property on some Chrome build can't throw and leave the page broken --
// a failure just leaves that one signal as before, never a reason to fail
// the crawl.
func applyStealth(page *rod.Page) {
	applyStealthOpt(page, true)
}

// applyStealthOpt applies the anti-fingerprint stealth, optionally with the
// turnstile.render hook. The hook is wanted for automated solving (it
// captures the widget's params) but must be OFF for a human manual login,
// where overriding turnstile.render can stop the real widget rendering.
func applyStealthOpt(page *rod.Page, turnstileHook bool) {
	_, _ = page.EvalOnNewDocument(stealthJS)
	if turnstileHook {
		_, _ = page.EvalOnNewDocument(turnstileHookJS)
	}
}

// turnstileHookJS is injected before any page script runs (EvalOnNewDocument)
// to intercept Cloudflare's own turnstile.render call and capture the two
// things a solving service can't recover from the DOM afterward: the
// challenge parameters (sitekey/action/cData/chlPageData) and -- crucially
// -- the site's own success callback. A Turnstile-gated form tracks its
// token through that callback (it's what enables the submit button / stores
// the token in framework state), NOT by reading the hidden input at submit
// time, so injecting a solved token means both setting the input AND
// invoking this captured callback exactly as a real solve would (see
// injectTurnstileTokenJS). The wrapper still calls the original render so the
// real widget (and its hidden response input) is created normally; it just
// never solves on its own in an automated browser, which is the whole reason
// a solver is needed. Entirely best-effort and self-contained: any failure
// leaves rendering untouched.
const turnstileHookJS = `(() => {
  try {
    window.__bbtoolTS = window.__bbtoolTS || { params: null, callback: null };
    const capture = (params) => {
      try {
        if (!params) return;
        window.__bbtoolTS.params = {
          sitekey: params.sitekey || '',
          action: params.action || '',
          cData: params.cData || '',
          chlPageData: params.chlPageData || ''
        };
        if (typeof params.callback === 'function') window.__bbtoolTS.callback = params.callback;
      } catch (e) {}
    };
    const wrap = (ts) => {
      try {
        if (ts && typeof ts.render === 'function' && !ts.__bbtoolWrapped) {
          const orig = ts.render.bind(ts);
          ts.render = function (container, params) { capture(params); try { return orig(container, params); } catch (e) { return undefined; } };
          ts.__bbtoolWrapped = true;
        }
      } catch (e) {}
      return ts;
    };
    let _ts = window.turnstile;
    if (_ts) wrap(_ts);
    Object.defineProperty(window, 'turnstile', {
      configurable: true,
      get() { return _ts; },
      set(v) { _ts = wrap(v); }
    });
  } catch (e) {}
})()`

// captchaSolver is the optional, process-wide CAPTCHA-solving provider.
// nil (the default) means no solver is configured, and solveTurnstileIfPresent
// falls back to its best-effort coordinate-click. Set once at startup (or
// per scan) via ConfigureCaptcha. Guarded by captchaMu because a scan may
// reconfigure it while crawls run concurrently.
var (
	captchaSolver captcha.Solver
	captchaMu     sync.RWMutex
)

// ConfigureCaptcha installs (or clears, with nil) the CAPTCHA-solving
// provider used to clear a Turnstile wall on a login form. Safe to call
// while scans run.
func ConfigureCaptcha(s captcha.Solver) {
	captchaMu.Lock()
	captchaSolver = s
	captchaMu.Unlock()
}

func currentCaptchaSolver() captcha.Solver {
	captchaMu.RLock()
	defer captchaMu.RUnlock()
	return captchaSolver
}

// stealthJS is the anti-fingerprint patch applyStealth injects. Kept as a
// self-invoking function so it runs once per new document with no globals
// leaked, each individual patch guarded by its own try/catch.
const stealthJS = `(() => {
  const def = (obj, prop, val) => { try { Object.defineProperty(obj, prop, {get: () => val, configurable: true}); } catch (e) {} };
  def(navigator, 'webdriver', undefined);
  try { if (!window.chrome) window.chrome = {}; if (!window.chrome.runtime) window.chrome.runtime = {}; } catch (e) {}
  def(navigator, 'languages', ['en-US', 'en']);
  try { def(navigator, 'plugins', [1, 2, 3, 4, 5]); def(navigator, 'mimeTypes', [1, 2, 3]); } catch (e) {}
  def(navigator, 'hardwareConcurrency', 8);
  def(navigator, 'deviceMemory', 8);
  try {
    const q = navigator.permissions && navigator.permissions.query;
    if (q) {
      navigator.permissions.query = (p) => (p && p.name === 'notifications'
        ? Promise.resolve({ state: (typeof Notification !== 'undefined' ? Notification.permission : 'default') })
        : q(p));
    }
  } catch (e) {}
  const spoofGL = (proto) => {
    try {
      if (!proto) return;
      const gp = proto.getParameter;
      proto.getParameter = function (p) {
        if (p === 37445) return 'Intel Inc.';
        if (p === 37446) return 'Intel Iris OpenGL Engine';
        return gp.apply(this, arguments);
      };
    } catch (e) {}
  };
  spoofGL(window.WebGLRenderingContext && WebGLRenderingContext.prototype);
  spoofGL(window.WebGL2RenderingContext && WebGL2RenderingContext.prototype);
})()`

// autoDismissDialogs makes page immediately dismiss any native JS dialog
// (alert/confirm/prompt/beforeunload) instead of leaving it open. Found
// live: one of the crawler's own automated clicks (menuToggleSelector in
// crawl.go, up to 200 per page) can trigger a confirm()/alert() the page's
// own JS put behind an otherwise-innocuous-looking toggle, and an open
// native dialog blocks further CDP calls to that tab -- including ones
// already wrapped in a short page.Timeout(...) -- because the response
// those calls wait on never arrives while the dialog is up. Runs as a
// background listener for the tab's whole lifetime; dismiss (not accept)
// so a stray confirm() never actually triggers the state-changing action
// it was guarding.
// autoDismissFileChoosers makes page immediately answer any native
// file-chooser dialog request with "no files selected" instead of
// leaving it open. This is a PRECAUTIONARY fix, not the confirmed cause
// of the 2026-09-28 TWiki-page hang investigated alongside it -- that
// one was root-caused and fixed separately (see uploadtest/jsupload.go's
// boundedContext). But by CDP's own documented design
// (Page.setInterceptFileChooserDialog/Page.fileChooserOpened), a native
// file-input click that reaches Chrome with interception NOT enabled
// has no automation client to hand control back to at all -- in a
// headless environment with no display server, that leaves the
// picker-request machinery with no real dialog to show and no client
// listening either, a state this project never wants to depend on
// behaving safely by chance on some other real target's upload widget.
// This project's own file-upload testing (uploadtest/jsupload.go's
// submitViaBrowser) already attaches a real payload file the SAFE way --
// el.SetFiles(), which calls DOM.setFileInputFiles directly on a
// specific element and never opens any native dialog machinery at all
// (confirmed directly against go-rod's own source) -- so this listener
// only ever matters for an UNRELATED, redundant click elsewhere (a
// decorative "Browse"/"Attach" control whose own onclick handler calls a
// file input's .click() a second time), and never interferes with that
// always-safe path.
//
// Enabling interception up front and auto-answering every occurrence
// with an empty file list (this listener runs for the tab's whole
// lifetime, the same pattern autoDismissDialogs already uses for JS
// alert/confirm/prompt dialogs) is cheap, harmless insurance against
// that class of hang, for any target, even without a confirmed live
// case pinned to it yet.
func autoDismissFileChoosers(page *rod.Page) {
	if err := (proto.PageSetInterceptFileChooserDialog{Enabled: true}).Call(page); err != nil {
		return // best-effort, same as autoDismissDialogs -- a failure here just means this page keeps the old hang risk, not a reason to fail page setup entirely
	}
	go page.EachEvent(func(e *proto.PageFileChooserOpened) {
		_ = proto.DOMSetFileInputFiles{Files: []string{}, BackendNodeID: e.BackendNodeID}.Call(page)
	})()
}

func autoDismissDialogs(page *rod.Page) {
	go page.EachEvent(func(e *proto.PageJavascriptDialogOpening) {
		_ = proto.PageHandleJavaScriptDialog{Accept: false}.Call(page)
	})()
}

// navigate loads target in page and gives any JS-rendered content a
// bounded moment to settle. Tolerant of pages that never fire a full
// "load" event (long-polling, streaming connections, etc.) -- a bounded
// stability window is enough without risking waiting forever.
func navigate(page *rod.Page, target string) error {
	if err := page.Timeout(pageTimeout).Navigate(target); err != nil {
		return err
	}
	_ = page.Timeout(pageSettleTimeout).WaitStable(300 * time.Millisecond)
	return nil
}

// currentURL returns the page's actual URL (post-redirect), falling
// back to fallback if that can't be determined.
func currentURL(page *rod.Page, fallback string) string {
	info, err := page.Timeout(5 * time.Second).Info()
	if err != nil || info == nil || info.URL == "" {
		return fallback
	}
	return info.URL
}

// loginPathCandidates is a curated, deliberately short list of common
// login paths, checked in addition to the host's homepage. Kept shorter
// than a plain-HTTP checker would use (see webenum's sensitive-path
// list for comparison) because each candidate here is a real browser
// page load, not a lightweight HTTP GET.
var loginPathCandidates = []string{
	"/wp-login.php", "/login", "/admin", "/signin", "/account/login", "/user/login", "/administrator",
}

// loginLinkWordPattern matches clickable-element text/aria-label that
// plausibly triggers a login flow ("Log in", "Sign in", "member
// login", "My Account", ...). Shared (as a Go regexp for testing and a
// JS regex literal for the live DOM search) the same way logout.go's
// logoutWordPattern is -- see that constant's own doc comment.
//
// "account" is included deliberately: found live (2026-09-25) that
// portswigger.net's own login trigger is a link reading exactly "MY
// ACCOUNT", not "Log in"/"Sign in" at all -- an extremely common
// pattern (plenty of e-commerce/SaaS sites use "My Account"/"Account"
// as the unauthenticated entry point into login). Word-bounded (\b) so
// it doesn't match "accountability" or similar. Paired with
// loginLinkExcludeWordPattern below, since "account" alone would just
// as happily match a destructive "Delete Account"/"Close Account"
// control.
const loginLinkWordPattern = `log[\s_-]?in|sign[\s_-]?in|\baccount\b`

var loginLinkWordRe = regexp.MustCompile(`(?i)` + loginLinkWordPattern)

func loginLinkJSRegexLiteral() string {
	return "/" + loginLinkWordPattern + "/i"
}

// loginLinkExcludeWordPattern keeps loginLinkWordPattern's "account"
// half from matching a destructive control like "Delete Account"/
// "Close Account"/"Deactivate Account" -- the same danger-word list
// dangerousActionWordRe (crawl.go) uses for the crawl's own dropdown-
// toggle guard, kept as its own copy here since this is the only other
// place that needs it as a JS literal.
const loginLinkExcludeWordPattern = `log\s?out|sign\s?out|delete|remove|destroy|deactivate|uninstall|cancel|unsubscribe|purge`

var loginLinkExcludeWordRe = regexp.MustCompile(`(?i)` + loginLinkExcludeWordPattern)

func loginLinkExcludeJSRegexLiteral() string {
	return "/" + loginLinkExcludeWordPattern + "/i"
}

// Login opens a tab and locates a login page, then types username/
// password into it and submits. When loginURL is non-empty, it
// navigates DIRECTLY there -- skipping the guessed search entirely --
// requested by the user after authcrawl failed to find the real login
// page at all on some subdomains whose login lives somewhere
// loginPathCandidates' short guessed list doesn't cover (a custom
// path, or an SPA route the crawler's plain path probing never
// renders); giving the exact page removes the guess. Otherwise falls
// back to the previous behavior: baseURL's homepage, then each
// curated candidate path.
//
// Returns Attempted=false only when no loginURL was given AND nothing
// in the guessed search had a password field. When loginURL WAS given
// but that exact page has no password field, this is reported as
// Attempted=true/Success=false with a specific reason instead -- the
// user pointed bbtool at an exact page, so silently falling back to
// "no login page found" would hide a real, actionable problem (a wrong
// URL, a page that needs JS interaction to reveal the form, etc.).
func (b *Browser) Login(ctx context.Context, baseURL, username, password, loginURL string) LoginResult {
	page, release, err := b.openPage(ctx)
	if err != nil {
		return LoginResult{}
	}
	defer release()

	target, found, reason := locateLoginPage(ctx, page, baseURL, loginURL)
	if !found {
		return LoginResult{Attempted: loginURL != "", LoginURL: loginURL, Reason: reason}
	}
	preLoginCookies := httpCookies(page)
	// Extracted now, before attemptLogin submits the form -- this is the
	// login page's real, unauthenticated content (see
	// LoginResult.DiscoveredLinks's own doc comment for why this is the
	// only chance a whole scan gets to see it).
	discoveredLinks := discoverLoginPageLinks(page, target)

	ok, reason, rawRequest, capturedReq := attemptLogin(page, target, username, password)
	result := LoginResult{Attempted: true, Success: ok, LoginURL: target, Reason: reason, PreLoginCookies: preLoginCookies, RawRequest: rawRequest, CapturedRequest: capturedReq, DiscoveredLinks: discoveredLinks}
	if ok {
		result.Cookies = httpCookies(page)
		result.LocalStorage = readLocalStorage(page)
		result.PostLoginURL = currentURL(page, target)
	}
	return result
}

// FindLoginPage reports whether this host has a login page bbtool can
// find (its own homepage, a curated list of common paths, or the exact
// loginURL when given), returning that page's URL. Used by the generic
// "manual login when needed" path to decide whether opening a browser for
// a human handoff is even worthwhile -- a host with no login at all is
// just crawled unauthenticated instead of popping a pointless window.
// Read-only and bounded; a failure to open a page reports "no login".
func (b *Browser) FindLoginPage(ctx context.Context, baseURL, loginURL string) (string, bool) {
	page, release, err := b.openPage(ctx)
	if err != nil {
		return "", false
	}
	defer release()
	target, found, _ := locateLoginPage(ctx, page, baseURL, loginURL)
	return target, found
}

// manualLoginTimeout bounds how long ManualLogin keeps a visible browser
// open waiting for a human to finish logging in before giving up. Generous
// -- solving a Turnstile, receiving an OTP/SMS, or completing an SSO
// round-trip can all take a minute or two of real human time -- but
// bounded so a walked-away operator can't hang the scan forever. 30
// minutes: a human has to NOTICE the window opened (it's a second browser
// window, often behind the one they're watching bbtool in), switch to it,
// solve a Turnstile, and log in -- 10 minutes proved too tight in practice.
const manualLoginTimeout = 30 * time.Minute

// ManualLogin opens a VISIBLE browser at the login page and hands control
// to a human: they log in themselves, clearing whatever bbtool cannot
// automate (a Cloudflare Turnstile, an OTP/2FA/SMS step, an SSO redirect,
// a passkey). It then captures the authenticated session -- cookies,
// localStorage, and the landing URL -- straight from that browser, so the
// rest of the scan (the authenticated crawl, every per-page vuln check,
// BOLA cross-account testing) proceeds exactly as it would from a scripted
// login or a pasted cookie, with none of the fragility of either.
//
// Completion is detected whichever way comes first: the operator pressing
// the UI's "I've logged in" button (the done channel), or an auto-detect
// heuristic (a new non-empty cookie appeared AND the page no longer shows
// a password field, sustained across two polls so a mid-login flash can't
// trigger it early). Bounded by manualLoginTimeout. onReady is invoked
// once the window is open and sitting on the login page, so the caller can
// tell the operator (via SSE) exactly which host to log into.
// bringToForeground focuses the manual-login tab and its browser window so
// the operator sees it pop up rather than finding it (if at all) behind
// their other windows. page.Activate issues CDP Target.activateTarget,
// which focuses the target's window. Best-effort: any failure is ignored.
func bringToForeground(page *rod.Page) {
	defer func() { _ = recover() }()
	_, _ = page.Activate()
}

func (b *Browser) ManualLogin(ctx context.Context, baseURL, loginURL string, onReady func(openedURL string), done <-chan struct{}) LoginResult {
	// A DEDICATED, isolated browser just for the human handoff. The shared
	// crawl/test browser is busy navigating pages and injecting domxss/XSS
	// payloads; running the human login in it meant the login page (and its
	// Turnstile) was being hammered by that automated testing while the
	// person was trying to log in -- "why is it running XSS on my login
	// page?". A fresh browser with only this one tab gives the operator a
	// clean, untouched window; it's launched visible and torn down the
	// moment the login is captured. openPageManual keeps stealth (so
	// Turnstile still renders for a real-looking browser) but drops the
	// turnstile.render hook (which was stopping the widget from loading).
	mb, err := Launch(ctx, 1, true)
	if err != nil {
		return LoginResult{Reason: "couldn't launch a browser for manual login: " + err.Error()}
	}
	defer mb.Close()
	page, release, err := mb.openPageManual(ctx)
	if err != nil {
		return LoginResult{Reason: "couldn't open a browser for manual login: " + err.Error()}
	}
	defer release()

	target := strings.TrimSpace(loginURL)
	if target == "" {
		target = strings.TrimSpace(baseURL)
	}
	if err := page.Timeout(pageTimeout).Navigate(target); err != nil {
		return LoginResult{Attempted: true, LoginURL: target, Reason: "couldn't open the login page for manual login: " + err.Error()}
	}
	_ = page.Timeout(pageTimeout).WaitLoad()
	// Bring this tab (and its browser window) to the foreground so the
	// operator actually SEES it -- the manual-login window is a second
	// browser window that otherwise opens behind whatever they're looking
	// at, which is exactly why a timed-out login looked like "no browser
	// ever opened". Activate focuses the target via CDP; best-effort.
	bringToForeground(page)

	preCookies := map[string]bool{}
	for _, c := range httpCookies(page) {
		preCookies[c.Name] = true
	}
	if onReady != nil {
		onReady(currentURL(page, target))
	}

	ctx2, cancel := context.WithTimeout(ctx, manualLoginTimeout)
	defer cancel()
	stableHits := 0
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx2.Done():
			return b.captureManualSession(page, target, true)
		case <-done:
			return b.captureManualSession(page, target, false)
		case <-ticker.C:
			if manualLoginLooksComplete(page, preCookies) {
				stableHits++
				if stableHits >= 2 {
					return b.captureManualSession(page, target, false)
				}
			} else {
				stableHits = 0
			}
		}
	}
}

// captureManualSession reads the authenticated state out of the manual-
// login browser tab. Success means we genuinely have a session to work
// with (at least one cookie AND no password field still on screen), not
// merely that the human clicked done -- so a premature "done" on an
// unfinished login is reported honestly rather than carried forward as a
// real session.
func (b *Browser) captureManualSession(page *rod.Page, target string, timedOut bool) LoginResult {
	cookies := httpCookies(page)
	res := LoginResult{
		Attempted:    true,
		LoginURL:     target,
		Cookies:      cookies,
		LocalStorage: readLocalStorage(page),
		PostLoginURL: currentURL(page, target),
	}
	res.Success = len(cookies) > 0 && !pageHasPasswordField(page)
	switch {
	case res.Success:
		// nothing to explain -- real session captured
	case timedOut:
		res.Reason = "manual login timed out after " + manualLoginTimeout.String() + " with no authenticated session detected"
	default:
		res.Reason = "manual login ended but no authenticated session was detected (no cookie set, or the password field is still present)"
	}
	return res
}

// manualLoginLooksComplete is the auto-detect heuristic: a new, non-empty
// cookie that wasn't present on the login page has appeared, and the page
// no longer shows a password field. Deliberately conservative (both
// signals, and the caller requires it twice in a row) so it never cuts a
// human off mid-login; the explicit "done" button is always available
// regardless.
func manualLoginLooksComplete(page *rod.Page, preCookies map[string]bool) bool {
	newCookie := false
	for _, c := range httpCookies(page) {
		if c.Value != "" && !preCookies[c.Name] {
			newCookie = true
			break
		}
	}
	if !newCookie {
		return false
	}
	return !pageHasPasswordField(page)
}

func pageHasPasswordField(page *rod.Page) bool {
	has, _, err := page.Timeout(3 * time.Second).Has(`input[type="password"]`)
	return err == nil && has
}

// discoverLoginPageLinks extracts every same-host link (a real <a
// href>, or a JS-driven "opener" onclick/javascript: href) found on
// the currently-loaded login page, resolved to an absolute URL against
// base -- the exact same extraction Crawl's own BFS applies to every
// other page it visits (extractPageDOM + jsOpenerTargets), reused here
// rather than reimplemented, and the same IsDangerousURL guard Crawl
// itself uses so a stray "/logout"-shaped link on the login page is
// never queued.
func discoverLoginPageLinks(page *rod.Page, base string) []string {
	bu, err := url.Parse(base)
	if err != nil {
		return nil
	}
	dom := extractPageDOM(page)
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		resolved := resolveHref(base, raw)
		if resolved == "" || seen[resolved] || IsDangerousURL(resolved) {
			return
		}
		if u, err := url.Parse(resolved); err != nil || u.Host != bu.Host {
			return
		}
		seen[resolved] = true
		out = append(out, resolved)
	}
	for _, l := range dom.Links {
		href := strings.TrimSpace(l.Href)
		lower := strings.ToLower(href)
		switch {
		case href == "" || strings.HasPrefix(lower, "mailto:") || strings.HasPrefix(lower, "tel:"):
			// nothing to follow
		case strings.HasPrefix(lower, "javascript:"):
			for _, target := range jsOpenerTargets(href) {
				add(target)
			}
		default:
			add(href)
		}
		for _, target := range jsOpenerTargets(l.Onclick) {
			add(target)
		}
	}
	for _, onclick := range dom.Onclicks {
		for _, target := range jsOpenerTargets(onclick) {
			add(target)
		}
	}
	return out
}

// passwordFieldRetryDelay is the pause hasPasswordFieldWithRetry gives a
// page before its one extra retry -- found live: a login page that
// demonstrably has a real password field (confirmed by hand immediately
// after the scan) was reported as missing one -- the surrounding scan
// had just spent minutes hammering the same (free/shared-hosting)
// target with directory fuzzing, and a single-shot check has no way to
// tell a genuinely password-less page apart from a transient
// slow/blocked response, or a password field that simply hasn't
// rendered client-side yet, from that same self-inflicted load.
const passwordFieldRetryDelay = 3 * time.Second

// hasPasswordFieldWithRetry checks target (the page page is already on)
// for a real password field, giving it one retry -- a fresh navigation
// plus passwordFieldRetryDelay -- before reporting it missing. Shared by
// both locateLoginPage's explicit-loginURL path and findLoginPage's own
// guessed-candidate search below, so a password field that takes a
// moment to render client-side isn't mistaken for "no login form here"
// on either path; reporting Attempted=true/Success=false (or simply
// trying the next candidate) unconditionally covers a real "wrong URL"/
// "nothing here" case just fine either way -- this only guards against
// throwing away a real login form on one bad sample.
func hasPasswordFieldWithRetry(page *rod.Page, target string) bool {
	if has, _, err := page.Timeout(5 * time.Second).Has(`input[type="password"]`); err == nil && has {
		return true
	}
	// First retry: wait on the SAME already-loaded page, without
	// navigating again. Some login pages (a client-rendered SPA form,
	// or an OAuth/OIDC provider's login screen reached via a
	// just-consumed single-use redirect -- an Auth0 "state" param,
	// say) render the password field a moment after load; a fresh
	// navigate() here would not just lose that in-flight render, it
	// can actively invalidate a one-time-use URL by loading it a
	// second time, turning a login page that WAS about to render
	// correctly into an Auth0 "we couldn't find your session" error
	// page instead. Found live (2026-09-25): this made findLoginPage's
	// homepage-login-link fallback intermittently fail against
	// portswigger.net's real Auth0-hosted login depending on exactly
	// how much client-side render time had already elapsed.
	time.Sleep(passwordFieldRetryDelay)
	if has, _, err := page.Timeout(5 * time.Second).Has(`input[type="password"]`); err == nil && has {
		return true
	}
	// Second, last-resort retry: a fresh navigation, for the original
	// case this function was built for -- a page that genuinely failed/
	// was blocked/timed out on its first load (see
	// passwordFieldRetryDelay's own doc comment), not one that's slowly
	// rendering client-side. Only reached when the same-page wait above
	// already found nothing.
	if err := navigate(page, target); err != nil {
		return false
	}
	has, _, err := page.Timeout(5 * time.Second).Has(`input[type="password"]`)
	return err == nil && has
}

// locateLoginPage resolves which page to attempt a login against: an
// explicit loginURL when one was given (verified to actually carry a
// password field before being trusted), or the pre-existing guessed
// search over baseURL + loginPathCandidates otherwise.
func locateLoginPage(ctx context.Context, page *rod.Page, baseURL, loginURL string) (target string, found bool, reason string) {
	loginURL = strings.TrimSpace(loginURL)
	if loginURL == "" {
		target, found = findLoginPage(ctx, page, baseURL)
		return target, found, ""
	}
	if err := navigate(page, loginURL); err != nil {
		return "", false, "could not load the provided login URL: " + err.Error()
	}
	if !hasPasswordFieldWithRetry(page, loginURL) {
		return "", false, "the provided login URL has no password field on the page"
	}
	return currentURL(page, loginURL), true, ""
}

// readLocalStorage dumps page's current-origin localStorage as a
// name->value map, for callers looking for tokens an SPA keeps there
// instead of a cookie. Best-effort: a page that blocks localStorage
// access (rare) just yields an empty map, not an error.
func readLocalStorage(page *rod.Page) map[string]string {
	res, err := page.Timeout(5 * time.Second).Eval(`() => {
		const out = {};
		try {
			for (let i = 0; i < localStorage.length; i++) {
				const k = localStorage.key(i);
				out[k] = localStorage.getItem(k);
			}
		} catch (e) {}
		return JSON.stringify(out);
	}`)
	if err != nil {
		return nil
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(res.Value.Str()), &out); err != nil {
		return nil
	}
	return out
}

func findLoginPage(ctx context.Context, page *rod.Page, baseURL string) (loginURL string, found bool) {
	candidates := append([]string{""}, loginPathCandidates...)
	for _, path := range candidates {
		if ctx.Err() != nil {
			return "", false
		}
		target := baseURL + path
		if err := navigateWithRetry(page, target); err != nil {
			continue
		}
		// hasPasswordFieldWithRetry, not a bare one-shot Has(): see its
		// own doc comment -- the exact same "password field takes a
		// moment to render client-side" false negative its sibling
		// (locateLoginPage's explicit-loginURL path) was hardened
		// against applies here too, and without it this loop would move
		// on to the next guessed candidate before a real login form on
		// THIS one ever finished rendering.
		if hasPasswordFieldWithRetry(page, target) {
			return currentURL(page, target), true
		}
	}

	// Last resort: none of the guessed static paths had a password
	// field. Real sites increasingly don't expose one at any static
	// path at all -- login is only reachable by clicking a "Log in"/
	// "Sign in" control on the homepage, which then redirects into
	// whatever actually handles it (an Auth0/Okta/Cognito-hosted page,
	// a client-side SPA route, a same-page modal, ...). Found live
	// (2026-09-25): portswigger.net's own login is exactly this shape
	// -- no guessable path, only a homepage link into an Auth0-hosted
	// flow -- so the loop above always reported "no login page found"
	// even though a login page genuinely exists and is one click away.
	if ctx.Err() != nil {
		return "", false
	}
	if err := navigateWithRetry(page, baseURL); err != nil {
		return "", false
	}
	clicked, err := page.Timeout(pageTimeout).Eval(fmt.Sprintf(`() => {
		const loginWordRe = %s;
		const dangerWordRe = %s;
		const text = (el) => el.innerText || el.value || el.getAttribute('aria-label') || '';
		const candidates = Array.from(document.querySelectorAll('a, button, input[type="submit"], input[type="button"]'));
		const target = candidates.find(el => {
			const t = text(el);
			return loginWordRe.test(t) && !dangerWordRe.test(t);
		});
		if (target) { target.click(); return true; }
		return false;
	}`, loginLinkJSRegexLiteral(), loginLinkExcludeJSRegexLiteral()))
	if err != nil || !clicked.Value.Bool() {
		return "", false
	}
	// What the click actually does varies a lot: a same-page modal (URL
	// never changes), a client-side SPA route change, or a full
	// cross-origin redirect into an OAuth/OIDC provider (Auth0, Okta,
	// ...) that can take a real network round trip or two to land. A
	// fixed short WaitStable is tuned for same-page DOM settling, not
	// a cross-origin navigation -- found live (2026-09-25): reading
	// currentURL() right after a 300ms WaitStable against
	// portswigger.net's real "MY ACCOUNT" click consistently captured
	// the STALE pre-click homepage URL, because the redirect to
	// login.portswigger.net hadn't finished yet at that point, even
	// though the password field reliably appeared a couple seconds
	// later. Poll for the password field instead, bounded by a real
	// deadline, and read the URL only once it's actually there.
	deadline := time.Now().Add(loginOutcomeTimeout)
	for {
		if has, _, err := page.Timeout(2 * time.Second).Has(`input[type="password"]`); err == nil && has {
			return currentURL(page, baseURL), true
		}
		if time.Now().After(deadline) {
			return "", false
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// usernameSelectors are tried in order; the first that matches an
// input on the page is used. Real CSS evaluated by an actual browser,
// so the case-insensitive attribute-value flag ("i") works properly --
// unlike a regex-on-raw-HTML approach, this can't be fooled by
// unusual attribute quoting/ordering.
var usernameSelectors = []string{
	`input[type="email"]`,
	`input[name*="user" i]`,
	`input[name*="email" i]`,
	`input[name*="login" i]`,
	`input[type="text"]`,
	// Kept last, broadest: an <input> with NO "type" attribute at all
	// defaults to a text box per the HTML spec, but CSS's own
	// [type="text"] attribute selector matches only the LITERAL
	// attribute value as written in markup, never that implied default
	// -- so a framework component that never bothers to write
	// type="text" explicitly falls through every selector above,
	// including the one immediately before this. Confirmed live: Kaltura
	// KMC's PrimeNG email field (<input pinputtext ...> with no type/
	// name/id/autocomplete attribute whatsoever) matched NONE of the
	// selectors above, so the username field was silently left blank,
	// the login submission failed client-side validation, and the
	// genuinely-correct provided credentials got misreported as
	// "likely rejected" -- confirmed by filling this exact field
	// manually and successfully logging in. Still scoped to the
	// password field's own <form> by usernameScope below, so this can't
	// grab an unrelated control elsewhere on the page; a CSS-hidden
	// sibling field earlier in DOM order (e.g. a 2FA code box) is the
	// one remaining edge case this doesn't guard against.
	`input:not([type="password"]):not([type="hidden"]):not([type="checkbox"]):not([type="radio"]):not([type="submit"]):not([type="button"])`,
}

// attemptLogin fills in the password field found on page and submits
// by clicking its form's real submit button (falling back to the
// form's own submit(), then to Enter in the password field, only if
// no button can be found -- see the long comment inline below for
// why clicking, not form.submit(), has to be the primary path), then
// reports whether it looks like it worked. WordPress gets a precise
// check (its own session cookie); everything else falls back to "the
// login form is no longer present after submitting".
func attemptLogin(page *rod.Page, loginURL, username, password string) (ok bool, reason string, rawRequest string, capturedReq CapturedRequest) {
	hasPassword, pwEl, err := page.Timeout(pageTimeout).Has(`input[type="password"]`)
	if err != nil || !hasPassword {
		return false, "no password field found when revisiting the login page", "", CapturedRequest{}
	}

	// Scope the username-field search to the password field's OWN
	// <form> when it has one, instead of searching the whole page.
	// Found live-shaped: an unrelated text input elsewhere on the page
	// (a newsletter signup box, a site search box) that happens to
	// match one of usernameSelectors -- input[type="text"], the
	// broadest, is tried last, but input[name*="email" i] alone is
	// enough if that unrelated input's name merely contains "email" --
	// would otherwise silently receive the typed username instead of
	// the real login form's own field, whichever comes first in DOM
	// order. this.closest('form') is a single-shot query (go-rod's
	// Element.ElementByJS always uses NotFoundSleeper, never a
	// polling retry), so a login form-less page (a pure JS/SPA login
	// widget) fails this fast and falls back to the previous
	// whole-page search unchanged, rather than risking any new hang.
	usernameScope := func(sel string) (bool, *rod.Element, error) {
		return page.Timeout(5 * time.Second).Has(sel)
	}
	if formEl, ferr := pwEl.Timeout(2 * time.Second).ElementByJS(rod.Eval(`() => this.closest('form')`)); ferr == nil && formEl != nil {
		usernameScope = func(sel string) (bool, *rod.Element, error) {
			return formEl.Timeout(5 * time.Second).Has(sel)
		}
	}

	for _, sel := range usernameSelectors {
		has, userEl, err := usernameScope(sel)
		if err != nil || !has {
			continue
		}
		if err := userEl.Timeout(pageTimeout).Input(username); err == nil {
			break
		}
	}

	if err := pwEl.Timeout(pageTimeout).Input(password); err != nil {
		return false, "couldn't type into the password field: " + err.Error(), "", CapturedRequest{}
	}

	// A Cloudflare Turnstile challenge sitting on the login form blocks
	// the submission until its token is produced: the form's own onSubmit
	// reads the hidden cf-turnstile-response field, so clicking "Log in"
	// with an unsolved widget silently does nothing and the password
	// field never leaves -- which this module used to misreport as
	// "credentials likely rejected" (confirmed live, 2026-11-11, a real
	// React/Next.js login behind Turnstile). Make a best-effort attempt
	// to clear it BEFORE submitting; a still-unsolved widget at failure
	// time is reported honestly as a Turnstile wall, not bad credentials.
	solveCaptchaIfPresent(page)

	// Capture the real login submission off the page's own network
	// traffic: the first non-GET/OPTIONS request to fire after
	// submitting is, in every real case tested, the actual login API
	// call (a plain server-rendered form POST, or a SPA's fetch() to
	// its own login endpoint) -- gives a login finding something real
	// to replay via "Send to Repeater", the same as every other
	// module's findings, instead of nothing at all. A page that
	// submits via a genuine full-page form POST (no async JS involved)
	// still gets captured here too, since that IS the request the
	// hijack router intercepts.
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
	// Stop, not MustStop: see uploadtest/jsupload.go's identical fix --
	// MustStop() panics if ctx's deadline already passed, which crashes
	// the whole server from inside this deferred cleanup call alone.
	defer func() { _ = router.Stop() }()

	// Prefer clicking a real submit button over calling the form's own
	// submit() directly. Confirmed against a real React/Next.js login
	// page: form.submit() silently does nothing useful on a JS-driven
	// SPA form, because -- per the DOM spec -- HTMLFormElement.submit()
	// never fires the "submit" event at all, so a framework's onSubmit
	// handler (which is what actually calls the login API and is the
	// ONLY thing that does anything on a page like this) never runs.
	// The password field is still there afterward not because the
	// credentials were rejected, but because nothing was ever
	// submitted in the first place -- login.go used to misreport this
	// exact case as "credentials likely rejected".
	//
	// The button is matched by association with the password field's
	// own <form> (its DOM ancestor, or linked via the HTML5 form="id"
	// attribute -- both are common, and a button doesn't have to be a
	// descendant of the form it submits), preferring one whose text
	// looks login-shaped over a bare type="submit" match, since an
	// unrelated control on the same page (a cookie-consent banner's
	// "Accept All", also commonly type="submit") can otherwise be
	// clicked by mistake.
	submitted, err := page.Timeout(pageTimeout).Eval(`() => {
		const pw = document.querySelector('input[type="password"]');
		if (!pw) return false;
		const form = pw.form;
		const belongsToForm = (b) => form && (b.form === form || (form.id && b.getAttribute('form') === form.id));
		const loginWordRe = /log\s?in|sign\s?in/i;
		const candidates = Array.from(document.querySelectorAll('button, input[type="submit"]'));
		const looseWordRe = /log\s?in|sign\s?in|continue|submit|proceed|enter\b/i;
		let target = candidates.find(b => belongsToForm(b) && loginWordRe.test(b.innerText || b.value || ''));
		if (!target) target = candidates.find(b => belongsToForm(b));
		if (!target) target = candidates.find(b => loginWordRe.test(b.innerText || b.value || ''));
		// No form at all AND no clearly-login-worded button -- a page
		// with genuinely no <form> element anywhere is almost
		// certainly a JS-only login widget, so a looser text match
		// (still excluding obviously-unrelated words) is worth trying
		// before giving up to the Enter-key fallback, which many such
		// widgets don't listen for at all.
		if (!target && !form) target = candidates.find(b => looseWordRe.test(b.innerText || b.value || ''));
		if (target) { target.click(); return true; }
		if (form) { form.submit(); return true; }
		return false;
	}`)
	if err != nil {
		return false, "couldn't submit the form: " + err.Error(), "", CapturedRequest{}
	}
	if !submitted.Value.Bool() {
		// No button and no enclosing <form> at all -- Enter in the
		// password field is the last resort.
		if err := pwEl.Timeout(pageTimeout).Type(input.Enter); err != nil {
			return false, "couldn't submit the form: " + err.Error(), "", CapturedRequest{}
		}
	}

	// WaitStable measures DOM-mutation quiescence, not "the login flow is
	// done" -- a click handler that only fires an async fetch() doesn't
	// mutate the DOM at all until the response comes back, so WaitStable
	// can report "stable" almost immediately, well before a real login
	// completes. Confirmed against a real site (a Next.js app whose
	// submit handler chains a login API call, a broadcasting/auth call,
	// then several parallel data fetches before finally changing route):
	// a single WaitStable(500ms) + one-shot check reported the password
	// field still present at ~560ms and called it a rejected login, but
	// polling further showed the field genuinely disappeared (and the
	// URL changed to an authenticated page) at ~2.2s -- a false negative
	// on genuinely-correct credentials, not a timing coincidence. Poll
	// for either signal instead of trusting one fixed-delay snapshot.
	loggedIn, detail := waitForLoginOutcome(page)

	// Read the captured request only now, after waitForLoginOutcome has
	// had its full chance to run -- the whole reason that poll exists
	// is that a real login's own request can still be in flight for
	// several seconds after the click, so reading captured any earlier
	// could miss it even on a login that ultimately succeeds (or a
	// wrong-password one that ultimately gets rejected).
	captureMu.Lock()
	raw := captured
	reqOut := liveCaptured
	captureMu.Unlock()

	if !loggedIn {
		if detail != "" {
			return false, detail, raw, reqOut
		}
		// Distinguish a Turnstile wall from genuinely-wrong credentials:
		// if a Cloudflare Turnstile widget is still present and unsolved
		// at this point, the form was never actually submitted (its
		// onSubmit short-circuits on the missing token), so "credentials
		// likely rejected" would send the operator chasing the wrong
		// problem -- the credentials may be perfectly correct.
		if present, solved := turnstileState(page); present && !solved {
			return false, "a Cloudflare Turnstile challenge on the login page could not be solved automatically (the widget stayed unverified), so the login was never actually submitted -- this is NOT a credentials problem; re-run this host with the visible browser mode (BBTOOL_VISIBLE_BROWSER / \"Watch it happen\") so the challenge can be cleared, or supply a session cookie for this host instead", raw, reqOut
		}
		return false, fmt.Sprintf("login form still present after submitting and waiting up to %s -- credentials likely rejected", pageTimeout), raw, reqOut
	}

	for _, c := range httpCookies(page) {
		if strings.HasPrefix(c.Name, "wordpress_logged_in_") {
			return true, "logged in (WordPress session cookie present)", raw, reqOut
		}
	}
	return true, "logged in (login form no longer present after submitting)", raw, reqOut
}

// turnstileSolveTimeout bounds how long solveTurnstileIfPresent waits,
// after clicking a Cloudflare Turnstile widget's checkbox, for the
// widget to emit its response token. Turnstile's own managed-challenge
// solve (the spinner that runs after a click) routinely takes several
// seconds; 20s covers a slow real one without letting a permanently-
// failing challenge stall the login step indefinitely.
const turnstileSolveTimeout = 20 * time.Second

// turnstileState reports whether a Cloudflare Turnstile widget is present
// on the page right now and whether it has already produced a response
// token -- the hidden <input name="cf-turnstile-response"> Turnstile
// writes into the host form on success (some integrations rename it to a
// "*-response" suffix). Read-only and best-effort: any error is reported
// as "not present", which simply means no Turnstile handling is
// attempted, never a reason to fail the login.
func turnstileState(page *rod.Page) (present, solved bool) {
	res, err := page.Timeout(5 * time.Second).Eval(`() => {
		const iframe = document.querySelector('iframe[src*="challenges.cloudflare.com"], iframe[src*="turnstile" i]');
		const container = document.querySelector('.cf-turnstile, [data-testid*="turnstile" i], [id*="turnstile" i], [class*="turnstile" i]');
		const resp = document.querySelector('input[name="cf-turnstile-response"], input[name$="turnstile-response"], textarea[name="cf-turnstile-response"]');
		const token = (resp && resp.value) ? resp.value : '';
		return JSON.stringify({present: !!(iframe || container || resp), solved: token.length > 0});
	}`)
	if err != nil {
		return false, false
	}
	var out struct {
		Present bool `json:"present"`
		Solved  bool `json:"solved"`
	}
	if json.Unmarshal([]byte(res.Value.Str()), &out) != nil {
		return false, false
	}
	return out.Present, out.Solved
}

// solveTurnstileIfPresent makes a best-effort attempt to clear a
// Cloudflare Turnstile challenge on the login form before it is
// submitted. The widget's interactive checkbox lives inside Cloudflare's
// own cross-origin iframe that page JS can't reach into, so the click is
// dispatched by screen coordinate (via the real browser's mouse) rather
// than a DOM .click(): the checkbox renders on the LEFT of the widget
// (~30px in), vertically centered -- the iframe's geometric center would
// land in dead space on the standard (wide) widget. A managed (non-
// interactive) widget is given a short grace period to verify on its own
// first, since clicking mid-verification can reset it.
//
// Deliberately best-effort and honest: Turnstile exists specifically to
// stop automated clients, so a challenge that decides this browser is a
// bot (or demands a harder interactive puzzle) simply won't solve, and
// this returns having changed nothing -- the caller then reports the
// unsolved wall plainly rather than pretending the credentials were
// wrong. Never fails or blocks the surrounding login beyond its own
// bounded timeout.
// solveCaptchaIfPresent is the dispatcher called before a login is
// submitted: it clears a Cloudflare Turnstile (its own detection + token
// injection + click fallback) AND, separately, a reCAPTCHA v2 or hCaptcha
// widget via the configured solver. The Turnstile path stays Turnstile-
// specific; reCAPTCHA/hCaptcha are handled generically alongside it.
// Everything here is best-effort -- with no captcha present, or no solver
// configured for the non-Turnstile kinds, it changes nothing and the
// normal login flow proceeds exactly as before.
func solveCaptchaIfPresent(page *rod.Page) {
	solveTurnstileIfPresent(page)
	solveRecaptchaOrHCaptchaIfPresent(page)
}

func solveTurnstileIfPresent(page *rod.Page) {
	present, solved := turnstileState(page)
	if !present || solved {
		return
	}
	// Preferred path: a configured solving service. A hardened Turnstile
	// refuses to issue a token to any automated browser, so the coordinate-
	// click below cannot clear it -- a solver (which mints a real token out
	// of band and hands it back for injection) is the only reliable, generic
	// way through. Only when no solver is configured do we fall back to the
	// best-effort click, after which the caller reports a still-unsolved wall
	// honestly rather than as bad credentials.
	if solver := currentCaptchaSolver(); solver != nil {
		if solveTurnstileViaSolver(page, solver) {
			return
		}
	}
	solveTurnstileByClick(page)
}

// solveTurnstileViaSolver extracts the live widget's parameters, asks the
// configured solver for a token, and injects it (hidden input + the site's
// own captured callback) so the form accepts it exactly as a real solve
// would. Returns true only when a token was obtained and injected. Honest
// and bounded: any failure (no sitekey found, provider error/timeout,
// injection failure) returns false so the caller falls back and ultimately
// reports the wall truthfully.
func solveTurnstileViaSolver(page *rod.Page, solver captcha.Solver) bool {
	req := extractTurnstileParams(page)
	if req.SiteKey == "" {
		return false // can't solve a widget whose sitekey we can't read
	}
	ctx := page.GetContext()
	if ctx == nil {
		ctx = context.Background()
	}
	sol, err := solver.Solve(ctx, req)
	if err != nil || sol.Token == "" {
		return false
	}
	if !injectTurnstileToken(page, sol.Token) {
		return false
	}
	// Give the page a moment to reflect the solved token (the host form's
	// own onToken/callback may asynchronously enable its submit button).
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, s := turnstileState(page); s {
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	// The token was injected and the callback fired even if the hidden
	// input's value isn't observable here (a renamed field); treat the
	// injection as done -- the submit that follows is the real test.
	return true
}

// extractTurnstileParams reads everything the solver needs about the live
// widget: the sitekey (and, for a Cloudflare Challenge page, the
// action/cData/chlPageData) plus the page URL. It prefers the values
// captured from the intercepted turnstile.render call (turnstileHookJS),
// falling back to the widget element's data-* attributes and finally to the
// sitekey embedded in the Cloudflare challenge iframe's src.
func extractTurnstileParams(page *rod.Page) captcha.Request {
	res, err := page.Timeout(5 * time.Second).Eval(`() => {
		const out = {sitekey:'', action:'', cData:'', chlPageData:'', pageURL: location.href};
		try {
			const p = window.__bbtoolTS && window.__bbtoolTS.params;
			if (p && p.sitekey) { out.sitekey=p.sitekey; out.action=p.action||''; out.cData=p.cData||''; out.chlPageData=p.chlPageData||''; }
		} catch (e) {}
		if (!out.sitekey) {
			try {
				const el = document.querySelector('[data-sitekey]');
				if (el) { out.sitekey = el.getAttribute('data-sitekey')||''; out.action = out.action||el.getAttribute('data-action')||''; out.cData = out.cData||el.getAttribute('data-cdata')||''; }
			} catch (e) {}
		}
		if (!out.sitekey) {
			try {
				const ifr = document.querySelector('iframe[src*="challenges.cloudflare.com"], iframe[src*="turnstile" i]');
				if (ifr && ifr.src) { const m = ifr.src.match(/0x[0-9A-Za-z_-]{10,}/); if (m) out.sitekey = m[0]; }
			} catch (e) {}
		}
		return JSON.stringify(out);
	}`)
	if err != nil {
		return captcha.Request{}
	}
	var out struct {
		SiteKey     string `json:"sitekey"`
		Action      string `json:"action"`
		CData       string `json:"cData"`
		ChlPageData string `json:"chlPageData"`
		PageURL     string `json:"pageURL"`
	}
	if json.Unmarshal([]byte(res.Value.Str()), &out) != nil {
		return captcha.Request{}
	}
	return captcha.Request{
		Type:     captcha.TypeTurnstile,
		SiteKey:  out.SiteKey,
		PageURL:  out.PageURL,
		Action:   out.Action,
		CData:    out.CData,
		PageData: out.ChlPageData,
	}
}

// solveRecaptchaOrHCaptchaIfPresent detects a reCAPTCHA v2 or hCaptcha
// widget on the login form and, when a solver is configured, solves it and
// injects the token (its response field + the site's data-callback). These
// are handled only via a solver -- unlike Turnstile there is no useful
// coordinate-click fallback (the checkbox opens an image challenge no
// automated browser should attempt), so with no solver this is a no-op and
// the login proceeds normally. reCAPTCHA v3 (invisible, score-based, no
// blocking widget) is deliberately not auto-solved here: it doesn't gate a
// visible login the way v2/hCaptcha/Turnstile do.
func solveRecaptchaOrHCaptchaIfPresent(page *rod.Page) {
	solver := currentCaptchaSolver()
	if solver == nil {
		return
	}
	kind, sitekey, respField, callback := detectRecaptchaOrHCaptcha(page)
	if kind == "" || sitekey == "" {
		return
	}
	ctx := page.GetContext()
	if ctx == nil {
		ctx = context.Background()
	}
	sol, err := solver.Solve(ctx, captcha.Request{Type: kind, SiteKey: sitekey, PageURL: currentURL(page, "")})
	if err != nil || sol.Token == "" {
		return
	}
	injectGenericCaptchaToken(page, respField, callback, sol.Token)
}

// detectRecaptchaOrHCaptcha reports which of reCAPTCHA v2 / hCaptcha is on
// the page, its sitekey, the name of the hidden response field the token
// goes into, and the data-callback global the widget names (if any). Best-
// effort, read-only: an unreadable page yields an empty kind.
func detectRecaptchaOrHCaptcha(page *rod.Page) (kind captcha.Type, sitekey, respField, callback string) {
	res, err := page.Timeout(5 * time.Second).Eval(`() => {
		const out = {kind:'', sitekey:'', respField:'', callback:''};
		try {
			const g = document.querySelector('.g-recaptcha[data-sitekey], [data-sitekey][class*="recaptcha" i]');
			const gFrame = document.querySelector('iframe[src*="recaptcha/api2" i], iframe[src*="google.com/recaptcha" i]');
			const h = document.querySelector('.h-captcha[data-sitekey], [data-sitekey][class*="hcaptcha" i]');
			const hFrame = document.querySelector('iframe[src*="hcaptcha.com" i]');
			if (h || hFrame) {
				out.kind = 'hcaptcha';
				out.respField = 'h-captcha-response';
				if (h) { out.sitekey = h.getAttribute('data-sitekey')||''; out.callback = h.getAttribute('data-callback')||''; }
			} else if (g || gFrame) {
				out.kind = 'recaptcha_v2';
				out.respField = 'g-recaptcha-response';
				if (g) { out.sitekey = g.getAttribute('data-sitekey')||''; out.callback = g.getAttribute('data-callback')||''; }
				if (!out.sitekey && gFrame && gFrame.src) { const m = gFrame.src.match(/[?&]k=([^&]+)/); if (m) out.sitekey = decodeURIComponent(m[1]); }
			}
		} catch (e) {}
		return JSON.stringify(out);
	}`)
	if err != nil {
		return "", "", "", ""
	}
	var out struct {
		Kind      string `json:"kind"`
		SiteKey   string `json:"sitekey"`
		RespField string `json:"respField"`
		Callback  string `json:"callback"`
	}
	if json.Unmarshal([]byte(res.Value.Str()), &out) != nil {
		return "", "", "", ""
	}
	return captcha.Type(out.Kind), out.SiteKey, out.RespField, out.Callback
}

// injectGenericCaptchaToken writes a solved reCAPTCHA/hCaptcha token into
// the page: it sets (creating if missing) the widget's response field
// (g-recaptcha-response / h-captcha-response), fires input/change events,
// and invokes the site's data-callback global if one was named -- the same
// two-part "set the field AND fire the callback" approach the Turnstile
// path uses, since a framework form tracks the token through that callback.
func injectGenericCaptchaToken(page *rod.Page, respField, callback, token string) bool {
	res, err := page.Timeout(5*time.Second).Eval(`(respField, callback, token) => {
		try {
			let set = 0;
			document.querySelectorAll('textarea[name="'+respField+'"], input[name="'+respField+'"], #'+respField).forEach(el => {
				el.value = token;
				el.dispatchEvent(new Event('input', {bubbles:true}));
				el.dispatchEvent(new Event('change', {bubbles:true}));
				set++;
			});
			if (set === 0) {
				const form = document.querySelector('form');
				if (form) { const t = document.createElement('textarea'); t.name = respField; t.style.display='none'; t.value = token; form.appendChild(t); }
			}
			if (callback && typeof window[callback] === 'function') { try { window[callback](token); } catch (e) {} }
			return true;
		} catch (e) { return false; }
	}`, respField, callback, token)
	if err != nil {
		return false
	}
	return res.Value.Bool()
}

// injectTurnstileToken writes a solved token into the page the way a real
// solve would: it sets every Turnstile response field (creating one in the
// first form if the widget rendered none), fires input/change events, and
// invokes the site's own callback captured by turnstileHookJS -- that
// callback is what a Turnstile-gated form actually reads to unlock its
// submit, so setting the hidden input alone is not enough on most real
// forms.
func injectTurnstileToken(page *rod.Page, token string) bool {
	res, err := page.Timeout(5*time.Second).Eval(`(token) => {
		try {
			let set = 0;
			document.querySelectorAll('input[name="cf-turnstile-response"], textarea[name="cf-turnstile-response"], input[name$="turnstile-response"], textarea[name$="turnstile-response"]').forEach(el => {
				el.value = token;
				el.dispatchEvent(new Event('input', {bubbles:true}));
				el.dispatchEvent(new Event('change', {bubbles:true}));
				set++;
			});
			if (set === 0) {
				const form = document.querySelector('form');
				if (form) { const i = document.createElement('input'); i.type='hidden'; i.name='cf-turnstile-response'; i.value=token; form.appendChild(i); }
			}
			if (window.__bbtoolTS && typeof window.__bbtoolTS.callback === 'function') { window.__bbtoolTS.callback(token); }
			return true;
		} catch (e) { return false; }
	}`, token)
	if err != nil {
		return false
	}
	return res.Value.Bool()
}

// solveTurnstileByClick is the original best-effort fallback: click the
// widget's checkbox by screen coordinate and wait briefly for it to verify
// on its own. Only reaches a successful solve on a soft/non-interactive
// widget that was going to pass anyway; kept for the no-solver-configured
// case and documented as such.
func solveTurnstileByClick(page *rod.Page) {
	grace := time.Now().Add(3 * time.Second)
	for time.Now().Before(grace) {
		if _, s := turnstileState(page); s {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	iframe, err := page.Timeout(5 * time.Second).Element(`iframe[src*="challenges.cloudflare.com"], iframe[src*="turnstile" i]`)
	if err != nil || iframe == nil {
		return // widget wrapped so no reachable iframe -- nothing safe to click by coordinate
	}
	if err := iframe.ScrollIntoView(); err != nil {
		return
	}
	shape, err := iframe.Shape()
	if err != nil || shape == nil || len(shape.Quads) == 0 {
		return
	}
	box := shape.Box()
	if box == nil || box.Width <= 0 || box.Height <= 0 {
		return
	}
	offsetX := 30.0
	if box.Width < 60 { // a compact widget -- its checkbox fills most of the width, so aim center
		offsetX = box.Width / 2
	}
	if err := page.Mouse.MoveTo(proto.Point{X: box.X + offsetX, Y: box.Y + box.Height/2}); err != nil {
		return
	}
	_ = page.Mouse.Click(proto.InputMouseButtonLeft, 1)
	deadline := time.Now().Add(turnstileSolveTimeout)
	for {
		if _, s := turnstileState(page); s {
			return
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(400 * time.Millisecond)
	}
}

// captureLoginRequest builds a raw HTTP/1.1 request (the same shape
// rawreq.Capture produces for a plain net/http request) from a go-rod
// intercepted request -- go-rod's hijack API only exposes method/URL/
// headers/body individually (no raw-wire-bytes accessor), so this is
// built by hand, the same approach uploadtest's jsupload.go already
// uses for its own browser-driven captures.
func captureLoginRequest(req *rod.HijackRequest) string {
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

// loginFailureMarkerRe catches common post-submit interstitials that
// remove the password field WITHOUT a successful login having
// happened -- a CAPTCHA/2FA challenge, a lockout notice, or a plain
// "wrong password" error page. Found live as a real false positive:
// none of these re-render a password input either, so password-field-
// gone alone read every one of them as "Login succeeded". Deliberately
// excludes "verification code" and "account locked" -- see
// verificationCodeRe/accountLockedRe below for why those two need a
// separate, narrower check instead of living in this unconditional OR.
var loginFailureMarkerRe = regexp.MustCompile(`(?i)captcha|verify you.?re (a )?human|one-time code|too many (failed )?attempts|incorrect (username|password|email)|invalid (username|password|email|credentials)|wrong password|authentication failed|access denied`)

// verificationCodeRe and accountLockedRe are checked separately from
// loginFailureMarkerRe's unconditional OR, with a surrounding-text
// exclusion (enrollmentContextRe) applied via matchesAsFailureNotEnrollment
// below -- both phrases can legitimately appear on an ALREADY-
// authenticated page (a post-login 2FA-enrollment/security-notice
// banner: "Set up a verification code to secure your account"), so
// matching either unconditionally misclassifies a genuinely successful
// login as a failure. Go's RE2 regexp engine has no lookahead/
// lookbehind (see domxss.go's own two-step restructuring for the
// identical RE2 limitation elsewhere in this project), so this is done
// as an explicit two-step: find the phrase, then separately check a
// short surrounding window of text for enrollment/setup wording before
// counting it as a real failure signal.
var (
	verificationCodeRe  = regexp.MustCompile(`(?i)verification code`)
	accountLockedRe     = regexp.MustCompile(`(?i)account (is )?(temporarily )?locked`)
	enrollmentContextRe = regexp.MustCompile(`(?i)set ?up|enable|turn on|add (a|your)|secure your account`)
)

// enrollmentContextWindow bounds how many characters on either side of
// a verificationCodeRe/accountLockedRe match get checked for enrollment
// wording -- narrow enough that an unrelated "Enable JavaScript" footer
// elsewhere on a genuinely-failed login page can't accidentally suppress
// a real failure signal far away from it.
const enrollmentContextWindow = 40

// matchesAsFailureNotEnrollment reports whether re matches somewhere in
// text that ISN'T immediately surrounded by enrollment/setup wording --
// see verificationCodeRe's own doc comment for why this two-step check
// exists instead of a single regex.
func matchesAsFailureNotEnrollment(re *regexp.Regexp, text string) bool {
	for _, loc := range re.FindAllStringIndex(text, -1) {
		start := loc[0] - enrollmentContextWindow
		if start < 0 {
			start = 0
		}
		end := loc[1] + enrollmentContextWindow
		if end > len(text) {
			end = len(text)
		}
		if !enrollmentContextRe.MatchString(text[start:end]) {
			return true
		}
	}
	return false
}

// isLoginFailureText reports whether text looks like a post-submit
// challenge/lockout/error page rather than a successful login -- see
// loginFailureMarkerRe and verificationCodeRe/accountLockedRe's own doc
// comments for the two different ways a phrase counts here.
func isLoginFailureText(text string) bool {
	return loginFailureMarkerRe.MatchString(text) ||
		matchesAsFailureNotEnrollment(verificationCodeRe, text) ||
		matchesAsFailureNotEnrollment(accountLockedRe, text)
}

// PageBodyText returns page's current visible, rendered text (document.
// body.innerText -- after whatever client-side JS has already run, not
// the raw server-sent HTML a plain HTTP GET would see). Used in-package
// for scanning against isLoginFailureText, and by couponabuse's own
// page-text mining (via scan.go's onPageLoaded) to see banner/marketing
// copy a JS-rendered SPA only ever puts in the DOM, never in its raw
// HTML response. Best-effort: empty string on any error, which simply
// means that check finds nothing rather than failing loudly.
func PageBodyText(page *rod.Page) (string, error) {
	res, err := page.Timeout(2 * time.Second).Eval(`() => document.body ? document.body.innerText : ''`)
	if err != nil {
		return "", err
	}
	return res.Value.String(), nil
}

// waitForLoginOutcome polls (bounded by pageTimeout, polling every
// pollInterval) for the password field to disappear from the page --
// the first-stage success signal attemptLogin uses -- instead of
// trusting one fixed-delay snapshot right after WaitStable. Necessary
// for any SPA whose submit handler does real async work (an API call,
// possibly several chained after it) before updating the DOM/navigating
// away: a single short wait can catch the page mid-flight and misreport
// a genuinely successful login as a rejected one.
//
// Password-field-gone alone is necessary but NOT sufficient, though:
// found live as a real false positive, a CAPTCHA/2FA challenge, a
// lockout notice, or a plain invalid-credentials error page commonly
// removes the password input too, with no login having succeeded at
// all -- every one of those used to be reported as "Login succeeded"
// purely from the field's absence. A stronger requirement (also demand
// the URL change or a new cookie) was tried and rejected: this
// project's OWN test corpus already proves several genuine successes
// that do neither -- a same-URL form POST, a click handler that swaps
// document.body.innerHTML in place, a fetch()-based SPA login with no
// Set-Cookie at all (token kept in memory/localStorage). So instead,
// once the field is gone, this only additionally requires no explicit
// failure/challenge marker in the resulting page's text.
func waitForLoginOutcome(page *rod.Page) (loggedIn bool, detail string) {
	const pollInterval = 250 * time.Millisecond
	deadline := time.Now().Add(loginOutcomeTimeout)
	for {
		stillThere, _, err := page.Timeout(2 * time.Second).Has(`input[type="password"]`)
		if err == nil && !stillThere {
			if text, terr := PageBodyText(page); terr == nil && isLoginFailureText(text) {
				return false, "a challenge/lockout/error page appeared after submitting (CAPTCHA, 2FA, lockout, or an explicit invalid-credentials message) -- not a successful login"
			}
			return true, ""
		}
		if time.Now().After(deadline) {
			return false, ""
		}
		time.Sleep(pollInterval)
	}
}

// httpCookies reads the browser's current cookies for page's origin and
// converts them to net/http cookies, for callers that want a plain
// HTTP client carrying this session afterward.
func httpCookies(page *rod.Page) []*http.Cookie {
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

// HTTPClient builds a plain net/http client for callers (the file-
// upload tester, and every per-page/per-endpoint vulnerability check
// in scan.go) that want to reuse a login established via Login/Crawl
// without driving a browser tab for every single request. Pass nil
// cookies and an empty authHeader for a fully anonymous client.
//
// authHeader replicates a real browser session's own "Authorization"
// header (see CrawlResult.CapturedAuthHeader's own doc comment) --
// alongside cookies, not instead of them, since a real target may use
// either mechanism, both, or neither. Found live (2026-10-14, OWASP
// Juice Shop): its own login sets no cookie at all, authenticating
// every request purely via a "Bearer <token>" Authorization header its
// own frontend code attaches -- before this parameter existed, every
// check built on this client (blindsqli, storedxss, headerxss, xxe,
// ssrf, hostheader, cachepoison, smuggling, lfirce, log4shell,
// ratelimitcheck, errordisclosure, dataexposure, massassign, ...) ran
// completely unauthenticated against such a target, each silently
// misreporting "nothing found" as if that meant "nothing there,"
// rather than "never actually tested as a logged-in user at all."
func HTTPClient(ctx context.Context, cookies []*http.Cookie, forURL string, authHeader string) *http.Client {
	jar, _ := cookiejar.New(nil)
	if len(cookies) > 0 {
		if u, err := url.Parse(forURL); err == nil {
			jar.SetCookies(u, cookies)
		}
	}
	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 4,
	}
	httpproxy.Apply(ctx, transport)
	return &http.Client{
		Jar:     jar,
		Timeout: 15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 8 {
				return http.ErrUseLastResponse
			}
			return nil
		},
		// Always wrapped, even when authHeader is "" right now (the
		// overwhelmingly common case: Login() hasn't returned yet, or
		// this target never uses one at all) -- see RefreshAuthHeader's
		// own doc comment for why: a client built here BEFORE the first
		// real Crawl() pass has ever observed this session's own
		// Authorization header (the ONLY place CapturedAuthHeader ever
		// comes from) still needs a box ready to receive that value once
		// it's known, exactly mirroring this same client's cookie jar's
		// own already-established in-place-refresh capability (see
		// scan.go's refreshAuthClientCookies). An empty box is a true
		// no-op on every request (see authHeaderTransport.RoundTrip).
		Transport: authHeaderTransport{box: &authHeaderBox{header: authHeader}, inner: transport},
	}
}

// authHeaderBox is a small, mutable, concurrency-safe holder for one
// shared "Authorization" header value -- see HTTPClient's own
// Transport field comment for why a client needs this refreshable in
// place rather than fixed at construction time.
type authHeaderBox struct {
	mu     sync.Mutex
	header string
}

func (b *authHeaderBox) get() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.header
}

func (b *authHeaderBox) set(header string) {
	b.mu.Lock()
	b.header = header
	b.mu.Unlock()
}

// authHeaderTransport attaches box's current "Authorization" header
// value to every outgoing request that doesn't already carry its own
// (a check deliberately testing the Authorization header itself, were
// one ever added, must never have its own test value silently
// overwritten) -- see HTTPClient's own authHeader parameter doc
// comment for why this exists at all.
type authHeaderTransport struct {
	box   *authHeaderBox
	inner http.RoundTripper
}

func (t authHeaderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	header := t.box.get()
	if header == "" {
		return t.inner.RoundTrip(req)
	}
	if req.Header.Get("Authorization") == "" {
		req = req.Clone(req.Context())
		req.Header.Set("Authorization", header)
	}
	return t.inner.RoundTrip(req)
}

// RefreshAuthHeader updates client's own "Authorization" header value
// in place -- the authHeader counterpart to calling
// client.Jar.SetCookies again for a rotated cookie (see scan.go's
// refreshAuthClientCookies). Every client HTTPClient builds already
// carries a box ready for this (even one built with authHeader=="" to
// start), so this never needs to rebuild or replace the client itself
// -- any other code already holding a reference to this exact
// *http.Client (the identical reason refreshAuthClientCookies' own doc
// comment gives for mutating the jar in place instead of swapping it)
// sees the refreshed value immediately, too. A safe no-op if client
// wasn't built by this package's own HTTPClient at all.
func RefreshAuthHeader(client *http.Client, authHeader string) {
	if client == nil || authHeader == "" {
		return
	}
	if t, ok := client.Transport.(authHeaderTransport); ok {
		t.box.set(authHeader)
	}
}

// cookieAttributeNames are Set-Cookie RESPONSE-header attribute names --
// never a real cookie's own name. A plain request-style "Cookie: a=1;
// b=2" paste (this function's original, still-supported shape) never
// carries these at all, since a browser strips every attribute before
// it ever shows up in a Request Headers panel. They only appear when
// someone instead copies from the Response Headers panel's "set-cookie"
// entries -- "name=value; expires=...; Max-Age=...; path=...;
// SameSite=...", sometimes with a bare "Secure"/"HttpOnly" flag (no "="
// at all, already harmless -- see the eq<=0 check below).
//
// Found live (2026-10-12): without this, "expires"/"Max-Age"/"path"/
// "SameSite" each got parsed as if it were its OWN separate cookie (a
// fake one literally named "expires" with the date string as its
// value, another named "path", and so on), appended onto the SAME
// Cookie header as the real session cookie. A Laravel-style app (the
// live target this was found against pastes an encrypted XSRF-TOKEN/
// session cookie pair exactly this way) can reject a Cookie header
// polluted with this garbage outright, silently breaking the real
// session the cookie was pasted to establish -- the live symptom was
// "I gave a session cookie, why didn't login happen," with zero error
// anywhere, since nothing here ever treated malformed input as fatal.
var cookieAttributeNames = map[string]bool{
	"expires": true, "max-age": true, "path": true, "domain": true,
	"secure": true, "httponly": true, "samesite": true,
}

// ParseCookieText turns a pasted session cookie -- a browser devtools/
// Burp "Cookie:" REQUEST header value (a single name=value pair, or
// several separated by ";" and/or newlines), or a "set-cookie" RESPONSE
// header value instead (same shape, but trailing attributes like
// "; expires=...; path=...; SameSite=..." ride along after the real
// cookie on the same line) -- into individual cookies bbtool can inject
// directly in place of driving an automated login form (see
// scope.CookieCredential). Tolerates a leading "Cookie:"/"set-cookie"
// label and stray whitespace; silently skips anything that isn't a
// well-formed name=value pair rather than erroring, since this is a
// best-effort parse of whatever a person pastes, not a strict
// cookie-header parser.
func ParseCookieText(raw string) []*http.Cookie {
	var out []*http.Cookie
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if idx := strings.IndexByte(line, ':'); idx != -1 {
			// Strip a leading "Cookie:" (request header) OR "Set-Cookie:"
			// (response header) label. Both are common copy sources -- the
			// trailing Set-Cookie attributes (Path/Expires/HttpOnly/
			// SameSite) that ride along are already dropped below via
			// cookieAttributeNames; without stripping the "Set-Cookie"
			// label too, the first real cookie's NAME would wrongly absorb
			// it ("Set-Cookie: next-auth.session-token"), so the session
			// cookie is never actually sent. The IndexByte finds the label
			// colon, not one inside an Expires date, since the label is
			// always first on the line.
			if lbl := strings.TrimSpace(line[:idx]); strings.EqualFold(lbl, "cookie") || strings.EqualFold(lbl, "set-cookie") {
				line = strings.TrimSpace(line[idx+1:])
			}
		}
		// first marks the one pair per LINE that's the real cookie in a
		// Set-Cookie response-header-style paste -- every pair after it
		// on that SAME line gets checked against cookieAttributeNames
		// before being accepted as a cookie of its own. A plain multi-
		// cookie request-style line ("a=1; b=2") is unaffected: none of
		// its real cookie names realistically collide with an attribute
		// name, so every pair still survives as before.
		first := true
		for _, pair := range strings.Split(line, ";") {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}
			eq := strings.IndexByte(pair, '=')
			if eq <= 0 {
				continue // no "=", or an empty name -- not a usable pair (also catches a bare "Secure"/"HttpOnly" flag)
			}
			name := strings.TrimSpace(pair[:eq])
			value := strings.TrimSpace(pair[eq+1:])
			if name == "" {
				continue
			}
			if !first && cookieAttributeNames[strings.ToLower(name)] {
				continue
			}
			first = false
			out = append(out, &http.Cookie{Name: name, Value: value})
		}
	}
	return out
}
