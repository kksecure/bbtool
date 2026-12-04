// Package demobrowser provides a single, best-effort, purely cosmetic
// visible browser tab that navigates to whatever page bbtool is
// currently testing -- for watching a scan happen live (e.g. for
// teaching/demonstration purposes). Requested directly by the user:
// "jab bhi tum koi sql injection ya xss... test karete ho browser
// open ho jaaye or usko hote huwye mai dekhu" (whenever SQLi/XSS/any
// vulnerability gets tested, a browser should open and let me watch
// it happen), opted into per scan (scope.EnableVisibleBrowserDemo),
// not a process-wide setting the way authcrawl.Configure's own
// visible-browser flag is.
//
// This is deliberately decoupled from every check's real confirmation
// logic: most of bbtool's injection-style checks (blindsqli,
// cmdinjection, ssti, ssrf, nosqli, most of reflectedxss/storedxss)
// send plain HTTP requests via net/http and inspect the response --
// no browser is involved in confirming anything, and none of that
// mechanics changes here. This package only ever best-effort navigates
// a single tab to whatever URL is currently under test, purely so a
// person watching can see real-time progress; if this tab's own
// navigation fails, lags, or the browser isn't available at all, the
// actual scan is completely unaffected -- every call here is fire-
// and-forget.
package demobrowser

import (
	"context"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"

	"bbtool/internal/browserlaunch"
	"bbtool/internal/httpproxy"
	"bbtool/internal/modules/authcrawl"
)

// showTimeout bounds how long a single Show call waits for its
// navigation -- short on purpose: this is cosmetic, never something a
// real check should ever be slowed down waiting on, and Show is always
// called from a goroutine already doing real testing work of its own.
const showTimeout = 5 * time.Second

// Demo wraps one shared, visible browser tab, safe for concurrent use
// -- several of bbtool's own vulnerability-check phases run more than
// one host at a time, and this serializes their navigation calls onto
// the one tab (via mu) rather than racing go-rod's own Page.Navigate
// from multiple goroutines at once.
type Demo struct {
	mu       sync.Mutex
	browser  *rod.Browser
	page     *rod.Page
	launcher *launcher.Launcher // for deleting the temp profile on Close
}

// Launch starts one real, visible (non-headless) Chromium window with
// a single tab. Mirrors authcrawl.Launch's own visible-mode launch
// configuration exactly (proxy handling, leakless off, the
// "no-startup-window" removal a real watchable window needs) -- see
// that function's doc comments for why each of these matters; kept as
// a separate, independent launch here rather than sharing
// authcrawl.Browser's instance, since that one is opened and closed
// per-phase (authcrawl only), while this tab needs to stay alive and
// reusable across every later phase's own vulnerability testing too.
func Launch(ctx context.Context) (*Demo, error) {
	l := browserlaunch.New().Headless(false).Leakless(false).Delete("no-startup-window")
	if bin, ok := launcher.LookPath(); ok {
		// See authcrawl.Launch's identical check for why: avoids go-rod's
		// own auto-download path, whose in-memory unzip step has crashed
		// the whole bbtool process with an out-of-memory fatal error on a
		// machine with no browser already cached.
		l = l.Bin(bin)
	}
	if addr := httpproxy.LauncherProxyAddr(ctx); addr != "" {
		l = l.Proxy(addr).Set("ignore-certificate-errors")
	}
	u, err := browserlaunch.Launch(l)
	if err != nil {
		browserlaunch.Release(l)
		return nil, err
	}
	b := rod.New().ControlURL(u).Context(ctx)
	if err := b.Connect(); err != nil {
		l.Kill()
		browserlaunch.Release(l)
		return nil, err
	}
	page, err := b.Context(ctx).Page(proto.TargetCreateTarget{})
	if err != nil {
		_ = b.Close()
		browserlaunch.Release(l)
		return nil, err
	}
	return &Demo{browser: b, page: page, launcher: l}, nil
}

// Show best-effort navigates the demo tab to targetURL -- a nil
// receiver (a scan that never opted into the demo tab at all) is a
// deliberate, silent no-op, so every call site can call this
// unconditionally rather than nil-checking first. Any navigation
// failure is silently swallowed: this is a cosmetic aid a real check
// never depends on.
//
// authClient, when non-nil and carrying cookies for targetURL's host
// (the same *http.Client every check function in this exact loop
// already uses to fetch/submit against an authenticated host -- see
// scan.go's hostAuthClient), is injected into the demo tab first via
// Page.SetCookies. Found live (2026-09-14): without this, the demo tab
// -- a fresh, cookie-less rod page, wholly separate from bbtool's own
// authenticated *http.Client -- navigated an authenticated page straight
// into that site's login/redirect wall instead of the real page being
// tested, which reads exactly like "the browser opens but the website
// doesn't" for any scan whose interesting pages sit behind a login. This
// is the SAME root cause (a go-rod tab not sharing bbtool's own session)
// authcrawl's own crawl browser already had fixed via Page.SetCookies
// (see authcrawl.NetworkCookieParams) -- it was just never carried over
// to this separate, later-added tab.
func (d *Demo) Show(ctx context.Context, targetURL string, authClient *http.Client) {
	if d == nil || targetURL == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if authClient != nil && authClient.Jar != nil {
		if u, err := url.Parse(targetURL); err == nil {
			if cookies := authClient.Jar.Cookies(u); len(cookies) > 0 {
				_ = d.page.SetCookies(authcrawl.NetworkCookieParams(cookies, targetURL))
			}
		}
	}
	_ = d.page.Context(ctx).Timeout(showTimeout).Navigate(targetURL)
}

// Close shuts down the demo browser. Safe to call on a nil receiver.
func (d *Demo) Close() {
	if d == nil {
		return
	}
	_ = d.browser.Close()
	browserlaunch.Release(d.launcher)
}
