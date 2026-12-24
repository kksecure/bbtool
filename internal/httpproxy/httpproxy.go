// Package httpproxy lets every outbound request bbtool's active-
// testing/exploitation code sends optionally route through a local
// intercepting proxy (Burp Suite, ZAP, mitmproxy, ...), so a person
// running bbtool can watch every exploit/verification request it sends
// in real time.
//
// The one deliberate exception is the browser authcrawl drives for
// login/crawling (see authcrawl.Launch): a full page load is dozens of
// individual requests, each paying a real proxy's own interception
// overhead, which measured out to turning a near-instant page load
// into 30-90+ seconds per page once multiplied across every
// script/image/XHR a page makes -- across many hosts that reads as the
// whole crawl phase being "stuck." Nothing meaningful is lost by
// skipping it there: HtoH-E (sqlmap) and "Send to Repeater" both use
// entirely separate mechanisms from this package.
//
// This is a process-wide default only (Configure, set once at startup
// via BBTOOL_PROXY, the same env-var pattern as
// dorking.Configure/wpscan.Configure/authcrawl.Configure). A per-scan
// override used to exist too (a "Burp Proxy address" New Scan field,
// context-carried so concurrent scans couldn't clobber each other's
// traffic), but routing every request of a scan through a proxy adds
// real per-request latency -- severe enough on a scan with a large
// target list (headless template checks load every JS/CSS/image
// resource on a page too) that it made scans take dramatically longer,
// so it was removed as a scan-level option; ctx is still threaded
// through every function below (every module's newClient(ctx) already
// calls these) purely so a future per-scan override could be
// reintroduced without re-touching every module's call sites, not
// because ctx affects anything today.
//
// Every module this is wired into already sets InsecureSkipVerify on
// its TLS config (recon/exploitation traffic against targets whose
// certs may be self-signed or simply untrusted), which is also exactly
// what's needed to transparently intercept HTTPS through a proxy like
// Burp without separately importing its CA certificate.
package httpproxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"

	"bbtool/internal/livetap"
)

var defaultProxyURL *url.URL

// Configure parses raw (e.g. "http://127.0.0.1:8081") as the
// process-wide default proxy. Pass "" to disable (the default).
func Configure(raw string) error {
	if raw == "" {
		defaultProxyURL = nil
		return nil
	}
	u, err := parse(raw)
	if err != nil {
		return err
	}
	defaultProxyURL = u
	return nil
}

func parse(raw string) (*url.URL, error) {
	// A bare "host:port" (how a proxy listener address is normally
	// written and copy-pasted -- Burp's own "Server host"/"Server port"
	// fields, its Proxy listener list, etc.) has no scheme for
	// url.Parse to recognize, so it either errors or gets misparsed as
	// a relative path. Default to "http://" -- the proxy itself is
	// almost always plain HTTP (it CONNECT-tunnels/intercepts HTTPS
	// traffic to the real target, but talking to the proxy listener
	// itself over http:// is the standard convention, same as Burp's
	// own default and every other tool's --proxy flag).
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("httpproxy: invalid proxy address %q: %w", raw, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("httpproxy: proxy URL %q must include a scheme and host, e.g. http://127.0.0.1:8081", raw)
	}
	return u, nil
}

// resolve returns the process-wide default proxy, if any. Takes ctx
// for signature-compatibility with every existing call site (see the
// package doc comment) even though it's currently unused.
func resolve(_ context.Context) *url.URL {
	return defaultProxyURL
}

// Configured reports whether a proxy applies for ctx (its own
// override, or the process-wide default).
func Configured(ctx context.Context) bool { return resolve(ctx) != nil }

// URL returns the effective proxy's string form for ctx, or "" if none.
func URL(ctx context.Context) string {
	if u := resolve(ctx); u != nil {
		return u.String()
	}
	return ""
}

// Apply sets t.Proxy to the effective proxy for ctx (its own
// per-scan override if WithProxy was used on it, else the process-wide
// default), if any. Every plain net/http-based module in bbtool that
// builds its own *http.Transport calls this right after constructing
// it.
func Apply(ctx context.Context, t *http.Transport) {
	if tap := tapFrom(ctx); tap != nil {
		applyTap(tap, resolve(ctx), t)
		return
	}
	if u := resolve(ctx); u != nil {
		t.Proxy = http.ProxyURL(u)
	}
}

// NucleiArgs returns the extra nuclei CLI flags needed to route its own
// requests through the effective proxy for ctx, or nil if none is set.
// With the scan's Live Tap active, nuclei goes through the tap (which
// itself chains to the configured proxy, if any).
func NucleiArgs(ctx context.Context) []string {
	if u := toolTapURL(ctx, "nuclei"); u != "" {
		return []string{"-proxy", u}
	}
	if u := resolve(ctx); u != nil {
		return []string{"-proxy", u.String()}
	}
	return nil
}

// ToolProxyURL returns the proxy an external tool (sqlmap, wpscan)
// should use for ctx: the scan's Live Tap (a listener dedicated to
// label, so no credentials are needed) when active, else the
// configured proxy, else "".
func ToolProxyURL(ctx context.Context, label string) string {
	if u := toolTapURL(ctx, label); u != "" {
		return u
	}
	return URL(ctx)
}

// BrowserTapURL returns the scan's Live Tap listener for a browser
// bbtool drives itself (the authenticated crawl), so every page, XHR
// and the session cookie it sends are recorded like any other module's
// traffic -- without it the Live pane never showed the crawl at all, and
// whether the crawl was really logged in couldn't be checked. "" when no
// tap is active, or when a real proxy (BBTOOL_PROXY / Burp) is
// configured: the tap would chain through it, and that proxy's
// per-request overhead is exactly what the crawl browser deliberately
// avoids (see authcrawl.Launch).
func BrowserTapURL(ctx context.Context, label string) string {
	if Configured(ctx) {
		return ""
	}
	return toolTapURL(ctx, label)
}

func toolTapURL(ctx context.Context, label string) string {
	tap := tapFrom(ctx)
	if !tap.Active() {
		return ""
	}
	u, err := tap.ToolProxyURL(label)
	if err != nil {
		return ""
	}
	return u.String()
}

type tapKey struct{}

// WithTap returns ctx carrying the scan's Live Tap: every transport
// Apply()'d with it (and nuclei/sqlmap/wpscan) records its traffic
// there for the live UI. Configured/URL deliberately keep describing
// only the real (BBTOOL_PROXY) proxy -- probe/takeover change their DNS
// behaviour based on that, and the tap resolves DNS exactly like a
// direct connection would.
func WithTap(ctx context.Context, tap *livetap.Tap) context.Context {
	if tap == nil {
		return ctx
	}
	return context.WithValue(ctx, tapKey{}, tap)
}

func tapFrom(ctx context.Context) *livetap.Tap {
	if ctx == nil {
		return nil
	}
	t, _ := ctx.Value(tapKey{}).(*livetap.Tap)
	return t
}

// tunnelOnlyModules never get their HTTPS decrypted by the tap: they
// read the real server certificate from the response (resp.TLS) and
// would otherwise see the tap's own leaf certificate instead.
var tunnelOnlyModules = map[string]bool{
	"probe": true,
}

// applyTap routes t through the Live Tap, decided per request (not at
// construction) so the tap honours whatever TLS config the transport
// ends up with, and falls back to the normal proxy (or direct) once
// the tap has stopped.
//
// TLS fidelity: a transport that skips verification is decrypted with
// the upstream leg skipping too (same as Burp). One that verifies gets
// the tap CA added to its roots, and the tap then verifies the REAL
// upstream certificate itself -- an invalid target cert still fails.
// A transport whose roots the tap can't vouch for (custom RootCAs set
// by the module) is blind-tunnelled, never decrypted.
func applyTap(tap *livetap.Tap, fallback *url.URL, t *http.Transport) {
	pool := tap.RootCAs()
	if cfg := t.TLSClientConfig; cfg == nil {
		t.TLSClientConfig = &tls.Config{RootCAs: pool}
	} else if !cfg.InsecureSkipVerify && cfg.RootCAs == nil {
		c := cfg.Clone()
		c.RootCAs = pool
		t.TLSClientConfig = c
	}
	t.Proxy = func(req *http.Request) (*url.URL, error) {
		if !tap.Active() {
			return fallback, nil
		}
		label := callerModule()
		mode := livetap.ModeMITM
		if req.URL.Scheme == "https" {
			cfg := t.TLSClientConfig
			switch {
			case tunnelOnlyModules[label]:
				mode = livetap.ModeTunnel
			case cfg != nil && cfg.InsecureSkipVerify:
				mode = livetap.ModeMITM
			case cfg != nil && cfg.RootCAs == pool:
				mode = livetap.ModeVerify
			default:
				mode = livetap.ModeTunnel
			}
		}
		return tap.ProxyURL(label, mode), nil
	}
}

const (
	modulePkgPrefix = "bbtool/internal/modules/"
	scanPkgPrefix   = "bbtool/internal/scan."
)

// callerModule names the bbtool module that is sending the current
// request, read from the call stack (Transport.Proxy runs on the
// goroutine that called Client.Do). The OUTERMOST module frame wins --
// scan -> storedxss -> (shared helper module) -> Do is storedxss's
// request. Requests made by the scan orchestrator itself are "scan".
// No call site has to pass anything, so every module -- including ones
// added later -- is labelled automatically.
func callerModule() string {
	var pcs [64]uintptr
	n := runtime.Callers(3, pcs[:])
	frames := runtime.CallersFrames(pcs[:n])
	label := ""
	sawScan := false
	for {
		f, more := frames.Next()
		if m := moduleOfFunc(f.Function); m != "" {
			label = m
		} else if strings.HasPrefix(f.Function, scanPkgPrefix) {
			sawScan = true
		}
		if !more {
			break
		}
	}
	switch {
	case label != "":
		return label
	case sawScan:
		return "scan"
	default:
		return "other"
	}
}

// moduleOfFunc maps "bbtool/internal/modules/ssti.Test.func1" -> "ssti".
func moduleOfFunc(fn string) string {
	rest, ok := strings.CutPrefix(fn, modulePkgPrefix)
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, "./"); i > 0 {
		return rest[:i]
	}
	return rest
}

// CheckReachable reports whether the process-wide default proxy (if
// any) is actually accepting TCP connections right now. Found live:
// BBTOOL_PROXY pointed at a port nothing was listening on (Burp not
// running), and every module below silently routed its requests into
// that dead proxy -- every probe/webenum/authcrawl/nuclei request
// failed with a generic connection error indistinguishable from the
// target itself being down, which read as an entire scan (or the whole
// tool) being "stuck"/producing nothing, when actually every request
// was failing before it ever left the machine. Returns true with no
// error when no proxy is configured at all (nothing to check).
func CheckReachable() (ok bool, err error) {
	u := defaultProxyURL
	if u == nil {
		return true, nil
	}
	conn, dialErr := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if dialErr != nil {
		return false, dialErr
	}
	_ = conn.Close()
	return true, nil
}

// LauncherProxyAddr returns the value to pass to go-rod's
// launcher.Proxy (sets Chrome's --proxy-server flag) for the browser
// bbtool drives for login/crawl, or "" if no proxy applies for ctx.
func LauncherProxyAddr(ctx context.Context) string {
	if u := resolve(ctx); u != nil {
		return u.String()
	}
	return ""
}
