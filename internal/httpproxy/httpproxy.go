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
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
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
	if u := resolve(ctx); u != nil {
		t.Proxy = http.ProxyURL(u)
	}
}

// NucleiArgs returns the extra nuclei CLI flags needed to route its own
// requests through the effective proxy for ctx, or nil if none is set.
func NucleiArgs(ctx context.Context) []string {
	if u := resolve(ctx); u != nil {
		return []string{"-proxy", u.String()}
	}
	return nil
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
