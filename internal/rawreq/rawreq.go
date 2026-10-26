// Package rawreq captures the exact raw HTTP/1.1 wire text of a
// request bbtool sent, so a finding can carry proof of exactly what
// was sent to produce it -- specifically so it can later be replayed
// into Burp Suite's Repeater via Burp's MCP server
// (internal/mcpclient), whose create_repeater_tab tool needs the raw
// request text verbatim.
package rawreq

import (
	"net/http"
	"net/http/httputil"
)

// Capture dumps req (method, path, headers, and body) into raw
// HTTP/1.1 wire format. Safe to call even after req has already been
// sent through an *http.Client -- by the time most callers construct
// a Finding, client.Do has already fully drained req.Body, so this
// re-primes it from req.GetBody first (set automatically by
// http.NewRequest/NewRequestWithContext for the common body types
// this project's modules use: *bytes.Buffer, *bytes.Reader,
// *strings.Reader) -- httputil.DumpRequestOut itself only ever reads
// req.Body directly, never GetBody, so without this priming step a
// request whose body was already sent would dump with an empty body.
// Returns "" if req is nil or dumping fails -- a missing raw request
// is a normal, handled case everywhere this is used (an older
// finding, or a module that hasn't been wired up to capture one), not
// an error.
func Capture(req *http.Request) string {
	if req == nil {
		return ""
	}
	if req.GetBody != nil {
		if b, err := req.GetBody(); err == nil {
			req.Body = b
		}
	}
	raw, err := httputil.DumpRequestOut(req, true)
	if err != nil {
		return ""
	}
	return string(raw)
}

// CaptureWithCookies is like Capture, but first adds cookieJar's
// cookies for req.URL onto req -- needed for a client built with an
// http.CookieJar (cachedeception, storedxss, ...), since a cookie
// jar's cookies are only attached by http.Client.Do internally at
// send time and never appear on req.Header on their own, so a plain
// Capture call on such a request would silently omit the session
// cookie that made the request authenticated in the first place.
func CaptureWithCookies(req *http.Request, jar http.CookieJar) string {
	if req == nil {
		return ""
	}
	if jar != nil {
		for _, c := range jar.Cookies(req.URL) {
			req.AddCookie(c)
		}
	}
	return Capture(req)
}
