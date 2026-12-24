package webenum

import (
	"net/url"
	"strings"

	"bbtool/internal/modules/probe"
)

// redirectedToDifferentHost reports whether probing this host's root
// landed on a DIFFERENT host after following redirects -- i.e. the host
// serves no content of its own, it just 301/302s elsewhere. The headers
// and cookies probe.Result captured in that case belong to the REDIRECT
// TARGET, not to this host, so attributing header/cookie-hygiene findings
// to this host is both wrong (misattributed to a host that has no content)
// and massively duplicated (confirmed live 2026-11-17: 89 amazon.fr
// subdomains each 301'd to www.amazon.fr, so www.amazon.fr's one set of
// missing-header/cookie findings was reported 89 times, once per
// redirecting subdomain -- 196x "Missing Referrer-Policy", etc.). The
// redirect target is assessed on its own when it is probed directly. A
// same-host redirect (http->https, or to a different path on the SAME
// host) is NOT flagged: the content, and therefore the headers, genuinely
// belong to this host.
//
// The host's own www twin (globe.gov -> www.globe.gov, or the reverse)
// is NOT "different" either: the scan keeps only one of the pair (the
// www/apex dedup, and scope's SingleHostOnly treats them as one site), so
// the twin is never probed on its own -- skipping it here meant the
// site's real headers were never checked at all (globe.gov scan
// 2026-12-04: zero missing-header findings for www.globe.gov).
func redirectedToDifferentHost(res probe.Result) bool {
	if res.FinalURL == "" {
		return false
	}
	u, err := url.Parse(res.FinalURL)
	if err != nil || u.Host == "" {
		return false
	}
	finalHost := u.Host
	if h, _, ok := strings.Cut(finalHost, ":"); ok {
		finalHost = h // drop any :port the final URL carried
	}
	if strings.EqualFold(finalHost, res.Host) {
		return false
	}
	f, h := strings.ToLower(finalHost), strings.ToLower(res.Host)
	return f != "www."+h && h != "www."+f
}

// analyzeHeaders flags missing security headers. These are informational
// by default -- a missing header is a weakened defense-in-depth control,
// not on its own a confirmed vulnerability, so severity stays low unless
// the host also serves HTTPS (where HSTS absence matters more) or the
// missing control is commonly exploited directly (clickjacking via
// missing X-Frame-Options/frame-ancestors).
func analyzeHeaders(res probe.Result) []Finding {
	if !res.Live {
		return nil
	}
	if redirectedToDifferentHost(res) {
		// This host only redirects to another host -- its "headers" are the
		// redirect target's, assessed when that host is probed directly. See
		// redirectedToDifferentHost.
		return nil
	}
	var out []Finding

	has := func(h string) bool { _, ok := res.Headers[h]; return ok }

	if res.Scheme == "https" && !has("Strict-Transport-Security") {
		out = append(out, Finding{
			Title:       "Missing HSTS header",
			Severity:    SeverityLow,
			Description: "The site is served over HTTPS but does not send Strict-Transport-Security, so browsers won't force HTTPS on future visits, leaving room for downgrade/SSL-stripping on untrusted networks.",
			URL:         res.FinalURL, RawRequest: res.RawRequest,
		})
	}

	csp, hasCSP := res.Headers["Content-Security-Policy"]
	cspHeaders := res.CSPHeaders
	if len(cspHeaders) == 0 && hasCSP {
		// res.CSPHeaders is purely additive on probe.Result -- a caller
		// that built a Result without going through probe.Probe (e.g.
		// reconstructing an already-probed host from stored data) may
		// still only have the single collapsed Headers value. Falling
		// back to that preserves the exact pre-fix single-header
		// behavior rather than silently dropping the CSP check.
		cspHeaders = []string{csp}
	}
	xfo, hasXFO := res.Headers["X-Frame-Options"]
	frameProtected := hasXFO && strings.EqualFold(strings.TrimSpace(xfo), "deny") || hasXFO && strings.EqualFold(strings.TrimSpace(xfo), "sameorigin")
	frameProtected = frameProtected || (hasCSP && strings.Contains(strings.ToLower(csp), "frame-ancestors"))
	if !frameProtected {
		out = append(out, Finding{
			Title:       "Missing clickjacking protection",
			Severity:    SeverityLow,
			Description: "No X-Frame-Options or CSP frame-ancestors directive was observed, so the page could potentially be embedded in a malicious iframe for a clickjacking attack, depending on the page's functionality.",
			URL:         res.FinalURL, RawRequest: res.RawRequest,
		})
	}

	if !hasCSP {
		out = append(out, Finding{
			Title:       "Missing Content-Security-Policy",
			Severity:    SeverityInfo,
			Description: "No Content-Security-Policy header was observed. CSP is a defense-in-depth control against XSS and data injection; its absence is not itself a vulnerability but reduces resilience if an injection flaw exists elsewhere.",
			URL:         res.FinalURL, RawRequest: res.RawRequest,
		})
	} else {
		// A PRESENT policy still needs its own directives actively
		// analyzed for real, well-documented gaps -- see cspbypass.go's
		// own doc comment for why this is a separate, active check
		// rather than folded into the bare presence check above.
		out = append(out, CheckCSPBypass(cspHeaders, res.FinalURL, res.RawRequest)...)
	}

	if !has("X-Content-Type-Options") {
		out = append(out, Finding{
			Title:       "Missing X-Content-Type-Options",
			Severity:    SeverityInfo,
			Description: "No X-Content-Type-Options: nosniff header was observed, which could allow browsers to MIME-sniff responses in ways that enable content-type confusion attacks in some legacy browsers.",
			URL:         res.FinalURL, RawRequest: res.RawRequest,
		})
	}

	if !has("Referrer-Policy") {
		out = append(out, Finding{
			Title:       "Missing Referrer-Policy",
			Severity:    SeverityInfo,
			Description: "No Referrer-Policy header was observed. Without one, the browser's default policy may send this page's full URL (including any sensitive query-string values -- a session token, a password-reset link, a search term) to third-party sites via the Referer header on outbound requests/links.",
			URL:         res.FinalURL, RawRequest: res.RawRequest,
		})
	}

	if !has("Permissions-Policy") {
		out = append(out, Finding{
			Title:       "Missing Permissions-Policy",
			Severity:    SeverityInfo,
			Description: "No Permissions-Policy header was observed. This header lets a site opt out of powerful browser features (camera, microphone, geolocation, USB, payment) it doesn't use -- its absence isn't itself a vulnerability, but means an XSS or a compromised third-party script embedded on this page has access to every feature the browser allows by default, with no extra restriction this site could have added.",
			URL:         res.FinalURL, RawRequest: res.RawRequest,
		})
	}

	if cors, ok := res.Headers["Access-Control-Allow-Origin"]; ok && strings.TrimSpace(cors) == "*" {
		out = append(out, Finding{
			Title:       "Permissive CORS policy (Access-Control-Allow-Origin: *)",
			Severity:    SeverityInfo,
			Description: "The response allows cross-origin reads from any origin. This is only a real risk if the endpoint also reflects credentials or serves sensitive, non-public data; verify manually before treating as high severity.",
			Evidence:    "Access-Control-Allow-Origin: " + cors,
			URL:         res.FinalURL, RawRequest: res.RawRequest,
		})
	}

	return out
}

// analyzeCookies flags cookies missing Secure/HttpOnly/SameSite attributes.
func analyzeCookies(res probe.Result) []Finding {
	if !res.Live || len(res.Cookies) == 0 {
		return nil
	}
	if redirectedToDifferentHost(res) {
		// Same reason as analyzeHeaders: these Set-Cookie headers belong to
		// the redirect target host, not this one. See redirectedToDifferentHost.
		return nil
	}
	var out []Finding
	for _, c := range res.Cookies {
		lower := strings.ToLower(c)
		name := c
		if idx := strings.Index(c, "="); idx > 0 {
			name = c[:idx]
		}

		var missing []string
		if res.Scheme == "https" && !strings.Contains(lower, "secure") {
			missing = append(missing, "Secure")
		}
		if !strings.Contains(lower, "httponly") {
			missing = append(missing, "HttpOnly")
		}
		if !strings.Contains(lower, "samesite") {
			missing = append(missing, "SameSite")
		}

		if len(missing) > 0 {
			out = append(out, Finding{
				Title:       "Cookie missing security attribute(s): " + name,
				Severity:    SeverityLow,
				Description: "Cookie '" + name + "' is missing: " + strings.Join(missing, ", ") + ". Depending on the cookie's purpose (session/auth vs. non-sensitive), this can increase exposure to XSS-based theft or CSRF.",
				Evidence:    c,
				URL:         res.FinalURL, RawRequest: res.RawRequest,
			})
		}
	}
	return out
}
