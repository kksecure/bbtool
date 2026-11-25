// Package cachedeception tests for web cache deception: appending a
// static-asset-looking path segment (".css", ".js", ".jpg", ...) after
// an authenticated, personalized page's real path and checking whether
// the application still serves that page's real (personalized)
// content at the deceptive URL -- many routers/frameworks match a
// route regardless of a trailing extension-shaped segment, and a
// shared cache/CDN in front commonly caches by file extension,
// unaware that the URL actually returned dynamic, per-user content.
// If an unauthenticated request to that SAME deceptive URL ALSO gets a
// normal response (rather than being redirected to login the way the
// real path is), that's strong, concrete evidence: the deceptive path
// bypasses whatever normally protects this page.
//
// This never actually poisons a real shared cache (which would need a
// second, different client observing the poisoned response) and never
// sends anything to a third party -- every request here goes straight
// to the target being scanned, and no destructive action is taken.
package cachedeception

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

	"bbtool/internal/httpcheck"
	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const SeverityHigh = "high"

// Finding is one observation from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// deceptiveSuffixes are appended after pageURL's real path -- each
// mimics a static asset a shared cache commonly keys on by extension.
var deceptiveSuffixes = []string{"/nonexistent.css", "/nonexistent.js", "/nonexistent.jpg", ";nonexistent.css", "%2Fnonexistent.css"}

func newClient(ctx context.Context) *http.Client {
	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(ctx, transport)
	return &http.Client{
		Timeout:   15 * time.Second,
		Jar:       jar,
		Transport: ratelimit.WrapTransport(ctx, transport),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

func fetch(ctx context.Context, client *http.Client, u string) (status int, body string, cacheControl string, rawReq string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, "", "", "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", "", "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if err != nil {
		return 0, "", "", "", err
	}
	return resp.StatusCode, string(raw), resp.Header.Get("Cache-Control"), rawreq.CaptureWithCookies(req, client.Jar), nil
}

// looksLikeLoginPage is a light heuristic for "this response is a
// login/auth-wall page, not the real personalized content" -- the
// same password-field signal several other checks in this project
// already use for the same purpose.
func looksLikeLoginPage(body string) bool {
	return strings.Contains(strings.ToLower(body), `type="password"`) || strings.Contains(strings.ToLower(body), "type='password'")
}

// emailTokenRe extracts an email address from a page's body -- a very
// common thing an authenticated/personalized page reflects somewhere
// ("logged in as...", an account settings field, ...) and, critically,
// something a generic/similar-length page of unrelated content (a
// different route entirely that just happens to render at a similar byte
// length) would essentially never coincidentally contain.
var emailTokenRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)

// csrfJSONRe / csrfAttrRe capture a CSRF / XSRF / authenticity /
// session token -- a per-session, high-entropy random string that an
// authenticated page routinely embeds (a <meta> tag, a hidden form
// field, or inline JSON state) and that an unrelated page of similar
// length would never coincidentally contain. A 16+ character value is
// required so a short or dictionary-ish value can never qualify. Two
// shapes are matched: a JSON/attribute `key: "value"` pair, and an
// HTML `name="csrf..." value/content="..."` field (Rails/Django-style).
var (
	csrfJSONRe = regexp.MustCompile(`(?i)(?:csrf[-_]?token|xsrf[-_]?token|authenticity_?token|_csrf|session[-_]?token)["']?\s*[:=]\s*["']([A-Za-z0-9._\-+/=]{16,})["']`)
	csrfAttrRe = regexp.MustCompile(`(?i)name=["'](?:csrf[-_]?token|xsrf[-_]?token|authenticity_?token|_csrf|csrfmiddlewaretoken|session[-_]?token)["'][^>]{0,120}?(?:value|content)=["']([A-Za-z0-9._\-+/=]{16,})["']`)

	// accountIDRe captures a per-user account/user/customer id echoed in
	// the page's own JSON state. A 6+ character value is required so a
	// tiny, coincidental numeric id (a list index, a count) can't match.
	accountIDRe = regexp.MustCompile(`(?i)["'](?:user_?id|account_?id|customer_?id|profile_?id)["']\s*:\s*["']?([A-Za-z0-9_\-]{6,})`)

	// usernameRe captures a username echoed in the page's own JSON state
	// (the lowest-confidence signal, denylisted below against generic
	// role words that aren't actually per-user).
	usernameRe = regexp.MustCompile(`(?i)["'](?:username|user_?name|login|handle)["']\s*:\s*["']([A-Za-z0-9._\-]{4,})["']`)
)

// genericUsernames are values that commonly appear as a STATIC, sitewide
// username-shaped string rather than the logged-in user's own per-user
// identity -- the same false-positive class genericEmailLocalParts
// guards against for email addresses.
var genericUsernames = map[string]bool{
	"admin": true, "administrator": true, "user": true, "guest": true,
	"test": true, "support": true, "example": true, "unknown": true,
	"null": true, "undefined": true, "root": true, "demo": true,
}

// firstSubmatch returns the first capture group of re in body, or "".
func firstSubmatch(re *regexp.Regexp, body string) string {
	m := re.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

// genericEmailLocalParts are local-parts (the part before "@") that
// commonly appear as a STATIC, sitewide address printed on every page
// (a footer "contact us" link, a support banner) rather than the
// logged-in user's own personal address. Found as a real false-
// positive gap: if the genuine authenticated page's only
// personalizedTokenRe match happens to be one of these, it satisfies
// both the SPA-shell bail-out check (which anonymous fetches of the
// undecorated URL would also trivially contain) and the deceptive-path
// confirmation (which only requires the SAME string on both the
// authenticated and anonymous deceptive-path fetches) without the page
// actually containing any real per-user content at all.
var genericEmailLocalParts = map[string]bool{
	"support": true, "contact": true, "info": true, "admin": true,
	"help": true, "sales": true, "noreply": true, "no-reply": true,
	"webmaster": true, "hello": true,
}

// extractPersonalizedToken returns a concrete, identifying, stable per-
// session string found in body, if any -- used to require the SAME real
// personalized content (not just a similar byte length) came back for a
// second request. It tries, in descending order of confidence: a high-
// entropy CSRF/XSRF/authenticity/session token, an email address, a
// per-user account/user id, and finally a username echo. Generic,
// sitewide values that aren't actually per-user (support@ addresses,
// "admin"/"guest" usernames) are rejected rather than treated as proof
// of real personalization. When nothing qualifies it returns ok=false,
// and the caller reports NOTHING -- a length-only match alone is too
// weak to confirm cache deception without a false-positive risk.
func extractPersonalizedToken(body string) (string, bool) {
	// 1. Highest confidence: a per-session CSRF/session token value.
	if tok := firstSubmatch(csrfJSONRe, body); tok != "" {
		return tok, true
	}
	if tok := firstSubmatch(csrfAttrRe, body); tok != "" {
		return tok, true
	}
	// 2. An email address (the original signal), minus generic sitewide
	//    addresses printed identically on every page.
	if m := emailTokenRe.FindString(body); m != "" {
		local, _, ok := strings.Cut(m, "@")
		if !(ok && genericEmailLocalParts[strings.ToLower(local)]) {
			return m, true
		}
	}
	// 3. A per-user account/user id echoed in the page's JSON state.
	if tok := firstSubmatch(accountIDRe, body); tok != "" {
		return tok, true
	}
	// 4. A username echo (lowest confidence; denylisted against generic
	//    role words that aren't actually per-user).
	if tok := firstSubmatch(usernameRe, body); tok != "" && !genericUsernames[strings.ToLower(tok)] {
		return tok, true
	}
	return "", false
}

// Test checks pageURL (fetched with authClient, an authenticated
// session -- a personalized/authenticated page is the whole point,
// there's nothing to deceive on a public one) against each deceptive
// suffix. A deceptive URL is only ever reported when a completely
// separate, unauthenticated client ALSO reaches the same real content
// at it -- concrete proof the deceptive path bypasses whatever
// normally protects this page, not a guess based on cache headers
// alone (an authenticated page having no explicit Cache-Control is far
// too common to mean anything on its own, confirmed by this package's
// own tests catching that exact false-positive during development).
func Test(ctx context.Context, authClient *http.Client, pageURL string, onAttempt func(string)) []Finding {
	if hasNoRealServerPath(pageURL) {
		return nil
	}
	if authClient == nil {
		authClient = newClient(ctx)
	}
	genuineStatus, genuineBody, _, _, err := fetch(ctx, authClient, pageURL)
	if err != nil || genuineStatus < 200 || genuineStatus >= 300 || looksLikeLoginPage(genuineBody) {
		return nil // nothing personalized/authenticated to test here
	}

	// Require a concrete, stable per-session token (a CSRF/session token,
	// an email address, a per-user account id, or a username echo) from
	// the authenticated baseline, and require that SAME token to reappear
	// in both the deceptive-path response and the anonymous one below.
	// A same-length response is NOT proof it's the same real personalized
	// page rather than a generic/similar-length page of unrelated content
	// (a different route entirely) that happens to fall within the 20%
	// length tolerance. When no such token can be extracted, report
	// NOTHING: a length-only match alone is too weak to confirm cache
	// deception without a false-positive risk (a coincidental same-length
	// route would otherwise be reported, and a real one missed).
	genuineToken, haveToken := extractPersonalizedToken(genuineBody)
	if !haveToken {
		return nil
	}

	anonClient := newClient(ctx)

	// Confirm the "authenticated" page actually differs from what an
	// anonymous visitor already sees at this SAME real URL (no
	// deceptive suffix at all) -- found live as a real false-positive
	// path: on a JS-rendered SPA, a plain (non-browser) HTTP fetch of
	// an "authenticated" page is often just the static app-shell (real
	// personalization happens client-side, invisible to this check,
	// which never renders JS). Every deceptive-suffix path then
	// trivially returns that same generic shell, and so does a
	// completely anonymous fetch -- satisfying every check below with
	// nothing ever actually being deceived, since there was no real
	// per-user server-side content difference to begin with. Bail out
	// here rather than reporting a cache-deception bypass for a page
	// that was never actually gated.
	if anonStatus, anonBody, _, _, err := fetch(ctx, anonClient, pageURL); err == nil &&
		anonStatus >= 200 && anonStatus < 300 && !looksLikeLoginPage(anonBody) &&
		closeEnough(len(anonBody), len(genuineBody)) &&
		strings.Contains(anonBody, genuineToken) {
		return nil
	}

	var out []Finding
	for _, suffix := range deceptiveSuffixes {
		if ctx.Err() != nil {
			break
		}
		deceptiveURL := strings.TrimRight(pageURL, "/") + suffix

		if onAttempt != nil {
			onAttempt("trying deceptive path " + deceptiveURL)
		}
		status, body, cacheControl, _, err := fetch(ctx, authClient, deceptiveURL)
		if err != nil || status < 200 || status >= 300 || looksLikeLoginPage(body) {
			continue
		}
		// A WAF/bot-management challenge is routinely served as 200 and
		// can land within closeEnough's own 20% length tolerance of a
		// real page purely by coincidence -- found in the 2026-10-19
		// codebase audit as the same confound class that hit blindsqli/
		// nosqli live that same evening, and this package's own doc
		// comment already documents a real, partially-fixed incident
		// (Juice Shop, 5 false Exploited:true findings) from a
		// structurally similar "two live fetches happened to agree"
		// coincidence.
		if httpcheck.LooksLikeBlockPage(body) || httpcheck.LooksLikeClientRedirect(body) {
			continue
		}
		if !closeEnough(len(body), len(genuineBody)) {
			continue // doesn't look like the same real page -- probably a genuine 404/different route
		}
		if !strings.Contains(body, genuineToken) {
			continue // similar length, but not the SAME real personalized content
		}

		anonStatus, anonBody, _, anonRaw, anonErr := fetch(ctx, anonClient, deceptiveURL)
		if httpcheck.LooksLikeBlockPage(anonBody) || httpcheck.LooksLikeClientRedirect(anonBody) {
			continue
		}
		// The decisive second-observer step: a completely separate,
		// unauthenticated client must reach the SAME real personalized
		// content at the deceptive URL -- proven by the per-session token
		// reappearing, not merely a coincidental same-length response.
		anonAlsoSucceeds := anonErr == nil && anonStatus >= 200 && anonStatus < 300 &&
			!looksLikeLoginPage(anonBody) && closeEnough(len(anonBody), len(genuineBody)) &&
			strings.Contains(anonBody, genuineToken)
		if !anonAlsoSucceeds {
			continue
		}

		out = append(out, Finding{
			Title:    "Web cache deception: authenticated content served at a static-looking path with no auth",
			Severity: SeverityHigh, Exploited: true,
			Description: fmt.Sprintf("Fetching %s (the same personalized page as %s, with a static-asset-looking suffix "+
				"appended) returned the real authenticated content -- and a completely separate, unauthenticated "+
				"session got the SAME content at the identical URL. A shared cache/CDN sitting in front of this app "+
				"that caches by file extension could store this page's response and serve one user's private content "+
				"to any other visitor who requests the same deceptive path.",
				deceptiveURL, pageURL),
			Evidence: "Cache-Control: " + cacheControl,
			// The ANONYMOUS request is what's captured, not the
			// authenticated one used to establish the baseline -- it's
			// the one that actually proves the bug (no auth needed).
			URL: deceptiveURL, RawRequest: anonRaw,
		})
	}
	return out
}

// hasNoRealServerPath reports whether pageURL has no real server-side
// resource path to speak of -- a bare "/" (or empty path) with no query
// string, which is exactly what any client-side-only, hash-fragment
// route on a single-page app resolves to on the wire (an HTTP request
// never includes the URL fragment -- RFC 3986 -- so
// "https://example.com/#/account" and "https://example.com/#/login"
// are the IDENTICAL request, "GET /", as far as the server is
// concerned). This check's entire premise -- a genuinely personalized,
// authenticated SERVER response at pageURL's own path, versus a
// generic one at some OTHER path -- cannot hold for such a page: there
// is no distinguishing server-side resource behind it to leak in the
// first place, only the site's one static app shell, identical for
// every hash route including the login page itself.
//
// Found live (2026-10-08, OWASP Juice Shop): without this, the
// existing runtime "SPA shell" bail-out a few lines below (fetch
// pageURL anonymously, compare against the authenticated fetch) is
// still only as reliable as two separate live HTTP round-trips to a
// real target happening to agree -- under heavy concurrent load from
// this same scan's own other phases (the target was seconds from an
// OOM crash when this was caught), that comparison can line up by
// coincidence and let 5 "Web cache deception" findings through,
// Severity: High, Exploited: true, for a page -- http://.../#/contact
// -- whose own captured RawRequest proved it was really just "GET /
// HTTP/1.1": nothing was ever deceived, because nothing distinguishing
// was ever requested. A structural, pre-request check on the URL
// itself can't be fooled by server load or timing the way a live
// content comparison can -- it never depends on what the target
// happens to answer at all.
func hasNoRealServerPath(pageURL string) bool {
	u, err := url.Parse(pageURL)
	if err != nil {
		return false // malformed -- let the normal fetch path surface that
	}
	return (u.Path == "" || u.Path == "/") && u.RawQuery == ""
}

func closeEnough(a, b int) bool {
	if b == 0 {
		return a == 0
	}
	diff := a - b
	if diff < 0 {
		diff = -diff
	}
	return float64(diff) <= 0.2*float64(b)
}
