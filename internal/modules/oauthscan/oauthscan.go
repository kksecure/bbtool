// Package oauthscan does a best-effort look at OAuth 2.0/OIDC
// authorization requests found while crawling: passively flagging the
// implicit flow and a missing state parameter (both visible from the
// authorize URL alone, no request needed), and -- only when the
// authorization endpoint itself is an in-scope host, i.e. a
// self-hosted OAuth/SSO provider rather than a third-party IdP like
// Google/GitHub/Okta, which this never contacts -- a redirect_uri
// tampering probe.
//
// A real OAuth flow can't be completed here (there's no way to get a
// genuine user consent/session for it), so the tampering probe only
// ever inspects a single response's Location header for whether it
// echoes the tampered value back, and never follows that redirect.
// Every result is reported as evidence to verify manually, never as a
// confirmed exploit.
package oauthscan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"bbtool/internal/rawreq"
)

const (
	SeverityInfo   = "info"
	SeverityLow    = "low"
	SeverityMedium = "medium"
)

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

// authorizeParamRe requires both response_type and client_id to be
// present -- either alone is too generic to reliably mean an OAuth/OIDC
// authorization request.
var (
	responseTypeRe = regexp.MustCompile(`[?&]response_type=`)
	clientIDRe     = regexp.MustCompile(`[?&]client_id=`)
	// authorizeURLRe matches an absolute http(s) URL up to the first
	// whitespace/quote/angle-bracket, the same boundary convention
	// cloudstorage/wsscan use for scanning raw page content.
	authorizeURLRe = regexp.MustCompile(`https?://[^\s"'<>\\]+`)
)

// DetectAuthorizeURLs scans content (a page's HTML or a script body)
// for absolute URLs shaped like an OAuth/OIDC authorization request
// (both response_type and client_id present in the query string).
func DetectAuthorizeURLs(content string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range authorizeURLRe.FindAllString(content, -1) {
		m = strings.TrimRight(m, `.,;)]}`)
		if !responseTypeRe.MatchString(m) || !clientIDRe.MatchString(m) {
			continue
		}
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

// AnalyzeAuthorizeURL passively inspects rawURL's own query parameters
// -- no request is sent -- and flags the implicit flow and a missing
// state parameter.
func AnalyzeAuthorizeURL(rawURL, pageRawReq string) []Finding {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	q := u.Query()
	var out []Finding

	if strings.Contains(q.Get("response_type"), "token") {
		out = append(out, Finding{
			Title:    "OAuth authorization request uses the implicit flow",
			Severity: SeverityLow,
			Description: "response_type=" + q.Get("response_type") + " requests the implicit flow, which returns the " +
				"access token directly in the URL fragment (exposed in browser history, referrer headers, and any " +
				"JS on the page) rather than exchanging a one-time code server-side. Deprecated by OAuth 2.1 in favor " +
				"of the authorization-code flow (with PKCE for public clients) -- worth confirming this is still an " +
				"intentional choice for this client.",
			Evidence: rawURL,
			URL:      rawURL, RawRequest: pageRawReq,
		})
	}
	if q.Get("state") == "" {
		out = append(out, Finding{
			Title:    "OAuth authorization request has no state parameter",
			Severity: SeverityMedium,
			Description: "This authorization request carries no state parameter, which is what normally protects the " +
				"OAuth flow's callback (redirect_uri) from CSRF -- without it, an attacker who can trigger their own " +
				"authorization flow and get the victim to visit the resulting callback URL may be able to bind the " +
				"attacker's own account/session to the victim's browser (a login-CSRF variant).",
			Evidence: rawURL,
			URL:      rawURL, RawRequest: pageRawReq,
		})
	}
	return out
}

// CheckRedirectURIValidation is only meaningful -- and should only ever
// be called -- when rawURL's own host is confirmed in-scope by the
// caller (a self-hosted authorization server), since it sends
// additional requests to that same host with redirect_uri tampered.
// Two independent tampering strategies are tried, in order of
// severity: a completely different, attacker-controlled-looking
// ORIGIN first (the original, stronger check), and -- only if that one
// doesn't already confirm a finding -- a same-ORIGIN, different-PATH
// variant (generalized from a real disclosed account-hijack chain
// where redirect_uri validation "permits the entire https://reddit.com
// origin rather than specific endpoints": a narrower, still-real gap,
// since exploiting it needs some OTHER page on that same trusted
// origin that leaks the token, unlike a full cross-origin bypass).
// Neither ever follows the resulting redirect; both only inspect
// whether the Location header echoes the tampered value back
// unchanged, the strongest single signal available without completing
// a real OAuth flow.
func CheckRedirectURIValidation(ctx context.Context, client *http.Client, rawURL string) []Finding {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	original := u.Query().Get("redirect_uri")
	if original == "" {
		return nil
	}

	crossOrigin := "https://bbtool-redirect-validation-test.invalid/callback"
	if f, ok := tryRedirectURITamper(ctx, client, u, crossOrigin,
		"OAuth authorization endpoint does not validate redirect_uri",
		SeverityMedium,
		"an unregistered, attacker-controlled-looking value", true); ok {
		return []Finding{f}
	}

	if sameOriginDifferentPath, ok := withDifferentPath(original); ok {
		if f, ok := tryRedirectURITamper(ctx, client, u, sameOriginDifferentPath,
			"OAuth redirect_uri validation checks only the origin, not the exact path",
			SeverityMedium,
			"the SAME host as the registered redirect_uri, but a different path", false); ok {
			return []Finding{f}
		}
	}

	return []Finding{{
		Title:    "OAuth redirect_uri tampering did not redirect to an unregistered value",
		Severity: SeverityInfo,
		Description: "Resubmitting the authorization request with a tampered redirect_uri (both a different origin " +
			"entirely, and -- if applicable -- the same origin with a different path) did not result in a redirect " +
			"to either tampered value -- no evidence of a redirect_uri validation gap from this check.",
		URL: u.String(),
	}}
}

// CheckOIDCConfiguration fetches the OpenID Connect discovery document for
// the authorization server behind authorizeURL (its
// /.well-known/openid-configuration) and reports hardening weaknesses the
// server itself advertises there. Currently: PKCE "plain" support.
//
// "plain" PKCE (code_challenge == code_verifier, no hashing) gives none of
// PKCE's protection -- an attacker who intercepts the authorization
// request can replay the verifier trivially -- so a server that still
// advertises it alongside S256 lets a client (or a downgrade attacker)
// pick the useless method. RFC 7636 says S256 MUST be used whenever the
// client can, and modern guidance is to drop "plain" entirely. Reported
// LOW (a configuration-hardening gap, honestly not a confirmed exploit:
// whether it's actually reachable depends on the client, and the authorize
// endpoint commonly validates redirect_uri before the method anyway).
// Best-effort: any fetch/parse failure simply yields no finding.
func CheckOIDCConfiguration(ctx context.Context, client *http.Client, authorizeURL string) []Finding {
	u, err := url.Parse(authorizeURL)
	if err != nil || u.Host == "" {
		return nil
	}
	discovery := u.Scheme + "://" + u.Host + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discovery, nil)
	if err != nil {
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil
	}
	var cfg struct {
		Issuer               string   `json:"issuer"`
		CodeChallengeMethods []string `json:"code_challenge_methods_supported"`
	}
	if json.Unmarshal(body, &cfg) != nil {
		return nil
	}
	var hasPlain, hasS256 bool
	for _, m := range cfg.CodeChallengeMethods {
		switch strings.ToUpper(strings.TrimSpace(m)) {
		case "PLAIN":
			hasPlain = true
		case "S256":
			hasS256 = true
		}
	}
	if !hasPlain {
		return nil
	}
	note := ""
	if hasS256 {
		note = " (S256 is also offered, so the secure method exists -- \"plain\" should simply be removed)"
	}
	return []Finding{{
		Title:    "OAuth/OIDC server advertises the insecure PKCE \"plain\" challenge method",
		Severity: SeverityLow,
		Description: "The authorization server's OpenID Connect discovery document advertises \"plain\" in " +
			"code_challenge_methods_supported" + note + ". With \"plain\" PKCE the code_challenge equals the " +
			"code_verifier with no hashing, so it provides none of PKCE's protection -- anyone who can observe the " +
			"authorization request learns the verifier and can replay it. Restrict code_challenge_methods_supported " +
			"to \"S256\" only (RFC 7636 requires S256 whenever the client supports it).",
		Evidence: "code_challenge_methods_supported: [" + strings.Join(cfg.CodeChallengeMethods, ", ") + "] at " + discovery,
		URL:      discovery,
	}}
}

// withDifferentPath returns original with its path replaced by a
// different, fixed path segment ("/bbtool-redirect-validation-test"),
// keeping the same scheme/host/port -- the same-origin counterpart to
// the cross-origin tamper above. ok is false when original doesn't
// parse as an absolute URL with a host, since there's no "same origin"
// to construct a variant of.
func withDifferentPath(original string) (tampered string, ok bool) {
	u, err := url.Parse(original)
	if err != nil || u.Host == "" {
		return "", false
	}
	altPath := "/bbtool-redirect-validation-test"
	if u.Path == altPath {
		altPath = "/bbtool-redirect-validation-test-2" // vanishingly unlikely, but never test a "different" path that's actually identical
	}
	u.Path = altPath
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), true
}

// tryRedirectURITamper resubmits the authorization request at u with
// redirect_uri swapped to tampered, and reports a Finding if the
// response redirects straight to it. exploited controls whether a
// confirmed result is reported as Exploited:true (the cross-origin
// case is a complete bypass on its own; the same-origin-different-path
// case only reveals a narrower precondition, not a directly exploitable
// primitive by itself, so it's reported at Exploited:false with
// language matching that lower bar).
func tryRedirectURITamper(ctx context.Context, client *http.Client, u *url.URL, tampered, title, severity, tamperedDesc string, exploited bool) (Finding, bool) {
	q := u.Query()
	q.Set("redirect_uri", tampered)
	tamperedURL := *u
	tamperedURL.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tamperedURL.String(), nil)
	if err != nil {
		return Finding{}, false
	}
	noRedirectClient := &http.Client{
		Transport: client.Transport,
		Jar:       client.Jar,
		Timeout:   client.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	rawReq := rawreq.Capture(req)
	resp, err := noRedirectClient.Do(req)
	if err != nil {
		return Finding{}, false
	}
	defer resp.Body.Close()

	loc := resp.Header.Get("Location")
	if resp.StatusCode < 300 || resp.StatusCode >= 400 || !strings.HasPrefix(loc, tampered) {
		return Finding{}, false
	}

	impactNote := "an attacker could redirect a victim's authorization code/token to a host they control here; " +
		"completing the full impact (an actual stolen code/token) still needs a real OAuth flow with genuine user " +
		"consent, which this check can't perform."
	if !exploited {
		impactNote = "exploiting this still needs some OTHER page on this same trusted origin that leaks the " +
			"authorization code/token (e.g. a reflected value, an open redirect, or a postMessage/window.name leak) " +
			"-- a real, narrower attack surface than a full cross-origin bypass, but not directly exploitable from " +
			"this check alone."
	}
	return Finding{
		Title:    title,
		Severity: severity, Exploited: exploited,
		Description: "Resubmitting the authorization request at " + u.String() + " with redirect_uri swapped to " +
			tampered + " (" + tamperedDesc + ") got redirected straight to that value (status " + resp.Status +
			", confirmed via the real Location header, not inferred), with no sign the server rejected it. " + impactNote,
		Evidence: "Location: " + loc,
		URL:      u.String(), RawRequest: rawReq,
	}, true
}
