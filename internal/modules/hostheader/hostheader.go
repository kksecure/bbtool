// Package hostheader tests whether a page's response reflects an
// attacker-controlled Host (or X-Forwarded-Host) header back into a
// redirect Location or the response body -- the base primitive behind
// password-reset-link poisoning (a reset email built from the
// request's Host header points at an attacker's domain) and Host-
// header-based cache poisoning (a shared cache keyed only on the URL
// path stores a response whose body/redirect was built from an
// attacker-chosen Host, then serves that poisoned response to other
// visitors).
//
// For most paths this only inspects the ONE response to a single
// crafted request. The single exception is the X-Forwarded-Host body-
// URL sink: once an attacker-controlled X-Forwarded-Host has already
// been reflected as the HOST of an absolute URL in the body, one
// additional, completely clean (no injected header at all) read-only
// GET is sent to the same URL, and the finding is upgraded to a
// confirmed exploit ONLY if that independent clean response still
// carries the attacker URL -- the decisive second-observer proof that a
// shared cache keyed on the path (but not on X-Forwarded-Host) stored
// and now serves the poisoned response. That extra request injects
// nothing harmful; it merely re-reads what the cache already holds (the
// same second-observer discipline cachepoison.Test uses). A body URL
// built from the REAL Host header is never upgraded -- a shared cache
// keys on Host, so that variant isn't poisonable -- and this never
// triggers a real password-reset email.
//
// Found live (2026-10-01, a real target): the original version of this
// package flagged ANY substring appearance of the injected marker
// anywhere in the response body or Location header -- which a real
// target's own "unknown virtual host"/"Invalid Host header" ERROR page
// satisfies just as easily as a genuine host-driven URL does (the
// error page's whole JOB is to restate whatever Host value was sent
// back to the client), producing a finding that looks identical in
// shape whether the app is vulnerable or just has an ordinary
// diagnostic 400 page -- exactly why a real client couldn't believe
// the PoC. Rewritten around two disciplines instead: (1) a same-
// request BASELINE (the real, unmodified Host) is fetched first, and a
// marker-injected response whose status code doesn't match that
// baseline (the tell-tale sign of a virtual-host-mismatch error page,
// not normal rendering) is discarded outright; (2) a body match is
// only trusted when the marker appears in the SHAPE of an actual URL
// host component (preceded by "//" and followed by a path/quote/
// whitespace boundary -- see sinkURLRe), never a bare substring
// anywhere, so an error message that merely NAMES the bad host in
// prose never qualifies. A redirect whose Location header's own parsed
// Host matches the marker EXACTLY is reported as a confirmed exploit
// (Exploited:true) -- an unambiguous, independently-curlable open
// redirect, not something that needs a human to go verify elsewhere.
package hostheader

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const (
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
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

func randomMarker() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "bbtool-hh-fallback"
	}
	return "bbtool-hh-" + hex.EncodeToString(b) + ".invalid"
}

func newClient(ctx context.Context) *http.Client {
	transport := &http.Transport{}
	httpproxy.Apply(ctx, transport)
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: ratelimit.WrapTransport(ctx, transport),
		// Never follow the redirect -- only its Location header is
		// inspected, so a poisoned Location is never actually visited.
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// vector is one way an attacker-controlled host value reaches the
// server: overriding the actual Host header sent on the wire, or
// setting a header a reverse proxy commonly trusts for URL
// reconstruction without validating it against the real Host.
type vector struct {
	name  string
	apply func(req *http.Request, marker string)
}

var vectors = []vector{
	{"Host header", func(req *http.Request, marker string) { req.Host = marker }},
	{"X-Forwarded-Host header", func(req *http.Request, marker string) { req.Header.Set("X-Forwarded-Host", marker) }},
}

// sinkURLPattern builds a regex requiring marker to appear in the
// SHAPE of a URL's host component -- preceded by "//" (either
// "https://", "http://", or a protocol-relative "//") and followed by
// a real URL-terminating character (a path slash, a quote closing an
// HTML attribute or JSON string, whitespace, a closing bracket/paren,
// or the end of the response). This is what actually distinguishes a
// genuine "the server built a URL out of my attacker-controlled Host"
// finding from an error/diagnostic page that merely restates the bad
// Host value in prose (e.g. "400 Bad Request: unknown host
// bbtool-hh-....invalid") -- the error-page case never has "//"
// immediately before the marker, because it's not being used to build
// a URL at all.
func sinkURLPattern(marker string) *regexp.Regexp {
	return regexp.MustCompile(`//` + regexp.QuoteMeta(marker) + `(?:[/"'\s)>,;]|$)`)
}

// sinkContext returns a short window of body around the first match of
// re, so the finding's own evidence shows the actual exploitable URL
// (e.g. "https://MARKER/reset?token=abc") rather than just the bare
// marker -- the concrete, copy-paste-verifiable proof a client was
// asking for, not an abstract claim.
func sinkContext(body string, re *regexp.Regexp) string {
	loc := re.FindStringIndex(body)
	if loc == nil {
		return ""
	}
	start := loc[0] - 40
	if start < 0 {
		start = 0
	}
	end := loc[1] + 40
	if end > len(body) {
		end = len(body)
	}
	return strings.TrimSpace(body[start:end])
}

// curlRepro renders an exact, independently-runnable curl command
// reproducing the request this finding is based on -- so a client
// doesn't have to trust bbtool's own claim, they can run this one line
// themselves and watch the same response come back.
func curlRepro(pageURL, headerName, marker string) string {
	if headerName == "Host" {
		return fmt.Sprintf("curl -sI -H 'Host: %s' %q", marker, pageURL)
	}
	return fmt.Sprintf("curl -sI -H '%s: %s' %q", headerName, marker, pageURL)
}

// cleanFetchBody sends ONE independent, completely clean request (no
// attacker-controlled header at all) to pageURL and returns its body --
// the second, independent observer used to prove a reflection was
// actually CACHED and is served back to an unrelated request, rather
// than merely echoed to the one poisoned request that set the header.
// This is exactly cachepoison.Test's decisive second-clean-request
// step; it injects nothing, only re-reads whatever the cache in front
// already holds for this URL.
func cleanFetchBody(ctx context.Context, client *http.Client, pageURL string) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
	if err != nil {
		return "", false
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	resp.Body.Close()
	return string(body), true
}

// Test sends pageURL a baseline request (the real, unmodified Host)
// followed by one request per vector carrying a random, distinctive,
// never-real marker host, and reports only the reflections that
// survive both false-positive guards described in the package doc
// comment: a matching status code against the baseline, and a body
// match that is actually URL-shaped (never a bare substring).
//
// client is the caller's own HTTP client -- for an authenticated page
// this MUST be the host's authenticated session client, not a fresh
// anonymous one (same bug shape as blindsqli.Test/reflectedxss.Test's
// own 2026-09-24 fix): a page gated behind login otherwise always
// responds with the same login-redirect regardless of the injected
// marker, masking any real header-injection behavior on the actual
// authenticated page.
func Test(ctx context.Context, client *http.Client, pageURL string, onAttempt func(string)) []Finding {
	u, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}
	marker := randomMarker()

	baselineReq, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
	if err != nil {
		return nil
	}
	baselineResp, err := client.Do(baselineReq)
	if err != nil {
		return nil
	}
	baselineStatus := baselineResp.StatusCode
	io.Copy(io.Discard, io.LimitReader(baselineResp.Body, 128*1024))
	baselineResp.Body.Close()

	sinkRe := sinkURLPattern(marker)

	var out []Finding
	for _, v := range vectors {
		if ctx.Err() != nil {
			break
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
		if err != nil {
			continue
		}
		v.apply(req, marker)

		if onAttempt != nil {
			onAttempt("trying " + v.name + " injection (" + marker + ") at " + u.String())
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		location := resp.Header.Get("Location")
		corsOrigin := resp.Header.Get("Access-Control-Allow-Origin")
		corsCreds := strings.EqualFold(resp.Header.Get("Access-Control-Allow-Credentials"), "true")
		status := resp.StatusCode
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
		resp.Body.Close()
		bodyStr := string(body)
		raw := rawreq.Capture(req)
		repro := curlRepro(pageURL, strings.TrimSuffix(v.name, " header"), marker)

		// Reflected-origin CORS is confirmable independently of the
		// status-code guard below (a CORS preflight/actual response is
		// its own distinct, unambiguous signal) -- reflecting an
		// attacker-chosen Host straight into Access-Control-Allow-
		// Origin, especially alongside Allow-Credentials: true, is a
		// directly exploitable cross-origin credential-theft primitive
		// on its own, not something that needs manual follow-up.
		if corsOrigin != "" && strings.Contains(corsOrigin, marker) {
			sev := SeverityHigh
			exploited := false
			desc := fmt.Sprintf("Sending %s=%s to %s produced a response with Access-Control-Allow-Origin: %s -- "+
				"the server reflects an attacker-chosen Host/Forwarded-Host value straight into its own CORS policy. "+
				"Reproduce: %s -- look for the Access-Control-Allow-Origin header in the reply.", v.name, marker, u.String(), corsOrigin, repro)
			if corsCreds {
				sev = SeverityCritical
				exploited = true
				desc += " Access-Control-Allow-Credentials: true is ALSO set, meaning any attacker-controlled origin can read authenticated responses (cookies included) from this endpoint -- a direct, confirmed cross-origin account-takeover primitive, not something that needs further manual verification."
			}
			out = append(out, Finding{
				Title:       "Host header injection: " + v.name + " reflected into Access-Control-Allow-Origin",
				Severity:    sev,
				Exploited:   exploited,
				Description: desc,
				Evidence:    fmt.Sprintf("Request: %s: %s\nResponse: Access-Control-Allow-Origin: %s\nAccess-Control-Allow-Credentials: %v\nReproduce: %s", v.name, marker, corsOrigin, corsCreds, repro),
				URL:         u.String(), RawRequest: raw,
			})
		}

		// A redirect whose Location's own parsed HOST is the exact
		// marker (not merely a substring somewhere in the URL -- a
		// query parameter or path segment could coincidentally contain
		// it) is an unambiguous, independently-curlable open redirect
		// to an attacker-chosen host: confirmed on its own.
		if location != "" {
			if locURL, err := url.Parse(location); err == nil && locURL.Hostname() == marker {
				out = append(out, Finding{
					Title:    "Host header injection: confirmed open redirect via " + v.name,
					Severity: SeverityHigh, Exploited: true,
					Description: fmt.Sprintf("Sending %s=%s to %s produced an HTTP %d redirect whose Location header's own "+
						"host is exactly that attacker-controlled value: %s. This redirects any real visitor straight to an "+
						"attacker-chosen domain -- confirmed, reproducible with: %s", v.name, marker, u.String(), status, location, repro),
					Evidence: fmt.Sprintf("Location: %s\nReproduce: %s", location, repro),
					URL:      u.String(), RawRequest: raw,
				})
				continue
			}
		}

		// Status-code guard: a marker-injected request that comes back
		// with a DIFFERENT status than the same, otherwise-identical
		// baseline request is the tell-tale sign of a virtual-host-
		// mismatch error/diagnostic page (a 400/404/421/502 "unknown
		// host" response), not the app's normal page render -- see the
		// package doc comment for why this is the real false-positive
		// class this rewrite closes. Skip the body check entirely in
		// that case rather than risk matching that page's own echo of
		// the bad Host value back in its error text.
		if status != baselineStatus {
			continue
		}

		if loc := sinkRe.FindStringIndex(bodyStr); loc != nil {
			ctxSnippet := sinkContext(bodyStr, sinkRe)

			// Second-observer cache-poison confirmation, scoped to the
			// X-Forwarded-Host vector and the URL-SHAPED body sink only.
			//
			// A shared cache keys its entries on the real Host header, so a
			// body URL built from the real req.Host is served only to the
			// one client that sent that Host -- not poisonable, left
			// Exploited:false below. An X-Forwarded-Host-derived URL, by
			// contrast, CAN be cached under a key that ignores that header:
			// send one independent, completely clean request (no
			// X-Forwarded-Host at all, like an unrelated visitor) and only
			// upgrade to a confirmed exploit if that clean response STILL
			// carries the URL-SHAPED marker -- proof the poisoned response
			// was cached and served back, not merely echoed to the request
			// that set the header.
			//
			// The URL-SHAPE guard (sinkRe, not a bare substring) is the
			// discipline cachepoison's own containsMarker does NOT apply,
			// so this stays the specific "attacker Host built an absolute
			// URL" finding (reset-link / canonical-URL poisoning) rather
			// than duplicating cachepoison's generic unkeyed-header report;
			// cachepoison additionally runs only behind the real-cache-
			// poison opt-in, so for the common default scan this is the
			// only second-observer-confirmed coverage of this sink.
			if v.name == "X-Forwarded-Host header" {
				if cleanBody, ok := cleanFetchBody(ctx, client, pageURL); ok && sinkRe.MatchString(cleanBody) {
					cleanSnippet := sinkContext(cleanBody, sinkRe)
					out = append(out, Finding{
						Title:    "Host header injection: " + v.name + " cached and served back as an absolute URL (confirmed cache poisoning)",
						Severity: SeverityCritical, Exploited: true,
						Description: fmt.Sprintf("Sending %s=%s to %s (response status %d, matching the baseline's own %d -- a "+
							"normal page render, not an error page) returned that exact attacker-controlled value used as the HOST "+
							"of an absolute URL in the response body: %q. A SECOND, completely clean request to the same URL (no "+
							"X-Forwarded-Host header at all, exactly like an unrelated visitor) immediately afterward STILL received "+
							"that attacker-controlled URL: %q. That is proof a shared cache/CDN in front of this app keys its entries "+
							"on the path but not on X-Forwarded-Host, while the origin still uses it to build the response -- the "+
							"poisoned response was cached and is now served to every visitor of this URL until the entry expires "+
							"(e.g. a poisoned password-reset/invite link, or an attacker-controlled canonical/asset URL). "+
							"Reproduce: %s", v.name, marker, u.String(), status, baselineStatus, ctxSnippet, cleanSnippet, repro),
						Evidence: fmt.Sprintf("Injected on first request: %s\nStill present in a SEPARATE, clean request's response body (no %s sent): %s\nReproduce: %s", ctxSnippet, v.name, cleanSnippet, repro),
						URL:      u.String(), RawRequest: raw,
					})
					continue
				}
			}

			out = append(out, Finding{
				Title:    "Host header injection: " + v.name + " used to build an absolute URL in the response",
				Severity: SeverityMedium, Exploited: false,
				Description: fmt.Sprintf("Sending %s=%s to %s (response status %d, matching the baseline's own %d -- a "+
					"normal page render, not an error page) returned that exact attacker-controlled value used as the HOST "+
					"of an absolute URL in the response body: %q. If this URL is ever sent in a password-reset/invite email, "+
					"or a shared cache keys responses on path alone, this enables link poisoning or cache poisoning -- "+
					"a second, independent clean request did NOT return the poisoned URL from cache, so this is reported "+
					"unconfirmed: reproduce and inspect the body yourself with: %s", v.name, marker, u.String(), status, baselineStatus, ctxSnippet, repro),
				Evidence: fmt.Sprintf("Found in response body: %s\nReproduce: %s", ctxSnippet, repro),
				URL:      u.String(), RawRequest: raw,
			})
		}
	}
	return out
}
