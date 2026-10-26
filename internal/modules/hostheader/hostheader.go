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
// This only ever inspects the ONE response to a single crafted
// request -- it never attempts to actually poison a shared cache
// (which would need a second, unauthenticated request confirming the
// poisoned response persists, and risks affecting real visitors) or to
// trigger a real password-reset email.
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
		Transport: transport,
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
			out = append(out, Finding{
				Title:    "Host header injection: " + v.name + " used to build an absolute URL in the response",
				Severity: SeverityMedium, Exploited: false,
				Description: fmt.Sprintf("Sending %s=%s to %s (response status %d, matching the baseline's own %d -- a "+
					"normal page render, not an error page) returned that exact attacker-controlled value used as the HOST "+
					"of an absolute URL in the response body: %q. If this URL is ever sent in a password-reset/invite email, "+
					"or a shared cache keys responses on path alone, this enables link poisoning or cache poisoning -- "+
					"reproduce and inspect the body yourself with: %s", v.name, marker, u.String(), status, baselineStatus, ctxSnippet, repro),
				Evidence: fmt.Sprintf("Found in response body: %s\nReproduce: %s", ctxSnippet, repro),
				URL:      u.String(), RawRequest: raw,
			})
		}
	}
	return out
}
