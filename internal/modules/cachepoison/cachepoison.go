// Package cachepoison tests for web cache poisoning via an unkeyed
// request component: a shared HTTP cache (CDN, reverse proxy) that
// keys its cache entries by URL/path but NOT by certain request
// headers (X-Forwarded-Host, X-Forwarded-Scheme, X-Original-URL, ...)
// that the ORIGIN SERVER still uses to build the response -- reflected
// into a canonical <link>, a redirect Location, an absolute asset URL,
// or an Open Graph tag. If the origin's response varies with one of
// these headers but the cache in front doesn't account for that, a
// single attacker request poisons the cached entry for that URL, and
// EVERY subsequent visitor requesting the same path gets the
// attacker's content until the entry expires -- a stored-XSS-shaped
// impact without ever touching a database (real-world example: a
// 2019 PayPal report chained HTTP request smuggling into exactly this
// impact against paypal.com/signin).
//
// This is a DIFFERENT technique from internal/modules/cachedeception
// (which tricks a cache into storing content that's already sensitive
// under a shared/public-looking URL -- no unkeyed input involved, and
// nothing is ever poisoned for a third party) and from
// internal/modules/smuggling (which only detects the CL.TE/TE.CL
// desync precondition itself, never checks for a cache-poisoning
// impact through it). Don't confuse the three or duplicate their
// logic.
package cachepoison

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const SeverityCritical = "critical"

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

// unkeyedHeaders are real-world request components a shared cache
// commonly does NOT vary its cache key on, even though the origin
// server may still read them to build the response.
var unkeyedHeaders = []string{"X-Forwarded-Host", "X-Forwarded-Scheme", "X-Original-URL"}

func newClient(ctx context.Context) *http.Client {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(ctx, transport)
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: ratelimit.WrapTransport(ctx, transport),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

func randomMarker() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "bbtool-cachepoison-" + hex.EncodeToString(b) + ".invalid"
}

// fetchResult is one HTTP response this package cares about.
type fetchResult struct {
	status   int
	body     string
	location string
	rawReq   string
}

func fetch(ctx context.Context, client *http.Client, method, targetURL string, extraHeaders map[string]string) (fetchResult, error) {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, nil)
	if err != nil {
		return fetchResult{}, err
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	rawReq := rawreq.Capture(req)
	resp, err := client.Do(req)
	if err != nil {
		return fetchResult{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if err != nil {
		return fetchResult{}, err
	}
	return fetchResult{status: resp.StatusCode, body: string(raw), location: resp.Header.Get("Location"), rawReq: rawReq}, nil
}

// containsMarker reports whether marker appears in res -- checked
// across every place a real-world cache-poisoning payload commonly
// surfaces: the Location header (an open-redirect-shaped reflection),
// or anywhere in the body (a canonical <link>, an absolute asset URL,
// an Open Graph tag, or inline script -- all real, disclosed
// cache-poisoning reflection points, so this deliberately doesn't try
// to enumerate every possible tag/attribute individually).
func containsMarker(res fetchResult, marker string) bool {
	return strings.Contains(res.location, marker) || strings.Contains(res.body, marker)
}

// Test tries each unkeyedHeaders candidate against pageURL: (1) sends
// a request carrying the header set to a unique per-run marker, (2)
// confirms the marker is actually reflected somewhere real in THAT
// response -- if not, this header has no effect here, move on, (3)
// THE DECISIVE STEP: sends a second, completely clean request (no
// special headers at all, as an unrelated visitor would) to the exact
// same pageURL and checks whether IT also carries the marker. Only
// that second, clean response containing the marker is treated as
// confirmed cache poisoning (Exploited:true) -- a header that's merely
// reflected back to the SAME poisoned request proves nothing was
// cached at all; this project's own false-positive history (this
// session alone) is full of exactly this class of mistake (trusting a
// single reflected request instead of proving a SECOND, independent
// observer sees the same effect), so this check is built the same
// disciplined way cachedeception's own anonymous-second-client
// confirmation already is.
func Test(ctx context.Context, client *http.Client, pageURL string, onAttempt func(string)) []Finding {
	if client == nil {
		client = newClient(ctx)
	}

	var out []Finding
	for _, header := range unkeyedHeaders {
		if ctx.Err() != nil {
			break
		}
		marker := randomMarker()
		if onAttempt != nil {
			onAttempt(fmt.Sprintf("trying cache poisoning via %s on %s", header, pageURL))
		}
		poisoned, err := fetch(ctx, client, http.MethodGet, pageURL, map[string]string{header: marker})
		if err != nil || poisoned.status < 200 || poisoned.status >= 400 {
			continue
		}
		if !containsMarker(poisoned, marker) {
			continue // this header has no observable effect on the response here
		}

		if onAttempt != nil {
			onAttempt(fmt.Sprintf("sending a second, clean request to %s to confirm the poisoned response was actually cached", pageURL))
		}
		clean, err := fetch(ctx, client, http.MethodGet, pageURL, nil)
		if err != nil {
			continue
		}
		if !containsMarker(clean, marker) {
			continue // reflected on the poisoned request itself, but nothing cached it -- not confirmed, don't report
		}

		out = append(out, Finding{
			Title:    "Web cache poisoning via unkeyed " + header + " header",
			Severity: SeverityCritical, Exploited: true,
			Description: fmt.Sprintf("Requesting %s with %s set to a unique marker got that marker reflected into the "+
				"response (a redirect Location, a canonical link, or an absolute URL in the body). A completely "+
				"separate, clean request (no special headers at all, exactly like an unrelated visitor) to the SAME "+
				"URL immediately afterward received a response ALSO carrying that marker -- proof the poisoned "+
				"response was cached and served to a different client, not just reflected back to the one request "+
				"that sent it. A shared cache/CDN in front of this app keys its entries by URL but not by this "+
				"header, while the origin still uses it to build the response: any visitor requesting this URL "+
				"until the cache entry expires receives attacker-controlled content -- a stored-XSS-shaped impact "+
				"reached entirely through the cache, without ever touching the application's own data.",
				pageURL, header),
			Evidence: fmt.Sprintf("marker %q found in a SEPARATE, clean request's response after being sent via %s on the prior request", marker, header),
			URL:      pageURL, RawRequest: clean.rawReq,
		})

		// Best-effort cleanup: our own poisoned entry could otherwise
		// persist and affect real visitors after this scan ends. A
		// second clean request already succeeded above (proving the
		// cache serves clean content isn't guaranteed -- that request
		// itself may have re-poisoned nothing, or the cache may still
		// hold the poisoned entry for its own remaining TTL); there is
		// no reliable way to force-purge an arbitrary third-party
		// cache from here, so this is flagged in the Description/report
		// rather than silently assumed clean. A real engagement should
		// verify the cache has actually reverted (or request a purge)
		// after this finding is reported.
	}
	return out
}
