// This file covers GraphQL's own CSRF risk shape, distinct from the
// project's existing HTML-<form>-based CSRF check (webenum's
// CheckCSRFProtection): a GraphQL endpoint has no HTML form to inspect
// at all, but if it accepts a query via a GET request or a
// form-urlencoded POST -- both "simple requests" a browser sends
// cross-site with no CORS preflight -- a cookie-authenticated user can
// be made to run an arbitrary query/mutation from any other origin.
package graphqlscan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const csrfProbeQuery = `{__typename}`

// isSuccessfulGraphQLResponse reports whether body looks like a genuine
// executed GraphQL response (has a "data" object) rather than a
// rejection (method-not-allowed, missing-query error, etc.).
func isSuccessfulGraphQLResponse(body []byte) bool {
	var parsed struct {
		Data   json.RawMessage `json:"data"`
		Errors json.RawMessage `json:"errors"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false
	}
	return len(parsed.Data) > 0 && string(parsed.Data) != "null"
}

// anonymousGraphQLSucceeds re-sends method/body/contentType against
// targetURL with a fresh, cookie-less client and reports whether that
// ALSO gets a real, successful GraphQL response. This is the check
// that actually distinguishes a genuine CSRF finding from a fully
// public GraphQL API that intentionally allows anonymous GET/form-POST
// queries (common, often not a bug at all): found live as a real
// false-positive gap -- without this, TestCSRF only ever confirmed the
// authenticated request succeeds, never that an outsider WITHOUT the
// victim's session couldn't already do the identical thing, meaning no
// real session boundary was being crossed.
func anonymousGraphQLSucceeds(ctx context.Context, method, targetURL string, body string, contentType string) bool {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, reader)
	if err != nil {
		return false
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	anonClient := &http.Client{Timeout: 15 * time.Second, Transport: ratelimit.WrapTransport(ctx, nil)}
	resp, err := anonClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
	return isSuccessfulGraphQLResponse(respBody)
}

// TestCSRF checks whether endpointURL executes a real query via a GET
// request and via a form-urlencoded POST -- authClient should carry a
// real authenticated session if one is available, since an endpoint
// that requires auth for anything meaningful is the actual target of a
// CSRF attack (a CSRF finding against a fully anonymous, unauthenticated
// endpoint has no real impact). Only ever GETs/POSTs the harmless
// `{__typename}` query -- no mutation is ever attempted here.
func TestCSRF(ctx context.Context, authClient *http.Client, endpointURL string) []Finding {
	if authClient == nil {
		// No real session to test with -- per the doc comment above, a
		// CSRF finding against a fully anonymous endpoint has no real
		// impact, so there's nothing honest to report by silently
		// falling back to a throwaway anonymous client here.
		return nil
	}
	var out []Finding

	getURL := endpointURL + "?query=" + url.QueryEscape(csrfProbeQuery)
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, getURL, nil); err == nil {
		rawReq := rawreq.Capture(req)
		if resp, err := authClient.Do(req); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
			resp.Body.Close()
			if isSuccessfulGraphQLResponse(body) && !anonymousGraphQLSucceeds(ctx, http.MethodGet, getURL, "", "") {
				out = append(out, Finding{
					Title:    "GraphQL endpoint executes queries via a plain GET request",
					Severity: SeverityMedium, Exploited: true,
					Description: "Sending the query as a GET request's own query string executed successfully with an authenticated " +
						"session -- confirmed by real data in the response, not inferred -- while the SAME request with no session " +
						"at all was rejected, confirming this genuinely requires authentication rather than being intentionally " +
						"public. A GET request is a browser \"simple request\": it can be triggered cross-site (an <img>/<link> tag, " +
						"a top-level navigation) with the victim's cookies attached and no CORS preflight. Any query reachable this " +
						"way -- especially one whose result is exfiltratable (e.g. via an XS-Search/timing side channel) -- is " +
						"CSRF-exploitable against an authenticated user.",
					Evidence: string(body),
					URL:      getURL, RawRequest: rawReq,
				})
			}
		}
	}

	formBody := "query=" + url.QueryEscape(csrfProbeQuery)
	if req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, strings.NewReader(formBody)); err == nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rawReq := rawreq.Capture(req)
		if resp, err := authClient.Do(req); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
			resp.Body.Close()
			formContentType := "application/x-www-form-urlencoded"
			if isSuccessfulGraphQLResponse(body) && !anonymousGraphQLSucceeds(ctx, http.MethodPost, endpointURL, formBody, formContentType) {
				out = append(out, Finding{
					Title:    "GraphQL endpoint executes queries via form-urlencoded POST",
					Severity: SeverityMedium, Exploited: true,
					Description: "Sending the query as a form-urlencoded POST body (Content-Type: application/x-www-form-urlencoded) " +
						"executed successfully with an authenticated session -- confirmed by real data in the response -- while the " +
						"SAME request with no session at all was rejected, confirming this genuinely requires authentication rather " +
						"than being intentionally public. Like the GET case, this is a browser \"simple request\": an ordinary " +
						"cross-site <form> submission carries it with the victim's cookies and no CORS preflight, so any query OR " +
						"MUTATION reachable this way is CSRF-exploitable against an authenticated user unless a separate CSRF token " +
						"is also required and checked.",
					Evidence: string(body),
					URL:      endpointURL, RawRequest: rawReq,
				})
			}
		}
	}

	return out
}
