// This file covers SSRF via the Referer header: some applications log,
// preview-fetch, or otherwise make a server-side request based on the
// (entirely client-controlled) Referer header value -- a distinct
// vector from a query parameter or form field, since it needs no
// visible input at all. Reuses the exact same cloud-metadata and
// file-read signature matching as the parameter-based checks (a
// confirmed content match means the same thing regardless of which
// input carried the payload).
package ssrf

import (
	"context"
	"net/http"

	"bbtool/internal/rawreq"
)

// TestReferer fetches pageURL once per payload with the Referer header
// set to a cloud-metadata or file:// target, checking for the exact
// same real-content signatures the parameter-based checks use. client
// should carry whatever session (if any) is appropriate for pageURL.
func TestReferer(ctx context.Context, client *http.Client, pageURL string, onAttempt func(string)) []Finding {
	if client == nil {
		client = newClient(ctx)
	}
	get := func(refererValue string) (fetchResult, string, error) {
		if onAttempt != nil {
			onAttempt("trying SSRF-via-Referer payload " + refererValue + " at " + pageURL)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
		if err != nil {
			return fetchResult{}, pageURL, err
		}
		req.Header.Set("Referer", refererValue)
		rawReq := rawreq.CaptureWithCookies(req, client.Jar)
		resp, err := client.Do(req)
		if err != nil {
			return fetchResult{}, pageURL, err
		}
		defer resp.Body.Close()
		res, err := readFetchBody(resp, rawReq)
		return res, pageURL, err
	}

	if f := testMetadataParam(ctx, "Referer header", get); f != nil {
		return []Finding{*f}
	}
	if f := testFileReadParam(ctx, "Referer header", get); f != nil {
		return []Finding{*f}
	}
	return nil
}
