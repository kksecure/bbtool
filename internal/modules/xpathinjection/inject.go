package xpathinjection

import (
	"context"
	"net/http"

	"bbtool/internal/boolinject"
	"bbtool/internal/modules/apischema"
)

// Test discovers XPath injection points on a page (query parameters and
// HTML <form> text/search fields) and runs the shared gated boolean
// oracle on each. All HTTP plumbing and FP hardening lives in
// internal/boolinject; this module supplies only the XPath templates and
// maps a confirmed hit to an XPath Finding.
func Test(ctx context.Context, client *http.Client, pageURL, body string, onAttempt func(string)) []Finding {
	var out []Finding
	for _, h := range boolinject.Scan(ctx, client, pageURL, body, templates, nil, onAttempt) {
		out = append(out, BuildFinding(h.ParamName, h.PointLabel, h.Template, h.URL, h.RawRequest))
	}
	return out
}

// TestAPIEndpoint runs the XPath templates against a JSON/REST API
// endpoint's body fields and query parameters -- the surface Test (HTML
// pages + forms) never reaches. XPath-backed auth/search (an XML user
// store queried by a login API) lives there, not in an HTML form.
func TestAPIEndpoint(ctx context.Context, client *http.Client, baseURL string, ep apischema.Endpoint, onAttempt func(string)) []Finding {
	var out []Finding
	for _, h := range boolinject.ScanAPIEndpoint(ctx, client, baseURL, ep, templates, onAttempt) {
		out = append(out, BuildFinding(h.ParamName, h.PointLabel, h.Template, h.URL, h.RawRequest))
	}
	return out
}
