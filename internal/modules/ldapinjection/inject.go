package ldapinjection

import (
	"context"
	"net/http"

	"bbtool/internal/boolinject"
	"bbtool/internal/modules/apischema"
)

// Test discovers LDAP-search injection points on a page (query
// parameters and HTML <form> text/search fields) and runs the shared
// gated boolean oracle on each. All HTTP plumbing and false-positive
// hardening lives in internal/boolinject; this module only supplies the
// LDAP-specific templates and maps a confirmed hit to an LDAP Finding.
func Test(ctx context.Context, client *http.Client, pageURL, body string, onAttempt func(string)) []Finding {
	var out []Finding
	for _, h := range boolinject.Scan(ctx, client, pageURL, body, templates, nil, onAttempt) {
		out = append(out, BuildFinding(h.ParamName, h.PointLabel, h.Template, h.URL, h.RawRequest))
	}
	return out
}

// TestAPIEndpoint runs the same LDAP templates against a JSON/REST API
// endpoint's body fields and query parameters -- the surface Test (HTML
// pages + forms) never reaches, and the most common place a real LDAP
// directory is actually queried from (a JSON login/search API).
func TestAPIEndpoint(ctx context.Context, client *http.Client, baseURL string, ep apischema.Endpoint, onAttempt func(string)) []Finding {
	var out []Finding
	for _, h := range boolinject.ScanAPIEndpoint(ctx, client, baseURL, ep, templates, onAttempt) {
		out = append(out, BuildFinding(h.ParamName, h.PointLabel, h.Template, h.URL, h.RawRequest))
	}
	return out
}
