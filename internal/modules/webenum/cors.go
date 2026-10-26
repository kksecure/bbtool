package webenum

import (
	"context"
	"net/http"
	"strings"

	"bbtool/internal/rawreq"
)

// corsProbeOrigin is an attacker-controlled-looking origin used only
// to see whether the server reflects an arbitrary Origin back --
// nothing real is hosted here, and no request is ever sent to it.
const corsProbeOrigin = "https://bbtool-cors-probe.invalid"

// CheckCORS sends one extra request to baseURL with corsProbeOrigin as
// the Origin header and inspects the response. analyzeHeaders (in
// headers.go) already flags a literal wildcard
// "Access-Control-Allow-Origin: *"; this catches the more dangerous,
// more common misconfiguration a wildcard check can't see at all:
// dynamically reflecting whatever Origin the request sent, especially
// combined with Access-Control-Allow-Credentials: true, which lets any
// site read this response WITH the victim's cookies attached.
func CheckCORS(ctx context.Context, client *http.Client, baseURL string) []Finding {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Origin", corsProbeOrigin)
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	raw := rawreq.Capture(req)

	acao := resp.Header.Get("Access-Control-Allow-Origin")
	if acao != corsProbeOrigin {
		return nil // doesn't reflect an arbitrary origin -- not this bug
	}
	acacRaw := resp.Header.Get("Access-Control-Allow-Credentials")
	credentialed := strings.EqualFold(strings.TrimSpace(acacRaw), "true")

	title := "CORS reflects an arbitrary Origin"
	severity := SeverityMedium
	exploited := false
	desc := "The server reflects an arbitrary, attacker-chosen Origin (" + corsProbeOrigin + ") back in Access-Control-Allow-Origin, rather than validating it against an allowlist."
	if credentialed {
		title += " with credentials allowed"
		severity = SeverityHigh
		exploited = true
		desc += " It also sets Access-Control-Allow-Credentials: true (confirmed via this real response's own headers, not inferred), so any malicious site can make an authenticated cross-origin request and read the response WITH the victim's cookies attached -- a real cross-origin data theft, not a theoretical one."
	} else {
		desc += " Access-Control-Allow-Credentials is not \"true\", so cookies aren't sent with a cross-origin read of this response -- still worth restricting to a real allowlist, but lower impact than the credentialed case."
	}

	return []Finding{{
		Title:    title,
		Severity: severity, Exploited: exploited,
		Description: desc,
		Evidence:    "Origin: " + corsProbeOrigin + " -> Access-Control-Allow-Origin: " + acao + "; Access-Control-Allow-Credentials: " + acacRaw,
		URL:         baseURL, RawRequest: raw,
	}}
}
