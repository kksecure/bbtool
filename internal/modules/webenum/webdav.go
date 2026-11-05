package webenum

import (
	"context"
	"io"
	"net/http"
	"strings"

	"bbtool/internal/rawreq"
)

// riskyDAVMethods are WebDAV methods whose presence materially widens
// the attack surface beyond read-only property enumeration -- any of
// them, if genuinely reachable, allows writing/moving/deleting content
// on the server (a direct path to webshell upload or defacement).
var riskyDAVMethods = []string{"PUT", "DELETE", "MOVE", "COPY", "MKCOL", "PROPPATCH", "LOCK"}

// CheckWebDAV detects an enabled WebDAV surface on baseURL. The decisive,
// FP-safe signal is a PROPFIND request that returns 207 Multi-Status with
// a WebDAV <multistatus> XML body -- the protocol's own response shape,
// which no ordinary HTTP endpoint produces by accident (a non-WebDAV
// server answers PROPFIND with 400/405/501, never 207 + multistatus). An
// OPTIONS Allow/DAV header is used only as CORROBORATION of which write
// methods are advertised, never as the sole signal: some servers list
// methods in Allow that they don't actually implement, so the Allow
// header alone could overclaim.
//
// Severity rises to Medium when a write/move method (PUT/DELETE/MOVE/
// COPY/MKCOL/PROPPATCH/LOCK) is advertised on the confirmed-live WebDAV
// handler; a read-only (PROPFIND-only) surface is Low. This never
// attempts an actual write -- that would be an effectful, unauthorized
// change to the target -- so the finding is reported as a surface for
// manual exploitation (Exploited:false), not a confirmed file write.
func CheckWebDAV(ctx context.Context, client *http.Client, baseURL string) []Finding {
	base := strings.TrimRight(baseURL, "/") + "/"

	// A minimal, read-only PROPFIND (Depth: 0, just resourcetype) -- asks
	// the server to describe this one resource's WebDAV properties and
	// nothing more. Only a real WebDAV handler answers 207 + multistatus.
	body := `<?xml version="1.0" encoding="utf-8"?>` +
		`<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>`
	propReq, err := http.NewRequestWithContext(ctx, "PROPFIND", base, strings.NewReader(body))
	if err != nil {
		return nil
	}
	propReq.Header.Set("Depth", "0")
	propReq.Header.Set("Content-Type", "application/xml")
	resp, err := client.Do(propReq)
	if err != nil {
		return nil
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	resp.Body.Close()
	if !isWebDAVMultistatus(resp.StatusCode, string(respBody)) {
		return nil // no real WebDAV handler here
	}

	// Corroborate and enumerate the advertised method set via OPTIONS.
	allow, davHeader := "", ""
	if optReq, oerr := http.NewRequestWithContext(ctx, http.MethodOptions, base, nil); oerr == nil {
		if optResp, derr := client.Do(optReq); derr == nil {
			allow = strings.ToUpper(optResp.Header.Get("Allow") + "," + optResp.Header.Get("Public"))
			davHeader = optResp.Header.Get("DAV")
			io.Copy(io.Discard, io.LimitReader(optResp.Body, 1))
			optResp.Body.Close()
		}
	}
	var writeMethods []string
	for _, m := range riskyDAVMethods {
		if strings.Contains(allow, m) {
			writeMethods = append(writeMethods, m)
		}
	}

	severity := SeverityLow
	impact := "Read-only WebDAV access (PROPFIND) is confirmed, so directory and file-property enumeration over WebDAV is possible."
	if len(writeMethods) > 0 {
		severity = SeverityMedium
		impact = "The server advertises write/move WebDAV method(s) (" + strings.Join(writeMethods, ", ") +
			") on this confirmed-live WebDAV handler. If any are genuinely reachable without authentication, this allows arbitrary file upload (PUT), deletion, or move/copy -- a direct route to uploading a webshell or tampering with served content. Verify each method's authorization manually (this check never attempts an actual write)."
	}

	return []Finding{{
		Title:    "WebDAV enabled at " + base,
		Severity: severity,
		Description: "A PROPFIND request to " + base + " returned 207 Multi-Status with a WebDAV <multistatus> body -- an unmistakable sign of a live WebDAV handler, not an ordinary HTTP endpoint. " + impact +
			" Disable WebDAV where it is not required, or restrict the write/move methods to authenticated users.",
		Evidence:   "PROPFIND " + base + " -> HTTP 207 Multi-Status (DAV:multistatus body); OPTIONS Allow: " + strings.TrimSpace(strings.Trim(allow, ",")) + "; DAV: " + davHeader,
		URL:        base,
		RawRequest: rawreq.Capture(propReq),
		Exploited:  false,
	}}
}

// isWebDAVMultistatus reports whether a response is the WebDAV protocol's
// own 207 Multi-Status: status 207 AND a body carrying the DAV
// <multistatus> root element. Both are required -- a bare 207 with
// unrelated content, or a 200 page that merely contains the word
// "multistatus", never qualifies.
func isWebDAVMultistatus(status int, body string) bool {
	if status != http.StatusMultiStatus { // 207
		return false
	}
	b := strings.ToLower(body)
	return strings.Contains(b, "multistatus") && (strings.Contains(b, "dav:") || strings.Contains(b, "xmlns"))
}
