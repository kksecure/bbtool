package php2shell

import (
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net/http"

	"bbtool/internal/ratelimit"
	"strings"
	"time"
)

// Corroboration is the result of CorroborateGenuinePHP's single benign
// probe -- a SAFE, non-destructive upgrade to the version-header-only
// PHP2Shell finding. It never confirms exploitability (nothing safe can,
// since the bug needs a memory-exhaustion/OOM condition that crashes a
// PHP-FPM worker); it only distinguishes "this really is a live PHP
// interpreter, and its vulnerable-path surface is observable here" from
// "the PHP version banner could be a reverse-proxy/CDN/spoofed header
// with no real PHP behind it".
type Corroboration struct {
	// GenuinePHP: a PHP-engine-specific response signature was observed,
	// so the version banner is backed by a real PHP interpreter here.
	GenuinePHP bool
	// DisplayErrors: the server leaks PHP engine error text verbatim -- a
	// hardening gap in its own right, and it makes the version banner
	// trustworthy as genuine PHP output.
	DisplayErrors bool
	// SessionSurface: the session.upload_progress code path CVE-2026-109619
	// abuses is reachable here (a malformed session id sent via the default
	// upload-progress field was actually processed by PHP's session layer).
	SessionSurface bool
	Evidence       string
}

// CorroborateGenuinePHP sends exactly ONE small, benign, NON-DESTRUCTIVE
// request to pageURL and reports whether a genuine live PHP interpreter
// (not a spoofed/CDN version banner) can be observed there.
//
// SAFETY -- this is the whole point of the function: it deliberately does
// NOT trigger the memory-exhaustion/OOM condition the PHP2Shell bugs
// actually need. The real exploit floods a PHP worker with hundreds of
// empty-filename multipart parts (6 $_FILES rows each) to exhaust the
// heap at request startup, which crashes a PHP-FPM worker -- that is a
// real DoS and this project never does it. Here the body is a single
// tiny, well-formed upload part (a few bytes). The only "trick" is a
// MALFORMED session id (illegal characters) sent via the default
// session.upload_progress field name, which makes PHP's own session layer
// read and REJECT it with a recognizable engine warning. Reading/rejecting
// a bad session id allocates nothing unusual and cannot corrupt memory or
// crash a worker -- it is exactly what PHP does for any malformed cookie.
//
// The signatures matched are PHP-engine-internal strings no non-PHP server
// produces, and they only appear BECAUSE this probe sent the malformed
// session -- so a positive result is FP-safe. A negative result is also
// safe: it simply means "could not actively corroborate" (display_errors
// off, not PHP here, or the endpoint rejected the POST), and the caller
// keeps the honest version-only finding.
func CorroborateGenuinePHP(ctx context.Context, client *http.Client, pageURL string) Corroboration {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second, Transport: ratelimit.WrapTransport(ctx, nil)}
	}
	// A shallow copy that never follows a redirect, so the benign probe
	// can never be bounced onto a different (possibly out-of-scope) host.
	noRedir := *client
	noRedir.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	// The default session.upload_progress.name: its presence makes PHP read
	// (not create) the session for THIS request even without a session_start()
	// call -- that read is what surfaces the malformed-session-id warning.
	_ = mw.WriteField("PHP_SESSION_UPLOAD_PROGRESS", "bbtool-corroborate")
	// One tiny, well-formed file part -- NOT the hundreds of empty-filename
	// parts the real OOM exploit uses.
	if fw, err := mw.CreateFormFile("bbtool_probe", "probe.txt"); err == nil {
		_, _ = fw.Write([]byte("ok"))
	}
	_ = mw.Close()

	req, err := http.NewRequestWithContext(pctx, http.MethodPost, pageURL, bytes.NewReader(buf.Bytes()))
	if err != nil {
		return Corroboration{}
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	// Intentionally ILLEGAL session id (a real one is only A-Za-z0-9,-).
	// It authenticates nothing and grants nothing -- purely a benign
	// fingerprint trigger that PHP's own validator rejects out loud.
	req.AddCookie(&http.Cookie{Name: "PHPSESSID", Value: "bbtool!!!illegal"})

	resp, err := noRedir.Do(req)
	if err != nil {
		return Corroboration{}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	body := string(raw)

	var c Corroboration
	var ev []string
	if strings.Contains(body, "Session ID is too long or contains illegal characters") {
		c.GenuinePHP, c.SessionSurface, c.DisplayErrors = true, true, true
		ev = append(ev, `a malformed session id sent via the default session.upload_progress field elicited PHP's own "Session ID is too long or contains illegal characters" engine warning -- confirming the exact session.upload_progress code path CVE-2026-109619 abuses is reachable and observable here`)
	}
	if !c.DisplayErrors && (strings.Contains(body, "PHP Request Startup") ||
		strings.Contains(body, "in <b>Unknown</b> on line <b>0</b>") ||
		strings.Contains(body, "in Unknown on line 0")) {
		c.GenuinePHP, c.DisplayErrors = true, true
		ev = append(ev, "a PHP engine-level (request-startup) error signature was leaked in the response")
	}
	for _, ck := range resp.Cookies() {
		if strings.EqualFold(ck.Name, "PHPSESSID") {
			if !c.GenuinePHP {
				ev = append(ev, "the server set its own PHPSESSID session cookie (default PHP session handling)")
			}
			c.GenuinePHP = true
			break
		}
	}
	c.Evidence = strings.Join(ev, "; ")
	return c
}

// EnrichFinding folds a corroboration result into an existing version-
// based PHP2Shell finding. It is ONLY ever called on a finding Check
// already produced, NEVER creates one on its own, and NEVER changes
// Exploited (which stays false -- this probe is deliberately incapable of
// confirming the bug).
func (c Corroboration) EnrichFinding(f *Finding) {
	if f == nil {
		return
	}
	if c.GenuinePHP {
		note := " [Active corroboration (SAFE, non-destructive -- did NOT trigger the memory-exhaustion/OOM condition the bug needs, so this is still NOT a confirmed exploit): " + c.Evidence + ". This confirms the version banner is backed by a genuine live PHP interpreter here (not a reverse-proxy/CDN/spoofed header)"
		if c.DisplayErrors {
			note += ", and that display_errors is ENABLED -- a hardening gap in its own right (set display_errors=Off and expose_php=Off)"
		}
		note += ".]"
		f.Description += note
		if c.Evidence != "" {
			f.Evidence += " | corroboration: " + c.Evidence
		}
		return
	}
	f.Description += " [Active corroboration: a SAFE benign probe could NOT confirm a genuine live PHP interpreter at this URL (no PHP-specific response signature -- display_errors may be off, the endpoint may have rejected the POST, or the version banner may be a reverse-proxy/CDN/spoofed header). Verify the host actually runs this PHP build before treating the version as authoritative.]"
}
