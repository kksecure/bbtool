package scan

import (
	"context"
	"errors"
	"fmt"

	"bbtool/internal/modules/authcrawl"
	"bbtool/internal/sse"
)

// Manual-login handoff: for a host/role whose login bbtool cannot (or
// should not try to) automate -- a Cloudflare Turnstile, an OTP/2FA/SMS
// step, an SSO redirect, a passkey -- bbtool opens a VISIBLE browser on
// the server machine, the operator logs in by hand, and bbtool captures
// the resulting session (cookies/localStorage/landing URL) straight from
// that browser to drive the rest of the scan. This file is the
// orchestrator side: the "I've logged in" wait registry, the SSE prompts
// that tell the UI a window is open, and the glue that runs one handoff.

var errNoManualLoginForHost = errors.New("no manual-login handoff is currently waiting for that host in this scan")

// registerManualLoginWait creates (or replaces) the done-channel the
// operator's "I've logged in" button closes for this scan+host, and
// returns it plus a cleanup func. Replacing any stale channel first means
// a re-run of the same host can't inherit an already-closed one.
func (o *Orchestrator) registerManualLoginWait(scanID, host string) (<-chan struct{}, func()) {
	key := scanID + "|" + host
	ch := make(chan struct{})
	o.manualLoginMu.Lock()
	o.manualLoginWaits[key] = ch
	o.manualLoginMu.Unlock()
	return ch, func() {
		o.manualLoginMu.Lock()
		if o.manualLoginWaits[key] == ch {
			delete(o.manualLoginWaits, key)
		}
		o.manualLoginMu.Unlock()
	}
}

// SignalManualLoginDone is called from the API when the operator presses
// "I've logged in" for a host. It closes that host's wait channel, which
// releases the ManualLogin call blocked on it so it captures the session.
// Safe to call once per incident; a second call (or one for a host not
// waiting) returns errNoManualLoginForHost rather than panicking on a
// double close.
func (o *Orchestrator) SignalManualLoginDone(scanID, host string) error {
	key := scanID + "|" + host
	o.manualLoginMu.Lock()
	ch, ok := o.manualLoginWaits[key]
	if ok {
		delete(o.manualLoginWaits, key)
	}
	o.manualLoginMu.Unlock()
	if !ok {
		return errNoManualLoginForHost
	}
	close(ch)
	return nil
}

// runManualLogin performs one manual-login handoff for host and returns
// the captured authenticated session as plain cookies (plus the landing
// URL and any captured auth header), the same shape the cookie-credential
// and scripted-login paths hand back. It opens the visible browser,
// publishes a manualLoginRequired SSE event so the UI can prompt the
// operator, waits for either the operator's "done" press or auto-detected
// completion, and publishes manualLoginResolved when finished.
func (o *Orchestrator) runManualLogin(ctx context.Context, scanID, host, baseURL, loginURL string, browser *authcrawl.Browser) authcrawl.LoginResult {
	done, cleanup := o.registerManualLoginWait(scanID, host)
	defer cleanup()

	o.log(scanID, fmt.Sprintf("manual-login: %s: opening a browser window -- log in by hand (solve any CAPTCHA/OTP/SSO), then click \"I've logged in\" in bbtool (or just finish; it auto-detects)", host))

	onReady := func(openedURL string) {
		o.hub.Publish(scanID, sse.Event{Type: "manualLoginRequired", Data: map[string]any{
			"host":     host,
			"loginURL": openedURL,
			"message":  "A browser window opened on the bbtool machine for " + host + ". Log in there by hand, then click \"I've logged in\".",
		}})
	}

	result := browser.ManualLogin(ctx, baseURL, loginURL, onReady, done)

	o.hub.Publish(scanID, sse.Event{Type: "manualLoginResolved", Data: map[string]any{"host": host}})
	if result.Success {
		o.log(scanID, fmt.Sprintf("manual-login: %s: session captured (%d cookie(s)) -- continuing authenticated", host, len(result.Cookies)))
	} else {
		o.log(scanID, fmt.Sprintf("manual-login: %s: no authenticated session captured (%s)", host, result.Reason))
	}
	return result
}
