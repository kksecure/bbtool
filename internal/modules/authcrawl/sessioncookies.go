package authcrawl

import (
	"context"
	"net/http"
	"time"

	"github.com/go-rod/rod/lib/proto"
)

// SessionCookieSample is one real login attempt's resulting cookie jar
// -- the live-generation counterpart tokenpredict's own session-cookie-
// predictability sampling needs (see tokenpredict.AnalyzeTokenPredictability):
// a session identifier is never present in a JSON response BODY (what
// tokenpredict.CollectSamples already handles for an API-issued token/
// code), only in cookies a real browser-driven login actually receives.
//
// ObservedAt is captured the instant this login actually succeeded, not
// later by some caller that only sees the finished []SessionCookieSample
// slice -- tokenpredict's own detectTimestampDrift signal needs the REAL
// wall-clock gap between logins (each one takes real, variable time:
// page navigation, form fill, submission), which a timestamp assigned
// after the fact in a tight loop would collapse to ~0 for every sample.
type SessionCookieSample struct {
	Cookies    []*http.Cookie
	ObservedAt time.Time
	RawRequest string
}

// SampleSessionCookies performs count REAL, successful logins in a row
// against baseURL for username/password, clearing the browser's cookies
// between each one (via CDP Network.clearBrowserCookies) so every
// attempt genuinely starts from a fresh, unauthenticated state and
// issues a brand-new session -- without this, every attempt after the
// first would silently hit an already-authenticated page (reusing the
// SAME session, telling the predictability signal nothing) rather than
// a real, fresh login. Returns the resulting cookie jar after each
// successful attempt (fewer than count on a failed attempt or a login
// page that stops being findable).
//
// Every attempt here is a REAL login against a REAL account -- the same
// opt-in-only, same real-side-effect caveat as TestBruteForceProtection
// (see its own doc comment): count should stay small.
func (b *Browser) SampleSessionCookies(ctx context.Context, baseURL, username, password string, count int) []SessionCookieSample {
	page, release, err := b.openPage(ctx)
	if err != nil {
		return nil
	}
	defer release()

	loginURL, found := findLoginPage(ctx, page, baseURL)
	if !found {
		return nil
	}

	var out []SessionCookieSample
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		if ok, _, rawReq, _ := attemptLogin(page, loginURL, username, password); ok {
			out = append(out, SessionCookieSample{Cookies: httpCookies(page), ObservedAt: time.Now(), RawRequest: rawReq})
		}
		_ = proto.NetworkClearBrowserCookies{}.Call(page)
		freshURL, foundAgain := findLoginPage(ctx, page, baseURL)
		if !foundAgain {
			break // can't keep sampling without a login page to retry against
		}
		loginURL = freshURL
	}
	return out
}
