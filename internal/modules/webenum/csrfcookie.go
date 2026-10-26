package webenum

import (
	"net/http"

	"bbtool/internal/modules/authharden"
)

// CheckCookieSameSite inspects cookies (as returned by a real HTTP
// response's own (*http.Response).Cookies(), so Go's own cookie parser
// -- not a hand-rolled header-text scan -- has already correctly
// decoded each Set-Cookie's SameSite attribute) for the actual
// browser-level mechanism that decides whether a session cookie is even
// SENT on a cross-site request in the first place -- the root cause a
// present-or-absent CSRF TOKEN (CheckCSRFProtection/
// CheckCSRFTokenPresent above) never looks at. A token can be entirely
// correct and still sit behind a cookie configuration that doesn't need
// one at all (SameSite=Lax/Strict already blocks the cross-site
// request before the token is ever checked), or conversely a perfectly
// present-looking token can be undermined by a cookie that goes out on
// every cross-site request regardless (SameSite=None, or no attribute
// at all on a browser/version that doesn't default it to Lax).
//
// Only cookies that plausibly carry authentication state are
// considered -- reuses authharden.LooksSessionLike (the exact same
// substring heuristic authcrawl's own logout-invalidation check already
// relies on) rather than a second, possibly-inconsistent copy of a
// session-cookie-name list. An analytics/tracking/locale cookie with no
// SameSite attribute is not a CSRF finding and must never be reported
// as one -- flagging every cookie on a page regardless of what it
// carries would be exactly the report-padding noise this project's
// standing "only list when it matters" rule exists to prevent.
//
// hasCSRFToken is passed in by the caller (this page's own
// HasTokenProtectedForm/CheckCSRFProtection result) so severity can be
// graded against whatever token-based defense this SAME page already
// has, rather than judging the cookie attribute in isolation: a missing
// SameSite attribute is a real, independent weakness worth reporting on
// its own when there is no token either (nothing stops the cross-site
// request from reaching the server with valid session credentials at
// all), but becomes a much smaller defense-in-depth gap once a real
// token is already present and would still block the forged request's
// validation server-side.
//
// Every Description below is deliberately precise about what SameSite
// value was actually observed (proven) versus what that implies for
// CSRF exposure (inferred, and explicitly hedged with "browsers that
// still default an unset cookie to Lax" language) -- this project's
// standing "no false positives by design" rule is about never
// overstating certainty, not only about avoiding outright-wrong
// findings. Exploited is always false here: this check reports a cookie
// CONFIGURATION observed from a real response, never a forged
// cross-site request actually submitted (bbtool's opt-in active-test
// tooling is what would attempt that).
func CheckCookieSameSite(pageURL string, cookies []*http.Cookie, hasCSRFToken bool) []Finding {
	var out []Finding
	for _, c := range cookies {
		if c == nil || !authharden.LooksSessionLike(c.Name) {
			continue
		}
		switch c.SameSite {
		case http.SameSiteNoneMode:
			if !hasCSRFToken {
				out = append(out, Finding{
					Title:    "Session cookie sent cross-site with no CSRF token protection (SameSite=None)",
					Severity: SeverityHigh,
					Description: "The session-shaped cookie \"" + c.Name + "\" is set with SameSite=None, meaning the browser " +
						"attaches it to requests originating from ANY other site, and no state-changing form on this page carries " +
						"a recognized anti-CSRF token either. With neither layer of defense in place, a forged cross-site request " +
						"reaches the server with this session's real credentials attached -- this is a real CSRF exposure on this " +
						"page, not just a theoretical configuration weakness.",
					Evidence: "Set-Cookie: " + c.Name + "; SameSite=None (no CSRF-token-protected form found on this page)",
					URL:      pageURL,
				})
				continue
			}
			out = append(out, Finding{
				Title:    "Session cookie sent cross-site (SameSite=None) despite a CSRF token being present",
				Severity: SeverityLow,
				Description: "The session-shaped cookie \"" + c.Name + "\" is set with SameSite=None, so the browser still attaches " +
					"it to requests originating from any other site -- but this page already carries a form with a recognized " +
					"anti-CSRF token, which (if actually validated server-side, see CheckCSRFTokenNotSessionBound for that separate " +
					"check) already blocks a forged cross-site request regardless of this cookie's SameSite value. Reported as a " +
					"defense-in-depth gap, not an exploitable CSRF by itself: relying solely on the token means a future form added " +
					"to this same session without one would be immediately exposed, where a stricter SameSite value would have " +
					"covered it automatically.",
				Evidence: "Set-Cookie: " + c.Name + "; SameSite=None (CSRF-token-protected form also present on this page)",
				URL:      pageURL,
			})
		case http.SameSiteDefaultMode:
			if !hasCSRFToken {
				out = append(out, Finding{
					Title:    "Session cookie has no explicit SameSite attribute and no CSRF token protection",
					Severity: SeverityMedium,
					Description: "The session-shaped cookie \"" + c.Name + "\" is set with no SameSite attribute at all, and no " +
						"state-changing form on this page carries a recognized anti-CSRF token either. Current Chromium-based " +
						"browsers default an unset cookie to SameSite=Lax, which blocks most cross-site POST-based CSRF -- but this " +
						"is a browser DEFAULT, not a guarantee: it is not enforced identically across every browser/version, and a " +
						"GET-based state change (this project's own CheckCSRFProtection already treats a state-changing GET form " +
						"as a real CSRF target for exactly this reason) is not fully covered even by Lax. Relying on an implicit " +
						"default instead of an explicit SameSite=Strict/Lax attribute is itself the configuration weakness worth " +
						"fixing here, independent of whichever browser happens to be used against this target.",
					Evidence: "Set-Cookie: " + c.Name + " (no SameSite attribute; no CSRF-token-protected form found on this page)",
					URL:      pageURL,
				})
			}
			// hasCSRFToken==true here is deliberately not reported at
			// all, not even at Info: an unset SameSite attribute still
			// defaults to Lax on current browsers, AND a real token is
			// already present on this same page -- two independent
			// layers already narrow this to the same "defense-in-depth,
			// not an actual exposure" territory CheckCSRFTokenPresent's
			// own Info note exists for on the token side alone, so
			// adding a second near-duplicate Info note here for the
			// cookie side would be exactly the report-padding noise
			// this project's "only list when it matters" rule warns
			// against, not new signal for the reader.
		case http.SameSiteLaxMode, http.SameSiteStrictMode:
			// The safe, correct configuration -- no finding regardless
			// of hasCSRFToken.
		}
	}
	return out
}
