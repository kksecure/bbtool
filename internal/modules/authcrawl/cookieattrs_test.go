package authcrawl

import (
	"net/http"
	"testing"

	"github.com/go-rod/rod/lib/proto"
)

// TestParseCookieJSON_CarriesSecurityAttributes proves a Cookie-Editor
// JSON export's Secure / HttpOnly / SameSite survive parsing -- dropping
// them (as the old code did) silently downgrades a replayed SameSite=None
// SSO session to Lax, which Chromium then withholds from the app's own
// cross-site auth/token XHRs, so the browser acts logged-out.
func TestParseCookieJSON_CarriesSecurityAttributes(t *testing.T) {
	raw := `[
	  {"name":"sess","value":"abc","domain":".x.com","path":"/","secure":true,"httpOnly":true,"sameSite":"no_restriction"},
	  {"name":"lax","value":"def","domain":"x.com","path":"/","secure":false,"httpOnly":false,"sameSite":"lax"},
	  {"name":"plain","value":"ghi","domain":"x.com","path":"/"}
	]`
	cookies := ParseCookieText(raw)
	byName := map[string]*http.Cookie{}
	for _, c := range cookies {
		byName[c.Name] = c
	}
	if c := byName["sess"]; c == nil || c.SameSite != http.SameSiteNoneMode || !c.Secure || !c.HttpOnly {
		t.Fatalf("sess cookie attrs wrong: %+v", c)
	}
	if c := byName["lax"]; c == nil || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("lax cookie SameSite wrong: %+v", c)
	}
	// Unspecified SameSite must stay the zero value (never a downgrade).
	if c := byName["plain"]; c == nil || c.SameSite != 0 {
		t.Fatalf("plain cookie should have unspecified SameSite, got: %+v", c)
	}
}

// TestNetworkCookieParams_MapsSameSiteAndForcesSecureForNone proves the
// CDP injection params carry SameSite/Secure/HttpOnly, and that a
// SameSite=None cookie is forced Secure (Chromium drops a None cookie
// that isn't Secure).
func TestNetworkCookieParams_MapsSameSiteAndForcesSecureForNone(t *testing.T) {
	cookies := []*http.Cookie{
		{Name: "none_insecure", Value: "v", SameSite: http.SameSiteNoneMode, Secure: false},
		{Name: "strict", Value: "v", SameSite: http.SameSiteStrictMode},
		{Name: "unspec", Value: "v"},
	}
	params := NetworkCookieParams(cookies, "https://app.x.com/")
	byName := map[string]*proto.NetworkCookieParam{}
	for _, p := range params {
		byName[p.Name] = p
	}
	if p := byName["none_insecure"]; p == nil || p.SameSite != proto.NetworkCookieSameSiteNone || !p.Secure {
		t.Fatalf("None cookie must map to SameSite=None and be forced Secure: %+v", p)
	}
	if p := byName["strict"]; p == nil || p.SameSite != proto.NetworkCookieSameSiteStrict {
		t.Fatalf("Strict cookie SameSite wrong: %+v", p)
	}
	// An unspecified SameSite stays empty so Chromium applies its default.
	if p := byName["unspec"]; p == nil || p.SameSite != "" {
		t.Fatalf("unspecified SameSite must stay empty, got: %+v", p)
	}
}
