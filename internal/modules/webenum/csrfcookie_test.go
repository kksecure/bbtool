package webenum

import (
	"net/http"
	"strings"
	"testing"
)

func cookieWithSameSite(name string, sameSite http.SameSite) *http.Cookie {
	return &http.Cookie{Name: name, Value: "abc123", SameSite: sameSite}
}

func TestCheckCookieSameSite_NoneWithNoToken_IsHigh(t *testing.T) {
	findings := CheckCookieSameSite("https://example.com/account", []*http.Cookie{
		cookieWithSameSite("session_id", http.SameSiteNoneMode),
	}, false)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("expected High severity, got %q", findings[0].Severity)
	}
	if findings[0].Exploited {
		t.Error("expected Exploited=false (a config observation, not a submitted forged request)")
	}
}

func TestCheckCookieSameSite_NoneWithToken_IsLow(t *testing.T) {
	findings := CheckCookieSameSite("https://example.com/account", []*http.Cookie{
		cookieWithSameSite("connect.sid", http.SameSiteNoneMode),
	}, true)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != SeverityLow {
		t.Errorf("expected Low severity when a CSRF token is already present, got %q", findings[0].Severity)
	}
}

func TestCheckCookieSameSite_UnsetWithNoToken_IsMedium(t *testing.T) {
	findings := CheckCookieSameSite("https://example.com/account", []*http.Cookie{
		cookieWithSameSite("PHPSESSID", http.SameSiteDefaultMode),
	}, false)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("expected Medium severity, got %q", findings[0].Severity)
	}
}

func TestCheckCookieSameSite_UnsetWithToken_NoFinding(t *testing.T) {
	findings := CheckCookieSameSite("https://example.com/account", []*http.Cookie{
		cookieWithSameSite("JSESSIONID", http.SameSiteDefaultMode),
	}, true)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when a token already covers an unset-but-browser-defaulted-to-Lax cookie, got %+v", findings)
	}
}

func TestCheckCookieSameSite_LaxOrStrict_NoFindingRegardlessOfToken(t *testing.T) {
	for _, mode := range []http.SameSite{http.SameSiteLaxMode, http.SameSiteStrictMode} {
		for _, hasToken := range []bool{true, false} {
			findings := CheckCookieSameSite("https://example.com/account", []*http.Cookie{
				cookieWithSameSite("auth_token", mode),
			}, hasToken)
			if len(findings) != 0 {
				t.Fatalf("mode=%v hasToken=%v: expected no findings for a correctly-configured cookie, got %+v", mode, hasToken, findings)
			}
		}
	}
}

func TestCheckCookieSameSite_NonSessionCookieIgnored(t *testing.T) {
	findings := CheckCookieSameSite("https://example.com/account", []*http.Cookie{
		cookieWithSameSite("_ga", http.SameSiteDefaultMode),
	}, false)
	if len(findings) != 0 {
		t.Fatalf("expected an analytics cookie with no SameSite attribute to be ignored entirely, got %+v", findings)
	}
}

func TestCheckCookieSameSite_MultipleCookiesOnlySessionOnesConsidered(t *testing.T) {
	findings := CheckCookieSameSite("https://example.com/account", []*http.Cookie{
		cookieWithSameSite("_ga", http.SameSiteNoneMode),
		cookieWithSameSite("locale", http.SameSiteDefaultMode),
		cookieWithSameSite("auth_session", http.SameSiteNoneMode),
	}, false)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding (only the session-shaped cookie), got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Evidence, "auth_session") {
		t.Errorf("expected evidence to reference the session cookie's own name, got %q", findings[0].Evidence)
	}
}
