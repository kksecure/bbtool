package authcrawl

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"testing"
)

// A Cookie-Editor export for www.x scanned as x: every cookie must land
// on its own host (it was silently rejected as a foreign domain before).
func TestSetJarCookies_CookieForOtherHostOfSameSite(t *testing.T) {
	raw := `[{"name":"JSESSIONID","value":"abc","domain":"www.globe.gov","hostOnly":true,"path":"/","secure":true},
	         {"name":"_ga","value":"g1","domain":".globe.gov","path":"/"}]`
	cookies := ParseCookieText(raw)
	jar, _ := cookiejar.New(nil)
	if !SetJarCookies(jar, "https://globe.gov", cookies) {
		t.Fatal("first set should report a change")
	}
	www, _ := url.Parse("https://www.globe.gov/x")
	got := map[string]string{}
	for _, c := range jar.Cookies(www) {
		got[c.Name] = c.Value
	}
	if got["JSESSIONID"] != "abc" || got["_ga"] != "g1" {
		t.Fatalf("www.globe.gov cookies = %v, want both", got)
	}
	apex, _ := url.Parse("https://globe.gov/")
	for _, c := range jar.Cookies(apex) {
		if c.Name == "JSESSIONID" {
			t.Fatal("host-only www cookie leaked to the apex")
		}
	}
	sub, _ := url.Parse("https://a.www.globe.gov/")
	for _, c := range jar.Cookies(sub) {
		if c.Name == "JSESSIONID" {
			t.Fatal("host-only cookie widened to subdomains")
		}
	}
	if SetJarCookies(jar, "https://globe.gov", cookies) {
		t.Fatal("re-applying identical cookies must not report a change")
	}
}

func TestNetworkCookieParams_AnchorsToCookieDomain(t *testing.T) {
	cookies := []*http.Cookie{
		{Name: "a", Value: "1", Domain: "www.globe.gov", Path: "/"},
		{Name: "b", Value: "2", Domain: ".globe.gov"},
		{Name: "c", Value: "3"},
	}
	ps := NetworkCookieParams(cookies, "https://globe.gov")
	if ps[0].URL != "https://www.globe.gov/" || ps[0].Domain != "" {
		t.Fatalf("host-only: url=%q domain=%q", ps[0].URL, ps[0].Domain)
	}
	if ps[1].URL != "https://globe.gov/" || ps[1].Domain != ".globe.gov" {
		t.Fatalf("domain cookie: url=%q domain=%q", ps[1].URL, ps[1].Domain)
	}
	if ps[2].URL != "https://globe.gov" {
		t.Fatalf("no-domain cookie: url=%q", ps[2].URL)
	}
}
