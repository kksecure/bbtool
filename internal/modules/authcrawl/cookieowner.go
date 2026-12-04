package authcrawl

import (
	"net/http"
	"net/url"
	"strings"
)

// cookieOwner returns the URL a pasted cookie actually belongs to, and the
// cookie as it must be stored there. A Cookie-Editor export carries each
// cookie's own domain, and it often differs from the scan's base URL: a
// scan of "globe.gov" whose site lives on www.globe.gov gets host-only
// cookies for "www.globe.gov". Anchoring such a cookie to the base URL
// makes both Chromium (CDP Network.setCookies) and Go's cookiejar REJECT
// it as a foreign domain -- silently -- so the "authenticated" crawl ran
// with no session at all (found live 2026-12-03, globe.gov). So each
// cookie is anchored to its own domain instead. A domain written without
// a leading dot is Cookie-Editor's host-only form: it is stored with no
// Domain attribute on that exact host, so it stays host-only rather than
// widening to every subdomain. A cookie with no domain (a plain
// "name=value" paste) keeps forURL, exactly as before.
func cookieOwner(c *http.Cookie, forURL string) (string, *http.Cookie) {
	d := strings.TrimSpace(c.Domain)
	if d == "" {
		return forURL, c
	}
	host := strings.TrimPrefix(d, ".")
	scheme := "https"
	if u, err := url.Parse(forURL); err == nil && u.Scheme != "" {
		scheme = u.Scheme
	}
	if c.Secure {
		scheme = "https"
	}
	path := c.Path
	if path == "" || !strings.HasPrefix(path, "/") {
		path = "/"
	}
	cc := *c
	if !strings.HasPrefix(d, ".") {
		cc.Domain = "" // host-only on exactly this host
	}
	return scheme + "://" + host + path, &cc
}

// SetJarCookies stores cookies in jar, each under its own domain (see
// cookieOwner), and reports whether any of them was new or carried a
// different value than the jar already held -- so a caller can tell a
// genuinely rotated session from a re-applied identical one.
func SetJarCookies(jar http.CookieJar, forURL string, cookies []*http.Cookie) (changed bool) {
	if jar == nil {
		return false
	}
	for _, c := range cookies {
		owner, cc := cookieOwner(c, forURL)
		u, err := url.Parse(owner)
		if err != nil {
			continue
		}
		same := false
		for _, have := range jar.Cookies(u) {
			if have.Name == cc.Name && have.Value == cc.Value {
				same = true
				break
			}
		}
		if !same {
			changed = true
		}
		jar.SetCookies(u, []*http.Cookie{cc})
	}
	return changed
}
