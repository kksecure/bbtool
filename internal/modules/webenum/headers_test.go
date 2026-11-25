package webenum

import (
	"testing"

	"bbtool/internal/modules/probe"
)

// TestAnalyzeHeaders_SkipsCrossHostRedirectingHost proves a host that only
// 301s to a DIFFERENT host gets no header-hygiene findings -- those headers
// belong to the redirect target, assessed when it is probed directly.
// Confirmed live 2026-11-17 (amazon.fr): 89 subdomains each 301'd to
// www.amazon.fr, so www.amazon.fr's one set of missing-header findings was
// reported 89 times before this guard.
func TestAnalyzeHeaders_SkipsCrossHostRedirectingHost(t *testing.T) {
	res := probe.Result{
		Host:     "yourorders.amazon.fr",
		Live:     true,
		Scheme:   "https",
		FinalURL: "https://www.amazon.fr/yourorders",
		Headers:  map[string]string{}, // none of the hygiene headers present
	}
	if got := analyzeHeaders(res); len(got) != 0 {
		t.Errorf("expected no header findings for a cross-host-redirecting host, got %d: %+v", len(got), got)
	}

	// A host serving its OWN content (no redirect) still gets its real,
	// correctly-attributed findings.
	own := probe.Result{
		Host:     "author.amazon.fr",
		Live:     true,
		Scheme:   "https",
		FinalURL: "https://author.amazon.fr/",
		Headers:  map[string]string{},
	}
	if got := analyzeHeaders(own); len(got) == 0 {
		t.Error("expected header findings for a host serving its own content with no security headers")
	}

	// A same-host http->https / path redirect is NOT treated as cross-host.
	sameHost := probe.Result{
		Host:     "shop.example.com",
		Live:     true,
		Scheme:   "https",
		FinalURL: "https://shop.example.com/home",
		Headers:  map[string]string{},
	}
	if got := analyzeHeaders(sameHost); len(got) == 0 {
		t.Error("expected header findings for a same-host path redirect (content belongs to this host)")
	}
}

// TestAnalyzeCookies_SkipsCrossHostRedirectingHost proves Set-Cookie
// hygiene is likewise skipped for a host that only redirects elsewhere --
// those cookies belong to the redirect target.
func TestAnalyzeCookies_SkipsCrossHostRedirectingHost(t *testing.T) {
	res := probe.Result{
		Host:     "yourorders.amazon.fr",
		Live:     true,
		Scheme:   "https",
		FinalURL: "https://www.amazon.fr/yourorders",
		Cookies:  []string{"session-id=abc123"}, // no Secure/HttpOnly/SameSite
	}
	if got := analyzeCookies(res); len(got) != 0 {
		t.Errorf("expected no cookie findings for a cross-host-redirecting host, got %d: %+v", len(got), got)
	}

	own := probe.Result{
		Host:     "author.amazon.fr",
		Live:     true,
		Scheme:   "https",
		FinalURL: "https://author.amazon.fr/",
		Cookies:  []string{"session-id=abc123"},
	}
	if got := analyzeCookies(own); len(got) == 0 {
		t.Error("expected a cookie finding for an own-content host with an insecure cookie")
	}
}
