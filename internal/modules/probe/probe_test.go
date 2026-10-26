package probe

import "testing"

// TestDecideWildcard_AllIdenticalMeansWildcard locks in the core
// wildcard-DNS detection logic: three random, never-registered
// subdomains all resolving to a byte-identical response is treated as
// wildcard DNS (a catch-all vhost/SPA shell answering for anything),
// not three coincidentally-identical real applications.
func TestDecideWildcard_AllIdenticalMeansWildcard(t *testing.T) {
	results := []wildcardProbeResult{
		{host: "bbtool-wildcard-check-aaaa.example.com", live: true, statusCode: 200, bodyLen: 512, bodyHash: 42},
		{host: "bbtool-wildcard-check-bbbb.example.com", live: true, statusCode: 200, bodyLen: 512, bodyHash: 42},
		{host: "bbtool-wildcard-check-cccc.example.com", live: true, statusCode: 200, bodyLen: 512, bodyHash: 42},
	}
	isWildcard, evidence := decideWildcard("example.com", results)
	if !isWildcard {
		t.Fatal("expected wildcard DNS to be detected when all random probes return byte-identical responses")
	}
	if evidence == "" {
		t.Error("expected non-empty evidence when wildcard DNS is detected")
	}
}

// TestDecideWildcard_OneDifferentMeansNotWildcard ensures the fix
// doesn't over-correct: if even one random probe fails to resolve/
// respond, or resolves to genuinely different content, that's normal
// (non-wildcard) DNS behavior -- most real domains correctly reject
// random subdomain guesses.
func TestDecideWildcard_OneDifferentMeansNotWildcard(t *testing.T) {
	results := []wildcardProbeResult{
		{host: "bbtool-wildcard-check-aaaa.example.com", live: true, statusCode: 200, bodyLen: 512, bodyHash: 42},
		{host: "bbtool-wildcard-check-bbbb.example.com", live: true, statusCode: 200, bodyLen: 512, bodyHash: 42},
		{host: "bbtool-wildcard-check-cccc.example.com", live: false},
	}
	if isWildcard, _ := decideWildcard("example.com", results); isWildcard {
		t.Error("expected no wildcard DNS when one of the random probes did not resolve/respond")
	}

	differentContent := []wildcardProbeResult{
		{host: "bbtool-wildcard-check-aaaa.example.com", live: true, statusCode: 200, bodyLen: 512, bodyHash: 42},
		{host: "bbtool-wildcard-check-bbbb.example.com", live: true, statusCode: 200, bodyLen: 900, bodyHash: 99},
	}
	if isWildcard, _ := decideWildcard("example.com", differentContent); isWildcard {
		t.Error("expected no wildcard DNS when random probes return genuinely different content")
	}
}

// TestSameSite locks in the fix for a real, live-caught bug: a host
// that just redirects elsewhere (e.g. a mail.* subdomain forwarded to
// the company's main site) must never be credited with whatever tech
// signature (WordPress, in particular) the redirect TARGET happens to
// have -- confirmed live against mail.staging.viezu.com and
// mail.viezu.com, both of which redirect to a real WordPress site and
// were incorrectly queued for a full wpscan run themselves.
func TestSameSite(t *testing.T) {
	cases := []struct {
		name     string
		host     string
		finalURL string
		want     bool
	}{
		{"identical host", "example.com", "https://example.com/", true},
		{"apex probed, redirects to www", "example.com", "https://www.example.com/", true},
		{"www probed, redirects to apex", "www.example.com", "https://example.com/", true},
		{"same host, different path", "example.com", "https://example.com/other", true},
		{"redirects to a completely different subdomain", "mail.staging.example.com", "https://demo.example.com/", false},
		{"redirects to a completely different apex", "mail.example.com", "https://otherdomain.com/", false},
		{"case-insensitive match", "Example.COM", "https://example.com/", true},
		{"unparseable final URL doesn't suppress a real signal", "example.com", "://not a url", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sameSite(tc.host, tc.finalURL); got != tc.want {
				t.Errorf("sameSite(%q, %q) = %v, want %v", tc.host, tc.finalURL, got, tc.want)
			}
		})
	}
}

func TestSameSite_RealBugCase(t *testing.T) {
	// The exact case confirmed live: mail.staging.viezu.com's own
	// response redirects to demo.viezu.com, a genuinely different
	// host that happens to run WordPress.
	if sameSite("mail.staging.viezu.com", "https://demo.viezu.com/") {
		t.Error("expected sameSite to reject a redirect to a completely different host")
	}
	if sameSite("mail.viezu.com", "https://viezu.com/") {
		t.Error("expected sameSite to reject a redirect to a completely different host")
	}
}

// TestLooksLikeChallengePage_AkamaiAndSucuri is the regression test for
// a real coverage gap a project self-audit found: Akamai and Sucuri's
// own challenge-page markers (already known-good elsewhere in this
// codebase, wpplugincve/catalog.go's wafBlockSignatures) were missing
// from probe.go's own wafChallengePageRe, even though probe is the one
// shared gate nearly every other module depends on for "is this host
// actually live."
func TestLooksLikeChallengePage_AkamaiAndSucuri(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"Sucuri website firewall", "<html><body>Sucuri WebSite Firewall - Access Denied</body></html>"},
		{"Sucuri CloudProxy", "<html><body>Access Denied - Sucuri CloudProxy</body></html>"},
		{"Akamai reference", "<html><body>Access Denied. Akamai Reference #18.abc123</body></html>"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !looksLikeChallengePage([]byte(c.body)) {
				t.Errorf("expected %q to be recognized as a WAF/CDN challenge page", c.name)
			}
		})
	}
}
