package scan

import (
	"testing"

	"bbtool/internal/scope"
)

// TestPageBelongsToHost_SubdomainsAllowedWithoutSingleHostOnly locks in
// the default (SingleHostOnly false) behavior requested directly by the
// user: a link discovered anywhere that points at the root domain or
// any of its subdomains is still in scope and gets crawled/tested, but
// a link to a completely unrelated external domain never does.
func TestPageBelongsToHost_SubdomainsAllowedWithoutSingleHostOnly(t *testing.T) {
	m := scope.New(scope.Scope{RootDomain: "example.com"})

	cases := []struct {
		pageURL string
		want    bool
	}{
		{"https://example.com/page", true},
		{"https://abc.example.com/page", true},       // subdomain: allowed
		{"https://www.example.com/page", true},       // www variant: allowed as a subdomain
		{"https://google.com/page", false},           // completely unrelated: rejected
		{"https://evil-example.com/page", false},     // NOT a real subdomain, just a similar name
		{"https://example.com.evil.com/page", false}, // lookalike, not actually example.com
	}
	for _, c := range cases {
		if got := pageBelongsToHost(m, c.pageURL, "example.com"); got != c.want {
			t.Errorf("pageBelongsToHost(%q, host=example.com) = %v, want %v", c.pageURL, got, c.want)
		}
	}
}

// TestPageBelongsToHost_SingleHostOnlyExcludesSubdomainsAndExternal
// locks in the "Scan only this exact domain" case: a link to a
// subdomain of the same root domain is excluded (not just links to
// totally external domains), exactly like the live /twiki example --
// the whole point of SingleHostOnly is "only this one host, even a
// same-site subdomain doesn't count."
func TestPageBelongsToHost_SingleHostOnlyExcludesSubdomainsAndExternal(t *testing.T) {
	m := scope.New(scope.Scope{RootDomain: "example.com", SingleHostOnly: true})

	cases := []struct {
		pageURL string
		want    bool
	}{
		{"https://example.com/page", true},
		{"https://abc.example.com/page", false}, // subdomain: excluded under SingleHostOnly
		{"https://google.com/page", false},      // external: excluded
	}
	for _, c := range cases {
		if got := pageBelongsToHost(m, c.pageURL, "example.com"); got != c.want {
			t.Errorf("pageBelongsToHost(%q, host=example.com, SingleHostOnly) = %v, want %v", c.pageURL, got, c.want)
		}
	}
}

// TestPageBelongsToHost_WWWVariantOfExactHostStillAllowedUnderSingleHostOnly
// locks in the one deliberate exception to SingleHostOnly's otherwise
// strict matcher.Allowed check: a crawl's own first-page redirect from
// the bare domain to its own "www." twin (or vice versa) is a normal
// hosting quirk, not "leaving scope" -- authcrawl.Browser.Crawl already
// re-bases its effectiveHost to follow it (see crawl.go), and this
// check has to agree or it would silently drop every page of a
// SingleHostOnly scan against a site that canonically redirects to
// www. A DIFFERENT subdomain must still be rejected even though it also
// starts with "www.example.com"-like syntax is not being confused with
// an unrelated sub.example.com.
func TestPageBelongsToHost_WWWVariantOfExactHostStillAllowedUnderSingleHostOnly(t *testing.T) {
	m := scope.New(scope.Scope{RootDomain: "example.com", SingleHostOnly: true})

	if !pageBelongsToHost(m, "https://www.example.com/page", "example.com") {
		t.Errorf("expected the www-variant of the exact scanned host to still be allowed under SingleHostOnly")
	}
	if !pageBelongsToHost(m, "https://example.com/page", "www.example.com") {
		t.Errorf("expected the bare apex to still be allowed when the scanned host itself is the www-variant")
	}
	// A DIFFERENT subdomain must still be rejected.
	if pageBelongsToHost(m, "https://blog.example.com/page", "example.com") {
		t.Errorf("expected a genuinely different subdomain to still be rejected under SingleHostOnly, www-tolerance must not become a general subdomain bypass")
	}
}

// TestPageBelongsToHost_InvalidOrEmptyURLRejected is the safe-default
// check: a URL that doesn't even parse to a hostname is never treated
// as in-scope.
func TestPageBelongsToHost_InvalidOrEmptyURLRejected(t *testing.T) {
	m := scope.New(scope.Scope{RootDomain: "example.com"})
	for _, bad := range []string{"", "not a url", "/relative/path", "mailto:a@example.com"} {
		if pageBelongsToHost(m, bad, "example.com") {
			t.Errorf("expected %q to be rejected (no real hostname)", bad)
		}
	}
}
