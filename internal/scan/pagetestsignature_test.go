package scan

import "testing"

// TestPageTestSignature_HashRoutesAreDistinct locks in the fix for a
// live-caught bug (2026-10-07, Juice Shop): every hash-routed page on a
// SPA has the same real server-side path ("/") and no real query
// string, so the old signature (u.Path + sorted real query param names)
// collapsed #/, #/contact, #/complain, #/about, ... down to the
// identical "/?" -- only the first one processed ever got the real
// formchecks battery (ssti/reflectedxss/hpp/blindsqli/storedxss/...),
// every other route was skipped as a "duplicate" of it.
func TestPageTestSignature_HashRoutesAreDistinct(t *testing.T) {
	routes := []string{
		"http://localhost:3001/#/",
		"http://localhost:3001/#/contact",
		"http://localhost:3001/#/complain",
		"http://localhost:3001/#/about",
	}
	seen := map[string]string{}
	for _, r := range routes {
		sig := pageTestSignature(r)
		if prev, ok := seen[sig]; ok {
			t.Errorf("pageTestSignature(%q) = %q, collides with pageTestSignature(%q) -- distinct SPA routes must never share a signature", r, sig, prev)
		}
		seen[sig] = r
	}
}

// TestPageTestSignature_HashRouteQueryValueVariantsStillCollapse keeps
// the original anti-explosion behavior (same PATH + same set of query
// PARAMETER NAMES is the same surface to test, regardless of value) for
// a hash-routed SPA's own query string, inside the fragment.
func TestPageTestSignature_HashRouteQueryValueVariantsStillCollapse(t *testing.T) {
	a := pageTestSignature("http://localhost:3001/#/search?q=foo")
	b := pageTestSignature("http://localhost:3001/#/search?q=bar+baz")
	if a != b {
		t.Errorf("pageTestSignature differs for two query-VALUE variants of the same route: %q vs %q, want equal", a, b)
	}
}

// TestPageTestSignature_RealQueryStringStillWorks confirms a plain
// (non-fragment) query string -- the only case this function originally
// had to handle -- is completely unaffected by the hash-route handling
// added alongside it.
func TestPageTestSignature_RealQueryStringStillWorks(t *testing.T) {
	a := pageTestSignature("http://example.com/support/search?term=foo")
	b := pageTestSignature("http://example.com/support/search?term=bar")
	if a != b {
		t.Errorf("pageTestSignature differs for two query-VALUE variants of a plain URL: %q vs %q, want equal", a, b)
	}
	c := pageTestSignature("http://example.com/support/other?term=foo")
	if a == c {
		t.Errorf("pageTestSignature(%q) == pageTestSignature(%q) -- different paths must not collide", "http://example.com/support/search?term=foo", "http://example.com/support/other?term=foo")
	}
}
