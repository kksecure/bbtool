package scan

import "testing"

// TestShouldTestBlindSQLi locks in a real wiring gap found alongside
// blindsqli's new path-segment SQLi candidate source: this gate
// originally only checked for a query string or a form, so a pure
// REST/JSON page like /api/orders/123 (no "?", no HTML form at all)
// would never even reach blindsqli.Test -- silently making the new
// path-segment technique dead in the actual scan pipeline despite
// working correctly in blindsqli's own unit tests.
func TestShouldTestBlindSQLi(t *testing.T) {
	cases := []struct {
		name    string
		pageURL string
		body    string
		want    bool
	}{
		{"query string present", "https://example.com/search?q=x", "", true},
		{"form present, no query string", "https://example.com/login", "<form method=post></form>", true},
		{"REST path with numeric ID, no query string, no form", "https://example.com/api/orders/123", "{\"status\":\"ok\"}", true},
		{"REST path with UUID ID", "https://example.com/api/orders/550e8400-e29b-41d4-a716-446655440000/items", "{}", true},
		{"plain static page, nothing testable", "https://example.com/about", "<html><body>About us</body></html>", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldTestBlindSQLi(tc.pageURL, tc.body); got != tc.want {
				t.Errorf("shouldTestBlindSQLi(%q, ...) = %v, want %v", tc.pageURL, got, tc.want)
			}
		})
	}
}
