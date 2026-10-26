package scan

import "testing"

// TestIsDirectoryShapedDiscovery locks in the filter requested
// directly by the user: a webenum-phase discovery hit that looks like
// a real application route ("/admin") should become an additional
// crawl seed, but a config/backup/credential dump file (".git/HEAD",
// ".env", "backup.sql") has nothing to crawl into and no form/XSS
// surface to test, so it must not.
func TestIsDirectoryShapedDiscovery(t *testing.T) {
	cases := []struct {
		url  string
		want bool
	}{
		{"https://example.com/admin", true},
		{"https://example.com/dashboard", true},
		{"https://example.com/admin.php", true},
		{"https://example.com/panel.aspx", true},
		{"https://example.com/.git/HEAD", false},
		{"https://example.com/.git/config", false},
		{"https://example.com/.env", false},
		{"https://example.com/.env.example", false},
		{"https://example.com/backup.zip", false},
		{"https://example.com/backup.sql", false},
		{"https://example.com/config.yml", false},
		{"https://example.com/id_rsa.pem", false},
		{"https://example.com/server.key", false},
	}
	for _, tc := range cases {
		t.Run(tc.url, func(t *testing.T) {
			if got := isDirectoryShapedDiscovery(tc.url); got != tc.want {
				t.Errorf("isDirectoryShapedDiscovery(%q) = %v, want %v", tc.url, got, tc.want)
			}
		})
	}
}
