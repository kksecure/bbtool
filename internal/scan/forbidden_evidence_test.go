package scan

import "testing"

// TestIsBlockedEvidence locks in the exact bug a live client scan
// surfaced: webenum's curated-path check (sensitivefiles.go) reports a
// path as "present" for status 200, 403, OR 401 (so a bypass attempt
// has something to work with), but a 403/401 response is NOT actually
// "Exposed" -- persisting a finding titled "Exposed .git directory"
// whose own Evidence reads "HTTP 403 Forbidden" is a direct
// contradiction. isBlockedEvidence is what scan.go's webenum-finding
// loop uses to withhold that misleading finding until
// tryForbiddenBypass independently confirms a real bypass.
func TestIsBlockedEvidence(t *testing.T) {
	cases := []struct {
		evidence string
		want     bool
	}{
		{"HTTP 403 Forbidden", true},
		{"HTTP 401 Unauthorized", true},
		{"HTTP 200 OK", false},
		{"HTTP 200 OK -- confirmed AWS access key in response body: \"AKIA...\"", false},
		{"", false},
		// A body that happens to mention "403" in prose, not as the
		// actual HTTP status prefix, must not match.
		{"the page mentions error 403 somewhere in its text", false},
	}
	for _, c := range cases {
		if got := isBlockedEvidence(c.evidence); got != c.want {
			t.Errorf("isBlockedEvidence(%q) = %v, want %v", c.evidence, got, c.want)
		}
	}
}
