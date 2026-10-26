package scan

import (
	"testing"

	"bbtool/internal/modules/nuclei"
)

func TestIsBlockedShapedNucleiMatch(t *testing.T) {
	cases := []struct {
		name string
		f    nuclei.Finding
		want bool
	}{
		{"403 in description", nuclei.Finding{Name: "Admin panel exposure", Description: "Returns HTTP 403 unless a valid session is presented"}, true},
		{"forbidden keyword", nuclei.Finding{Name: "Forbidden resource detected"}, true},
		{"unauthorized keyword", nuclei.Finding{Description: "the endpoint returns unauthorized without credentials"}, true},
		{"cve fingerprint, unrelated", nuclei.Finding{Name: "Apache Struts CVE-2017-5638 detection", Description: "Detects a vulnerable Struts version via response header"}, false},
		{"exposed panel, no auth signal", nuclei.Finding{Name: "Grafana Panel Detected", Description: "A Grafana instance was found"}, false},
		{"subdomain takeover, unrelated", nuclei.Finding{Name: "AWS S3 Bucket Takeover", Description: "The CNAME points to an unclaimed S3 bucket"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isBlockedShapedNucleiMatch(tc.f); got != tc.want {
				t.Errorf("isBlockedShapedNucleiMatch(%+v) = %v, want %v", tc.f, got, tc.want)
			}
		})
	}
}
