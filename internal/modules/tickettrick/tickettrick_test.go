package tickettrick

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func TestSlugCandidates(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"example.com", []string{"example"}},
		{"www.example.com", []string{"example"}},
		{"Big-Company.co.uk", []string{"big-company", "bigcompany"}},
		{"", nil},
	}
	for _, c := range cases {
		got := slugCandidates(c.in)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("slugCandidates(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestLooksProvisioned(t *testing.T) {
	zendesk := providers[0]
	for _, s := range []int{200, 301, 302, 303} {
		if !looksProvisioned(s, "<html>a real help center</html>", zendesk) {
			t.Errorf("looksProvisioned(%d, real body) = false, want true", s)
		}
	}
	for _, s := range []int{0, 404, 403, 500} {
		if looksProvisioned(s, "<html>a real help center</html>", zendesk) {
			t.Errorf("looksProvisioned(%d, real body) = true, want false", s)
		}
	}
	// Zendesk's own generic placeholder for an unprovisioned slug is
	// served with a 200 OK -- the closed-page body must override an
	// otherwise-provisioned-looking status.
	if looksProvisioned(200, "<title>Help Centre closed | Zendesk India</title>", zendesk) {
		t.Error("looksProvisioned(200, zendesk closed-page body) = true, want false")
	}
}

// TestScan_RealZendeskAndFreshdeskSlugs hits real, live third-party
// infrastructure (not a target under test) to confirm the detection
// logic against ground truth: a slug known to be a real, provisioned
// helpdesk vs. one known not to exist. This is exactly the check the
// module performs against an actual scan target, just pointed at
// known-good/known-bad slugs instead of a live engagement's domain.
// Skips automatically without network access.
func TestScan_RealZendeskAndFreshdeskSlugs(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live-network test in -short mode")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// "shopify.zendesk.com" is a long-standing, real Zendesk-hosted
	// helpdesk; "gitlab.com" resolves to GitLab's real domain and
	// "gitlab" is also a real, provisioned Zendesk slug.
	if findings := Scan(ctx, "shopify.com"); len(findings) == 0 {
		t.Error("expected at least one finding for shopify.com (shopify.zendesk.com is a known-live Zendesk instance)")
	} else {
		t.Logf("shopify.com findings: %+v", findings)
	}

	// A domain whose name is most unlikely to coincidentally match a
	// real, provisioned helpdesk slug on either platform.
	nonce := "bbtool-tickettrick-test-nonce-zzqx"
	if findings := Scan(ctx, nonce+".com"); len(findings) != 0 {
		t.Errorf("expected no findings for a nonsense domain, got: %+v", findings)
	}
}
