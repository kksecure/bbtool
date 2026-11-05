package scan

import (
	"testing"

	"bbtool/internal/modules/apischema"
	"bbtool/internal/scope"
)

// TestInScopeURL_RejectsThirdPartyHost locks in the scope backstop that
// stops the per-page / upload / autoregister batteries from ever testing a
// URL on an out-of-scope host that was filed under an in-scope one (found
// live, salesflare.com: the login flow redirected to github.com's OAuth
// endpoint and it was being SSRF/SQLi-tested).
func TestInScopeURL_RejectsThirdPartyHost(t *testing.T) {
	m := scope.New(scope.Scope{RootDomain: "salesflare.com", DenyPatterns: []string{"blog.salesflare.com"}})
	cases := []struct {
		url  string
		want bool
	}{
		{"https://github.com/login/oauth/authorize?client_id=x&next=/etc/passwd", false},
		{"https://identity.1.azurestaticapps.net/.auth/login/github/callback", false},
		{"https://aidashboard.salesflare.com/app?x=1", true},
		{"https://salesflare.com/", true},
		{"https://www.salesflare.com/pricing", true},
		{"not a url at all", false},
	}
	for _, c := range cases {
		if got := inScopeURL(m, c.url); got != c.want {
			t.Errorf("inScopeURL(%q) = %v, want %v", c.url, got, c.want)
		}
	}
}

// TestInScopeEndpoints_DropsThirdPartyEndpoints locks in that the shared
// documented-endpoint list never carries an endpoint resolving to an
// out-of-scope host into the massassign/nosqli/apibola/... battery.
func TestInScopeEndpoints_DropsThirdPartyEndpoints(t *testing.T) {
	m := scope.New(scope.Scope{RootDomain: "salesflare.com"})
	eps := []apischema.Endpoint{
		{Path: "/api/users", Method: "GET"},                                   // relative -> resolves in-scope -> kept
		{Path: "https://salesflare.com/api/orders", Method: "POST"},           // absolute in-scope -> kept
		{Path: "https://github.com/login/oauth/authorize", Method: "GET"},     // absolute off-scope -> dropped
		{Path: "https://identity.1.azurestaticapps.net/.auth", Method: "GET"}, // off-scope -> dropped
	}
	got := inScopeEndpoints(m, "https://salesflare.com", eps)
	if len(got) != 2 {
		t.Fatalf("expected 2 in-scope endpoints kept, got %d: %+v", len(got), got)
	}
	for _, ep := range got {
		if ep.Path != "/api/users" && ep.Path != "https://salesflare.com/api/orders" {
			t.Errorf("unexpected endpoint kept: %q", ep.Path)
		}
	}
}
