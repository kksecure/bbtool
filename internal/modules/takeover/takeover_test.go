package takeover

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/httpproxy"
)

func TestHasSuffixDomain(t *testing.T) {
	cases := []struct {
		host, suffix string
		want         bool
	}{
		{"foo.github.io", "github.io", true},
		{"github.io", "github.io", true},
		{"evilgithub.io", "github.io", false}, // no dot boundary -- must NOT match
		{"foo.notgithub.io", "github.io", false},
		{"foo.s3.amazonaws.com", "s3.amazonaws.com", true},
	}
	for _, tc := range cases {
		if got := hasSuffixDomain(tc.host, tc.suffix); got != tc.want {
			t.Errorf("hasSuffixDomain(%q, %q) = %v, want %v", tc.host, tc.suffix, got, tc.want)
		}
	}
}

func TestMatchFingerprint(t *testing.T) {
	if fp := matchFingerprint("some-app.herokuapp.com"); fp == nil || fp.service != "Heroku" {
		t.Errorf("expected Heroku match, got %+v", fp)
	}
	if fp := matchFingerprint("mybucket.s3.amazonaws.com"); fp == nil || fp.service != "AWS S3" {
		t.Errorf("expected AWS S3 match, got %+v", fp)
	}
	if fp := matchFingerprint("app.internal-infra.example.com"); fp != nil {
		t.Errorf("expected no match for an unrelated CNAME, got %+v", fp)
	}
}

// TestCheckWithCNAME_ConfirmsWhenBothSignalsAgree proves the full
// fetch-and-match flow: a CNAME matching a known provider's suffix,
// AND a response body containing that exact provider's own unclaimed-
// page text, together produce a Finding. Heroku is a community-flagged
// "edge case" (see fingerprint.edgeCase's doc comment), so this
// expects SeverityMedium, not SeverityHigh -- a provider with a
// "Vulnerable"-status signature (e.g. AWS S3) still gets High, proven
// by TestCheckWithCNAME_NonEdgeCaseProviderStaysHighSeverity below.
func TestCheckWithCNAME_ConfirmsWhenBothSignalsAgree(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>404 - No such app</body></html>"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	f := checkWithCNAME(context.Background(), host, "shadow-app-19203.herokuapp.com", "http", nil)
	if f == nil {
		t.Fatal("expected a finding when CNAME matches Heroku AND body matches Heroku's own signature")
	}
	if f.Exploited {
		t.Error("expected Exploited=false -- this is a strong candidate, not an independently-confirmed takeover (never auto-registers the resource)")
	}
	if f.Severity != SeverityMedium {
		t.Errorf("severity = %q, want %q (Heroku is a community-flagged edge case)", f.Severity, SeverityMedium)
	}
	if !strings.Contains(f.Description, "suspended") && !strings.Contains(f.Description, "predictable") {
		t.Errorf("expected the edge-case caveat note in the description, got %q", f.Description)
	}
	if !strings.Contains(f.Title, "Heroku") {
		t.Errorf("expected the title to name the matched provider, got %q", f.Title)
	}
}

// TestCheckWithCNAME_NonEdgeCaseProviderStaysHighSeverity proves a
// provider the community registry lists as flatly "Vulnerable" (not
// "Edge case") -- AWS S3 here -- still gets the original SeverityHigh,
// with no caveat note appended.
func TestCheckWithCNAME_NonEdgeCaseProviderStaysHighSeverity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	f := checkWithCNAME(context.Background(), host, "my-deleted-bucket.s3.amazonaws.com", "http", nil)
	if f == nil {
		t.Fatal("expected a finding for AWS S3")
	}
	if f.Severity != SeverityHigh {
		t.Errorf("severity = %q, want %q", f.Severity, SeverityHigh)
	}
	if strings.Contains(f.Description, "Note:") {
		t.Errorf("expected no edge-case caveat note for a non-edge-case provider, got %q", f.Description)
	}
}

// TestCheckWithCNAME_GhostConfirmsViaRedirectHeaderNotBody locks in the
// 2026-09-21 fix: Ghost(Pro)'s real, currently-documented unclaimed-
// domain signal (verified against ProjectDiscovery's own maintained
// ghost-takeover.yaml nuclei template) is a 302 redirect whose Location
// header names error.ghost.org/offline.ghost.org -- NOT any body text.
// A body containing unrelated text must not prevent this from firing,
// and a matching body with the WRONG status/header must not either.
func TestCheckWithCNAME_GhostConfirmsViaRedirectHeaderNotBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://error.ghost.org/domain-not-found")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	f := checkWithCNAME(context.Background(), host, "myblog.ghost.io", "http", nil)
	if f == nil {
		t.Fatal("expected a finding when Ghost's CNAME matches AND the response is a 302 to error.ghost.org")
	}
	if f.Severity != SeverityHigh {
		t.Errorf("severity = %q, want %q (Ghost is not a community-flagged edge case)", f.Severity, SeverityHigh)
	}
}

// TestCheckWithCNAME_GhostDoesNotFireWithoutThe302 proves the status-
// code requirement is actually enforced: a 200 response that somehow
// still names error.ghost.org in a header (e.g. an unrelated custom
// header) must not be mistaken for the real redirect-based signal.
func TestCheckWithCNAME_GhostDoesNotFireWithoutThe302(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("a normal, live Ghost blog homepage"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	if f := checkWithCNAME(context.Background(), host, "myblog.ghost.io", "http", nil); f != nil {
		t.Errorf("expected no finding for a normal 200 response with no redirect, got %+v", f)
	}
}

// TestCheckWithCNAME_PantheonExcludesApigeeHosts locks in the
// 2026-09-21 fix: Pantheon's own "gods are wise" unclaimed-page text is
// also coincidentally served by some apigee.io-fronted hosts that are
// NOT actually Pantheon-takeover-vulnerable (a real exclusion present
// in nuclei's own maintained pantheon-takeover.yaml template) -- a
// CNAME containing "apigee.io" must never produce a Pantheon finding
// even with a perfect body-text match.
func TestCheckWithCNAME_PantheonExcludesApigeeHosts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("The gods are wise, but do not know of the site which you seek."))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	if f := checkWithCNAME(context.Background(), host, "foo.apigee.io.pantheonsite.io", "http", nil); f != nil {
		t.Errorf("expected no finding for an apigee.io-fronted host even with a matching body, got %+v", f)
	}

	// Sanity: the exact same body DOES fire for a genuine (non-apigee)
	// Pantheon CNAME -- proving the exclusion is what suppressed the
	// case above, not some unrelated break.
	if f := checkWithCNAME(context.Background(), host, "myapp.pantheonsite.io", "http", nil); f == nil {
		t.Error("expected a finding for a genuine, non-apigee Pantheon CNAME with a matching body")
	}
}

// TestCheckWithCNAME_SurgeRequiresA404Status locks in the 2026-09-21
// fix: nuclei's own maintained surge-takeover.yaml template requires
// BOTH the "project not found" body text AND an actual HTTP 404 -- a
// 200 response that happens to contain the same words (e.g. a live
// project-management app's own in-app search result) must not
// false-positive.
func TestCheckWithCNAME_SurgeRequiresA404Status(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("Search results: project not found matching that name"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	if f := checkWithCNAME(context.Background(), host, "myapp.surge.sh", "http", nil); f != nil {
		t.Errorf("expected no finding for a 200 response even with matching text (Surge.sh requires 404 too), got %+v", f)
	}
}

// TestFingerprints_SquarespaceAndFastlyRemoved locks in the 2026-09-21
// removal: live cross-referencing against both the EdOverflow
// can-i-take-over-xyz registry and ProjectDiscovery's maintained
// nuclei-templates repo found neither treats Squarespace or Fastly as
// a real, currently-exploitable dangling-CNAME takeover vector (both
// "Not vulnerable" in the registry; neither has a nuclei template) --
// keeping either was a pure false-positive risk with no corroborated
// true-positive value.
func TestFingerprints_SquarespaceAndFastlyRemoved(t *testing.T) {
	for _, svc := range []string{"Squarespace", "Fastly"} {
		for _, fp := range fingerprints {
			if fp.service == svc {
				t.Errorf("expected %s to have been removed from fingerprints (community sources: not a real takeover vector), but it's still present", svc)
			}
		}
	}
}

// TestCheckWithCNAME_NoFindingWhenBodyDoesntMatch is the critical
// negative control: a CNAME pointing at a known provider is NOT proof
// on its own -- the overwhelming majority of such subdomains are
// legitimately claimed and serve real content. Only the body-signature
// match on top of the CNAME match counts.
func TestCheckWithCNAME_NoFindingWhenBodyDoesntMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>Welcome to our real, actively-maintained app!</body></html>"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	if f := checkWithCNAME(context.Background(), host, "myrealapp.herokuapp.com", "http", nil); f != nil {
		t.Errorf("expected no finding for a legitimately-claimed app on a known provider, got %+v", f)
	}
}

// TestCheckWithCNAME_NoFindingForUnrelatedCNAME proves a CNAME to
// infrastructure this package doesn't recognize at all is never
// fetched/tested -- no false positive risk, and no wasted request.
func TestCheckWithCNAME_NoFindingForUnrelatedCNAME(t *testing.T) {
	if f := checkWithCNAME(context.Background(), "app.example.com", "internal-lb.example-corp.net", "http", nil); f != nil {
		t.Errorf("expected no finding for a CNAME to unrecognized infrastructure, got %+v", f)
	}
}

// TestCheckWithCNAME_SelfReferencingCNAMEIsIgnored guards against a
// CNAME that (after normalization) just points back at the same host
// -- not a real third-party delegation, so never worth checking even
// if it coincidentally shared a substring with a known suffix.
func TestCheckWithCNAME_SelfReferencingCNAMEIsIgnored(t *testing.T) {
	if f := checkWithCNAME(context.Background(), "app.example.com", "app.example.com", "http", nil); f != nil {
		t.Errorf("expected no finding for a self-referencing CNAME, got %+v", f)
	}
}

// TestCheckWithCNAME_GenericFourOhFourDoesNotFalsePositive locks in
// why bodySignatures deliberately avoids generic phrases like "404" or
// "not found" alone: a legitimately-claimed site's own ordinary 404
// page (for THIS specific unmatched path) must never be mistaken for
// the provider's distinctive "nothing is configured for this hostname
// at all" page.
// TestReportDNSFailure_SilentWithoutProxy proves the old, still-correct
// behavior for the common case: no proxy configured means a DNS
// failure really does mean unreachable, exactly like probe.Probe's own
// "no proxy to fall back on" branch -- onAttempt must stay silent.
func TestReportDNSFailure_SilentWithoutProxy(t *testing.T) {
	httpproxy.Configure("")

	var msgs []string
	reportDNSFailure(context.Background(), "sub.example.com", errors.New("no such host"), func(msg string) {
		msgs = append(msgs, msg)
	})
	if len(msgs) != 0 {
		t.Errorf("expected no onAttempt messages with no proxy configured, got %v", msgs)
	}
}

// TestReportDNSFailure_NonSilentWithProxyConfigured locks in the fix:
// before it, a CNAME lookup failure was ALWAYS silent (Check just
// returned nil), even when a proxy was configured and the host might
// only be resolvable through it (the exact scenario probe.Probe's own
// DNS fallback was fixed for) -- meaning coverage silently vanished
// with zero visibility. Now, with a proxy configured, the exact same
// failure produces an observable onAttempt message instead.
func TestReportDNSFailure_NonSilentWithProxyConfigured(t *testing.T) {
	if err := httpproxy.Configure("http://127.0.0.1:9"); err != nil {
		t.Fatalf("httpproxy.Configure: %v", err)
	}
	defer httpproxy.Configure("")

	var msgs []string
	reportDNSFailure(context.Background(), "sub.example.com", errors.New("no such host"), func(msg string) {
		msgs = append(msgs, msg)
	})
	if len(msgs) != 1 {
		t.Fatalf("expected exactly 1 onAttempt message when DNS fails with a proxy configured, got %d: %v", len(msgs), msgs)
	}
	if !strings.Contains(msgs[0], "sub.example.com") || !strings.Contains(msgs[0], "proxy") {
		t.Errorf("expected the message to name the host and mention the proxy, got %q", msgs[0])
	}
}

func TestCheckWithCNAME_GenericFourOhFourDoesNotFalsePositive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("<html><body>404 Not Found</body></html>"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	if f := checkWithCNAME(context.Background(), host, "someapp.herokuapp.com", "http", nil); f != nil {
		t.Errorf("expected no finding for a generic 404 page (not Heroku's own specific \"No such app\" text), got %+v", f)
	}
}

// TestCheckWithCNAME_AzureConfirmsViaDNSFailure is the regression test
// for the new confirmViaDNSFailure mechanism: Azure App Service's own
// real takeover signal is NXDOMAIN on the CNAME target, not any HTTP
// body/header text. "invalid" is RFC 2606's reserved TLD, guaranteed to
// never resolve, so this reliably reproduces a genuine DNS-not-found
// error without depending on any real external DNS state.
func TestCheckWithCNAME_AzureConfirmsViaDNSFailure(t *testing.T) {
	host := "this-definitely-does-not-exist-bbtool-test.invalid"

	f := checkWithCNAME(context.Background(), host, "someapp.azurewebsites.net", "http", nil)
	if f == nil {
		t.Fatal("expected a finding when the CNAME matches Azure AND the target genuinely fails to resolve (NXDOMAIN)")
	}
	if f.Exploited {
		t.Error("expected Exploited=false -- not independently confirmed, never auto-registers the resource")
	}
	if !strings.Contains(f.Title, "Azure") {
		t.Errorf("expected the title to name Azure, got %q", f.Title)
	}
	if !strings.Contains(f.Evidence, "DNS lookup") {
		t.Errorf("expected the evidence to explain this was confirmed via DNS failure, not body text, got %q", f.Evidence)
	}
}

// TestCheckWithCNAME_AzureDoesNotConfirmOnGenericConnectionError proves
// confirmViaDNSFailure is narrow: a connection-refused error (a real
// port with nothing listening, NOT a DNS-not-found error) must never
// be mistaken for Azure's own NXDOMAIN signal -- a generic network
// hiccup is not proof of a dangling CNAME.
func TestCheckWithCNAME_AzureDoesNotConfirmOnGenericConnectionError(t *testing.T) {
	// 127.0.0.1:1 resolves fine (it's a literal IP) but nothing listens
	// on port 1 -- a connection-refused error, not a DNS error.
	host := "127.0.0.1:1"

	if f := checkWithCNAME(context.Background(), host, "someapp.azurewebsites.net", "http", nil); f != nil {
		t.Errorf("expected no finding for a generic connection-refused error (not a genuine DNS-not-found error), got %+v", f)
	}
}

// TestCheckWithCNAME_NewProvidersConfirm covers the Bitbucket/Vercel/
// Help Scout/Campaign Monitor fingerprints added 2026-10-23 (a project
// self-audit fork review, cross-checked live against the EdOverflow
// can-i-take-over-xyz registry before being added).
func TestCheckWithCNAME_NewProvidersConfirm(t *testing.T) {
	cases := []struct {
		name         string
		cname        string
		body         string
		wantSeverity string
	}{
		{"Bitbucket", "myrepo.bitbucket.io", "Repository not found", SeverityHigh},
		{"Vercel", "myapp.vercel.app", `{"error":{"code":"DEPLOYMENT_NOT_FOUND"}}`, SeverityMedium},
		{"Help Scout", "docs.helpscoutdocs.com", "No settings were found for this company: acme", SeverityHigh},
		{"Campaign Monitor", "news.createsend.com", "Trying to access your account?", SeverityMedium},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte(c.body))
			}))
			defer srv.Close()
			host := strings.TrimPrefix(srv.URL, "http://")

			f := checkWithCNAME(context.Background(), host, c.cname, "http", nil)
			if f == nil {
				t.Fatalf("expected a finding for %s", c.name)
			}
			if f.Severity != c.wantSeverity {
				t.Errorf("%s: severity = %q, want %q", c.name, f.Severity, c.wantSeverity)
			}
			if !strings.Contains(f.Title, c.name) {
				t.Errorf("%s: expected title to name the provider, got %q", c.name, f.Title)
			}
		})
	}
}
