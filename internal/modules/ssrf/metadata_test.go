package ssrf

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// newFakeURLFetcher builds a real server simulating an app with a
// genuinely SSRF-vulnerable "url" parameter: it doesn't actually fetch
// anything over the network (which would be both slow and unsafe in a
// test), but reflects a distinctive, real-shaped signature for
// whichever known-vulnerable target URL was requested -- exactly what
// a real vulnerable proxy/fetch feature would return by actually
// fetching that URL server-side. vulnerableTo lists which payload URLs
// this fake target "successfully fetches" (an empty list simulates a
// properly-guarded app that fetches nothing attacker-controlled).
func newFakeURLFetcher(t *testing.T, vulnerableTo map[string]string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		if body, ok := vulnerableTo[target]; ok {
			fmt.Fprint(w, body)
			return
		}
		fmt.Fprint(w, "<html><body>no such data</body></html>")
	}))
}

const fakeAWSMetadataBody = `{"instance-id":"i-0123456789abcdef0","ami-id":"ami-0abcdef1234567890","hostname":"ip-10-0-0-1"}`

func TestTest_ConfirmsAWSMetadataLeakViaQueryParam(t *testing.T) {
	srv := newFakeURLFetcher(t, map[string]string{
		"http://169.254.169.254/latest/meta-data/": fakeAWSMetadataBody,
	})
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "AWS") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an AWS metadata finding, got %+v", findings)
	}
	if !found.Exploited {
		t.Error("expected Exploited=true")
	}
	if found.Severity != SeverityCritical {
		t.Errorf("expected Critical severity, got %q", found.Severity)
	}
}

func TestTest_NoFindingWhenNothingIsFetched(t *testing.T) {
	srv := newFakeURLFetcher(t, nil) // vulnerable to nothing -- a properly-guarded app
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a properly-guarded app, got %+v", findings)
	}
}

func TestTest_NoFindingWhenAWSPayloadURLOnlyReflectedVerbatim(t *testing.T) {
	// A real false positive caught live: a generic "render this value"
	// endpoint that just echoes back whatever it doesn't recognize --
	// including the raw SSRF payload URL itself, which for AWS's IAM
	// role-credentials endpoint happens to contain the literal
	// substring "iam/security-credentials", matching awsMetadataRe on
	// its own even though nothing was ever fetched server-side.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "Rendered: %s", r.URL.Query().Get("url"))
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=hello", nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "AWS") {
			t.Errorf("expected no AWS metadata finding when the payload URL is only reflected verbatim, got %+v", f)
		}
	}
}

func TestTest_NoFindingWhenGCPPayloadURLOnlyReflectedURLEncoded(t *testing.T) {
	// Real false positive caught live against ems.dotsquares.com: a
	// generic app page reflects the CURRENT REQUEST's own URL-encoded
	// query string somewhere (a canonical link, a "current page"
	// tracking field) regardless of which parameter is set. Since
	// "computeMetadata" is part of the GCP payload URL's own text and
	// contains no characters that need percent-encoding, it survives a
	// URL-encoded reflection of the whole payload completely unchanged
	// -- matching gcpStrongRe on its own even though nothing was ever
	// fetched server-side. Confirmed live: this exact pattern fired
	// "SSRF confirmed" on 8 different guessed parameter names against
	// the SAME endpoint, all from this one reflection mechanism.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		fmt.Fprintf(w, `<html><head><link rel="canonical" href="%s?url=%s" /></head><body>EMS</body></html>`,
			r.URL.Path, url.QueryEscape(target))
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=hello", nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "Google Cloud") {
			t.Errorf("expected no GCP metadata finding when the payload URL is only reflected URL-encoded, got %+v", f)
		}
	}
}

// TestTest_NoFindingWhenGCPPayloadURLOnlyReflectedJSONEscaped is a real
// false positive caught live against remap101.co.uk (2026-09-21): a
// WooCommerce "WOOF" products-filter plugin JSON-encodes the current
// request's raw query string into an inline `woof_current_values` JS
// variable on EVERY page load, regardless of which parameter name was
// set -- standard PHP json_encode() escapes "/" as "\/". Since none of
// the (at the time) three reflection strips matched that backslash-
// escaped form, "computeMetadata" (part of the GCP payload URL's own
// text, containing no "/" itself) survived and matched gcpStrongRe on
// its own, firing "SSRF confirmed: Google Cloud instance metadata
// leaked" for all 8 parameter names bbtool tries against a page that
// never made any server-side fetch at all.
func TestTest_NoFindingWhenGCPPayloadURLOnlyReflectedJSONEscaped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		jsonEscaped := strings.ReplaceAll(target, "/", `\/`)
		fmt.Fprintf(w, `<html><body><script>woof_current_values = {"url":"%s"};</script></body></html>`, jsonEscaped)
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=hello", nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "Google Cloud") {
			t.Errorf("expected no GCP metadata finding when the payload URL is only reflected JSON-escaped, got %+v", f)
		}
	}
}

// TestTest_NoFindingWhenAWSIAMPathOnlyReflectedVerbatim proves the same
// self-referential-term fix for AWS: "iam/security-credentials" was
// removed from awsMetadataRe because it's a literal substring of that
// provider's own payload URL, so a page reflecting it (via ANY
// encoding, not just the ones actively stripped) must never
// false-positive on its own.
func TestTest_NoFindingWhenAWSIAMPathOnlyReflectedVerbatim(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "Rendered: %s", r.URL.Query().Get("url"))
	}))
	defer srv.Close()

	// awsIAMSecurityCredentialsURL is tried directly as one of
	// cloudMetadataPayloads, so this exercises the exact same code path
	// as the earlier "reflected verbatim" test, but for the payload URL
	// containing "iam/security-credentials" in its own path.
	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=hello", nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "AWS") {
			t.Errorf("expected no AWS metadata finding when the IAM-credentials payload URL is only reflected verbatim, got %+v", f)
		}
	}
}

func TestTest_ConfirmsGCPMetadataLeak(t *testing.T) {
	srv := newFakeURLFetcher(t, map[string]string{
		"http://metadata.google.internal/computeMetadata/v1beta1/?recursive=true": `{"project":{"projectId":"my-real-project"},"instance":{"id":123}}`,
	})
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=x", nil, nil, nil)
	var found bool
	for _, f := range findings {
		if strings.Contains(f.Title, "Google Cloud") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a Google Cloud metadata finding, got %+v", findings)
	}
}

// fakeAWSRootListingBody is what a real AWS instance's
// http://169.254.169.254/latest/meta-data/ root listing actually looks
// like -- a plain-text, newline-separated list of top-level metadata
// category names (confirmed against real AWS documentation), which is
// why this (not the IAM security-credentials endpoint itself, whose own
// response is just a bare role name with no "instance-id"/"ami-id"
// text at all) is what self-confirms via awsMetadataRe in practice --
// see extractAWSRoleNames' own call site for why the exploit chain
// below has to fetch the IAM listing as a SEPARATE follow-up request
// rather than relying on it being the payload that already matched.
const fakeAWSRootListingBody = "ami-id\nami-launch-index\nhostname\niam/\ninstance-id\ninstance-type\n"

// TestTest_ChainsIntoIAMRoleCredentialsAfterConfirmedAWSLeak locks in
// the SSRF-to-cloud-credential-theft exploit chain: once the root
// metadata listing confirms a real AWS leak, Test separately probes the
// IAM security-credentials listing endpoint through the same confirmed
// vector, and -- finding a real role name there -- fetches that role's
// own live temporary credentials too. LeakedContent must carry the raw
// JSON so the caller (scan.go) can run it through secretscan/correlate,
// which is what actually confirms the credential grants real AWS
// access via STS.
func TestTest_ChainsIntoIAMRoleCredentialsAfterConfirmedAWSLeak(t *testing.T) {
	roleCredsJSON := `{"Code":"Success","Type":"AWS-HMAC","AccessKeyId":"ASIAIOSFODNN7EXAMPLE","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY","Token":"tokentokentoken"}`
	srv := newFakeURLFetcher(t, map[string]string{
		"http://169.254.169.254/latest/meta-data/":             fakeAWSRootListingBody,
		awsIAMSecurityCredentialsURL:                           "my-real-instance-role\n",
		awsIAMSecurityCredentialsURL + "my-real-instance-role": roleCredsJSON,
	})
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=x", nil, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "AWS") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an AWS metadata finding, got %+v", findings)
	}
	if found.LeakedContent != roleCredsJSON {
		t.Errorf("expected LeakedContent to carry the role's real credentials JSON, got %q", found.LeakedContent)
	}
}

// TestTest_NoLeakedContentWhenIAMListingHasNoRealRole proves the chain
// stays silent (never guesses/fabricates a role name) when the IAM
// listing endpoint doesn't genuinely respond with anything role-shaped
// -- the common case for a target where this specific follow-up
// request either isn't reachable or the app isn't actually vulnerable
// for that particular fetched URL.
func TestTest_NoLeakedContentWhenIAMListingHasNoRealRole(t *testing.T) {
	srv := newFakeURLFetcher(t, map[string]string{
		"http://169.254.169.254/latest/meta-data/": fakeAWSRootListingBody,
		// awsIAMSecurityCredentialsURL deliberately NOT in the map --
		// newFakeURLFetcher returns its generic "no such data" body,
		// simulating the follow-up request finding nothing usable.
	})
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=x", nil, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "AWS") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an AWS metadata finding, got %+v", findings)
	}
	if found.LeakedContent != "" {
		t.Errorf("expected no LeakedContent when the IAM listing follow-up found no real role, got %q", found.LeakedContent)
	}
}

// TestTest_ChainsIntoGCPServiceAccountTokenAfterConfirmedLeak locks in
// the same exploit chain as AWS's above, for GCP: once the metadata
// leak is confirmed, Test separately probes the default service-
// account token endpoint through the same confirmed vector, and
// LeakedContent must carry the raw token JSON for scan.go to run
// through secretscan/correlate (which is what actually confirms the
// token grants real GCP access via Google's own tokeninfo endpoint).
func TestTest_ChainsIntoGCPServiceAccountTokenAfterConfirmedLeak(t *testing.T) {
	tokenJSON := `{"access_token":"ya29.c.real-fake-token-for-testing","expires_in":3599,"token_type":"Bearer"}`
	srv := newFakeURLFetcher(t, map[string]string{
		"http://metadata.google.internal/computeMetadata/v1beta1/?recursive=true": `{"project":{"projectId":"my-real-project"},"instance":{"id":123}}`,
		gcpServiceAccountTokenURL: tokenJSON,
	})
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=x", nil, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "Google Cloud") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a Google Cloud metadata finding, got %+v", findings)
	}
	if found.LeakedContent != tokenJSON {
		t.Errorf("expected LeakedContent to carry the real token JSON, got %q", found.LeakedContent)
	}
}

// TestTest_NoLeakedContentWhenGCPTokenEndpointUnreachable proves the
// chain stays silent when the follow-up token request doesn't come
// back with anything token-shaped -- the common case when the app's
// own internal fetcher doesn't send the required Metadata-Flavor
// header (see the package doc comment on cloudMetadataPayload).
func TestTest_NoLeakedContentWhenGCPTokenEndpointUnreachable(t *testing.T) {
	srv := newFakeURLFetcher(t, map[string]string{
		"http://metadata.google.internal/computeMetadata/v1beta1/?recursive=true": `{"project":{"projectId":"my-real-project"},"instance":{"id":123}}`,
		// gcpServiceAccountTokenURL deliberately NOT in the map.
	})
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=x", nil, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "Google Cloud") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a Google Cloud metadata finding, got %+v", findings)
	}
	if found.LeakedContent != "" {
		t.Errorf("expected no LeakedContent when the token follow-up found nothing usable, got %q", found.LeakedContent)
	}
}

const fakeAzureMetadataBody = `{"compute":{"vmId":"12345678-1234-1234-1234-123456789012","azEnvironment":"AzurePublicCloud","location":"eastus"}}`

// TestTest_ChainsIntoAzureManagedIdentityTokenAfterConfirmedLeak locks
// in the same exploit chain as AWS/GCP's above, for Azure: once the
// metadata leak is confirmed, Test separately probes the managed-
// identity IMDS token endpoint through the same confirmed vector, and
// LeakedContent must carry the raw token JSON for scan.go to run
// through secretscan/correlate (which is what actually confirms the
// token grants real Azure access via Azure Resource Manager).
func TestTest_ChainsIntoAzureManagedIdentityTokenAfterConfirmedLeak(t *testing.T) {
	tokenJSON := `{"access_token":"eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.fake.sig","expires_on":"1700000000","resource":"https://management.azure.com/","token_type":"Bearer"}`
	srv := newFakeURLFetcher(t, map[string]string{
		"http://169.254.169.254/metadata/instance?api-version=2017-04-02": fakeAzureMetadataBody,
		azureManagedIdentityTokenURL:                                      tokenJSON,
	})
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=x", nil, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "Azure") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an Azure metadata finding, got %+v", findings)
	}
	if found.LeakedContent != tokenJSON {
		t.Errorf("expected LeakedContent to carry the real token JSON, got %q", found.LeakedContent)
	}
}

// TestTest_NoLeakedContentWhenAzureTokenResponseIsGenericOAuthShaped
// proves the "expires_on" requirement actually matters: a generic
// OAuth-shaped response reflecting an "access_token" field (the
// standard "expires_in" field name, not Azure IMDS's own "expires_on")
// must never be trusted as a real Azure IMDS token.
func TestTest_NoLeakedContentWhenAzureTokenResponseIsGenericOAuthShaped(t *testing.T) {
	srv := newFakeURLFetcher(t, map[string]string{
		"http://169.254.169.254/metadata/instance?api-version=2017-04-02": fakeAzureMetadataBody,
		azureManagedIdentityTokenURL:                                      `{"access_token":"not-really-azure-imds","expires_in":3600,"token_type":"Bearer"}`,
	})
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=x", nil, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "Azure") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an Azure metadata finding, got %+v", findings)
	}
	if found.LeakedContent != "" {
		t.Errorf("expected no LeakedContent for a generic OAuth-shaped (non-IMDS) response, got %q", found.LeakedContent)
	}
}
