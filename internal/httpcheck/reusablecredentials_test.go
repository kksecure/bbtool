package httpcheck

import (
	"strings"
	"testing"
)

func TestExtractReusableCredentials_RealValues(t *testing.T) {
	body := `
DB_USERNAME=admin
DB_PASSWORD=SuperSecretP4ss!
AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
STRIPE_KEY=sk_live_51H8xxxxxxxxxxxxxxxxxxxxxxxx
`
	creds := ExtractReusableCredentials(body)
	got := map[string]ReusableCredential{}
	for _, c := range creds {
		got[c.Provider] = c
	}

	if c, ok := got["generic_login"]; !ok {
		t.Errorf("expected a generic_login credential, got %+v", creds)
	} else if c.Username != "admin" || c.Value != "SuperSecretP4ss!" {
		t.Errorf("generic_login credential wrong: %+v", c)
	}

	if c, ok := got["aws"]; !ok {
		t.Errorf("expected an aws credential, got %+v", creds)
	} else if c.Username != "AKIAABCDEFGHIJKLMNOP" || c.Value != "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" {
		t.Errorf("aws credential wrong: %+v", c)
	}

	if c, ok := got["stripe"]; !ok || c.Value == "" {
		t.Errorf("expected a stripe credential, got %+v", creds)
	}
}

// TestExtractReusableCredentials_RejectsPlaceholders is the false-
// positive-by-design guardrail: a stock .env.example/template file
// (Laravel's own default ships literal "null" for optional secrets,
// per envAssignmentValid's own doc comment) must never be returned as
// something worth actually trying against a login form or cloud API.
func TestExtractReusableCredentials_RejectsPlaceholders(t *testing.T) {
	body := `
DB_USERNAME=your_username_here
DB_PASSWORD=changeme
AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP
AWS_SECRET_ACCESS_KEY=YOUR_SECRET_ACCESS_KEY_GOES_HERE_1234567
API_KEY=null
`
	creds := ExtractReusableCredentials(body)
	for _, c := range creds {
		t.Errorf("expected no credentials extracted from an all-placeholder template, got %+v", c)
	}
}

func TestExtractReusableCredentials_NoAWSSecretMeansNoAWSCredential(t *testing.T) {
	// An access key ID alone (no matching secret in the same body)
	// can't authenticate anything -- must not be surfaced as reusable.
	body := "AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP\n"
	creds := ExtractReusableCredentials(body)
	for _, c := range creds {
		if c.Provider == "aws" {
			t.Errorf("expected no aws credential without a paired secret, got %+v", c)
		}
	}
}

func TestExtractReusableCredentials_EmptyBody(t *testing.T) {
	if creds := ExtractReusableCredentials(""); len(creds) != 0 {
		t.Errorf("expected no credentials from an empty body, got %+v", creds)
	}
}

// TestExtractReusableCredentials_AWSJSONShape locks in the exploit
// chain from internal/modules/ssrf/metadata.go: a cloud instance-
// metadata IAM security-credentials response is JSON
// ("SecretAccessKey": "...") rather than a .env file's KEY=value
// convention, which the ORIGINAL aws_secret_access_key= regex alone
// never matched -- this is the case that made the SSRF-to-metadata
// exploit chain's follow-up credential fetch actually reusable.
func TestExtractReusableCredentials_AWSJSONShape(t *testing.T) {
	body := `{"Code":"Success","Type":"AWS-HMAC","AccessKeyId":"ASIAIOSFODNN7EXAMPLE","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY","Token":"abc123"}`
	creds := ExtractReusableCredentials(body)
	var found *ReusableCredential
	for i := range creds {
		if creds[i].Provider == "aws" {
			found = &creds[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an aws credential extracted from the JSON-shaped metadata response, got %+v", creds)
	}
	if found.Username != "ASIAIOSFODNN7EXAMPLE" || found.Value != "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" {
		t.Errorf("aws credential wrong: %+v", found)
	}
}

// TestExtractReusableCredentials_GCPAccessTokenJSONShape locks in the
// GCP half of the SSRF-to-metadata exploit chain from
// internal/modules/ssrf/metadata.go: the default service-account token
// endpoint's JSON response.
func TestExtractReusableCredentials_GCPAccessTokenJSONShape(t *testing.T) {
	body := `{"access_token":"ya29.c.real-fake-token-for-testing","expires_in":3599,"token_type":"Bearer"}`
	creds := ExtractReusableCredentials(body)
	var found *ReusableCredential
	for i := range creds {
		if creds[i].Provider == "gcp_access_token" {
			found = &creds[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a gcp_access_token credential, got %+v", creds)
	}
	if found.Value != "ya29.c.real-fake-token-for-testing" {
		t.Errorf("gcp_access_token credential wrong: %+v", found)
	}
}

// TestExtractReusableCredentials_NoGCPTokenForNonGoogleShapedToken
// proves the "ya29." prefix requirement actually matters -- a generic
// unrelated OAuth response using the exact same "access_token" field
// name must never be misclassified as a Google token.
func TestExtractReusableCredentials_NoGCPTokenForNonGoogleShapedToken(t *testing.T) {
	body := `{"access_token":"some-other-vendors-opaque-token","expires_in":3600}`
	for _, c := range ExtractReusableCredentials(body) {
		if c.Provider == "gcp_access_token" {
			t.Errorf("expected no gcp_access_token credential for a non-Google-shaped token, got %+v", c)
		}
	}
}

const fakeGCPServiceAccountKeyJSON = `{
  "type": "service_account",
  "project_id": "my-real-project",
  "private_key_id": "abc123",
  "private_key": "-----BEGIN PRIVATE KEY-----\nMIIfakefakefakefakefakefakefakefake\n-----END PRIVATE KEY-----\n",
  "client_email": "test-sa@my-real-project.iam.gserviceaccount.com",
  "client_id": "123456789",
  "token_uri": "https://oauth2.googleapis.com/token"
}`

// TestExtractReusableCredentials_GCPServiceAccountKey locks in
// detection of a full, standalone GCP service-account JSON key -- the
// non-SSRF leak source (a repo/.env/backup file), distinct from the
// bare-token SSRF exploit chain above.
func TestExtractReusableCredentials_GCPServiceAccountKey(t *testing.T) {
	creds := ExtractReusableCredentials(fakeGCPServiceAccountKeyJSON)
	var found *ReusableCredential
	for i := range creds {
		if creds[i].Provider == "gcp_service_account_key" {
			found = &creds[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a gcp_service_account_key credential, got %+v", creds)
	}
	if found.Username != "test-sa@my-real-project.iam.gserviceaccount.com" {
		t.Errorf("expected Username to carry client_email, got %+v", found)
	}
	if !strings.Contains(found.Value, "PRIVATE KEY") || !strings.Contains(found.Value, "token_uri") {
		t.Errorf("expected Value to carry the re-marshaled key JSON with its private key and token_uri, got %q", found.Value)
	}
}

// TestExtractReusableCredentials_NoGCPKeyWithoutRealPrivateKey proves a
// bare "type":"service_account" mention (a doc snippet, a truncated
// log line) is never enough on its own -- see extractGCPServiceAccountKey's
// own doc comment.
func TestExtractReusableCredentials_NoGCPKeyWithoutRealPrivateKey(t *testing.T) {
	body := `See the "type": "service_account" field in your downloaded key file.`
	for _, c := range ExtractReusableCredentials(body) {
		if c.Provider == "gcp_service_account_key" {
			t.Errorf("expected no gcp_service_account_key credential from a bare mention with no real key, got %+v", c)
		}
	}
}

// TestExtractReusableCredentials_AzureManagedIdentityTokenJSONShape
// locks in the Azure half of the SSRF-to-metadata exploit chain: the
// managed-identity IMDS token endpoint's JSON response, distinguished
// from a generic OAuth response by its "expires_on" field name.
func TestExtractReusableCredentials_AzureManagedIdentityTokenJSONShape(t *testing.T) {
	body := `{"access_token":"eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.fake.sig","expires_on":"1700000000","resource":"https://management.azure.com/","token_type":"Bearer"}`
	creds := ExtractReusableCredentials(body)
	var found *ReusableCredential
	for i := range creds {
		if creds[i].Provider == "azure_managed_identity_token" {
			found = &creds[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an azure_managed_identity_token credential, got %+v", creds)
	}
	if found.Value != "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.fake.sig" {
		t.Errorf("azure_managed_identity_token credential wrong: %+v", found)
	}
}

// TestExtractReusableCredentials_NoAzureTokenForGenericOAuthShape
// proves the "expires_on" requirement actually matters -- a generic
// OAuth response using the standard "expires_in" field name must never
// be misclassified as an Azure IMDS token.
func TestExtractReusableCredentials_NoAzureTokenForGenericOAuthShape(t *testing.T) {
	body := `{"access_token":"some-generic-oauth-token","expires_in":3600,"token_type":"Bearer"}`
	for _, c := range ExtractReusableCredentials(body) {
		if c.Provider == "azure_managed_identity_token" {
			t.Errorf("expected no azure_managed_identity_token credential for a generic (expires_in) OAuth response, got %+v", c)
		}
	}
}

// TestExtractReusableCredentials_AzureClientCredentials locks in
// detection of a leaked Azure AD client_id/client_secret/tenant_id
// triple, e.g. a Terraform/CI .env file -- both the AZURE_* and ARM_*
// env-var conventions are real-world common.
func TestExtractReusableCredentials_AzureClientCredentials(t *testing.T) {
	body := `
ARM_CLIENT_ID=11111111-2222-3333-4444-555555555555
ARM_CLIENT_SECRET=SuperSecretAzureClientSecret123!
ARM_TENANT_ID=66666666-7777-8888-9999-000000000000
`
	creds := ExtractReusableCredentials(body)
	var found *ReusableCredential
	for i := range creds {
		if creds[i].Provider == "azure_client_credentials" {
			found = &creds[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an azure_client_credentials credential, got %+v", creds)
	}
	if found.Username != "11111111-2222-3333-4444-555555555555" ||
		found.Value != "SuperSecretAzureClientSecret123!" ||
		found.TenantID != "66666666-7777-8888-9999-000000000000" {
		t.Errorf("azure_client_credentials credential wrong: %+v", found)
	}
}

// TestExtractReusableCredentials_NoAzureCredentialsWithoutAllThree
// proves the triple is required together -- any two alone can't
// authenticate as an Azure AD service principal.
func TestExtractReusableCredentials_NoAzureCredentialsWithoutAllThree(t *testing.T) {
	body := "ARM_CLIENT_ID=11111111-2222-3333-4444-555555555555\nARM_CLIENT_SECRET=SuperSecretAzureClientSecret123!\n"
	for _, c := range ExtractReusableCredentials(body) {
		if c.Provider == "azure_client_credentials" {
			t.Errorf("expected no azure_client_credentials credential without a tenant ID, got %+v", c)
		}
	}
}
