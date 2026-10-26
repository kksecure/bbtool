package httpcheck

import (
	"encoding/json"
	"regexp"
	"strings"
)

// ReusableCredential is one secret extracted from a response body that
// is specific/typed enough to actually TRY somewhere else, not merely
// report as found. This is a narrower, more specific sibling of
// ClassifySensitiveContent: that function returns the single best/most
// specific human-readable label for a body (for reporting), stopping
// at the first match; this one returns every distinct, PROVIDER-TYPED
// credential it can find (for reuse), because a single leaked file
// commonly carries more than one distinct secret -- a real .env or
// wp-config.php routinely has both an AWS key pair AND a database
// username/password in the same blob.
//
// Extraction here is deliberately permissive (best-effort: a plausible
// candidate is enough to justify one read-only "does this still work"
// attempt elsewhere) -- correctness against false positives lives
// entirely in how a caller CONFIRMS a reuse attempt succeeded (an
// unambiguous provider-identity response, or a genuinely distinguish-
// able authenticated-vs-not comparison), never in how conservatively
// candidates are picked here. The same "never guess a false positive
// into existence, but don't be shy about trying" split this project
// already uses for password-spraying-style checks elsewhere.
type ReusableCredential struct {
	// Provider says which read-only "who am I"/replay check this
	// credential is shaped for: "aws", "stripe", "github", "slack",
	// "sendgrid" (each a fixed-format vendor token with a well-known
	// read-only identity endpoint), "gcp_access_token" (a bare Google
	// OAuth access token, validated via Google's tokeninfo endpoint),
	// "gcp_service_account_key" (a full GCP service-account JSON key,
	// exchanged for a live access token via Google's own JWT-bearer
	// grant before that same tokeninfo validation), "azure_managed_
	// identity_token" (a bare Azure AD access token, validated via
	// Azure Resource Manager's /subscriptions endpoint),
	// "azure_client_credentials" (a client_id/client_secret/tenant_id
	// triple, exchanged for a live access token via Azure AD's
	// client-credentials grant before that same ARM validation),
	// "generic_login" (a username+password pair meant for a login
	// form), or "generic_apikey" (a single bearer-style token meant for
	// an API endpoint, not tied to a specific named vendor).
	Provider string
	Value    string // the primary secret material (API key, token, or password)
	Username string // set only for "generic_login" (username) and "azure_client_credentials" (client ID)
	TenantID string // set only for "azure_client_credentials": the paired Azure AD tenant ID
	Snippet  string // matched text, for evidence/logging
}

var (
	reuseAWSSecretRe  = regexp.MustCompile(`(?i)aws_secret_access_key\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?`)
	// reuseAWSSecretJSONRe covers the SAME secret, in the shape a cloud
	// instance-metadata IAM security-credentials response actually uses
	// ("SecretAccessKey": "...") rather than a .env file's KEY=value
	// convention -- see the SSRF-to-metadata exploit chain in
	// internal/modules/ssrf/metadata.go, which follows a confirmed AWS
	// metadata leak one step further (fetching the named role's own
	// temporary credentials) and hands the raw JSON response through
	// this same function, exactly like any other leaked-secret source.
	reuseAWSSecretJSONRe = regexp.MustCompile(`"SecretAccessKey"\s*:\s*"([^"]+)"`)
	reuseStripeRe     = regexp.MustCompile(`\bsk_live_[0-9a-zA-Z]{10,}\b`)
	reuseGitHubRe     = regexp.MustCompile(`\b(?:ghp_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{60,})\b`)
	reuseSlackRe      = regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)
	reuseSendGridRe   = regexp.MustCompile(`\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}\b`)
	reuseUsernameRe   = regexp.MustCompile(`(?im)^[ \t]*(?:export[ \t]+)?(?:DB_USER(?:NAME)?|MYSQL_USER|APP_USER(?:NAME)?|ADMIN_USER(?:NAME)?)[ \t]*=[ \t]*['"]?([^\s'"]+)['"]?`)
	reusePasswordRe   = regexp.MustCompile(`(?im)^[ \t]*(?:export[ \t]+)?(?:DB_PASSWORD|MYSQL_PASSWORD|APP_PASSWORD|ADMIN_PASSWORD)[ \t]*=[ \t]*['"]?([^\s'"]+)['"]?`)
	reuseGenericKeyRe = regexp.MustCompile(`(?im)^[ \t]*(?:export[ \t]+)?(?:API_KEY|API_SECRET|API_TOKEN|ACCESS_TOKEN)[ \t]*=[ \t]*['"]?([^\s'"]+)['"]?`)

	// reuseGCPAccessTokenRe requires GCP's own unmistakable "ya29."
	// access-token prefix, not a bare generic "access_token" JSON field
	// -- plenty of unrelated OAuth responses use that exact same field
	// name, but only Google issues a token shaped like this. This is
	// the same signal internal/modules/ssrf/metadata.go's own
	// gcpAccessTokenRe uses for the identical leaked-token shape, kept
	// as its own copy per this project's per-module-owns-its-regex
	// convention.
	reuseGCPAccessTokenRe = regexp.MustCompile(`"access_token"\s*:\s*"(ya29\.[0-9A-Za-z_\-\.]+)"`)

	// reuseAzureIMDSTokenRe is only ever applied after confirming
	// "expires_on" (checked separately below) co-occurs in the same
	// body -- Azure's Instance Metadata Service is the one token
	// response shape that names its expiry field "expires_on" rather
	// than the "expires_in" name every standard OAuth token response
	// uses, so requiring both together rules out a coincidental
	// unrelated JSON blob that merely happens to also contain a field
	// literally named "access_token".
	reuseAzureIMDSTokenRe = regexp.MustCompile(`"access_token"\s*:\s*"([0-9A-Za-z_\-\.]+)"`)

	// reuseAzureClientIDRe/reuseAzureClientSecretRe/reuseAzureTenantIDRe
	// match both the Azure SDK's own env-var convention
	// (AZURE_CLIENT_ID/AZURE_CLIENT_SECRET/AZURE_TENANT_ID) and
	// Terraform's equally common ARM_* convention for the exact same
	// three values -- a real leaked .env/CI-config commonly uses either.
	reuseAzureClientIDRe     = regexp.MustCompile(`(?im)^[ \t]*(?:export[ \t]+)?(?:AZURE|ARM)_CLIENT_ID[ \t]*=[ \t]*['"]?([0-9a-fA-F-]{8,36})['"]?`)
	reuseAzureClientSecretRe = regexp.MustCompile(`(?im)^[ \t]*(?:export[ \t]+)?(?:AZURE|ARM)_CLIENT_SECRET[ \t]*=[ \t]*['"]?([^\s'"]{8,})['"]?`)
	reuseAzureTenantIDRe     = regexp.MustCompile(`(?im)^[ \t]*(?:export[ \t]+)?(?:AZURE|ARM)_TENANT_ID[ \t]*=[ \t]*['"]?([0-9a-fA-F-]{8,36})['"]?`)

	// gcpServiceAccountMarkerRe finds where a real GCP service-account
	// JSON key object starts -- extractGCPServiceAccountKey then walks
	// out to that object's real boundaries (see its own doc comment)
	// rather than trying to capture the whole object with one regex,
	// since its private_key field legitimately contains its own escaped
	// characters that a fixed-width pattern can't safely bound.
	gcpServiceAccountMarkerRe = regexp.MustCompile(`"type"\s*:\s*"service_account"`)
)

// gcpServiceAccountKey is the small subset of a real GCP service-
// account JSON key this project actually needs to exchange it for a
// live OAuth token (see internal/correlate/cloudtoken.go) -- re-
// marshaled from whatever extra fields (client_id, auth_uri,
// universe_domain, ...) the real key file also carries, which the
// JWT-bearer exchange has no use for.
type gcpServiceAccountKey struct {
	Type        string `json:"type"`
	ProjectID   string `json:"project_id"`
	PrivateKey  string `json:"private_key"`
	ClientEmail string `json:"client_email"`
	TokenURI    string `json:"token_uri"`
}

// extractGCPServiceAccountKey finds a real, parseable GCP service-
// account JSON key object in body, requiring every field the JWT-
// bearer exchange actually needs (private_key, client_email,
// token_uri) to be present and well-formed -- never a bare
// "type":"service_account" substring alone, which proves nothing about
// whether a full usable key actually follows it (a doc/README snippet,
// a truncated log line).
func extractGCPServiceAccountKey(body string) *gcpServiceAccountKey {
	loc := gcpServiceAccountMarkerRe.FindStringIndex(body)
	if loc == nil {
		return nil
	}
	start := strings.LastIndex(body[:loc[0]], "{")
	if start == -1 {
		return nil
	}
	depth := 0
	end := -1
	inString := false
	escaped := false
	for i := start; i < len(body) && end == -1; i++ {
		c := body[i]
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				end = i
			}
		}
	}
	if end == -1 {
		return nil
	}
	var key gcpServiceAccountKey
	if json.Unmarshal([]byte(body[start:end+1]), &key) != nil {
		return nil
	}
	if key.Type != "service_account" || key.PrivateKey == "" || key.ClientEmail == "" || key.TokenURI == "" {
		return nil
	}
	if !strings.Contains(key.PrivateKey, "PRIVATE KEY") {
		return nil // placeholder/template value, not a real PEM key
	}
	return &key
}

// ExtractReusableCredentials scans body for every distinct, provider-
// typed credential it can find, applying the same placeholder-value
// rejection (envAssignmentValid) the passive .env-style checks in
// ClassifySensitiveContent already use -- a template file's literal
// "null"/"changeme"/"YOUR_KEY_HERE" is never returned as something
// worth trying.
func ExtractReusableCredentials(body string) []ReusableCredential {
	var out []ReusableCredential

	if m := reuseStripeRe.FindString(body); m != "" {
		out = append(out, ReusableCredential{Provider: "stripe", Value: m, Snippet: truncateSnippet(m)})
	}
	if m := reuseGitHubRe.FindString(body); m != "" {
		out = append(out, ReusableCredential{Provider: "github", Value: m, Snippet: truncateSnippet(m)})
	}
	if m := reuseSlackRe.FindString(body); m != "" {
		out = append(out, ReusableCredential{Provider: "slack", Value: m, Snippet: truncateSnippet(m)})
	}
	if m := reuseSendGridRe.FindString(body); m != "" {
		out = append(out, ReusableCredential{Provider: "sendgrid", Value: m, Snippet: truncateSnippet(m)})
	}

	// AWS is a pair: a key ID alone identifies an account but can't
	// authenticate anything on its own, so only surface it once BOTH
	// halves are present and the secret half passes the same
	// placeholder check the passive AWS-credentials-file check uses.
	// Tries the .env-style KEY=value shape first, then the JSON shape
	// (see reuseAWSSecretJSONRe) -- a single body is never expected to
	// match both, but either is enough on its own.
	if keyID := realAWSKeyIDRe.FindString(body); keyID != "" {
		var secret string
		if loc := reuseAWSSecretRe.FindStringSubmatchIndex(body); loc != nil {
			secret = body[loc[2]:loc[3]]
		} else if loc := reuseAWSSecretJSONRe.FindStringSubmatchIndex(body); loc != nil {
			secret = body[loc[2]:loc[3]]
		}
		if secret != "" && envAssignmentValid(secret) {
			out = append(out, ReusableCredential{
				Provider: "aws", Value: secret, Username: keyID,
				Snippet: truncateSnippet(keyID + " / " + secret),
			})
		}
	}

	// Generic login pair: both a username-shaped and a password-shaped
	// assignment in the same blob, e.g. a wp-config.php/.env leak's own
	// DB_USER/DB_PASSWORD. Real-world value: developers very commonly
	// reuse the same credential for a database AND the application's
	// own admin login -- worth one read-only login attempt, never
	// trusted as a finding unless the target itself confirms it.
	if uLoc := reuseUsernameRe.FindStringSubmatchIndex(body); uLoc != nil {
		if pLoc := reusePasswordRe.FindStringSubmatchIndex(body); pLoc != nil {
			username := body[uLoc[2]:uLoc[3]]
			password := body[pLoc[2]:pLoc[3]]
			if envAssignmentValid(username) && envAssignmentValid(password) {
				out = append(out, ReusableCredential{
					Provider: "generic_login", Value: password, Username: username,
					Snippet: truncateSnippet(username + " / " + password),
				})
			}
		}
	}

	if loc := reuseGenericKeyRe.FindStringSubmatchIndex(body); loc != nil {
		value := body[loc[2]:loc[3]]
		if envAssignmentValid(value) {
			out = append(out, ReusableCredential{Provider: "generic_apikey", Value: value, Snippet: truncateSnippet(value)})
		}
	}

	// GCP bare OAuth access token, e.g. leaked in a debug log, a
	// client-side JS bundle's own hardcoded token, or the SSRF-to-
	// metadata exploit chain (internal/modules/ssrf/metadata.go), which
	// hands its fetched token JSON through this exact same function.
	if m := reuseGCPAccessTokenRe.FindStringSubmatch(body); m != nil {
		out = append(out, ReusableCredential{Provider: "gcp_access_token", Value: m[1], Snippet: truncateSnippet(m[1])})
	}

	// GCP service-account JSON key, e.g. leaked in a repo/.env/backup
	// file -- not tied to any SSRF vector, this is a full standalone
	// credential on its own.
	if key := extractGCPServiceAccountKey(body); key != nil {
		if raw, err := json.Marshal(key); err == nil {
			out = append(out, ReusableCredential{
				Provider: "gcp_service_account_key", Value: string(raw), Username: key.ClientEmail,
				Snippet: truncateSnippet(key.ClientEmail),
			})
		}
	}

	// Azure managed-identity bare OAuth access token -- see
	// reuseAzureIMDSTokenRe's own doc comment for why "expires_on" must
	// co-occur before this is trusted as Azure-shaped at all. Same SSRF
	// exploit-chain source as the GCP token above.
	if strings.Contains(body, `"expires_on"`) {
		if m := reuseAzureIMDSTokenRe.FindStringSubmatch(body); m != nil {
			out = append(out, ReusableCredential{Provider: "azure_managed_identity_token", Value: m[1], Snippet: truncateSnippet(m[1])})
		}
	}

	// Azure client_id/client_secret/tenant_id triple, e.g. a leaked
	// Terraform/CI .env -- all three are required together since none
	// of them alone is enough to authenticate as an Azure AD service
	// principal.
	if cidLoc := reuseAzureClientIDRe.FindStringSubmatchIndex(body); cidLoc != nil {
		if secLoc := reuseAzureClientSecretRe.FindStringSubmatchIndex(body); secLoc != nil {
			if tenLoc := reuseAzureTenantIDRe.FindStringSubmatchIndex(body); tenLoc != nil {
				clientID := body[cidLoc[2]:cidLoc[3]]
				clientSecret := body[secLoc[2]:secLoc[3]]
				tenantID := body[tenLoc[2]:tenLoc[3]]
				if envAssignmentValid(clientID) && envAssignmentValid(clientSecret) && envAssignmentValid(tenantID) {
					out = append(out, ReusableCredential{
						Provider: "azure_client_credentials", Value: clientSecret, Username: clientID, TenantID: tenantID,
						Snippet: truncateSnippet(clientID + " / " + tenantID),
					})
				}
			}
		}
	}

	return out
}
