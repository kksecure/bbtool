package correlate

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ==========================================================================
// GCP/Azure credential validation -- the same "the provider IS the oracle"
// discipline checkAWS already established (see reactions.go's own doc
// comment on that section): every check here is confirmed only by that
// provider's own unambiguous identity-endpoint response, never a guessed
// status code, and no AWS/GCP/Azure SDK dependency is pulled in for any
// of it -- each protocol here (JWT-bearer exchange, client-credentials
// grant, a bearer-token GET) is a small, fixed, publicly-documented flow.
// ==========================================================================

// Provider identity-endpoint base URLs, as vars (not consts) purely so
// tests can point them at an httptest.Server instead of the real
// internet -- production always uses these real defaults.
var (
	gcpTokenInfoBaseURL       = "https://oauth2.googleapis.com"
	gcpResourceManagerBaseURL = "https://cloudresourcemanager.googleapis.com"
	azureManagementBaseURL    = "https://management.azure.com"
	azureLoginBaseURL         = "https://login.microsoftonline.com"
)

// checkGCPAccessToken validates a bare GCP OAuth access token --
// whether it arrived via a confirmed SSRF-to-metadata leak (see
// ssrf/metadata.go), a hardcoded token in a JS bundle, or (internally)
// the result of exchanging a leaked service-account key below --
// against Google's own public tokeninfo endpoint: the one canonical,
// no-credentials-of-bbtool's-own-needed way to ask "is this token
// real." A live token returns its granted scope and the identity it
// belongs to; an invalid/expired one gets a 400 with an "error" field
// instead of a "scope" field -- unambiguous either way.
func checkGCPAccessToken(ctx context.Context, token, tokenInfoBase string) (ok bool, evidence, rawReq string) {
	if token == "" {
		return false, "", ""
	}
	res, err := fetchWith(ctx, http.MethodGet, tokenInfoBase+"/tokeninfo?access_token="+url.QueryEscape(token), nil, nil)
	if err != nil || res.status != http.StatusOK {
		return false, "", ""
	}
	var info struct {
		Scope    string `json:"scope"`
		Email    string `json:"email"`
		IssuedTo string `json:"issued_to"`
	}
	if json.Unmarshal([]byte(res.body), &info) != nil || info.Scope == "" {
		return false, "", ""
	}
	who := info.Email
	if who == "" {
		who = info.IssuedTo
	}
	if who == "" {
		who = "unknown"
	}
	return true, "Google tokeninfo confirmed this OAuth access token is LIVE -- identity=" + who + ", scope=" + info.Scope, res.rawReq
}

// gcpServiceAccountKey mirrors httpcheck.gcpServiceAccountKey (this
// package can't import that one back without an import cycle, and it's
// four fields -- not worth a shared exported type for).
type gcpServiceAccountKey struct {
	Type        string `json:"type"`
	ProjectID   string `json:"project_id"`
	PrivateKey  string `json:"private_key"`
	ClientEmail string `json:"client_email"`
	TokenURI    string `json:"token_uri"`
}

// checkGCPServiceAccountKey takes a leaked GCP service-account JSON
// key (from secretscan/gitsecrets finding one in a repo/.env/backup
// file, never from an SSRF vector -- a full key is a standalone
// credential on its own) and proves it's live the same way an
// attacker actually would: sign a short-lived JWT assertion with the
// key's own private key, exchange it for a real OAuth access token via
// Google's own JWT-bearer grant, then run that token through
// checkGCPAccessToken above. On success, also attempts one read-only
// Cloud Resource Manager call for the key's own project -- purely
// additive blast-radius evidence (the tokeninfo confirmation above
// already stands on its own regardless of whether the service account
// happens to hold the IAM permission this needs).
func checkGCPServiceAccountKey(ctx context.Context, keyJSON, tokenInfoBase, resourceManagerBase string) (ok bool, evidence, rawReq string) {
	var key gcpServiceAccountKey
	if json.Unmarshal([]byte(keyJSON), &key) != nil || key.PrivateKey == "" || key.ClientEmail == "" || key.TokenURI == "" {
		return false, "", ""
	}
	assertion, err := gcpSignedJWTAssertion(key)
	if err != nil {
		return false, "", ""
	}
	exchRes, err := fetchWith(ctx, http.MethodPost, key.TokenURI, nil, url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {assertion},
	})
	if err != nil || exchRes.status != http.StatusOK {
		return false, "", ""
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal([]byte(exchRes.body), &tok) != nil || tok.AccessToken == "" {
		return false, "", ""
	}
	tiOK, tiEvidence, _ := checkGCPAccessToken(ctx, tok.AccessToken, tokenInfoBase)
	if !tiOK {
		return false, "", ""
	}
	evidence = "Exchanged this leaked GCP service-account key (" + key.ClientEmail + ") for a real OAuth access token via Google's own JWT-bearer grant, then confirmed it LIVE: " + tiEvidence
	if key.ProjectID != "" {
		if projRes, perr := fetchWith(ctx, http.MethodGet, resourceManagerBase+"/v1/projects/"+key.ProjectID,
			map[string]string{"Authorization": "Bearer " + tok.AccessToken}, nil); perr == nil && projRes.status == http.StatusOK {
			evidence += ". Cloud Resource Manager confirmed real project access to " + key.ProjectID + ": " + truncateEvidence(projRes.body, 300)
		}
	}
	return true, evidence, exchRes.rawReq
}

// gcpSignedJWTAssertion builds and RS256-signs the JWT-bearer
// assertion GCP's OAuth token endpoint requires to exchange a service-
// account key for a real access token -- see
// https://developers.google.com/identity/protocols/oauth2/service-account#jwt-auth.
// A read-only scope is requested deliberately: this only ever proves
// the key is live, never uses the resulting token for anything beyond
// that.
func gcpSignedJWTAssertion(key gcpServiceAccountKey) (string, error) {
	block, _ := pem.Decode([]byte(key.PrivateKey))
	if block == nil {
		return "", errors.New("private_key is not a valid PEM block")
	}
	rsaKey, err := parseGCPPrivateKey(block.Bytes)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	header := map[string]string{"alg": "RS256", "typ": "JWT"}
	claims := map[string]any{
		"iss":   key.ClientEmail,
		"scope": "https://www.googleapis.com/auth/cloud-platform.read-only",
		"aud":   key.TokenURI,
		"iat":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	}
	headerB, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	claimsB, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerB) + "." + base64.RawURLEncoding.EncodeToString(claimsB)
	hashed := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, hashed[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// parseGCPPrivateKey accepts either PKCS#1 or PKCS#8 DER encoding --
// real GCP service-account keys are always PKCS#8, but PKCS#1 is
// harmless to also accept and costs nothing.
func parseGCPPrivateKey(der []byte) (*rsa.PrivateKey, error) {
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := keyAny.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("private_key is not an RSA key")
	}
	return rsaKey, nil
}

// checkAzureManagedIdentityToken validates a bare Azure AD access
// token -- whether it arrived via a confirmed SSRF-to-metadata leak
// (see ssrf/metadata.go) or (internally) the result of exchanging
// leaked client credentials below -- against Azure Resource Manager's
// own /subscriptions endpoint. A live token gets a real 200 response
// in ARM's own JSON shape (a top-level "value" array, even if empty
// for a token with no visible subscriptions); an invalid/expired one
// gets a 401 with an AAD error body instead.
func checkAzureManagedIdentityToken(ctx context.Context, token, managementBase string) (ok bool, evidence, rawReq string) {
	if token == "" {
		return false, "", ""
	}
	res, err := fetchWith(ctx, http.MethodGet, managementBase+"/subscriptions?api-version=2020-01-01",
		map[string]string{"Authorization": "Bearer " + token}, nil)
	if err != nil || res.status != http.StatusOK || !strings.Contains(res.body, `"value"`) {
		return false, "", ""
	}
	var subs struct {
		Value []struct {
			SubscriptionID string `json:"subscriptionId"`
			DisplayName    string `json:"displayName"`
			TenantID       string `json:"tenantId"`
		} `json:"value"`
	}
	if json.Unmarshal([]byte(res.body), &subs) != nil {
		return false, "", ""
	}
	evidence = "Azure Resource Manager /subscriptions confirmed this token is LIVE (HTTP 200, real ARM response shape)"
	if len(subs.Value) > 0 {
		names := make([]string, 0, len(subs.Value))
		for _, s := range subs.Value {
			names = append(names, s.DisplayName+" ("+s.SubscriptionID+", tenant "+s.TenantID+")")
		}
		evidence += " -- real subscriptions visible: " + strings.Join(names, "; ")
	}
	return true, evidence, res.rawReq
}

// checkAzureClientCredentials takes a leaked Azure AD
// client_id/client_secret/tenant_id triple (from secretscan/gitsecrets
// finding one in a repo/.env/CI-config file) and proves it's live the
// same way an attacker actually would: request a real access token via
// Azure AD's client-credentials grant, then run that token through
// checkAzureManagedIdentityToken above.
func checkAzureClientCredentials(ctx context.Context, clientID, clientSecret, tenantID, loginBase, managementBase string) (ok bool, evidence, rawReq string) {
	if clientID == "" || clientSecret == "" || tenantID == "" {
		return false, "", ""
	}
	tokRes, err := fetchWith(ctx, http.MethodPost, loginBase+"/"+url.PathEscape(tenantID)+"/oauth2/v2.0/token", nil, url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"scope":         {"https://management.azure.com/.default"},
	})
	if err != nil || tokRes.status != http.StatusOK {
		return false, "", ""
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal([]byte(tokRes.body), &tok) != nil || tok.AccessToken == "" {
		return false, "", ""
	}
	mOK, mEvidence, _ := checkAzureManagedIdentityToken(ctx, tok.AccessToken, managementBase)
	if !mOK {
		return false, "", ""
	}
	return true, "Exchanged this leaked Azure client_id/client_secret/tenant_id for a real Azure AD access token via the client-credentials grant, then confirmed it LIVE: " + mEvidence, tokRes.rawReq
}

// truncateEvidence mirrors ssrf's own truncate helper -- kept as a
// separate copy since importing internal/modules/ssrf from here for
// one three-line helper would be a needless coupling in the wrong
// direction (ssrf's exploit chain already produces content that flows
// INTO this package, never the other way).
func truncateEvidence(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "... (truncated)"
}
