package correlate

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckGCPAccessToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("access_token") == "ya29.good" {
			w.Write([]byte(`{"scope":"https://www.googleapis.com/auth/cloud-platform","email":"real-sa@my-project.iam.gserviceaccount.com","expires_in":"3599"}`))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"error_description":"Invalid Value"}`))
	}))
	defer srv.Close()

	if ok, ev, _ := checkGCPAccessToken(context.Background(), "ya29.good", srv.URL); !ok || !strings.Contains(ev, "real-sa@my-project.iam.gserviceaccount.com") {
		t.Errorf("expected a valid GCP token to be confirmed live with identity in evidence, ok=%v ev=%q", ok, ev)
	}
	if ok, _, _ := checkGCPAccessToken(context.Background(), "ya29.bad", srv.URL); ok {
		t.Error("expected an invalid GCP token to NOT be confirmed live")
	}
	if ok, _, _ := checkGCPAccessToken(context.Background(), "", srv.URL); ok {
		t.Error("expected an empty token to NOT be confirmed live")
	}
}

func TestCheckAzureManagedIdentityToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer good-token" {
			w.Write([]byte(`{"value":[{"subscriptionId":"11111111-1111-1111-1111-111111111111","displayName":"Prod Subscription","tenantId":"22222222-2222-2222-2222-222222222222"}]}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":{"code":"InvalidAuthenticationToken"}}`))
	}))
	defer srv.Close()

	ok, ev, _ := checkAzureManagedIdentityToken(context.Background(), "good-token", srv.URL)
	if !ok {
		t.Fatal("expected a valid Azure token to be confirmed live")
	}
	if !strings.Contains(ev, "Prod Subscription") || !strings.Contains(ev, "11111111-1111-1111-1111-111111111111") {
		t.Errorf("expected evidence to name the real subscription, got %q", ev)
	}
	if ok, _, _ := checkAzureManagedIdentityToken(context.Background(), "bad-token", srv.URL); ok {
		t.Error("expected an invalid Azure token to NOT be confirmed live")
	}
}

// TestCheckAzureManagedIdentityToken_EmptySubscriptionsStillConfirmsLive
// proves a live token with zero visible subscriptions (a real,
// legitimate case -- a managed identity with no RBAC role assignments
// anywhere) is still confirmed live: it's the real ARM response SHAPE
// that matters, not whether the array happens to be non-empty.
func TestCheckAzureManagedIdentityToken_EmptySubscriptionsStillConfirmsLive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"value":[]}`))
	}))
	defer srv.Close()

	if ok, _, _ := checkAzureManagedIdentityToken(context.Background(), "some-token", srv.URL); !ok {
		t.Error("expected a live token with an empty (but real-shaped) subscriptions list to still be confirmed live")
	}
}

func TestCheckAzureClientCredentials(t *testing.T) {
	mgmt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer exchanged-token" {
			w.Write([]byte(`{"value":[]}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer mgmt.Close()

	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Form.Get("client_id") == "good-client" && r.Form.Get("client_secret") == "good-secret" &&
			strings.Contains(r.URL.Path, "my-tenant") {
			w.Write([]byte(`{"access_token":"exchanged-token","token_type":"Bearer","expires_in":3599}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"invalid_client"}`))
	}))
	defer login.Close()

	ok, ev, _ := checkAzureClientCredentials(context.Background(), "good-client", "good-secret", "my-tenant", login.URL, mgmt.URL)
	if !ok {
		t.Fatalf("expected valid Azure client credentials to be confirmed live, evidence=%q", ev)
	}
	if ok, _, _ := checkAzureClientCredentials(context.Background(), "good-client", "wrong-secret", "my-tenant", login.URL, mgmt.URL); ok {
		t.Error("expected wrong client secret to NOT be confirmed live")
	}
	if ok, _, _ := checkAzureClientCredentials(context.Background(), "", "good-secret", "my-tenant", login.URL, mgmt.URL); ok {
		t.Error("expected a missing client ID to NOT be confirmed live")
	}
}

// fakeGCPPrivateKeyPEM generates a real, freshly-created RSA key pair
// (never a shared fixture -- a private key committed to this repo
// would itself look like a leaked secret to any scanner) and returns
// it PKCS#8-PEM-encoded, exactly the shape a real GCP service-account
// JSON key's private_key field uses.
func fakeGCPPrivateKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate test RSA key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("failed to marshal test RSA key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// TestCheckGCPServiceAccountKey locks in the full JWT-bearer exchange
// chain: sign a real assertion with the key's own private key, POST it
// to the key's own token_uri, then confirm the resulting access token
// live via tokeninfo -- proving the key is live the same way an
// attacker actually would, not by trusting the key file alone.
func TestCheckGCPServiceAccountKey(t *testing.T) {
	tokenInfo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("access_token") == "exchanged-access-token" {
			w.Write([]byte(`{"scope":"https://www.googleapis.com/auth/cloud-platform.read-only","issued_to":"sa-client-id"}`))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer tokenInfo.Close()

	resourceMgr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"projectId":"my-real-project","name":"My Real Project"}`))
	}))
	defer resourceMgr.Close()

	var tokenExchangeCalled bool
	tokenExchange := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		assertion := r.Form.Get("assertion")
		if r.Form.Get("grant_type") == "urn:ietf:params:oauth:grant-type:jwt-bearer" && strings.Count(assertion, ".") == 2 {
			tokenExchangeCalled = true
			w.Write([]byte(`{"access_token":"exchanged-access-token","token_type":"Bearer","expires_in":3599}`))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer tokenExchange.Close()

	key := gcpServiceAccountKey{
		Type:        "service_account",
		ProjectID:   "my-real-project",
		PrivateKey:  fakeGCPPrivateKeyPEM(t),
		ClientEmail: "test-sa@my-real-project.iam.gserviceaccount.com",
		TokenURI:    tokenExchange.URL,
	}
	keyJSON, err := json.Marshal(key)
	if err != nil {
		t.Fatalf("failed to marshal test key: %v", err)
	}

	ok, ev, _ := checkGCPServiceAccountKey(context.Background(), string(keyJSON), tokenInfo.URL, resourceMgr.URL)
	if !ok {
		t.Fatalf("expected a real GCP service-account key to be confirmed live, evidence=%q", ev)
	}
	if !tokenExchangeCalled {
		t.Error("expected the JWT-bearer exchange to actually be attempted")
	}
	if !strings.Contains(ev, "test-sa@my-real-project.iam.gserviceaccount.com") {
		t.Errorf("expected evidence to name the service account, got %q", ev)
	}
	if !strings.Contains(ev, "My Real Project") {
		t.Errorf("expected evidence to include the Cloud Resource Manager blast-radius proof, got %q", ev)
	}
}

// TestCheckGCPServiceAccountKey_InvalidKeyNeverConfirmed proves a
// malformed/incomplete key (a template with placeholder fields, or a
// truncated leak) never even attempts the exchange -- must never
// crash or false-positive.
func TestCheckGCPServiceAccountKey_InvalidKeyNeverConfirmed(t *testing.T) {
	if ok, _, _ := checkGCPServiceAccountKey(context.Background(), `{"type":"service_account"}`, "https://example.invalid", "https://example.invalid"); ok {
		t.Error("expected an incomplete key to NOT be confirmed live")
	}
	if ok, _, _ := checkGCPServiceAccountKey(context.Background(), `not even json`, "https://example.invalid", "https://example.invalid"); ok {
		t.Error("expected unparseable key JSON to NOT be confirmed live")
	}
}
