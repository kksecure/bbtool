package correlate

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/htmlform"
)

// ---- cloud-provider identity checks: success and failure shapes ----

func TestCheckGitHub(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "token good-token" {
			w.Write([]byte(`{"login":"realuser","id":123}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"message":"Bad credentials"}`))
	}))
	defer srv.Close()

	if ok, _, _ := checkGitHub(context.Background(), "good-token", srv.URL); !ok {
		t.Error("expected a valid token to be confirmed live")
	}
	if ok, _, _ := checkGitHub(context.Background(), "bad-token", srv.URL); ok {
		t.Error("expected an invalid token to NOT be confirmed live")
	}
}

func TestCheckStripe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer sk_live_good" {
			w.Write([]byte(`{"id":"acct_123","object":"account"}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":{"type":"invalid_request_error"}}`))
	}))
	defer srv.Close()

	if ok, _, _ := checkStripe(context.Background(), "sk_live_good", srv.URL); !ok {
		t.Error("expected a valid Stripe key to be confirmed live")
	}
	if ok, _, _ := checkStripe(context.Background(), "sk_live_bad", srv.URL); ok {
		t.Error("expected an invalid Stripe key to NOT be confirmed live")
	}
}

func TestCheckSlack(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Slack's own convention: always HTTP 200, ok:true/false decides it.
		if r.Header.Get("Authorization") == "Bearer xoxb-good" {
			w.Write([]byte(`{"ok":true,"user":"bot","team":"Acme"}`))
			return
		}
		w.Write([]byte(`{"ok":false,"error":"invalid_auth"}`))
	}))
	defer srv.Close()

	if ok, _, _ := checkSlack(context.Background(), "xoxb-good", srv.URL); !ok {
		t.Error("expected a valid Slack token to be confirmed live")
	}
	if ok, _, _ := checkSlack(context.Background(), "xoxb-bad", srv.URL); ok {
		t.Error("expected an invalid Slack token to NOT be confirmed live despite HTTP 200")
	}
}

func TestCheckSendGrid(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer SG.good" {
			w.Write([]byte(`{"type":"free"}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"errors":[{"message":"bad key"}]}`))
	}))
	defer srv.Close()

	if ok, _, _ := checkSendGrid(context.Background(), "SG.good", srv.URL); !ok {
		t.Error("expected a valid SendGrid key to be confirmed live")
	}
	if ok, _, _ := checkSendGrid(context.Background(), "SG.bad", srv.URL); ok {
		t.Error("expected an invalid SendGrid key to NOT be confirmed live")
	}
}

// ---- generic login-form credential reuse ----

const loginFormHTML = `<html><body><form action="/login" method="POST">
<input type="text" name="username">
<input type="password" name="password">
</form></body></html>`

// TestTryGenericLogin_ConfirmsRealSuccess is the true-positive path: the
// leaked credential logs in (form disappears) while a wrong-password
// control does not.
func TestTryGenericLogin_ConfirmsRealSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.FormValue("username") == "admin" && r.FormValue("password") == "leaked-pw" {
			w.Write([]byte(`<html><body>Welcome, admin! <a href="/logout">Logout</a></body></html>`))
			return
		}
		w.Write([]byte(loginFormHTML))
	}))
	defer srv.Close()

	forms := parseLoginForm(t, loginFormHTML, srv.URL+"/login")
	b, persisted, updated := testBus()
	sig := SecretSignal{Host: "test", SourceURL: srv.URL + "/.env", Provider: "generic_login", Username: "admin", Value: "leaked-pw"}
	asset := AssetSignal{Host: "test", URL: srv.URL + "/login", Kind: KindLoginForm, Form: forms}

	b.tryGenericLogin(context.Background(), sig, asset)
	b.Wait()

	if *persisted != 1 && *updated != 1 {
		t.Fatalf("expected the confirmed login to be persisted or update an existing finding, got persisted=%d updated=%d", *persisted, *updated)
	}
}

// TestTryGenericLogin_RejectsWrongCredential is the false-positive
// guardrail: a leaked credential that does NOT actually work must never
// be reported.
func TestTryGenericLogin_RejectsWrongCredential(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(loginFormHTML)) // the form NEVER disappears, no credential works
	}))
	defer srv.Close()

	forms := parseLoginForm(t, loginFormHTML, srv.URL+"/login")
	b, persisted, updated := testBus()
	sig := SecretSignal{Host: "test", SourceURL: srv.URL + "/.env", Provider: "generic_login", Username: "admin", Value: "wrong-pw"}
	asset := AssetSignal{Host: "test", URL: srv.URL + "/login", Kind: KindLoginForm, Form: forms}

	b.tryGenericLogin(context.Background(), sig, asset)
	b.Wait()

	if *persisted != 0 || *updated != 0 {
		t.Fatalf("expected no finding for a credential that never logs in, got persisted=%d updated=%d", *persisted, *updated)
	}
}

// TestTryGenericLogin_RejectsLockoutNoise is the false-positive guardrail
// for the account-lockout/WAF scenario: if the FRESH wrong-credentials
// re-check also shows the form gone (lockout kicked in, or a WAF is now
// blocking everything), the earlier "form disappeared" signal must be
// discarded, not reported as a successful login.
func TestTryGenericLogin_RejectsLockoutNoise(t *testing.T) {
	var attempt int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempt++
		if attempt == 1 {
			w.Write([]byte(loginFormHTML)) // baseline: form present
			return
		}
		// From the second request onward (the "real" attempt and every
		// request after), simulate a lockout: form gone for EVERYTHING.
		w.Write([]byte(`<html><body>Too many attempts, try again later.</body></html>`))
	}))
	defer srv.Close()

	forms := parseLoginForm(t, loginFormHTML, srv.URL+"/login")
	b, persisted, updated := testBus()
	sig := SecretSignal{Host: "test", SourceURL: srv.URL + "/.env", Provider: "generic_login", Username: "admin", Value: "leaked-pw"}
	asset := AssetSignal{Host: "test", URL: srv.URL + "/login", Kind: KindLoginForm, Form: forms}

	b.tryGenericLogin(context.Background(), sig, asset)
	b.Wait()

	if *persisted != 0 || *updated != 0 {
		t.Fatalf("expected lockout noise to be rejected, not reported as a successful login, got persisted=%d updated=%d", *persisted, *updated)
	}
}

func parseLoginForm(t *testing.T, html, pageURL string) *htmlform.Form {
	t.Helper()
	forms := htmlform.Parse(html)
	if len(forms) == 0 {
		t.Fatalf("no forms parsed from test HTML")
	}
	return &forms[0]
}

// ---- generic API-key reuse ----

func TestTryGenericAPIKey_ConfirmsRealAccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer leaked-key" {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"secret":"very real protected data goes here, quite long indeed"}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"unauthorized"}`))
	}))
	defer srv.Close()

	b, persisted, updated := testBus()
	sig := SecretSignal{Host: "test", SourceURL: srv.URL + "/.env", Provider: "generic_apikey", Value: "leaked-key"}
	asset := AssetSignal{Host: "test", URL: srv.URL + "/api/v1/data", Kind: KindAPIEndpoint}

	b.tryGenericAPIKey(context.Background(), sig, asset)
	b.Wait()

	if *persisted != 1 && *updated != 1 {
		t.Fatalf("expected the confirmed API key reuse to be reported, got persisted=%d updated=%d", *persisted, *updated)
	}
}

// TestTryGenericAPIKey_RejectsSoftPage is the false-positive guardrail:
// an endpoint that returns 200 for ANY request (a soft-404/catch-all
// SPA route) must never be reported just because it also returns 200
// with the leaked key.
func TestTryGenericAPIKey_RejectsSoftPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" && r.Header.Get("X-Api-Key") == "" {
			w.WriteHeader(http.StatusUnauthorized) // only the FIRST no-auth probe looks gated
			w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		// Anything with a header at all gets the SAME generic catch-all page
		// a random nonexistent path would also get.
		w.Write([]byte(`<html><body>App Shell</body></html>`))
	}))
	defer srv.Close()

	b, persisted, updated := testBus()
	sig := SecretSignal{Host: "test", SourceURL: srv.URL + "/.env", Provider: "generic_apikey", Value: "leaked-key"}
	asset := AssetSignal{Host: "test", URL: srv.URL + "/api/v1/data", Kind: KindAPIEndpoint}

	b.tryGenericAPIKey(context.Background(), sig, asset)
	b.Wait()

	if *persisted != 0 || *updated != 0 {
		t.Fatalf("expected a soft-404-shaped response to be rejected, got persisted=%d updated=%d", *persisted, *updated)
	}
}

// ---- JWT cross-host replay ----

func TestReactJWTOnAsset_ConfirmsRealAcceptance(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			w.Write([]byte(`{"account":"real protected account data, long enough to differ clearly"}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"no token"}`))
	}))
	defer srv.Close()

	b, persisted, updated := testBus()
	sig := JWTSecretSignal{
		OriginHost: "other-host.example.com",
		Secret:     "cracked-secret",
		Header:     map[string]any{"alg": "HS256", "typ": "JWT"},
		Payload:    map[string]any{"sub": "user1"},
	}
	asset := AssetSignal{Host: "test", URL: srv.URL + "/api/protected", Kind: KindAPIEndpoint}

	b.reactJWTOnAsset(context.Background(), sig, asset)
	b.Wait()

	if *persisted != 1 && *updated != 1 {
		t.Fatalf("expected the confirmed JWT replay to be reported, got persisted=%d updated=%d", *persisted, *updated)
	}
}

func TestReactJWTOnAsset_RejectsSoft404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Every request, with or without a token, gets the same generic page.
		w.Write([]byte(`<html><body>Not Found</body></html>`))
	}))
	defer srv.Close()

	b, persisted, updated := testBus()
	sig := JWTSecretSignal{
		OriginHost: "other-host.example.com",
		Secret:     "cracked-secret",
		Header:     map[string]any{"alg": "HS256", "typ": "JWT"},
		Payload:    map[string]any{"sub": "user1"},
	}
	asset := AssetSignal{Host: "test", URL: srv.URL + "/api/protected", Kind: KindAPIEndpoint}

	b.reactJWTOnAsset(context.Background(), sig, asset)
	b.Wait()

	if *persisted != 0 || *updated != 0 {
		t.Fatalf("expected a soft-404-shaped response to be rejected, got persisted=%d updated=%d", *persisted, *updated)
	}
}
