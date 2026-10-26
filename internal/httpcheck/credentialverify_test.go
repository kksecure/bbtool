package httpcheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// withStripeBalanceURL/etc. swap a vendor endpoint var to point at an
// httptest server for the duration of one test, then restore it --
// these tests must never make a real network call against a real
// vendor API.
func withStripeBalanceURL(t *testing.T, url string) {
	t.Helper()
	orig := stripeBalanceURL
	stripeBalanceURL = url
	t.Cleanup(func() { stripeBalanceURL = orig })
}
func withGithubUserURL(t *testing.T, url string) {
	t.Helper()
	orig := githubUserURL
	githubUserURL = url
	t.Cleanup(func() { githubUserURL = orig })
}
func withSlackAuthTestURL(t *testing.T, url string) {
	t.Helper()
	orig := slackAuthTestURL
	slackAuthTestURL = url
	t.Cleanup(func() { slackAuthTestURL = orig })
}
func withSendgridScopesURL(t *testing.T, url string) {
	t.Helper()
	orig := sendgridScopesURL
	sendgridScopesURL = url
	t.Cleanup(func() { sendgridScopesURL = orig })
}
func withNpmUserURL(t *testing.T, url string) {
	t.Helper()
	orig := npmUserURL
	npmUserURL = url
	t.Cleanup(func() { npmUserURL = orig })
}

func TestHasVerifiableCredentialShape(t *testing.T) {
	yes := []string{
		"sk_live_51H9abcdefghijklmnopqrstuvwxyz",
		"STRIPE_SECRET_KEY=rk_live_51H9abcdefghijklmnop",
		"ghp_abcdefghijklmnopqrstuvwxyz0123456789",
		"github_pat_11AAAAAAA0abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQR",
		"xoxb-1234567890-abcdefghijklmnop",
		"SG.abcdefghijklmnop.qrstuvwxyz0123456789ABCDEFGHIJKLMNOPQR",
		"npm_abcdefghijklmnopqrstuvwxyz012345",
	}
	for _, v := range yes {
		if !HasVerifiableCredentialShape(v) {
			t.Errorf("expected HasVerifiableCredentialShape(%q) to be true", v)
		}
	}
	no := []string{
		"just some ordinary page text",
		"-----BEGIN RSA PRIVATE KEY-----",
		"https://hooks.slack.com/services/T00000000/B00000000/abcdefghijklmnopqrstuvwx",
		"AKIAABCDEFGHIJKLMNOP",
	}
	for _, v := range no {
		if HasVerifiableCredentialShape(v) {
			t.Errorf("expected HasVerifiableCredentialShape(%q) to be false", v)
		}
	}
}

func TestVerifyEvidence_StripeLive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk_live_realkey123456" {
			t.Errorf("unexpected Authorization header: %s", r.Header.Get("Authorization"))
		}
		w.Write([]byte(`{"livemode": true, "object": "balance"}`))
	}))
	defer srv.Close()
	withStripeBalanceURL(t, srv.URL)

	result := VerifyEvidence(context.Background(), "STRIPE_SECRET_KEY=sk_live_realkey123456")
	if result.Status != VerifyLive {
		t.Fatalf("expected VerifyLive, got status %v", result.Status)
	}
	if result.Evidence == "" {
		t.Error("expected non-empty evidence for a live-verified key")
	}
}

func TestVerifyEvidence_StripeDead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		w.Write([]byte(`{"error": {"type": "invalid_request_error", "message": "Invalid API Key provided"}}`))
	}))
	defer srv.Close()
	withStripeBalanceURL(t, srv.URL)

	result := VerifyEvidence(context.Background(), "sk_live_exampleplaceholderkey")
	if result.Status != VerifyDead {
		t.Fatalf("expected VerifyDead for a 401 response, got status %v", result.Status)
	}
}

func TestVerifyEvidence_StripeInconclusiveOnServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer srv.Close()
	withStripeBalanceURL(t, srv.URL)

	result := VerifyEvidence(context.Background(), "sk_live_somekey1234567890")
	if result.Status != VerifyInconclusive {
		t.Fatalf("expected VerifyInconclusive for an unexpected 500, got status %v", result.Status)
	}
}

func TestVerifyEvidence_GitHubLiveAndDead(t *testing.T) {
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "token ghp_realtoken1234567890ABCDEFGHIJK" {
			t.Errorf("unexpected Authorization header: %s", r.Header.Get("Authorization"))
		}
		w.Write([]byte(`{"login": "octocat"}`))
	}))
	defer live.Close()
	withGithubUserURL(t, live.URL)
	result := VerifyEvidence(context.Background(), "ghp_realtoken1234567890ABCDEFGHIJK")
	if result.Status != VerifyLive {
		t.Fatalf("expected VerifyLive, got %v", result.Status)
	}

	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		w.Write([]byte(`{"message": "Bad credentials"}`))
	}))
	defer dead.Close()
	withGithubUserURL(t, dead.URL)
	result = VerifyEvidence(context.Background(), "ghp_deadtoken1234567890ABCDEFGHIJK")
	if result.Status != VerifyDead {
		t.Fatalf("expected VerifyDead, got %v", result.Status)
	}
}

func TestVerifyEvidence_SlackAuthTestConventions(t *testing.T) {
	// Slack always answers 200 -- validity is carried in the JSON "ok"
	// field, never the HTTP status. This is the exact behavior this
	// verifier must handle correctly.
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok": true, "team": "Acme Corp", "user": "bot-user"}`))
	}))
	defer live.Close()
	withSlackAuthTestURL(t, live.URL)
	result := VerifyEvidence(context.Background(), "xoxb-1234567890-realtoken")
	if result.Status != VerifyLive {
		t.Fatalf("expected VerifyLive, got %v", result.Status)
	}

	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok": false, "error": "invalid_auth"}`))
	}))
	defer dead.Close()
	withSlackAuthTestURL(t, dead.URL)
	result = VerifyEvidence(context.Background(), "xoxb-1234567890-deadtoken")
	if result.Status != VerifyDead {
		t.Fatalf("expected VerifyDead for invalid_auth, got %v", result.Status)
	}

	inconclusive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok": false, "error": "ratelimited"}`))
	}))
	defer inconclusive.Close()
	withSlackAuthTestURL(t, inconclusive.URL)
	result = VerifyEvidence(context.Background(), "xoxb-1234567890-unknowntoken")
	if result.Status != VerifyInconclusive {
		t.Fatalf("expected VerifyInconclusive for an unrecognized error code, got %v", result.Status)
	}
}

func TestVerifyEvidence_SendGridLiveAndDead(t *testing.T) {
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"scopes": ["mail.send", "api_keys.read"]}`))
	}))
	defer live.Close()
	withSendgridScopesURL(t, live.URL)
	result := VerifyEvidence(context.Background(), "SG.realkeypart1abcdefgh.realkeypart2xyzabcdefgh")
	if result.Status != VerifyLive {
		t.Fatalf("expected VerifyLive, got %v", result.Status)
	}

	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
	}))
	defer dead.Close()
	withSendgridScopesURL(t, dead.URL)
	result = VerifyEvidence(context.Background(), "SG.deadkeypart1abcdefgh.deadkeypart2xyzabcdefgh")
	if result.Status != VerifyDead {
		t.Fatalf("expected VerifyDead, got %v", result.Status)
	}
}

func TestVerifyEvidence_NpmLiveAndDead(t *testing.T) {
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"name": "some-user"}`))
	}))
	defer live.Close()
	withNpmUserURL(t, live.URL)
	result := VerifyEvidence(context.Background(), "npm_realtoken1234567890abcdefGHIJK")
	if result.Status != VerifyLive {
		t.Fatalf("expected VerifyLive, got %v", result.Status)
	}

	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
	}))
	defer dead.Close()
	withNpmUserURL(t, dead.URL)
	result = VerifyEvidence(context.Background(), "npm_deadtoken1234567890abcdefGHIJK")
	if result.Status != VerifyDead {
		t.Fatalf("expected VerifyDead, got %v", result.Status)
	}
}

func TestVerifyEvidence_NotApplicableForUnsupportedShapes(t *testing.T) {
	notApplicable := []string{
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n-----END RSA PRIVATE KEY-----",
		"https://hooks.slack.com/services/T00000000/B00000000/abcdefghijklmnopqrstuvwx",
		"AKIAABCDEFGHIJKLMNOP", // bare AWS access key ID, no paired secret -- never guessed at
		"ordinary page content with no secrets",
	}
	for _, v := range notApplicable {
		result := VerifyEvidence(context.Background(), v)
		if result.Status != VerifyNotApplicable {
			t.Errorf("VerifyEvidence(%q) = status %v, want VerifyNotApplicable (must never make a network call for this shape)", v, result.Status)
		}
	}
}

func TestVerifyEvidence_NetworkErrorIsInconclusiveNeverDead(t *testing.T) {
	// Point at a closed/unreachable server -- a network failure must
	// never be mistaken for a confirmed-dead credential, which would
	// wrongly suppress a real finding.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	unreachable := srv.URL
	srv.Close() // now guaranteed unreachable
	withStripeBalanceURL(t, unreachable)

	result := VerifyEvidence(context.Background(), "sk_live_somekey1234567890")
	if result.Status != VerifyInconclusive {
		t.Fatalf("expected VerifyInconclusive on network error, got %v", result.Status)
	}
}
