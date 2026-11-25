package dataexposure

import (
	"context"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bbtool/internal/modules/apischema"
)

func newFakeJSONTarget(t *testing.T, body string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(body))
	}))
}

func TestTestAPIEndpoint_FindsPasswordHashInOwnProfileResponse(t *testing.T) {
	srv := newFakeJSONTarget(t, `{"status":"success","data":{"id":1,"email":"a@b.com","passwordHash":"$2b$10$abcdefghijklmnopqrstuvwxyzABCDEF123456"}}`)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/api/Users/1", Method: "GET"}
	findings := TestAPIEndpoint(context.Background(), &http.Client{}, srv.URL, ep, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Error("expected Exploited=true for a populated passwordHash field")
	}
	if f.Severity != SeverityHigh {
		t.Errorf("expected High severity, got %q", f.Severity)
	}
	if !strings.Contains(f.Evidence, "passwordHash") {
		t.Errorf("expected evidence to mention passwordHash, got %q", f.Evidence)
	}
	if strings.Contains(f.Evidence, "$2b$10$abcdefghijklmnopqrstuvwxyzABCDEF123456") {
		t.Errorf("expected the real hash value to be masked, not embedded verbatim: %q", f.Evidence)
	}
}

func TestTestAPIEndpoint_NoFindingWhenPasswordFieldIsNullOrRedacted(t *testing.T) {
	srv := newFakeJSONTarget(t, `{"id":1,"email":"a@b.com","password":null,"passwordHash":"***","salt":""}`)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/api/Users/1", Method: "GET"}
	findings := TestAPIEndpoint(context.Background(), &http.Client{}, srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when every sensitive field is null/redacted/empty, got %+v", findings)
	}
}

func TestTestAPIEndpoint_NoFindingForOwnTokenInLoginResponse(t *testing.T) {
	// A single top-level object (not an array of sibling records) -- the
	// caller's OWN login response legitimately carries its own token.
	srv := newFakeJSONTarget(t, `{"status":"success","data":{"id":1,"email":"a@b.com","token":"eyJhbGciOiJIUzI1NiJ9.realjwt.sig"}}`)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/rest/user/login", Method: "POST", BodyFields: []string{"accountId"}}
	findings := TestAPIEndpoint(context.Background(), &http.Client{}, srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings for the caller's own token in a single-object login response, got %+v", findings)
	}
}

func TestTestAPIEndpoint_FindsTokenLeakInOtherUsersRecordsList(t *testing.T) {
	// An array of 2+ sibling objects -- a GET /api/Users-style listing --
	// each carrying a token field that belongs to a DIFFERENT account
	// than the caller's own.
	srv := newFakeJSONTarget(t, `{"status":"success","data":[
		{"id":1,"email":"alice@example.com","token":"eyJhbGciOiJIUzI1NiJ9.alice.sig"},
		{"id":2,"email":"bob@example.com","token":"eyJhbGciOiJIUzI1NiJ9.bob.sig"}
	]}`)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/api/Users", Method: "GET"}
	findings := TestAPIEndpoint(context.Background(), &http.Client{}, srv.URL, ep, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Exploited {
		t.Error("expected Exploited=false for the lower-confidence token-in-collection bucket")
	}
	if f.Severity != SeverityMedium {
		t.Errorf("expected Medium severity, got %q", f.Severity)
	}
	if !strings.Contains(f.Evidence, "[0]") || !strings.Contains(f.Evidence, "[1]") {
		t.Errorf("expected evidence to reference both sibling records, got %q", f.Evidence)
	}
}

func TestTestAPIEndpoint_NoFindingForCSRFTokenField(t *testing.T) {
	srv := newFakeJSONTarget(t, `{"status":"success","data":[
		{"id":1,"csrfToken":"abc123"},
		{"id":2,"csrfToken":"def456"}
	]}`)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/api/Users", Method: "GET"}
	findings := TestAPIEndpoint(context.Background(), &http.Client{}, srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings for a CSRF token field, got %+v", findings)
	}
}

func TestTestAPIEndpoint_NoFindingForPaginationTokenInCollection(t *testing.T) {
	srv := newFakeJSONTarget(t, `{"nextPageToken":"abc123","data":[
		{"id":1,"email":"alice@example.com"},
		{"id":2,"email":"bob@example.com"}
	]}`)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/api/Users", Method: "GET"}
	findings := TestAPIEndpoint(context.Background(), &http.Client{}, srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings for a pagination cursor token, got %+v", findings)
	}
}

func TestTestAPIEndpoint_NonJSONResponseSkipped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`<html>not json</html>`))
	}))
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/", Method: "GET"}
	findings := TestAPIEndpoint(context.Background(), &http.Client{}, srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings for a non-JSON response, got %+v", findings)
	}
}

// --- Leaked AWS credential live-validity verification tests ---------------

// A realistic-looking (but fake) leaked credential pair used across the
// STS verification tests. These are NOT AWS's documentation placeholders
// (those are skipped by design), so the pairing logic actually fires.
const (
	testLeakedAWSKeyID  = "AKIAZZ7EXAMPLE1234AB"
	testLeakedAWSSecret = "abcdeFGHIJklmnoPQRSTuvwxyz0123456789ABCD" // 40 chars, fake
)

// withSTSEndpoint points the package's STS endpoint at srv for the
// duration of fn, restoring it afterwards.
func withSTSEndpoint(url string, fn func()) {
	prev := stsEndpoint
	stsEndpoint = url
	defer func() { stsEndpoint = prev }()
	fn()
}

// TestSignAWSV4_GetVanillaVector verifies the full SigV4 construction
// (canonical request -> string-to-sign -> signing key -> signature) end
// to end against the authoritative AWS SigV4 test suite's "get-vanilla"
// case: GET / to example.amazonaws.com, credentials AKIDEXAMPLE /
// wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY, 20150830T123600Z, region
// us-east-1, service "service". AWS publishes the expected Authorization
// signature for this exact request, cross-verified here against an
// independent stdlib HMAC reference as well.
func TestSignAWSV4_GetVanillaVector(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	when := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	signAWSV4(req, nil, "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "service", when)

	auth := req.Header.Get("Authorization")
	const wantSig = "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if !strings.Contains(auth, wantSig) {
		t.Fatalf("SigV4 signature mismatch for get-vanilla vector:\n got %q\nwant it to contain %q", auth, wantSig)
	}
	if !strings.Contains(auth, "SignedHeaders=host;x-amz-date") {
		t.Errorf("expected host;x-amz-date signed headers for get-vanilla, got %q", auth)
	}
	if !strings.Contains(auth, "Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request") {
		t.Errorf("unexpected credential scope: %q", auth)
	}
}

// TestDeriveAWSSigningKey_IndependentReference cross-checks the nested-HMAC
// signing-key derivation against a value produced by an independent stdlib
// HMAC/SHA256 reference implementation for a fixed input.
func TestDeriveAWSSigningKey_IndependentReference(t *testing.T) {
	got := hex.EncodeToString(deriveAWSSigningKey(
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "20120215", "us-east-1", "iam"))
	want := "004aa806e13dae88b9032d9261bcb04c67d023afadd221e6b0d206e1760e0b5e"
	if got != want {
		t.Fatalf("SigV4 signing key mismatch:\n got %s\nwant %s", got, want)
	}
}

// newFakeSTSServer returns an httptest server that asserts the incoming
// GetCallerIdentity request is well-formed (method, body, SigV4 auth
// header shape) and then responds with status + respBody.
func newFakeSTSServer(t *testing.T, status int, respBody string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != "Action=GetCallerIdentity&Version=2011-06-15" {
			t.Errorf("unexpected STS body: %q", string(body))
		}
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
			t.Errorf("Authorization header not SigV4-shaped: %q", auth)
		}
		if !strings.Contains(auth, "Credential="+testLeakedAWSKeyID+"/") {
			t.Errorf("Authorization credential scope missing key ID: %q", auth)
		}
		if !strings.Contains(auth, "/us-east-1/sts/aws4_request") {
			t.Errorf("Authorization credential scope wrong: %q", auth)
		}
		if !strings.Contains(auth, "SignedHeaders=content-type;host;x-amz-date") {
			t.Errorf("Authorization signed headers wrong: %q", auth)
		}
		if r.Header.Get("X-Amz-Date") == "" {
			t.Error("missing X-Amz-Date header")
		}
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(status)
		w.Write([]byte(respBody))
	}))
}

const validCallerIdentityXML = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:iam::123456789012:user/leaked-svc</Arn>
    <UserId>AIDAEXAMPLEUSERID123</UserId>
    <Account>123456789012</Account>
  </GetCallerIdentityResult>
  <ResponseMetadata><RequestId>abc-123</RequestId></ResponseMetadata>
</GetCallerIdentityResponse>`

const invalidTokenXML = `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error>
    <Type>Sender</Type>
    <Code>InvalidClientTokenId</Code>
    <Message>The security token included in the request is invalid.</Message>
  </Error>
</ErrorResponse>`

func TestVerifyLeakedAWSCredentials_LiveCredentialConfirmed(t *testing.T) {
	srv := newFakeSTSServer(t, http.StatusOK, validCallerIdentityXML)
	defer srv.Close()

	body := []byte(`{"id":1,"awsAccessKeyId":"` + testLeakedAWSKeyID + `","awsSecretAccessKey":"` + testLeakedAWSSecret + `"}`)

	var findings []Finding
	withSTSEndpoint(srv.URL, func() {
		findings = VerifyLeakedAWSCredentials(context.Background(), srv.Client(), body,
			"https://target.example/api/config", "GET", "raw-req")
	})
	if len(findings) != 1 {
		t.Fatalf("expected 1 confirmed-live finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !f.Exploited || f.Severity != SeverityHigh {
		t.Errorf("expected Exploited=true High, got %+v", f)
	}
	if !strings.Contains(f.Evidence, "arn:aws:iam::123456789012:user/leaked-svc") || !strings.Contains(f.Evidence, "123456789012") {
		t.Errorf("expected ARN+Account in evidence, got %q", f.Evidence)
	}
	if strings.Contains(f.Evidence, testLeakedAWSSecret) || strings.Contains(f.Description, testLeakedAWSSecret) {
		t.Errorf("secret key must never appear in the finding: evidence=%q", f.Evidence)
	}
	if !strings.Contains(f.Title, "CONFIRMED LIVE") {
		t.Errorf("unexpected title: %q", f.Title)
	}
}

func TestVerifyLeakedAWSCredentials_DeadCredentialNotConfirmed(t *testing.T) {
	srv := newFakeSTSServer(t, http.StatusForbidden, invalidTokenXML)
	defer srv.Close()

	body := []byte(`{"awsAccessKeyId":"` + testLeakedAWSKeyID + `","awsSecretAccessKey":"` + testLeakedAWSSecret + `"}`)

	var findings []Finding
	withSTSEndpoint(srv.URL, func() {
		findings = VerifyLeakedAWSCredentials(context.Background(), srv.Client(), body,
			"https://target.example/api/config", "GET", "raw-req")
	})
	if len(findings) != 0 {
		t.Fatalf("expected no confirmed finding for a dead (403) credential, got %+v", findings)
	}
}

func TestVerifyLeakedAWSCredentials_NoPairNoNetworkCall(t *testing.T) {
	// Only a key ID, no 40-char secret -> must return nil without ever
	// touching the (deliberately failing) endpoint.
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(validCallerIdentityXML))
	}))
	defer srv.Close()

	body := []byte(`{"awsAccessKeyId":"` + testLeakedAWSKeyID + `"}`)
	withSTSEndpoint(srv.URL, func() {
		if findings := VerifyLeakedAWSCredentials(context.Background(), srv.Client(), body, "u", "GET", ""); findings != nil {
			t.Fatalf("expected nil findings with no secret present, got %+v", findings)
		}
	})
	if called {
		t.Error("STS endpoint must not be called when no credential pair is present")
	}
}

func TestVerifyLeakedAWSCredentials_SkipsAWSDocPlaceholderPair(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(validCallerIdentityXML))
	}))
	defer srv.Close()

	// AWS's own canonical doc placeholder pair -- must be skipped entirely.
	body := []byte(`{"id":"AKIAIOSFODNN7EXAMPLE","secret":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`)
	withSTSEndpoint(srv.URL, func() {
		if findings := VerifyLeakedAWSCredentials(context.Background(), srv.Client(), body, "u", "GET", ""); findings != nil {
			t.Fatalf("expected nil for the AWS doc placeholder pair, got %+v", findings)
		}
	})
	if called {
		t.Error("STS endpoint must not be called for AWS documentation placeholder credentials")
	}
}
