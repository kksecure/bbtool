package otpbrute

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/modules/apischema"
)

func TestHasLoginShape(t *testing.T) {
	yes := apischema.Endpoint{Method: http.MethodPost, BodyFields: []string{"email", "password"}}
	noPassword := apischema.Endpoint{Method: http.MethodPost, BodyFields: []string{"email", "foo"}}
	noIdentity := apischema.Endpoint{Method: http.MethodPost, BodyFields: []string{"password", "foo"}}
	wrongMethod := apischema.Endpoint{Method: http.MethodGet, BodyFields: []string{"email", "password"}}
	if !HasLoginShape(yes) {
		t.Error("expected true for email+password POST body")
	}
	if HasLoginShape(noPassword) || HasLoginShape(noIdentity) || HasLoginShape(wrongMethod) {
		t.Error("expected false when missing a required field or using a non-POST/PUT method")
	}
}

func TestHasVerifyShape(t *testing.T) {
	yes := apischema.Endpoint{Method: http.MethodPost, BodyFields: []string{"tmpToken", "totpToken"}}
	no := apischema.Endpoint{Method: http.MethodPost, BodyFields: []string{"email", "password"}}
	wrongMethod := apischema.Endpoint{Method: http.MethodGet, BodyFields: []string{"otp"}}
	if !HasVerifyShape(yes) {
		t.Error("expected true for a totpToken-shaped field")
	}
	if HasVerifyShape(no) || HasVerifyShape(wrongMethod) {
		t.Error("expected false without a code-shaped field or with a non-POST/PUT method")
	}
}

// newFakeLoginServer mimics a real password-step login that requires a
// second factor: correct credentials get a pending-2FA response
// carrying a tmpToken, wrong credentials get a normal failure, and
// (when noSecondFactor is set) correct credentials just succeed
// normally with a plain session token -- the control case that must
// NEVER be mistaken for a pending-2FA state.
func newFakeLoginServer(t *testing.T, correctEmail, correctPassword string, noSecondFactor bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if body["email"] != correctEmail || body["password"] != correctPassword {
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]string{"message": "Invalid credentials"})
			return
		}
		if noSecondFactor {
			json.NewEncoder(w).Encode(map[string]string{"token": "real-session-token-abc"})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]any{
			"status": "totp_token_required",
			"data":   map[string]string{"tmpToken": "tmp-abc-123"},
		})
	}))
}

func TestDetectPendingChallenge_FindsTokenAndConfirms(t *testing.T) {
	srv := newFakeLoginServer(t, "real@target.test", "RealPass1!", false)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/rest/user/login", Method: http.MethodPost, BodyFields: []string{"email", "password"}}
	field, value, confirmed, raw := DetectPendingChallenge(context.Background(), nil, srv.URL, ep, "real@target.test", "RealPass1!", nil)
	if !confirmed {
		t.Fatal("expected a pending-2FA state to be confirmed")
	}
	if field != "tmpToken" || value != "tmp-abc-123" {
		t.Errorf("expected field=tmpToken value=tmp-abc-123, got field=%q value=%q", field, value)
	}
	if raw == "" {
		t.Error("expected a captured raw request")
	}
}

func TestDetectPendingChallenge_NoFindingOnNormalSuccess(t *testing.T) {
	srv := newFakeLoginServer(t, "real@target.test", "RealPass1!", true)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/rest/user/login", Method: http.MethodPost, BodyFields: []string{"email", "password"}}
	_, _, confirmed, _ := DetectPendingChallenge(context.Background(), nil, srv.URL, ep, "real@target.test", "RealPass1!", nil)
	if confirmed {
		t.Error("a normal successful login with a plain session token must never be treated as a pending-2FA state")
	}
}

func TestDetectPendingChallenge_NoFindingOnNormalFailure(t *testing.T) {
	srv := newFakeLoginServer(t, "real@target.test", "RealPass1!", false)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/rest/user/login", Method: http.MethodPost, BodyFields: []string{"email", "password"}}
	_, _, confirmed, _ := DetectPendingChallenge(context.Background(), nil, srv.URL, ep, "real@target.test", "wrong-password", nil)
	if confirmed {
		t.Error("a normal wrong-credential failure must never be treated as a pending-2FA state")
	}
}

// newFakeVerifyServer mimics a real second-factor verify endpoint:
// wrong codes get a 401, the one correct code gets a 200 success shape,
// and (if lockoutAfter > 0) every attempt from that count onward gets a
// 429 regardless of the code tried.
func newFakeVerifyServer(t *testing.T, correctCode, expectTempToken string, lockoutAfter int) *httptest.Server {
	t.Helper()
	n := 0
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if lockoutAfter > 0 && n > lockoutAfter {
			w.WriteHeader(http.StatusTooManyRequests)
			json.NewEncoder(w).Encode(map[string]string{"message": "Too many attempts, try again later"})
			return
		}
		if expectTempToken != "" && body["tmpToken"] != expectTempToken {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"message": "invalid session"})
			return
		}
		if body["totpToken"] == correctCode {
			json.NewEncoder(w).Encode(map[string]any{"authentication": map[string]string{"token": "full-session-token"}})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
}

func TestBruteForceVerify_FindsCommonCode(t *testing.T) {
	srv := newFakeVerifyServer(t, "123456", "tmp-abc-123", 0)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/rest/2fa/verify", Method: http.MethodPost, BodyFields: []string{"tmpToken", "totpToken"}}
	var events []string
	findings := BruteForceVerify(context.Background(), nil, srv.URL, ep, "tmpToken", "tmp-abc-123", func(msg string) {
		events = append(events, msg)
	})
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited || findings[0].Severity != SeverityCritical {
		t.Errorf("expected Exploited=true Critical, got %+v", findings[0])
	}
	if !strings.Contains(findings[0].Evidence, "123456") {
		t.Errorf("expected the guessed code in Evidence, got %q", findings[0].Evidence)
	}
	if len(events) == 0 {
		t.Error("expected progress events")
	}
}

func TestBruteForceVerify_PassesTempTokenThrough(t *testing.T) {
	srv := newFakeVerifyServer(t, "999999", "tmp-xyz-999", 0)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/rest/2fa/verify", Method: http.MethodPost, BodyFields: []string{"tmpToken", "totpToken"}}
	findings := BruteForceVerify(context.Background(), nil, srv.URL, ep, "tmpToken", "tmp-xyz-999", nil)
	if len(findings) != 1 || !findings[0].Exploited {
		t.Fatalf("expected the correct tempToken to let the common-code guess succeed, got %+v", findings)
	}
}

// TestBruteForceVerify_NoFindingWhenWAFInterferes reproduces the exact
// live confound class found in the 2026-10-19 codebase audit (this
// package had zero blockpage guard despite its own brute-force loop
// sending many rapid, structurally-identical requests -- exactly the
// traffic shape a bot-management rule is built to notice): a WAF rule
// deterministically flags one SPECIFIC candidate value ("000000",
// otpCandidates' own first entry -- a realistic WAF signature for an
// all-zeros/obviously-suspicious-looking payload) with a block page,
// while every random wrong-code value (the baseline AND the fresh-
// baseline-drift recheck, which never happens to collide with
// "000000") keeps getting the real app's own normal empty-401 response
// -- meaning neither the original baseline check nor the drift-recheck
// (which only compares against random OTHER values) would ever catch
// this on their own; only a direct content check on the "000000"
// response itself can. Before the fix, this would be misread as a
// confirmed 2FA bypass via the common code "000000".
func TestBruteForceVerify_NoFindingWhenWAFInterferes(t *testing.T) {
	wafPage := "<html><head><title>Attention Required! | Cloudflare</title></head><body>Sorry, you have been blocked</body></html>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		if body["totpToken"] == "000000" {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(wafPage))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/rest/2fa/verify", Method: http.MethodPost, BodyFields: []string{"tmpToken", "totpToken"}}
	findings := BruteForceVerify(context.Background(), nil, srv.URL, ep, "tmpToken", "tmp-abc-123", nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "bypassed") {
			t.Errorf("a WAF interstitial for one specific candidate value must never be mistaken for a confirmed 2FA bypass, got %+v", f)
		}
	}
}

func TestBruteForceVerify_NoCommonCodeWorksReportsNoRateLimit(t *testing.T) {
	srv := newFakeVerifyServer(t, "a-code-nobody-would-guess", "tmp-abc-123", 0)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/rest/2fa/verify", Method: http.MethodPost, BodyFields: []string{"tmpToken", "totpToken"}}
	findings := BruteForceVerify(context.Background(), nil, srv.URL, ep, "tmpToken", "tmp-abc-123", nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Exploited {
		t.Error("expected Exploited=false when no common code works")
	}
	if findings[0].Severity != SeverityMedium || !strings.Contains(findings[0].Title, "No rate limiting") {
		t.Errorf("expected the 'no rate limiting' Medium finding, got %+v", findings[0])
	}
}

func TestBruteForceVerify_LockoutStopsEarlyAndReportsInfo(t *testing.T) {
	// Lockout kicks in after the 2 baseline attempts -- every candidate
	// code attempt should see the 429 and the loop should stop without
	// ever reporting a bypass.
	srv := newFakeVerifyServer(t, "123456", "tmp-abc-123", 2)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/rest/2fa/verify", Method: http.MethodPost, BodyFields: []string{"tmpToken", "totpToken"}}
	findings := BruteForceVerify(context.Background(), nil, srv.URL, ep, "tmpToken", "tmp-abc-123", nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Exploited {
		t.Error("a lockout must never be reported as a bypass")
	}
	if findings[0].Severity != SeverityInfo || !strings.Contains(findings[0].Title, "Rate limiting") {
		t.Errorf("expected the 'rate limiting observed' Info finding, got %+v", findings[0])
	}
}

func TestBruteForceVerify_NoFindingWhenBaselineUnstable(t *testing.T) {
	// A verify endpoint that's non-deterministic even for two
	// independent wrong codes (a rotating nonce, a live counter) must
	// never be mistaken for a real brute-force signal.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"requestId":"%x-%x-%x-%x"}`, rand.Int63(), rand.Int63(), rand.Int63(), rand.Int63())
	}))
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/rest/2fa/verify", Method: http.MethodPost, BodyFields: []string{"tmpToken", "totpToken"}}
	findings := BruteForceVerify(context.Background(), nil, srv.URL, ep, "tmpToken", "tmp-abc-123", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the baseline itself isn't stable, got %+v", findings)
	}
}

// TestBruteForceVerify_ServerStateDriftIsNeverMistakenForABypass covers
// a real false-positive risk: a server-side state change (a degraded
// mode, a session timeout, a lockout worded in a way
// lockoutSignalContentRe doesn't recognize) that kicks in partway
// through the candidate loop would, without the fresh-baseline recheck,
// look EXACTLY like a real bypass -- it differs from the original
// wrong-code baseline and reproduces (the drifted state persists). A
// genuinely WRONG code submitted after the drift must also show the
// drifted shape, which is what the fix checks for.
func TestBruteForceVerify_ServerStateDriftIsNeverMistakenForABypass(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.Header().Set("Content-Type", "application/json")
		if n >= 4 {
			// From the 4th request onward, EVERY request (correct or
			// wrong) gets this unrelated, differently-shaped response --
			// deliberately worded so it does NOT match
			// lockoutSignalContentRe, simulating a real-world failure
			// mode this project's own false-positive discipline must
			// still catch generically.
			json.NewEncoder(w).Encode(map[string]string{"status": "degraded", "message": "Service temporarily unavailable, please retry"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"status": "error", "message": "Invalid second-factor code"})
	}))
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/rest/2fa/verify", Method: http.MethodPost, BodyFields: []string{"tmpToken", "totpToken"}}
	findings := BruteForceVerify(context.Background(), nil, srv.URL, ep, "tmpToken", "tmp-abc-123", nil)
	for _, f := range findings {
		if f.Exploited {
			t.Fatalf("a server-side state drift unrelated to any code being correct must never be reported as a bypass, got %+v", f)
		}
	}
}

// TestBruteForceVerify_DifferentialWithoutAuthTokenIsNotExploited covers
// Upgrade 1: a verify endpoint whose accepted code produces a response
// that clears the full differential (differs from the wrong-code
// baseline, reproduces, survives a fresh-wrong re-baseline, no lockout)
// but carries NO real auth/session token must still be REPORTED, yet
// downgraded to Exploited:false -- never auto-claimed as a bypass.
// "000000" is the correct code here precisely because randomWrongCode
// can never produce it (its range is >= 050000), so it can't collide
// with the random baseline/drift probes.
func TestBruteForceVerify_DifferentialWithoutAuthTokenIsNotExploited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if body["totpToken"] == "000000" {
			// Accepted, visibly different, but NO auth/session token field --
			// the "different but not positively a completed auth" case.
			w.Write([]byte(`{"result":"ok","note":"code accepted, proceed to the next step of the flow now"}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"result":"no"}`))
	}))
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/rest/2fa/verify", Method: http.MethodPost, BodyFields: []string{"tmpToken", "totpToken"}}
	findings := BruteForceVerify(context.Background(), nil, srv.URL, ep, "tmpToken", "tmp-abc-123", nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 (downgraded) finding for a marker-less differential, got %d: %+v", len(findings), findings)
	}
	if findings[0].Exploited {
		t.Errorf("a differential without a real auth-token marker must never be Exploited:true, got %+v", findings[0])
	}
	if findings[0].Severity != SeverityHigh || !strings.Contains(findings[0].Title, "not positively confirmed") {
		t.Errorf("expected the downgraded High 'not positively confirmed' finding, got %+v", findings[0])
	}
}

// TestBruteForceVerify_MarkerPresentIsExploited is the positive half of
// Upgrade 1: the same differential plus a real auth/session token absent
// from the wrong-code baseline keeps Exploited:true Critical. (The fake
// verify server's success shape is {"authentication":{"token":...}}.)
func TestBruteForceVerify_MarkerPresentIsExploited(t *testing.T) {
	srv := newFakeVerifyServer(t, "123456", "tmp-abc-123", 0)
	defer srv.Close()
	ep := apischema.Endpoint{Path: "/rest/2fa/verify", Method: http.MethodPost, BodyFields: []string{"tmpToken", "totpToken"}}
	findings := BruteForceVerify(context.Background(), nil, srv.URL, ep, "tmpToken", "tmp-abc-123", nil)
	if len(findings) != 1 || !findings[0].Exploited || findings[0].Severity != SeverityCritical {
		t.Fatalf("expected 1 Critical Exploited:true finding when a real auth token is present, got %+v", findings)
	}
}

func TestBruteForceVerify_NoFindingWithoutCodeField(t *testing.T) {
	ep := apischema.Endpoint{Path: "/rest/2fa/verify", Method: http.MethodPost, BodyFields: []string{"tmpToken", "unrelated"}}
	findings := BruteForceVerify(context.Background(), nil, "http://example.invalid", ep, "tmpToken", "tmp-abc-123", nil)
	if findings != nil {
		t.Errorf("expected nil without a code-shaped field, got %+v", findings)
	}
}
