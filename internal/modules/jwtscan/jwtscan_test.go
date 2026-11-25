package jwtscan

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func makeHS256(t *testing.T, header, payload map[string]any, secret string) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestExtractCandidates_FindsRealJWTIgnoresLookalikes(t *testing.T) {
	token := makeHS256(t, map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "1"}, "whatever")
	values := map[string]string{
		"session_token": token,
		"csrf":          "abc123.not-a-jwt",
		"empty":         "",
	}
	got := ExtractCandidates("cookie", values)
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 candidate, got %d: %+v", len(got), got)
	}
	if got[0].Source != "cookie:session_token" {
		t.Errorf("Source = %q, want cookie:session_token", got[0].Source)
	}
}

func TestAnalyzeClaims_FlagsAlgNoneAndMissingExp(t *testing.T) {
	token := makeHS256(t, map[string]any{"alg": "none", "typ": "JWT"}, map[string]any{"sub": "1"}, "")
	findings := AnalyzeClaims(Token{Raw: token, Source: "cookie:session"}, "https://example.com/")
	var sawNone, sawNoExp bool
	for _, f := range findings {
		if strings.Contains(f.Title, "alg=none") {
			sawNone = true
			// Exploited deliberately false: this is a passive decode-
			// only observation, no request was ever sent to confirm
			// the server accepts a forged token -- see AnalyzeClaims'
			// own updated doc comment.
			if f.Exploited {
				t.Error("alg=none-already-issued (passive, unverified) should be reported as Exploited=false")
			}
			// Passive alg=none is Low, not High: only forge-and-replay
			// (TestNoneAlgorithm) earns High, after confirming acceptance.
			if f.Severity != SeverityLow {
				t.Errorf("passive alg=none severity = %q, want %q", f.Severity, SeverityLow)
			}
		}
		if strings.Contains(f.Title, "no expiration") {
			sawNoExp = true
		}
	}
	if !sawNone || !sawNoExp {
		t.Errorf("expected both alg=none and missing-exp findings, got: %+v", findings)
	}
}

func TestAnalyzeClaims_WellFormedTokenReportsNothing(t *testing.T) {
	token := makeHS256(t, map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "1", "exp": 9999999999}, "strongsecret")
	findings := AnalyzeClaims(Token{Raw: token, Source: "cookie:session"}, "https://example.com/")
	if len(findings) != 0 {
		t.Errorf("expected no findings for a well-formed HS256 token with exp, got: %+v", findings)
	}
}

func TestCrackWeakSecret_FindsCommonSecret(t *testing.T) {
	token := makeHS256(t, map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "1"}, "changeme")
	secret, alg, cracked := CrackWeakSecret(Token{Raw: token})
	if !cracked {
		t.Fatal("expected the common secret 'changeme' to be cracked")
	}
	if secret != "changeme" || alg != "HS256" {
		t.Errorf("secret=%q alg=%q, want changeme/HS256", secret, alg)
	}
}

func TestCrackWeakSecret_StrongSecretNotCracked(t *testing.T) {
	token := makeHS256(t, map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "1"}, "a-genuinely-long-random-secret-9f8e7d6c5b4a")
	_, _, cracked := CrackWeakSecret(Token{Raw: token})
	if cracked {
		t.Error("expected a strong random secret to NOT be cracked by the common-secret list")
	}
}

// TestTestNoneAlgorithm_AcceptedByVulnerableServer runs against a real
// httptest server that (deliberately, to simulate the bug) accepts
// ANY token whose header decodes with alg=none, and requires the real
// token otherwise -- this is exactly the vulnerability the check
// exists to catch.
func TestTestNoneAlgorithm_AcceptedByVulnerableServer(t *testing.T) {
	realToken := makeHS256(t, map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "1", "role": "user"}, "s3cr3t")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil || c.Value == "" {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte("please log in"))
			return
		}
		parts := strings.Split(c.Value, ".")
		if len(parts) != 3 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		hb, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var header map[string]any
		_ = json.Unmarshal(hb, &header)
		alg, _ := header["alg"].(string)
		if c.Value == realToken || strings.EqualFold(alg, "none") {
			w.Write([]byte("welcome back, here is your dashboard with lots of secret data"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte("please log in"))
	}))
	defer srv.Close()

	tok := Token{Raw: realToken, Source: "cookie:session"}
	finding := TestNoneAlgorithm(context.Background(), tok, srv.URL)
	if !finding.Exploited {
		t.Fatalf("expected the alg=none forgery to be reported as Exploited=true, got: %+v", finding)
	}
	if finding.Severity != SeverityHigh {
		t.Errorf("severity = %q, want high", finding.Severity)
	}
	if finding.RawRequest == "" {
		t.Error("expected a captured raw request for the accepted forgery")
	}
}

// TestTestNoneAlgorithm_RejectedByProperServer covers the common,
// correct case: a server that always requires the exact valid token.
func TestTestNoneAlgorithm_RejectedByProperServer(t *testing.T) {
	realToken := makeHS256(t, map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "1"}, "s3cr3t")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil || c.Value != realToken {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte("please log in"))
			return
		}
		w.Write([]byte("welcome back, here is your dashboard with lots of secret data"))
	}))
	defer srv.Close()

	tok := Token{Raw: realToken, Source: "cookie:session"}
	finding := TestNoneAlgorithm(context.Background(), tok, srv.URL)
	if finding.Exploited {
		t.Errorf("expected no exploited finding against a server that properly rejects the forgery, got: %+v", finding)
	}
}

// TestTestNoneAlgorithm_UndecidableWhenResponsesIdentical covers the
// honesty requirement: if the endpoint responds identically regardless
// of auth (e.g. it's actually a public page), the check must say so
// rather than guessing.
func TestTestNoneAlgorithm_UndecidableWhenResponsesIdentical(t *testing.T) {
	realToken := makeHS256(t, map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "1"}, "s3cr3t")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("this page looks the same to everyone")) // ignores auth entirely
	}))
	defer srv.Close()

	tok := Token{Raw: realToken, Source: "cookie:session"}
	finding := TestNoneAlgorithm(context.Background(), tok, srv.URL)
	if finding.Exploited {
		t.Error("must never report Exploited=true when the baselines are indistinguishable")
	}
	if !strings.Contains(strings.ToLower(finding.Title), "couldn't verify") {
		t.Errorf("title = %q, want it to say verification wasn't possible", finding.Title)
	}
}

// TestTestNoneAlgorithm_TokenReflectionSuppressesLengthOracle locks in a
// real false-positive gap: the body-length oracle compares against a
// fixed 10% tolerance window, but a forged alg=none token is always a
// DIFFERENT length than the real one (the whole signature segment is
// stripped) -- if the target reflects the raw cookie/token value
// anywhere in its response (a "your session token: X" debug display),
// that length delta is driven entirely by the token's own length, not
// by whether the server actually authenticated it, and reproduces
// identically on the required second confirmation request (the
// reproduce-twice discipline alone can't catch a deterministic bias).
// Padding the surrounding body text large enough that this length
// delta alone falls inside the 10% tolerance simulates exactly the
// shape that used to slip through as a false-positive "confirmed"
// result.
func TestTestNoneAlgorithm_TokenReflectionSuppressesLengthOracle(t *testing.T) {
	realToken := makeHS256(t, map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "1"}, "s3cr3t")
	filler := strings.Repeat("x", 2000) // large enough that the ~43-byte signature-length delta is well within 10%
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil || c.Value == "" {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte("please log in"))
			return
		}
		// Reflects the raw cookie value verbatim -- a "current session"
		// debug display -- regardless of whether it's the real token or
		// a forged one, and regardless of whether it's actually valid.
		fmt.Fprintf(w, "welcome back, your session token is: %s -- %s", c.Value, filler)
	}))
	defer srv.Close()

	tok := Token{Raw: realToken, Source: "cookie:session"}
	finding := TestNoneAlgorithm(context.Background(), tok, srv.URL)
	if finding.Exploited {
		t.Errorf("expected Exploited=false when the forged token is reflected in the response body (unreliable length oracle), got: %+v", finding)
	}
}

func TestTestWeakSecretEscalation_EscalatesRoleClaim(t *testing.T) {
	realToken := makeHS256(t, map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "1", "role": "user"}, "changeme")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte("please log in"))
			return
		}
		parts := strings.Split(c.Value, ".")
		if len(parts) != 3 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		pb, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var payload map[string]any
		_ = json.Unmarshal(pb, &payload)
		if role, _ := payload["role"].(string); role == "admin" {
			w.Write([]byte("welcome, admin! here is the full admin panel with lots of content"))
			return
		}
		if c.Value == realToken {
			w.Write([]byte("welcome back, regular user"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte("please log in"))
	}))
	defer srv.Close()

	tok := Token{Raw: realToken, Source: "cookie:session"}
	secret, _, cracked := CrackWeakSecret(tok)
	if !cracked {
		t.Fatal("expected 'changeme' to be cracked first")
	}
	findings := TestWeakSecretEscalation(context.Background(), tok, secret, srv.URL)
	var sawCracked, sawEscalated bool
	for _, f := range findings {
		if strings.Contains(f.Title, "weak/common secret") {
			sawCracked = true
		}
		if strings.Contains(f.Title, "privilege-escalation") {
			sawEscalated = true
			if !f.Exploited {
				t.Error("escalation finding should be Exploited=true when confirmed")
			}
			if f.RawRequest == "" {
				t.Error("expected a captured raw request for the escalation finding")
			}
		}
	}
	if !sawCracked || !sawEscalated {
		t.Errorf("expected both the cracked-secret and privilege-escalation findings, got: %+v", findings)
	}
}

// TestTestWeakSecretEscalation_WAFChallengeNotMistakenForEscalation
// reproduces the exact live false positive found in the 2026-10-19
// codebase audit: this file had zero httpcheck import/guard, so a WAF/
// edge challenge page in front of the real app -- routinely served as
// 200 with a body LARGER than a compact "welcome back" response --
// satisfied acceptedAsAuthenticated's own length-floor fallback for a
// reason that has nothing to do with the forged, escalated token at
// all. The server here behaves exactly like the real app from the
// sibling escalation test for every role EXCEPT admin, where a WAF in
// front of it would intervene instead of ever reaching the app.
func TestTestWeakSecretEscalation_WAFChallengeNotMistakenForEscalation(t *testing.T) {
	realToken := makeHS256(t, map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "1", "role": "user"}, "changeme")
	wafBlockPage := "<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body>" +
		"<h1>Sorry, you have been blocked</h1><p>You are unable to access this resource.</p>" +
		strings.Repeat("padding content making this page substantial ", 20) + "</body></html>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte("please log in"))
			return
		}
		parts := strings.Split(c.Value, ".")
		if len(parts) != 3 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		pb, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var payload map[string]any
		_ = json.Unmarshal(pb, &payload)
		if role, _ := payload["role"].(string); role == "admin" {
			// A WAF in front of the real app intervenes here instead --
			// 200, substantial body, nothing to do with the app's own
			// authorization logic at all.
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(wafBlockPage))
			return
		}
		if c.Value == realToken {
			w.Write([]byte("welcome back, regular user"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte("please log in"))
	}))
	defer srv.Close()

	tok := Token{Raw: realToken, Source: "cookie:session"}
	secret, _, cracked := CrackWeakSecret(tok)
	if !cracked {
		t.Fatal("expected 'changeme' to be cracked first")
	}
	findings := TestWeakSecretEscalation(context.Background(), tok, secret, srv.URL)
	for _, f := range findings {
		if strings.Contains(f.Title, "privilege-escalation") {
			t.Errorf("a WAF challenge page must never be reported as confirmed privilege escalation, got: %+v", f)
		}
	}
}

func TestCarrierFor_CookieVsBearer(t *testing.T) {
	c := CarrierFor(Token{Source: "cookie:session"})
	if c.CookieName != "session" || c.UseBearer {
		t.Errorf("cookie-sourced token should carrier as that cookie, got: %+v", c)
	}
	c = CarrierFor(Token{Source: "localStorage:auth_token"})
	if !c.UseBearer || c.CookieName != "" {
		t.Errorf("localStorage-sourced token should carrier as a bearer header, got: %+v", c)
	}
}
