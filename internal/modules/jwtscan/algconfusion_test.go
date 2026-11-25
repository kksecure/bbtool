package jwtscan

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// makeRS256 builds a real RS256-signed JWT with priv.
func makeRS256(t *testing.T, header, payload map[string]any, priv *rsa.PrivateKey) string {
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
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// pubPEM serializes pub to the PKIX ("PUBLIC KEY") PEM form, WITH the
// trailing newline pem.EncodeToMemory emits -- the exact bytes a confused
// server would hand to HMAC verification.
func pubPEM(t *testing.T, pub *rsa.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// jwksJSON builds a JWKS document publishing pub as an RS256 signing key.
func jwksJSON(t *testing.T, kid string, pub *rsa.PublicKey) []byte {
	t.Helper()
	doc := map[string]any{"keys": []any{map[string]any{
		"kty": "RSA",
		"kid": kid,
		"use": "sig",
		"alg": "RS256",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}}}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// jwtAlg returns the alg from a token header, or "".
func jwtAlg(raw string) string {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return ""
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ""
	}
	var h map[string]any
	if json.Unmarshal(hb, &h) != nil {
		return ""
	}
	a, _ := h["alg"].(string)
	return a
}

func verifyRS256(raw string, pub *rsa.PublicKey) bool {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) == nil
}

func verifyHS256(raw string, key []byte) bool {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	return hmac.Equal(mac.Sum(nil), sig)
}

const authedBody = "welcome back, here is your dashboard with lots of secret data"

// TestTestAlgConfusion_AcceptedByVulnerableServer stands up a server that
// publishes its RSA public key via OIDC discovery -> jwks_uri, correctly
// verifies RS256, but (the bug) ALSO accepts an HS256 token whose HMAC key
// is its own public-key PEM. The forge-and-replay check must confirm it.
func TestTestAlgConfusion_AcceptedByVulnerableServer(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub := &priv.PublicKey
	hmacKey := pubPEM(t, pub) // the classic PEM-with-newline form

	realToken := makeRS256(t, map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"},
		map[string]any{"sub": "1", "role": "user"}, priv)

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"jwks_uri": "http://" + r.Host + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Write(jwksJSON(t, "k1", pub))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil || c.Value == "" {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte("please log in"))
			return
		}
		switch strings.ToUpper(jwtAlg(c.Value)) {
		case "RS256":
			if verifyRS256(c.Value, pub) {
				w.Write([]byte(authedBody))
				return
			}
		case "HS256":
			// THE BUG: public-key PEM fed into HMAC verification.
			if verifyHS256(c.Value, hmacKey) {
				w.Write([]byte(authedBody))
				return
			}
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte("please log in"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tok := Token{Raw: realToken, Source: "cookie:session"}

	// Direct call.
	f := TestAlgConfusion(context.Background(), tok, srv.URL)
	if !f.Exploited {
		t.Fatalf("expected alg-confusion forgery to be Exploited=true, got: %+v", f)
	}
	if !strings.Contains(f.Title, "algorithm-confusion") {
		t.Errorf("title = %q, want it to mention algorithm-confusion", f.Title)
	}
	if f.Severity != SeverityHigh {
		t.Errorf("severity = %q, want high", f.Severity)
	}
	if f.RawRequest == "" {
		t.Error("expected a captured raw request for the accepted forgery")
	}

	// Through the existing entry point scan.go calls -- proves the wiring
	// with no scan.go change. alg=none is rejected by this server, so the
	// confirmed confusion forgery must come through.
	f2 := TestNoneAlgorithm(context.Background(), tok, srv.URL)
	if !f2.Exploited || !strings.Contains(f2.Title, "algorithm-confusion") {
		t.Errorf("TestNoneAlgorithm entry point should surface the confirmed confusion forgery, got: %+v", f2)
	}
}

// TestTestAlgConfusion_RejectedByProperServer: a server that validates
// RS256 correctly and rejects any HS256 token (proper library behaviour)
// must yield nothing.
func TestTestAlgConfusion_RejectedByProperServer(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub := &priv.PublicKey
	realToken := makeRS256(t, map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"},
		map[string]any{"sub": "1", "role": "user"}, priv)

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		w.Write(jwksJSON(t, "k1", pub))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil || c.Value == "" {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte("please log in"))
			return
		}
		// Proper: only a validly RS256-signed token is accepted; HS256 (or
		// anything else) is rejected outright.
		if strings.EqualFold(jwtAlg(c.Value), "RS256") && verifyRS256(c.Value, pub) {
			w.Write([]byte(authedBody))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte("please log in"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tok := Token{Raw: realToken, Source: "cookie:session"}
	f := TestAlgConfusion(context.Background(), tok, srv.URL)
	if f.Exploited || f.Title != "" {
		t.Errorf("a properly-validating server must yield no confusion finding, got: %+v", f)
	}
}

// TestTestAlgConfusion_NoJWKSReportsNothing: when no public key is
// obtainable, the check must honestly return nothing (never fabricated).
func TestTestAlgConfusion_NoJWKSReportsNothing(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	realToken := makeRS256(t, map[string]any{"alg": "RS256", "typ": "JWT"},
		map[string]any{"sub": "1"}, priv)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound) // no JWKS, no discovery doc
	}))
	defer srv.Close()

	f := TestAlgConfusion(context.Background(), Token{Raw: realToken, Source: "cookie:session"}, srv.URL)
	if f.Title != "" {
		t.Errorf("no obtainable public key must yield nothing, got: %+v", f)
	}
}

// TestTestAlgConfusion_SymmetricTokenSkipped: an HS256 token is not
// asymmetric and must be skipped (no network traffic, nothing reported).
func TestTestAlgConfusion_SymmetricTokenSkipped(t *testing.T) {
	hs := makeHS256(t, map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "1"}, "whatever")
	f := TestAlgConfusion(context.Background(), Token{Raw: hs, Source: "cookie:session"}, "http://127.0.0.1:1/")
	if f.Title != "" {
		t.Errorf("symmetric HS256 token must be skipped, got: %+v", f)
	}
}
