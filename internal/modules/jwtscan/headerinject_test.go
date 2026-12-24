package jwtscan

import (
	"context"
	"crypto"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const realSecret = "R3al-Server-Secret-not-guessable-9f8e7d"

// verifier modes of the fake target.
const (
	modeSecure      = "secure"       // HS256 with the real secret, ignores kid/jwk/x5c/jku
	modeNoVerify    = "noverify"     // accepts any decodable token
	modeKidFile     = "kidfile"      // kid is a file path; /dev/null -> empty key
	modeKidSQL      = "kidsql"       // kid concatenated into a SQL lookup
	modeJWK         = "jwk"          // trusts embedded jwk
	modeX5C         = "x5c"          // trusts embedded x5c leaf, no chain validation
	modeLaxKid      = "laxkid"       // FP trap: any kid header skips verification
	modeJKUFetch    = "jkufetch"     // fetches jku/x5u URL, then rejects
	modeSecureNoAut = "noauthdiffer" // endpoint identical with/without auth
)

func hsValid(in string, sig []byte, key string) bool {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(in))
	return hmac.Equal(m.Sum(nil), sig)
}

var sqlKeyRe = regexp.MustCompile(`UNION SELECT ['"]([^'"]+)['"]`)

func rsValid(in string, sig []byte, pub *rsa.PublicKey) bool {
	sum := sha256.Sum256([]byte(in))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) == nil
}

func newTarget(t *testing.T, mode string, fetched *sync.WaitGroup) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := false
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if h, _, sig, in, decoded := Decode(tok); decoded && tok != "" {
			alg, _ := h["alg"].(string)
			kid, _ := h["kid"].(string)
			switch mode {
			case modeSecure, modeSecureNoAut:
				ok = alg == "HS256" && hsValid(in, sig, realSecret)
			case modeNoVerify:
				ok = true
			case modeKidFile:
				key := realSecret
				if strings.HasSuffix(kid, "dev/null") {
					key = ""
				}
				ok = alg == "HS256" && hsValid(in, sig, key)
			case modeKidSQL:
				key := realSecret
				if m := sqlKeyRe.FindStringSubmatch(kid); m != nil && strings.HasPrefix(kid, "bbtool-nokid' ") {
					key = m[1] // only the single-quote string context is injectable
				}
				ok = alg == "HS256" && hsValid(in, sig, key)
			case modeJWK:
				if j, has := h["jwk"].(map[string]any); has && alg == "RS256" {
					nb, _ := base64.RawURLEncoding.DecodeString(j["n"].(string))
					eb, _ := base64.RawURLEncoding.DecodeString(j["e"].(string))
					pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
					ok = rsValid(in, sig, pub)
				} else {
					ok = alg == "HS256" && hsValid(in, sig, realSecret)
				}
			case modeX5C:
				if arr, has := h["x5c"].([]any); has && len(arr) > 0 && alg == "RS256" {
					der, _ := base64.StdEncoding.DecodeString(arr[0].(string))
					if c, err := x509.ParseCertificate(der); err == nil {
						ok = rsValid(in, sig, c.PublicKey.(*rsa.PublicKey))
					}
				} else {
					ok = alg == "HS256" && hsValid(in, sig, realSecret)
				}
			case modeLaxKid:
				ok = kid != "" || (alg == "HS256" && hsValid(in, sig, realSecret))
			case modeJKUFetch:
				for _, f := range []string{"jku", "x5u"} {
					if u, has := h[f].(string); has {
						u = strings.Replace(u, "https://", "http://", 1)
						c := &http.Client{Timeout: 2 * time.Second}
						if resp, err := c.Get(u); err == nil {
							resp.Body.Close()
						}
					}
				}
				ok = alg == "HS256" && hsValid(in, sig, realSecret)
			}
		}
		if mode == modeSecureNoAut {
			w.Write([]byte(strings.Repeat("public page ", 50)))
			return
		}
		if !ok {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Write([]byte(`{"user":"alice","email":"alice@example.com","orders":[1,2,3,4,5,6,7,8,9],"role":"user","plan":"gold"}`))
	}))
}

func realToken(t *testing.T) Token {
	t.Helper()
	raw, err := Resign(map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "alice", "role": "user"}, realSecret)
	if err != nil {
		t.Fatal(err)
	}
	return Token{Raw: raw, Source: "localStorage:token"}
}

func titles(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Title)
	}
	return out
}

func exploitedTitles(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		if f.Exploited {
			out = append(out, f.Title)
		}
	}
	return out
}

func TestHeaderInjection_Modes(t *testing.T) {
	cases := []struct {
		mode string
		want string // substring of the single expected Exploited title; "" = none
	}{
		{modeSecure, ""},
		{modeSecureNoAut, ""},
		{modeLaxKid, ""}, // FP trap: controls must kill every kid "hit"
		{modeNoVerify, "signature not verified"},
		{modeKidFile, "kid path traversal"},
		{modeKidSQL, "kid SQL injection"},
		{modeJWK, "embedded jwk"},
		{modeX5C, "embedded x5c"},
	}
	for _, c := range cases {
		t.Run(c.mode, func(t *testing.T) {
			srv := newTarget(t, c.mode, nil)
			defer srv.Close()
			fs := TestHeaderInjection(context.Background(), realToken(t), srv.URL+"/me", nil, nil)
			ex := exploitedTitles(fs)
			if c.want == "" {
				if len(ex) != 0 {
					t.Fatalf("mode %s: expected no exploited finding, got %v", c.mode, ex)
				}
				return
			}
			if len(ex) != 1 || !strings.Contains(ex[0], c.want) {
				t.Fatalf("mode %s: expected exactly one exploited %q, got %v (all: %v)", c.mode, c.want, ex, titles(fs))
			}
		})
	}
}

// fakeConfirmer is an oob.Confirmer backed by a local HTTP listener: it
// confirms only when a request for the exact per-Confirm host path arrives.
type fakeConfirmer struct{ srv *httptest.Server }

func (f *fakeConfirmer) Confirm(ctx context.Context, send func(host string) error) (bool, string, error) {
	hit := make(chan string, 4)
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case hit <- r.URL.Path:
		default:
		}
	})
	host := strings.TrimPrefix(f.srv.URL, "http://")
	if err := send(host); err != nil {
		return false, "", err
	}
	select {
	case p := <-hit:
		return true, "HTTP " + p, nil
	case <-time.After(1500 * time.Millisecond):
		return false, "", nil
	}
}

func TestHeaderInjection_JKUOutOfBand(t *testing.T) {
	oobSrv := httptest.NewServer(http.NotFoundHandler())
	defer oobSrv.Close()
	conf := &fakeConfirmer{srv: oobSrv}

	srv := newTarget(t, modeJKUFetch, nil)
	defer srv.Close()
	fs := TestHeaderInjection(context.Background(), realToken(t), srv.URL+"/me", conf, nil)
	var got []string
	for _, f := range fs {
		if strings.Contains(f.Title, "URL fetched by server") {
			if f.Exploited {
				t.Fatalf("OOB fetch must never be Exploited: %s", f.Title)
			}
			got = append(got, f.Title)
		}
	}
	if len(got) != 2 {
		t.Fatalf("want jku+x5u OOB findings, got %v (all %v)", got, titles(fs))
	}

	// Secure server never fetches -> no OOB finding.
	sec := newTarget(t, modeSecure, nil)
	defer sec.Close()
	for _, f := range TestHeaderInjection(context.Background(), realToken(t), sec.URL+"/me", conf, nil) {
		if strings.Contains(f.Title, "URL fetched") {
			t.Fatalf("secure server produced OOB finding: %s", f.Title)
		}
	}
}

// Sanity: the jwk the forger embeds round-trips to the same public key.
func TestPublicJWKRoundTrip(t *testing.T) {
	k, _ := rsa.GenerateKey(crand.Reader, 2048)
	if k == nil {
		t.Skip("keygen unavailable")
	}
	j := publicJWK(&k.PublicKey, "x")
	b, _ := json.Marshal(j)
	var back jwksKey
	_ = json.Unmarshal(b, &back)
	pub, ok := rsaPubFromJWK(back)
	if !ok || pub.N.Cmp(k.N) != 0 || pub.E != k.E {
		t.Fatal("jwk round trip mismatch")
	}
}
