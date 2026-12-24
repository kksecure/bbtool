package jwtscan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// escalationTarget models an app whose /admin is gated and whose session
// is an HS256 JWT. mode selects how /admin decides access, including two
// false-positive traps.
func escalationTarget(t *testing.T, secret, mode string) *httptest.Server {
	panel := strings.Repeat("ADMIN PANEL delete carlos ", 40)
	account := strings.Repeat("your account page ", 40)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := ""
		if c, err := r.Cookie("session"); err == nil {
			tok = c.Value
		}
		_, claims, sig, in, ok := Decode(tok)
		valid := ok && hsValid(in, sig, secret)
		sub, _ := claims["sub"].(string)

		if strings.HasPrefix(r.URL.Path, "/my-account") {
			if valid {
				w.Write([]byte(account))
				return
			}
			w.Header().Set("Location", "/login")
			w.WriteHeader(302)
			return
		}
		if r.URL.Path == "/admin" {
			switch mode {
			case "gated": // only a valid token naming administrator
				if valid && sub == "administrator" {
					w.Write([]byte(panel))
					return
				}
				w.WriteHeader(401)
				w.Write([]byte("Admin only"))
			case "public": // FP trap: everyone gets the panel
				w.Write([]byte(panel))
			case "anysigned": // FP trap: any valid token, identity ignored
				if valid {
					w.Write([]byte(panel))
					return
				}
				w.WriteHeader(401)
			}
			return
		}
		w.WriteHeader(404)
	}))
}

func TestEscalateIdentity(t *testing.T) {
	const secret = "weak-secret-xyz"
	mk := func() string {
		tok, _ := Resign(map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "wiener"}, secret)
		return tok
	}
	cases := []struct {
		mode    string
		confirm bool
	}{
		{"gated", true},
		{"public", false},    // panel is public -> no boundary crossed
		{"anysigned", false}, // identity ignored -> negative control kills it
	}
	for _, c := range cases {
		t.Run(c.mode, func(t *testing.T) {
			srv := escalationTarget(t, secret, c.mode)
			defer srv.Close()
			token := mk()
			res, f := EscalateIdentity(context.Background(), srv.URL, token,
				"cookie:session", HMACSigner(secret, nil), []string{"/admin"}, nil)
			if res.Confirmed != c.confirm {
				t.Fatalf("mode %s: Confirmed=%v want %v (finding=%q)", c.mode, res.Confirmed, c.confirm, f.Title)
			}
			if c.confirm {
				if res.AdminValue != "administrator" || res.IdentityClaim != "sub" {
					t.Fatalf("mode %s: wrong escalation %+v", c.mode, res)
				}
				if f.Title == "" || !f.Exploited {
					t.Fatalf("mode %s: expected exploited finding", c.mode)
				}
			} else if f.Title != "" {
				t.Fatalf("mode %s: expected no finding, got %q", c.mode, f.Title)
			}
		})
	}
}

// A signer the server does NOT accept must never yield an escalation.
func TestEscalateIdentity_WrongKeyNoConfirm(t *testing.T) {
	const secret = "real-secret"
	srv := escalationTarget(t, secret, "gated")
	defer srv.Close()
	token, _ := Resign(map[string]any{"alg": "HS256"}, map[string]any{"sub": "wiener"}, secret)
	res, _ := EscalateIdentity(context.Background(), srv.URL, token,
		"cookie:session", HMACSigner("wrong-secret", nil), []string{"/admin"}, nil)
	if res.Confirmed {
		t.Fatal("escalation confirmed with a non-accepted signer")
	}
}
