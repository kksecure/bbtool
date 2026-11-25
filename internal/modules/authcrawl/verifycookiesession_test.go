package authcrawl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestVerifyCookieSession exercises the cookie-session verifier against
// three shapes that matter: a working dashboard (authed), an app that
// bounces to a real login form (dead), and -- the false-positive guard --
// a working dashboard that does the ordinary root->/home redirect AND
// carries a stray password field (a change-password widget), which must
// still read as authed, not dead.
func TestVerifyCookieSession(t *testing.T) {
	if testBrowser == nil {
		t.Skip("no browser available")
	}
	// Shrink the observation window hard: the local httptest servers render
	// instantly and never do a late bounce, so a short window still judges
	// the correct final state while keeping this test's contribution to the
	// (already long) browser suite's total runtime minimal.
	origWin, origPoll := sessionVerifyWindow, sessionVerifyPollInterval
	sessionVerifyWindow, sessionVerifyPollInterval = 300*time.Millisecond, 100*time.Millisecond
	defer func() { sessionVerifyWindow, sessionVerifyPollInterval = origWin, origPoll }()

	dashboard := `<!doctype html><html><body><h1>Dashboard</h1><a href="/clients">Clients</a></body></html>`
	// A real login page: username + password in the SAME form.
	loginForm := `<!doctype html><html><body><form><input name="email" type="text"><input name="password" type="password"><button>Log in</button></form></body></html>`
	// A dashboard that ALSO has a password field (change-password widget),
	// but no username field in that form -- must NOT be read as dead.
	dashboardWithPwWidget := `<!doctype html><html><body><h1>Dashboard</h1>
		<section id="change-pw"><form><input type="password" name="newpw"><button>Change</button></form></section>
		</body></html>`

	cases := []struct {
		name       string
		handler    http.HandlerFunc
		wantAuthed bool
	}{
		{
			name: "working dashboard (root redirects to /home)",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" {
					http.Redirect(w, r, "/home", http.StatusFound)
					return
				}
				w.Write([]byte(dashboard))
			},
			wantAuthed: true,
		},
		{
			name: "dead session bounces to login form",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" {
					http.Redirect(w, r, "/auth/login", http.StatusFound)
					return
				}
				w.Write([]byte(loginForm))
			},
			wantAuthed: false,
		},
		{
			name: "FP guard: root redirect + stray password widget is still authed",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" {
					http.Redirect(w, r, "/home", http.StatusFound)
					return
				}
				w.Write([]byte(dashboardWithPwWidget))
			},
			wantAuthed: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			authed, landed := testBrowser.VerifyCookieSession(context.Background(), srv.URL+"/", nil)
			if authed != tc.wantAuthed {
				t.Errorf("VerifyCookieSession authed=%v, want %v (landed=%s)", authed, tc.wantAuthed, landed)
			}
			if !tc.wantAuthed && !strings.Contains(landed, "login") {
				t.Errorf("expected a dead session to have landed on a login URL, got %s", landed)
			}
		})
	}
}
