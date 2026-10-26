package authcrawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// TestSampleSessionCookies_CollectsADistinctCookieJarPerRealLogin
// proves the core mechanism: a server that issues a sequential integer
// session cookie on every successful login (the classic predictable-
// session-ID shape tokenpredict.AnalyzeTokenPredictability's own
// detectSequential signal exists to catch) produces that many
// DIFFERENT, genuinely incrementing cookie values across repeated real
// logins -- not the SAME value repeated (which would mean this is
// silently reusing one already-authenticated session instead of really
// logging in fresh each time).
func TestSampleSessionCookies_CollectsADistinctCookieJarPerRealLogin(t *testing.T) {
	const correctPassword = "correct-horse-battery-staple"
	var mu sync.Mutex
	nextSessionID := 1000

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// No existing session cookie required to see the login form --
		// SampleSessionCookies clears cookies between attempts, so this
		// must always be reachable fresh.
		loginPageTmpl.Execute(w, map[string]string{})
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.FormValue("password") != correctPassword {
			loginPageTmpl.Execute(w, map[string]string{})
			return
		}
		mu.Lock()
		id := nextSessionID
		nextSessionID++
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: fmt.Sprintf("%d", id), Path: "/"})
		w.Write([]byte("<html><body>Welcome back!</body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	samples := testBrowser.SampleSessionCookies(context.Background(), srv.URL, "alice@example.com", correctPassword, 3)
	if len(samples) != 3 {
		t.Fatalf("expected 3 successful login samples, got %d: %+v", len(samples), samples)
	}

	var values []string
	for _, s := range samples {
		var found string
		for _, c := range s.Cookies {
			if c.Name == "sessionid" {
				found = c.Value
			}
		}
		if found == "" {
			t.Fatalf("expected every sample to carry a sessionid cookie, got %+v", s.Cookies)
		}
		values = append(values, found)
	}
	if values[0] == values[1] || values[1] == values[2] {
		t.Errorf("expected a DIFFERENT session cookie value per real login (proving cookies were actually cleared between attempts), got %v", values)
	}
}

// TestSampleSessionCookies_NoLoginPageReturnsNil covers the honest-
// absence case: no login page at all means nothing to sample.
func TestSampleSessionCookies_NoLoginPageReturnsNil(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>no login form anywhere on this site</body></html>"))
	}))
	defer srv.Close()

	samples := testBrowser.SampleSessionCookies(context.Background(), srv.URL, "alice@example.com", "whatever", 3)
	if samples != nil {
		t.Errorf("expected nil when no login page is found, got %+v", samples)
	}
}
