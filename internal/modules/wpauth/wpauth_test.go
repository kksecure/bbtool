package wpauth

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestRegistrationClosedRe(t *testing.T) {
	if !registrationClosedRe.MatchString("<p>User registration is currently not allowed.</p>") {
		t.Error("expected to match WordPress core's own fixed registration-closed wording")
	}
	if registrationClosedRe.MatchString("<form><input name=\"user_login\"></form>") {
		t.Error("expected no match against a real registration form")
	}
}

func TestRegistrationFormPresentRe(t *testing.T) {
	if !registrationFormPresentRe.MatchString(`<input type="text" name='user_login' id="user_login" />`) {
		t.Error("expected to match a real user_login field")
	}
	if registrationFormPresentRe.MatchString("<html>some other page entirely</html>") {
		t.Error("expected no match against an unrelated page")
	}
}

func TestResetKeyLinkRe_ExtractsKeyAndLogin(t *testing.T) {
	body := `Click here to reset: https://example.com/wp-login.php?action=rp&amp;key=AbC123XyZ&amp;login=bbtool1234`
	m := resetKeyLinkRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("expected a match")
	}
	if m[1] != "AbC123XyZ" || m[2] != "bbtool1234" {
		t.Errorf("expected key=AbC123XyZ login=bbtool1234, got key=%s login=%s", m[1], m[2])
	}
}

func TestResetKeyLinkRe_PlainAmpersand(t *testing.T) {
	body := `https://example.com/wp-login.php?action=rp&key=zZz999&login=someuser`
	m := resetKeyLinkRe.FindStringSubmatch(body)
	if m == nil || m[1] != "zZz999" || m[2] != "someuser" {
		t.Fatalf("expected key=zZz999 login=someuser, got %+v", m)
	}
}

func TestPostEditorMarkerRe(t *testing.T) {
	cases := []struct {
		body string
		want bool
	}{
		{`<input type="text" name="post_title" id="title" value="" />`, true},
		{`<div id="post-title-0" contenteditable="true"></div>`, true},
		{`<div class="block-editor__container"></div>`, true},
		{`<p>Sorry, you are not allowed to edit posts.</p>`, false},
		{`<html>a totally unrelated dashboard page</html>`, false},
	}
	for _, c := range cases {
		if got := postEditorMarkerRe.MatchString(c.body); got != c.want {
			t.Errorf("postEditorMarkerRe.MatchString(%q) = %v, want %v", c.body, got, c.want)
		}
	}
}

func TestHasWordPressAuthCookie(t *testing.T) {
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	u, _ := url.Parse("http://example.com")

	if hasWordPressAuthCookie(client, "http://example.com") {
		t.Fatal("expected false before any cookie is set")
	}

	jar.SetCookies(u, []*http.Cookie{{Name: "wordpress_logged_in_abc123def", Value: "sessiontoken"}})
	if !hasWordPressAuthCookie(client, "http://example.com") {
		t.Fatal("expected true once a wordpress_logged_in_* cookie is present")
	}
}

func TestWPAuthPassword_MeetsComplexity(t *testing.T) {
	p := wpAuthPassword()
	if len(p) < 12 {
		t.Errorf("expected a reasonably long password, got %q (%d chars)", p, len(p))
	}
}

func TestProbeCanEditPosts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wp-admin/post-new.php" {
			w.Write([]byte(`<html><body><input type="text" name="post_title" id="title" /></body></html>`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	if !probeCanEditPosts(context.Background(), client, srv.URL) {
		t.Fatal("expected true against a real post-editor response")
	}
}

func TestProbeCanEditPosts_SubscriberDenied(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>Sorry, you are not allowed to create posts as this user.</body></html>`))
	}))
	defer srv.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	if probeCanEditPosts(context.Background(), client, srv.URL) {
		t.Fatal("expected false against a genuine permission-denied response")
	}
}

// newFakeWordPressRegistration reproduces WordPress core's own
// registration flow far enough to exercise EnsureContributorSession's
// own logic honestly: registration form, registration-accepted
// response. It deliberately does NOT (and cannot, in a unit test) wire
// up a real Mailinator delivery -- the same real-external-dependency
// limit autoregister's own TestAttempt_SubmitsAndReportsCredentialsInFinding
// already accepts, via a short-lived context so PollForVerificationLink's
// own poll loop bails out quickly instead of waiting its real 45s.
func newFakeWordPressRegistration(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wp-login.php" && r.URL.Query().Get("action") == "register" {
			if r.Method == http.MethodPost {
				w.Write([]byte(`<p>Registration complete. Please check your email.</p>`))
				return
			}
			w.Write([]byte(`<form><input name="user_login"><input name="user_email"></form>`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
}

func TestEnsureContributorSession_NoEmailArrivesWithinTimeout(t *testing.T) {
	srv := newFakeWordPressRegistration(t)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	_, ok := EnsureContributorSession(ctx, srv.URL, nil)
	if ok {
		t.Fatal("expected ok=false -- no real Mailinator email can arrive in a unit test's short timeout")
	}
}

func TestEnsureContributorSession_RegistrationClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<p>User registration is currently not allowed.</p>`))
	}))
	defer srv.Close()

	_, ok := EnsureContributorSession(context.Background(), srv.URL, nil)
	if ok {
		t.Fatal("expected ok=false when registration is closed")
	}
}
