package authharden

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckSessionFixation_UnchangedSessionCookieFlagged(t *testing.T) {
	pre := []*http.Cookie{{Name: "PHPSESSID", Value: "abc123"}}
	post := []*http.Cookie{{Name: "PHPSESSID", Value: "abc123"}} // same value after login
	findings := CheckSessionFixation(pre, post, "https://example.com/login")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want medium", findings[0].Severity)
	}
	// Exploited deliberately false here: CheckSessionFixation is a
	// naming/unchanged-value heuristic only -- the caller (scan.go)
	// upgrades this to Exploited:true only after VerifyFixationExploitable
	// actually replays this exact cookie value alone against a real
	// authenticated endpoint and confirms it grants access on its own.
	if findings[0].Exploited {
		t.Error("expected CheckSessionFixation's own heuristic-only result to be Exploited=false")
	}
}

func TestCheckSessionFixation_RotatedSessionCookieNotFlagged(t *testing.T) {
	pre := []*http.Cookie{{Name: "PHPSESSID", Value: "abc123"}}
	post := []*http.Cookie{{Name: "PHPSESSID", Value: "xyz789"}} // rotated on login -- correct behavior
	findings := CheckSessionFixation(pre, post, "https://example.com/login")
	if len(findings) != 0 {
		t.Errorf("expected no findings when the session cookie rotates on login, got: %+v", findings)
	}
}

// TestVerifyFixationExploitable_ConfirmsCookieGrantsAccess locks in
// the real fix for the session-fixation false-positive gap: a
// naming-shaped cookie unchanged across login is only reported
// Exploited:true once this replay actually proves the cookie alone
// grants access, against a real server.
func TestVerifyFixationExploitable_ConfirmsCookieGrantsAccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("session"); err == nil && c.Value == "real-token" {
			fmt.Fprint(w, "welcome back -- here is your full authenticated dashboard content")
			return
		}
		fmt.Fprint(w, "please log in")
	}))
	defer srv.Close()

	verified, evidence := VerifyFixationExploitable(context.Background(), srv.URL, "session", "real-token")
	if !verified {
		t.Fatalf("expected the cookie to verify as exploitable, evidence=%q", evidence)
	}
	if evidence == "" {
		t.Error("expected non-empty evidence describing the anonymous-vs-cookie comparison")
	}
}

// TestVerifyFixationExploitable_RejectsInertCookie: a cookie that
// matches the naming heuristic but isn't actually load-bearing (the
// server ignores it entirely) must NOT verify as exploitable.
func TestVerifyFixationExploitable_RejectsInertCookie(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "same content regardless of any cookie")
	}))
	defer srv.Close()

	verified, _ := VerifyFixationExploitable(context.Background(), srv.URL, "xsrf-token", "some-value")
	if verified {
		t.Error("expected an inert cookie (no observable difference from anonymous) to NOT verify as exploitable")
	}
}

// TestVerifyFixationExploitable_WAFBlockingAnonNotMistakenForCookieEffect
// reproduces the exact live confound class found in the 2026-10-19
// codebase audit: a WAF/bot-management rule in front of the real app
// scores a request carrying NO cookies at all (a common, generic
// heuristic) as more bot-like than one carrying ANY cookie, and
// challenges it -- while the cookie itself is genuinely INERT (the real
// app behind the WAF never treats it as authenticated at all). Before
// this fix, the asymmetric status check (only cookieStatus was ever
// range-validated) would misread the WAF's own behavior as "this cookie
// alone grants access."
func TestVerifyFixationExploitable_WAFBlockingAnonNotMistakenForCookieEffect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie("session"); err != nil {
			// A WAF in front of the real app challenges the cookie-less
			// request -- nothing to do with this app's own auth logic.
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "Sorry, you have been blocked. Access denied by security policy.")
			return
		}
		// The real app, reached in both cases -- the cookie is genuinely
		// inert, never treated as a real credential.
		fmt.Fprint(w, "please log in")
	}))
	defer srv.Close()

	verified, evidence := VerifyFixationExploitable(context.Background(), srv.URL, "session", "attacker-known-value")
	if verified {
		t.Errorf("a WAF challenge on the anonymous side must never be mistaken for the cookie granting access, evidence=%q", evidence)
	}
}

// TestVerifyFixationExploitable_RequiresReproductionNotJustOneLuckyPair
// locks in the reproduce-twice fix (mirroring jwtscan.go's
// replayAndReproduce): a cookie that happens to look materially
// different from anonymous on the FIRST request pair only, purely from
// ordinary per-request variance (a changing ad slot, a CSRF nonce),
// must NOT verify as exploitable when a second, independent pair shows
// no real difference -- the cookie was never actually load-bearing.
func TestVerifyFixationExploitable_RequiresReproductionNotJustOneLuckyPair(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		// Call 1 (anon #1): short baseline. Call 2 (cookie #1): padded
		// long enough to look "materially different" -- but the cookie
		// itself grants nothing; every later response ignores it and
		// matches the short baseline again, so the SECOND independent
		// pair correctly shows no difference.
		if calls == 2 {
			fmt.Fprint(w, strings.Repeat("x", 200))
			return
		}
		fmt.Fprint(w, "same short content")
	}))
	defer srv.Close()

	verified, _ := VerifyFixationExploitable(context.Background(), srv.URL, "session", "looks-real-but-inert")
	if verified {
		t.Error("expected a difference that doesn't reproduce on a second independent request pair to NOT verify as exploitable")
	}
}

func TestCheckSessionFixation_NewCookieNotFlagged(t *testing.T) {
	pre := []*http.Cookie{{Name: "locale", Value: "en-US"}}
	post := []*http.Cookie{{Name: "locale", Value: "en-US"}, {Name: "session_token", Value: "newvalue"}}
	findings := CheckSessionFixation(pre, post, "https://example.com/login")
	if len(findings) != 0 {
		t.Errorf("expected no findings: locale isn't session-shaped, and session_token is new post-login, got: %+v", findings)
	}
}

func TestCheckSessionFixation_UnrelatedCookieNameIgnored(t *testing.T) {
	pre := []*http.Cookie{{Name: "ab_test_variant", Value: "B"}}
	post := []*http.Cookie{{Name: "ab_test_variant", Value: "B"}} // legitimately unchanged, not session-related
	findings := CheckSessionFixation(pre, post, "https://example.com/login")
	if len(findings) != 0 {
		t.Errorf("expected no findings for a non-session-shaped cookie name, got: %+v", findings)
	}
}

// TestCheckSessionFixation_RecognizesRealFrameworkCookieNames locks in
// the 2026-09-28 fix: several major real-world frameworks name their
// own session cookie in a way none of the original needles ("sess",
// "sid", "token", "auth", ...) matched at all -- a real fixation bug on
// any of these was silently never even candidate-tested.
func TestCheckSessionFixation_RecognizesRealFrameworkCookieNames(t *testing.T) {
	for _, name := range []string{"wordpress_logged_in_abc123", "laravel_session", "ASP.NET_SessionId", "ci_session"} {
		pre := []*http.Cookie{{Name: name, Value: "fixed-value"}}
		post := []*http.Cookie{{Name: name, Value: "fixed-value"}}
		findings := CheckSessionFixation(pre, post, "https://example.com/login")
		if len(findings) != 1 {
			t.Errorf("cookie %q: expected 1 fixation candidate finding, got %d: %+v", name, len(findings), findings)
		}
	}
}

func TestBruteForceFinding_LockoutObservedIsInfo(t *testing.T) {
	f := BruteForceFinding(5, true, "https://example.com/login")
	if f.Severity != SeverityInfo {
		t.Errorf("severity = %q, want info when a lockout was observed (it's a positive control)", f.Severity)
	}
	if !strings.Contains(f.Title, "lockout") {
		t.Errorf("title = %q", f.Title)
	}
}

func TestBruteForceFinding_NoLockoutIsMedium(t *testing.T) {
	f := BruteForceFinding(5, false, "https://example.com/login")
	if f.Severity != SeverityMedium {
		t.Errorf("severity = %q, want medium when no lockout was observed", f.Severity)
	}
	if !strings.Contains(strings.ToLower(f.Title), "no account lockout") {
		t.Errorf("title = %q", f.Title)
	}
}
