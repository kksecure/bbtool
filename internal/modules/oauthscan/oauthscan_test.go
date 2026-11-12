package oauthscan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestDetectAuthorizeURLs(t *testing.T) {
	content := `<a href="https://idp.example.com/authorize?response_type=code&client_id=abc&redirect_uri=https://app.example.com/cb&state=xyz">Login</a>
	<a href="https://cdn.example.com/logo.png">logo</a>`
	urls := DetectAuthorizeURLs(content)
	if len(urls) != 1 || !strings.Contains(urls[0], "idp.example.com/authorize") {
		t.Fatalf("expected 1 authorize URL, got %v", urls)
	}
}

func TestAnalyzeAuthorizeURL_ImplicitFlowAndMissingState(t *testing.T) {
	findings := AnalyzeAuthorizeURL("https://idp.example.com/authorize?response_type=token&client_id=abc&redirect_uri=https://app.example.com/cb", "GET /page HTTP/1.1\r\nHost: app.example.com\r\n\r\n")
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings (implicit flow + missing state), got %d: %+v", len(findings), findings)
	}
	if findings[0].RawRequest == "" {
		t.Error("expected the caller-supplied page raw request to be threaded onto the finding")
	}
}

func TestAnalyzeAuthorizeURL_CodeFlowWithState(t *testing.T) {
	findings := AnalyzeAuthorizeURL("https://idp.example.com/authorize?response_type=code&client_id=abc&redirect_uri=https://app.example.com/cb&state=xyz123", "raw-request-placeholder")
	if len(findings) != 0 {
		t.Fatalf("expected no findings for a properly-formed request, got %+v", findings)
	}
}

func TestCheckRedirectURIValidation_VulnerableEchoesTamperedValue(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectURI := r.URL.Query().Get("redirect_uri")
		w.Header().Set("Location", redirectURI+"?code=fakecode123")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	authURL := srv.URL + "/authorize?response_type=code&client_id=abc&redirect_uri=" + srv.URL + "/callback&state=xyz"
	findings := CheckRedirectURIValidation(context.Background(), srv.Client(), authURL)
	if len(findings) != 1 || findings[0].Severity != SeverityMedium {
		t.Fatalf("expected a medium redirect_uri finding, got %+v", findings)
	}
	if !findings[0].Exploited {
		t.Error("expected a confirmed tampered redirect_uri echo to be marked Exploited")
	}
	if !strings.Contains(findings[0].Title, "does not validate redirect_uri") {
		t.Errorf("unexpected title: %q", findings[0].Title)
	}
	if !strings.Contains(findings[0].RawRequest, "GET /authorize") {
		t.Errorf("expected a captured raw request for the tampering probe, got %q", findings[0].RawRequest)
	}
}

// TestCheckRedirectURIValidation_SameOriginDifferentPathAccepted
// covers the generalized precondition from a real disclosed Reddit/
// Apple Sign-In account-hijack chain: an authorization endpoint that
// correctly rejects a completely different ORIGIN, but still accepts
// a DIFFERENT PATH on the exact same host -- a narrower, still-real
// gap the original cross-origin-only check couldn't see at all.
func TestCheckRedirectURIValidation_SameOriginDifferentPathAccepted(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectURI := r.URL.Query().Get("redirect_uri")
		u, err := url.Parse(redirectURI)
		if err != nil || u.Host != strings.TrimPrefix(srv.URL, "http://") {
			http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
			return
		}
		// Only checks the HOST, not the exact path -- the real-world bug
		// this test locks in.
		w.Header().Set("Location", redirectURI+"?code=fakecode123")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	authURL := srv.URL + "/authorize?response_type=code&client_id=abc&redirect_uri=" + srv.URL + "/callback&state=xyz"
	findings := CheckRedirectURIValidation(context.Background(), srv.Client(), authURL)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	f := findings[0]
	if !strings.Contains(f.Title, "checks only the origin, not the exact path") {
		t.Fatalf("expected the same-origin-different-path finding, got title %q", f.Title)
	}
	if f.Exploited {
		t.Error("expected Exploited=false for the narrower same-origin-different-path gap, unlike the full cross-origin bypass")
	}
	if f.Severity != SeverityMedium {
		t.Errorf("expected Medium severity, got %q", f.Severity)
	}
}

func TestCheckRedirectURIValidation_ProperlyValidated(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectURI := r.URL.Query().Get("redirect_uri")
		if redirectURI != srv.URL+"/callback" {
			http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
			return
		}
		w.Header().Set("Location", redirectURI+"?code=fakecode123")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	authURL := srv.URL + "/authorize?response_type=code&client_id=abc&redirect_uri=" + srv.URL + "/callback&state=xyz"
	findings := CheckRedirectURIValidation(context.Background(), srv.Client(), authURL)
	if len(findings) != 1 || findings[0].Severity != SeverityInfo {
		t.Fatalf("expected an info finding (no gap found), got %+v", findings)
	}
}

func TestCheckOIDCConfiguration_PlainPKCEFlagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"issuer":"` + "http://" + r.Host + `","code_challenge_methods_supported":["plain","S256"]}`))
	}))
	defer srv.Close()

	authURL := srv.URL + "/connect/authorize?response_type=code&client_id=abc&redirect_uri=" + srv.URL + "/cb"
	fs := CheckOIDCConfiguration(context.Background(), srv.Client(), authURL)
	if len(fs) != 1 || !strings.Contains(fs[0].Title, "plain") {
		t.Fatalf("expected a PKCE-plain finding, got %+v", fs)
	}
	if fs[0].Severity != SeverityLow {
		t.Errorf("expected LOW severity, got %q", fs[0].Severity)
	}
}

func TestCheckOIDCConfiguration_S256OnlyNotFlagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"code_challenge_methods_supported":["S256"]}`))
	}))
	defer srv.Close()
	authURL := srv.URL + "/connect/authorize?response_type=code&client_id=abc"
	if fs := CheckOIDCConfiguration(context.Background(), srv.Client(), authURL); len(fs) != 0 {
		t.Errorf("S256-only must not be flagged, got %+v", fs)
	}
}

func TestCheckOIDCConfiguration_NoDiscoveryNoFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()
	authURL := srv.URL + "/connect/authorize?response_type=code&client_id=abc"
	if fs := CheckOIDCConfiguration(context.Background(), srv.Client(), authURL); len(fs) != 0 {
		t.Errorf("a 404 discovery must yield no finding, got %+v", fs)
	}
}
