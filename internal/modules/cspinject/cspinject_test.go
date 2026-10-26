package cspinject

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"bbtool/internal/htmlform"
	"bbtool/internal/modules/apischema"
	"context"
)

func testProfileEndpoint() apischema.Endpoint {
	return apischema.Endpoint{Path: "/api/Users/1", Method: "PUT", BodyFields: []string{"username", "profileImage"}}
}

// newFakeProfileAPI mirrors OWASP Juice Shop's own real mechanism
// (routes/userProfile.ts): a PUT endpoint stores a user's profileImage
// with NO validation, and a separate profile page builds its own
// Content-Security-Policy header via naive, unvalidated string
// concatenation of that stored value.
func newFakeProfileAPI(t *testing.T, cspBuilder func(profileImage string) string) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	profileImage := "/assets/public/images/uploads/default.svg"
	mux := http.NewServeMux()
	mux.HandleFunc("/api/Users/1", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if v, ok := body["profileImage"].(string); ok {
			profileImage = v
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Security-Policy", cspBuilder(profileImage))
		fmt.Fprint(w, "<html><body>profile page</body></html>")
	})
	return httptest.NewServer(mux)
}

// TestTestAPIEndpoint_ConfirmsCSPInjection is the positive case: the CSP
// header is built by naive concatenation (Juice Shop's own real shape),
// so the injected "; script-src 'unsafe-inline' <marker>" directive
// survives verbatim.
func TestTestAPIEndpoint_ConfirmsCSPInjection(t *testing.T) {
	srv := newFakeProfileAPI(t, func(profileImage string) string {
		return "img-src 'self' " + profileImage + "; script-src 'self' 'unsafe-eval'"
	})
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testProfileEndpoint(), []string{srv.URL + "/profile"}, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Error("expected Exploited=true -- the injected header text is itself structural proof")
	}
	if f.Severity != SeverityHigh {
		t.Errorf("expected severity %q, got %q", SeverityHigh, f.Severity)
	}
	if !strings.Contains(f.Evidence, "script-src 'unsafe-inline'") {
		t.Errorf("expected evidence to contain the injected directive, got %q", f.Evidence)
	}
	if f.URL != srv.URL+"/profile" {
		t.Errorf("expected finding URL %s, got %q", srv.URL+"/profile", f.URL)
	}
}

// TestTestAPIEndpoint_DowngradesSeverityForReportOnlyHeader is the
// fix for a real overclaim bug a project self-audit found: a match on
// Content-Security-Policy-Report-Only (never enforced by any browser,
// by spec) must NOT be graded the same SeverityHigh/Exploited:true as
// a match on the real, enforced Content-Security-Policy header.
func TestTestAPIEndpoint_DowngradesSeverityForReportOnlyHeader(t *testing.T) {
	var mu sync.Mutex
	profileImage := "/assets/public/images/uploads/default.svg"
	mux := http.NewServeMux()
	mux.HandleFunc("/api/Users/1", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if v, ok := body["profileImage"].(string); ok {
			profileImage = v
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Security-Policy-Report-Only", "img-src 'self' "+profileImage+"; script-src 'self' 'unsafe-eval'")
		fmt.Fprint(w, "<html><body>profile page</body></html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testProfileEndpoint(), []string{srv.URL + "/profile"}, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Exploited {
		t.Error("expected Exploited=false -- Report-Only is never enforced by any browser, nothing real was bypassed")
	}
	if f.Severity != SeverityMedium {
		t.Errorf("expected severity %q, got %q", SeverityMedium, f.Severity)
	}
	if !strings.Contains(f.Description, "NOT enforced") {
		t.Errorf("expected description to explain this header is not enforced, got %q", f.Description)
	}
}

// TestTestAPIEndpoint_NoFindingWhenCSPValidatesHost is a negative
// control: the header-building code only accepts a value that looks
// like a plain path/hostname (stripping anything after the first
// semicolon, a realistic minimal validation) -- the injected directive
// must never survive, and no finding should be reported.
func TestTestAPIEndpoint_NoFindingWhenCSPValidatesHost(t *testing.T) {
	srv := newFakeProfileAPI(t, func(profileImage string) string {
		safe := profileImage
		if i := strings.IndexAny(safe, ";\n\r"); i != -1 {
			safe = safe[:i]
		}
		return "img-src 'self' " + safe + "; script-src 'self' 'unsafe-eval'"
	})
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testProfileEndpoint(), []string{srv.URL + "/profile"}, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a server that strips the injection separator, got %+v", findings)
	}
}

// TestTestAPIEndpoint_NoFalsePositiveWhenMarkerLegitimatelyAllowlisted is
// THE critical false-positive guard: the submitted marker DOES end up
// verbatim in the CSP header (legitimately allowlisted into img-src,
// exactly as the feature is designed to do) but the injection separator
// itself never survives -- this must NOT be flagged. A naive "does our
// marker text appear anywhere in a CSP header" check would wrongly fire
// here; this package's own confirmation specifically requires the
// injected DIRECTIVE shape, not mere presence of the marker.
func TestTestAPIEndpoint_NoFalsePositiveWhenMarkerLegitimatelyAllowlisted(t *testing.T) {
	srv := newFakeProfileAPI(t, func(profileImage string) string {
		// Simulates a backend that URL-encodes/rejects anything but a
		// plain host-shaped value -- here, simplest realistic shape: it
		// substring-matches only the part before any whitespace/semicolon,
		// but ALSO happens to echo back the marker's own (legitimate)
		// hostname-shaped prefix into img-src, same as real allowlisting.
		safe := profileImage
		if i := strings.IndexAny(safe, "; "); i != -1 {
			safe = safe[:i]
		}
		return "img-src 'self' " + safe + "; script-src 'self' 'unsafe-eval'"
	})
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testProfileEndpoint(), []string{srv.URL + "/profile"}, nil)
	if len(findings) != 0 {
		t.Fatalf("expected NO finding when only the marker's own benign prefix is allowlisted (not the injected directive), got %+v", findings)
	}
}

// TestTestAPIEndpoint_ServerRejectionProducesNoFinding confirms a 4xx
// response to the submission itself (nothing actually stored) never
// gets misreported as "checked and found nothing" -- it's correctly
// skipped instead.
func TestTestAPIEndpoint_ServerRejectionProducesNoFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testProfileEndpoint(), nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when the server rejects the submission outright, got %+v", findings)
	}
}

// TestTestAPIEndpoint_GETMethodEndpointSkipped confirms a GET endpoint
// (no JSON body to carry a payload in) is skipped outright, same as
// storedxss.TestAPIEndpoint's identical behavior.
func TestTestAPIEndpoint_GETMethodEndpointSkipped(t *testing.T) {
	ep := apischema.Endpoint{Path: "/api/Users/1", Method: "GET", BodyFields: []string{"profileImage"}}
	findings := TestAPIEndpoint(context.Background(), http.DefaultClient, "http://example.com", ep, nil, nil)
	if findings != nil {
		t.Fatalf("expected nil for a GET endpoint, got %+v", findings)
	}
}

// TestTest_HTMLForm_ConfirmsCSPInjection exercises the HTML-form path
// (Test, not TestAPIEndpoint) end to end against the same vulnerable
// CSP-building shape.
func TestTest_HTMLForm_ConfirmsCSPInjection(t *testing.T) {
	var mu sync.Mutex
	profileImage := "/default.svg"
	mux := http.NewServeMux()
	mux.HandleFunc("/profile/save", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		if v := r.FormValue("profileImage"); v != "" {
			profileImage = v
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Security-Policy", "img-src 'self' "+profileImage+"; script-src 'self' 'unsafe-eval'")
		fmt.Fprint(w, "<html><body>profile page</body></html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := htmlform.Form{
		Action: "/profile/save",
		Method: "POST",
		Inputs: []htmlform.Input{
			{Name: "username", Type: "text", Value: "alice"},
			{Name: "profileImage", Type: "text", Value: "/default.svg"},
		},
	}

	findings := Test(context.Background(), srv.Client(), srv.URL+"/profile/save", form, []string{srv.URL + "/profile"}, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true")
	}
}

// TestTest_HTMLForm_NoFindingWhenProperlyValidated is Test's own
// negative control.
func TestTest_HTMLForm_NoFindingWhenProperlyValidated(t *testing.T) {
	var mu sync.Mutex
	profileImage := "/default.svg"
	mux := http.NewServeMux()
	mux.HandleFunc("/profile/save", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		if v := r.FormValue("profileImage"); v != "" {
			profileImage = v
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		safe := profileImage
		if i := strings.IndexAny(safe, "; "); i != -1 {
			safe = safe[:i]
		}
		w.Header().Set("Content-Security-Policy", "img-src 'self' "+safe+"; script-src 'self' 'unsafe-eval'")
		fmt.Fprint(w, "<html><body>profile page</body></html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := htmlform.Form{
		Action: "/profile/save",
		Method: "POST",
		Inputs: []htmlform.Input{
			{Name: "username", Type: "text", Value: "alice"},
			{Name: "profileImage", Type: "text", Value: "/default.svg"},
		},
	}

	findings := Test(context.Background(), srv.Client(), srv.URL+"/profile/save", form, []string{srv.URL + "/profile"}, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a validating server, got %+v", findings)
	}
}
