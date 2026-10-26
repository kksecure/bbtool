package hostheader

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newFakeTarget builds a real server whose homepage's password-reset
// link is built from whatever Host it thinks it's being accessed as
// (r.Host, or X-Forwarded-Host if trusted) -- vulnerable mirrors a real
// app that trusts these headers for URL construction; a properly
// configured one ignores them and always uses its own real domain.
func newFakeTarget(t *testing.T, vulnerable bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		host := "real-app.example.com"
		if vulnerable {
			if xfh := r.Header.Get("X-Forwarded-Host"); xfh != "" {
				host = xfh
			} else {
				host = r.Host
			}
		}
		fmt.Fprintf(w, "<html><body>Reset your password: https://%s/reset?token=abc</body></html>", host)
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		host := "real-app.example.com"
		if vulnerable {
			host = r.Host
		}
		http.Redirect(w, r, "https://"+host+"/dashboard", http.StatusFound)
	})
	return httptest.NewServer(mux)
}

func TestTest_FindsHostHeaderInjectionInBody(t *testing.T) {
	srv := newFakeTarget(t, true)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/", nil)
	if len(findings) == 0 {
		t.Fatal("expected at least 1 finding")
	}
	for _, f := range findings {
		// Exploited is deliberately false for a body-reflection finding:
		// the real-world CONSEQUENCE (does this URL reach an email,
		// does a cache key on path alone) still needs manual
		// verification -- see the package doc comment.
		if f.Exploited {
			t.Errorf("expected Exploited=false, got %+v", f)
		}
		if f.RawRequest == "" {
			t.Errorf("expected a captured raw request, got none: %+v", f)
		}
		if !strings.Contains(f.RawRequest, "GET / HTTP/1.1") {
			t.Errorf("expected the raw request to contain a real request line, got: %q", f.RawRequest)
		}
		if !strings.Contains(f.Evidence, "curl ") {
			t.Errorf("expected evidence to include an independently-runnable curl repro, got %q", f.Evidence)
		}
		if !strings.Contains(f.Evidence, "reset?token=abc") {
			t.Errorf("expected evidence to show the actual exploitable URL, got %q", f.Evidence)
		}
	}
}

func TestTest_NoFindingAgainstProperlyConfiguredServer(t *testing.T) {
	srv := newFakeTarget(t, false)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/", nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a server that ignores Host/X-Forwarded-Host, got %+v", findings)
	}
}

// TestTest_FindsHostHeaderInjectionInRedirectLocation proves a redirect
// whose Location's own parsed host exactly equals the injected marker
// is reported as a CONFIRMED exploit (Exploited:true) -- unlike a
// body-reflection finding, there is no further real-world consequence
// to verify here: the server already, unambiguously, redirects a real
// visitor straight to an attacker-controlled host.
func TestTest_FindsHostHeaderInjectionInRedirectLocation(t *testing.T) {
	srv := newFakeTarget(t, true)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/redirect", nil)
	var match *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "confirmed open redirect") {
			match = &findings[i]
		}
	}
	if match == nil {
		t.Fatalf("expected a confirmed-open-redirect finding, got %+v", findings)
	}
	if !match.Exploited {
		t.Errorf("expected a redirect to an exact attacker-controlled host to be Exploited=true, got %+v", match)
	}
}

// TestTest_IgnoresErrorPageEchoingBadHost locks in the real false-
// positive class found live (2026-10-01, a real target): a server that
// rejects an unrecognized Host with its own "Invalid Host header"
// error page, which NAMES the bad value in its own error text (not
// using it to build any URL), must never be reported -- see the
// package doc comment for why this is the actual root cause behind
// "ye false positive lagta hai, client believe nahi karta".
func TestTest_IgnoresErrorPageEchoingBadHost(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "" && !strings.Contains(r.Host, "127.0.0.1") && !strings.Contains(r.Host, "localhost") {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, "400 Bad Request: unrecognized Host header %q", r.Host)
			return
		}
		if xfh := r.Header.Get("X-Forwarded-Host"); xfh != "" {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, "400 Bad Request: unrecognized Host header %q", xfh)
			return
		}
		fmt.Fprint(w, "<html><body>Welcome</body></html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a server that only ECHOES the bad Host in an error page (never builds a URL from it), got %+v", findings)
	}
}

// TestTest_FindsReflectedCORSOrigin proves an attacker-chosen Host
// reflected straight into Access-Control-Allow-Origin is reported as
// its own confirmed, independently serious finding -- CRITICAL and
// Exploited:true when paired with Allow-Credentials: true (a direct
// cross-origin credential-theft primitive), Medium/Exploited:false
// without it (still a real misconfiguration, but not yet a confirmed
// credential-theft path on its own).
func TestTest_FindsReflectedCORSOrigin(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("X-Forwarded-Host")
		if origin == "" {
			origin = r.Host
		}
		w.Header().Set("Access-Control-Allow-Origin", "https://"+origin)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		fmt.Fprint(w, "<html><body>ok</body></html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/", nil)
	var match *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "Access-Control-Allow-Origin") {
			match = &findings[i]
		}
	}
	if match == nil {
		t.Fatalf("expected a reflected-CORS-origin finding, got %+v", findings)
	}
	if !match.Exploited || match.Severity != SeverityCritical {
		t.Errorf("expected Exploited=true/Critical when paired with Allow-Credentials:true, got %+v", match)
	}
}
