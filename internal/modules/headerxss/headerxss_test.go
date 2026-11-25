package headerxss

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeHeaderStoreServer simulates an app that stores whatever value
// arrives on watchHeader (last-write-wins, single global slot -- good
// enough for these tests, which only ever care about ONE attempt's own
// value at a time) and serves it back, unescaped or escaped per mode,
// from a handful of endpoints mirroring the real shapes this package
// must distinguish: a plain HTML page, a JSON API response, and a page
// whose OWN client-side JS fetches and inserts the value via innerHTML
// (the raw HTML response never contains it at all -- OWASP Juice
// Shop's own real /last-login-ip mechanism).
type fakeHeaderStoreServer struct {
	mu          sync.Mutex
	stored      string
	watchHeader string
	seenHeaders map[string]bool
}

func newFakeHeaderStoreServer(t *testing.T, watchHeader string) (*httptest.Server, *fakeHeaderStoreServer) {
	t.Helper()
	f := &fakeHeaderStoreServer{watchHeader: watchHeader, seenHeaders: map[string]bool{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, h := range candidateHeaders {
			if r.Header.Get(h) != "" {
				f.mu.Lock()
				f.seenHeaders[h] = true
				f.mu.Unlock()
			}
		}
		switch r.URL.Path {
		case "/inject":
			if v := r.Header.Get(watchHeader); v != "" {
				f.mu.Lock()
				f.stored = v
				f.mu.Unlock()
			}
			w.WriteHeader(http.StatusOK)
		case "/check-html":
			f.mu.Lock()
			s := f.stored
			f.mu.Unlock()
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, "<html><body><div id=\"x\">%s</div></body></html>", s)
		case "/check-html-escaped":
			f.mu.Lock()
			s := f.stored
			f.mu.Unlock()
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, "<html><body><div id=\"x\">%s</div></body></html>", html.EscapeString(s))
		case "/check-json":
			f.mu.Lock()
			s := f.stored
			f.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"lastLoginIp":%q}`, s)
		case "/stored-value":
			f.mu.Lock()
			s := f.stored
			f.mu.Unlock()
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, s)
		case "/check-dom":
			// Mirrors OWASP Juice Shop's own real mechanism: the initial
			// HTML response never contains the stored value at all --
			// client-side JS fetches it separately and inserts it via
			// innerHTML.
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<html><body><div id="x"></div>
<script>
fetch('/stored-value').then(r => r.text()).then(v => { document.getElementById('x').innerHTML = v; });
</script>
</body></html>`)
		case "/empty":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<html><body>nothing here</body></html>")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	return srv, f
}

func TestTestHeaderValue_UnescapedHTML_NoVerifier_GradesMedium(t *testing.T) {
	srv, _ := newFakeHeaderStoreServer(t, "True-Client-IP")
	defer srv.Close()

	findings := TestHeaderValue(context.Background(), srv.Client(), srv.URL+"/inject", []string{srv.URL + "/check-html"}, nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Exploited {
		t.Error("expected Exploited:false without a verifier (execution never attempted)")
	}
	if f.Severity != SeverityMedium {
		t.Errorf("expected Medium severity, got %q", f.Severity)
	}
}

// TestTestHeaderValue_UnescapedJSON_IsInformationalNotStoredXSS locks in
// the false-positive fix: a header value echoed unescaped into a JSON API
// response is a real reflection but NOT cross-site scripting (a browser
// never parses a JSON body as HTML), so it must be surfaced at the
// informational level with a non-"Stored XSS" title, never as a Medium
// "Stored XSS" the way markerConfirmed's raw-substring-anywhere check used
// to report it.
func TestTestHeaderValue_UnescapedJSON_IsInformationalNotStoredXSS(t *testing.T) {
	srv, _ := newFakeHeaderStoreServer(t, "True-Client-IP")
	defer srv.Close()

	findings := TestHeaderValue(context.Background(), srv.Client(), srv.URL+"/inject", []string{srv.URL + "/check-json"}, nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 (informational) finding for a JSON reflection, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Severity != SeverityInfo {
		t.Errorf("expected informational severity for a non-HTML (JSON) reflection, got %q", f.Severity)
	}
	if f.Exploited {
		t.Error("expected Exploited:false -- a JSON reflection is not XSS on its own")
	}
	if strings.Contains(f.Title, "Stored XSS") {
		t.Errorf("a non-HTML reflection must NOT be titled \"Stored XSS\", got %q", f.Title)
	}
}

// TestTestHeaderValue_UnescapedHTML_StillStoredXSS is the positive
// counterpart: the SAME unescaped reflection, this time in a real HTML
// response, must still be graded Medium "Stored XSS" (execution
// unconfirmed without a verifier).
func TestTestHeaderValue_UnescapedHTML_StillStoredXSS(t *testing.T) {
	srv, _ := newFakeHeaderStoreServer(t, "True-Client-IP")
	defer srv.Close()

	findings := TestHeaderValue(context.Background(), srv.Client(), srv.URL+"/inject", []string{srv.URL + "/check-html"}, nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Severity != SeverityMedium || f.Exploited {
		t.Errorf("expected Medium/Exploited:false, got %q/%v", f.Severity, f.Exploited)
	}
	if !strings.Contains(f.Title, "Stored XSS") {
		t.Errorf("an unescaped reflection in a real HTML response should be titled \"Stored XSS\", got %q", f.Title)
	}
}

func TestTestHeaderValue_EscapedMarker_NoFinding(t *testing.T) {
	srv, _ := newFakeHeaderStoreServer(t, "True-Client-IP")
	defer srv.Close()

	findings := TestHeaderValue(context.Background(), srv.Client(), srv.URL+"/inject", []string{srv.URL + "/check-html-escaped"}, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a properly-escaping app, got %+v", findings)
	}
}

func TestTestHeaderValue_MarkerNeverAppears_NoFinding(t *testing.T) {
	srv, _ := newFakeHeaderStoreServer(t, "X-Something-Unrelated")
	defer srv.Close()

	findings := TestHeaderValue(context.Background(), srv.Client(), srv.URL+"/inject", []string{srv.URL + "/empty"}, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when the marker is never stored/rendered anywhere, got %+v", findings)
	}
}

func TestTestHeaderValue_OnlyFiveCandidateHeadersTried(t *testing.T) {
	srv, f := newFakeHeaderStoreServer(t, "X-Something-Unrelated")
	defer srv.Close()

	_ = TestHeaderValue(context.Background(), srv.Client(), srv.URL+"/inject", []string{srv.URL + "/empty"}, nil, nil)

	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.seenHeaders) != len(candidateHeaders) {
		t.Errorf("expected exactly the %d candidate headers to be tried, server saw %d: %v", len(candidateHeaders), len(f.seenHeaders), f.seenHeaders)
	}
	for h := range f.seenHeaders {
		found := false
		for _, c := range candidateHeaders {
			if h == c {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("server saw an unexpected header %q that isn't in candidateHeaders", h)
		}
	}
}

// TestTestHeaderValue_DOMInsertedMarker_RealBrowser proves the live-DOM
// fallback actually works end-to-end against a page shaped exactly
// like OWASP Juice Shop's own /last-login-ip component: the raw HTTP
// response never contains the marker, only client-side JS inserts it
// via innerHTML -- without this fallback, this case would be
// completely invisible to markerConfirmed's raw-body substring check.
func TestTestHeaderValue_DOMInsertedMarker_RealBrowser(t *testing.T) {
	verifier := verifierOrSkip(t)
	srv, _ := newFakeHeaderStoreServer(t, "True-Client-IP")
	defer srv.Close()

	findings := TestHeaderValue(context.Background(), srv.Client(), srv.URL+"/inject", []string{srv.URL + "/check-dom"}, verifier, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding via the live-DOM fallback, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !f.Exploited || f.Severity != SeverityCritical {
		t.Errorf("expected Critical/Exploited:true (the inserted <img onerror> probe genuinely fires via innerHTML), got %q/%v", f.Severity, f.Exploited)
	}
	if len(f.Screenshot) == 0 {
		t.Error("expected a screenshot for a Critical/Exploited finding")
	}
}

// TestTestHeaderValue_MarkerInjectionResponseItselfContainsMarker locks
// in the 2026-10-14 fix: a server whose injection endpoint's OWN
// immediate response echoes the just-stored value back (confirmed
// live against OWASP Juice Shop's real /rest/saveLoginIp, which
// returns the updated user object -- including the just-stored
// lastLoginIp -- in its own response, no second request to any
// "other" page needed at all) must be caught without ever consulting
// otherPages (passed as nil here on purpose).
func TestTestHeaderValue_MarkerInjectionResponseItselfContainsMarker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.Header.Get("True-Client-IP")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":25,"email":"john.smith@yopmail.com","lastLoginIp":%q}`, v)
	}))
	defer srv.Close()

	findings := TestHeaderValue(context.Background(), srv.Client(), srv.URL+"/rest/saveLoginIp", nil, nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding from the injection request's own response alone, got %d: %+v", len(findings), findings)
	}
	if findings[0].URL != srv.URL+"/rest/saveLoginIp" {
		t.Errorf("expected the finding's URL to be the injection endpoint itself, got %q", findings[0].URL)
	}
}
