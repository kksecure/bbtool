package openredirect

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/modules/apischema"
)

// newVulnerableJSONRedirectServer mirrors newVulnerablePOSTRedirectServer
// for a documented JSON-body endpoint -- the exact real-world shape
// (an OAuth/SSO callback-completion endpoint with a "redirectUrl" JSON
// field, no <form> equivalent at all) TestAPIEndpoint exists to catch.
func newVulnerableJSONRedirectServer(t *testing.T, field string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/complete", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		target := body[field]
		if target == "" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, target, http.StatusFound)
	})
	return httptest.NewServer(mux)
}

func TestTestAPIEndpoint_FindsOpenRedirectInJSONBodyField(t *testing.T) {
	srv := newVulnerableJSONRedirectServer(t, "redirectUrl")
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/complete", Method: "POST", BodyFields: []string{"redirectUrl"}}
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, ep, nil)
	found := false
	for _, f := range findings {
		if strings.Contains(f.Title, "Open redirect") {
			found = true
			if !f.Exploited {
				t.Error("expected Exploited=true for a confirmed open redirect")
			}
			if !strings.Contains(f.Title, "redirectUrl") {
				t.Errorf("expected the field name in the title, got %q", f.Title)
			}
		}
	}
	if !found {
		t.Fatalf("expected an open-redirect finding via the JSON body field, got: %+v", findings)
	}
}

func TestTestAPIEndpoint_NoFindingAgainstSafeJSONRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/complete", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		http.Redirect(w, r, "/dashboard", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/complete", Method: "POST", BodyFields: []string{"redirectUrl"}}
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, ep, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "Open redirect") {
			t.Errorf("expected no open-redirect finding against a server that always redirects to a fixed path, got %+v", f)
		}
	}
}

func TestTestAPIEndpoint_GETMethodEndpointSkipped(t *testing.T) {
	ep := apischema.Endpoint{Path: "/", Method: "GET", Params: []apischema.Param{{Name: "q", In: "query"}}}
	findings := TestAPIEndpoint(context.Background(), http.DefaultClient, "http://example.invalid", ep, nil)
	if len(findings) != 0 {
		t.Errorf("expected GET-method endpoints to be skipped, got %+v", findings)
	}
}

func TestTestAPIEndpoint_GuessesUndocumentedFieldName(t *testing.T) {
	// candidateFormFields' own "existing + guessed" policy, mirrored by
	// TestAPIEndpoint -- a "redirect_url" field never listed in ep's own
	// BodyFields must still be tried blind, same as TestForm already
	// does for an HTML form's undocumented fields. Within the first
	// maxGuessedParams entries of CandidateParamNames (unlike
	// "redirectUrl", whose camelCase variants sit much further down that
	// list and so wouldn't be reached within the cap -- a pre-existing,
	// unrelated limitation of the shared guessed-name cap/ordering, not
	// something this test is about).
	srv := newVulnerableJSONRedirectServer(t, "redirect_url")
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/complete", Method: "POST", BodyFields: []string{"state"}}
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, ep, nil)
	found := false
	for _, f := range findings {
		if strings.Contains(f.Title, "Open redirect") && strings.Contains(f.Title, "redirect_url") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected TestAPIEndpoint to guess the undocumented \"redirect_url\" field, got: %+v", findings)
	}
}

// newRawJSONCRLFInjectionListener mirrors newRawCRLFInjectionListener
// for a JSON-body request: uses the real net/http and encoding/json
// stdlib to robustly parse the incoming request (Content-Length-based
// body, proper JSON unescaping of "\r\n" back into real CR/LF bytes --
// exactly what a real vulnerable backend's own JSON decoding step would
// do), but still hand-writes the raw response bytes directly to the
// socket, bypassing Go's own http.Header (which strips CR/LF by design
// and would mask the vulnerability) -- same reasoning as the existing
// query-string listener this mirrors.
func newRawJSONCRLFInjectionListener(t *testing.T, field string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				defer req.Body.Close()
				var body map[string]string
				json.NewDecoder(req.Body).Decode(&body)
				value := body[field]
				resp := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Echo: " + value + "\r\n\r\nOK"
				conn.Write([]byte(resp))
			}()
		}
	}()
	return ln.Addr().String()
}

func TestTestAPIEndpoint_FindsCRLFInjectionInJSONBodyField(t *testing.T) {
	addr := newRawJSONCRLFInjectionListener(t, "redirectUrl")

	ep := apischema.Endpoint{Path: "/complete", Method: "POST", BodyFields: []string{"redirectUrl"}}
	findings := TestAPIEndpoint(context.Background(), http.DefaultClient, "http://"+addr, ep, nil)

	found := false
	for _, f := range findings {
		if strings.Contains(f.Title, "CRLF injection") {
			found = true
			if !f.Exploited {
				t.Error("expected Exploited=true for a confirmed CRLF injection")
			}
		}
	}
	if !found {
		t.Fatalf("expected a CRLF-injection finding against a genuinely vulnerable raw server, got: %+v", findings)
	}
}
