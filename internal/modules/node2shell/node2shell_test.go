package node2shell

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"

	"bbtool/internal/modules/apischema"
)

func contactEndpoint() apischema.Endpoint {
	return apischema.Endpoint{
		Path:       "/api/contact",
		Method:     "POST",
		BodyFields: []string{"name", "message"},
	}
}

// decodingServer simulates a real Express-style server whose
// json()/raw() middleware genuinely decodes a Content-Encoding: br
// body before handling it -- exactly the reachable path this package
// looks for.
func decodingServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "read error", http.StatusInternalServerError)
			return
		}
		if r.Header.Get("Content-Encoding") == "br" {
			br := brotli.NewReader(strings.NewReader(string(raw)))
			decoded, derr := io.ReadAll(br)
			if derr != nil {
				http.Error(w, "invalid brotli data", http.StatusBadRequest)
				return
			}
			raw = decoded
		}
		var parsed map[string]any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			http.Error(w, "unexpected token: invalid JSON", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	}))
}

// nonDecodingServer simulates a server that ignores Content-Encoding
// entirely and always tries to json.Unmarshal the raw body as-is --
// the real-world case this package's negative control must correctly
// rule out as NOT vulnerable-surface (it never actually decodes
// anything, so it must get flagged as error on garbage input).
func nonDecodingServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var parsed map[string]any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			http.Error(w, "unexpected token: invalid JSON", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	}))
}

func TestTestAPIEndpoint_ConfirmsBrotliDecodingServer(t *testing.T) {
	srv := decodingServer(t)
	defer srv.Close()

	f := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, contactEndpoint(), nil)
	if f == nil {
		t.Fatal("expected a finding when the server genuinely decodes Brotli request bodies")
	}
	if f.Exploited {
		t.Error("expected Exploited=false -- this package never confirms actual exploitation")
	}
	if f.Severity != SeverityMedium {
		t.Errorf("severity = %q, want %q (decoding/attack-surface only -- Node version unproven)", f.Severity, SeverityMedium)
	}
	if strings.Contains(strings.ToLower(f.Title), "confirmed") {
		t.Errorf("title must not claim a confirmed CVE, got %q", f.Title)
	}
}

// TestTestAPIEndpoint_NonDecodingServerNotFlagged is the real false-
// positive this package's negative control exists to rule out: a
// server that ignores Content-Encoding entirely and just always tries
// (and fails) to parse whatever bytes it was given as JSON.
func TestTestAPIEndpoint_NonDecodingServerNotFlagged(t *testing.T) {
	srv := nonDecodingServer(t)
	defer srv.Close()

	if f := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, contactEndpoint(), nil); f != nil {
		t.Errorf("expected no finding against a server that doesn't actually decode Brotli, got %+v", f)
	}
}

// TestTestAPIEndpoint_AlwaysSucceedsServerNotFlagged covers the other
// false-positive direction: a server that returns 200 OK unconditionally
// regardless of body content (never actually parses anything) must not
// be misread as "successfully decoded" -- the garbage negative control
// would also "succeed" here, correctly withholding the finding.
func TestTestAPIEndpoint_AlwaysSucceedsServerNotFlagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	if f := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, contactEndpoint(), nil); f != nil {
		t.Errorf("expected no finding against a server that always succeeds regardless of body, got %+v", f)
	}
}

// TestTestAPIEndpoint_AuthRedirectNotFlagged is the exact live false
// positive this rewrite fixes: an auth-gated endpoint that 307-redirects
// an unauthenticated POST to a login page. The old code followed the
// redirect, read the login page's 200 as "baseline success", and fired.
// With no redirect following and a "baseline must be a real 2xx at THIS
// endpoint" gate, the 307 is seen for what it is and the endpoint skipped.
func TestTestAPIEndpoint_AuthRedirectNotFlagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/login") {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("<title>Login</title>"))
			return
		}
		http.Redirect(w, r, "/login", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	if f := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, contactEndpoint(), nil); f != nil {
		t.Errorf("expected no finding against an auth-gated endpoint that redirects to login, got %+v", f)
	}
}

func TestTestAPIEndpoint_GetMethodNeverAttempts(t *testing.T) {
	srv := decodingServer(t)
	defer srv.Close()

	ep := contactEndpoint()
	ep.Method = "GET"
	if f := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, ep, nil); f != nil {
		t.Errorf("expected a GET endpoint to never be tested, got %+v", f)
	}
}

// TestBrotliCompress_ProducesRealValidBrotliData locks in the core
// safety property: brotliCompress's output is real, well-formed
// Brotli data a real decoder can successfully decompress back to the
// original bytes -- never a hand-crafted or malformed stream.
func TestBrotliCompress_ProducesRealValidBrotliData(t *testing.T) {
	original := []byte(`{"hello":"world","node2shellProbe":"test"}`)
	compressed, err := brotliCompress(original)
	if err != nil {
		t.Fatalf("brotliCompress: %v", err)
	}
	decoded, err := io.ReadAll(brotli.NewReader(bytes.NewReader(compressed)))
	if err != nil {
		t.Fatalf("expected real decoder to successfully decompress our own output, got: %v", err)
	}
	if string(decoded) != string(original) {
		t.Errorf("round-trip mismatch: got %q, want %q", decoded, original)
	}
}
