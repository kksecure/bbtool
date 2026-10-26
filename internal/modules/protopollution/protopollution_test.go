package protopollution

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/modules/apischema"
)

// protoPollutionFixtureMode controls how newFakeNodeTarget's shared,
// process-wide pollutedProps map (mirroring Object.prototype's own
// persistence across requests, the real mechanism this package
// detects) gets used.
type protoPollutionFixtureMode int

const (
	// vulnerableMode: a value placed under a literal "__proto__" JSON
	// key genuinely lands in shared process state, read back by later,
	// unrelated requests -- the real bug shape.
	vulnerableMode protoPollutionFixtureMode = iota
	// safeMode: "__proto__" is never treated specially; nothing from it
	// ever reaches shared state.
	safeMode
	// confoundedMode: ANY unusually-shaped JSON body (regardless of key
	// names) flips the later error status -- a server that's merely
	// flaky/oddity-sensitive, not genuinely prototype-polluted. Proves
	// the negative control (mangled "__proto__" key, same body shape)
	// correctly produces no finding here.
	confoundedMode
)

// newFakeNodeTarget simulates a minimal Node/Express-shaped backend:
// shared process state (pollutedProps) persists across every request to
// the same server instance, exactly like Object.prototype would.
func newFakeNodeTarget(t *testing.T, mode protoPollutionFixtureMode) *httptest.Server {
	t.Helper()
	pollutedProps := map[string]any{}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/items", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if v, ok := pollutedProps["exposedHeaders"].(string); ok && mode == vulnerableMode {
				w.Header().Set("Access-Control-Expose-Headers", v)
			}
			w.WriteHeader(http.StatusOK)
			return
		}

		body, _ := io.ReadAll(r.Body)
		var parsed map[string]any
		if err := json.Unmarshal(body, &parsed); err != nil {
			// Malformed JSON -- the http-errors-shaped error path.
			status := http.StatusBadRequest
			switch mode {
			case vulnerableMode:
				if v, ok := pollutedProps["status"].(float64); ok {
					status = int(v)
				}
			case confoundedMode:
				if len(body) > 50 {
					status = 598
				}
			}
			w.WriteHeader(status)
			return
		}

		if mode == vulnerableMode {
			if nested, ok := parsed["__proto__"].(map[string]any); ok {
				for k, v := range nested {
					pollutedProps[k] = v
				}
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	return httptest.NewServer(mux)
}

func testEndpoint() apischema.Endpoint {
	return apischema.Endpoint{Path: "/api/items", Method: "POST", BodyFields: []string{"name"}}
}

func TestTestAPIEndpoint_ConfirmsStatusGadget(t *testing.T) {
	srv := newFakeNodeTarget(t, vulnerableMode)
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testEndpoint(), nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
	if !strings.Contains(f.Title, "status") {
		t.Errorf("expected the status-gadget finding to win (tried first), got title %q", f.Title)
	}
}

// newFakeNodeTargetNoStatusGadget mirrors newFakeNodeTarget's
// vulnerableMode exactly, except malformed JSON always returns 400
// regardless of pollutedProps["status"] -- isolating the
// exposedHeaders gadget so it's exercised directly rather than always
// losing the race to statusGadget (tried first) in the fully-vulnerable
// fixture above.
func newFakeNodeTargetNoStatusGadget(t *testing.T) *httptest.Server {
	t.Helper()
	pollutedProps := map[string]any{}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/items", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if v, ok := pollutedProps["exposedHeaders"].(string); ok {
				w.Header().Set("Access-Control-Expose-Headers", v)
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var parsed map[string]any
		if err := json.Unmarshal(body, &parsed); err != nil {
			w.WriteHeader(http.StatusBadRequest) // never honors pollutedProps["status"]
			return
		}
		if nested, ok := parsed["__proto__"].(map[string]any); ok {
			for k, v := range nested {
				pollutedProps[k] = v
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	return httptest.NewServer(mux)
}

func TestTestAPIEndpoint_ConfirmsExposedHeadersGadget(t *testing.T) {
	srv := newFakeNodeTargetNoStatusGadget(t)
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testEndpoint(), nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
	if !strings.Contains(f.Title, "exposedHeaders") {
		t.Errorf("expected the exposedHeaders-gadget finding, got title %q", f.Title)
	}
}

func TestTestAPIEndpoint_NoFindingAgainstSafeServer(t *testing.T) {
	srv := newFakeNodeTarget(t, safeMode)
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testEndpoint(), nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a safe server, got %+v", findings)
	}
}

// TestTestAPIEndpoint_ConfoundedServerProducesNoFalsePositive is the
// critical false-positive guard: a server whose error status changes
// for ANY unusually-shaped body (not specifically because "__proto__"
// reached a real prototype) must NOT be reported, because the fresh
// negative control (mangled key, identical body size/shape) reproduces
// the exact same status flip.
func TestTestAPIEndpoint_ConfoundedServerProducesNoFalsePositive(t *testing.T) {
	srv := newFakeNodeTarget(t, confoundedMode)
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testEndpoint(), nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when the control reproduces the same effect (not real pollution), got %+v", findings)
	}
}

func TestTestAPIEndpoint_GETMethodEndpointSkipped(t *testing.T) {
	ep := apischema.Endpoint{Path: "/api/items", Method: "GET"}
	findings := TestAPIEndpoint(context.Background(), http.DefaultClient, "http://example.invalid", ep, nil)
	if len(findings) != 0 {
		t.Errorf("expected GET-method endpoints to be skipped (no JSON body to pollute), got %+v", findings)
	}
}
