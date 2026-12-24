package blindsqli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"bbtool/internal/oob/native"
)

// A simulated vulnerable DB-backed endpoint: it takes the injected
// parameter, finds the attacker callback host embedded in any OOB
// payload, and (like a real database executing the injected SQL) makes a
// genuine outbound HTTP request to it -- here straight to the native OOB
// server's HTTP listener with the host in the path, which is exactly
// what a real DNS+HTTP callback would land as.
func vulnerableOOBServer(t *testing.T, oobHTTPAddr string, hostRE *regexp.Regexp) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload := r.URL.Query().Get("id")
		if m := hostRE.FindString(payload); m != "" {
			// The "database" performs the out-of-band fetch.
			req, _ := http.NewRequest(http.MethodGet, "http://"+oobHTTPAddr+"/"+m+"/a", nil)
			req.Host = m
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				resp.Body.Close()
			}
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
}

func newNativeOOB(t *testing.T) *native.Server {
	srv, err := native.New(native.Config{
		Domain:     "oob.bbtool.test",
		PublicIPv4: "127.0.0.1",
		DNSAddr:    "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("native oob: %v", err)
	}
	return srv
}

func TestOOB_FiresOnRealCallback(t *testing.T) {
	oobSrv := newNativeOOB(t)
	defer oobSrv.Close()

	hostRE := regexp.MustCompile(`[a-z0-9]+\.oob\.bbtool\.test`)
	vuln := vulnerableOOBServer(t, oobSrv.HTTPAddr(), hostRE)
	defer vuln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	findings := TestOOB(ctx, vuln.Client(), vuln.URL+"/?id=1", "", oobSrv, nil)
	if len(findings) == 0 {
		t.Fatal("expected an OOB SQL injection finding when the DB made a real callback")
	}
	f := findings[0]
	if !f.Exploited || f.Severity != "critical" {
		t.Fatalf("expected Exploited critical finding, got Exploited=%v sev=%s", f.Exploited, f.Severity)
	}
}

func TestOOB_NoFindingWithoutCallback(t *testing.T) {
	oobSrv := newNativeOOB(t)
	defer oobSrv.Close()

	// A server that never makes any outbound request -> no interaction.
	safe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer safe.Close()

	// Short deadline so the no-interaction poll returns quickly.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	findings := TestOOB(ctx, safe.Client(), safe.URL+"/?id=1", "", oobSrv, nil)
	if len(findings) != 0 {
		t.Fatalf("false positive: no callback occurred, expected 0 findings, got %d", len(findings))
	}
}

func TestOOB_NilConfirmerNoop(t *testing.T) {
	if f := TestOOB(context.Background(), http.DefaultClient, "http://x/?id=1", "", nil, nil); f != nil {
		t.Fatal("nil confirmer must be a no-op")
	}
}
