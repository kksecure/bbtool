package evidenceshot

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bbtool/internal/store"
)

// TestCapture_RealBrowser renders a web finding and a network finding in a
// real headless browser. Opt-in (BBTOOL_EVIDENCE_LIVE=1): it launches Chrome.
// BBTOOL_EVIDENCE_OUT keeps the PNGs for inspection.
func TestCapture_RealBrowser(t *testing.T) {
	if os.Getenv("BBTOOL_EVIDENCE_LIVE") == "" {
		t.Skip("set BBTOOL_EVIDENCE_LIVE=1 to launch a real browser")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body style="font-family:sans-serif;background:#fafafa"><h1>Acme Shop</h1><p>Welcome back.</p><script>alert(1)</script></body></html>`))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cases := map[string]store.Finding{
		"web.png": {ID: 1, Source: "webenum", Title: "Missing HSTS header", Severity: "low", URL: srv.URL + "/",
			Evidence: "HTTP/1.1 200 OK\nContent-Type: text/html\n(no Strict-Transport-Security header)"},
		"nmap.png": {ID: 2, Source: "nmap:ssl-dh-params", Title: "Anonymous Diffie-Hellman Key Exchange MitM Vulnerability [21/tcp ftp (ProFTPD)]", Severity: "high",
			Evidence: "$ nmap -sT -sV -p 21 --script ssl-dh-params 1.2.3.4\n\nVULNERABLE:\n  Anonymous Diffie-Hellman Key Exchange MitM Vulnerability\n    State: VULNERABLE"},
	}
	out := os.Getenv("BBTOOL_EVIDENCE_OUT")
	for name, f := range cases {
		start := time.Now()
		png, err := Default().Capture(ctx, f)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(png) < 10000 {
			t.Fatalf("%s: suspiciously small image (%d bytes)", name, len(png))
		}
		t.Logf("%s: %d bytes in %s", name, len(png), time.Since(start))
		if out != "" {
			_ = os.WriteFile(filepath.Join(out, name), png, 0o644)
		}
	}
	Default().mu.Lock()
	Default().lastUsed = time.Time{}
	Default().mu.Unlock()
	Default().closeIfIdle()
}
