package httpproxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestConfigure_EmptyDisables(t *testing.T) {
	t.Cleanup(func() { Configure("") })
	if err := Configure("http://127.0.0.1:8081"); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	if !Configured(context.Background()) {
		t.Fatal("expected Configured()=true after setting a proxy")
	}
	if err := Configure(""); err != nil {
		t.Fatalf("Configure(\"\"): %v", err)
	}
	if Configured(context.Background()) {
		t.Error("expected Configured()=false after clearing the proxy")
	}
}

func TestConfigure_AcceptsBareHostPort(t *testing.T) {
	t.Cleanup(func() { Configure("") })
	if err := Configure("127.0.0.1:8081"); err != nil {
		t.Fatalf("expected a bare host:port to be accepted (defaulting to http://), got: %v", err)
	}
	if got := URL(context.Background()); got != "http://127.0.0.1:8081" {
		t.Errorf("expected http:// to be defaulted, got %q", got)
	}
}

func TestConfigure_RejectsUnparseableURL(t *testing.T) {
	t.Cleanup(func() { Configure("") })
	if err := Configure("://bad"); err == nil {
		t.Error("expected an error for an unparseable proxy URL")
	}
}

func TestApply_UnconfiguredIsNoop(t *testing.T) {
	Configure("")
	transport := &http.Transport{}
	Apply(context.Background(), transport)
	if transport.Proxy != nil {
		t.Error("expected Apply to leave Proxy nil when no proxy is configured")
	}
}

func TestNucleiArgsAndLauncherProxyAddr(t *testing.T) {
	t.Cleanup(func() { Configure("") })
	ctx := context.Background()
	if got := NucleiArgs(ctx); got != nil {
		t.Errorf("expected nil NucleiArgs when unconfigured, got %v", got)
	}
	if got := LauncherProxyAddr(ctx); got != "" {
		t.Errorf("expected empty LauncherProxyAddr when unconfigured, got %q", got)
	}

	if err := Configure("http://127.0.0.1:8081"); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	if got := NucleiArgs(ctx); len(got) != 2 || got[0] != "-proxy" || got[1] != "http://127.0.0.1:8081" {
		t.Errorf("unexpected NucleiArgs: %v", got)
	}
	if got := LauncherProxyAddr(ctx); got != "http://127.0.0.1:8081" {
		t.Errorf("unexpected LauncherProxyAddr: %q", got)
	}
}

// TestApply_RealRequestActuallyRoutesThroughProxy is the real,
// end-to-end proof: a local httptest server acting as the "proxy" (it
// isn't a real forwarding proxy, but Go's http.Client still connects
// TO it and sends it an absolute-URI request line the way it would to
// any configured HTTP proxy) confirms Apply's Transport.Proxy setting
// actually redirects where the client connects, not just that the
// field gets set.
func TestApply_RealRequestActuallyRoutesThroughProxy(t *testing.T) {
	t.Cleanup(func() { Configure("") })
	var sawProxyConnect bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawProxyConnect = true
		// A real forward proxy would relay this on; just prove the
		// client connected here (to the "proxy") instead of directly
		// to some other target.
		w.WriteHeader(http.StatusOK)
	}))
	defer proxy.Close()

	if err := Configure(proxy.URL); err != nil {
		t.Fatalf("Configure: %v", err)
	}

	ctx := context.Background()
	transport := &http.Transport{}
	Apply(ctx, transport)
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://example-target.invalid/some/path", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request through configured proxy failed: %v", err)
	}
	defer resp.Body.Close()

	if !sawProxyConnect {
		t.Error("expected the request to actually reach the configured proxy server")
	}
}
