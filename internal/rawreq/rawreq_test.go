package rawreq

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
)

func TestCapture_IncludesMethodPathHeadersAndBody(t *testing.T) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://example.invalid/lfi?page=php://input", strings.NewReader("hello=world"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Custom", "marker-value")

	raw := Capture(req)
	if !strings.HasPrefix(raw, "POST /lfi?page=php://input HTTP/1.1\r\n") {
		t.Errorf("expected a real request-line prefix, got: %q", raw)
	}
	if !strings.Contains(raw, "Host: example.invalid") {
		t.Errorf("expected a Host header, got: %q", raw)
	}
	if !strings.Contains(raw, "X-Custom: marker-value") {
		t.Errorf("expected the custom header preserved, got: %q", raw)
	}
	if !strings.Contains(raw, "hello=world") {
		t.Errorf("expected the body preserved, got: %q", raw)
	}
}

func TestCapture_WorksAfterBodyAlreadyConsumedBySend(t *testing.T) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://example.invalid/", strings.NewReader("payload-data"))
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a real client.Do(req) having already drained the body,
	// the way every module in this project does before it ever
	// constructs a Finding -- proves Capture works AFTER send, not just
	// before, via req.GetBody.
	if req.Body != nil {
		io.Copy(io.Discard, req.Body)
		req.Body.Close()
	}

	raw := Capture(req)
	if !strings.Contains(raw, "payload-data") {
		t.Errorf("expected the body to still be recoverable via GetBody after being drained, got: %q", raw)
	}
}

func TestCapture_NilRequestReturnsEmpty(t *testing.T) {
	if got := Capture(nil); got != "" {
		t.Errorf("expected empty string for a nil request, got %q", got)
	}
}

func TestCaptureWithCookies_IncludesJarCookies(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("http://example.invalid/")
	jar.SetCookies(u, []*http.Cookie{{Name: "session", Value: "abc123"}})

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.invalid/account", nil)
	if err != nil {
		t.Fatal(err)
	}

	raw := CaptureWithCookies(req, jar)
	if !strings.Contains(raw, "Cookie: session=abc123") {
		t.Errorf("expected the jar's cookie to appear in the raw request, got: %q", raw)
	}
}
