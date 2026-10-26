package nextjsog

import (
	"context"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// renderPNG draws a blue rectWidth+40 x rectHeight+40 background and,
// only when value contains both breakout markers this package's own
// payloadVariants inject, overlays a red rectWidth x rectHeight
// rectangle at the origin -- simulating exactly what a real vulnerable
// Satori/next-og pipeline would produce: the reflected value becomes
// real SVG markup, which becomes real pixels.
func renderPNG(w http.ResponseWriter, value string) {
	img := image.NewRGBA(image.Rect(0, 0, rectWidth+200, rectHeight+200))
	draw.Draw(img, img.Bounds(), &image.Uniform{color.RGBA{0, 0, 255, 255}}, image.Point{}, draw.Src)
	if strings.Contains(value, "<rect") && strings.Contains(value, "ff0000") {
		draw.Draw(img, image.Rect(0, 0, rectWidth, rectHeight), &image.Uniform{color.RGBA{255, 0, 0, 255}}, image.Point{}, draw.Src)
	}
	w.Header().Set("Content-Type", "image/png")
	png.Encode(w, img)
}

func vulnerableServer(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renderPNG(w, r.URL.Query().Get("title"))
	}))
}

func patchedServer(t *testing.T) *httptest.Server {
	// Patched: reflected value never reaches SVG markup, so the
	// output is always identical regardless of the parameter.
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renderPNG(w, "")
	}))
}

func htmlServer(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html><body>hello " + r.URL.Query().Get("title") + "</body></html>"))
	}))
}

func TestConfirmsInjectionOnVulnerableEndpoint(t *testing.T) {
	srv := vulnerableServer(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/api/og?title=hello", nil)
	if len(findings) == 0 {
		t.Fatalf("expected a confirmed finding on a vulnerable endpoint, got none")
	}
	f := findings[0]
	if !f.Exploited {
		t.Errorf("expected Exploited=true, got false")
	}
	if f.Severity != SeverityCritical {
		t.Errorf("expected severity critical, got %q", f.Severity)
	}
	if !strings.Contains(f.Title, "CVE-2026-94545") {
		t.Errorf("expected title to reference CVE-2026-94545, got %q", f.Title)
	}
	if f.RawRequest == "" {
		t.Errorf("expected a captured raw request")
	}
}

func TestNoFindingOnPatchedEndpoint(t *testing.T) {
	srv := patchedServer(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/api/og?title=hello", nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings on a patched endpoint (value never reaches SVG), got %d", len(findings))
	}
}

func TestSkipsNonImageEndpoint(t *testing.T) {
	srv := htmlServer(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/page?title=hello", nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a non-image endpoint, got %d", len(findings))
	}
}

func TestSkipsURLWithoutQueryParams(t *testing.T) {
	srv := vulnerableServer(t)
	defer srv.Close()

	// Even though the endpoint itself is genuinely vulnerable, a URL
	// with no query parameters at all gives this package nothing to
	// inject into, and it should never guess parameter names in that
	// case (see the package doc comment).
	findings := Test(context.Background(), srv.Client(), srv.URL+"/api/og", nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings for a query-string-free URL, got %d", len(findings))
	}
}

func TestCountRedPixels(t *testing.T) {
	buf := &strings.Builder{}
	img := image.NewRGBA(image.Rect(0, 0, 10, 10))
	draw.Draw(img, image.Rect(0, 0, 5, 10), &image.Uniform{color.RGBA{255, 0, 0, 255}}, image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(5, 0, 10, 10), &image.Uniform{color.RGBA{0, 0, 255, 255}}, image.Point{}, draw.Src)
	if err := png.Encode(buf, img); err != nil {
		t.Fatalf("encode: %v", err)
	}
	count, ok := countRedPixels([]byte(buf.String()))
	if !ok {
		t.Fatalf("expected successful decode")
	}
	if count != 50 {
		t.Errorf("expected 50 red pixels (5x10 half), got %d", count)
	}
}
