package webenum

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestForwardedForTrust_ReflectedInCookieAndHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			w.Header().Set("X-Client-IP", xff)
			http.SetCookie(w, &http.Cookie{Name: "client-ip", Value: xff, Path: "/"})
		}
		w.Write([]byte("<html>ok</html>"))
	}))
	defer srv.Close()
	got := CheckForwardedForTrust(context.Background(), srv.Client(), srv.URL)
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %d (%+v)", len(got), got)
	}
	if got[0].Severity != SeverityMedium {
		t.Errorf("severity = %s", got[0].Severity)
	}
}

func TestForwardedForTrust_NotReflected_NoFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>ignores forwarded headers</html>"))
	}))
	defer srv.Close()
	if got := CheckForwardedForTrust(context.Background(), srv.Client(), srv.URL); len(got) != 0 {
		t.Errorf("expected no finding, got %+v", got)
	}
}

func TestForwardedForTrust_StaticMarkerInBody_NoFinding(t *testing.T) {
	// Pathological: the page itself always contains the marker string.
	// Baseline guard must suppress a false positive.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("contact our server at " + xffMarkerIP))
	}))
	defer srv.Close()
	if got := CheckForwardedForTrust(context.Background(), srv.Client(), srv.URL); len(got) != 0 {
		t.Errorf("expected no finding (static marker), got %+v", got)
	}
}

func TestSocketIO_RealHandshake(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/socket.io/" {
			w.Write([]byte(`0{"sid":"UAxfQZsCpOYphNJkAAmn","upgrades":["websocket"],"pingInterval":25000,"pingTimeout":20000}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	got := CheckSocketIO(context.Background(), srv.Client(), srv.URL)
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %d (%+v)", len(got), got)
	}
}

func TestSocketIO_PlainJSON_NoFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok","sid":"not-engineio"}`)) // has sid but not the open-frame shape
	}))
	defer srv.Close()
	if got := CheckSocketIO(context.Background(), srv.Client(), srv.URL); len(got) != 0 {
		t.Errorf("expected no finding for plain JSON, got %+v", got)
	}
}

func TestEngineIOHandshake_Shapes(t *testing.T) {
	ok := []string{
		`0{"sid":"abc","upgrades":["websocket"],"pingInterval":25000}`,
		`96:0{"sid":"abc","pingInterval":25000,"pingTimeout":20000}`,
	}
	for _, s := range ok {
		if _, got := engineIOHandshake(s); !got {
			t.Errorf("expected handshake match for %q", s)
		}
	}
	bad := []string{`{"sid":"x"}`, `<html></html>`, `0{"foo":1}`, `hello 0{"sid":"x"}`}
	for _, s := range bad {
		if _, got := engineIOHandshake(s); got {
			t.Errorf("expected NO match for %q", s)
		}
	}
}
