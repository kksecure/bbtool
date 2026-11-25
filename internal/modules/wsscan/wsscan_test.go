package wsscan

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

// startWSDataServer requires requiredCookie, and (when sendData) pushes a
// genuine non-empty text DATA frame right after the handshake, then drains
// the client -- modelling an endpoint where data really is reachable over
// the hijacked, cookie-authenticated channel. With sendData false it
// completes the handshake and immediately closes, sending no frame at all.
func startWSDataServer(t *testing.T, requiredCookie string, sendData bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Cookie"), requiredCookie) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		buf.Flush()
		if !sendData {
			conn.Close()
			return
		}
		go func() {
			defer conn.Close()
			payload := []byte(`{"data":{"widgets":["a","b"]}}`)
			conn.Write([]byte{0x81, byte(len(payload))}) // FIN + text, unmasked (server->client)
			conn.Write(payload)
			io.Copy(io.Discard, conn) // keep the channel open until the client closes
		}()
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

// TestCheckOriginValidation_AggressiveFrameProvesDataReachable: aggressive
// mode, a genuinely cookie-gated endpoint that returns a real DATA frame
// over the hijacked cross-origin channel -> the finding is upgraded to the
// data-reachable, actively-proven form.
func TestCheckOriginValidation_AggressiveFrameProvesDataReachable(t *testing.T) {
	addr := startWSDataServer(t, "session=abc123", true)
	wsURL := "ws://" + addr + "/ws"

	findings := CheckOriginValidation(context.Background(), wsURL, "https://legit.example", "session=abc123", true)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited true on a data frame returned over the hijacked channel")
	}
	if !strings.Contains(findings[0].Title, "returns data to a foreign origin") {
		t.Errorf("expected the upgraded data-reachable title, got %q", findings[0].Title)
	}
	if !strings.Contains(findings[0].Evidence, "DATA frame") {
		t.Errorf("expected evidence to cite the returned DATA frame, got %q", findings[0].Evidence)
	}
}

// TestCheckOriginValidation_AggressiveNoDataStaysHandshakeConfirmed: the
// hijacked handshake is confirmed, but no DATA frame comes back -> the
// finding stays the (already Exploited) handshake-level CSWSH and is NOT
// upgraded to the data-reachable claim (FP-safety: no non-empty data =>
// no data-reachability assertion).
func TestCheckOriginValidation_AggressiveNoDataStaysHandshakeConfirmed(t *testing.T) {
	addr := startWSDataServer(t, "session=abc123", false)
	wsURL := "ws://" + addr + "/ws"

	findings := CheckOriginValidation(context.Background(), wsURL, "https://legit.example", "session=abc123", true)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Error("expected the handshake-level CSWSH to stay Exploited")
	}
	if strings.Contains(findings[0].Title, "returns data to a foreign origin") {
		t.Errorf("did not expect the data-reachable upgrade without a DATA frame, got %q", findings[0].Title)
	}
	if strings.Contains(findings[0].Evidence, "DATA frame") {
		t.Errorf("did not expect DATA-frame evidence without a returned frame, got %q", findings[0].Evidence)
	}
}

func startWSTestServer(t *testing.T, validateOrigin bool, allowedOrigin string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		if validateOrigin && r.Header.Get("Origin") != allowedOrigin {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		buf.Flush()
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

// startWSTestServerRequiringCookie accepts any Origin, but only
// completes the handshake when the exact requiredCookie value is
// present on the Cookie header -- a genuinely cookie-gated endpoint,
// unlike startWSTestServer(t, false, "") which accepts regardless of
// cookie and therefore never actually demonstrates the cookie was
// load-bearing.
func startWSTestServerRequiringCookie(t *testing.T, requiredCookie string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Cookie"), requiredCookie) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		buf.Flush()
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

func TestCheckOriginValidation_RejectsForeignOrigin(t *testing.T) {
	addr := startWSTestServer(t, true, "https://legit.example")
	wsURL := "ws://" + addr + "/ws"

	findings := CheckOriginValidation(context.Background(), wsURL, "https://legit.example", "", false)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Title, "appears to validate Origin") {
		t.Errorf("expected an Origin-validated finding, got %q", findings[0].Title)
	}
}

// TestCheckOriginValidation_CookieGenuinelyLoadBearingConfirmsCSWSH
// covers the real, confirmed case: the endpoint actually requires the
// session cookie (a control handshake without it is rejected), and a
// foreign-origin handshake WITH the cookie still succeeds -- genuine,
// demonstrated proof the cookie is load-bearing and Origin isn't
// checked, not just "some handshake happened to succeed."
func TestCheckOriginValidation_CookieGenuinelyLoadBearingConfirmsCSWSH(t *testing.T) {
	addr := startWSTestServerRequiringCookie(t, "session=abc123")
	wsURL := "ws://" + addr + "/ws"

	findings := CheckOriginValidation(context.Background(), wsURL, "https://legit.example", "session=abc123", false)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != SeverityMedium || !strings.Contains(findings[0].Title, "Cross-Site WebSocket Hijacking") {
		t.Errorf("expected a medium confirmed-CSWSH finding, got %+v", findings[0])
	}
	if !findings[0].Exploited {
		t.Error("expected a foreign-origin handshake that succeeded WITH a genuinely load-bearing cookie to be marked Exploited")
	}
	if !strings.Contains(findings[0].Description, "session's cookies") {
		t.Errorf("expected the description to mention cookies were sent, got %q", findings[0].Description)
	}
	if !strings.Contains(findings[0].RawRequest, "Origin: https://bbtool-cswsh-probe.invalid") {
		t.Errorf("expected the captured raw request to carry the foreign Origin header, got %q", findings[0].RawRequest)
	}
}

// TestCheckOriginValidation_CookieNotLoadBearingReportsNotExploited is
// the real false-positive risk this project's own audit caught: an
// endpoint that accepts ANY handshake regardless of cookie (auth
// enforced later, via an in-channel message, not at handshake time --
// this package's own doc comment says this is common) must NOT be
// reported as a confirmed authenticated-session CSWSH just because a
// cookie happened to be attached and the handshake happened to
// succeed -- the cookie was never actually required.
func TestCheckOriginValidation_CookieNotLoadBearingReportsNotExploited(t *testing.T) {
	addr := startWSTestServer(t, false, "") // accepts regardless of cookie
	wsURL := "ws://" + addr + "/ws"

	findings := CheckOriginValidation(context.Background(), wsURL, "https://legit.example", "session=abc123", false)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	// A non-load-bearing cookie means this is only an informational
	// observation now, never a Medium vuln (every public/token-auth WS would
	// otherwise trip it).
	if findings[0].Severity != SeverityInfo {
		t.Errorf("expected Info severity for an unproven foreign-origin handshake, got %+v", findings[0])
	}
	if findings[0].Exploited {
		t.Error("expected a non-load-bearing cookie to mean this stays unexploited")
	}
}

func TestCheckOriginValidation_AcceptsAnyOriginNoCookieAvailable(t *testing.T) {
	// No session cookie was available to test with -- can't demonstrate
	// an authenticated cross-origin connection, only that Origin isn't
	// checked at all, so this stays best-effort/unexploited.
	addr := startWSTestServer(t, false, "")
	wsURL := "ws://" + addr + "/ws"

	findings := CheckOriginValidation(context.Background(), wsURL, "https://legit.example", "", false)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	// No session cookie to prove auth -> informational only, never a Medium vuln.
	if findings[0].Severity != SeverityInfo {
		t.Errorf("expected Info severity when no session cookie is available, got %+v", findings[0])
	}
	if findings[0].Exploited {
		t.Error("expected no session cookie to mean this stays unexploited")
	}
}

func TestCheckOriginValidation_UnreachableBaseline(t *testing.T) {
	// Bind and immediately close, to get a port nothing is listening on.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	findings := CheckOriginValidation(context.Background(), "ws://"+addr+"/ws", "https://legit.example", "", false)
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "Could not verify") {
		t.Fatalf("expected a could-not-verify finding, got %+v", findings)
	}
}

func TestDetectWSURLs(t *testing.T) {
	content := `<script>var s = new WebSocket("wss://chat.example.com:8443/socket"); var t = "ws://internal.example.com/feed";</script>`
	urls := DetectWSURLs(content)
	if len(urls) != 2 {
		t.Fatalf("expected 2 urls, got %d: %v", len(urls), urls)
	}
}
