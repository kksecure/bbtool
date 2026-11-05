package h2raw

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestRoundTrip_AgainstRealH2Server proves the raw framer actually speaks
// HTTP/2 to a standard Go HTTP/2 server: preface + settings exchange,
// hand-encoded request headers, and a parsed status + body back.
func TestRoundTrip_AgainstRealH2Server(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("server saw proto %d, want HTTP/2", r.ProtoMajor)
		}
		w.Header().Set("X-Echo", r.Header.Get("X-Probe"))
		io.WriteString(w, "hello-h2-"+r.URL.Path)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "https://")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, alpn, err := DialTLSH2(ctx, addr, true)
	if err != nil {
		t.Fatalf("DialTLSH2: %v", err)
	}
	defer conn.Close()
	if alpn != "h2" {
		t.Fatalf("ALPN = %q, want h2", alpn)
	}

	resp, err := RoundTrip(ctx, conn, Request{
		Method: "GET", Scheme: "https", Authority: addr, Path: "/abc",
		Headers: nil,
	})
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if resp.Status != 200 {
		t.Errorf("status = %d, want 200", resp.Status)
	}
	if !strings.Contains(string(resp.Body), "hello-h2-/abc") {
		t.Errorf("body = %q, want it to contain the echoed path", resp.Body)
	}
}

func TestStatusToInt(t *testing.T) {
	cases := map[string]int{"200": 200, "404": 404, "0": 0, "": 0, "20x": 0}
	for in, want := range cases {
		if got := statusToInt(in); got != want {
			t.Errorf("statusToInt(%q)=%d want %d", in, got, want)
		}
	}
}
