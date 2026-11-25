package native

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	s, err := New(Config{
		Domain:     "t.example",
		PublicIPv4: "127.0.0.1",
		DNSAddr:    "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// queryDNS sends a real A query for host to the server's bound DNS addr.
func queryDNS(t *testing.T, dnsAddr, host string) {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(host), dns.TypeA)
	c := new(dns.Client)
	c.Timeout = 3 * time.Second
	if _, _, err := c.Exchange(m, dnsAddr); err != nil {
		t.Errorf("dns exchange: %v", err)
	}
}

func TestConfirm_RealInteraction(t *testing.T) {
	s := newTestServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	var gotHost string
	confirmed, detail, err := s.Confirm(ctx, func(host string) error {
		gotHost = host
		// (a) real DNS query for the generated host.
		queryDNS(t, s.DNSAddr(), host)
		// (b) real HTTP GET with Host set to the generated host.
		req, rErr := http.NewRequest(http.MethodGet, "http://"+s.HTTPAddr()+"/cb", nil)
		if rErr != nil {
			return rErr
		}
		req.Host = host
		resp, hErr := http.DefaultClient.Do(req)
		if hErr != nil {
			return hErr
		}
		_ = resp.Body.Close()
		return nil
	})
	if err != nil {
		t.Fatalf("Confirm err: %v", err)
	}
	if !confirmed {
		t.Fatalf("expected confirmed=true, got false (host=%s)", gotHost)
	}
	if detail == "" {
		t.Fatalf("expected non-empty detail")
	}
	if !strings.Contains(detail, "dns") && !strings.Contains(detail, "http") {
		t.Fatalf("detail should name interaction type, got %q", detail)
	}
	t.Logf("confirmed, detail=%q", detail)
}

func TestConfirm_NoInteraction(t *testing.T) {
	s := newTestServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	confirmed, detail, err := s.Confirm(ctx, func(host string) error {
		// Do nothing: no callback should ever arrive.
		return nil
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected err=nil, got %v", err)
	}
	if confirmed {
		t.Fatalf("expected confirmed=false, got true (detail=%q)", detail)
	}
	if detail != "" {
		t.Fatalf("expected empty detail on no-interaction, got %q", detail)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("Confirm did not respect ctx deadline, took %v", elapsed)
	}
}

func TestConfirm_SendError(t *testing.T) {
	s := newTestServer(t)
	ctx := context.Background()
	wantErr := errSentinel("boom")
	confirmed, _, err := s.Confirm(ctx, func(host string) error {
		return wantErr
	})
	if confirmed {
		t.Fatalf("expected confirmed=false on send error")
	}
	if err != wantErr {
		t.Fatalf("expected send error propagated, got %v", err)
	}
}

type errSentinel string

func (e errSentinel) Error() string { return string(e) }

func TestConfirm_ConcurrentTokensIsolated(t *testing.T) {
	s := newTestServer(t)

	const n = 6
	var wg sync.WaitGroup
	results := make([]bool, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			// Only even-indexed Confirms trigger a real interaction.
			confirmed, _, err := s.Confirm(ctx, func(host string) error {
				if idx%2 == 0 {
					queryDNS(t, s.DNSAddr(), host)
				}
				return err0(nil)
			})
			if err != nil {
				t.Errorf("Confirm %d err: %v", idx, err)
			}
			results[idx] = confirmed
		}(i)
	}
	wg.Wait()

	for i := 0; i < n; i++ {
		want := i%2 == 0
		if results[i] != want {
			t.Errorf("token %d: confirmed=%v want=%v (cross-token leak)", i, results[i], want)
		}
	}
}

func err0(e error) error { return e }

func TestNew_EmptyDomain(t *testing.T) {
	if _, err := New(Config{Domain: ""}); err == nil {
		t.Fatalf("expected error for empty Domain")
	}
}
