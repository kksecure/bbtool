package imagessrf

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeConfirmer is a minimal oob.Confirmer stand-in: it records whether
// send was invoked (so a test can prove Check never even attempts the
// OOB round-trip when the cheap route-existence gate fails) and lets a
// test control whether the simulated callback "arrived".
type fakeConfirmer struct {
	shouldConfirm bool
	detail        string
	sendCalled    bool
	sendErr       error
}

func (f *fakeConfirmer) Confirm(ctx context.Context, send func(host string) error) (bool, string, error) {
	f.sendCalled = true
	f.sendErr = send("fake-collaborator.bbtool.invalid")
	return f.shouldConfirm, f.detail, nil
}

func nextImageServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/_next/image") {
			// A real Next.js optimizer answers SOMETHING other than a
			// plain 404 for its own route -- here, simulate it actually
			// attempting (and "succeeding" at, for test purposes) the
			// outbound fetch.
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
}

func noImageOptimizerServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
}

func TestCheck_ConfirmedSSRFViaOOB(t *testing.T) {
	srv := nextImageServer(t)
	defer srv.Close()

	confirmer := &fakeConfirmer{shouldConfirm: true, detail: "HTTP GET from 203.0.113.5 at 2026-10-07T00:00:00Z"}
	findings := Check(context.Background(), srv.URL, confirmer, nil)

	if !confirmer.sendCalled {
		t.Fatal("expected Check to attempt the OOB callback once the route-existence gate passed")
	}
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 confirmed finding, got %d", len(findings))
	}
	f := findings[0]
	if !f.Exploited {
		t.Error("expected Exploited=true for an OOB-confirmed SSRF")
	}
	if f.Severity != SeverityCritical {
		t.Errorf("expected Severity=%s, got %s", SeverityCritical, f.Severity)
	}
	if !strings.Contains(f.Title, "CVE-2026-94483") {
		t.Errorf("expected title to reference CVE-2026-94483, got %q", f.Title)
	}
	if !strings.Contains(f.Evidence, confirmer.detail) {
		t.Errorf("expected evidence to carry the real interaction detail, got %q", f.Evidence)
	}
}

func TestCheck_NoFindingWhenRouteMissing(t *testing.T) {
	srv := noImageOptimizerServer(t)
	defer srv.Close()

	confirmer := &fakeConfirmer{shouldConfirm: true, detail: "should never be reached"}
	findings := Check(context.Background(), srv.URL, confirmer, nil)

	if confirmer.sendCalled {
		t.Error("expected Check to never attempt the OOB callback when /_next/image doesn't exist at all")
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings when the route doesn't exist, got %d", len(findings))
	}
}

func TestCheck_NoFindingWhenConfirmerNil(t *testing.T) {
	srv := nextImageServer(t)
	defer srv.Close()

	findings := Check(context.Background(), srv.URL, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings with a nil confirmer (never guess SSRF from status alone), got %d", len(findings))
	}
}

func TestCheck_NoFindingWhenOOBNeverArrives(t *testing.T) {
	srv := nextImageServer(t)
	defer srv.Close()

	confirmer := &fakeConfirmer{shouldConfirm: false}
	findings := Check(context.Background(), srv.URL, confirmer, nil)

	if !confirmer.sendCalled {
		t.Fatal("expected Check to attempt the OOB callback")
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings when no real interaction was observed, got %d", len(findings))
	}
}
