package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// TestProbeAuthority_RetriesPastATransientChallengePage locks in a real
// live incident (2026-10-19, the real Intigriti "Halloween Store"
// challenge): under this project's own concurrent request load, a
// connection-reuse desync on the target's backend produced a one-off
// garbled/error-shaped response (the same Python http.server desync
// page already confirmed elsewhere this session) for the VERY FIRST
// probe request -- which looksLikeChallengePage correctly (and
// necessarily) treats as "not the real site" to avoid poisoning Title/
// Server/WordPress with it. Before this fix, a SINGLE unlucky sample
// was enough to report the entire host as not live, skipping the whole
// scan even though the target was (and remained) genuinely reachable.
func TestProbeAuthority_RetriesPastATransientChallengePage(t *testing.T) {
	const desyncErrorPage = `<!DOCTYPE HTML>
<html lang="en">
    <head><title>Error response</title></head>
    <body>
        <h1>Error response</h1>
        <p>Error code: 501</p>
        <p>Error code explanation: 501 - Server does not support this operation.</p>
    </body>
</html>`
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			w.WriteHeader(http.StatusNotImplemented)
			_, _ = w.Write([]byte(desyncErrorPage))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><head><title>Halloween Store</title></head><body>real content</body></html>`))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	res := ProbeAuthority(context.Background(), srv.Client(), u.Hostname(), u.Host)
	if !res.Live {
		t.Fatalf("expected the host to be reported live after retrying past the first transient challenge-page response, got Live=false, Error=%q", res.Error)
	}
	if !strings.Contains(res.Title, "Halloween Store") {
		t.Errorf("expected the REAL site's own title once the retry succeeded, got %q", res.Title)
	}
}

// TestProbeAuthority_StillReportsNotLiveWhenGenuinelyBlocked proves the
// retry doesn't over-correct: a host that's ACTUALLY behind a
// challenge/block page on every attempt (not just a one-off transient
// sample) must still correctly report not-live, not quietly loop
// forever or eventually "succeed" by accident.
func TestProbeAuthority_StillReportsNotLiveWhenGenuinelyBlocked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><head><title>Just a moment...</title></head><body>cf-browser-verification</body></html>`))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	res := ProbeAuthority(context.Background(), srv.Client(), u.Hostname(), u.Host)
	if res.Live {
		t.Fatalf("expected a host genuinely stuck behind a challenge page on every attempt to still report not-live, got Live=true, Title=%q", res.Title)
	}
}
