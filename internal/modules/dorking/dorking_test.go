package dorking

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// TestVerifyLive_ConfirmsRealSecretContent proves verifyLive genuinely
// fetches a live URL and classifies its real body -- not a guess based
// on Google's (possibly stale) cached snippet -- against a real local
// server standing in for a dork-hit host.
func TestVerifyLive_ConfirmsRealSecretContent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.env":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("DB_PASSWORD=realSecretValue123\n"))
		case "/removed-since-indexed.env":
			// Simulates Google's index being stale: the file existed
			// when crawled but is gone now.
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not found"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parsing test server URL: %v", err)
	}
	host := u.Hostname()

	kind, snippet, rawReq, exploited, _ := verifyLive(context.Background(), host, srv.URL+"/.env")
	if !exploited {
		t.Fatal("expected verifyLive to confirm the genuinely exposed .env")
	}
	if kind == "" || snippet == "" {
		t.Errorf("expected a non-empty kind/snippet, got kind=%q snippet=%q", kind, snippet)
	}
	if rawReq == "" {
		t.Error("expected a captured raw request for the confirmed hit")
	}

	_, _, rawReq2, exploited2, _ := verifyLive(context.Background(), host, srv.URL+"/removed-since-indexed.env")
	if exploited2 {
		t.Error("expected verifyLive to NOT confirm a since-removed (404) hit -- Google's stale index shouldn't be trusted alone")
	}
	if rawReq2 == "" {
		t.Error("expected a captured raw request even for a since-removed (404) hit -- the request itself is still real and replayable")
	}
}

// TestVerifyLive_RefusesOffHostURL locks in the defensive host check:
// verifyLive must never fetch a URL whose host doesn't actually match
// (or belong to a subdomain of) the host a dork query was scoped to.
func TestVerifyLive_RefusesOffHostURL(t *testing.T) {
	if _, _, rawReq, exploited, _ := verifyLive(context.Background(), "example.com", "https://attacker-controlled.test/whatever"); exploited || rawReq != "" {
		t.Error("expected verifyLive to refuse an off-host URL entirely -- no fetch, no raw request")
	}
}
