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

// TestClassifyFinding_UnverifiedHitDowngradedToInfo locks in the FP-safe
// rule: a dork hit that verifyLive could NOT confirm (no live secret, no
// genuine fragment -- only Google's possibly-stale index asserts anything
// is there) must drop to Info and be retitled "indexed, unverified",
// never persist at its catalog High/Medium.
func TestClassifyFinding_UnverifiedHitDowngradedToInfo(t *testing.T) {
	d := dork{query: `filetype:env`, title: "Exposed .env File", severity: SeverityHigh}
	sev, title := classifyFinding(d, false, false)
	if sev != SeverityInfo {
		t.Errorf("unverified hit severity = %q, want %q", sev, SeverityInfo)
	}
	if title != "Exposed .env File (indexed, unverified)" {
		t.Errorf("unverified hit title = %q, want it retitled as indexed/unverified", title)
	}
}

// TestClassifyFinding_VerifiedHitKeepsFullSeverity locks in that a
// genuinely live-verified (Exploited:true) hit keeps its full catalog
// severity and its original title.
func TestClassifyFinding_VerifiedHitKeepsFullSeverity(t *testing.T) {
	d := dork{query: `filetype:env`, title: "Exposed .env File", severity: SeverityHigh}
	sev, title := classifyFinding(d, true, false)
	if sev != SeverityHigh {
		t.Errorf("verified hit severity = %q, want catalog %q", sev, SeverityHigh)
	}
	if title != "Exposed .env File" {
		t.Errorf("verified hit title = %q, want the unchanged catalog title", title)
	}
}

// TestClassifyFinding_UnconfirmedFragmentCappedAtLow locks in the middle
// tier: a genuine but unconfirmed live fragment is kept above the bare
// "indexed" tier but never at catalog High/Medium -- capped at Low.
func TestClassifyFinding_UnconfirmedFragmentCappedAtLow(t *testing.T) {
	d := dork{query: `filetype:env`, title: "Exposed .env File", severity: SeverityHigh}
	sev, title := classifyFinding(d, false, true)
	if sev != SeverityLow {
		t.Errorf("unconfirmed-fragment severity = %q, want %q (capped below catalog High)", sev, SeverityLow)
	}
	if title != "Exposed .env File (possible, unverified)" {
		t.Errorf("unconfirmed-fragment title = %q", title)
	}
}

// TestNoisyCatalogDorksAreInfo locks in that the inherently-noisy dork
// categories (which fire on sitemap.xml/RSS, ordinary PDFs, docs/example
// JSON mentioning "password", etc.) carry Info catalog severity, so they
// can only ever exceed Info when a direct fetch live-verifies a real
// secret.
func TestNoisyCatalogDorksAreInfo(t *testing.T) {
	noisyQueries := map[string]bool{
		`filetype:log`:       true,
		`intitle:"index of"`: true,
		`filetype:xml OR filetype:conf OR filetype:cnf OR filetype:ini`:                                true,
		`filetype:json intext:password`:                                                                true,
		`intext:"api_key" OR intext:"apikey" OR intext:"secret_key" OR intext:"aws_secret_access_key"`: true,
		`filetype:pdf intext:confidential`:                                                             true,
		`filetype:txt intext:password`:                                                                 true,
		`filetype:yml OR filetype:yaml intext:password`:                                                true,
	}
	seen := map[string]bool{}
	for _, d := range catalog {
		if noisyQueries[d.query] {
			seen[d.query] = true
			if d.severity != SeverityInfo {
				t.Errorf("noisy dork %q severity = %q, want %q", d.query, d.severity, SeverityInfo)
			}
		}
	}
	for q := range noisyQueries {
		if !seen[q] {
			t.Errorf("expected to find noisy dork %q in the catalog but didn't", q)
		}
	}
}

// TestNonNoisyHighDorkStaysHighInCatalog guards against accidentally
// flattening the genuinely high-signal dorks (filetype:env etc.) to Info:
// those must keep their catalog High so a live-verified hit is still High.
func TestNonNoisyHighDorkStaysHighInCatalog(t *testing.T) {
	for _, d := range catalog {
		if d.query == `filetype:env` {
			if d.severity != SeverityHigh {
				t.Errorf("filetype:env severity = %q, want it to stay %q", d.severity, SeverityHigh)
			}
			return
		}
	}
	t.Error("filetype:env dork not found in catalog")
}

// TestVerifyLive_RefusesOffHostURL locks in the defensive host check:
// verifyLive must never fetch a URL whose host doesn't actually match
// (or belong to a subdomain of) the host a dork query was scoped to.
func TestVerifyLive_RefusesOffHostURL(t *testing.T) {
	if _, _, rawReq, exploited, _ := verifyLive(context.Background(), "example.com", "https://attacker-controlled.test/whatever"); exploited || rawReq != "" {
		t.Error("expected verifyLive to refuse an off-host URL entirely -- no fetch, no raw request")
	}
}
