package storedxss

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"bbtool/internal/modules/apischema"
)

func testProductEndpoint() apischema.Endpoint {
	return apischema.Endpoint{Path: "/api/Products/1", Method: "PUT", BodyFields: []string{"name", "description", "price"}}
}

// newFakeProductAPI mirrors OWASP Juice Shop's own real mechanism: a
// PUT endpoint stores a product's description with NO server-side
// sanitization (models/product.ts's own setter hook), and a separate
// "/search" page -- whose raw, server-rendered HTML never contains any
// product data at all -- fetches it via a client-side XHR to
// "/api/products" and inserts it via plain innerHTML (standing in for
// Angular's bypassSecurityTrustHtml, the identical unescaped-insertion
// shape).
func newFakeProductAPI(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	description := "a perfectly ordinary product"
	mux := http.NewServeMux()
	mux.HandleFunc("/api/Products/1", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if d, ok := body["description"].(string); ok {
			description = d
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(body)
		w.Write(b)
	})
	mux.HandleFunc("/api/products", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(map[string]string{"description": description})
		w.Write(b)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><div id="results"></div>
<script>
fetch('/api/products').then(function (r) { return r.json(); }).then(function (p) {
	document.getElementById('results').innerHTML = p.description;
});
</script>
</body></html>`)
	})
	return httptest.NewServer(mux)
}

// newFakeProductAPIWithClickGatedDetails mirrors OWASP Juice Shop's
// own real restfulXssChallenge shape EXACTLY (not just the simpler
// client-side-fetch case above): the stored description never enters
// the DOM on plain page load at all -- only a "Click for more
// information about the product"-labeled, role="button" element
// (identical wording/semantics to the real product card's own
// aria-label) reveals it, standing in for Angular's MatDialog +
// bypassSecurityTrustHtml.
func newFakeProductAPIWithClickGatedDetails(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	description := "a perfectly ordinary product"
	mux := http.NewServeMux()
	mux.HandleFunc("/api/Products/1", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if d, ok := body["description"].(string); ok {
			description = d
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(body)
		w.Write(b)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		d := description
		mu.Unlock()
		// The single-quoted onclick attribute (NOT double-quoted, unlike
		// the surrounding markup) is deliberate: %q wraps d in ITS OWN
		// double quotes, which would otherwise prematurely close a
		// double-quoted onclick="..." attribute the instant d is
		// inserted here, leaking d out into raw top-level HTML (where
		// storedConfirmed's raw-body check would find it immediately,
		// without ever exercising the click-gated reveal path this test
		// exists to prove).
		fmt.Fprintf(w, `<html><body>
<div role="button" aria-label="Click for more information about the product" onclick='document.getElementById("details").innerHTML = %q'>Apple Juice</div>
<div id="details"></div>
</body></html>`, d)
	})
	return httptest.NewServer(mux)
}

// TestTestAPIEndpoint_ConfirmsStoredXSSViaReveal_ClickGatedDetailsView
// proves storedxss.TestAPIEndpoint's own
// ConfirmMarkerRenderedAfterReveal fallback actually closes this real
// gap end-to-end, not just that the lower-level xssverify method works
// in isolation: the stored, unsanitized description only ever reaches
// the live DOM after clicking a safe, read-only "more information"
// trigger -- exactly OWASP Juice Shop's own real product-details
// dialog, found live 2026-10-14.
func TestTestAPIEndpoint_ConfirmsStoredXSSViaReveal_ClickGatedDetailsView(t *testing.T) {
	srv := newFakeProductAPIWithClickGatedDetails(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testProductEndpoint(), []string{srv.URL + "/search"}, verifier, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding via the click-gated reveal fallback, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.URL != srv.URL+"/search" {
		t.Errorf("expected the finding's URL to be the page that actually rendered it (%s), got %q", srv.URL+"/search", f.URL)
	}
	// Execution IS genuinely observed here: the re-sent <img onerror>
	// execution probe is inserted into the DOM and the browser attempts to
	// load its src and fires onerror even while the detail view is still
	// gated, so this is a real, confirmed exploit -- Critical/Exploited:true.
	if !f.Exploited || f.Severity != SeverityCritical {
		t.Errorf("expected Critical/Exploited:true (the re-sent onerror probe genuinely fires), got %q/%v", f.Severity, f.Exploited)
	}
	if !strings.Contains(f.Description, "reveal") {
		t.Errorf("expected the description to honestly note the content was gated behind a reveal click, got: %s", f.Description)
	}
}

// TestTestAPIEndpoint_DOMConfirmedButNotExecuted_DowngradesToMedium locks
// in item 1's fix: when the marker is confirmed rendered as a live DOM
// element but a real execution probe is NEVER observed to run (here: no
// verifier is available to attempt re-verification at all), the finding
// must be Medium/Exploited:false, not the old structural High/true floor.
func TestTestAPIEndpoint_DOMConfirmedButNotExecuted_DowngradesToMedium(t *testing.T) {
	var mu sync.Mutex
	var stored string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/Products/1", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if d, ok := body["description"].(string); ok {
			stored = d
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/product-page", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(w, `<html><body><div>%s</div></body></html>`, stored)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// nil verifier: the marker survives unescaped (structural proof), but
	// no browser is available to observe execution -> Medium/false.
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testProductEndpoint(), []string{srv.URL + "/product-page"}, nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Exploited {
		t.Error("expected Exploited=false without a verifier to observe execution")
	}
	if f.Severity != SeverityMedium {
		t.Errorf("severity = %q, want %q", f.Severity, SeverityMedium)
	}
}

func TestTestAPIEndpoint_ConfirmsStoredXSSViaClientSideFetchRendering(t *testing.T) {
	srv := newFakeProductAPI(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testProductEndpoint(), []string{srv.URL + "/search"}, verifier, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !strings.Contains(f.Title, "JSON API endpoint") {
		t.Errorf("unexpected title: %q", f.Title)
	}
	if f.URL != srv.URL+"/search" {
		t.Errorf("expected the finding's URL to be the page that actually rendered it (%s), got %q", srv.URL+"/search", f.URL)
	}
	if !f.Exploited {
		t.Error("expected Exploited=true -- the bare-tag marker's own unescaped presence is already structural proof")
	}
}

// TestTestAPIEndpoint_NoFindingWhenProperlyEscaped is the negative
// control: a "/search" page using textContent (never innerHTML) must
// produce no finding at all.
func TestTestAPIEndpoint_NoFindingWhenProperlyEscaped(t *testing.T) {
	var mu sync.Mutex
	description := "a perfectly ordinary product"
	mux := http.NewServeMux()
	mux.HandleFunc("/api/Products/1", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if d, ok := body["description"].(string); ok {
			description = d
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/products", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(map[string]string{"description": description})
		w.Write(b)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><div id="results"></div>
<script>
fetch('/api/products').then(function (r) { return r.json(); }).then(function (p) {
	document.getElementById('results').textContent = p.description;
});
</script>
</body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testProductEndpoint(), []string{srv.URL + "/search"}, verifier, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a page that safely uses textContent, got %+v", findings)
	}
}

// TestTestAPIEndpoint_ServerRejectionProducesNoFinding confirms a 4xx
// response to the submission itself (nothing actually stored) never
// gets misreported as "checked and found nothing" -- it's correctly
// skipped instead.
func TestTestAPIEndpoint_ServerRejectionProducesNoFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testProductEndpoint(), nil, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when the server rejects the submission outright, got %+v", findings)
	}
}

func TestTestAPIEndpoint_GETMethodEndpointSkipped(t *testing.T) {
	ep := apischema.Endpoint{Path: "/api/Products/1", Method: "GET", BodyFields: []string{"description"}}
	findings := TestAPIEndpoint(context.Background(), http.DefaultClient, "http://example.invalid", ep, nil, nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected GET-method endpoints to be skipped, got %+v", findings)
	}
}

// TestTestAPIEndpoint_RawHTMLConfirmationOnDifferentPage covers the
// simpler (non-DOM) path: the marker shows up verbatim in a plain
// server-rendered page's own static HTML, no client-side fetch/render
// involved, no headless browser needed to detect it at all (nil
// verifier).
func TestTestAPIEndpoint_RawHTMLConfirmationOnDifferentPage(t *testing.T) {
	var mu sync.Mutex
	var stored string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/Products/1", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if d, ok := body["description"].(string); ok {
			stored = d
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/product-page", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(w, `<html><body><div>%s</div></body></html>`, stored)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testProductEndpoint(), []string{srv.URL + "/product-page"}, nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].URL != srv.URL+"/product-page" {
		t.Errorf("expected finding URL %s, got %q", srv.URL+"/product-page", findings[0].URL)
	}
}

// simulateNaiveAllowlistSanitizer stands in for a real single-pass
// allowlist HTML sanitizer: any plain "<tag>"-shaped marker is stripped
// outright (correct, ordinary behavior for an unrecognized tag -- this
// is deliberately NOT a vulnerability by itself). The one exception is
// the EXACT mutation wrapper TestWithSubmitter's own escalation step
// produces ("<<script></script>" + marker + ">") -- unwrapped to leave
// the marker's text surviving raw, reproducing the real, documented bug
// class (a disallowed non-text tag consumed whole, with the text
// immediately after never re-tokenized as a tag a second time) this
// package's escalation payload exists to defeat, confirmed live against
// OWASP Juice Shop's own real sanitize-html 1.4.2 default config
// (2026-10-22) before this test was written.
func simulateNaiveAllowlistSanitizer(s string) string {
	const mutationPrefix = "<<script></script>"
	if strings.HasPrefix(s, mutationPrefix) {
		return "<" + strings.TrimPrefix(s, mutationPrefix)
	}
	return regexp.MustCompile(`<[^>]*>`).ReplaceAllString(s, "")
}

// TestTestAPIEndpoint_EscalatesToMutationPayloadWhenPlainMarkerStripped
// proves the real control flow this package's mutation escalation
// depends on: a target that correctly strips the plain, un-mutated fake-
// tag marker (so a naive single-attempt check would report "not
// vulnerable") still gets caught once TestWithSubmitter retries with
// the mutation-wrapped variant of the SAME marker.
func TestTestAPIEndpoint_EscalatesToMutationPayloadWhenPlainMarkerStripped(t *testing.T) {
	var mu sync.Mutex
	var stored string
	var submissions []string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/Products/1", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if d, ok := body["description"].(string); ok {
			submissions = append(submissions, d)
			stored = simulateNaiveAllowlistSanitizer(d)
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/product-page", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(w, `<html><body><div>%s</div></body></html>`, stored)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// A single-field endpoint (not testProductEndpoint()'s 3 fields) --
	// this test asserts an EXACT submission count/sequence, which only
	// the targeted field itself should ever produce.
	ep := apischema.Endpoint{Path: "/api/Products/1", Method: "PUT", BodyFields: []string{"description"}}
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, ep, []string{srv.URL + "/product-page"}, nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding once the mutation payload is tried, got %d: %+v", len(findings), findings)
	}
	if findings[0].URL != srv.URL+"/product-page" {
		t.Errorf("expected finding URL %s, got %q", srv.URL+"/product-page", findings[0].URL)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(submissions) != 2 {
		t.Fatalf("expected exactly 2 submissions (plain, then mutated), got %d: %+v", len(submissions), submissions)
	}
	if strings.Contains(submissions[0], "<script>") {
		t.Errorf("expected the FIRST submission to be the plain marker with no mutation wrapper, got %q", submissions[0])
	}
	if !strings.HasPrefix(submissions[1], "<<script></script>") {
		t.Errorf("expected the SECOND submission to be the mutation-wrapped marker, got %q", submissions[1])
	}
}

// TestTestAPIEndpoint_NoEscalationNeededWhenPlainMarkerAlreadyFound is
// the negative control: when the plain marker already survives (no
// sanitizer stripping it), exactly ONE submission happens -- the
// escalation must never fire (and never overwrite a perfectly good
// first finding) when it isn't needed.
func TestTestAPIEndpoint_NoEscalationNeededWhenPlainMarkerAlreadyFound(t *testing.T) {
	var mu sync.Mutex
	var stored string
	var submissions int
	mux := http.NewServeMux()
	mux.HandleFunc("/api/Products/1", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if r.Method == http.MethodPut {
			// Only a real submission counts -- TestWithSubmitter's own
			// check loop also GETs this same findingURL as its own
			// first check page, which must never be mistaken for a
			// second submission attempt.
			submissions++
		}
		if d, ok := body["description"].(string); ok {
			stored = d
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/product-page", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(w, `<html><body><div>%s</div></body></html>`, stored)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/api/Products/1", Method: "PUT", BodyFields: []string{"description"}}
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, ep, []string{srv.URL + "/product-page"}, nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}

	mu.Lock()
	defer mu.Unlock()
	if submissions != 1 {
		t.Errorf("expected exactly 1 submission (no escalation needed), got %d", submissions)
	}
}
