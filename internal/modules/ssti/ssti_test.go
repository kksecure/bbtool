package ssti

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// evalExpressionRe matches any of this package's payload shapes and
// captures the two operands -- used by the fake target server below to
// actually evaluate an injected expression (genuinely multiplying the
// two numbers), the same way a real vulnerable template engine would,
// rather than just canned-string-matching bbtool's own payloads.
var evalExpressionRe = regexp.MustCompile(`\{\{(\d+)\*(\d+)\}\}|\$\{(\d+)\*(\d+)\}|<%=\s*(\d+)\*(\d+)\s*%>|#set\(\$\w+=(\d+)\*(\d+)\)\$\w+|#\{(\d+)\*(\d+)\}|\{(\d+)\*(\d+)\}`)

func evalIfExpression(value string) (string, bool) {
	m := evalExpressionRe.FindStringSubmatch(value)
	if m == nil {
		return value, false
	}
	for i := 1; i+1 < len(m); i += 2 {
		if m[i] != "" {
			a, _ := strconv.Atoi(m[i])
			b, _ := strconv.Atoi(m[i+1])
			return strconv.Itoa(a * b), true
		}
	}
	return value, false
}

// newFakeTarget builds a real HTTP server with one query-param
// reflection endpoint and one form endpoint. vulnerable controls
// whether it actually evaluates a recognized template expression
// (mirroring a real templating engine) or echoes it back as inert
// text (mirroring a properly-escaping app).
func newFakeTarget(t *testing.T, vulnerable bool) *httptest.Server {
	t.Helper()
	render := func(w http.ResponseWriter, value string) {
		if vulnerable {
			out, _ := evalIfExpression(value)
			fmt.Fprintf(w, "<html><body>Result: %s</body></html>", out)
			return
		}
		fmt.Fprintf(w, "<html><body>Result: %s</body></html>", value)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		render(w, r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/contact", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			r.ParseForm()
			render(w, r.FormValue("message"))
			return
		}
		fmt.Fprint(w, `<form action="/contact" method="POST"><input type="text" name="name" value="Guest"><textarea name="message"></textarea><input type="submit" value="Send"></form>`)
	})
	return httptest.NewServer(mux)
}

// TestTestQueryParams_NoFindingWhenMarkerCoincidentallyOnEveryPage
// covers a real risk this package's own doc comment now calls out: the
// marker is just a bare 3-4 digit decimal substring, and a real page
// (a product listing with prices/SKUs/stock counts, say) can contain
// that exact digit run already, with no injection ever having
// happened. Simulates that by having the target always print a fixed
// "SKU-1234"-shaped number in its response regardless of the query
// value -- the marker "1234" would satisfy a bare substring check on
// the test response, but must NOT be reported since the real,
// unmodified baseline page contains the identical text.
func TestTestQueryParams_NoFindingWhenMarkerCoincidentallyOnEveryPage(t *testing.T) {
	const coincidentalMarker = "1234"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>Item SKU-%s. You searched: %s</body></html>", coincidentalMarker, r.URL.Query().Get("q"))
	}))
	defer srv.Close()

	pageURL := srv.URL + "/search?q=hello"
	baselineResp, err := http.Get(pageURL)
	if err != nil {
		t.Fatalf("fetching baseline: %v", err)
	}
	defer baselineResp.Body.Close()
	rawBaseline, err := io.ReadAll(baselineResp.Body)
	if err != nil {
		t.Fatalf("reading baseline body: %v", err)
	}
	baselineBody := string(rawBaseline)

	client := newClient(context.Background())
	findings := testQueryParams(context.Background(), client, pageURL, 2, 617, coincidentalMarker, baselineBody, false, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the marker already appears in the real baseline page, got %+v", findings)
	}
}

// TestTestQueryParams_NoFindingWhenMarkerDriftsInAfterStaleBaseline is
// the regression test for a real false positive (2026-10-04,
// help.slice.bank.in's "matchcase" query parameter, a front-end-only
// Zendesk/Freshdesk search-widget flag never passed to any template
// engine): baselineBody here is a snapshot taken ONCE, well before this
// field's own attempts run (the real caller fetches it once per page,
// before the page's entire check battery starts) -- it genuinely did
// NOT contain the marker at snapshot time. But by the time this
// parameter's requests went out, unrelated ambient page content (here
// simulated as a value that is simply always present in every live
// response, regardless of query input) had drifted to coincidentally
// contain the exact same digits, and did so consistently across every
// request including the "reproduce on a second request" check --
// passing both of the pre-existing guards even though the server never
// evaluates anything. Unlike the sibling test above, the server here
// prints the marker unconditionally (never echoing the query value at
// all), so only the control-request check (send an inert, non-payload
// value and confirm the marker is still absent) catches it.
func TestTestQueryParams_NoFindingWhenMarkerDriftsInAfterStaleBaseline(t *testing.T) {
	const driftedMarker = "3149"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>trending id %s</body></html>", driftedMarker)
	}))
	defer srv.Close()

	pageURL := srv.URL + "/?matchcase=1"
	// Stale baseline: genuinely does not contain driftedMarker, exactly
	// as it would not have at the real snapshot time in the live
	// incident -- the bug is that ambient content changed AFTER this
	// was captured, not that this capture was wrong.
	const staleBaselineBody = "<html><body>trending id 0000</body></html>"

	client := newClient(context.Background())
	findings := testQueryParams(context.Background(), client, pageURL, 47, 67, driftedMarker, staleBaselineBody, false, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the marker is ambient/cached content unrelated to the payload (even though it's absent from the stale baseline snapshot), got %+v", findings)
	}
}

func TestTest_FindsSSTIInQueryParam(t *testing.T) {
	srv := newFakeTarget(t, true)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true")
	}
	if !strings.Contains(findings[0].Title, "query parameter q") {
		t.Errorf("unexpected title: %q", findings[0].Title)
	}
	if findings[0].RawRequest == "" {
		t.Error("expected a captured raw request")
	}
}

func TestTest_NoFindingAgainstProperlyEscapingServer(t *testing.T) {
	srv := newFakeTarget(t, false)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", false, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a properly-escaping server, got %+v", findings)
	}
}

func TestTest_FindsSSTIInFormField(t *testing.T) {
	srv := newFakeTarget(t, true)
	defer srv.Close()

	body := `<form action="/contact" method="POST"><input type="text" name="name" value="Guest"><textarea name="message"></textarea><input type="submit" value="Send"></form>`
	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/contact", body, false, nil)
	if len(findings) == 0 {
		t.Fatal("expected at least 1 finding")
	}
	found := false
	for _, f := range findings {
		if strings.Contains(f.Title, "field message") || strings.Contains(f.Title, "field name") {
			found = true
		}
		if f.RawRequest == "" {
			t.Errorf("finding %q has no captured raw request", f.Title)
		}
	}
	if !found {
		t.Errorf("expected a finding naming the vulnerable field, got %+v", findings)
	}
}

// TestTest_SynthesizesRealisticValueForOtherRequiredFields locks in a
// real coverage gap: every OTHER form field used to be submitted with
// its own blank default value, so a form with a required, format-
// validated field would have the whole request rejected before the
// payload's own field was ever reached. SyntheticValue() now fills it
// with a realistic value instead of leaving it blank.
func TestTest_SynthesizesRealisticValueForOtherRequiredFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.FormValue("contact_email") == "" {
			fmt.Fprint(w, "rejected: contact_email is required")
			return
		}
		out, _ := evalIfExpression(r.FormValue("message"))
		fmt.Fprintf(w, "<html><body>Result: %s</body></html>", out)
	}))
	defer srv.Close()

	body := `<form action="/contact" method="POST">
		<textarea name="message"></textarea>
		<input type="email" name="contact_email">
	</form>`
	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/contact", body, false, nil)
	if len(findings) == 0 {
		t.Fatal("expected at least 1 finding once contact_email is synthesized non-empty (the server rejects the whole request otherwise)")
	}
}

func TestEvalExpressionRe_MatchesEveryPayloadFamily(t *testing.T) {
	for _, fam := range payloadFamilies {
		payload := fam.build(7, 6)
		result, matched := evalIfExpression(payload)
		if !matched {
			t.Errorf("family %q: payload %q did not match the fixture's evaluator", fam.name, payload)
			continue
		}
		if result != "42" {
			t.Errorf("family %q: payload %q evaluated to %q, want 42", fam.name, payload, result)
		}
	}
}
