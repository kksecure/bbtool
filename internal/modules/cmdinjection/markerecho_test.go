package cmdinjection

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"bbtool/internal/htmlform"
)

// TestCandidateFormFields_ExcludesCredentialFields locks in a real,
// live-confirmed risk (2026-09-28): a page reached during the
// authenticated crawl is routinely the logged-in account's own
// edit-profile form -- candidateFormFields must never offer a
// password field, or a pre-filled email/username field, as a
// command-injection target, since overwriting either would silently
// change the scan's own login credentials mid-scan.
func TestCandidateFormFields_ExcludesCredentialFields(t *testing.T) {
	form := htmlform.Form{Inputs: []htmlform.Input{
		{Name: "host", Type: "text"},
		{Name: "password", Type: "password"},
		{Name: "email", Type: "email", Value: "bharat@example.com"},
	}}
	fields := candidateFormFields(form)
	for _, name := range fields {
		if name == "password" || name == "email" {
			t.Errorf("candidateFormFields() included credential field %q, want it excluded", name)
		}
	}
	var sawHost bool
	for _, name := range fields {
		if name == "host" {
			sawHost = true
		}
	}
	if !sawHost {
		t.Errorf("expected the ordinary 'host' field to still be testable, got %v", fields)
	}
}

// TestArithmeticConfirmed_AmbientBaselineContentNotMistakenForExecution
// locks in the baseline-exclusion guard ported from ssti/wafbypass.go's
// own identically-motivated tryPayloadFamilies check (2026-10-19
// codebase audit): a product that happens to already be present in the
// UNTOUCHED page (an order/invoice number, a tracking id -- anything
// numeric that's part of ordinary ambient content, not the result of
// real command execution) must never be mistaken for confirmed OS
// command injection just because it also shows up in the post-payload
// response.
func TestArithmeticConfirmed_AmbientBaselineContentNotMistakenForExecution(t *testing.T) {
	const expected = "12345678"
	const payload = "test; echo $((1234*5678));"
	baseline := "<html><body>Your order number is 12345678. Thank you!</body></html>"
	body := baseline // the same ambient content, unchanged by the payload

	if arithmeticConfirmed(body, expected, payload, baseline) {
		t.Error("expected ambient baseline content containing the product to NOT be reported as confirmed execution")
	}
	// Sanity check: the SAME body, with an EMPTY baseline (couldn't
	// fetch one), still confirms -- the guard must only suppress a
	// match that was ALREADY there before the payload, not every match.
	if !arithmeticConfirmed(body, expected, payload, "") {
		t.Error("expected a real match to still confirm when no baseline was available at all")
	}
	// A genuinely different baseline (the product is NOT ambient
	// content) must still confirm normally.
	if !arithmeticConfirmed(body, expected, payload, "<html><body>nothing interesting here</body></html>") {
		t.Error("expected a real match to still confirm against an unrelated baseline")
	}
}

// TestFormPostFunc_NeverSynthesizesCredentialFieldValue locks in the
// second half of the same fix: even a field NOT chosen as the target
// must never get an invented synthetic value if it's a credential
// field -- an empty password field left in the submitted form data
// would still become the account's real new password once the form is
// actually submitted.
func TestFormPostFunc_NeverSynthesizesCredentialFieldValue(t *testing.T) {
	var gotPassword string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		gotPassword = r.FormValue("password")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	form := htmlform.Form{Action: "/", Method: "POST", Inputs: []htmlform.Input{
		{Name: "host", Type: "text"},
		{Name: "password", Type: "password"}, // deliberately empty, no pre-existing value
	}}
	fetch := formPostFunc(context.Background(), srv.Client(), srv.URL, form, "host", nil)
	if _, _, _, err := fetch("test-value"); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if gotPassword != "" {
		t.Errorf("expected the empty password field to be submitted as empty (its real value), got %q -- "+
			"a non-empty synthesized value here would become the account's real password once submitted", gotPassword)
	}
}

// newFakeVulnerablePingServer simulates a real network-diagnostic
// feature that passes the "host" parameter straight into a shell
// `ping` command: if the value contains one of this package's own
// shell-arithmetic-marker injection shapes, it "runs" that too and
// reflects the real computed product in the output -- exactly what a
// real vulnerable app's command output would show.
func newFakeVulnerablePingServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		if m := findEchoedMarker(host); m != "" {
			fmt.Fprintf(w, "PING output for %s\n%s\n", host, m)
			return
		}
		fmt.Fprintf(w, "PING output for %s\nUnknown host\n", host)
	}))
}

// arithExprRe/winSetEchoRe recognize this package's own two
// arithmetic-marker injection shapes (see markerecho.go/wafbypass.go):
// Unix "$((a*b))" shell-arithmetic expansion, and cmd.exe's own
// "set /a VAR=a*b&echo %VAR%" sequence. Neither requires knowing which
// exact separator/quote-splitting/caret-obfuscation template produced
// the surrounding text -- a real shell evaluates the expression
// wherever it appears, the same way these regexes just search for it
// anywhere in the input, which is exactly what a real vulnerable
// backend's own command interpreter would do too.
var (
	arithExprRe  = regexp.MustCompile(`\$\(\((\d+)\*(\d+)\)\)`)
	winSetEchoRe = regexp.MustCompile(`set /a \w+=(\d+)\*(\d+)&echo %\w+%`)
	// exprCmdRe/winBareSetRe recognize exprArithmetic/windowsBareArithmetic's
	// own shapes (markerecho.go) -- expr's "\*" is a no-op shell escape
	// (a real shell passes a literal "*" to expr either way), and bare
	// "set /a A*B" (no "VAR=", no "&echo") is cmd.exe's own
	// print-the-expression-directly form.
	exprCmdRe    = regexp.MustCompile(`expr (\d+) \\?\* (\d+)`)
	winBareSetRe = regexp.MustCompile(`set /a (\d+)\*(\d+)$`)
)

// findEchoedMarker mimics a real shell/cmd.exe: if the input contains
// any of this package's arithmetic-marker injection shapes, "runs" it
// and returns the real computed product as a decimal string.
func findEchoedMarker(input string) string {
	if m := arithExprRe.FindStringSubmatch(input); m != nil {
		return product(m[1], m[2])
	}
	if m := winSetEchoRe.FindStringSubmatch(input); m != nil {
		return product(m[1], m[2])
	}
	if m := exprCmdRe.FindStringSubmatch(input); m != nil {
		return product(m[1], m[2])
	}
	if m := winBareSetRe.FindStringSubmatch(strings.TrimRight(input, " &")); m != nil {
		return product(m[1], m[2])
	}
	return ""
}

func product(aStr, bStr string) string {
	a, _ := strconv.Atoi(aStr)
	b, _ := strconv.Atoi(bStr)
	return strconv.Itoa(a * b)
}

// testAlphanumericOnly is a test-fixture-only copy of the character-
// stripping transformation a real (non-vulnerable) app might apply to
// a reflected value -- production code no longer needs its own copy of
// this (see TestTest_NoFindingWhenPayloadReflectedWithSpecialCharsStripped's
// doc comment for why the arithmetic-marker technique makes that
// unnecessary), but the fake server fixture below still needs to
// simulate that kind of app.
func testAlphanumericOnly(s string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, s)
}

func TestTest_ConfirmsCommandInjectionViaMarkerEcho(t *testing.T) {
	srv := newFakeVulnerablePingServer(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/ping?host=127.0.0.1", nil, nil, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "OS command injection confirmed") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a command-injection finding, got %+v", findings)
	}
	if !found.Exploited || found.Severity != SeverityCritical {
		t.Errorf("expected Exploited=true, Critical severity, got %+v", found)
	}
}

func TestTest_NoFindingOnSafeApp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "PING output: unknown host\n")
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/ping?host=127.0.0.1", nil, nil, nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a safe app, got %+v", findings)
	}
}

func TestTest_NoFindingWhenPayloadOnlyReflectedVerbatim(t *testing.T) {
	// A real, common false-positive risk: a page that reflects
	// unrecognized input verbatim (e.g. "no results for: <input>")
	// trivially contains the marker too, since it's a substring of the
	// reflected payload itself -- but no command ever actually ran.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "PING output for %s\nUnknown host\n", r.URL.Query().Get("host"))
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/ping?host=127.0.0.1", nil, nil, nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the payload is only reflected verbatim, not executed, got %+v", findings)
	}
}

func TestTest_NoFindingWhenPayloadReflectedURLEncoded(t *testing.T) {
	// Real false positive caught live against academy.survicate.com: a
	// Next.js app embeds the full current URL, %XX-encoded, into an
	// inline hydration/routing JSON blob for every request regardless
	// of which query param is set -- unrelated to any shell. Stripping
	// only the raw literal payload before checking for the marker left
	// this encoded reflection behind, misread as independent proof of
	// command execution.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<script>self.__next_f.push([1,"0:[\"urlParts\":[\"\",\"products?host=%s\"]]"])</script>`,
			url.QueryEscape(r.URL.Query().Get("host")))
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/ping?host=127.0.0.1", nil, nil, nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the payload is only reflected URL-encoded, not executed, got %+v", findings)
	}
}

func TestTest_NoFindingWhenPayloadReflectedWithSpecialCharsStripped(t *testing.T) {
	// Real false positive caught live against viezu.com (WooCommerce +
	// Yay Currency Switcher): a "current URL" hidden field
	// (yay_currency_current_url) strips every non-alphanumeric
	// character from the query string before embedding it -- no
	// encoding, just deletion, e.g. "test; echo $((1234*5678)) ;"
	// becomes "testecho12345678" verbatim, with no shell ever involved.
	// The OLD string-marker technique needed a dedicated strip for
	// exactly this (a random marker is itself alphanumeric, so it
	// would survive as a contiguous substring). The arithmetic-marker
	// technique doesn't need any such strip: stripped this way, the
	// operands' digits ("1234", "5678") just end up concatenated
	// ("12345678"), never computed into their PRODUCT
	// (7006652-shaped), so arithmeticConfirmed's plain substring check
	// against the real product naturally finds nothing here.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := r.URL.Query().Get("ip")
		fmt.Fprintf(w, `<input type="hidden" name="yay_currency_current_url" value="https://example.com?ip=%s" />`,
			testAlphanumericOnly(ip))
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?ip=test", nil, nil, nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the payload is only reflected with special characters stripped (no shell involved), got %+v", findings)
	}
}

// TestTest_NoFindingWhenPayloadReflectedWithNamedHTMLEntities is a
// direct regression test for the real false positive found live on
// gdc-tech.com's login pages (rdmaja/partnerportal/redmine subdomains,
// 2026-09-20): back_url got reflected verbatim into a hidden form
// field, HTML-escaped using the NAMED entity &quot; for a double quote
// -- e.g. PHP's htmlspecialchars() default behavior -- rather than the
// numeric &#34; Go's own html.EscapeString produces. The OLD
// string-marker technique's html-escape strip only matched the
// html.EscapeString form, so the quote-splitting WAF-bypass payload
// (the only marker-echo template containing literal quote characters)
// survived HTML-escaped as &quot;, with the marker still readable
// inside it, and false-positived as confirmed RCE. The arithmetic-
// marker technique needs no such strip at all: no HTML-escaped copy of
// the payload's own digits can ever produce the unrelated PRODUCT
// value.
func TestTest_NoFindingWhenPayloadReflectedWithNamedHTMLEntities(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backURL := r.URL.Query().Get("back_url")
		escaped := strings.ReplaceAll(backURL, `"`, "&quot;")
		fmt.Fprintf(w, `<input type="hidden" name="back_url" value="%s" />`, escaped)
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/login?back_url=https://example.com/", nil, nil, nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the payload is only reflected with named-HTML-entity escaping, not executed, got %+v", findings)
	}
}

func TestTest_ConfirmsCommandInjectionViaFormField(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		target := r.PostFormValue("target")
		if m := findEchoedMarker(target); m != "" {
			fmt.Fprintf(w, "scan result:\n%s\n", m)
			return
		}
		fmt.Fprint(w, "scan result: nothing found\n")
	}))
	defer srv.Close()

	form := htmlform.Form{
		Action: "/scan",
		Method: "POST",
		Inputs: []htmlform.Input{
			{Name: "target", Type: "text", Value: "127.0.0.1"},
		},
	}
	findings := Test(context.Background(), srv.Client(), srv.URL+"/scan", &form, nil, nil, nil)
	var found bool
	for _, f := range findings {
		if strings.Contains(f.Title, "OS command injection confirmed") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a command-injection finding via the form field, got %+v", findings)
	}
}

// TestTest_StillConfirmsWhenAnotherFieldRequiresRealisticValue locks in
// a real coverage gap: this module used to submit every OTHER field in
// the form with its raw (often blank) HTML value while only the tested
// field carried a payload. A form with a REQUIRED, format-validated
// field (an email field, say) alongside the tested one would have the
// whole request rejected by that validation before the payload's own
// injection point was ever reached. htmlform.Input.SyntheticValue now
// fills such fields with a plausible value instead of leaving them
// blank.
func TestTest_StillConfirmsWhenAnotherFieldRequiresRealisticValue(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if !strings.Contains(r.PostFormValue("contact"), "@") {
			http.Error(w, "contact must be a real email address", http.StatusBadRequest)
			return
		}
		target := r.PostFormValue("target")
		if m := findEchoedMarker(target); m != "" {
			fmt.Fprintf(w, "scan result:\n%s\n", m)
			return
		}
		fmt.Fprint(w, "scan result: nothing found\n")
	}))
	defer srv.Close()

	form := htmlform.Form{
		Action: "/scan",
		Method: "POST",
		Inputs: []htmlform.Input{
			{Name: "target", Type: "text", Value: "127.0.0.1"},
			{Name: "contact", Type: "email", Value: ""},
		},
	}
	findings := Test(context.Background(), srv.Client(), srv.URL+"/scan", &form, nil, nil, nil)
	var found bool
	for _, f := range findings {
		if strings.Contains(f.Title, "OS command injection confirmed") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a command-injection finding even with a required email field present, got %+v", findings)
	}
}
