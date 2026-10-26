package storedxss

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"bbtool/internal/htmlform"
)

// TestTestableFields_ExcludesCredentialFields locks in a real,
// live-confirmed risk (2026-09-28): a page reached during the
// authenticated crawl is routinely the logged-in account's own
// edit-profile/change-password form -- testableFields must never offer
// its password field, or a pre-filled email/username field, as a
// stored-XSS injection target, since overwriting either would silently
// change the scan's own login credentials mid-scan.
func TestTestableFields_ExcludesCredentialFields(t *testing.T) {
	form := htmlform.Form{Inputs: []htmlform.Input{
		{Name: "bio", Type: "textarea"},
		{Name: "password", Type: "password"},
		{Name: "new_password", Type: "password"}, // empty -- still excluded unconditionally
		{Name: "email", Type: "email", Value: "bharat@example.com"},
		{Name: "username", Type: "text", Value: "bharat"},
		{Name: "contact_email", Type: "email"}, // empty -- a genuinely unrelated/blank field, still testable
	}}
	fields := testableFields(form)
	for _, name := range fields {
		if name == "password" || name == "new_password" || name == "email" || name == "username" {
			t.Errorf("testableFields() included credential field %q, want it excluded", name)
		}
	}
	var sawBio, sawContactEmail bool
	for _, name := range fields {
		if name == "bio" {
			sawBio = true
		}
		if name == "contact_email" {
			sawContactEmail = true
		}
	}
	if !sawBio || !sawContactEmail {
		t.Errorf("expected ordinary/empty non-credential fields to still be testable, got %v", fields)
	}
}

// TestBuildSubmissionData_NeverSynthesizesCredentialFieldValue locks in
// a real, live-confirmed gap (2026-09-28 re-audit): testableFields
// already excludes a credential field from being CHOSEN as the target,
// but buildSubmissionData is the SEPARATE function that actually builds
// the submitted request data for every OTHER (bystander) field on the
// SAME form -- it had no guard of its own at all, so an empty password
// field alongside whatever field is actually under test still got
// SyntheticValue()'s literal test string written into it and submitted,
// which is exactly the account-credential-overwrite risk the fix was
// supposed to close everywhere.
func TestBuildSubmissionData_NeverSynthesizesCredentialFieldValue(t *testing.T) {
	form := htmlform.Form{Inputs: []htmlform.Input{
		{Name: "bio", Type: "textarea"},
		{Name: "password", Type: "password"}, // empty -- the dangerous case
	}}
	data, found := buildSubmissionData(form, "bio", "<script>alert(1)</script>")
	if !found {
		t.Fatal("expected the target field to be found")
	}
	if data.Get("password") != "" {
		t.Errorf("expected the empty password field to be submitted as empty (its real value), got %q -- "+
			"a non-empty synthesized value here would become the account's real password once submitted", data.Get("password"))
	}
}

// newFakeGuestbook builds a real guestbook: POST /post stores a
// message, GET /view renders every stored message. vulnerable
// controls whether /view HTML-escapes stored messages (a properly-
// written app) or writes them verbatim (a real stored-XSS bug).
func newFakeGuestbook(t *testing.T, vulnerable bool) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var messages []string

	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		mu.Lock()
		messages = append(messages, r.FormValue("message"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprint(w, "<html><body><h1>Guestbook</h1>")
		for _, m := range messages {
			if vulnerable {
				fmt.Fprintf(w, "<p>%s</p>", m)
			} else {
				fmt.Fprintf(w, "<p>%s</p>", htmlEscape(m))
			}
		}
		fmt.Fprint(w, "</body></html>")
	})
	return httptest.NewServer(mux)
}

// newFakeStoredDOMXSSGuestbook models PortSwigger's own "Stored DOM
// XSS" lab shape: /view's own initial HTML response NEVER contains any
// stored message at all -- only a <script> that fetches /api/messages
// (a separate JSON API call) and joins the results straight into
// innerHTML, unsanitized, once the page has already loaded. A plain
// HTTP client (or storedConfirmed's own raw-HTML-source check) can
// never see this: the vulnerable rendering only ever happens inside a
// real browser, after the page's own JS runs.
func newFakeStoredDOMXSSGuestbook(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var messages []string
	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		mu.Lock()
		messages = append(messages, r.FormValue("message"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/messages", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(messages)
		w.Write(b)
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><div id="out"></div>
<script>
fetch('/api/messages').then(function (r) { return r.json(); }).then(function (msgs) {
	var html = '';
	msgs.forEach(function (m) { html += m; });
	document.getElementById('out').innerHTML = html;
});
</script>
</body></html>`)
	})
	return httptest.NewServer(mux)
}

// TestTest_ConfirmsStoredDOMXSSViaClientSideFetch locks in the fallback
// added specifically for PortSwigger's "Stored DOM XSS" lab: the
// baseline marker never appears in /view's raw HTML source at all
// (storedConfirmed correctly finds nothing there), but a real browser
// loading /view fetches /api/messages client-side and renders the
// stored marker into the live DOM anyway --
// xssverify.ConfirmMarkerRendered must catch this via a real,
// document.getElementsByTagName-based DOM check.
func TestTest_ConfirmsStoredDOMXSSViaClientSideFetch(t *testing.T) {
	srv := newFakeStoredDOMXSSGuestbook(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", guestbookForm, []string{srv.URL + "/view"}, verifier, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "Stored DOM-based Cross-Site Scripting") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a Stored DOM-based XSS finding via client-side fetch rendering, got: %+v", findings)
	}
	if !found.Exploited {
		t.Error("expected Exploited=true -- a real, live DOM element is already deterministic proof")
	}
	if found.Severity != SeverityCritical {
		t.Errorf("severity = %q, want %q", found.Severity, SeverityCritical)
	}
	if found.URL != srv.URL+"/view" {
		t.Errorf("expected the finding's URL to be the page that actually rendered it (%s), got %q", srv.URL+"/view", found.URL)
	}
}

// TestTest_NoStoredDOMXSSFindingWhenClientSideRenderingIsSafe is the
// negative control: a page whose client-side fetch handler treats the
// stored value as plain text (textContent, never innerHTML) must
// produce no Stored DOM XSS finding.
func TestTest_NoStoredDOMXSSFindingWhenClientSideRenderingIsSafe(t *testing.T) {
	var mu sync.Mutex
	var messages []string
	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		mu.Lock()
		messages = append(messages, r.FormValue("message"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/messages", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(messages)
		w.Write(b)
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><div id="out"></div>
<script>
fetch('/api/messages').then(function (r) { return r.json(); }).then(function (msgs) {
	var text = '';
	msgs.forEach(function (m) { text += m; });
	document.getElementById('out').textContent = text;
});
</script>
</body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", guestbookForm, []string{srv.URL + "/view"}, verifier, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "Stored DOM-based Cross-Site Scripting") {
			t.Errorf("expected no Stored DOM XSS finding when the client-side handler only ever uses textContent, got: %+v", f)
		}
	}
}

// newFakeStoredDOMXSSGuestbookStrippingOnerror is
// newFakeStoredDOMXSSGuestbook's sibling, but its client-side renderer
// strips any "onerror" text before inserting via innerHTML -- a
// realistic, if incomplete, client-side sanitizer that neutralizes an
// event-handler-based execution probe while leaving an unknown,
// hyphenated custom-element tag name completely untouched (it isn't
// "onerror"-shaped at all). This is the fixture for the fix-#3
// regression test below: the marker still renders as a real, live DOM
// element (ConfirmMarkerRendered still finds it -- proving the
// injection point is real and unescaped), but the follow-up execution
// probe genuinely cannot fire here, so this must downgrade to
// Medium/Exploited:false rather than the old, unconditional
// Critical/Exploited:true from DOM presence alone.
func newFakeStoredDOMXSSGuestbookStrippingOnerror(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var messages []string
	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		mu.Lock()
		messages = append(messages, r.FormValue("message"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/messages", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(messages)
		w.Write(b)
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><div id="out"></div>
<script>
fetch('/api/messages').then(function (r) { return r.json(); }).then(function (msgs) {
	var html = '';
	msgs.forEach(function (m) { html += m.replace(/onerror/gi, ''); });
	document.getElementById('out').innerHTML = html;
});
</script>
</body></html>`)
	})
	return httptest.NewServer(mux)
}

// TestTest_StoredDOMXSSDowngradesToMediumWhenExecutionCannotBeConfirmed
// is the direct fix-#3 regression test: DOM presence of the marker
// alone (proving the injection point exists and isn't escaped/stripped)
// must NOT be enough for Critical/Exploited:true on its own anymore --
// an independent execution-probe confirmation is required, matching the
// sibling raw-HTML-source path's own discipline. Against
// newFakeStoredDOMXSSGuestbookStrippingOnerror, the marker still renders
// in the live DOM (so a Stored DOM XSS finding IS still expected), but
// the follow-up img-onerror execution probe genuinely can't fire (its
// own "onerror" text gets stripped) -- so this must downgrade to
// Medium/Exploited:false rather than the old unconditional Critical.
func TestTest_StoredDOMXSSDowngradesToMediumWhenExecutionCannotBeConfirmed(t *testing.T) {
	srv := newFakeStoredDOMXSSGuestbookStrippingOnerror(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", guestbookForm, []string{srv.URL + "/view"}, verifier, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "Stored DOM-based Cross-Site Scripting") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a Stored DOM-based XSS finding via client-side fetch rendering (the marker itself still renders), got: %+v", findings)
	}
	if found.Exploited {
		t.Error("expected Exploited=false -- the onerror-stripping renderer genuinely prevents the execution probe from firing")
	}
	if found.Severity != SeverityMedium {
		t.Errorf("severity = %q, want %q -- DOM presence alone must no longer be enough for Critical", found.Severity, SeverityMedium)
	}
}

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

var guestbookForm = htmlform.Form{
	Action: "/post",
	Method: "POST",
	Inputs: []htmlform.Input{
		{Name: "message", Type: "textarea", Value: ""},
	},
}

// newFakeHydrationGuestbook simulates a real production false-positive
// risk: a Next.js-style app that embeds the FULL stored profile/message
// state as JSON/JS text (not HTML) into an inline hydration <script>
// blob on every render, alongside a properly-escaping visible HTML
// rendering of the same content. The stored marker DOES appear
// verbatim in the response, but only inside the <script> block -- never
// parsed as markup -- so this must NOT be reported as confirmed stored
// XSS.
//
// Encoding the JSON with json.HTMLEscape (Go's %q alone does NOT escape
// "<"/">" -- a stored value containing a literal "</script>" would
// otherwise close this very block early, exactly the same real bug the
// script-context-breakout technique targets, just reached through JSON
// serialization instead of raw string concatenation) is what makes this
// fixture a genuine negative control instead of an accidentally-
// vulnerable one; this is the same real mitigation Go's html/template
// and Django's json_script use.
func newFakeHydrationGuestbook(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var messages []string

	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		mu.Lock()
		messages = append(messages, r.FormValue("message"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body><h1>Guestbook</h1>")
		for _, m := range messages {
			fmt.Fprintf(w, "<p>%s</p>", htmlEscape(m)) // properly escaped, visible rendering
		}
		payload, _ := json.Marshal(map[string]any{"props": map[string]any{"messages": messages}})
		var buf bytes.Buffer
		json.HTMLEscape(&buf, payload) // escapes "<"/">"/"&" to < etc, the real fix for JSON-in-<script> breakout
		fmt.Fprintf(w, `<script id="__NEXT_DATA__" type="application/json">%s</script></body></html>`, buf.String())
	})
	return httptest.NewServer(mux)
}

func TestTest_NoFindingWhenMarkerOnlyInsideScriptBlock(t *testing.T) {
	srv := newFakeHydrationGuestbook(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", guestbookForm, []string{srv.URL + "/view"}, nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the marker only survives inside an inert <script> hydration blob, got %+v", findings)
	}
}

func TestTest_FindsStoredXSSOnDifferentPage(t *testing.T) {
	srv := newFakeGuestbook(t, true)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", guestbookForm, []string{srv.URL + "/view"}, verifier, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a headless-execution-confirmed stored XSS")
	}
	if findings[0].URL != srv.URL+"/view" {
		t.Errorf("expected the finding to point at /view (where the marker was actually found), got %q", findings[0].URL)
	}
	if findings[0].RawRequest == "" {
		t.Error("expected a captured raw request for the page that revealed the stored marker")
	}
	if !strings.Contains(findings[0].RawRequest, "GET /view") {
		t.Errorf("expected the raw request to be the GET to /view, got: %q", findings[0].RawRequest)
	}
}

// namedSignSubmitGateForm/newFakeSubmitGatedGuestbook model DVWA's own
// Stored XSS ("Guestbook") page shape exactly:
// github.com/digininja/DVWA/blob/master/vulnerabilities/xss_s/source/low.php
// gates the whole INSERT on `isset($_POST['btnSign'])` -- a real,
// named submit button, not just "any POST" -- the same shape as
// exec.php's `isset($_POST['Submit'])` gate that caused a real,
// live-caught bug in the cmdinjection package earlier this session
// (a confirmed finding never even reaching the vulnerable code path
// because the submit button's own name=value pair was missing from
// the request). This is a regression test for storedxss's OWN
// equivalent code path -- an audit found buildSubmissionData already
// handles it correctly (it loops ALL form.Inputs, submit type
// included, and SyntheticValue() preserves a submit button's real
// value unchanged), but nothing previously locked that in for this
// package specifically, so a future change here could silently
// reintroduce the exact bug class already paid for once.
var signSubmitGateForm = htmlform.Form{
	Action: "/post",
	Method: "POST",
	Inputs: []htmlform.Input{
		{Name: "txtName", Type: "text", Value: ""},
		{Name: "mtxMessage", Type: "textarea", Value: ""},
		{Name: "btnSign", Type: "submit", Value: "Sign Guestbook"},
	},
}

func newFakeSubmitGatedGuestbook(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var messages []string
	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Method != http.MethodPost || r.PostFormValue("btnSign") == "" {
			// Exactly DVWA's own low.php: no INSERT at all without the
			// named submit button present in the POST body.
			w.WriteHeader(http.StatusOK)
			return
		}
		mu.Lock()
		messages = append(messages, r.FormValue("mtxMessage"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprint(w, "<html><body><h1>Guestbook</h1>")
		for _, m := range messages {
			fmt.Fprintf(w, "<p>%s</p>", m)
		}
		fmt.Fprint(w, "</body></html>")
	})
	return httptest.NewServer(mux)
}

// newFakeStrictBystanderFieldGuestbook simulates a real, generic shape:
// a guestbook whose OPTIONAL "VerificationCode" field, if present at
// all, must be purely numeric -- reject (400) otherwise. Left
// completely empty, the field is skipped entirely and the post
// succeeds. buildSubmissionData's own realistic bystanderValue() has
// no semantic pattern for a field named "VerificationCode" (an
// unrecognized text field), so it falls through to the literal
// default "test" -- non-numeric, so a FULLY realistic submission gets
// REJECTED before the "message" field's own payload is ever stored at
// all, while buildSparseSubmissionData's empty value sails through.
var verificationCodeDigitsRe = regexp.MustCompile(`^[0-9]*$`)

func newFakeStrictBystanderFieldGuestbook(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var messages []string
	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if !verificationCodeDigitsRe.MatchString(r.FormValue("VerificationCode")) {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, "VerificationCode must be numeric")
			return
		}
		mu.Lock()
		messages = append(messages, r.FormValue("message"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprint(w, "<html><body><h1>Guestbook</h1>")
		for _, m := range messages {
			fmt.Fprintf(w, "<p>%s</p>", m)
		}
		fmt.Fprint(w, "</body></html>")
	})
	return httptest.NewServer(mux)
}

var strictBystanderGuestbookForm = htmlform.Form{
	Action: "/post",
	Method: "POST",
	Inputs: []htmlform.Input{
		{Name: "VerificationCode", Type: "text", Value: ""},
		{Name: "message", Type: "text", Value: ""},
	},
}

// TestTest_RetriesWithEmptyBystanderFieldsWhenRealisticValuesGetRejected
// is the real fix behind a live-caught gap (2026-10-08, sipower.us --
// see reflectedxss's own identical fix for the full real-world
// investigation): buildSubmissionData's own realistic bystanderValue()
// strategy was this package's ONLY one -- a server that rejects a
// fully realistic submission for a reason the generic heuristic can't
// anticipate (here: an unrelated optional field that must be numeric
// IF present, but buildSubmissionData always fills it with something)
// meant the genuinely-storable "message" field's payload was NEVER
// actually submitted successfully at all, no matter how unescaped its
// own storage path really was.
func TestTest_RetriesWithEmptyBystanderFieldsWhenRealisticValuesGetRejected(t *testing.T) {
	srv := newFakeStrictBystanderFieldGuestbook(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", strictBystanderGuestbookForm, []string{srv.URL + "/view"}, verifier, nil)
	if len(findings) == 0 {
		t.Fatal("expected a stored-XSS finding via the sparse-bystander-field fallback, got none -- the realistic " +
			"bystander value for VerificationCode ('test', non-numeric) gets the whole submission rejected, and " +
			"only the empty-bystander-field retry ever reaches actual storage")
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a headless-execution-confirmed stored XSS")
	}
}

func TestTest_ConfirmsStoredXSSAgainstDVWAShapedSubmitGate(t *testing.T) {
	srv := newFakeSubmitGatedGuestbook(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", signSubmitGateForm, []string{srv.URL + "/view"}, verifier, nil)
	if len(findings) == 0 {
		t.Fatal("expected a stored-XSS finding against a DVWA-shaped Submit-gated guestbook, got none -- the submit " +
			"button's own name=value pair is likely missing from the submitted request, so the gate never opens " +
			"and the payload never actually reaches storage")
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a headless-execution-confirmed stored XSS")
	}
}

// scriptTagOnlyFilterRe mirrors a real, documented filter shape --
// github.com/digininja/DVWA/blob/master/vulnerabilities/xss_s/source/high.php's
// own regex on its "name" field: strips any tag whose name loosely
// matches s-c-r-i-p-t letter by letter (`preg_replace('/<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i', ”, $name)`),
// while applying NO other check at all -- htmlspecialchars only runs on
// the OTHER field ("message"), never this one. Confirmed against
// DVWA's own published source, not guessed.
var scriptTagOnlyFilterRe = regexp.MustCompile(`(?i)<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t`)

// newFakeScriptTagOnlyFilteredGuestbook simulates that exact filter
// shape: a bare marker tag, or any tag/event-handler NOT shaped like
// "<...script", survives completely unescaped -- but a real
// "<script>...</script>" execution probe gets silently stripped, even
// though the field is otherwise wide open.
func newFakeScriptTagOnlyFilteredGuestbook(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var names []string
	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		name := scriptTagOnlyFilterRe.ReplaceAllString(r.FormValue("name"), "")
		mu.Lock()
		names = append(names, name)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprint(w, "<html><body><h1>Guestbook</h1>")
		for _, n := range names {
			fmt.Fprintf(w, "<p>%s</p>", n)
		}
		fmt.Fprint(w, "</body></html>")
	})
	return httptest.NewServer(mux)
}

var scriptFilteredGuestbookForm = htmlform.Form{
	Action: "/post",
	Method: "POST",
	Inputs: []htmlform.Input{
		{Name: "name", Type: "text", Value: ""},
	},
}

// TestTest_EscalatesToCriticalViaNonScriptExecProbeWhenScriptTagIsFiltered
// locks in a real, live-caught bug (2026-09-30, a real DVWA "High"
// security-level stored-XSS target): the baseline marker correctly
// proved the field completely unescaped (a bare tag survives), but
// re-verification used to try ONLY a "<script>...</script>" execution
// probe -- which this exact, real filter shape strips, even though it
// leaves every other tag/event-handler completely untouched -- so a
// fully real, exploitable bug was permanently stuck at
// Severity:Medium/Exploited:false, for a reason that has nothing to do
// with whether it actually executes. deriveExecPayloads/
// reverifyExecution must fall through to xssverify's OTHER candidate
// shapes (img/onerror, svg/onload, ...) and report Critical/
// Exploited:true once one of them gets through -- proven here against
// the filter's own exact regex, not a guess at what it might do.
func TestTest_EscalatesToCriticalViaNonScriptExecProbeWhenScriptTagIsFiltered(t *testing.T) {
	srv := newFakeScriptTagOnlyFilteredGuestbook(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	// Sanity-check the fixture's own premise first: a real "<script>"
	// probe really does get stripped by this exact filter, or this test
	// would prove nothing about the fallback specifically.
	stripped := scriptTagOnlyFilterRe.ReplaceAllString("<script>window.x=true</script>", "")
	if strings.Contains(stripped, "script") {
		t.Fatalf("test setup issue: expected the fixture's own filter to strip a real <script> tag, got %q", stripped)
	}

	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", scriptFilteredGuestbookForm, []string{srv.URL + "/view"}, verifier, nil)
	if len(findings) == 0 {
		t.Fatal("expected a stored-XSS finding via the non-script execution-probe fallback, got none")
	}
	if !findings[0].Exploited || findings[0].Severity != SeverityCritical {
		t.Errorf("expected Severity:Critical/Exploited:true once a non-script probe confirmed real execution, got %+v", findings[0])
	}
}

func TestTest_NoFindingWhenProperlyEscaped(t *testing.T) {
	srv := newFakeGuestbook(t, false)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", guestbookForm, []string{srv.URL + "/view"}, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a properly-escaping app, got %+v", findings)
	}
}

// TestStoredConfirmed_UnquotedAttributeValueIsNotRealContext locks in a
// real false-positive gap, the same one already fixed for reflectedxss's
// identical helper: an UNQUOTED attribute value is terminated by the
// first unescaped ">", so a bare marker landing right after
// "attrname=" with no quote in between never opens a new element -- the
// marker's own trailing ">" closes both the attribute value and the
// enclosing tag in one step.
func TestStoredConfirmed_UnquotedAttributeValueIsNotRealContext(t *testing.T) {
	marker := "bbtool-stored-abc123"
	bareTag := "<" + marker + ">"

	inertBody := `<html><body><div id=` + bareTag + `></div></body></html>`
	if storedConfirmed(inertBody, "text/html", bareTag) {
		t.Error("expected no confirmation for a bare marker landing inside an unquoted attribute value")
	}

	vulnerableBody := `<html><body>` + bareTag + `</body></html>`
	if !storedConfirmed(vulnerableBody, "text/html", bareTag) {
		t.Error("expected confirmation for a marker reflected as real HTML text content")
	}
}

// TestInsideAttributeValue_EarlierApostropheDoesNotCorruptLaterAttributeParity
// mirrors reflectedxss's identical regression test: the OLD
// insideAttributeValue counted total quote characters across the WHOLE
// tag and OR'd both counts together, so a completely ordinary,
// already-closed double-quoted attribute containing a natural
// apostrophe (title="Editor's choice") could flip the accumulated
// single-quote parity and corrupt the answer for a COMPLETELY UNRELATED
// later attribute in the same tag -- here, wrongly concluding the
// marker had escaped a still-open single-quoted attribute (a fabricated
// stored-XSS finding) when it never actually had.
func TestInsideAttributeValue_EarlierApostropheDoesNotCorruptLaterAttributeParity(t *testing.T) {
	marker := "bbtool-stored-abc123"
	bareTag := "<" + marker + ">"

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
// mirrors reflectedxss's identical regression test: the OLD code's own
// "does `between` contain any '>' at all" bail-out fired on a literal,
// unescaped ">" character sitting INSIDE an earlier, already-open
// double-quoted attribute value (title="1 > 0"), wrongly concluding the
// tag's own real closing bracket had already been passed, and
// suppressing a genuinely real match in a LATER attribute that was
// actually still open and inert.
func TestInsideAttributeValue_EarlierLiteralAngleBracketDoesNotSuppressLaterMatch(t *testing.T) {
	marker := "bbtool-stored-abc123"
	bareTag := "<" + marker + ">"

	body := `<html><body><input title="1 > 0" data-x='` + bareTag + `'></body></html>`
	idx := strings.Index(body, bareTag)
	if idx == -1 {
		t.Fatal("test setup error: marker not found in fixture body")
	}
	if !insideAttributeValue(body, idx) {
		t.Error("expected the marker to be recognized as still inside data-x's own open single-quoted value, despite an earlier attribute's own value containing a literal '>' character")
	}

	vulnerableBody := `<html><body><input title="1 > 0" data-x='safe'>` + bareTag + `</body></html>`
	vulnIdx := strings.Index(vulnerableBody, bareTag)
	if vulnIdx == -1 {
		t.Fatal("test setup error: marker not found in vulnerable fixture body")
	}
	if insideAttributeValue(vulnerableBody, vulnIdx) {
		t.Error("expected the marker sitting in real HTML text content after the tag's own real closing '>' to NOT be reported as inside an attribute value")
	}
}

func TestTest_NoFindingWhenPayloadNeverStoredAnywhereChecked(t *testing.T) {
	srv := newFakeGuestbook(t, true)
	defer srv.Close()

	// Only check pageURL itself (the /post endpoint doesn't render
	// anything back) -- /view (where it actually shows up) isn't in
	// otherPages, so this should honestly find nothing.
	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", guestbookForm, nil, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when the stored value only shows up somewhere not checked, got %+v", findings)
	}
}

// newFakeScriptGuestbook stores each posted message and re-renders every
// one of them, individually, into its own inline <script> block on
// /view (e.g. seeding a per-item JS variable) -- vulnerable controls
// whether the stored text is HTML-escaped before being embedded in that
// block (real defensive coding, and also what defeats the
// script-context-breakout technique specifically: a real browser's HTML
// parser scans for the literal raw byte sequence "</script" to end a
// script element, before any entity-decoding happens, so an escaped
// "&lt;/script&gt;" never closes the block early) or embedded verbatim
// (the real vulnerable shape -- HackerOne #840759/#846338, generalized
// to a stored-and-later-rendered-into-a-script-block context).
func newFakeScriptGuestbook(t *testing.T, vulnerable bool) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var messages []string

	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		mu.Lock()
		messages = append(messages, r.FormValue("message"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body><h1>Guestbook</h1>")
		for _, m := range messages {
			if vulnerable {
				fmt.Fprintf(w, `<script>var lastMessage = "%s";</script>`, m)
			} else {
				fmt.Fprintf(w, `<script>var lastMessage = "%s";</script>`, htmlEscape(m))
			}
		}
		fmt.Fprint(w, "</body></html>")
	})
	return httptest.NewServer(mux)
}

// TestTest_ConfirmsStoredXSSViaScriptContextBreakout locks in the
// script-context-breakout sanitizer-bypass technique at the full Test()
// level: every OTHER technique's payload lands inertly inside its own
// still-open <script> block (stripNonExecutableRegions strips the whole
// block, marker included), so only the new "</script>"-prefixed
// technique -- which closes its own block early -- can ever be
// confirmed here.
func TestTest_ConfirmsStoredXSSViaScriptContextBreakout(t *testing.T) {
	srv := newFakeScriptGuestbook(t, true)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", guestbookForm, []string{srv.URL + "/view"}, verifier, nil)
	if len(findings) == 0 {
		t.Fatal("expected a stored-XSS finding via script-context breakout, got none")
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a headless-execution-confirmed script-context-breakout XSS")
	}
	if !strings.Contains(findings[0].Title, "script-context breakout") {
		t.Errorf("expected the title to name the script-context breakout technique, got: %s", findings[0].Title)
	}
}

// TestTest_NoFindingWhenScriptGuestbookProperlyEscapes is the negative
// control: the stored value IS embedded into a <script> block on every
// render (so the literal marker text really does end up in the
// response), but properly HTML-escaped first -- the raw "</script>"
// bytes never reach the parser, so every technique (including the new
// breakout one) stays inert inside its own still-open, fully-stripped
// script block. False positives are not acceptable here.
func TestTest_NoFindingWhenScriptGuestbookProperlyEscapes(t *testing.T) {
	srv := newFakeScriptGuestbook(t, false)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", guestbookForm, []string{srv.URL + "/view"}, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a properly-escaping script-embedding app, got: %+v", findings)
	}
}
