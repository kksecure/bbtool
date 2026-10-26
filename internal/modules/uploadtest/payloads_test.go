package uploadtest

import (
	"bytes"
	"context"
	"image/gif"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bbtool/internal/httpcheck"
)

func TestFilenameXSSPayload_ReflectedConfirmed(t *testing.T) {
	p := filenameXSSPayload("abc123")
	xssMarker := `"'><svg onload=alert(abc123)>`

	form := UploadForm{PageURL: "https://example.com/profile"}
	res := submitResult{url: "https://example.com/uploads/x", body: "Uploaded: bbtool-" + xssMarker + ".txt", contentType: "text/html"}

	finding := classifyImmediate(p, form, res)
	if !finding.Exploited {
		t.Fatalf("expected Exploited=true when the filename is reflected verbatim, got: %+v", finding)
	}
	if finding.Severity != SeverityHigh {
		t.Errorf("severity = %q, want %q", finding.Severity, SeverityHigh)
	}
}

func TestFilenameXSSPayload_EscapedNotExploited(t *testing.T) {
	p := filenameXSSPayload("abc123")

	form := UploadForm{PageURL: "https://example.com/profile"}
	// A safe server HTML-escapes the reflected filename.
	res := submitResult{url: "https://example.com/uploads/x", body: "Uploaded: bbtool-&quot;&#39;&gt;&lt;svg onload=alert(abc123)&gt;.txt", contentType: "text/html"}

	finding := classifyImmediate(p, form, res)
	if finding.Exploited {
		t.Errorf("expected Exploited=false when the filename was HTML-escaped, got: %+v", finding)
	}
}

// TestFilenameXSSPayload_JSONResponseNotExploited locks in a real
// false-positive gap: many real upload endpoints are JSON APIs that
// echo the filename back in a structured confirmation payload
// (`{"filename":"...","status":"ok"}`) -- the marker string can survive
// verbatim (JSON string-escaping doesn't touch "<svg onload=") but this
// never executes as XSS in a browser, since it's never rendered as
// HTML. Mirrors svgPayload's existing Content-Type guard.
func TestFilenameXSSPayload_JSONResponseNotExploited(t *testing.T) {
	p := filenameXSSPayload("abc123")
	xssMarker := `"'><svg onload=alert(abc123)>`

	form := UploadForm{PageURL: "https://example.com/profile"}
	res := submitResult{
		url:         "https://example.com/uploads/x",
		body:        `{"filename":"bbtool-` + xssMarker + `.txt","status":"ok"}`,
		contentType: "application/json",
	}

	finding := classifyImmediate(p, form, res)
	if finding.Exploited {
		t.Errorf("expected Exploited=false when the marker only survives in a non-HTML JSON response, got: %+v", finding)
	}
}

func TestSVGXXEPayload_ConfirmedWhenEntityResolved(t *testing.T) {
	p := svgXXEPayload("abc123")

	fetchedBackBody := `<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100">` +
		"<text x=\"10\" y=\"20\">root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin</text></svg>"
	exploited, evidence := p.classify(fetchedBackBody, "image/svg+xml")
	if !exploited {
		t.Fatal("expected Exploited=true when the fetched-back file contains real /etc/passwd content")
	}
	if evidence == "" {
		t.Error("expected non-empty evidence")
	}
	if p.severity != SeverityCritical {
		t.Errorf("severity = %q, want %q", p.severity, SeverityCritical)
	}
}

func TestSVGXXEPayload_NotConfirmedWhenEntityNotResolved(t *testing.T) {
	p := svgXXEPayload("abc123")

	// A safe server either strips the DOCTYPE/external entity or never
	// resolves it -- the fetched-back file just shows the SVG as-is,
	// with no real /etc/passwd content anywhere.
	fetchedBackBody := `<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100"><text x="10" y="20"></text></svg>`
	exploited, _ := p.classify(fetchedBackBody, "image/svg+xml")
	if exploited {
		t.Error("expected Exploited=false when the entity was never resolved")
	}
}

func TestEicarFinding_RetrievedUnmodifiedMeansNoAV(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(eicarContent))
	}))
	defer srv.Close()

	p := eicarPayload("abc123")
	form := UploadForm{PageURL: srv.URL + "/profile"}
	res := submitResult{url: srv.URL + "/uploads/eicar.txt"}

	finding := eicarFinding(context.Background(), srv.Client(), p, form, res, pageSnapshot{}, httpcheck.Baseline{}, "", false)
	if !strings.Contains(strings.ToLower(finding.Title), "no antivirus") {
		t.Errorf("title = %q, want it to say no AV was detected", finding.Title)
	}
}

func TestEicarFinding_BlockedMeansAVPresent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden) // quarantined/blocked, not the original content
	}))
	defer srv.Close()

	p := eicarPayload("abc123")
	form := UploadForm{PageURL: srv.URL + "/profile"}
	res := submitResult{url: srv.URL + "/uploads/eicar.txt"}

	finding := eicarFinding(context.Background(), srv.Client(), p, form, res, pageSnapshot{}, httpcheck.Baseline{}, "", false)
	if !strings.Contains(strings.ToLower(finding.Title), "appears to be in place") {
		t.Errorf("title = %q, want it to say AV appears present", finding.Title)
	}
}

func TestSpecialFilenamePayloads_AllObservational(t *testing.T) {
	for _, p := range specialFilenamePayloads("abc123") {
		if p.observationalTitle == "" {
			t.Errorf("payload for filename %q has no observationalTitle set", p.filename)
		}
		if p.severity != SeverityLow {
			t.Errorf("payload for filename %q severity = %q, want %q (observational, not confirmed)", p.filename, p.severity, SeverityLow)
		}
	}
}

// TestTechFromPageURL_RecognizesStandardExtensions covers the exact
// real, live-confirmed gap (2026-09-28, dssectrainer.24livehost.com):
// a host whose header/cookie/Wappalyzer fingerprint reveals NOTHING
// about its server-side language (that real target's own detected tech
// was just ["Apache HTTP Server","Bootstrap"]) still gets real,
// unambiguous PHP coverage because the page under test was literally
// "edit.php?id=16".
func TestTechFromPageURL_RecognizesStandardExtensions(t *testing.T) {
	cases := []struct {
		url  string
		want string
	}{
		{"https://example.com/edit.php?id=16", "PHP"},
		{"https://example.com/index.phtml", "PHP"},
		{"https://example.com/default.aspx", "ASP.NET"},
		{"https://example.com/login.asp", "ASP.NET"},
		{"https://example.com/view.jsp", "Java (Servlet container)"},
		{"https://example.com/submit.do", "Java (Servlet container)"},
		{"https://example.com/save.action", "Java (Servlet container)"},
		{"https://example.com/api/users", ""}, // extensionless -- no signal, honest
		{"https://example.com/style.css", ""}, // a real extension, but not an exec-language one
	}
	for _, tc := range cases {
		got := techFromPageURL(tc.url)
		if tc.want == "" {
			if len(got) != 0 {
				t.Errorf("techFromPageURL(%q) = %v, want no signal", tc.url, got)
			}
			continue
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("techFromPageURL(%q) = %v, want [%q]", tc.url, got, tc.want)
		}
	}
}

// TestPayloadsFor_URLExtensionAloneTriggersExecMatrixWithNoTechTags is
// the end-to-end version: ZERO tech tags at all (the exact real shape
// of the live gap -- an empty/unhelpful fingerprint), but a ".php" page
// URL, must still trigger the PHP execution-payload matrix.
func TestPayloadsFor_URLExtensionAloneTriggersExecMatrixWithNoTechTags(t *testing.T) {
	payloads := payloadsFor(nil, "https://example.com/edit.php?id=16")
	var sawPHPExec bool
	for _, p := range payloads {
		if strings.HasSuffix(p.filename, ".php") {
			sawPHPExec = true
		}
	}
	if !sawPHPExec {
		t.Error("expected the page URL's own .php extension to trigger the PHP execution-payload matrix even with no tech tags at all")
	}
}

// TestPayloadsFor_WordPressTagRunsPHPExecMatrix locks in the fix for a
// real gap: webenum's fingerprinter tags a WordPress host as
// "WordPress", never as "PHP" (it has no such mapping), so without this
// every WordPress site -- an extremely common, always-PHP target --
// would get none of the PHP execution-bypass payloads (double
// extension, magic-byte prefix, content-type spoof, etc.) against its
// upload forms.
func TestPayloadsFor_WordPressTagRunsPHPExecMatrix(t *testing.T) {
	payloads := payloadsFor([]string{"WordPress"})
	var sawPHPExec bool
	for _, p := range payloads {
		if strings.HasSuffix(p.filename, ".php") {
			sawPHPExec = true
		}
	}
	if !sawPHPExec {
		t.Error("expected the WordPress tech tag to trigger the PHP execution-payload matrix")
	}
}

// TestPayloadsFor_NodeJSTagRunsTemplateExecMatrix locks in the fix for
// the real gap that motivated techAliases: Node.js/Express has no
// PHP/JSP/ASP-style auto-execute-by-extension behavior, but a host
// fingerprinted as "Node.js" or "Express (Node.js)" -- webenum's and
// webanalyze's own real tag spellings -- used to get ZERO
// execution-payload coverage at all (silently falling through to only
// the stack-agnostic checks, which can never confirm real code
// execution). It should now get the EJS/Pug template-upload matrix.
func TestPayloadsFor_NodeJSTagRunsTemplateExecMatrix(t *testing.T) {
	for _, tag := range []string{"Node.js", "Express (Node.js)", "Express"} {
		payloads := payloadsFor([]string{tag})
		var sawEJS, sawPug bool
		for _, p := range payloads {
			if strings.HasSuffix(p.filename, ".ejs") {
				sawEJS = true
			}
			if strings.HasSuffix(p.filename, ".pug") || strings.HasSuffix(p.filename, ".jade") {
				sawPug = true
			}
		}
		if !sawEJS || !sawPug {
			t.Errorf("tag %q: expected both EJS and Pug template exec payloads, sawEJS=%v sawPug=%v", tag, sawEJS, sawPug)
		}
	}
}

// TestEJSSpec_ExecutedRequiresComputedValueNotRawSource proves the EJS
// exec check follows the same "marker present AND raw template
// delimiter absent" discipline as the PHP/ASP/JSP entries: a server
// that renders the template shows the COMPUTED marker+timestamp value,
// while one that just serves the uploaded file back as static content
// still contains the same marker text but wrapped in the raw,
// unevaluated "<%=" delimiter -- which must NOT be misread as execution.
func TestEJSSpec_ExecutedRequiresComputedValueNotRawSource(t *testing.T) {
	spec := execExtensionsByTech["EJS"]
	marker := "abc123"

	rendered := "BBTOOL_UPLOAD_TEST_abc123_1735500000000"
	if !spec.executed(rendered, marker) {
		t.Error("expected executed()=true when the template was rendered into a computed value")
	}

	rawSource := string(spec.content(marker))
	if spec.executed(rawSource, marker) {
		t.Error("expected executed()=false when the raw, unevaluated <%= %> source is served back verbatim")
	}
}

// TestPayloadsFor_RubyTagRunsERBExecMatrix / TestPayloadsFor_PythonTagRunsJinja2ExecMatrix
// and the two ExecutedRequiresComputedValue tests cover the ERB/Jinja2
// entries added 2026-10-23 (a project self-audit fork review), mirroring
// TestPayloadsFor_NodeJSTagRunsTemplateExecMatrix/TestEJSSpec's own
// coverage for the identical template-exec-vector shape.
func TestPayloadsFor_RubyTagRunsERBExecMatrix(t *testing.T) {
	for _, tag := range []string{"Ruby on Rails", "Rails", "Sinatra", "Ruby"} {
		payloads := payloadsFor([]string{tag})
		var sawERB bool
		for _, p := range payloads {
			if strings.HasSuffix(p.filename, ".erb") {
				sawERB = true
			}
		}
		if !sawERB {
			t.Errorf("tag %q: expected an ERB template exec payload", tag)
		}
	}
}

func TestPayloadsFor_PythonTagRunsJinja2ExecMatrix(t *testing.T) {
	for _, tag := range []string{"Flask", "FastAPI", "Python"} {
		payloads := payloadsFor([]string{tag})
		var sawJinja bool
		for _, p := range payloads {
			if strings.HasSuffix(p.filename, ".jinja") || strings.HasSuffix(p.filename, ".jinja2") || strings.HasSuffix(p.filename, ".j2") {
				sawJinja = true
			}
		}
		if !sawJinja {
			t.Errorf("tag %q: expected a Jinja2 template exec payload", tag)
		}
	}
}

func TestERBSpec_ExecutedRequiresComputedValueNotRawSource(t *testing.T) {
	spec := execExtensionsByTech["ERB (Ruby)"]
	marker := "abc123"

	rendered := "BBTOOL_UPLOAD_TEST_abc123_1735500000"
	if !spec.executed(rendered, marker) {
		t.Error("expected executed()=true when the template was rendered into a computed value")
	}

	rawSource := string(spec.content(marker))
	if spec.executed(rawSource, marker) {
		t.Error("expected executed()=false when the raw, unevaluated <%= %> source is served back verbatim")
	}
}

func TestJinja2Spec_ExecutedRequiresRenderedOutputNotRawSource(t *testing.T) {
	spec := execExtensionsByTech["Jinja2 (Python)"]
	marker := "abc123"

	rendered := "BBTOOL_UPLOAD_TEST_abc123"
	if !spec.executed(rendered, marker) {
		t.Error("expected executed()=true when the template was rendered")
	}

	rawSource := string(spec.content(marker))
	if spec.executed(rawSource, marker) {
		t.Error("expected executed()=false when the raw, unevaluated {{ }} source is served back verbatim")
	}
}

func TestPayloadsFor_UnrecognizedTechSkipsExecMatrix(t *testing.T) {
	payloads := payloadsFor([]string{"nginx", "Cloudflare"}) // no language/framework signal
	for _, p := range payloads {
		if strings.HasPrefix(p.category, "extension-bypass") || strings.HasPrefix(p.category, "content-type") || strings.HasPrefix(p.category, "magic-byte") {
			t.Errorf("expected no exec-language payloads for unrecognized tech, got category %q", p.category)
		}
	}
	// The stack-agnostic checks should still be present.
	var sawSVG bool
	for _, p := range payloads {
		if strings.Contains(p.category, "SVG") {
			sawSVG = true
		}
	}
	if !sawSVG {
		t.Error("expected the SVG payload to still run regardless of tech")
	}
}

// TestRTLOverrideFilenamePayload_ContainsRealOverrideCharacter proves
// the filename actually contains the real U+202E code point (not just
// a visually-similar substitute), and that the reversed-display claim
// in the description is accurate: stripping the override character and
// reversing what follows it must recover the literal "exe.doc" string
// the doc comment says a viewer would see.
func TestRTLOverrideFilenamePayload_ContainsRealOverrideCharacter(t *testing.T) {
	p := rtlOverrideFilenamePayload("abc123")
	const rlo = rune(0x202E)
	idx := strings.IndexRune(p.filename, rlo)
	if idx < 0 {
		t.Fatalf("expected filename to contain the real U+202E RIGHT-TO-LEFT OVERRIDE character, got %q", p.filename)
	}
	after := p.filename[idx+len(string(rlo)):]
	if after != "cod.exe" {
		t.Fatalf("expected %q immediately after the override character, got %q", "cod.exe", after)
	}
	reversed := []rune(after)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	if string(reversed) != "exe.doc" {
		t.Errorf("reversing %q (what a real RTL-aware renderer displays) = %q, want %q", after, string(reversed), "exe.doc")
	}
	if p.observationalTitle == "" {
		t.Error("expected this to be an observational (acceptance-is-the-signal) payload, not a claimed-confirmed one")
	}
}

// TestCraftHugeDimensionPNG_IsSpecValidWithFakeDeclaredDimensions
// proves the crafted PNG is genuinely spec-valid (Go's own real
// image/png decoder -- not a hand-rolled parser -- accepts it) AND that
// it declares the FAKE (bomb) dimensions via DecodeConfig, which reads
// only the header without allocating the full declared pixel buffer --
// the same "check the declared dimensions without paying for them"
// codepath a real vulnerable image library's OWN preliminary size
// check would use before (incorrectly) proceeding to allocate based on
// them.
func TestCraftHugeDimensionPNG_IsSpecValidWithFakeDeclaredDimensions(t *testing.T) {
	realDim, fakeDim := 4, 500
	data := craftHugeDimensionPNG(realDim, fakeDim)
	if len(data) == 0 {
		t.Fatal("expected non-empty PNG bytes")
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("expected a spec-valid PNG (correct CRC) that Go's own decoder accepts, got error: %v", err)
	}
	if cfg.Width != fakeDim || cfg.Height != fakeDim {
		t.Errorf("declared dimensions = %dx%d, want %dx%d (the FAKE bomb dimensions, not the real %dx%d pixel data)",
			cfg.Width, cfg.Height, fakeDim, fakeDim, realDim, realDim)
	}
	// The file must stay small on disk despite the huge declared
	// dimensions -- that's the entire point of the technique.
	if len(data) > 1024 {
		t.Errorf("expected a tiny on-disk file despite the %dx%d declared dimensions, got %d bytes", fakeDim, fakeDim, len(data))
	}
}

func TestCraftFrameFloodGIF_HasRealFrameCount(t *testing.T) {
	data := craftFrameFloodGIF(500)
	g, err := gif.DecodeAll(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("expected a spec-valid GIF that Go's own decoder accepts, got error: %v", err)
	}
	if len(g.Image) != 500 {
		t.Errorf("decoded frame count = %d, want 500", len(g.Image))
	}
}

// TestBombProbe_ConfirmsGenuinelySlowerProcessing covers the "real
// vulnerability" path: the bomb upload takes much longer than two
// stable, agreeing baseline samples.
func TestBombProbe_ConfirmsGenuinelySlowerProcessing(t *testing.T) {
	calls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 3 { // 1st+2nd are the two baseline uploads; 3rd is the bomb itself
			time.Sleep(120 * time.Millisecond)
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL, ActionURL: srv.URL + "/upload", Method: http.MethodPost, FieldName: "file"}
	p := payload{
		category: "image decompression bomb (test)", severity: SeverityMedium, bombBased: true,
		controlPayload: func(m string) payload {
			return payload{category: "timing baseline (not reported)", filename: "baseline-" + m + ".png", contentType: "image/png", content: []byte("x")}
		},
		filename: "bomb.png", contentType: "image/png", content: []byte("bomb-content"),
	}
	f := bombProbeWithFloors(context.Background(), form, p, 100*time.Millisecond, 60*time.Millisecond, func(pp payload) (submitResult, error) { return submit(context.Background(), srv.Client(), form, pp) })
	if !strings.HasPrefix(f.Title, "Possible resource-exhaustion DoS") {
		t.Fatalf("expected a resource-exhaustion finding, got %+v", f)
	}
	if f.Exploited {
		t.Error("expected Exploited=false -- this is a DoS precondition, never a confirmed exploit")
	}
}

// TestBombProbe_BailsOutWhenBaselineItselfIsTooVolatile mirrors the
// identical regression test already shipped for cmdinjection/timing.go
// and blindsqli/timebased.go -- the same root cause, addressed here
// without ever depending on a ratio.
func TestBombProbe_BailsOutWhenBaselineItselfIsTooVolatile(t *testing.T) {
	calls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch calls {
		case 1:
			// fast
		case 2:
			time.Sleep(200 * time.Millisecond) // wildly different from the first baseline sample
		default:
			t.Errorf("expected testing to stop after the two baseline samples disagree too much, but got a 3rd call")
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL, ActionURL: srv.URL + "/upload", Method: http.MethodPost, FieldName: "file"}
	p := payload{
		category: "image decompression bomb (test)", severity: SeverityMedium, bombBased: true,
		controlPayload: func(m string) payload {
			return payload{category: "timing baseline (not reported)", filename: "baseline-" + m + ".png", contentType: "image/png", content: []byte("x")}
		},
		filename: "bomb.png", contentType: "image/png", content: []byte("bomb-content"),
	}
	f := bombProbeWithFloors(context.Background(), form, p, 100*time.Millisecond, 60*time.Millisecond, func(pp payload) (submitResult, error) { return submit(context.Background(), srv.Client(), form, pp) })
	if !strings.Contains(f.Title, "too volatile to test reliably") {
		t.Errorf("expected an honest 'too volatile' result, got %+v", f)
	}
}

// TestBombProbe_NoFindingWhenNothingIsSlow covers the safe-target case.
func TestBombProbe_NoFindingWhenNothingIsSlow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL, ActionURL: srv.URL, Method: http.MethodPost, FieldName: "file"}
	p := payload{
		category: "image decompression bomb (test)", severity: SeverityMedium, bombBased: true,
		controlPayload: func(m string) payload {
			return payload{category: "timing baseline (not reported)", filename: "baseline-" + m + ".png", contentType: "image/png", content: []byte("x")}
		},
		filename: "bomb.png", contentType: "image/png", content: []byte("bomb-content"),
	}
	f := bombProbeWithFloors(context.Background(), form, p, 100*time.Millisecond, 60*time.Millisecond, func(pp payload) (submitResult, error) { return submit(context.Background(), srv.Client(), form, pp) })
	if !strings.Contains(f.Title, "no meaningful processing delay") {
		t.Errorf("expected no finding against a safe/fast target, got %+v", f)
	}
}
