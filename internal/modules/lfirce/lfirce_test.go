package lfirce

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"bbtool/internal/htmlform"
)

var phpShellExecRe = regexp.MustCompile(`shell_exec\('echo \$\(\((\d+)\*(\d+)\)\)'\)`)

// vulnerableHandler simulates a real, classic LFI-to-RCE-vulnerable
// PHP app: `include($_GET['page'])`. It can't run an actual PHP
// interpreter, so it precisely emulates the ONE payload shape lfirce
// itself constructs (a shell_exec('echo $((a*b))') call, real
// PHP shell_exec spawning a real /bin/sh -c that evaluates the
// arithmetic expansion) -- this tests whether lfirce builds and
// recognizes that exact payload correctly, the same way other
// packages in this project simulate a specific protocol/parsing
// behavior precisely rather than reimplementing a whole interpreter.
func vulnerableHandler(w http.ResponseWriter, r *http.Request) {
	param := r.URL.Query().Get("page")
	switch {
	case param == "php://input":
		body, _ := io.ReadAll(r.Body)
		if m := phpShellExecRe.FindSubmatch(body); m != nil {
			a, _ := strconv.Atoi(string(m[1]))
			b, _ := strconv.Atoi(string(m[2]))
			fmt.Fprint(w, a*b)
		}
	case strings.Contains(param, "etc/passwd"):
		w.Write([]byte("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"))
	case strings.Contains(param, "win.ini"):
		w.Write([]byte("; for 16-bit app support\r\n[fonts]\r\n"))
	default:
		w.Write([]byte("<html><body>normal page content</body></html>"))
	}
}

func safeHandler(w http.ResponseWriter, r *http.Request) {
	// A properly-coded app: the "page" param selects from a fixed,
	// server-side allowlist rather than ever touching the filesystem
	// directly -- no traversal payload or php://input value can ever
	// produce anything but the same generic content.
	w.Write([]byte("<html><body>normal page content</body></html>"))
}

// TestRCEMarkerConfirmed_AmbientBaselineContentNotMistakenForExecution
// mirrors cmdinjection/markerecho.go's own identically-motivated test
// (2026-10-19 codebase audit, ported from ssti/wafbypass.go's original
// fix): a product that already happens to be present in content
// fetched earlier in this same exploit chain (here, the LFI-confirmed
// /etc/passwd read) must never be mistaken for confirmed RCE just
// because it also shows up in the post-payload RCE response.
func TestRCEMarkerConfirmed_AmbientBaselineContentNotMistakenForExecution(t *testing.T) {
	const expected = "12345678"
	const payload = `<?php echo shell_exec('echo $((1234*5678))'); ?>`
	baseline := "root:x:0:0:root:/root:/bin/bash\nuser:x:12345678:1000:...\n"
	body := baseline

	if rceMarkerConfirmed(body, expected, payload, baseline) {
		t.Error("expected ambient baseline content containing the product to NOT be reported as confirmed RCE")
	}
	if !rceMarkerConfirmed(body, expected, payload, "") {
		t.Error("expected a real match to still confirm when no baseline was available at all")
	}
	if !rceMarkerConfirmed(body, expected, payload, "root:x:0:0:root:/root:/bin/bash\n") {
		t.Error("expected a real match to still confirm against an unrelated baseline")
	}
}

func TestTest_VulnerableFixtureConfirmsRCE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(vulnerableHandler))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?page=home", false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding (one confirmed param, LFI payloads tried in order until first hit), got %+v", findings)
	}
	f := findings[0]
	if f.Severity != SeverityCritical {
		t.Errorf("expected critical severity for a confirmed RCE, got %q", f.Severity)
	}
	if !f.Exploited {
		t.Errorf("expected Exploited=true, got %+v", f)
	}
	if !strings.Contains(f.Title, "Remote code execution") {
		t.Errorf("expected an RCE-confirmed title, got %q", f.Title)
	}
	if f.RawRequest == "" {
		t.Error("expected a captured raw request for the RCE-confirming php://input POST")
	}
	if !strings.Contains(f.RawRequest, "POST ") || !strings.Contains(f.RawRequest, "shell_exec") {
		t.Errorf("expected the raw request to be the php://input RCE POST with its payload, got: %q", f.RawRequest)
	}
}

// echoingNonPHPHandler confirms real LFI (a genuine /etc/passwd read)
// but is NOT a PHP app: it doesn't recognize php://input at all, and
// like many real debug/error pages, echoes back whatever request body
// it couldn't make sense of verbatim -- including the raw PHP snippet
// bbtool sent, containing the marker as inert text within the payload
// string itself. No shell_exec ever ran. This must NOT be misread as
// confirmed RCE.
func echoingNonPHPHandler(w http.ResponseWriter, r *http.Request) {
	param := r.URL.Query().Get("page")
	if strings.Contains(param, "etc/passwd") {
		w.Write([]byte("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"))
		return
	}
	if param == "php://input" {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "<html><body>Bad request, could not parse body: %s</body></html>", body)
		return
	}
	w.Write([]byte("<html><body>normal page content</body></html>"))
}

func TestTest_EchoingNonPHPHandlerConfirmsLFINotRCE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(echoingNonPHPHandler))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?page=home", false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	f := findings[0]
	if strings.Contains(f.Title, "Remote code execution") {
		t.Errorf("expected LFI-only, not RCE, since the marker only appeared inside the echoed raw payload text -- got %+v", f)
	}
	if f.Severity != SeverityHigh {
		t.Errorf("expected high severity for LFI-only, got %q", f.Severity)
	}
}

func TestTest_SafeFixtureProducesNoFindings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(safeHandler))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?page=home", false, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a non-vulnerable fixture, got %+v", findings)
	}
}

// lfiOnlyHandler reads local files (confirms LFI) but never treats
// "php://input" specially -- e.g. a non-PHP backend, or a PHP app
// that only ever includes a value matched against a real filesystem
// path (never a stream wrapper). Escalation should be attempted and
// fail cleanly, still reporting the confirmed LFI itself.
func lfiOnlyHandler(w http.ResponseWriter, r *http.Request) {
	param := r.URL.Query().Get("page")
	if strings.Contains(param, "etc/passwd") {
		w.Write([]byte("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"))
		return
	}
	w.Write([]byte("<html><body>normal page content</body></html>"))
}

func TestTest_LFIOnlyFixtureConfirmsFileReadNotRCE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(lfiOnlyHandler))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?page=home", false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	f := findings[0]
	if f.Severity != SeverityHigh {
		t.Errorf("expected high (not critical) severity for LFI without confirmed RCE, got %q", f.Severity)
	}
	if strings.Contains(f.Title, "Remote code execution") {
		t.Errorf("did not expect an RCE title against a fixture with no php://input handling: %q", f.Title)
	}
}

func TestTest_UnreachableTargetProducesNoFindings(t *testing.T) {
	findings := Test(context.Background(), newClient(context.Background()), "http://127.0.0.1:1/?page=home", false, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against an unreachable target, got %+v", findings)
	}
}

// procSelfEnvironHandler confirms real Linux LFI AND genuinely leaks
// /proc/self/environ at the same traversal depth -- the exploit-chain
// scenario. No php://input handling, so this exercises the LFI-only
// (High) return path in isolation from RCE escalation.
const fakeProcSelfEnviron = "PATH=/usr/bin\x00DB_PASSWORD=SuperSecret123!\x00HOME=/var/www\x00"

func procSelfEnvironHandler(w http.ResponseWriter, r *http.Request) {
	param := r.URL.Query().Get("page")
	switch {
	case strings.Contains(param, "proc/self/environ"):
		w.Write([]byte(fakeProcSelfEnviron))
	case strings.Contains(param, "etc/passwd"):
		w.Write([]byte("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"))
	default:
		w.Write([]byte("<html><body>normal page content</body></html>"))
	}
}

// TestTest_ChainsIntoProcSelfEnvironAfterConfirmedLinuxLFI locks in the
// LFI-to-credential-theft exploit chain: once /etc/passwd is confirmed
// (proving this is a Linux target and this traversal depth works),
// Test replays the identical depth against /proc/self/environ too.
// LeakedContent must carry the raw body so the caller (scan.go) can run
// it through secretscan/correlate -- a database password/API key set
// via an environment variable (the 12-factor-app convention) is a very
// real, common place to find one.
func TestTest_ChainsIntoProcSelfEnvironAfterConfirmedLinuxLFI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(procSelfEnvironHandler))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?page=home", false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	f := findings[0]
	if f.LeakedContent != fakeProcSelfEnviron {
		t.Errorf("expected LeakedContent to carry the real /proc/self/environ body, got %q", f.LeakedContent)
	}
}

// TestTest_NoLeakedContentWhenEnvironLooksLikeAnOrdinaryPage proves the
// chain stays silent (no false content) when the traversal to
// /proc/self/environ doesn't genuinely look like real environ content
// -- the common case for a target where this exact file isn't
// reachable, even though /etc/passwd itself was.
func TestTest_NoLeakedContentWhenEnvironLooksLikeAnOrdinaryPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(lfiOnlyHandler))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?page=home", false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	if findings[0].LeakedContent != "" {
		t.Errorf("expected no LeakedContent when /proc/self/environ wasn't genuinely reachable, got %q", findings[0].LeakedContent)
	}
}

// TestTest_NoLeakedContentAttemptedForWindowsLFI proves the chain never
// even tries /proc/self/environ (a Linux-only path) against a confirmed
// WINDOWS LFI -- attempting it would just be a wasted, meaningless
// request against a target that isn't Linux at all.
func TestTest_NoLeakedContentAttemptedForWindowsLFI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		param := r.URL.Query().Get("page")
		if strings.Contains(param, "win.ini") {
			w.Write([]byte("; for 16-bit app support\r\n[fonts]\r\n"))
			return
		}
		if strings.Contains(param, "proc/self/environ") {
			t.Error("did not expect /proc/self/environ to be tried at all against a Windows target")
		}
		w.Write([]byte("<html><body>normal page content</body></html>"))
	}))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?page=home", false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	if findings[0].LeakedContent != "" {
		t.Errorf("expected no LeakedContent for a Windows LFI, got %q", findings[0].LeakedContent)
	}
}

// postFormLFIHandler simulates include($_POST['document']) -- a real
// LFI reachable only through a POST form field, never through any
// query-string parameter at all (the exact class of bug TestForm exists
// to catch: this package used to have no form-field testing path).
func postFormLFIHandler(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	param := r.PostFormValue("document")
	if strings.Contains(param, "etc/passwd") {
		w.Write([]byte("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"))
		return
	}
	w.Write([]byte("<html><body>normal page content</body></html>"))
}

// --- aggressive-mode log-poisoning LFI->RCE escalation ---

// logPoisonFormHandler simulates a real PHP app with include($_POST[
// 'document']): a confirmed POST-form-field LFI (etc/passwd), where every
// request's User-Agent is written verbatim to an in-memory "access log",
// and including that log path executes any PHP found in it (exactly what a
// real log-poisoning LFI->RCE does). When executePHP is false the log is
// returned as inert text instead (the raw PHP visible but never run) --
// the reflection-not-execution case that must NOT be confirmed as RCE.
func logPoisonFormHandler(executePHP bool) http.HandlerFunc {
	var mu sync.Mutex
	var accessLog strings.Builder
	rce := regexp.MustCompile(`shell_exec\('echo \$\(\((\d+)\*(\d+)\)\)'\)`)
	return func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		accessLog.WriteString(r.UserAgent() + "\n")
		logContent := accessLog.String()
		mu.Unlock()

		r.ParseForm()
		param := r.PostFormValue("document")
		switch {
		case strings.Contains(param, "etc/passwd"):
			w.Write([]byte("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"))
		case strings.Contains(param, "var/log/") && strings.Contains(param, "access.log"):
			if executePHP {
				if m := rce.FindStringSubmatch(logContent); m != nil {
					a, _ := strconv.Atoi(m[1])
					b, _ := strconv.Atoi(m[2])
					fmt.Fprintf(w, "%d", a*b) // the poisoned PHP line executed
					return
				}
			}
			w.Write([]byte(logContent)) // raw log, no execution
		default:
			w.Write([]byte("<html><body>normal page content</body></html>"))
		}
	}
}

func TestTestForm_AggressiveLogPoisoningEscalatesToRCE(t *testing.T) {
	srv := httptest.NewServer(logPoisonFormHandler(true))
	defer srv.Close()

	form := htmlform.Form{Action: "/", Method: "POST", Inputs: []htmlform.Input{
		{Name: "document", Type: "text"},
	}}
	findings := TestForm(context.Background(), newClient(context.Background()), srv.URL+"/", form, true, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	f := findings[0]
	if f.Severity != SeverityCritical || !f.Exploited {
		t.Errorf("expected Critical/Exploited=true confirmed RCE, got severity=%q exploited=%v", f.Severity, f.Exploited)
	}
	if !strings.Contains(f.Title, "Remote code execution") {
		t.Errorf("expected an RCE-confirmed title, got %q", f.Title)
	}
	if !strings.Contains(f.Title, "log poisoning") {
		t.Errorf("expected the log-poisoning technique named in the title, got %q", f.Title)
	}
}

func TestTestForm_AggressiveLogPoisonReflectionNotMistakenForRCE(t *testing.T) {
	// LFI is confirmed and the log IS poisoned, but the "app" returns the
	// raw log text instead of executing it -- the product never appears,
	// only the operands inside the reflected PHP. Must stay at High LFI.
	srv := httptest.NewServer(logPoisonFormHandler(false))
	defer srv.Close()

	form := htmlform.Form{Action: "/", Method: "POST", Inputs: []htmlform.Input{
		{Name: "document", Type: "text"},
	}}
	findings := TestForm(context.Background(), newClient(context.Background()), srv.URL+"/", form, true, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	f := findings[0]
	if f.Severity != SeverityHigh {
		t.Errorf("expected High (LFI-only, reflection must not confirm RCE), got %q", f.Severity)
	}
	if strings.Contains(f.Title, "Remote code execution") {
		t.Errorf("did not expect an RCE title when the log was only reflected, got %q", f.Title)
	}
}

func TestTestForm_NotAggressiveNeverAttemptsLogPoisoning(t *testing.T) {
	// A fully log-poison-RCE-capable app, but aggressive=false -- escalation
	// must never be attempted, proving the opt-in is a true no-op and the
	// POST-field path stays at confirmed file-read (High) as before.
	srv := httptest.NewServer(logPoisonFormHandler(true))
	defer srv.Close()

	form := htmlform.Form{Action: "/", Method: "POST", Inputs: []htmlform.Input{
		{Name: "document", Type: "text"},
	}}
	findings := TestForm(context.Background(), newClient(context.Background()), srv.URL+"/", form, false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("expected High (no escalation with aggressive=false), got %q", findings[0].Severity)
	}
}

func TestTestForm_ConfirmsLFIViaPOSTField(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(postFormLFIHandler))
	defer srv.Close()

	form := htmlform.Form{Action: "/", Method: "POST", Inputs: []htmlform.Input{
		{Name: "document", Type: "text"},
	}}
	findings := TestForm(context.Background(), newClient(context.Background()), srv.URL+"/", form, false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding via the POST form field, got %+v", findings)
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited=true, got %+v", findings[0])
	}
	if !strings.Contains(findings[0].Title, "document") {
		t.Errorf("expected the finding to identify field %q, got title: %s", "document", findings[0].Title)
	}
}

// TestTestForm_DelegatesGETFormToQueryStringPathWithRCEEscalation reuses
// vulnerableHandler (include($_GET['page']), the SAME real fixture the
// query-string path's own RCE test already uses) but reached through a
// GET-method <form> instead -- TestForm must delegate this to the
// existing query-string path (testParam), including its php://input RCE
// escalation, since a GET form's fields land in the URL's own query
// string exactly like a normal link would.
func TestTestForm_DelegatesGETFormToQueryStringPathWithRCEEscalation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(vulnerableHandler))
	defer srv.Close()

	form := htmlform.Form{Action: "/", Method: "GET", Inputs: []htmlform.Input{
		{Name: "page", Type: "text"},
	}}
	findings := TestForm(context.Background(), newClient(context.Background()), srv.URL+"/", form, false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	if !findings[0].Exploited || findings[0].Severity != SeverityCritical {
		t.Errorf("expected a Critical, Exploited RCE finding (escalation should still work for a GET-method form), got %+v", findings[0])
	}
}
