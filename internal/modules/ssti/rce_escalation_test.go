package ssti

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// echoArithmeticRe recognizes this package's own shell-arithmetic
// escalation shape ("echo $((a*b))", found inside Jinja2's popen/
// Twig's system-filter/ERB's system() payloads -- see
// arithmeticEchoConfirmed's doc comment) -- a real vulnerable engine's
// popen/system call spawns a genuine /bin/sh -c, which evaluates the
// arithmetic expansion and prints the PRODUCT to stdout, exactly what
// this fixture reproduces.
var echoArithmeticRe = regexp.MustCompile(`echo \$\(\((\d+)\*(\d+)\)\)`)

// echoMarkerRe recognizes the plain-marker shape Freemarker's
// Execute() uses instead (no shell involved -- see rce_escalation.go's
// rceEscalationEntry doc comment for why): "echo <word>", printed back
// verbatim since Execute() spawns the real echo binary directly.
var echoMarkerRe = regexp.MustCompile(`echo (\S+)`)

// newFakeRCECapableTarget extends the plain math-only fixture:
// rceCapable controls whether the engine ALSO actually executes a
// shell command found inside the expression (real RCE, not just
// template evaluation) once the math-confirmation payload has already
// matched for that family.
func newFakeRCECapableTarget(t *testing.T, rceCapable bool) *httptest.Server {
	t.Helper()
	render := func(w http.ResponseWriter, value string) {
		if out, ok := evalIfExpression(value); ok {
			fmt.Fprintf(w, "<html><body>Result: %s</body></html>", out)
			return
		}
		if rceCapable {
			if m := echoArithmeticRe.FindStringSubmatch(value); m != nil {
				a, _ := strconv.Atoi(m[1])
				b, _ := strconv.Atoi(m[2])
				fmt.Fprintf(w, "<html><body>Command output: %d</body></html>", a*b)
				return
			}
			if m := echoMarkerRe.FindStringSubmatch(value); m != nil {
				fmt.Fprintf(w, "<html><body>Command output: %s</body></html>", m[1])
				return
			}
		}
		fmt.Fprintf(w, "<html><body>Result: %s</body></html>", value)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		render(w, r.URL.Query().Get("q"))
	})
	return httptest.NewServer(mux)
}

func TestTest_EscalatesToRCEForJinja2Twig(t *testing.T) {
	srv := newFakeRCECapableTarget(t, true)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !strings.Contains(f.Title, "Remote code execution via SSTI confirmed") {
		t.Errorf("expected an RCE-escalated title, got %q", f.Title)
	}
	if f.Severity != SeverityCritical {
		t.Errorf("expected Critical severity for confirmed RCE, got %q", f.Severity)
	}
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
}

// nodeGlobalProcessEchoRe recognizes this package's three Node.js
// (EJS/Nunjucks/Pug) RCE escalation payloads, all built around the
// same global.process.mainModule.require('child_process').execSync
// sandbox-escape -- see rce_escalation.go's doc comments on those
// entries for why this is the generic Node technique used for all
// three engines.
var nodeGlobalProcessEchoRe = regexp.MustCompile(`global\.process\.mainModule\.require\('child_process'\)\.execSync\('echo \$\(\((\d+)\*(\d+)\)\)'\)`)

// newFakeNodeOnlyRCETarget simulates a genuine Node.js template engine:
// confirmRe recognizes whichever bracket syntax is this (fake) engine's
// own, but a shell command only actually RUNS when the payload is
// Node's own global.process escape -- a non-Node sibling's os.popen/
// system()/Twig-filter payload sharing the same bracket delimiter is
// just inert reflected text here, since those identifiers don't exist
// in a real Node runtime. This proves the per-entry fallback inside a
// family shared with a non-Node engine (ERB/EJS share <%= %>, Jinja2/
// Twig/Nunjucks share {{ }}) actually reaches the Node-specific entry
// rather than stopping at the first (non-Node) one that only confirmed
// the math but can't execute.
func newFakeNodeOnlyRCETarget(t *testing.T, confirmRe *regexp.Regexp) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		value := r.URL.Query().Get("q")
		if m := confirmRe.FindStringSubmatch(value); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			fmt.Fprintf(w, "<html><body>Result: %d</body></html>", a*b)
			return
		}
		if m := nodeGlobalProcessEchoRe.FindStringSubmatch(value); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			fmt.Fprintf(w, "<html><body>Command output: %d</body></html>", a*b)
			return
		}
		fmt.Fprintf(w, "<html><body>Result: %s</body></html>", value)
	})
	return httptest.NewServer(mux)
}

func assertNodeRCEFinding(t *testing.T, findings []Finding) {
	t.Helper()
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !strings.Contains(f.Title, "Remote code execution via SSTI confirmed") {
		t.Errorf("expected an RCE-escalated title, got %q", f.Title)
	}
	if f.Severity != SeverityCritical || !f.Exploited {
		t.Errorf("expected Critical/Exploited=true, got severity=%q exploited=%v", f.Severity, f.Exploited)
	}
	if !strings.Contains(f.Evidence, "global.process.mainModule.require") {
		t.Errorf("expected evidence to show the Node global.process payload actually ran, got %q", f.Evidence)
	}
}

func TestTest_EscalatesToRCEForPugOnlyEngine(t *testing.T) {
	// #{ } is Pug's own dedicated family -- not shared with any other
	// engine in payloadFamilies -- so a Pug-only fake engine must reject
	// every other family's math-confirmation payload before Pug's own
	// finally confirms and its (only) escalation entry executes.
	srv := newFakeNodeOnlyRCETarget(t, regexp.MustCompile(`#\{(\d+)\*(\d+)\}`))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", false, nil)
	assertNodeRCEFinding(t, findings)
}

func TestTest_EscalatesToRCEForNunjucksFallsBackPastJinja2AndTwig(t *testing.T) {
	// {{ }} math-confirms identically for Jinja2, Twig AND Nunjucks, so
	// this fake Nunjucks-only engine must let Jinja2's os.popen entry
	// (tried first) and Twig's filter('system') entry (tried second)
	// both fail to execute before falling back to the third entry,
	// Nunjucks' own range.constructor escape.
	srv := newFakeNodeOnlyRCETarget(t, regexp.MustCompile(`\{\{(\d+)\*(\d+)\}\}`))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", false, nil)
	assertNodeRCEFinding(t, findings)
}

func TestTest_EscalatesToRCEForEJSFallsBackPastRuby(t *testing.T) {
	// <%= %> math-confirms identically for ERB (Ruby) and EJS (Node), so
	// this fake EJS-only engine must let ERB's system() entry (tried
	// first) fail to execute before falling back to the second entry,
	// EJS's own global.process escape.
	srv := newFakeNodeOnlyRCETarget(t, regexp.MustCompile(`<%=\s*(\d+)\*(\d+)\s*%>`))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", false, nil)
	assertNodeRCEFinding(t, findings)
}

func TestTest_StaysAtSSTIWhenEngineCannotExecute(t *testing.T) {
	// Evaluates math expressions (confirms SSTI) but does NOT execute
	// the escalation payload's shell command -- a real engine that's
	// sandboxed against exactly this kind of escape, or simply isn't
	// Jinja2/Twig/Freemarker/ERB under the hood despite matching the
	// same bracket syntax.
	srv := newFakeRCECapableTarget(t, false)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !strings.Contains(f.Title, "Server-Side Template Injection (SSTI) confirmed") {
		t.Errorf("expected the plain SSTI-confirmed title (no RCE), got %q", f.Title)
	}
	if f.Severity != SeverityHigh {
		t.Errorf("expected High severity (not escalated), got %q", f.Severity)
	}
}

// --- aggressive-mode Smarty / Velocity RCE escalation ---

// smartyMathRe matches ONLY the Smarty plain family's exact "{a*b}" shape
// (anchored, so Jinja2's "{{a*b}}" / Freemarker's "${a*b}" etc. never
// coincidentally confirm this fake Smarty engine).
var smartyMathRe = regexp.MustCompile(`^\{(\d+)\*(\d+)\}$`)

// newFakeSmartyTarget simulates a real Smarty engine: it evaluates the
// plain "{a*b}" math payload (confirming SSTI), and when executeGadget is
// set it ALSO genuinely runs the shell command inside any of this
// package's Smarty RCE gadgets (shell_exec/system echoing a shell-
// arithmetic product). With executeGadget=false the gadget is only
// reflected back as inert text, never executed.
func newFakeSmartyTarget(t *testing.T, executeGadget bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("q")
		if executeGadget {
			if m := echoArithmeticRe.FindStringSubmatch(v); m != nil {
				a, _ := strconv.Atoi(m[1])
				b, _ := strconv.Atoi(m[2])
				fmt.Fprintf(w, "<html><body>Command output: %d</body></html>", a*b)
				return
			}
		}
		if m := smartyMathRe.FindStringSubmatch(v); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			fmt.Fprintf(w, "<html><body>Result: %d</body></html>", a*b)
			return
		}
		fmt.Fprintf(w, "<html><body>Result: %s</body></html>", v)
	}))
}

func TestTest_AggressiveEscalatesToRCEForSmarty(t *testing.T) {
	srv := newFakeSmartyTarget(t, true)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", true, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !strings.Contains(f.Title, "Remote code execution via SSTI confirmed") {
		t.Errorf("expected an RCE-escalated title, got %q", f.Title)
	}
	if f.Severity != SeverityCritical || !f.Exploited {
		t.Errorf("expected Critical/Exploited=true, got severity=%q exploited=%v", f.Severity, f.Exploited)
	}
}

func TestTest_SmartyStaysAtSSTIWhenNotAggressive(t *testing.T) {
	// Same fully-RCE-capable Smarty engine, but aggressive=false -- the
	// Smarty gadgets must never be tried, proving aggressive=false is a
	// no-op (identical to today: confirmed SSTI, verify manually).
	srv := newFakeSmartyTarget(t, true)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Severity != SeverityHigh || !strings.Contains(f.Title, "Server-Side Template Injection (SSTI) confirmed") {
		t.Errorf("expected plain High SSTI (no RCE) with aggressive=false, got severity=%q title=%q", f.Severity, f.Title)
	}
}

func TestTest_SmartyReflectingGadgetStaysAtSSTIEvenWhenAggressive(t *testing.T) {
	// Confirms SSTI (evaluates math) but only REFLECTS the RCE gadget
	// verbatim -- a sandboxed/non-Smarty-under-the-hood engine. Even with
	// aggressive=true this must stay at plain SSTI: the computed product
	// never appears, only the operands inside the reflected payload.
	srv := newFakeSmartyTarget(t, false)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", true, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("expected High (reflection must not be mistaken for RCE), got %q", findings[0].Severity)
	}
}

// velocityMathRe matches only the Velocity "#set(...)" plain family shape.
var velocityMathRe = regexp.MustCompile(`#set\(\$\w+=(\d+)\*(\d+)\)\$\w+`)

// velocityExecMarkerRe recognizes this package's Velocity RCE gadgets,
// which spawn the real echo binary (no shell -- Runtime.exec) on a plain
// random marker and read its stdout back. The fixture emits ONLY that
// marker (the echoed stdout), never the reflected payload, so
// commandActuallyRan's reflection-stripping confirms genuine execution.
var velocityExecMarkerRe = regexp.MustCompile(`exec\("echo (BBTOOL-SSTI-RCE-[^"]+)"\)`)

func newFakeVelocityTarget(t *testing.T, executeGadget bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("q")
		if executeGadget {
			if m := velocityExecMarkerRe.FindStringSubmatch(v); m != nil {
				fmt.Fprintf(w, "<html><body>Command output: %s</body></html>", m[1])
				return
			}
		}
		if m := velocityMathRe.FindStringSubmatch(v); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			fmt.Fprintf(w, "<html><body>Result: %d</body></html>", a*b)
			return
		}
		fmt.Fprintf(w, "<html><body>Result: %s</body></html>", v)
	}))
}

func TestTest_AggressiveEscalatesToRCEForVelocity(t *testing.T) {
	srv := newFakeVelocityTarget(t, true)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", true, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !strings.Contains(f.Title, "Remote code execution via SSTI confirmed") {
		t.Errorf("expected an RCE-escalated title, got %q", f.Title)
	}
	if f.Severity != SeverityCritical || !f.Exploited {
		t.Errorf("expected Critical/Exploited=true, got severity=%q exploited=%v", f.Severity, f.Exploited)
	}
}

func TestTest_VelocityStaysAtSSTIWhenNotAggressive(t *testing.T) {
	srv := newFakeVelocityTarget(t, true)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("expected plain High SSTI (no RCE) with aggressive=false, got %q", findings[0].Severity)
	}
}
