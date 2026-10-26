package errordisclosure

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/modules/apischema"
)

func testEndpoint() apischema.Endpoint {
	return apischema.Endpoint{
		Path:       "/api/items/{id}",
		Method:     http.MethodPut,
		BodyFields: []string{"itemId", "category"},
		ExampleBody: map[string]string{
			"itemId":   "42",
			"category": "widgets",
		},
	}
}

// reqIsValid mimics a real backend: the request is only "valid" if it
// has a JSON content type, a parseable JSON body containing the
// required "itemId" field, and hits the baseline-resolved path
// ("/api/items/1" -- apischema.ResolveURL always substitutes "1").
func reqIsValid(r *http.Request, body []byte) bool {
	if !strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		return false
	}
	if !strings.HasSuffix(r.URL.Path, "/1") {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return false
	}
	v, ok := obj["itemId"]
	return ok && v != nil
}

func newFakeServer(t *testing.T, malformedStatus int, malformedBody func(r *http.Request, body []byte) string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if reqIsValid(r, body) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		w.WriteHeader(malformedStatus)
		_, _ = w.Write([]byte(malformedBody(r, body)))
	}))
}

func TestAPIEndpoint_CatchesGenuineStackTrace(t *testing.T) {
	stackTrace := "SyntaxError: Unexpected end of JSON input\n" +
		"    at JSON.parse (<anonymous>)\n" +
		"    at parse (/app/node_modules/body-parser/lib/types/json.js:89:19)\n" +
		"    at /app/node_modules/body-parser/lib/read.js:128:18\n"

	srv := newFakeServer(t, http.StatusInternalServerError, func(r *http.Request, body []byte) string {
		return stackTrace
	})
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testEndpoint(), nil)
	if len(findings) == 0 {
		t.Fatalf("expected at least one finding, got none")
	}
	f := findings[0]
	if f.Severity != SeverityHigh {
		t.Errorf("expected severity %q, got %q", SeverityHigh, f.Severity)
	}
	if !f.Exploited {
		t.Errorf("expected Exploited=true for a confirmed stack-trace match")
	}
	if !strings.Contains(f.Title, "Node.js") {
		t.Errorf("expected title to mention Node.js, got %q", f.Title)
	}
}

func TestAPIEndpoint_IgnoresGenericBrandedErrorPage(t *testing.T) {
	brandedPage := `<html><body><h1>Oops! Something went wrong</h1><p>Error code: 500 - please contact support</p></body></html>`

	srv := newFakeServer(t, http.StatusInternalServerError, func(r *http.Request, body []byte) string {
		return brandedPage
	})
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testEndpoint(), nil)
	if len(findings) != 0 {
		t.Fatalf("expected zero findings for a generic branded error page containing only the word \"error\", got %d: %+v", len(findings), findings)
	}
}

func TestAPIEndpoint_NoFindingWhenBaselineIdentical(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Framework handles every input gracefully -- always the same
		// response, valid or malformed.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testEndpoint(), nil)
	if len(findings) != 0 {
		t.Fatalf("expected zero findings when every response is identical to the baseline, got %d: %+v", len(findings), findings)
	}
}

func TestAPIEndpoint_DedupesIdenticalStackTraceAcrossProbes(t *testing.T) {
	stackTrace := "SyntaxError: boom\n    at handler (/app/src/routes/items.js:12:7)\n"

	srv := newFakeServer(t, http.StatusInternalServerError, func(r *http.Request, body []byte) string {
		return stackTrace
	})
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testEndpoint(), nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding when every malformed probe returns the identical stack-trace body, got %d: %+v", len(findings), findings)
	}
}

func TestAPIEndpoint_InfoLevelRawPathWithoutStackFrame(t *testing.T) {
	srv := newFakeServer(t, http.StatusInternalServerError, func(r *http.Request, body []byte) string {
		return "Unable to process request. Debug info: file not found at /var/www/html/app/controllers/ItemController.php"
	})
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testEndpoint(), nil)
	if len(findings) == 0 {
		t.Fatalf("expected at least one Info-level finding for a raw path disclosure with no stack frame")
	}
	f := findings[0]
	if f.Severity != SeverityInfo {
		t.Errorf("expected severity %q, got %q", SeverityInfo, f.Severity)
	}
	if f.Exploited {
		t.Errorf("expected Exploited=false for a bare raw-path-only match")
	}
	if !strings.Contains(f.Title, "filesystem path") {
		t.Errorf("expected title to mention filesystem path disclosure, got %q", f.Title)
	}
}

func TestAPIEndpoint_BaselineAlreadyHasPatternReportsItOnceNotPerProbe(t *testing.T) {
	// Every response -- including the valid baseline -- carries the
	// identical, persistent debug stack trace (e.g. an always-on debug
	// widget unrelated to the malformed input). A malformed PROBE must
	// never get credit for this (it's not what caused it) -- but the
	// baseline itself genuinely discloses a real stack trace on a
	// normal, valid request, which IS a real, independent bug worth
	// reporting once, honestly attributed to the baseline rather than
	// to any specific malformed probe. See this function's own doc
	// comment (2026-10-14 fix) for the real-world case (a required
	// field missing from a generic synthetic baseline body) this
	// distinction was found to matter for live.
	persistent := "    at footerWidget (/app/src/debugWidget.js:3:1)\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if reqIsValid(r, body) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK " + persistent))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("ERROR " + persistent))
	}))
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testEndpoint(), nil)
	var highCount int
	for _, f := range findings {
		if f.Severity == SeverityHigh {
			highCount++
			if !strings.Contains(f.Title, "normal/valid request") {
				t.Errorf("expected the lone High finding to be honestly attributed to the baseline, not a specific malformed probe, got title %q", f.Title)
			}
		}
	}
	if highCount != 1 {
		t.Errorf("expected exactly 1 High finding (the baseline's own disclosure, reported once) -- not zero (silently discarded) and not one per probe (mis-attributed), got %d: %+v", highCount, findings)
	}
}

// TestAPIEndpoint_DifferentStackShapeFromBaselineIsStillReported is the
// regression test for a real false-negative bug a project self-audit
// found: the baseline leaking its OWN stack trace (a Node.js/V8 shape,
// from some required field a generic synthetic baseline body didn't
// happen to satisfy) must never suppress a malformed PROBE's own,
// genuinely DIFFERENT exception shape (a Python traceback) -- these are
// two independent disclosures, not the same bug reported twice. The
// previous "baselineHasStack bool" guard wrongly suppressed the second
// one just because the first one existed, regardless of shape.
func TestAPIEndpoint_DifferentStackShapeFromBaselineIsStillReported(t *testing.T) {
	nodeStack := "    at handler (/app/routes/items.js:42:7)\n"
	pythonTraceback := "Traceback (most recent call last):\n  File \"/app/views.py\", line 88, in handle\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if reqIsValid(r, body) {
			// The baseline itself (a normal, valid request) already
			// leaks a Node.js-shaped stack trace.
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK but also: " + nodeStack))
			return
		}
		// A malformed probe triggers a COMPLETELY DIFFERENT, independent
		// exception shape -- a Python traceback, not the baseline's own
		// Node.js one.
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(pythonTraceback))
	}))
	defer srv.Close()

	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testEndpoint(), nil)
	var sawBaselineNodeStack, sawProbePythonTraceback bool
	for _, f := range findings {
		if strings.Contains(f.Title, "Node.js/V8 stack trace") && strings.Contains(f.Title, "normal/valid request") {
			sawBaselineNodeStack = true
		}
		if strings.Contains(f.Title, "Python traceback") && !strings.Contains(f.Title, "normal/valid request") {
			sawProbePythonTraceback = true
		}
	}
	if !sawBaselineNodeStack {
		t.Error("expected the baseline's own Node.js stack trace to still be reported")
	}
	if !sawProbePythonTraceback {
		t.Error("expected the malformed probe's own, DIFFERENT Python traceback to ALSO be reported -- it must not be silently suppressed just because the baseline already leaked a different-shaped stack trace")
	}
}
