package ssti

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// tightPlainPatternRe matches every EXISTING plain payloadFamilies
// shape (see ssti_test.go's own evalExpressionRe, which this
// intentionally mirrors) -- used by newFakeWAFTarget below to simulate
// a WAF that blocks/strips the plain, tightly-packed expression form
// specifically, while letting an obfuscated variant of the exact same
// underlying expression through untouched.
var tightPlainPatternRe = regexp.MustCompile(`\{\{\d+\*\d+\}\}|\$\{\d+\*\d+\}|<%=\s*\d+\*\d+\s*%>|#set\(\$\w+=\d+\*\d+\)\$\w+|\{\d+\*\d+\}`)

// evalObfuscatedExpressionRe matches every wafBypassPayloadFamilies
// shape, mirroring ssti_test.go's evalExpressionRe/evalIfExpression
// for the plain families -- lets newFakeWAFTarget genuinely evaluate
// an obfuscated payload the same way a real template engine would.
var evalObfuscatedExpressionRe = regexp.MustCompile(
	`\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}` + // whitespace-padded Jinja2
		`|\{\{\((\d+)\)\*\((\d+)\)\}\}` + // parenthesized Jinja2
		`|\{%\s*set\s+\w+=(\d+)\*(\d+)\s*%\}\{\{\w+\}\}` + // Jinja2/Twig statement-block
		`|\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}` + // whitespace-padded Freemarker
		`|<#assign\s+\w+=(\d+)\*(\d+)>\$\{\w+\}` + // Freemarker assign-statement
		`|<%=\s*\((\d+)\)\*\((\d+)\)\s*%>` + // parenthesized ERB
		`|\{\s*(\d+)\s*\*\s*(\d+)\s*\}`, // whitespace-padded Smarty
)

func evalIfObfuscatedExpression(value string) (string, bool) {
	m := evalObfuscatedExpressionRe.FindStringSubmatch(value)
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

// newFakeWAFTarget builds a real HTTP server with a query-param
// reflection endpoint that simulates a WAF sitting in front of a real,
// vulnerable template engine: any value matching the plain, tightly-
// packed payloadFamilies shape is treated as blocked (reflected back
// as inert text, never evaluated), but an obfuscated
// wafBypassPayloadFamilies-shaped value reaches the "template engine"
// and is genuinely evaluated. requests counts every request received,
// so tests can assert the obfuscated fallback is (or isn't) attempted.
func newFakeWAFTarget(t *testing.T) (*httptest.Server, *int32) {
	t.Helper()
	var requests int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		q := r.URL.Query().Get("q")
		if tightPlainPatternRe.MatchString(q) {
			fmt.Fprintf(w, "<html><body>blocked: %s</body></html>", q)
			return
		}
		out, _ := evalIfObfuscatedExpression(q)
		fmt.Fprintf(w, "<html><body>Result: %s</body></html>", out)
	}))
	return srv, &requests
}

// TestTestQueryParams_FallsBackToObfuscatedPayloadWhenPlainIsBlocked
// is the core behavior this whole fallback exists for: a target whose
// WAF blocks every plain payloadFamilies shape must still be confirmed
// via a wafBypassPayloadFamilies obfuscated variant, and the resulting
// finding must say so.
func TestTestQueryParams_FallsBackToObfuscatedPayloadWhenPlainIsBlocked(t *testing.T) {
	srv, _ := newFakeWAFTarget(t)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?q=hello", "", false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true")
	}
	if !strings.Contains(findings[0].Description, "WAF-bypass-style obfuscated") {
		t.Errorf("expected the description to mention the obfuscated fallback was needed, got: %s", findings[0].Description)
	}
}

// TestTestQueryParams_PlainSucceedsNeverTriesObfuscated is the
// negative control proving the fallback is NEVER attempted once a
// plain payload already confirms -- a normal, unobfuscated vulnerable
// target's request count/behavior must not change because this
// fallback now exists.
func TestTestQueryParams_PlainSucceedsNeverTriesObfuscated(t *testing.T) {
	srv := newFakeTarget(t, true) // the plain, unobfuscated-vulnerable fixture from ssti_test.go
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if strings.Contains(findings[0].Description, "obfuscated") {
		t.Errorf("expected no mention of the obfuscated fallback when the plain payload already confirmed it, got: %s", findings[0].Description)
	}
}

// smartyOnlyExpressionRe matches only the Smarty "{ }" plain family's
// shape -- used by the request-counting test below to build a fixture
// vulnerable to exactly one family that has no RCE-escalation payloads
// registered (rce_escalation.go's rceEscalationPayloads only covers
// Jinja2/Freemarker/ERB), so the request count stays simple and
// decoupled from that unrelated feature's own internals.
var smartyOnlyExpressionRe = regexp.MustCompile(`^\{(\d+)\*(\d+)\}$`)

// TestTestQueryParams_PlainSucceedsRequestCountProvesNoObfuscatedAttempt
// is PlainSucceedsNeverTriesObfuscated's request-counting counterpart:
// a target vulnerable to exactly one plain family (Smarty, which has
// no RCE-escalation payloads registered) must receive exactly 3
// requests for the confirmed param (1 confirming + 1 reproduction + 1
// inert control, see tryPayloadFamilies' own doc comment for why the
// control request exists). If the obfuscated fallback were ever
// (wrongly) also attempted, the count would be higher.
func TestTestQueryParams_PlainSucceedsRequestCountProvesNoObfuscatedAttempt(t *testing.T) {
	if _, ok := rceEscalationPayloads["Smarty { }"]; ok {
		t.Skip("test assumption (Smarty has no RCE-escalation payloads) no longer holds -- rewrite the expected count")
	}
	var requests int32
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		q := r.URL.Query().Get("q")
		if m := smartyOnlyExpressionRe.FindStringSubmatch(q); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			fmt.Fprintf(w, "<html><body>Result: %d</body></html>", a*b)
			return
		}
		fmt.Fprintf(w, "<html><body>Result: %s</body></html>", q)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Description, "Smarty") {
		t.Fatalf("expected Smarty to be the confirmed family, got: %s", findings[0].Description)
	}
	// Every plain family BEFORE Smarty in payloadFamilies gets one
	// failed (non-matching) attempt against this fixture, then Smarty
	// itself takes 3 (confirm + reproduce + control) -- computed from
	// the actual list position rather than hardcoded, so this doesn't
	// silently break if payloadFamilies is ever reordered.
	smartyIndex := -1
	for i, fam := range payloadFamilies {
		if fam.name == "Smarty { }" {
			smartyIndex = i
			break
		}
	}
	if smartyIndex < 0 {
		t.Fatal("Smarty { } family not found in payloadFamilies")
	}
	want := int32(smartyIndex + 3)
	if got := atomic.LoadInt32(&requests); got != want {
		t.Errorf("expected exactly %d requests (%d failed plain attempts before Smarty + confirm + reproduce + control), got %d -- suggests the obfuscated fallback was wrongly also attempted", want, smartyIndex, got)
	}
}

// TestTestQueryParams_NeitherPlainNorObfuscatedFindsRealTarget proves
// a genuinely non-vulnerable target (properly escapes everything,
// plain OR obfuscated) still produces zero findings -- the fallback
// must never manufacture a false positive.
func TestTestQueryParams_NeitherPlainNorObfuscatedFindsRealTarget(t *testing.T) {
	srv := newFakeTarget(t, false) // the properly-escaping fixture from ssti_test.go
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/search?q=hello", "", false, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a properly-escaping server, got %+v", findings)
	}
}

// TestTestForm_FallsBackToObfuscatedPayloadWhenPlainIsBlocked is
// FallsBackToObfuscatedPayloadWhenPlainIsBlocked's form-field
// counterpart, proving the same fallback works through testForm's own
// (separately wired, via the same shared tryPayloadFamilies helper)
// code path.
func TestTestForm_FallsBackToObfuscatedPayloadWhenPlainIsBlocked(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/contact", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		q := r.FormValue("message")
		if tightPlainPatternRe.MatchString(q) {
			fmt.Fprintf(w, "<html><body>blocked: %s</body></html>", q)
			return
		}
		out, _ := evalIfObfuscatedExpression(q)
		fmt.Fprintf(w, "<html><body>Result: %s</body></html>", out)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	body := `<form action="/contact" method="POST"><textarea name="message"></textarea><input type="submit" value="Send"></form>`
	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/contact", body, false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true")
	}
	if !strings.Contains(findings[0].Description, "WAF-bypass-style obfuscated") {
		t.Errorf("expected the description to mention the obfuscated fallback was needed, got: %s", findings[0].Description)
	}
}

func TestEvalObfuscatedExpressionRe_MatchesEveryWAFBypassFamily(t *testing.T) {
	for _, fam := range wafBypassPayloadFamilies {
		payload := fam.build(7, 6)
		result, matched := evalIfObfuscatedExpression(payload)
		if !matched {
			t.Errorf("family %q: payload %q did not match the fixture's evaluator", fam.name, payload)
			continue
		}
		if result != "42" {
			t.Errorf("family %q: payload %q evaluated to %q, want 42", fam.name, payload, result)
		}
	}
}

// TestTightPlainPatternRe_DoesNotMatchObfuscatedVariants proves the
// WAF-simulation regex used above genuinely distinguishes "plain" from
// "obfuscated" for every family pair -- if this regressed (the tight
// pattern accidentally also matched an obfuscated variant), the WAF
// fixture would wrongly block the fallback payload too and every
// positive test above would fail for the wrong reason.
func TestTightPlainPatternRe_DoesNotMatchObfuscatedVariants(t *testing.T) {
	for _, fam := range wafBypassPayloadFamilies {
		payload := fam.build(7, 6)
		if tightPlainPatternRe.MatchString(payload) {
			t.Errorf("family %q: obfuscated payload %q was wrongly matched by the tight-plain-pattern WAF simulation", fam.name, payload)
		}
	}
}
