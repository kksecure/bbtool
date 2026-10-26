package cmdinjection

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"bbtool/internal/htmlform"
)

// simulateShellNormalize mimics a real shell's (or cmd.exe's) own
// interpretation of this package's obfuscation techniques -- ${IFS}
// expands to a space, a quote immediately adjacent to other characters
// is removed (the shell concatenates the quoted fragments back
// together), and a backslash/caret immediately before an ordinary
// character is a no-op escape. Test-fixture plumbing only: bbtool
// itself never executes anything, this just lets a fake vulnerable
// server behave the way a REAL vulnerable shell would once it receives
// one of wafbypass.go's obfuscated payloads.
func simulateShellNormalize(s string) string {
	s = strings.ReplaceAll(s, "${IFS}", " ")
	s = strings.ReplaceAll(s, "'", "")
	s = strings.ReplaceAll(s, `"`, "")
	s = strings.ReplaceAll(s, `\`, "")
	s = strings.ReplaceAll(s, "^", "")
	return s
}

// findEchoedMarkerSimple is findEchoedMarker's counterpart for the
// obfuscated-payload tests below, applied AFTER simulateShellNormalize
// has already expanded ${IFS}/stripped quotes and carets -- at that
// point every obfuscated template's shape converges to the same
// arithmetic-expression/set-echo forms findEchoedMarker already
// recognizes, so this just delegates to it.
func findEchoedMarkerSimple(input string) string {
	return findEchoedMarker(input)
}

// newFakeWAFProtectedPingServer simulates a real vulnerable ping
// feature (same shell-injection shape as newFakeVulnerablePingServer)
// sitting behind a naive WAF/input filter that rejects any request
// whose "host" value contains a literal space character or the literal
// keyword "echo" -- exactly the two things every PLAIN marker-echo
// payload contains, and exactly what the IFS-substitution/quote-
// splitting techniques in wafbypass.go are designed to avoid.
func newFakeWAFProtectedPingServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		if strings.Contains(host, " ") || strings.Contains(host, "echo") {
			fmt.Fprint(w, "Request blocked by security filter\n")
			return
		}
		normalized := simulateShellNormalize(host)
		if m := findEchoedMarkerSimple(normalized); m != "" {
			fmt.Fprintf(w, "PING output for %s\n%s\n", host, m)
			return
		}
		fmt.Fprintf(w, "PING output for %s\nUnknown host\n", host)
	}))
}

// TestTest_ObfuscatedMarkerEchoFallbackFiresWhenWAFBlocksPlainPayloads
// proves the core feature end to end, through the full Test() ->
// testParam() call chain: every plain marker-echo (and plain timing)
// payload contains a space and/or the literal word "echo", so the WAF
// above blocks all of them -- only a quote-split/backslash-split,
// ${IFS}-substituted obfuscated payload gets through, and this must
// still be reported as a fully confirmed, Critical/Exploited:true
// finding, clearly labeled as having needed a WAF-bypass payload.
func TestTest_ObfuscatedMarkerEchoFallbackFiresWhenWAFBlocksPlainPayloads(t *testing.T) {
	srv := newFakeWAFProtectedPingServer(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/ping?host=127.0.0.1", nil, nil, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "OS command injection confirmed") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a command-injection finding via the obfuscated WAF-bypass fallback, got %+v", findings)
	}
	if !found.Exploited || found.Severity != SeverityCritical {
		t.Errorf("expected Exploited=true, Critical severity, got %+v", found)
	}
	if !strings.Contains(found.Title, "WAF-bypass payload") {
		t.Errorf("expected the title to disclose that a WAF-bypass payload was needed, got %q", found.Title)
	}
	if !strings.Contains(found.Description, "did not confirm anything for this parameter") {
		t.Errorf("expected the description to explain the plain payload set failed first, got %q", found.Description)
	}
}

// TestTest_ObfuscatedFallbackNeverTriedWhenPlainPayloadConfirms is the
// negative control: against an ordinary vulnerable target with no WAF
// at all, the plain marker-echo technique confirms on its own first
// (testParam's own call order), so no obfuscated payload should ever
// be sent -- verified directly by failing the test if the server ever
// observes "${IFS}" in the host value.
func TestTest_ObfuscatedFallbackNeverTriedWhenPlainPayloadConfirms(t *testing.T) {
	var obfuscatedPayloadSeen int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		if strings.Contains(host, "${IFS}") {
			atomic.AddInt32(&obfuscatedPayloadSeen, 1)
		}
		if m := findEchoedMarker(host); m != "" {
			fmt.Fprintf(w, "PING output for %s\n%s\n", host, m)
			return
		}
		fmt.Fprintf(w, "PING output for %s\nUnknown host\n", host)
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/ping?host=127.0.0.1", nil, nil, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "OS command injection confirmed") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a command-injection finding via the plain payload set, got %+v", findings)
	}
	if strings.Contains(found.Title, "WAF-bypass payload") {
		t.Errorf("expected the plain (non-obfuscated) payload set to confirm this, got a WAF-bypass-labeled finding: %+v", found)
	}
	if atomic.LoadInt32(&obfuscatedPayloadSeen) != 0 {
		t.Error("expected the obfuscated fallback to never be tried once the plain payload set already confirmed the bug")
	}
}

// newFakeWAFProtectedTimingFetcher is newFakeVulnerableTimingFetcher's
// WAF-protected counterpart: blocks (no sleep at all) any value
// containing a literal space or the literal keyword "sleep" -- exactly
// what every PLAIN timing payload contains -- but still genuinely
// sleeps, proportionally to the requested duration, once an
// obfuscated (${IFS}/quote-split) payload gets through.
func newFakeWAFProtectedTimingFetcher(unitDelay time.Duration) fetchFunc {
	return func(value string) (string, time.Duration, string, error) {
		start := time.Now()
		if strings.Contains(value, " ") || strings.Contains(value, "sleep") {
			return "blocked", time.Since(start), "", nil
		}
		if n, ok := extractSleepSeconds(simulateShellNormalize(value)); ok {
			time.Sleep(time.Duration(n) * unitDelay)
		}
		return "ok", time.Since(start), "", nil
	}
}

// TestObfuscatedTimingPayloads_ConfirmWhenWAFBlocksPlainSleepPayloads
// is the timing-based fallback's own end-to-end proof, at the same
// level TestTimingBlindProbe_* already tests the plain case: against
// the WAF-protected fetcher, the plain timingPayloadTemplates set must
// NOT confirm anything (sanity-checked first, so this test's premise
// is real, not assumed), while obfuscatedTimingPayloadTemplates -- run
// through the exact same timingBlindProbe confirmation math, completely
// unmodified -- does.
// blacklistStrip mimics a real, documented filter shape -- PHP's
// str_replace() removing a fixed list of substrings entirely, applied
// BEFORE the value reaches the shell -- confirmed against one concrete
// public example (DVWA's own "High" security level for this exact
// vulnerability class: github.com/digininja/DVWA/blob/master/
// vulnerabilities/exec/source/high.php), but this fixture simulates the
// general SHAPE (block a fixed token list, nothing smarter), not
// anything DVWA-specific. Removes &&, &, ;, $, (, ), `, ||, and "| "
// (a pipe immediately followed by a space) -- deliberately leaving a
// BARE pipe (no trailing space) untouched, exactly like the real
// filter this is modeled on.
func blacklistStrip(s string) string {
	for _, tok := range []string{"||", "&", ";", "| ", "-", "$", "(", ")", "`"} {
		s = strings.ReplaceAll(s, tok, "")
	}
	return s
}

// newFakeBlacklistFilteredPingServer simulates a real vulnerable ping
// feature sitting behind blacklistStrip's filter -- strict enough to
// mangle EVERY existing payload tier (plain marker-echo needs space+
// "echo"+one of ;/&/|/`/$; the ${IFS}/quote-split obfuscated tier still
// needs $/quotes/&), so only minimalSeparatorPayloads' bare-pipe-plus-
// expr/bare-set-/a shape (needs none of the filtered characters) can
// possibly get through.
func newFakeBlacklistFilteredPingServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		filtered := blacklistStrip(host)
		if m := findEchoedMarker(filtered); m != "" {
			fmt.Fprintf(w, "PING output for %s\n%s\n", host, m)
			return
		}
		fmt.Fprintf(w, "PING output for %s\nUnknown host\n", host)
	}))
}

// TestTest_MinimalSeparatorFallbackFiresWhenBlacklistFiltersEverythingElse
// proves the minimal-character-set tier end to end, through the full
// Test() -> testParam() call chain, against a filter strict enough that
// BOTH earlier tiers (plain, AND ${IFS}/quote-split obfuscated) fail --
// sanity-checked first, so the premise is real, not assumed -- while
// this final tier (bare pipe + expr/bare "set /a", none of the filtered
// characters) still gets through and is reported as a fully confirmed,
// Critical/Exploited:true finding, clearly labeled as such.
func TestTest_MinimalSeparatorFallbackFiresWhenBlacklistFiltersEverythingElse(t *testing.T) {
	srv := newFakeBlacklistFilteredPingServer(t)
	defer srv.Close()

	get := func(value string) (string, time.Duration, string, error) {
		resp, err := http.Get(srv.URL + "/ping?host=" + url.QueryEscape(value))
		if err != nil {
			return "", 0, "", err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return string(body), 0, "", nil
	}

	// Sanity check the test's own premise: neither earlier tier should
	// confirm anything against this filter, or this test would prove
	// nothing about the NEW tier specifically.
	if f := testObfuscatedMarkerEcho(context.Background(), "host", "http://example.com/ping", get, ""); f != nil {
		t.Fatalf("test setup issue: expected the blacklist filter to block the ${IFS}/quote-split tier too, got a finding: %+v", f)
	}

	findings := Test(context.Background(), srv.Client(), srv.URL+"/ping?host=127.0.0.1", nil, nil, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "OS command injection confirmed") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a command-injection finding via the minimal-character-set fallback, got %+v", findings)
	}
	if !found.Exploited || found.Severity != SeverityCritical {
		t.Errorf("expected Exploited=true, Critical severity, got %+v", found)
	}
	if !strings.Contains(found.Title, "minimal-character-set WAF-bypass payload") {
		t.Errorf("expected the title to disclose that a minimal-character-set payload was needed, got %q", found.Title)
	}
}

// TestTest_OnFindingFiresImmediatelyNotAfterWholeBattery locks in a
// real, live-caught bug (2026-09-29, a real DVWA target): Test used to
// only ever report findings via its own return value, which doesn't
// come back until EVERY candidate parameter/field name (the real one
// PLUS every guessed one -- host, hostname, domain, target, address,
// addr, cmd, ...) has finished its own full payload battery. On a
// target where a failed attempt costs a real multi-second delay (a
// Windows `ping` failing to resolve a bogus hostname, in the live
// incident), an ALREADY-CONFIRMED, Critical finding for the real field
// sat completely invisible -- not returned, not persisted, not shown
// anywhere -- for several more MINUTES while the remaining, unrelated
// guessed names were exhausted. onFinding must fire the INSTANT a
// field confirms, not after the whole call returns -- verified here by
// asserting it fires BEFORE any onAttempt call for a later candidate
// name, using a form whose only real field ("ip") confirms on its very
// first payload, with every guessed name after it (host, hostname, ...)
// deliberately left unable to confirm at all.
func TestTest_OnFindingFiresImmediatelyNotAfterWholeBattery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if m := findEchoedMarker(r.PostFormValue("ip")); m != "" {
			fmt.Fprintf(w, "<pre>%s</pre>", m)
			return
		}
		fmt.Fprint(w, "<pre>no output</pre>")
	}))
	defer srv.Close()

	form := htmlform.Form{
		Action: "/exec", Method: "POST",
		Inputs: []htmlform.Input{{Name: "ip", Type: "text"}},
	}

	var events []string
	var findingFiredBeforeOtherFields bool
	onAttempt := func(msg string) {
		events = append(events, "attempt")
		if strings.Contains(msg, "field host") || strings.Contains(msg, "field domain") {
			if !findingFiredBeforeOtherFields {
				t.Errorf("a guessed field's payload was attempted before onFinding ever fired for the real \"ip\" field -- the finding is being held back, not reported immediately")
			}
		}
	}
	onFinding := func(f Finding) {
		findingFiredBeforeOtherFields = true
		events = append(events, "finding:"+f.Title)
	}

	findings := Test(context.Background(), srv.Client(), srv.URL+"/exec", &form, nil, onAttempt, onFinding)

	if !findingFiredBeforeOtherFields {
		t.Fatal("onFinding never fired at all")
	}
	if len(findings) == 0 {
		t.Fatal("expected Test's own return value to still include the finding too")
	}
	t.Logf("event order (first 5): %v", events[:min(5, len(events))])
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestObfuscatedTimingPayloads_ConfirmWhenWAFBlocksPlainSleepPayloads(t *testing.T) {
	get := newFakeWAFProtectedTimingFetcher(80 * time.Millisecond)

	if f := timingBlindProbe(context.Background(), "host", "http://example.com/ping", get, 1, 40*time.Millisecond, 200*time.Millisecond, timingPayloadTemplates); f != nil {
		t.Fatalf("test setup issue: expected the WAF to block every plain timing payload, got a finding: %+v", f)
	}

	f := timingBlindProbe(context.Background(), "host", "http://example.com/ping", get, 1, 40*time.Millisecond, 200*time.Millisecond, obfuscatedTimingPayloadTemplates)
	if f == nil {
		t.Fatal("expected a timing-based finding via the obfuscated WAF-bypass payload set")
	}
	if !f.Exploited || f.Severity != SeverityCritical {
		t.Errorf("expected Exploited=true, Critical severity, got %+v", f)
	}
}
