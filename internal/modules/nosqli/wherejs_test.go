package nosqli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// newFakeVulnerableWhereJSFetcher simulates a backend that really does
// concatenate the injected value into a MongoDB $where JS expression:
// it evaluates the "' && (cond) && 'x" / "\" && (cond) && \"x" shapes
// textually (cond is always "1" or "0" for the boolean-blind path) and
// returns a response whose length changes depending on whether the
// condition evaluated true, mirroring a real app whose result set
// genuinely narrows/widens based on the injected boolean.
func newFakeVulnerableWhereJSFetcher() whereJSFetcher {
	return func(ctx context.Context, payload string) (int, string, string, error) {
		if strings.Contains(payload, "(1)") {
			return 200, "match: original record", "", nil
		}
		if strings.Contains(payload, "(0)") {
			return 200, "no results found", "", nil
		}
		return 200, "match: original record", "", nil // untouched original also matches
	}
}

func newFakeSafeWhereJSFetcher() whereJSFetcher {
	return func(ctx context.Context, payload string) (int, string, string, error) {
		return 200, "match: original record", "", nil
	}
}

func TestWhereJSBooleanBlind_ConfirmsRealInjection(t *testing.T) {
	f, ok := testWhereJSBooleanBlind(context.Background(), newFakeVulnerableWhereJSFetcher(), "original", "test param", "http://example.com/", false, nil)
	if !ok {
		t.Fatal("expected a boolean-blind finding against a genuinely injectable fake backend")
	}
	if !f.Exploited || f.Severity != SeverityHigh {
		t.Errorf("expected Exploited=true, High severity, got %+v", f)
	}
	if !strings.Contains(f.Title, "Boolean-blind MongoDB $where") {
		t.Errorf("unexpected title: %q", f.Title)
	}
}

func TestWhereJSBooleanBlind_NoFindingAgainstSafeApp(t *testing.T) {
	_, ok := testWhereJSBooleanBlind(context.Background(), newFakeSafeWhereJSFetcher(), "original", "test param", "http://example.com/", false, nil)
	if ok {
		t.Error("expected no finding when the response never varies regardless of the injected condition")
	}
}

// TestWhereJSBooleanBlind_DynamicContentNotConfirmed locks in the same
// fresh-baseline-drift guard blindsqli.testInjectionPoint has: content
// that changes between rounds for reasons unrelated to the injected
// condition must not be mistaken for a real oracle.
func TestWhereJSBooleanBlind_DynamicContentNotConfirmed(t *testing.T) {
	call := 0
	f := func(ctx context.Context, payload string) (int, string, string, error) {
		call++
		// Baseline/original drifts on every call -- never a stable
		// reference to compare against.
		return 200, strings.Repeat("x", call*50), "", nil
	}
	_, ok := testWhereJSBooleanBlind(context.Background(), f, "original", "test param", "http://example.com/", false, nil)
	if ok {
		t.Error("expected no finding when the baseline itself drifts between rounds (dynamic content, not a stable oracle)")
	}
}

// newExtractableWhereJSFetcher simulates a backend that genuinely
// concatenates the injected value into a MongoDB $where JS expression
// AND really evaluates it against a live document whose comma-joined
// field names are `secret`. It understands the exact expression shapes
// the extraction phase emits ((...).length<=N and (...).charCodeAt(P)>C)
// plus the (1)/(0) confirmation probes, so a correct binary search
// reconstructs `secret` character by character -- the $where analogue of
// blindsqli's extractable-version fake backend.
func newExtractableWhereJSFetcher(secret string) whereJSFetcher {
	const trueBody = "match: original record padding padding padding padding"
	const falseBody = "no"
	lenRe := regexp.MustCompile(`\.length<=(\d+)`)
	charRe := regexp.MustCompile(`\.charCodeAt\((\d+)\)>(\d+)`)
	return func(ctx context.Context, payload string) (int, string, string, error) {
		cond := func() bool {
			if m := charRe.FindStringSubmatch(payload); m != nil {
				pos, _ := strconv.Atoi(m[1])
				code, _ := strconv.Atoi(m[2])
				if pos < 0 || pos >= len(secret) {
					return false
				}
				return int(secret[pos]) > code
			}
			if m := lenRe.FindStringSubmatch(payload); m != nil {
				n, _ := strconv.Atoi(m[1])
				return len(secret) <= n
			}
			if strings.Contains(payload, "(1)") {
				return true
			}
			if strings.Contains(payload, "(0)") {
				return false
			}
			return true // untouched original baseline
		}()
		if cond {
			return 200, trueBody, "", nil
		}
		return 200, falseBody, "", nil
	}
}

// TestWhereJSBooleanBlind_ExtractsRealFieldNames proves the opt-in
// extraction phase pulls a real, plausibility-gated value (the matched
// document's field names, which always contain _id) out of a genuinely
// injectable backend via the confirmed boolean oracle.
func TestWhereJSBooleanBlind_ExtractsRealFieldNames(t *testing.T) {
	const secret = "_id,user,passwordHash"
	f, ok := testWhereJSBooleanBlind(context.Background(), newExtractableWhereJSFetcher(secret), "original", "test param", "http://example.com/", true, nil)
	if !ok {
		t.Fatal("expected a finding against an extractable backend")
	}
	if !f.Exploited || f.Severity != SeverityHigh {
		t.Errorf("expected Exploited=true, High severity, got %+v", f)
	}
	if !strings.Contains(f.Title, "extracted real document field names") {
		t.Errorf("expected an extraction-titled finding, got title %q", f.Title)
	}
	if !strings.Contains(f.Evidence, secret) || !strings.Contains(f.Description, secret) {
		t.Errorf("expected extracted value %q echoed in evidence/description, got evidence=%q desc=%q", secret, f.Evidence, f.Description)
	}
}

// TestWhereJSBooleanBlind_ExtractionGatedOff confirms default behavior is
// unchanged: with extract=false the same extractable backend yields only
// the injection-point-confirmed finding, never an extraction.
func TestWhereJSBooleanBlind_ExtractionGatedOff(t *testing.T) {
	f, ok := testWhereJSBooleanBlind(context.Background(), newExtractableWhereJSFetcher("_id,user,passwordHash"), "original", "test param", "http://example.com/", false, nil)
	if !ok {
		t.Fatal("expected the injection point to still confirm")
	}
	if strings.Contains(f.Title, "extracted") {
		t.Errorf("extraction must not run when gated off, got title %q", f.Title)
	}
}

// TestWhereJSBooleanBlind_ImplausibleExtractionFallsBack locks in the
// plausibility gate: a confirmed oracle whose extracted value lacks the
// universal _id field must NOT be reported as extracted data -- it falls
// back to the ordinary injection-point-only finding instead of fabricating
// a "real data" claim.
func TestWhereJSBooleanBlind_ImplausibleExtractionFallsBack(t *testing.T) {
	f, ok := testWhereJSBooleanBlind(context.Background(), newExtractableWhereJSFetcher("aaa,bbb,ccc"), "original", "test param", "http://example.com/", true, nil)
	if !ok {
		t.Fatal("expected the injection point to still confirm")
	}
	if strings.Contains(f.Title, "extracted") {
		t.Errorf("implausible extraction (no _id) must not be reported as extracted data, got title %q", f.Title)
	}
}

var whereJSSleepMsRe = regexp.MustCompile(`sleep\((\d+)\)|-s<(\d+)\)`)

func extractWhereJSSleepMillis(payload string) (int, bool) {
	m := whereJSSleepMsRe.FindStringSubmatch(payload)
	if m == nil {
		return 0, false
	}
	for _, g := range m[1:] {
		if g != "" {
			n, err := strconv.Atoi(g)
			return n, err == nil
		}
	}
	return 0, false
}

// newFakeVulnerableWhereJSTimingFetcher simulates a backend that really
// executes the injected sleep()/busy-wait condition: it sleeps
// unitDelay PER REQUESTED SECOND parsed out of the payload (the
// condition text embeds milliseconds, so this divides by 1000 first) --
// a genuine injected delay scales linearly with the requested duration.
func newFakeVulnerableWhereJSTimingFetcher(unitDelay time.Duration) whereJSFetcher {
	return func(ctx context.Context, payload string) (int, string, string, error) {
		if ms, ok := extractWhereJSSleepMillis(payload); ok {
			time.Sleep(time.Duration(ms/1000) * unitDelay)
		}
		return 200, "ok", "", nil
	}
}

func newFakeWAFThrottleWhereJSTimingFetcher(fixedDelay time.Duration) whereJSFetcher {
	return func(ctx context.Context, payload string) (int, string, string, error) {
		if _, ok := extractWhereJSSleepMillis(payload); ok {
			time.Sleep(fixedDelay)
		}
		return 200, "ok", "", nil
	}
}

func newFakeSafeWhereJSTimingFetcher() whereJSFetcher {
	return func(ctx context.Context, payload string) (int, string, string, error) {
		return 200, "ok", "", nil
	}
}

func TestWhereJSTimingBlindProbe_RealScalingDelayConfirmed(t *testing.T) {
	get := newFakeVulnerableWhereJSTimingFetcher(80 * time.Millisecond)
	f, ok := whereJSTimingBlindProbe(context.Background(), get, "original", "test param", "http://example.com/", 1, 40*time.Millisecond, 200*time.Millisecond, nil)
	if !ok {
		t.Fatal("expected a time-based finding against a genuinely scaling delay")
	}
	if !f.Exploited || f.Severity != SeverityHigh {
		t.Errorf("expected Exploited=true, High severity, got %+v", f)
	}
	if !strings.Contains(f.Title, "Time-based blind MongoDB $where") {
		t.Errorf("unexpected title: %q", f.Title)
	}
}

func TestWhereJSTimingBlindProbe_FixedWAFThrottleNotConfirmed(t *testing.T) {
	get := newFakeWAFThrottleWhereJSTimingFetcher(60 * time.Millisecond)
	_, ok := whereJSTimingBlindProbe(context.Background(), get, "original", "test param", "http://example.com/", 1, 40*time.Millisecond, 200*time.Millisecond, nil)
	if ok {
		t.Error("expected no finding when the delay reproduces but doesn't scale with the requested duration (WAF-throttle-shaped)")
	}
}

func TestWhereJSTimingBlindProbe_NoFindingWhenNothingDelays(t *testing.T) {
	get := newFakeSafeWhereJSTimingFetcher()
	_, ok := whereJSTimingBlindProbe(context.Background(), get, "original", "test param", "http://example.com/", 1, 40*time.Millisecond, 200*time.Millisecond, nil)
	if ok {
		t.Error("expected no finding against a safe app")
	}
}

func TestWhereJSTimingBlindProbe_BailsOutWhenBaselineTooVolatile(t *testing.T) {
	call := 0
	get := func(ctx context.Context, payload string) (int, string, string, error) {
		call++
		if call == 1 {
			time.Sleep(1 * time.Millisecond)
		} else if call == 2 {
			time.Sleep(300 * time.Millisecond) // swings well past the 200ms variance floor
		}
		return 200, "ok", "", nil
	}
	_, ok := whereJSTimingBlindProbe(context.Background(), get, "original", "test param", "http://example.com/", 1, 40*time.Millisecond, 200*time.Millisecond, nil)
	if ok {
		t.Error("expected no finding when the two baseline samples themselves disagree by more than the variance floor")
	}
}

// TestWhereInjection_QueryParamEndToEnd exercises the full Test-level
// entry point (URL parsing, candidate-param enumeration, real HTTP
// round-trips) against a fake HTTP server that behaves like a real
// Express+Mongoose app forwarding a query param's string value
// straight into $where.
func TestWhereInjection_QueryParamEndToEnd(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("category")
		if strings.Contains(q, "&& (1) &&") {
			w.Write([]byte("match: original record"))
			return
		}
		if strings.Contains(q, "&& (0) &&") {
			w.Write([]byte("no results found"))
			return
		}
		if q == "fizzy" {
			w.Write([]byte("match: original record"))
			return
		}
		w.Write([]byte("no results found"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := TestWhereInjection(context.Background(), srv.Client(), srv.URL+"/search?category=fizzy", "", false, nil)
	if len(findings) == 0 {
		t.Fatal("expected a finding against a genuinely vulnerable query parameter")
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited=true, got %+v", findings[0])
	}
}

func TestWhereInjection_SafeAppProducesNoFinding(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("no results found"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := TestWhereInjection(context.Background(), srv.Client(), srv.URL+"/search?category=fizzy", "", false, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a safe app, got %+v", findings)
	}
}

func TestWhereInjectionWithFetcher_UsableAsGraphQLStyleFetcher(t *testing.T) {
	fetch := func(ctx context.Context, payload string) (int, string, string, error) {
		if strings.Contains(payload, "(1)") {
			return 200, `{"data":{"products":[{"id":1}]}}`, "", nil
		}
		if strings.Contains(payload, "(0)") {
			return 200, `{"data":{"products":[]}}`, "", nil
		}
		return 200, `{"data":{"products":[{"id":1}]}}`, "", nil
	}
	f, ok := TestWhereInjectionWithFetcher(context.Background(), "fizzy", "GraphQL argument category", "http://example.com/graphql", fetch, nil)
	if !ok {
		t.Fatal("expected a finding via the generic fetcher entry point")
	}
	if !f.Exploited {
		t.Errorf("expected Exploited=true, got %+v", f)
	}
}
