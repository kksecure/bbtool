package log4shell

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bbtool/internal/htmlform"
)

// fakeConfirmer is a scripted oob.Confirmer for tests -- never talks
// to a real Burp instance. sendErr, if set, simulates the OOB
// provider itself being unreachable (distinct from confirmed=false,
// which means "reachable, but no interaction arrived").
type fakeConfirmer struct {
	confirmed bool
	detail    string
	err       error
	calls     int
}

func (f *fakeConfirmer) Confirm(ctx context.Context, send func(host string) error) (bool, string, error) {
	f.calls++
	if f.err != nil {
		return false, "", f.err
	}
	if err := send("fake-collab-host.oastify.com"); err != nil {
		return false, "", err
	}
	return f.confirmed, f.detail, nil
}

// withShortTimingGap temporarily shrinks minTimingGap for a fast test
// run, restoring it afterward -- see the var's own doc comment.
func withShortTimingGap(t *testing.T) {
	t.Helper()
	orig := minTimingGap
	minTimingGap = 40 * time.Millisecond
	t.Cleanup(func() { minTimingGap = orig })
}

func containsJNDI(s string) bool {
	return strings.Contains(s, "jndi") || strings.Contains(s, "${${lower:j}}") || strings.Contains(s, "${::-j}")
}

// newFakeVulnerableServer simulates a real app whose logging call
// blocks synchronously on a JNDI lookup: sleeps a fixed, test-scale
// delay whenever the given header OR any QUERY-STRING value looks like
// one of this package's JNDI payloads. Deliberately checks the query
// string only (not the POST body) -- see newFakeFormVulnerableServer
// for the form-specific fixture -- so a test targeting the header/
// query-param paths can't accidentally also "pass" via the query
// params TestParams always tries before form fields.
func newFakeVulnerableServer(t *testing.T, delay time.Duration) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vulnerable := false
		for _, values := range r.Header {
			for _, v := range values {
				if containsJNDI(v) {
					vulnerable = true
				}
			}
		}
		for _, values := range r.URL.Query() {
			for _, v := range values {
				if containsJNDI(v) {
					vulnerable = true
				}
			}
		}
		if vulnerable {
			time.Sleep(delay)
		}
		w.Write([]byte("ok"))
	}))
}

// newFakeFormVulnerableServer simulates an app that only logs POST
// BODY values (never the query string) -- isolates the form-field-
// specific code path in TestParams, which always tries query
// parameters first.
func newFakeFormVulnerableServer(t *testing.T, delay time.Duration) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		vulnerable := false
		for _, values := range r.PostForm {
			for _, v := range values {
				if containsJNDI(v) {
					vulnerable = true
				}
			}
		}
		if vulnerable {
			time.Sleep(delay)
		}
		w.Write([]byte("ok"))
	}))
}

// newGlobalSlowdownServer simulates a target that's fast when its
// baseline is first measured but becomes uniformly slow for EVERY
// request afterward -- including a plain, payload-free one -- for
// reasons that have nothing to do with the injected JNDI value (real,
// unrelated volatility). This is the exact false positive confirmed
// live against gdc-tech.com: five consecutive plain requests with no
// payload at all swung from 334ms to 21+ seconds. The first two
// requests (measureBaseline's own two samples) are fast; every
// connection after that sleeps past the timing gap.
func newGlobalSlowdownServer(t *testing.T, slowAfter time.Duration) *httptest.Server {
	t.Helper()
	var n int
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if n > 2 {
			time.Sleep(slowAfter)
		}
		w.Write([]byte("ok"))
	}))
}

// TestTestHeaders_GlobalVolatilityProducesNoFinding locks in the fix
// for a real false positive: a "reproduced twice" delay is NOT enough
// evidence of a JNDI-specific signal if the whole target has simply
// become slow for everything, unrelated to the injected payload. The
// post-hit plain-request sanity check this test locks in is what
// tells the two cases apart -- without it, this exact fixture
// reproduces the live gdc-tech.com false positive deterministically.
func TestTestHeaders_GlobalVolatilityProducesNoFinding(t *testing.T) {
	withShortTimingGap(t)
	srv := newGlobalSlowdownServer(t, 90*time.Millisecond)
	defer srv.Close()

	findings := TestHeaders(context.Background(), srv.URL+"/", nil, nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the WHOLE target (not just the JNDI payload) is slow, got %+v", findings)
	}
}

func TestTestParams_GlobalVolatilityProducesNoFinding(t *testing.T) {
	withShortTimingGap(t)
	srv := newGlobalSlowdownServer(t, 90*time.Millisecond)
	defer srv.Close()

	findings := TestParams(context.Background(), srv.URL+"/?q=x", nil, nil, nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the WHOLE target (not just the JNDI payload) is slow, got %+v", findings)
	}
}

// TestTestHeaders_NoConfirmer_DropsTimingHit locks in the OOB-confirm-or-
// drop fix: with no OOB provider wired (nil confirmer), a reproducible
// timing anomaly is NOT reported at all. The old Medium/Exploited:false
// timing-only hedge was a false-positive class (the signal can't
// discriminate log4j from unrelated network behavior -- WAF egress
// checks, SSRF-prone code, etc.) and is gone; the timing observation
// survives only on the live-log channel.
func TestTestHeaders_NoConfirmer_DropsTimingHit(t *testing.T) {
	withShortTimingGap(t)
	srv := newFakeVulnerableServer(t, 80*time.Millisecond)
	defer srv.Close()

	findings := TestHeaders(context.Background(), srv.URL+"/", nil, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected a bare timing hit with no OOB provider to be dropped, got %d: %+v", len(findings), findings)
	}
}

func TestTestHeaders_NoFindingWhenNothingDelays(t *testing.T) {
	withShortTimingGap(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	findings := TestHeaders(context.Background(), srv.URL+"/", nil, nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a safe app, got %+v", findings)
	}
}

func TestTestParams_ConfirmsReproducibleDelayViaQueryParam(t *testing.T) {
	withShortTimingGap(t)
	srv := newFakeVulnerableServer(t, 80*time.Millisecond)
	defer srv.Close()

	// A real OOB confirmer is required for ANYTHING to be reported now --
	// a timing hit alone is dropped. With a confirmed callback the query-
	// param path produces the Critical confirmed finding.
	confirmer := &fakeConfirmer{confirmed: true, detail: "real DNS interaction observed"}
	findings := TestParams(context.Background(), srv.URL+"/?x=1", nil, confirmer, nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited || findings[0].Severity != SeverityCritical {
		t.Errorf("expected a Critical/Exploited confirmed finding, got %+v", findings[0])
	}
	if !strings.Contains(findings[0].Title, "parameter") {
		t.Errorf("expected a parameter-based title, got %q", findings[0].Title)
	}
}

func TestTestParams_ConfirmsReproducibleDelayViaFormField(t *testing.T) {
	withShortTimingGap(t)
	srv := newFakeFormVulnerableServer(t, 80*time.Millisecond)
	defer srv.Close()

	form := htmlform.Form{
		Action: "/submit",
		Method: "POST",
		Inputs: []htmlform.Input{
			{Name: "comment", Type: "text", Value: "hello"},
		},
	}
	confirmer := &fakeConfirmer{confirmed: true, detail: "real DNS interaction observed"}
	findings := TestParams(context.Background(), srv.URL+"/submit", &form, confirmer, nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Title, "form field") {
		t.Errorf("expected a form-field-based title, got %q", findings[0].Title)
	}
}

// TestTestParams_SynthesizesRealisticValueForOtherRequiredFields locks
// in a real coverage gap: every OTHER form field used to be submitted
// with its own blank default value, so a form with a required,
// format-validated field would have the whole request rejected before
// the payload's own field was ever reached. SyntheticValue() now fills
// it with a realistic value instead of leaving it blank.
func TestTestParams_SynthesizesRealisticValueForOtherRequiredFields(t *testing.T) {
	withShortTimingGap(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.PostFormValue("contact_email") == "" {
			w.Write([]byte("rejected: contact_email is required"))
			return
		}
		vulnerable := false
		for _, values := range r.PostForm {
			for _, v := range values {
				if containsJNDI(v) {
					vulnerable = true
				}
			}
		}
		if vulnerable {
			time.Sleep(80 * time.Millisecond)
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	form := htmlform.Form{
		Action: "/submit",
		Method: "POST",
		Inputs: []htmlform.Input{
			{Name: "comment", Type: "text", Value: "hello"},
			{Name: "contact_email", Type: "email"},
		},
	}
	confirmer := &fakeConfirmer{confirmed: true, detail: "real DNS interaction observed"}
	findings := TestParams(context.Background(), srv.URL+"/submit", &form, confirmer, nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding once contact_email is synthesized non-empty (the server rejects the whole request otherwise), got %d: %+v", len(findings), findings)
	}
}

func TestTestHeaders_OOBConfirmed_ReportsCriticalConfirmedFinding(t *testing.T) {
	withShortTimingGap(t)
	srv := newFakeVulnerableServer(t, 80*time.Millisecond)
	defer srv.Close()

	confirmer := &fakeConfirmer{confirmed: true, detail: "real DNS interaction from 203.0.113.5 at 2026-09-08T12:00:00Z"}
	findings := TestHeaders(context.Background(), srv.URL+"/", confirmer, nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !f.Exploited || f.Severity != SeverityCritical {
		t.Errorf("expected Exploited=true, Critical severity on a real OOB confirmation, got %+v", f)
	}
	if !strings.Contains(f.Title, "CONFIRMED") {
		t.Errorf("expected the title to say CONFIRMED, got %q", f.Title)
	}
	if f.Evidence != confirmer.detail {
		t.Errorf("expected the real interaction detail as evidence, got %q", f.Evidence)
	}
	if confirmer.calls == 0 {
		t.Error("expected the confirmer to actually be called")
	}
}

func TestTestHeaders_OOBNotConfirmed_SuppressesFinding(t *testing.T) {
	withShortTimingGap(t)
	srv := newFakeVulnerableServer(t, 80*time.Millisecond)
	defer srv.Close()

	confirmer := &fakeConfirmer{confirmed: false}
	findings := TestHeaders(context.Background(), srv.URL+"/", confirmer, nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected the timing hit to be suppressed (no real OOB interaction), got %+v", findings)
	}
	if confirmer.calls == 0 {
		t.Error("expected the confirmer to actually be called")
	}
}

// TestTestHeaders_OOBProviderUnreachable_DropsFinding: an OOB provider
// that's simply down (Burp closed mid-scan) can't confirm the hit, and a
// bare timing anomaly has no standalone evidentiary value to fall back
// to -- so NOTHING is persisted (OOB-confirm-or-drop, like ssrf's
// testBlindOOB on an unreachable confirmer). The old Medium timing-only
// hedge is gone.
func TestTestHeaders_OOBProviderUnreachable_DropsFinding(t *testing.T) {
	withShortTimingGap(t)
	srv := newFakeVulnerableServer(t, 80*time.Millisecond)
	defer srv.Close()

	confirmer := &fakeConfirmer{err: errors.New("burp connection lost")}
	findings := TestHeaders(context.Background(), srv.URL+"/", confirmer, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected an unconfirmable timing hit to be dropped when the OOB provider is unreachable, got %d: %+v", len(findings), findings)
	}
	if confirmer.calls == 0 {
		t.Error("expected the confirmer to actually be attempted")
	}
}

func TestDoubleConfirmDelay_RequiresReproduction(t *testing.T) {
	calls := 0
	fetch := func() (time.Duration, string, error) {
		calls++
		if calls == 1 {
			return 100 * time.Millisecond, "", nil // delayed once
		}
		return 1 * time.Millisecond, "", nil // NOT delayed the second time -- a fluke, not confirmed
	}
	_, _, _, ok := doubleConfirmDelay(1*time.Millisecond, 40*time.Millisecond, fetch)
	if ok {
		t.Error("expected no confirmation when the delay doesn't reproduce")
	}
}

func TestIsDelayed_RespectsAbsoluteFloor(t *testing.T) {
	if isDelayed(1*time.Millisecond, 5*time.Millisecond, 40*time.Millisecond) {
		t.Error("expected a small gap to NOT be flagged")
	}
	if !isDelayed(1*time.Millisecond, 50*time.Millisecond, 40*time.Millisecond) {
		t.Error("expected a gap clearing the floor to be flagged")
	}
}

// TestMeasureBaseline_BailsOutWhenVolatile locks in the same fix
// cmdinjection/timing.go's baselineVarianceFloor exists for (see this
// file's own baselineVarianceFloor doc comment): two baseline samples
// disagreeing by more than the floor mean this target's latency can't
// be trusted as a reference, so callers must bail out honestly.
func TestMeasureBaseline_BailsOutWhenVolatile(t *testing.T) {
	calls := 0
	fetch := func() (time.Duration, string, error) {
		calls++
		if calls == 1 {
			return 100 * time.Millisecond, "", nil
		}
		return 3 * time.Second, "", nil // disagrees by way more than baselineVarianceFloor (2s)
	}
	if _, ok := measureBaseline(fetch); ok {
		t.Error("expected measureBaseline to report not-ok when two samples disagree by more than baselineVarianceFloor")
	}
}

// TestMeasureBaseline_UsesHigherOfTwoAgreeingSamples locks in that a
// lucky-fast first sample doesn't understate the baseline once a
// second, agreeing sample is available.
func TestMeasureBaseline_UsesHigherOfTwoAgreeingSamples(t *testing.T) {
	calls := 0
	fetch := func() (time.Duration, string, error) {
		calls++
		if calls == 1 {
			return 100 * time.Millisecond, "", nil
		}
		return 300 * time.Millisecond, "", nil
	}
	got, ok := measureBaseline(fetch)
	if !ok {
		t.Fatal("expected ok=true for two agreeing samples")
	}
	if got != 300*time.Millisecond {
		t.Errorf("baseline = %s, want the higher sample (300ms)", got)
	}
}

// TestMeasureBaseline_ErrorsPropagate ensures a fetch failure on either
// baseline sample is reported as not-ok, not silently ignored.
func TestMeasureBaseline_ErrorsPropagate(t *testing.T) {
	fetch := func() (time.Duration, string, error) {
		return 0, "", errors.New("boom")
	}
	if _, ok := measureBaseline(fetch); ok {
		t.Error("expected ok=false when the fetch itself errors")
	}
}
