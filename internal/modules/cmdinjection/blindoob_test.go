package cmdinjection

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// fakeConfirmer is a scripted oob.Confirmer for tests -- never talks to
// a real Burp instance. Mirrors ssrf/xxe's identical test helper (see
// ssrf/blindoob_test.go) since every package consuming oob.Confirmer
// uses the same one.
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

// newFakeBlindOOBServer simulates a target whose response never
// reflects anything and never delays, regardless of payload -- the
// genuinely blind/asynchronous shape only testBlindOOB can ever catch
// (every other technique in this package needs either reflected
// content or a measurable delay).
func newFakeBlindOOBServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<result>ok</result>"))
	}))
}

func fakeGet(srv *httptest.Server) fetchFunc {
	return func(paramValue string) (string, time.Duration, string, error) {
		return "<result>ok</result>", time.Millisecond, "GET " + srv.URL, nil
	}
}

func TestTestBlindOOB_NilConfirmer_NoBehaviorChange(t *testing.T) {
	srv := newFakeBlindOOBServer(t)
	defer srv.Close()
	if f := testBlindOOB(context.Background(), "host", srv.URL, fakeGet(srv), nil); f != nil {
		t.Errorf("expected nil confirmer to skip the check entirely, got %+v", f)
	}
}

func TestTestBlindOOB_RealInteraction_ReturnsConfirmedExploitedFinding(t *testing.T) {
	srv := newFakeBlindOOBServer(t)
	defer srv.Close()

	confirmer := &fakeConfirmer{confirmed: true, detail: "real DNS interaction from 203.0.113.7 at 2026-10-24T12:00:00Z"}
	f := testBlindOOB(context.Background(), "host", srv.URL, fakeGet(srv), confirmer)
	if f == nil {
		t.Fatal("expected a finding when the OOB provider reports a real interaction")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true -- a real observed OOB interaction is definitive proof")
	}
	if f.Severity != SeverityCritical {
		t.Errorf("severity = %q, want %q", f.Severity, SeverityCritical)
	}
	if confirmer.calls != 1 {
		t.Errorf("expected the confirmer to be called exactly once, got %d", confirmer.calls)
	}
}

// TestTestBlindOOB_NoInteraction_SuppressesEntirely locks in the
// deliberate design choice (see the function's own doc comment, mirrors
// ssrf.testBlindOOB/xxe.testBlindOOB's identical reasoning): a negative
// real-OOB result produces NO finding at all, not a downgraded one.
func TestTestBlindOOB_NoInteraction_SuppressesEntirely(t *testing.T) {
	srv := newFakeBlindOOBServer(t)
	defer srv.Close()

	confirmer := &fakeConfirmer{confirmed: false}
	if f := testBlindOOB(context.Background(), "host", srv.URL, fakeGet(srv), confirmer); f != nil {
		t.Errorf("expected no finding when the OOB provider observed no interaction, got %+v", f)
	}
}

func TestTestBlindOOB_ConfirmerUnreachable_ReturnsNil(t *testing.T) {
	srv := newFakeBlindOOBServer(t)
	defer srv.Close()

	confirmer := &fakeConfirmer{err: errors.New("burp mcp connection lost")}
	if f := testBlindOOB(context.Background(), "host", srv.URL, fakeGet(srv), confirmer); f != nil {
		t.Errorf("expected no finding when the OOB provider itself is unreachable, got %+v", f)
	}
}

// TestTestBlindOOB_OneFailedAttemptDoesNotAbortRemainingTemplates
// proves a single get() error (a timeout, a WAF block on one particular
// separator) never stops the remaining payload templates from being
// tried within the same Confirm call -- each is an independent,
// standalone guess.
func TestTestBlindOOB_OneFailedAttemptDoesNotAbortRemainingTemplates(t *testing.T) {
	var attempts int
	get := func(paramValue string) (string, time.Duration, string, error) {
		attempts++
		if attempts == 1 {
			return "", 0, "", errors.New("simulated timeout on the first template")
		}
		return "<result>ok</result>", time.Millisecond, "GET /", nil
	}
	confirmer := &fakeConfirmer{confirmed: true, detail: "real DNS interaction observed"}
	f := testBlindOOB(context.Background(), "host", "http://target/", get, confirmer)
	if f == nil {
		t.Fatal("expected a finding -- the first template's error must not abort the rest")
	}
	wantAttempts := len(oobPayloadTemplates) + len(windowsOOBPayloadTemplates)
	if attempts != wantAttempts {
		t.Errorf("expected all %d templates to be attempted despite the first one failing, got %d attempts", wantAttempts, attempts)
	}
}

// TestTest_EndToEnd_BlindCommandInjectionConfirmedViaOOB proves the
// full Test -> testParam -> testBlindOOB wiring: a target that never
// reflects anything and never delays still produces a confirmed finding
// once a real OOB provider reports an interaction.
func TestTest_EndToEnd_BlindCommandInjectionConfirmedViaOOB(t *testing.T) {
	srv := newFakeBlindOOBServer(t)
	defer srv.Close()

	confirmer := &fakeConfirmer{confirmed: true, detail: "real DNS interaction observed"}
	findings := Test(context.Background(), srv.Client(), srv.URL+"/?ip=test", nil, confirmer, nil, nil)

	var found bool
	for _, f := range findings {
		if f.Title == "Blind OS command injection confirmed in parameter ip via real OOB callback" {
			found = true
			if !f.Exploited {
				t.Error("expected the end-to-end blind command injection finding to be Exploited=true")
			}
		}
	}
	if !found {
		t.Errorf("expected a blind command injection finding via the real OOB confirmer, got %+v", findings)
	}
}
