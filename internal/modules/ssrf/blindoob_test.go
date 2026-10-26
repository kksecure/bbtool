package ssrf

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// fakeConfirmer is a scripted oob.Confirmer for tests -- never talks to
// a real Burp instance. Mirrors log4shell's identical test helper (see
// log4shell_test.go) since both packages consume the same oob.Confirmer
// interface the same way.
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

func TestTestBlindOOB_NilConfirmer_NoBehaviorChange(t *testing.T) {
	get := func(v string) (fetchResult, string, error) {
		return fetchResult{status: 200}, "http://target/?url=" + v, nil
	}
	if f := testBlindOOB(context.Background(), nil, "url", get, nil); f != nil {
		t.Errorf("expected nil confirmer to skip the check entirely, got %+v", f)
	}
}

func TestTestBlindOOB_RealInteraction_ReturnsConfirmedExploitedFinding(t *testing.T) {
	var sentURL string
	get := func(v string) (fetchResult, string, error) {
		sentURL = v
		return fetchResult{status: 200}, "http://target/?url=" + v, nil
	}
	confirmer := &fakeConfirmer{confirmed: true, detail: "real HTTP interaction from 203.0.113.7 at 2026-09-14T12:00:00Z"}

	f := testBlindOOB(context.Background(), confirmer, "url", get, nil)
	if f == nil {
		t.Fatal("expected a finding when the OOB provider reports a real interaction")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true -- a real observed OOB interaction is definitive proof")
	}
	if f.Severity != SeverityCritical {
		t.Errorf("severity = %q, want %q", f.Severity, SeverityCritical)
	}
	if f.Evidence != confirmer.detail {
		t.Errorf("evidence = %q, want the real interaction detail %q", f.Evidence, confirmer.detail)
	}
	if confirmer.calls != 1 {
		t.Errorf("expected the confirmer to be called exactly once, got %d", confirmer.calls)
	}
	if sentURL == "" || sentURL[:7] != "http://" {
		t.Errorf("expected get() to be called with a real http:// callback URL, got %q", sentURL)
	}
}

// TestTestBlindOOB_NoInteraction_SuppressesEntirely locks in the
// deliberate design choice (see the function's own doc comment): a
// negative real-OOB result produces NO finding at all, not a
// downgraded one -- there is no honest "unconfirmed blind SSRF" hedge
// to fall back to the way log4shell has a timing signal.
func TestTestBlindOOB_NoInteraction_SuppressesEntirely(t *testing.T) {
	get := func(v string) (fetchResult, string, error) {
		return fetchResult{status: 200}, "http://target/?url=" + v, nil
	}
	confirmer := &fakeConfirmer{confirmed: false}
	if f := testBlindOOB(context.Background(), confirmer, "url", get, nil); f != nil {
		t.Errorf("expected no finding when the OOB provider observed no interaction, got %+v", f)
	}
}

// TestTestBlindOOB_ConfirmerUnreachable_ReturnsNil proves an OOB
// provider that's simply down (Burp closed mid-scan, etc.) never
// fabricates a finding -- unlike log4shell/wpxmlrpc, this technique has
// no timing signal to fall back to, so "unreachable" and "no
// interaction" both mean "nothing reportable," not the same "hedge"
// outcome those packages have.
func TestTestBlindOOB_ConfirmerUnreachable_ReturnsNil(t *testing.T) {
	get := func(v string) (fetchResult, string, error) {
		return fetchResult{status: 200}, "http://target/?url=" + v, nil
	}
	confirmer := &fakeConfirmer{err: errors.New("burp mcp connection lost")}
	if f := testBlindOOB(context.Background(), confirmer, "url", get, nil); f != nil {
		t.Errorf("expected no finding when the OOB provider itself is unreachable, got %+v", f)
	}
}

// TestTest_EndToEnd_BlindSSRFConfirmedViaOOB proves the real wiring:
// a target that never reflects anything content-based techniques could
// key off (a static 200 page, identical regardless of the parameter
// value) still produces a confirmed finding once a real OOB provider
// reports an interaction -- exercising the full Test -> testQueryParam
// -> testBlindOOB path, not just the unit in isolation.
func TestTest_EndToEnd_BlindSSRFConfirmedViaOOB(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>Static page, same for every request</body></html>"))
	}))
	defer srv.Close()

	confirmer := &fakeConfirmer{confirmed: true, detail: "real DNS interaction observed"}
	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, confirmer, nil)

	var found bool
	for _, f := range findings {
		if f.Title == "Blind SSRF confirmed via real OOB callback" {
			found = true
			if !f.Exploited {
				t.Error("expected the end-to-end blind SSRF finding to be Exploited=true")
			}
		}
	}
	if !found {
		t.Errorf("expected a blind SSRF finding via the real OOB confirmer, got %+v", findings)
	}
}
