package racecheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"bbtool/internal/htmlform"
)

func TestIsCandidateForm(t *testing.T) {
	cases := []struct {
		form       htmlform.Form
		buttonText string
		want       bool
	}{
		{htmlform.Form{Action: "/coupon/redeem"}, "Apply Coupon", true},
		{htmlform.Form{Action: "/checkout/pay"}, "Apply Coupon", false},
		{htmlform.Form{Action: "/account/delete"}, "Claim", false},
		{htmlform.Form{Action: "/contact"}, "Submit", false},
	}
	for _, c := range cases {
		got := IsCandidateForm(c.form, c.buttonText)
		if got != c.want {
			t.Errorf("IsCandidateForm(%+v, %q) = %v, want %v", c.form, c.buttonText, got, c.want)
		}
	}
}

// newRaceServer implements a "single-use coupon" redeem endpoint with a
// real check-then-act gap when guarded=false (no locking ACROSS the
// used-flag check-then-set sequence), so genuinely concurrent requests
// can both see the coupon as not-yet-used -- a real business-logic
// TOCTOU race, not a simulated one. When guarded=true, a mutex held
// across the whole handler serializes requests, the correct fix.
//
// used is an atomic.Bool (not a plain bool) purely so the unguarded
// case's individual Load/Store calls are themselves memory-safe under
// Go's own race detector -- this does NOT close the intended TOCTOU gap
// (Load, sleep, then Store are still three separate, unsynchronized
// steps when guarded=false, exactly like the real check-then-act bug
// this simulates), it only avoids flagging a Go-level data race on top
// of the deliberate, logical one this fixture exists to reproduce.
func newRaceServer(guarded bool) *httptest.Server {
	var mu sync.Mutex
	var used atomic.Bool
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if guarded {
			mu.Lock()
			defer mu.Unlock()
		}
		if used.Load() {
			http.Error(w, "coupon already redeemed", http.StatusConflict)
			return
		}
		time.Sleep(20 * time.Millisecond) // widen the check-then-act window
		used.Store(true)
		w.Write([]byte("coupon redeemed successfully"))
	}))
}

func couponForm() htmlform.Form {
	return htmlform.Form{Action: "/coupon/redeem", Method: "POST", Inputs: []htmlform.Input{
		{Name: "code", Type: "text", Value: "SAVE10"},
	}}
}

func TestTestConcurrentDuplicate_UnguardedServerRaces(t *testing.T) {
	srv := newRaceServer(false)
	defer srv.Close()

	findings := TestConcurrentDuplicate(context.Background(), srv.URL+"/coupon", couponForm(), 10, nil)
	// Exploited is deliberately false: no backend-state check (did the
	// coupon actually get applied twice) exists here, only that multiple
	// concurrent requests looked successful -- the finding's own title/
	// description already say "possible"/"verify manually."
	if len(findings) != 1 || findings[0].Exploited {
		t.Fatalf("expected a non-exploited race-condition finding against the unguarded server, got %+v", findings)
	}
	if !strings.Contains(findings[0].Title, "race condition") {
		t.Errorf("unexpected title: %q", findings[0].Title)
	}
	if findings[0].RawRequest == "" {
		t.Error("expected a captured raw request")
	}
}

func TestTestConcurrentDuplicate_GuardedServerDoesNotRace(t *testing.T) {
	srv := newRaceServer(true)
	defer srv.Close()

	findings := TestConcurrentDuplicate(context.Background(), srv.URL+"/coupon", couponForm(), 10, nil)
	// No finding at all, deliberately -- a clean "not observed" result is
	// not persisted (see TestConcurrentDuplicate's own doc comment on the
	// "attempted, not confirmed" noise class this avoids).
	if len(findings) != 0 {
		t.Fatalf("expected no finding against the properly-guarded server, got %+v", findings)
	}
}

// TestTestConcurrentDuplicate_SynthesizesRealisticOtherFieldValues locks
// in a real coverage gap: a form field with a required-format server-
// side validator (e.g. type="email") left blank (its own default HTML
// value) alongside the field the race test actually cares about could
// get the whole burst of requests rejected by validation before ever
// reaching the race condition itself. The other field must now get a
// plausible synthesized value instead of staying empty.
func TestTestConcurrentDuplicate_SynthesizesRealisticOtherFieldValues(t *testing.T) {
	srv := newRaceServer(false)
	defer srv.Close()

	form := htmlform.Form{Action: "/coupon/redeem", Method: "POST", Inputs: []htmlform.Input{
		{Name: "code", Type: "text", Value: "SAVE10"},
		{Name: "email", Type: "email"}, // no Value -- must be synthesized, not left blank
	}}
	findings := TestConcurrentDuplicate(context.Background(), srv.URL+"/coupon", form, 2, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	if !strings.Contains(findings[0].RawRequest, "email=bbtool.test%40example.com") {
		t.Errorf("expected the email field to carry a synthesized value in the raw request, got %q", findings[0].RawRequest)
	}
}
