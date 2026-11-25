package racecheck

import (
	"context"
	"fmt"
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
		// A GET is the companion state read the double-effect measurement
		// issues -- it must be side-effect free. This fixture exposes no
		// JSON counter, so it serves a benign non-JSON page (no counter
		// extractable -> the honest look-alike fallback path is exercised).
		if r.Method == http.MethodGet {
			w.Write([]byte("coupon form page"))
			return
		}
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

// newCounterServer models a single-use "redeem" action that also exposes
// its own usage counter via GET -- the companion-counter shape the real
// double-effect measurement relies on. GET returns {"count": <n>} and is
// side-effect free. POST performs the redeem: when guarded, a mutex
// serializes the whole handler so the counter can only ever reach 1
// (correct dedup); when unguarded, a real check-then-act gap lets
// concurrent requests each increment it. alwaysSucceed makes even a
// losing/duplicate POST return a 200 success-looking body, reproducing
// the exact FP class (an identical generic success page returned to a
// rejected duplicate) that the look-alike heuristic cannot see through
// but the counter delta can.
func newCounterServer(guarded, alwaysSucceed bool) *httptest.Server {
	var mu sync.Mutex
	var used atomic.Bool
	var count atomic.Int64
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprintf(w, `{"count": %d}`, count.Load())
			return
		}
		if guarded {
			mu.Lock()
			defer mu.Unlock()
		}
		if used.Load() {
			if alwaysSucceed {
				w.Write([]byte(`{"status":"ok"}`))
				return
			}
			http.Error(w, "coupon already redeemed", http.StatusConflict)
			return
		}
		time.Sleep(20 * time.Millisecond) // widen the check-then-act window
		used.Store(true)
		count.Add(1)
		w.Write([]byte(`{"status":"ok"}`))
	}))
}

func couponForm() htmlform.Form {
	return htmlform.Form{Action: "/coupon/redeem", Method: "POST", Inputs: []htmlform.Input{
		{Name: "code", Type: "text", Value: "SAVE10"},
	}}
}

// TestTestConcurrentDuplicate_NoCounterYieldsNoFinding is the FP-kill:
// newRaceServer exposes NO JSON counter, so even a genuinely unguarded
// (racy) backend leaves nothing measurable. The old code emitted a
// "possible race" High here purely from successCount >= 2 (2xx + no
// rejection word), which fired on benign dedup endpoints. Without a
// measured counter double-effect there is no ground truth, so no finding
// is produced at all now.
func TestTestConcurrentDuplicate_NoCounterYieldsNoFinding(t *testing.T) {
	srv := newRaceServer(false)
	defer srv.Close()

	findings := TestConcurrentDuplicate(context.Background(), srv.URL+"/coupon", couponForm(), 10, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding without a measurable counter, got %+v", findings)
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

// TestTestConcurrentDuplicate_MeasuredDoubleEffectIsExploited proves the
// real upgrade: against a vulnerable server whose usage counter climbs by
// >= 2 under a concurrent burst, the finding is now Exploited:true -- a
// measured double-effect, not a look-alike. The counter is read from the
// page (a plain GET) before and after the burst.
func TestTestConcurrentDuplicate_MeasuredDoubleEffectIsExploited(t *testing.T) {
	srv := newCounterServer(false, false)
	defer srv.Close()

	findings := TestConcurrentDuplicate(context.Background(), srv.URL, couponForm(), 10, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited:true for a measured double-effect, got %+v", findings[0])
	}
	if !strings.Contains(findings[0].Title, "confirmed") {
		t.Errorf("expected a 'confirmed' title, got %q", findings[0].Title)
	}
	if !strings.Contains(findings[0].Evidence, "count") {
		t.Errorf("expected evidence to name the counter, got %q", findings[0].Evidence)
	}
}

// TestTestConcurrentDuplicate_DedupedCounterSuppressesFalsePositive is the
// FP-killer: a correctly-deduped backend that STILL returns an identical
// success page to the rejected duplicate (successCount would be >= 2, so
// the old look-alike heuristic would raise a High) but only increments
// its counter once. The measured delta is 1, proving no race, so no
// finding is produced at all.
func TestTestConcurrentDuplicate_DedupedCounterSuppressesFalsePositive(t *testing.T) {
	srv := newCounterServer(true, true)
	defer srv.Close()

	findings := TestConcurrentDuplicate(context.Background(), srv.URL, couponForm(), 10, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding (measured single-effect proves no race), got %+v", findings)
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
	// A counter server is used so a real (measured) finding is produced --
	// the look-alike fallback that previously carried this assertion was
	// removed as a false-positive source.
	srv := newCounterServer(false, false)
	defer srv.Close()

	form := htmlform.Form{Action: "/coupon/redeem", Method: "POST", Inputs: []htmlform.Input{
		{Name: "code", Type: "text", Value: "SAVE10"},
		{Name: "email", Type: "email"}, // no Value -- must be synthesized, not left blank
	}}
	findings := TestConcurrentDuplicate(context.Background(), srv.URL+"/coupon", form, 10, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	if !strings.Contains(findings[0].RawRequest, "email=bbtool.test%40example.com") {
		t.Errorf("expected the email field to carry a synthesized value in the raw request, got %q", findings[0].RawRequest)
	}
}
