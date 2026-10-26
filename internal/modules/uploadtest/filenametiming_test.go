package uploadtest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestFilenameTimingProbe_ConfirmsReproducibleProportionalDelay covers
// the real-vulnerability path: a genuine injected sleep that scales up
// proportionally across all three confirmation rounds -- the exact
// discipline the live single-shot version of this check (baseline
// sampled once, reused/cached across every timing-based payload,
// never re-verified) never applied at all.
func TestFilenameTimingProbe_ConfirmsReproducibleProportionalDelay(t *testing.T) {
	calls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch calls {
		case 1, 2: // the two baseline uploads
		case 3: // round 1 (sleepSecs=1 -> 80ms)
			time.Sleep(80 * time.Millisecond)
		case 4: // round 2 (2x -> 160ms, ratio 2.0)
			time.Sleep(160 * time.Millisecond)
		case 5: // round 3 (5x -> 400ms, ratio 5.0)
			time.Sleep(400 * time.Millisecond)
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL, ActionURL: srv.URL + "/upload", Method: http.MethodPost, FieldName: "file"}
	p := filenameTimingInjectionPayload("abc123", 1)

	f := filenameTimingProbeWithParams(context.Background(), form, p,
		1, 40*time.Millisecond, 200*time.Millisecond, 1.4, 5, 2.5, func(pp payload) (submitResult, error) { return submit(context.Background(), srv.Client(), form, pp) })
	if !f.Exploited {
		t.Fatalf("expected Exploited=true against a target whose delay genuinely scales proportionally, got %+v", f)
	}
}

// TestFilenameTimingProbe_NoFindingWhenNothingIsSlow covers the safe
// (filename not passed into a shell at all) target: nothing ever
// delays.
func TestFilenameTimingProbe_NoFindingWhenNothingIsSlow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL, ActionURL: srv.URL, Method: http.MethodPost, FieldName: "file"}
	p := filenameTimingInjectionPayload("abc123", 1)

	f := filenameTimingProbeWithParams(context.Background(), form, p,
		1, 40*time.Millisecond, 200*time.Millisecond, 1.4, 5, 2.5, func(pp payload) (submitResult, error) { return submit(context.Background(), srv.Client(), form, pp) })
	if f.Exploited {
		t.Errorf("expected Exploited=false against a safe target, got %+v", f)
	}
}

// TestFilenameTimingProbe_SingleShotFalsePositiveNotConfirmed reproduces
// the EXACT live false positive (2026-10-06, www.dotsquares.com/contact):
// a one-off ~9s gap on a SINGLE upload, with no reproduction at any
// other requested delay -- the old single-shot check (one baseline
// sample, one candidate sample, 70%-of-expected-delay threshold) would
// have reported this as "possible blind command injection"; the fixed
// three-round discipline requires round 2 (doubling the requested
// sleep) to ALSO show a proportionally larger delay, which a one-off
// upload-timing fluke never does.
func TestFilenameTimingProbe_SingleShotFalsePositiveNotConfirmed(t *testing.T) {
	calls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch calls {
		case 1, 2: // baselines -- fast, agree
		case 3: // round 1 (sleepSecs=1) -- one-off fluke delay, clears gapFloor
			time.Sleep(90 * time.Millisecond)
		case 4: // round 2 (2x) -- did NOT scale up at all, back to normal
			time.Sleep(10 * time.Millisecond)
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL, ActionURL: srv.URL + "/upload", Method: http.MethodPost, FieldName: "file"}
	p := filenameTimingInjectionPayload("abc123", 1)

	f := filenameTimingProbeWithParams(context.Background(), form, p,
		1, 40*time.Millisecond, 200*time.Millisecond, 1.4, 5, 2.5, func(pp payload) (submitResult, error) { return submit(context.Background(), srv.Client(), form, pp) })
	if f.Exploited {
		t.Errorf("expected no confirmed finding for a one-off delay that doesn't reproduce when the requested sleep doubles, got %+v", f)
	}
	if f.Title != "Tried "+p.category+"; not exploitable" {
		t.Errorf("expected an honest not-exploitable title, got %q", f.Title)
	}
}

// TestFilenameTimingProbe_BailsOutWhenBaselineItselfIsTooVolatile covers
// the other half of the fix: two independent baseline samples that
// already disagree too much mean this target's upload-timing latency
// can't be trusted as a reference at all -- exactly the property the
// OLD single-baseline-sample version never checked.
func TestFilenameTimingProbe_BailsOutWhenBaselineItselfIsTooVolatile(t *testing.T) {
	calls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch calls {
		case 1: // fast
		case 2:
			time.Sleep(250 * time.Millisecond) // wildly different from the first baseline sample
		default:
			t.Errorf("expected testing to stop after the two baseline samples disagree too much, but got a 3rd call")
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL, ActionURL: srv.URL + "/upload", Method: http.MethodPost, FieldName: "file"}
	p := filenameTimingInjectionPayload("abc123", 1)

	f := filenameTimingProbeWithParams(context.Background(), form, p,
		1, 40*time.Millisecond, 200*time.Millisecond, 1.4, 5, 2.5, func(pp payload) (submitResult, error) { return submit(context.Background(), srv.Client(), form, pp) })
	if f.Exploited {
		t.Errorf("expected no confirmed finding when the baseline itself is too volatile to trust, got %+v", f)
	}
	if f.Title != "Tried "+p.category+"; target latency too volatile to test reliably" {
		t.Errorf("expected an honest 'too volatile' result, got title %q", f.Title)
	}
}
