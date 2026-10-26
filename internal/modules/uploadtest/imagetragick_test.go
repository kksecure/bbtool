package uploadtest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newImageTragickTestPayload builds a payload struct with imageTragickBased
// set, matching what payloadsFor actually produces (via imageTragickPayload),
// but with a stub controlPayload so tests don't depend on the real
// PostScript byte-crafting -- exactly the same shape
// TestBombProbe_* tests use for bombBased/controlPayload.
func newImageTragickTestPayload() payload {
	return payload{
		category: "ImageTragick (ImageMagick/Ghostscript) RCE via disguised PostScript upload (test)",
		severity: SeverityCritical, imageTragickBased: true,
		controlPayload: func(m string) payload {
			return payload{category: "timing baseline (not reported)", filename: "baseline-" + m + ".jpg", contentType: "image/jpeg", content: []byte("x")}
		},
		filename: "bbtool-test.jpg", contentType: "image/jpeg", content: []byte("postscript-content"),
	}
}

// TestImageTragickProbe_ConfirmsReproducibleProportionalDelay covers the
// real-vulnerability path: a genuine injected sleep that scales up
// proportionally across all three confirmation rounds.
func TestImageTragickProbe_ConfirmsReproducibleProportionalDelay(t *testing.T) {
	calls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch calls {
		case 1, 2: // the two baseline (control) uploads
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
	p := newImageTragickTestPayload()

	f := imageTragickProbeWithParams(context.Background(), form, p,
		1, 40*time.Millisecond, 200*time.Millisecond, 1.4, 5, 2.5, func(pp payload) (submitResult, error) { return submit(context.Background(), srv.Client(), form, pp) })
	if !f.Exploited || f.Severity != SeverityCritical {
		t.Fatalf("expected Exploited=true, Critical severity, got %+v", f)
	}
}

// TestImageTragickProbe_NoFindingWhenNothingIsSlow covers the safe
// (patched/no-Ghostscript-delegate) target: nothing ever delays.
func TestImageTragickProbe_NoFindingWhenNothingIsSlow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL, ActionURL: srv.URL, Method: http.MethodPost, FieldName: "file"}
	p := newImageTragickTestPayload()

	f := imageTragickProbeWithParams(context.Background(), form, p,
		1, 40*time.Millisecond, 200*time.Millisecond, 1.4, 5, 2.5, func(pp payload) (submitResult, error) { return submit(context.Background(), srv.Client(), form, pp) })
	if f.Exploited {
		t.Errorf("expected Exploited=false against a safe target, got %+v", f)
	}
	if f.Title != "Tried ImageTragick (ImageMagick/Ghostscript) RCE via disguised PostScript upload; not exploitable" {
		t.Errorf("expected an honest not-exploitable title, got %q", f.Title)
	}
}

// TestImageTragickProbe_VolatileBaselineWithCoincidentalDoublingNotConfirmed
// mirrors the identical regression test already shipped for
// cmdinjection/timing.go, blindsqli/timebased.go, and uploadtest's own
// bombProbe: a fixed, NON-scaling delay sized so round 2's doubling
// check juuust clears its ratio by coincidence, but round 3's much
// larger requested delay doesn't keep scaling -- proving the third
// round is what actually catches a target whose own latency (not a
// real injected sleep) produced the round-2 pass.
func TestImageTragickProbe_VolatileBaselineWithCoincidentalDoublingNotConfirmed(t *testing.T) {
	calls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch calls {
		case 1, 2: // the two baseline samples -- fast, agree
		case 3: // round 1 (sleepSecs)
			time.Sleep(60 * time.Millisecond)
		case 4: // round 2 (2x) -- ratio 85/60 = 1.417, JUST clears scalingRatioMin (1.4)
			time.Sleep(85 * time.Millisecond)
		case 5: // round 3 (5x) -- ratio 90/60 = 1.5, well under thirdConfirmRatioMin (2.5): doesn't keep scaling
			time.Sleep(90 * time.Millisecond)
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL, ActionURL: srv.URL + "/upload", Method: http.MethodPost, FieldName: "file"}
	p := newImageTragickTestPayload()

	f := imageTragickProbeWithParams(context.Background(), form, p,
		1, 40*time.Millisecond, 200*time.Millisecond, 1.4, 5, 2.5, func(pp payload) (submitResult, error) { return submit(context.Background(), srv.Client(), form, pp) })
	if f.Exploited {
		t.Errorf("expected no confirmed finding when round 2 only coincidentally clears its ratio but round 3 doesn't keep scaling, got %+v", f)
	}
}

// TestImageTragickProbe_BailsOutWhenBaselineItselfIsTooVolatile covers
// the other half of the same fix: two independent baseline samples
// that already disagree too much mean this target's latency can't be
// trusted as a reference at all.
func TestImageTragickProbe_BailsOutWhenBaselineItselfIsTooVolatile(t *testing.T) {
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
	p := newImageTragickTestPayload()

	f := imageTragickProbeWithParams(context.Background(), form, p,
		1, 40*time.Millisecond, 200*time.Millisecond, 1.4, 5, 2.5, func(pp payload) (submitResult, error) { return submit(context.Background(), srv.Client(), form, pp) })
	if f.Exploited {
		t.Errorf("expected no confirmed finding when the baseline itself is too volatile to trust, got %+v", f)
	}
	if f.Title != "Tried "+p.category+"; target latency too volatile to test reliably" {
		t.Errorf("expected an honest 'too volatile' result, got title %q", f.Title)
	}
}

// TestImageTragickPostScript_RunCommandTogglesOnlyThePipeLine locks in
// the byte-size-parity property the benign control depends on: the two
// variants differ ONLY in whether the %pipe% device line is present,
// not in overall structure/length, so a timing difference between real
// payload and control can't be attributed to gross file-size disparity.
func TestImageTragickPostScript_RunCommandTogglesOnlyThePipeLine(t *testing.T) {
	real := imageTragickPostScript("bash -c 'sleep 6'", true)
	control := imageTragickPostScript("bash -c 'sleep 6'", false)

	if len(real) != len(control) {
		t.Errorf("expected the real and control PostScript bodies to be the same length, got %d vs %d", len(real), len(control))
	}
	if !strings.Contains(string(real), "%pipe%") {
		t.Error("expected the real payload to contain the Ghostscript pipe-output device invocation")
	}
	if strings.Contains(string(control), "%pipe%") {
		t.Error("expected the control to contain no Ghostscript pipe-output device invocation at all")
	}
}
