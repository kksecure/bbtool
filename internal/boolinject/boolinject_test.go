package boolinject

import (
	"context"
	"sync/atomic"
	"testing"

	"bbtool/internal/oracle"
)

var tmpls = []Template{
	{Name: "t", True: "TRUEPL", False: "FALSEPL", Neutral: "NEUTRALPL"},
}

// A vulnerable oracle: TRUE -> long body, FALSE/NEUTRAL/baseline -> short.
func TestConfirm_FiresOnCleanOracle(t *testing.T) {
	fetch := func(ctx context.Context, v string) (oracle.Sample, error) {
		if v == "TRUEPL" {
			return oracle.Sample{Status: 200, Body: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, nil
		}
		return oracle.Sample{Status: 200, Body: "B"}, nil
	}
	if _, ok := Confirm(context.Background(), fetch, tmpls, nil); !ok {
		t.Fatal("expected confirmation on a clean TRUE/FALSE oracle")
	}
}

// A throttling target: every request 429. Must never confirm.
func TestConfirm_RejectsThrottled(t *testing.T) {
	var n int64
	fetch := func(ctx context.Context, v string) (oracle.Sample, error) {
		atomic.AddInt64(&n, 1)
		// Alternate body lengths to fake a "split", but 429 => throttled.
		if v == "TRUEPL" {
			return oracle.Sample{Status: 429, Body: "longlonglonglonglong"}, nil
		}
		return oracle.Sample{Status: 429, Body: "x"}, nil
	}
	if _, ok := Confirm(context.Background(), fetch, tmpls, nil); ok {
		t.Fatal("false positive: a rate-limited (429) target must never confirm")
	}
}

// A reflector: body is just the echoed payload. After stripping, TRUE
// and FALSE collapse to the same body -> no confirmation.
func TestConfirm_RejectsReflector(t *testing.T) {
	fetch := func(ctx context.Context, v string) (oracle.Sample, error) {
		return oracle.Sample{Status: 200, Body: "you searched for: " + v}, nil
	}
	if _, ok := Confirm(context.Background(), fetch, tmpls, nil); ok {
		t.Fatal("false positive: a pure reflector must never confirm")
	}
}

// Neutral that does NOT collapse to FALSE (behaves like TRUE) must be
// rejected -- proves the neutral gate is enforced.
func TestConfirm_RejectsNeutralLikeTrue(t *testing.T) {
	fetch := func(ctx context.Context, v string) (oracle.Sample, error) {
		if v == "FALSEPL" {
			return oracle.Sample{Status: 200, Body: "B"}, nil
		}
		// TRUE, NEUTRAL, baseline all long -> neutral ~ true, not false.
		return oracle.Sample{Status: 200, Body: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, nil
	}
	if _, ok := Confirm(context.Background(), fetch, tmpls, nil); ok {
		t.Fatal("neutral control resembling TRUE must not confirm")
	}
}
