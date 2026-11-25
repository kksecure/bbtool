package oracle

import (
	"context"
	"strings"
	"testing"
)

func TestThrottled(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   bool
	}{
		{429, "", true}, {503, "", true}, {502, "", true}, {504, "", true}, {408, "", true}, {522, "", true},
		{400, `{"error":"Too Many Requests"}`, true},
		{403, "You have been rate limited", true},
		{200, "<p>Our API has a rate limit of 10 req/s</p>", false}, // content, not a throttle
		{400, `{"error":"invalid envelope"}`, false},
		{404, "not found", false},
		{200, "ok", false},
	}
	for _, c := range cases {
		if got := Throttled(c.status, c.body); got != c.want {
			t.Errorf("Throttled(%d, %q) = %v, want %v", c.status, c.body, got, c.want)
		}
	}
}

func same(a, b Sample) bool     { return a.Status == b.Status && len(a.Body) == len(b.Body) }
func split(b, t, f Sample) bool { return same(t, b) && !same(f, b) }

// An edge that throttles exactly the FALSE payload every time produces
// a perfectly "deterministic" split -- it must still be rejected.
func TestReproduces_RejectsThrottleAlignedWithFalse(t *testing.T) {
	fetch := func(_ context.Context, p string) (Sample, error) {
		if strings.Contains(p, "FALSE") {
			return Sample{429, strings.Repeat("r", 149)}, nil
		}
		return Sample{400, strings.Repeat("e", 43)}, nil
	}
	ok, why := Reproduces(context.Background(), StabilityRounds, fetch, "orig", "TRUE", "FALSE", Sample{400, strings.Repeat("e", 43)}, same, split)
	if ok || !strings.Contains(why, "rate-limit") {
		t.Fatalf("ok=%v why=%q", ok, why)
	}
}

func TestReproduces_RejectsNonDeterministicFalse(t *testing.T) {
	n := 0
	fetch := func(_ context.Context, p string) (Sample, error) {
		if p == "FALSE" {
			n++
			return Sample{200, strings.Repeat("f", 100+n*50)}, nil
		}
		return Sample{200, "base"}, nil
	}
	if ok, _ := Reproduces(context.Background(), StabilityRounds, fetch, "orig", "TRUE", "FALSE", Sample{200, "base"}, same, split); ok {
		t.Fatal("FALSE branch changing every round must be rejected")
	}
}

func TestReproduces_AcceptsRealOracle(t *testing.T) {
	fetch := func(_ context.Context, p string) (Sample, error) {
		if p == "FALSE" {
			return Sample{200, "no results"}, nil
		}
		return Sample{200, "1 result: widget"}, nil
	}
	if ok, why := Reproduces(context.Background(), StabilityRounds, fetch, "orig", "TRUE", "FALSE", Sample{200, "1 result: widget"}, same, split); !ok {
		t.Fatalf("real deterministic oracle rejected: %s", why)
	}
}
