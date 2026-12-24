// Package boolinject is the ONE shared gated boolean-injection oracle
// for the string-context filter-injection classes that have no
// dedicated byte-level confirmation (LDAP search filters, XPath
// expressions). Like internal/oracle (which it builds on), it exists so
// that a false-positive-hardening fix lands in exactly one place and
// cannot drift between the LDAP and XPath modules.
//
// A template is a matched TRUE/FALSE breakout pair plus a NEUTRAL
// control: the same characters rendered inert in the target syntax (an
// LDAP-escaped value, or an XPath payload with its breakout quote
// removed). A finding is confirmed only when ALL of these hold:
//
//  1. Reflection is stripped first. The injected value is removed from
//     each response body before anything is compared, so an app that
//     merely echoes the payload ("you searched for: <payload>") yields
//     identical TRUE/FALSE bodies and is rejected at gate 1.
//  2. No sample is Throttled (rate-limit / edge noise) -- via
//     internal/oracle.
//  3. TRUE and FALSE are different branches (the split).
//  4. The NEUTRAL control collapses back to the FALSE branch and is NOT
//     the TRUE branch -- proving the target SYNTAX (not the characters)
//     drove the difference. This is what separates a real filter
//     injection from any other backend that happens to react to a stray
//     quote or asterisk.
//  5. The split reproduces deterministically for StabilityRounds more
//     rounds -- via internal/oracle.Reproduces.
package boolinject

import (
	"context"
	"strings"

	"bbtool/internal/oracle"
)

// Fetch sends one probe value through the injection point and returns
// the response as the oracle sees it.
type Fetch func(ctx context.Context, value string) (oracle.Sample, error)

// Template is one matched TRUE/FALSE breakout pair plus its inert
// NEUTRAL control. Baseline is a benign value used as the deterministic
// reference during reproduction (defaults to a fixed token when empty).
type Template struct {
	Name     string
	True     string
	False    string
	Neutral  string
	Baseline string
}

const defaultBaseline = "bbtoolBaseline1x"

// bodyLenClose reports whether two bodies are the same "branch" by
// length: byte-identical, or within a small absolute (4-byte) and
// relative (2%) tolerance. Deliberately strict -- calling two responses
// "different" too eagerly can only cost a false negative, never a false
// positive, because every "different" must still survive the neutral
// and determinism gates.
func bodyLenClose(a, b string) bool {
	if a == b {
		return true
	}
	la, lb := len(a), len(b)
	diff := la - lb
	if diff < 0 {
		diff = -diff
	}
	max := la
	if lb > max {
		max = lb
	}
	if max == 0 {
		return true
	}
	return diff <= 4 || diff*100 <= 2*max
}

// Confirm runs the full gated oracle over templates and returns the
// first confirming template's name, or ("", false) if none confirm.
func Confirm(ctx context.Context, fetch Fetch, templates []Template, onAttempt func(string)) (string, bool) {
	// Strip the injected value out of the body BEFORE comparison (see the
	// package doc, gate 1).
	norm := func(ctx context.Context, value string) (oracle.Sample, error) {
		s, err := fetch(ctx, value)
		if err != nil {
			return s, err
		}
		s.Body = strings.ReplaceAll(s.Body, value, "")
		return s, nil
	}
	same := func(a, b oracle.Sample) bool {
		return a.Status == b.Status && bodyLenClose(a.Body, b.Body)
	}
	split := func(_ /*base*/, t, f oracle.Sample) bool {
		return !same(t, f)
	}

	for _, t := range templates {
		if ctx.Err() != nil {
			return "", false
		}
		if onAttempt != nil {
			onAttempt("trying boolean injection template: " + t.Name)
		}
		baseVal := t.Baseline
		if baseVal == "" {
			baseVal = defaultBaseline
		}
		base, err := norm(ctx, baseVal)
		if err != nil {
			continue
		}
		tr, err := norm(ctx, t.True)
		if err != nil {
			continue
		}
		fa, err := norm(ctx, t.False)
		if err != nil {
			continue
		}
		nu, err := norm(ctx, t.Neutral)
		if err != nil {
			continue
		}
		// Gate 2: reject rate-limit / edge noise.
		if oracle.AnyThrottled(base, tr, fa, nu) {
			continue
		}
		// Gate 3: TRUE and FALSE must be different branches.
		if same(tr, fa) {
			continue
		}
		// Gate 4: NEUTRAL collapses to FALSE and is not TRUE.
		if !same(nu, fa) || same(nu, tr) {
			continue
		}
		// Gate 5: determinism.
		ok, _ := oracle.Reproduces(ctx, oracle.StabilityRounds, norm, baseVal, t.True, t.False, base, same, split)
		if !ok {
			continue
		}
		return t.Name, true
	}
	return "", false
}
