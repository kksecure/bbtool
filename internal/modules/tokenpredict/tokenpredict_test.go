package tokenpredict

import (
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"testing"
	"time"
)

func mustFind(t *testing.T, samples []Sample, kind TokenKind) *Finding {
	t.Helper()
	f, ok := AnalyzeTokenPredictability(samples, kind, "resetToken", "https://example.invalid/api/reset")
	if !ok || f == nil {
		t.Fatalf("expected a finding, got none")
	}
	return f
}

func mustNotFind(t *testing.T, samples []Sample, kind TokenKind) {
	t.Helper()
	f, ok := AnalyzeTokenPredictability(samples, kind, "resetToken", "https://example.invalid/api/reset")
	if ok || f != nil {
		t.Fatalf("expected no finding, got %+v", f)
	}
}

func TestAnalyzeTokenPredictability_SequentialIntegers(t *testing.T) {
	samples := []Sample{
		{Value: "100045"},
		{Value: "100046"},
		{Value: "100047"},
	}
	f := mustFind(t, samples, KindSecurityToken)
	if f.Severity != SeverityHigh {
		t.Errorf("expected High severity for a security token, got %s", f.Severity)
	}
	if !f.Exploited {
		t.Errorf("expected Exploited=true for a confirmed sequential security token")
	}
}

func TestAnalyzeTokenPredictability_SequentialIntegers_PromoCodeIsLowerSeverity(t *testing.T) {
	samples := []Sample{
		{Value: "5001"},
		{Value: "5002"},
		{Value: "5003"},
	}
	f := mustFind(t, samples, KindPromoCode)
	if f.Severity != SeverityMedium {
		t.Errorf("expected Medium severity for a promo code, got %s", f.Severity)
	}
	if f.Exploited {
		t.Errorf("expected Exploited=false for a promo-code sequential finding (business tradeoff, not an unconditional vuln)")
	}
}

func TestAnalyzeTokenPredictability_SequentialIntegers_NonConstantDeltaIsNotFlagged(t *testing.T) {
	// 13-digit values: long enough (13 * log2(10) ~= 43 bits) to stay
	// above the entropy threshold too, isolating this test to the
	// sequential signal specifically -- a non-constant delta must not
	// be flagged as sequential, independent of any other signal.
	samples := []Sample{
		{Value: "1000000000451"},
		{Value: "1000000000532"},
		{Value: "1000000000777"},
	}
	mustNotFind(t, samples, KindSecurityToken)
}

func TestAnalyzeTokenPredictability_TimestampDrift(t *testing.T) {
	base := time.Now().Add(-10 * time.Minute)
	t0 := base.Unix()
	samples := []Sample{
		{Value: strconv.FormatInt(t0, 10), ObservedAt: base},
		{Value: strconv.FormatInt(t0+30, 10), ObservedAt: base.Add(30 * time.Second)},
		{Value: strconv.FormatInt(t0+90, 10), ObservedAt: base.Add(90 * time.Second)},
	}
	f := mustFind(t, samples, KindSecurityToken)
	if f.Severity != SeverityHigh {
		t.Errorf("expected High severity, got %s", f.Severity)
	}
}

func TestAnalyzeTokenPredictability_TimestampDrift_Base64Encoded(t *testing.T) {
	base := time.Now().Add(-5 * time.Minute)
	mk := func(offset time.Duration) string {
		ts := base.Add(offset).Unix()
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(ts))
		return base64.RawURLEncoding.EncodeToString(b)
	}
	samples := []Sample{
		{Value: mk(0), ObservedAt: base},
		{Value: mk(45 * time.Second), ObservedAt: base.Add(45 * time.Second)},
		{Value: mk(120 * time.Second), ObservedAt: base.Add(120 * time.Second)},
	}
	f := mustFind(t, samples, KindSecurityToken)
	if f.Title == "" {
		t.Errorf("expected a titled finding")
	}
}

func TestAnalyzeTokenPredictability_LowEntropyShortCode(t *testing.T) {
	// 6-digit numeric code: 6 * log2(10) ~= 19.9 bits, well under the 40-bit bar.
	samples := []Sample{
		{Value: "483920"},
		{Value: "118273"},
		{Value: "902341"},
	}
	f := mustFind(t, samples, KindSecurityToken)
	if f.Severity != SeverityHigh {
		t.Errorf("expected High severity for a weak security token, got %s", f.Severity)
	}
}

func TestAnalyzeTokenPredictability_LowEntropyShortCode_PromoCodeIsInfoGrade(t *testing.T) {
	samples := []Sample{
		{Value: "483920"},
		{Value: "118273"},
		{Value: "902341"},
	}
	f := mustFind(t, samples, KindPromoCode)
	if f.Severity != SeverityMedium {
		t.Errorf("expected Medium (Info-grade) severity for a weak promo code, got %s", f.Severity)
	}
	if f.Exploited {
		t.Errorf("expected Exploited=false for a weak promo code (business tradeoff, needs manual judgment)")
	}
}

func TestAnalyzeTokenPredictability_DuplicateAcrossAccounts(t *testing.T) {
	samples := []Sample{
		{Value: "aB3xQ9zK7mN2pR8s", Account: "alice@example.invalid"},
		{Value: "aB3xQ9zK7mN2pR8s", Account: "bob@example.invalid"},
	}
	f := mustFind(t, samples, KindSecurityToken)
	if f.Severity != SeverityHigh || !f.Exploited {
		t.Errorf("expected High/Exploited for a duplicate across accounts, got severity=%s exploited=%v", f.Severity, f.Exploited)
	}
}

func TestAnalyzeTokenPredictability_DuplicateAcrossAccounts_PromoCodeStillHigh(t *testing.T) {
	// A duplicate is unambiguous regardless of TokenKind -- even a promo
	// code should never collide across two unrelated issuances if it's
	// meant to be a unique per-user code.
	samples := []Sample{
		{Value: "SAVE10-9f8e7d", Account: "alice@example.invalid"},
		{Value: "SAVE10-9f8e7d", Account: "bob@example.invalid"},
	}
	f := mustFind(t, samples, KindPromoCode)
	if f.Severity != SeverityHigh {
		t.Errorf("expected High severity even for a promo-code duplicate, got %s", f.Severity)
	}
}

func TestAnalyzeTokenPredictability_SameAccountRepeatedIsNotDuplicateSignal(t *testing.T) {
	// Same account requesting twice (e.g. clicking "resend") naturally
	// could legitimately return the same still-valid token -- this alone
	// must never be treated as the duplicate-across-accounts bug.
	samples := []Sample{
		{Value: "aB3xQ9zK7mN2pR8s", Account: "alice@example.invalid"},
		{Value: "aB3xQ9zK7mN2pR8s", Account: "alice@example.invalid"},
	}
	mustNotFind(t, samples, KindSecurityToken)
}

func TestAnalyzeTokenPredictability_SingleSampleNeverFlags(t *testing.T) {
	// House rule: never conclude predictability from a single sample,
	// even one that LOOKS weak (a bare 6-digit code).
	samples := []Sample{{Value: "123456"}}
	mustNotFind(t, samples, KindSecurityToken)
}

func TestAnalyzeTokenPredictability_GenuinelyRandomTokensProduceNoFinding(t *testing.T) {
	// 32-char mixed-alphanumeric tokens: 32 * log2(62) ~= 190 bits, no
	// sequence, no timestamp correlation, no duplicates.
	samples := []Sample{
		{Value: "k3F9mZq7Xp2Lr8Yt1Bv6Nc4Hs0Wj5Qd", Account: "alice@example.invalid", ObservedAt: time.Now()},
		{Value: "R7xT2mK9pQ4Lz8Vn1Cb6Fh3Ys0Wd5Jg", Account: "bob@example.invalid", ObservedAt: time.Now().Add(10 * time.Second)},
		{Value: "9zP4qX7mL2Kr8Yv1Nb6Ch3Fs0Wt5Dj", Account: "carol@example.invalid", ObservedAt: time.Now().Add(20 * time.Second)},
	}
	mustNotFind(t, samples, KindSecurityToken)
}

func TestExtractTokenField_FlatAndNested(t *testing.T) {
	flat := `{"resetToken":"abc123","other":"x"}`
	if field, value, ok := ExtractTokenField(flat, SecurityTokenFieldNameRe); !ok || field != "resetToken" || value != "abc123" {
		t.Errorf("flat extraction failed: field=%s value=%s ok=%v", field, value, ok)
	}

	nested := `{"data":{"nested":{"continueCode":"xyz789"}}}`
	if field, value, ok := ExtractTokenField(nested, SecurityTokenFieldNameRe); !ok || field != "continueCode" || value != "xyz789" {
		t.Errorf("nested extraction failed: field=%s value=%s ok=%v", field, value, ok)
	}

	noMatch := `{"unrelated":"value"}`
	if _, _, ok := ExtractTokenField(noMatch, SecurityTokenFieldNameRe); ok {
		t.Errorf("expected no match for an unrelated field")
	}
}

func TestCombinedCharsetSize(t *testing.T) {
	if got := combinedCharsetSize([]string{"123456", "654321"}); got != 10 {
		t.Errorf("expected digit-only charset size 10, got %d", got)
	}
	if got := combinedCharsetSize([]string{"abc123", "XYZ789"}); got != 62 {
		t.Errorf("expected full alnum charset size 62, got %d", got)
	}
}
