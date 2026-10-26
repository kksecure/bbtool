// Package tokenpredict generically detects CWE-330 ("Use of
// Insufficiently Random Values") in security-relevant tokens/codes a
// target issues over HTTP -- password-reset tokens, "continue codes",
// email-verification codes, invite codes, and coupon/voucher/discount
// codes. It never hardcodes any specific app's field names or token
// format; every signal below is a structural/statistical property of a
// SET of observed token values, never a conclusion drawn from one
// sample (the project's standing false-positives-by-design rule).
//
// Four independent predictability signals, any one of which is reported
// (never combined into a single score -- each is independently
// sufficient evidence of the underlying bug):
//  1. Literal duplicate value issued to two distinct accounts/requests
//     (unambiguous regardless of entropy -- a token meant to be unique
//     per issuance that collides is always a real bug).
//  2. Sequential/incrementing integers (a constant arithmetic delta
//     across 3+ samples, sorted).
//  3. Timestamp-derived values: the token decodes (plain decimal, hex,
//     or base64-encoded 4/8-byte big-endian integer) to a plausible
//     Unix timestamp that tracks real wall-clock time across 3+
//     samples.
//  4. Low effective entropy for the token's observed length and
//     character set (estimated conservatively from the UNION of
//     character classes actually seen across every sample, never from a
//     single sample, so a short run of random digits in one sample
//     can't be mistaken for "the whole charset is digits-only").
//
// Confidence is graded by TokenKind: a security-sensitive token
// (password reset, email verification, invite, session-continue) is
// held to a cryptographic bar (>=40 bits) and any violation is High. A
// promo/coupon/voucher code is commonly, legitimately short and
// human-typeable by business design -- the identical weak-entropy or
// sequential signal there is only Info/Medium, worded as something that
// needs a human business-tradeoff judgment call, not an unconditional
// vulnerability. A literal duplicate is High/Confirmed for either kind
// -- that one is never a legitimate design choice.
package tokenpredict

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"bbtool/internal/modules/apischema"
	"bbtool/internal/rawreq"
)

const (
	SeverityInfo   = "info"
	SeverityMedium = "medium"
	SeverityHigh   = "high"
)

// Finding is one observation from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// TokenKind distinguishes how strictly a token's randomness should be
// judged -- see package doc.
type TokenKind int

const (
	// KindSecurityToken covers password-reset/"continue code", email-
	// verification, invite, and session-continuation tokens -- anything
	// whose entire security property depends on being unguessable.
	KindSecurityToken TokenKind = iota
	// KindPromoCode covers coupon/voucher/discount/referral codes --
	// often intentionally short and human-typeable; weak entropy here is
	// a business-tradeoff signal, not an automatic vulnerability.
	KindPromoCode
)

func (k TokenKind) label() string {
	if k == KindPromoCode {
		return "promo/coupon code"
	}
	return "security token"
}

// Label exports label() for callers outside this package (e.g. scan.go)
// that need a human-readable kind description to word a Finding with.
func (k TokenKind) Label() string {
	return k.label()
}

// candidatePathRe matches a path that plausibly issues a fresh,
// security-relevant token/code per call -- the scan.go-facing gate
// before this package's (more expensive, multi-request) sampling runs
// at all, mirroring secquestion.RecoveryPath's identical role for its
// own, narrower recovery-flow gate.
var candidatePathRe = regexp.MustCompile(`(?i)reset|forgot|resend|verif|invite|confirm|continue[-_]?code|coupon|voucher|promo|discount|referral`)

// CandidatePath reports whether path plausibly issues a fresh token/
// code worth sampling -- see package doc and candidatePathRe.
func CandidatePath(path string) bool {
	return candidatePathRe.MatchString(path)
}

var promoPathRe = regexp.MustCompile(`(?i)coupon|voucher|promo|discount|referral`)

// KindForPath classifies a CandidatePath-matched path's TokenKind:
// coupon/voucher/promo/discount/referral-shaped paths are
// KindPromoCode, everything else CandidatePath matches (reset/verify/
// invite/confirm/continue-code) is KindSecurityToken.
func KindForPath(path string) TokenKind {
	if promoPathRe.MatchString(path) {
		return KindPromoCode
	}
	return KindSecurityToken
}

// SecurityTokenFieldNameRe / PromoCodeFieldNameRe recognize a JSON
// field name's PURPOSE by shape -- used by a caller (e.g. scan.go, once
// wired) to decide which TokenKind applies to a field it observed,
// never to recognize a specific app's own field name.
var (
	SecurityTokenFieldNameRe = regexp.MustCompile(`(?i)reset[-_]?(token|code)|continue[-_]?code|verif(y|ication)[-_]?(token|code)|invite[-_]?(token|code)|confirm(ation)?[-_]?(token|code)|session[-_]?(token|continue)|recovery[-_]?(token|code)`)
	PromoCodeFieldNameRe     = regexp.MustCompile(`(?i)coupon|voucher|promo|discount[-_]?code|referral[-_]?code`)
)

// Sample is one observed token value, with enough context to test the
// duplicate-across-accounts and timestamp-drift signals. Account may be
// left empty when the caller can't distinguish which account/request a
// sample came from (the duplicate-across-accounts signal is then simply
// never tested for that sample). ObservedAt should be the real
// wall-clock time the sample was obtained; a zero value disables the
// timestamp-drift signal for that sample.
type Sample struct {
	Value      string
	Account    string
	ObservedAt time.Time
}

const minSamplesForPatternSignal = 3

// AnalyzeTokenPredictability is the pure, independently-testable core:
// given a set of observed token samples (of the SAME kind of token) and
// the TokenKind they represent, it returns the single strongest
// predictability finding, or (nil, false) if nothing in samples
// supports any of this package's signals. fieldName/url are only used
// to word the finding, not part of the analysis itself.
//
// Per this package's own doc comment: a conclusion is NEVER drawn from
// a single sample. The duplicate-across-accounts signal needs 2+
// samples carrying DIFFERENT non-empty Account values; every other
// signal needs at least minSamplesForPatternSignal (3) samples.
func AnalyzeTokenPredictability(samples []Sample, kind TokenKind, fieldName, url string) (*Finding, bool) {
	if f := detectDuplicateAcrossAccounts(samples, fieldName, url); f != nil {
		return f, true
	}
	if len(samples) < minSamplesForPatternSignal {
		return nil, false
	}
	if f := detectSequential(samples, kind, fieldName, url); f != nil {
		return f, true
	}
	if f := detectTimestampDrift(samples, kind, fieldName, url); f != nil {
		return f, true
	}
	if f := detectLowEntropy(samples, kind, fieldName, url); f != nil {
		return f, true
	}
	return nil, false
}

// detectDuplicateAcrossAccounts reports a High/Confirmed finding when
// 2+ samples carrying different non-empty Account values share the
// identical token Value -- unambiguous regardless of entropy or kind.
func detectDuplicateAcrossAccounts(samples []Sample, fieldName, url string) *Finding {
	seen := map[string]string{} // value -> first account that had it
	for _, s := range samples {
		if s.Value == "" || s.Account == "" {
			continue
		}
		if firstAccount, ok := seen[s.Value]; ok {
			if firstAccount != s.Account {
				return &Finding{
					Title:    "Security token/code reused across different accounts",
					Severity: SeverityHigh, Exploited: true,
					Description: fmt.Sprintf("The identical %s value %q was issued to two different accounts/requests (%q and %q) at %s. "+
						"A token meant to be unique per issuance that instead collides means one account's valid token can be guessed or "+
						"reused to act on a DIFFERENT account -- this holds regardless of how random the token otherwise looks.",
						fieldName, s.Value, firstAccount, s.Account, url),
					Evidence: fmt.Sprintf("value %q observed for account %q and account %q", s.Value, firstAccount, s.Account),
					URL:      url,
				}
			}
			continue
		}
		seen[s.Value] = s.Account
	}
	return nil
}

// detectSequential reports a finding when every sample parses as a
// plain base-10 integer and, once sorted, consecutive values differ by
// the same constant, non-zero delta -- a classic auto-increment/
// counter-based generator.
func detectSequential(samples []Sample, kind TokenKind, fieldName, url string) *Finding {
	values := make([]int64, 0, len(samples))
	for _, s := range samples {
		v, err := strconv.ParseInt(strings.TrimSpace(s.Value), 10, 64)
		if err != nil {
			return nil // not every sample is a pure integer -- this signal doesn't apply
		}
		values = append(values, v)
	}
	sortInt64s(values)
	delta := values[1] - values[0]
	if delta == 0 {
		return nil
	}
	for i := 2; i < len(values); i++ {
		if values[i]-values[i-1] != delta {
			return nil
		}
	}

	sev := SeverityHigh
	note := "an attacker who observes even two of these can predict every other one, including ones issued to other accounts, by simply incrementing."
	if kind == KindPromoCode {
		sev = SeverityMedium
		note = "for a promo code this may be an accepted business tradeoff (easy to generate/track), but if this code gates a real discount or " +
			"limited allocation, a predictable sequence lets it be enumerated/exhausted."
	}
	return &Finding{
		Title:    fmt.Sprintf("%s uses a sequential/predictable value", strings.Title(kind.label())),
		Severity: sev, Exploited: kind == KindSecurityToken,
		Description: fmt.Sprintf("%d observed %s values for %s form an exact arithmetic sequence with a constant step of %d once sorted "+
			"(e.g. %v) -- %s", len(values), fieldName, url, delta, values, note),
		Evidence: fmt.Sprintf("sorted values: %v, constant delta: %d", values, delta),
		URL:      url,
	}
}

var timestampDecoders = []struct {
	name   string
	decode func(string) (int64, bool)
}{
	{"decimal", decodeDecimalTimestamp},
	{"hex", decodeHexTimestamp},
	{"base64 4-byte big-endian", decodeBase64Timestamp(4)},
	{"base64 8-byte big-endian", decodeBase64Timestamp(8)},
}

// detectTimestampDrift reports a finding when every sample decodes
// (via the SAME decode method, tried in a fixed order so the method
// isn't cherry-picked per sample) to a plausible Unix timestamp whose
// progression tracks the real wall-clock gap between when each sample
// was actually observed.
func detectTimestampDrift(samples []Sample, kind TokenKind, fieldName, url string) *Finding {
	for _, s := range samples {
		if s.ObservedAt.IsZero() {
			return nil // can't test drift without a real wall-clock anchor for every sample
		}
	}
	for _, dec := range timestampDecoders {
		values := make([]int64, len(samples))
		ok := true
		for i, s := range samples {
			v, decOK := dec.decode(s.Value)
			if !decOK {
				ok = false
				break
			}
			values[i] = v
		}
		if !ok || !valuesVary(values) {
			continue
		}
		if !driftMatchesWallClock(samples, values) {
			continue
		}

		sev := SeverityHigh
		if kind == KindPromoCode {
			sev = SeverityMedium
		}
		return &Finding{
			Title:    fmt.Sprintf("%s is derived from a predictable timestamp", strings.Title(kind.label())),
			Severity: sev, Exploited: kind == KindSecurityToken,
			Description: fmt.Sprintf("%d observed %s values for %s decode (as %s) to values that track real wall-clock time across the "+
				"requests that generated them -- an attacker who knows (or can narrow down) roughly when a token was issued can reconstruct "+
				"it directly, without ever seeing it.", len(values), fieldName, url, dec.name),
			Evidence: fmt.Sprintf("decoded (%s): %v", dec.name, values),
			URL:      url,
		}
	}
	return nil
}

// minMeaningfulWallGapSeconds is the smallest real elapsed time between
// the first and last sample this signal trusts -- below this, a
// second-granularity timestamp can trivially appear to "match" by
// coincidence (most/all samples decode to the same value).
const minMeaningfulWallGapSeconds = 2.0

func driftMatchesWallClock(samples []Sample, decoded []int64) bool {
	totalWallGap := samples[len(samples)-1].ObservedAt.Sub(samples[0].ObservedAt).Seconds()
	if totalWallGap < minMeaningfulWallGapSeconds {
		return false
	}
	for i := 1; i < len(samples); i++ {
		deltaDecoded := float64(decoded[i] - decoded[0])
		deltaWall := samples[i].ObservedAt.Sub(samples[0].ObservedAt).Seconds()
		tolerance := 60.0 + 0.2*math.Abs(deltaWall)
		if math.Abs(deltaDecoded-deltaWall) > tolerance {
			return false
		}
	}
	return true
}

func valuesVary(values []int64) bool {
	for i := 1; i < len(values); i++ {
		if values[i] != values[0] {
			return true
		}
	}
	return false
}

const (
	minPlausibleUnixTimestamp      int64 = 1420070400 // 2015-01-01
	maxPlausibleUnixTimestampSlack       = 86400      // 1 day of future slack for clock skew
)

func plausibleUnixTimestamp(v int64) bool {
	return v >= minPlausibleUnixTimestamp && v <= time.Now().Unix()+maxPlausibleUnixTimestampSlack
}

func decodeDecimalTimestamp(s string) (int64, bool) {
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || !plausibleUnixTimestamp(v) {
		return 0, false
	}
	return v, true
}

var hexOnlyRe = regexp.MustCompile(`^[0-9a-fA-F]+$`)

func decodeHexTimestamp(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if !hexOnlyRe.MatchString(s) || len(s) < 6 {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 16, 64)
	if err != nil || !plausibleUnixTimestamp(v) {
		return 0, false
	}
	return v, true
}

func decodeBase64Timestamp(byteLen int) func(string) (int64, bool) {
	encodings := []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding}
	return func(s string) (int64, bool) {
		s = strings.TrimSpace(s)
		for _, enc := range encodings {
			b, err := enc.DecodeString(s)
			if err != nil || len(b) != byteLen {
				continue
			}
			var v int64
			if byteLen == 4 {
				v = int64(binary.BigEndian.Uint32(b))
			} else {
				v = int64(binary.BigEndian.Uint64(b))
			}
			if plausibleUnixTimestamp(v) {
				return v, true
			}
		}
		return 0, false
	}
}

// minSecurityTokenEntropyBits is the threshold below which a
// security-relevant token (password reset, verification, invite,
// session-continue) is considered weak -- roughly the bar for "not
// brute-forceable in a realistic online attack window." The identical
// threshold is used for a promo code too, just graded Info/Medium
// instead of High, since a weak promo code is often an intentional
// design choice rather than a defect.
const minSecurityTokenEntropyBits = 40.0

// detectLowEntropy estimates the token's character-set size from the
// UNION of character classes observed across every sample (never from
// one sample alone -- a single short run of digits doesn't prove the
// generator's whole alphabet is digits-only) and flags it when
// length * log2(charsetSize) falls under minSecurityTokenEntropyBits.
// Only runs when every sample has the identical length -- comparing
// entropy across differently-shaped tokens isn't meaningful.
func detectLowEntropy(samples []Sample, kind TokenKind, fieldName, url string) *Finding {
	length := len([]rune(samples[0].Value))
	if length == 0 {
		return nil
	}
	for _, s := range samples {
		if len([]rune(s.Value)) != length {
			return nil
		}
	}
	values := make([]string, len(samples))
	for i, s := range samples {
		values[i] = s.Value
	}
	charset := combinedCharsetSize(values)
	bits := float64(length) * math.Log2(float64(charset))
	if bits >= minSecurityTokenEntropyBits {
		return nil
	}

	sev := SeverityHigh
	note := "this is brute-forceable in a realistic online attack window once rate-limiting (if any) is accounted for."
	if kind == KindPromoCode {
		sev = SeverityMedium
		note = "many systems intentionally use short, human-typeable promo codes as a business tradeoff -- this needs a manual judgment call, " +
			"not an automatic fix, unless the code also gates something sensitive (e.g. a high-value discount with no redemption limit)."
	}
	return &Finding{
		Title:    fmt.Sprintf("%s has low effective entropy (~%.1f bits)", strings.Title(kind.label()), bits),
		Severity: sev, Exploited: false,
		Description: fmt.Sprintf("%d observed %s values for %s are all %d characters long, drawn from an estimated %d-symbol character set "+
			"(estimated from every distinct character CLASS seen across all samples combined) -- roughly %.1f bits of entropy. %s",
			len(samples), fieldName, url, length, charset, bits, note),
		Evidence: fmt.Sprintf("length=%d, estimated charset=%d, entropy~=%.1f bits, samples=%v", length, charset, bits, values),
		URL:      url,
	}
}

// combinedCharsetSize estimates the generator's alphabet size from the
// character CLASSES (digit/lower/upper/other) seen across every value
// combined, standard-category sizes (10/26/26) for digit/lower/upper,
// plus the exact count of distinct "other" characters actually seen
// (there's no safe standard category to round up to for a small,
// app-specific symbol set, so this stays conservative there).
func combinedCharsetSize(values []string) int {
	var hasDigit, hasLower, hasUpper bool
	other := map[rune]bool{}
	for _, v := range values {
		for _, r := range v {
			switch {
			case r >= '0' && r <= '9':
				hasDigit = true
			case r >= 'a' && r <= 'z':
				hasLower = true
			case r >= 'A' && r <= 'Z':
				hasUpper = true
			default:
				other[r] = true
			}
		}
	}
	size := 0
	if hasDigit {
		size += 10
	}
	if hasLower {
		size += 26
	}
	if hasUpper {
		size += 26
	}
	size += len(other)
	if size == 0 {
		size = 1
	}
	return size
}

func sortInt64s(v []int64) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j-1] > v[j]; j-- {
			v[j-1], v[j] = v[j], v[j-1]
		}
	}
}

// ExtractTokenField does a generic, recursive, depth-bounded walk of a
// JSON response body looking for a string value under a key matching
// fieldNameRe -- the live-generation counterpart to
// AnalyzeTokenPredictability's pure sample analysis. Handles both a
// flat {"resetToken": "..."} shape and a nested {"data": {...}} shape
// without hardcoding either, mirroring otpbrute.findTokenField's own
// approach for the identical generic problem.
func ExtractTokenField(body string, fieldNameRe *regexp.Regexp) (field, value string, found bool) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(body), &raw); err != nil {
		return "", "", false
	}
	return scanForField(raw, fieldNameRe, 0)
}

func scanForField(m map[string]any, fieldNameRe *regexp.Regexp, depth int) (string, string, bool) {
	if depth > 4 {
		return "", "", false
	}
	for k, v := range m {
		if s, ok := v.(string); ok && fieldNameRe.MatchString(k) && s != "" {
			return k, s, true
		}
	}
	for _, v := range m {
		if nested, ok := v.(map[string]any); ok {
			if f, val, ok2 := scanForField(nested, fieldNameRe, depth+1); ok2 {
				return f, val, true
			}
		}
	}
	return "", "", false
}

// CollectSamples issues count requests to ep (a documented endpoint
// known to issue a fresh token/code per call -- e.g. "forgot password",
// "resend verification", "generate coupon", "generate invite") and
// extracts a token value matching fieldNameRe from each JSON response,
// pausing briefly between requests like every other active-probing
// module in this project. buildBody(i) supplies that call's own request
// body fields plus an account identifier to tag the resulting Sample
// with (pass a distinct identifier per call when exercising distinct
// accounts, e.g. to test the duplicate-across-accounts signal; the same
// identifier every time is fine when only testing the same account
// repeatedly). Returns the samples actually obtained (fewer than count
// on a request failure or a response that doesn't carry the expected
// field) plus each raw request captured, for evidence.
func CollectSamples(ctx context.Context, client *http.Client, baseURL string, ep apischema.Endpoint, fieldNameRe *regexp.Regexp, count int, buildBody func(i int) (fields map[string]string, account string), onAttempt func(string)) (samples []Sample, rawRequests []string) {
	fullURL, err := apischema.ResolveURL(baseURL, ep)
	if err != nil {
		return nil, nil
	}
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method == "" {
		method = http.MethodPost
	}

	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		fields, account := buildBody(i)
		body, berr := json.Marshal(fields)
		if berr != nil {
			continue
		}
		req, rerr := http.NewRequestWithContext(ctx, method, fullURL, strings.NewReader(string(body)))
		if rerr != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		if onAttempt != nil {
			onAttempt(fmt.Sprintf("requesting a fresh token/code sample (%d/%d) at %s", i+1, count, fullURL))
		}
		raw := rawreq.Capture(req)
		resp, derr := client.Do(req)
		if derr != nil {
			continue
		}
		rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		resp.Body.Close()
		respBody := string(rawBody)
		_, value, ok := ExtractTokenField(respBody, fieldNameRe)
		if !ok {
			continue
		}
		samples = append(samples, Sample{Value: value, Account: account, ObservedAt: time.Now()})
		rawRequests = append(rawRequests, raw)
		time.Sleep(150 * time.Millisecond)
	}
	return samples, rawRequests
}
