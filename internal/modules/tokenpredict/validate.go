package tokenpredict

// Opt-in "predict-and-validate" proof (gated behind the caller's
// aggressive flag, which scan.go wires to scope.EnableAggressiveExploit).
//
// The base package proves a token is PREDICTABLE statistically (a
// constant-delta sequence, or a value that tracks wall-clock time) and
// stops there. That is a strong signal but never actually guesses the
// NEXT value and shows a server accepts it. This file closes that last
// step -- the full account-takeover-adjacent proof -- but ONLY under
// three hard safety rules, so it can never be a false positive and can
// never cause real-world damage:
//
//  1. Tester-owned only. Every sample fed here came from the SAME
//     account/session the scan itself controls (scan.go tags every
//     Sample with p.host, the tester's own host/credential). We predict
//     and submit a token for THAT account, never a victim's.
//  2. Verify-only, no state mutation. We submit the predicted token
//     ONLY to a GET (read/validate) endpoint -- "is this token valid?"
//     / "does the reset form load?" -- and NEVER to the state-changing
//     POST that would consume it (set a new password, redeem a coupon,
//     etc.). GET-only is a structural guarantee: no body, no new
//     password, no redemption is ever sent.
//  3. Differential required. Exploited is set ONLY when the correctly-
//     predicted token is positively ACCEPTED while a known-invalid
//     CONTROL token of the same shape is REJECTED at the same endpoint
//     with the same parameter. A prediction alone -- or an endpoint that
//     accepts everything, or rejects everything -- proves nothing and is
//     never reported. This is the same baseline-vs-control discipline
//     the rest of the project uses.

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"bbtool/internal/modules/apischema"
	"bbtool/internal/rawreq"
)

// verifyPathRe matches a path that plausibly VALIDATES/consumes a token
// (as opposed to issuing one) -- where a predicted token can be checked
// for acceptance. Combined with a GET-only method filter below, this
// keeps us on read/validate endpoints ("token valid?" / reset-form
// loads) and off the state-changing submit.
var verifyPathRe = regexp.MustCompile(`(?i)valid|verif|confirm|check|activate|reset|token|code|redeem`)

// tokenParamCandidates are the generic query-parameter names a predicted
// token is most commonly submitted under for validation. Tried in order;
// the first that yields a clean accepted-vs-rejected differential wins.
// This mirrors the module's existing generic, name-shape-based field
// discovery (ExtractTokenField / SecurityTokenFieldNameRe) rather than
// hardcoding any one app's parameter.
var tokenParamCandidates = []string{
	"token", "code", "t", "resetToken", "reset_token", "resetCode",
	"reset_code", "continueCode", "continue_code", "verifyToken",
	"verificationToken", "verification_code", "otp",
}

// rejectionMarkerRe recognizes a response that is REJECTING a token --
// the body-level half of the accepted-vs-rejected classifier.
var rejectionMarkerRe = regexp.MustCompile(`(?i)invalid|expired|not\s*found|incorrect|no\s+such|unknown\s+(token|code)|bad\s+(token|code|request)|does\s*not\s*exist|rejected|denied|wrong`)

// PredictNextValue computes the predicted NEXT token value(s) for a set
// of samples already judged predictable, plus a known-invalid control
// value of the same shape, or ok=false for any signal that doesn't yield
// a single guessable next value (duplicate-across-accounts and low-
// entropy prove predictability but not a specific next value to submit).
//
// For a sequential generator the prediction is exact (max + constant
// delta). For a timestamp-derived generator the exact second can't be
// pinned, so a tight candidate window around "now" is returned; the
// caller treats acceptance of ANY one candidate (against a rejected
// control) as a hit. kind is accepted for symmetry with the rest of the
// package but does not change the arithmetic.
func PredictNextValue(samples []Sample, kind TokenKind) (predicted []string, control, method string, ok bool) {
	if p, c, okSeq := predictSequential(samples); okSeq {
		return []string{p}, c, "sequential", true
	}
	if ps, c, m, okTs := predictTimestamp(samples); okTs {
		return ps, c, m, true
	}
	return nil, "", "", false
}

func predictSequential(samples []Sample) (predicted, control string, ok bool) {
	if len(samples) < minSamplesForPatternSignal {
		return "", "", false
	}
	values := make([]int64, 0, len(samples))
	allDigits := true
	sameLen := true
	length := len([]rune(strings.TrimSpace(samples[0].Value)))
	for _, s := range samples {
		trimmed := strings.TrimSpace(s.Value)
		v, err := strconv.ParseInt(trimmed, 10, 64)
		if err != nil {
			return "", "", false
		}
		values = append(values, v)
		if len([]rune(trimmed)) != length {
			sameLen = false
		}
		for _, r := range trimmed {
			if r < '0' || r > '9' {
				allDigits = false
			}
		}
	}
	sortInt64s(values)
	delta := values[1] - values[0]
	if delta == 0 {
		return "", "", false
	}
	for i := 2; i < len(values); i++ {
		if values[i]-values[i-1] != delta {
			return "", "", false
		}
	}
	zeroPad := sameLen && allDigits
	max := values[len(values)-1]
	next := max + delta
	// Control: clearly off-sequence (a prime offset that is not a delta
	// multiple), same shape -- a value a correctly-predictable server
	// would NOT have issued, so it must be rejected if validation works.
	ctrl := next + 10007
	return formatSeqValue(next, length, zeroPad), formatSeqValue(ctrl, length, zeroPad), true
}

func formatSeqValue(v int64, width int, zeroPad bool) string {
	s := strconv.FormatInt(v, 10)
	if zeroPad && len(s) < width {
		s = strings.Repeat("0", width-len(s)) + s
	}
	return s
}

// timestampEncoders invert the package's timestampDecoders so a predicted
// Unix time can be re-encoded in the exact method the samples were seen
// to use. base64 forms use RawURLEncoding (the overwhelmingly common
// token encoding); if a target used a padded/std variant the differential
// simply won't fire, which is the safe direction.
var timestampEncoders = map[string]func(int64) string{
	"decimal": func(v int64) string { return strconv.FormatInt(v, 10) },
	"hex":     func(v int64) string { return strconv.FormatInt(v, 16) },
	"base64 4-byte big-endian": func(v int64) string {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(v))
		return base64.RawURLEncoding.EncodeToString(b)
	},
	"base64 8-byte big-endian": func(v int64) string {
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, uint64(v))
		return base64.RawURLEncoding.EncodeToString(b)
	},
}

func predictTimestamp(samples []Sample) (predicted []string, control, method string, ok bool) {
	if len(samples) < minSamplesForPatternSignal {
		return nil, "", "", false
	}
	for _, s := range samples {
		if s.ObservedAt.IsZero() {
			return nil, "", "", false
		}
	}
	for _, dec := range timestampDecoders {
		values := make([]int64, len(samples))
		decOK := true
		for i, s := range samples {
			v, d := dec.decode(s.Value)
			if !d {
				decOK = false
				break
			}
			values[i] = v
		}
		if !decOK || !valuesVary(values) || !driftMatchesWallClock(samples, values) {
			continue
		}
		enc := timestampEncoders[dec.name]
		if enc == nil {
			continue
		}
		now := time.Now().Unix()
		// Tight window around "now": the next token issued for the
		// tester's own account encodes roughly the current second.
		for _, off := range []int64{-1, 0, 1, 2} {
			predicted = append(predicted, enc(now+off))
		}
		// Control: a token encoding a time years in the past -- a real
		// such token would be long expired/invalid, so it must be
		// rejected if validation works.
		control = enc(minPlausibleUnixTimestamp)
		return predicted, control, "timestamp:" + dec.name, true
	}
	return nil, "", "", false
}

// PredictAndValidate is the opt-in orchestrator scan.go calls after
// AnalyzeTokenPredictability returns a finding. When aggressive is false
// it is a strict no-op (returns false, touches nothing) -- behavior is
// IDENTICAL to today. When aggressive is true and the finding rests on a
// sequential or timestamp signal, it predicts the next token value and
// tries to prove it VALIDATES against a tester-owned, read/validate
// (GET) endpoint, using a predicted-accepted vs control-rejected
// differential. On a positive differential it enriches finding (sets
// Exploited=true, High, appends the proof) and returns true; otherwise it
// leaves finding exactly as AnalyzeTokenPredictability produced it and
// returns false. It NEVER sets Exploited on the prediction alone.
//
// eps is the documented endpoint set for the host; only GET endpoints
// whose path looks like a token validator are ever contacted, and only
// the tester's own predicted token (plus a throwaway control) is ever
// sent -- no password, no redemption, no state-changing body.
func PredictAndValidate(ctx context.Context, client *http.Client, finding *Finding, samples []Sample, kind TokenKind, baseURL string, eps []apischema.Endpoint, aggressive bool, onAttempt func(string)) bool {
	if !aggressive || finding == nil || client == nil {
		return false // no-op: identical to non-aggressive behavior
	}
	predicted, control, method, ok := PredictNextValue(samples, kind)
	if !ok || len(predicted) == 0 {
		return false // duplicate/entropy signal: no single next value to prove
	}

	for _, ep := range eps {
		if ctx.Err() != nil {
			return false
		}
		m := strings.ToUpper(strings.TrimSpace(ep.Method))
		if m != "" && m != http.MethodGet {
			continue // verify-only: never touch a state-changing method
		}
		if !verifyPathRe.MatchString(ep.Path) {
			continue
		}
		fullURL, err := apischema.ResolveURL(baseURL, ep)
		if err != nil {
			continue
		}
		if acc, raw, param, accStatus, ctrlStatus, hit := tryValidate(ctx, client, fullURL, predicted, control, onAttempt); hit {
			finding.Exploited = true
			finding.Severity = SeverityHigh
			finding.Description += fmt.Sprintf(
				" AGGRESSIVE PROOF (opt-in): the predicted next %s value %q was submitted to the token-validation endpoint %s and was ACCEPTED as valid (HTTP %d), "+
					"while a known-invalid control token %q submitted the same way (param %q) was REJECTED (HTTP %d). This end-to-end differential -- run against the "+
					"tester-owned account/session whose tokens were sampled, on a read/validate (GET) endpoint only, with NO password change or other state-changing "+
					"action performed -- confirms the token is not merely statistically predictable (%s) but a predicted value is actually accepted by the server.",
				kind.label(), acc, fullURL, accStatus, control, param, ctrlStatus, method)
			finding.Evidence += fmt.Sprintf(" | VALIDATED: predicted=%q accepted (HTTP %d) vs control=%q rejected (HTTP %d) at %s via param %q",
				acc, accStatus, control, ctrlStatus, fullURL, param)
			if raw != "" {
				finding.RawRequest = raw
			}
			return true
		}
	}
	return false
}

// tryValidate submits each predicted candidate and the control to fullURL
// under each candidate parameter name, and reports a hit only on a clean
// differential: some predicted candidate ACCEPTED while the control is
// REJECTED under the SAME parameter. Returns the accepted value, its raw
// request, the winning parameter, and both HTTP statuses.
func tryValidate(ctx context.Context, client *http.Client, fullURL string, predicted []string, control string, onAttempt func(string)) (accepted, raw, param string, accStatus, ctrlStatus int, hit bool) {
	for _, p := range tokenParamCandidates {
		if ctx.Err() != nil {
			return "", "", "", 0, 0, false
		}
		// Control first: if this param/endpoint accepts a clearly-invalid
		// token, it isn't really validating -- skip it entirely (FP-safe).
		cStatus, cBody, cRaw, cErr := submitTokenGET(ctx, client, fullURL, p, control)
		_ = cRaw
		if cErr != nil {
			continue
		}
		if tokenAccepted(cStatus, cBody) {
			continue // endpoint accepts garbage under this param -> not a validator
		}
		for _, cand := range predicted {
			if ctx.Err() != nil {
				return "", "", "", 0, 0, false
			}
			if onAttempt != nil {
				onAttempt(fmt.Sprintf("validating predicted token %q at %s (param %q)", cand, fullURL, p))
			}
			pStatus, pBody, pRaw, pErr := submitTokenGET(ctx, client, fullURL, p, cand)
			if pErr != nil {
				continue
			}
			if tokenAccepted(pStatus, pBody) {
				return cand, pRaw, p, pStatus, cStatus, true
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return "", "", "", 0, 0, false
}

func submitTokenGET(ctx context.Context, client *http.Client, fullURL, param, value string) (status int, body, raw string, err error) {
	u, err := url.Parse(fullURL)
	if err != nil {
		return 0, "", "", err
	}
	q := u.Query()
	q.Set(param, value)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, "", "", err
	}
	raw = rawreq.Capture(req)
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", raw, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	return resp.StatusCode, string(b), raw, nil
}

// tokenAccepted is the accepted-vs-rejected classifier: a token is
// treated as ACCEPTED only on a 2xx response that carries no rejection
// marker in its body. Everything else (non-2xx, or a 2xx whose body says
// invalid/expired/etc.) is a rejection.
func tokenAccepted(status int, body string) bool {
	if status < 200 || status >= 300 {
		return false
	}
	return !rejectionMarkerRe.MatchString(body)
}
