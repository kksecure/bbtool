package wpplugincve

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// timingSQLiConfig is the proportional-scaling, volatility-guarded
// time-based blind SQLi confirmation methodology shared by every
// catalog entry that confirms via a timing oracle (originally built
// for exploitWPStatisticsSQLi, factored out here so a second entry
// doesn't have to duplicate -- and risk silently drifting from --
// this same carefully-tuned false-positive-avoidance logic; see
// timingSQLiConfirm's own doc comment for the full reasoning).
type timingSQLiConfig struct {
	sleepSeconds     int
	minTimingGap     time.Duration
	scalingRatioMin  float64
	thirdMultiplier  int
	thirdRatioMin    float64
	baselineVarFloor time.Duration
}

// timingProbe sends ONE request carrying value (either a harmless
// baseline marker or an actual sleep-injection payload, as built by
// the caller) and returns how long it took. Implementations close over
// whatever client/URL/extra-fields they need -- kept this narrow so
// timingSQLiConfirm itself never has to know the injection point's own
// shape (a form field, a GET query param, a JSON body, ...).
type timingProbe func(ctx context.Context, value string) (elapsed time.Duration, rawReq string, err error)

// timingSQLiResult is timingSQLiConfirm's successful outcome.
type timingSQLiResult struct {
	baseline, variance    time.Duration
	gap1, gap2, gap3      time.Duration
	secondSecs, thirdSecs int
	rawReq1               string
}

// timingSQLiConfirm runs the exact same proportional-scaling,
// volatility-guarded methodology this project's own blindsqli/
// cmdinjection timing checks use (see blindsqli/timebased.go's doc
// comment for the full false-positive class this rules out): two
// baseline samples must themselves be stable (ruling out a target
// whose own latency is simply too volatile to trust a timing oracle
// against at all), a first sleep must delay the response past both the
// baseline AND a fixed minimum gap, doubling the sleep must scale the
// delay proportionally, and a third, much larger sleep must scale
// again -- ruling out network/GC jitter, a WAF/CDN's fixed throttle
// delay, AND a target with simply volatile baseline latency, all at
// once. ok is false the instant any of these checks fails; callers
// must never partially trust an incomplete scaling sequence.
func timingSQLiConfirm(ctx context.Context, cfg timingSQLiConfig, baselineValue1, baselineValue2 string, payloadValue func(seconds int) string, probe timingProbe) (result timingSQLiResult, ok bool) {
	base1, _, err := probe(ctx, baselineValue1)
	if err != nil {
		return timingSQLiResult{}, false
	}
	base2, _, err := probe(ctx, baselineValue2)
	if err != nil {
		return timingSQLiResult{}, false
	}
	variance := base2 - base1
	if variance < 0 {
		variance = -variance
	}
	if variance >= cfg.baselineVarFloor {
		return timingSQLiResult{}, false // too volatile a baseline to trust a timing oracle against
	}
	baseline := base1
	if base2 > baseline {
		baseline = base2
	}

	elapsed1, rawReq1, err := probe(ctx, payloadValue(cfg.sleepSeconds))
	if err != nil || elapsed1-baseline < cfg.minTimingGap {
		return timingSQLiResult{}, false
	}

	secondSecs := cfg.sleepSeconds * 2
	elapsed2, _, err := probe(ctx, payloadValue(secondSecs))
	if err != nil || elapsed2-baseline < cfg.minTimingGap {
		return timingSQLiResult{}, false
	}
	gap1, gap2 := elapsed1-baseline, elapsed2-baseline
	if gap1 <= 0 || float64(gap2)/float64(gap1) < cfg.scalingRatioMin {
		return timingSQLiResult{}, false
	}

	thirdSecs := cfg.sleepSeconds * cfg.thirdMultiplier
	elapsed3, _, err := probe(ctx, payloadValue(thirdSecs))
	if err != nil || elapsed3-baseline < cfg.minTimingGap {
		return timingSQLiResult{}, false
	}
	gap3 := elapsed3 - baseline
	if float64(gap3)/float64(gap1) < cfg.thirdRatioMin {
		return timingSQLiResult{}, false
	}

	return timingSQLiResult{
		baseline: baseline, variance: variance,
		gap1: gap1, gap2: gap2, gap3: gap3,
		secondSecs: secondSecs, thirdSecs: thirdSecs,
		rawReq1: rawReq1,
	}, true
}

// timingSQLiEvidence formats result the same way every timing-based
// entry in this catalog reports its proof, so a report reader sees one
// consistent evidence shape regardless of which plugin/CVE it came
// from.
func timingSQLiEvidence(cfg timingSQLiConfig, r timingSQLiResult) string {
	return fmt.Sprintf(
		"baseline=%s (2-sample variance %s), injected(sleep %d)=+%s, injected(sleep %d)=+%s, injected(sleep %d)=+%s",
		r.baseline.Round(time.Millisecond), r.variance.Round(time.Millisecond),
		cfg.sleepSeconds, r.gap1.Round(time.Millisecond), r.secondSecs, r.gap2.Round(time.Millisecond),
		r.thirdSecs, r.gap3.Round(time.Millisecond),
	)
}

// formEncodedProbe builds a timingProbe that POSTs value under
// fieldName as application/x-www-form-urlencoded, alongside any
// extraFields -- the shape exploitWPStatisticsSQLi's own injection
// point needs (a single named field inside a larger form).
func formEncodedProbe(client *http.Client, hitURL, fieldName string, extraFields url.Values) timingProbe {
	return func(ctx context.Context, value string) (time.Duration, string, error) {
		form := url.Values{}
		for k, v := range extraFields {
			form[k] = v
		}
		form.Set(fieldName, value)
		start := time.Now()
		_, _, rawReq, err := doPostForm(ctx, client, hitURL, form)
		return time.Since(start), rawReq, err
	}
}

// getQueryProbe builds a timingProbe that GETs targetURL with value
// substituted into the query string by buildQuery -- the shape
// WP-Automatic's own injection point needs (q/auth/integ as raw GET
// query parameters, not a form-field value inside a larger POST body).
func getQueryProbe(client *http.Client, targetURL string, buildQuery func(value string) string) timingProbe {
	return func(ctx context.Context, value string) (time.Duration, string, error) {
		start := time.Now()
		_, _, rawReq, err := doGet(ctx, client, targetURL+"?"+buildQuery(value))
		return time.Since(start), rawReq, err
	}
}
