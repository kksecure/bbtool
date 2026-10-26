// Package paramdiscover finds GET parameters a page's server-side code
// actually consumes but which are never linked, formed, or otherwise
// visible anywhere on the site -- the class of bug (IDOR via a hidden
// "debug"/"role"/"admin" flag, SSRF via a hidden "callback"/"url"
// param, a hidden "format"/"view" param unlocking a different, less-
// protected response path) that bbtool's own crawler-driven testing
// structurally can never find on its own, since it only ever tests
// parameters that are ALREADY visible in a link or a <form>. The
// wordlist (burp_parameter_names.txt, embedded below) is SecLists'
// "Discovery/Web-Content/burp-parameter-names.txt" -- the de facto
// standard list Arjun/x8/Burp's own param-miner extension all use for
// this exact technique. SecLists is MIT-licensed (Copyright 2018
// Daniel Miessler, https://github.com/danielmiessler/SecLists); this
// is a point-in-time snapshot, not a live feed.
//
// This never reports a finding of its own -- discovering that a
// parameter is CONSUMED proves nothing about whether it's exploitable.
// Every genuinely discovered parameter is instead folded into a widened
// page URL for the caller to feed into hostPages, the exact "widen the
// surface, let the existing checks do the finding" pattern
// jsendpoints.Extract already established for JS-bundle-mined
// endpoints -- so whatever real vulnerability a hidden parameter has
// gets caught by bbtool's own already-tested, already-false-positive-
// audited per-page battery (SQLi/XSS/SSRF/BOLA/...), not by a second,
// separately-reasoned-about detection path here.
//
// Detection is response-diffing, never "the server didn't error" --
// almost every real server silently accepts and ignores an unrecognized
// query parameter, so that alone proves nothing (see
// project_full_false_positive_audit/feedback_no_false_positives_by_design
// in bbtool's own project memory: every new detection pattern must be
// false-positive-free BY DESIGN). Two independent signals are used, and
// EITHER alone is a real behavioral change a guessed-and-ignored
// parameter could never produce:
//
//   - Reflection: the candidate parameter is set to a fresh, per-call
//     random marker value that cannot possibly already exist anywhere
//     in the target's content. If that exact marker comes back in the
//     response body -- and, critically, OUTSIDE any href/src/action
//     link attribute (see reflectedOutsideLinks's own doc comment for
//     the exact live false positive, already found and fixed in the
//     hpp package, that this guards against: a pagination/menu widget
//     that mechanically echoes the ENTIRE current query string into its
//     own same-page links regardless of whether the server does
//     anything with a given parameter at all) -- the server
//     demonstrably read and echoed this exact parameter back.
//   - Response-diff: the candidate response's status/length differs
//     from a stable baseline by more than the baseline's OWN observed
//     noise floor (two independent samples of the SAME unmodified page,
//     taken first) -- the same "one volatile sample proves nothing, a
//     real signal must clear what the baseline itself already jitters
//     by" reasoning as bbtool's timing-check and SSRF baseline-
//     volatility fixes. When the two baseline samples already disagree
//     by more than a small tolerance, this signal is disabled entirely
//     for that page (reflection detection is unaffected either way,
//     since it needs no baseline at all).
//
// GET-only, by construction: this never submits a form or issues a
// POST, so testing a param name can never itself cause a state change.
// dangerousParamNameRe additionally refuses to even TRY a candidate
// name that looks destructive by name (delete/remove/deactivate/...),
// belt-and-braces on top of the GET-only design.
package paramdiscover

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"bbtool/internal/httpcheck"
)

//go:embed burp_parameter_names.txt
var rawBurpParameterNames string

// splitWordlistFile splits an embedded newline-separated wordlist file
// into its entries, dropping blank lines (a trailing newline in the
// source file would otherwise produce one) -- the same convention
// fuzz.splitWordlistFile uses, duplicated here rather than exported
// from fuzz since the two packages have no other reason to depend on
// each other.
func splitWordlistFile(raw string) []string {
	lines := strings.Split(strings.TrimRight(raw, "\n"), "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

var candidateParamNames = splitWordlistFile(rawBurpParameterNames)

// paramDiscoverConcurrency bounds how many candidate requests run at
// once against one page -- the wordlist is SecLists-scale (~6,450
// entries), so a strictly sequential loop at a polite per-request gap
// would take well over ten minutes for a single page. Each worker still
// waits its own gap between its own requests (see politeDelay), so this
// scales aggregate throughput by the concurrency factor rather than
// removing per-request pacing altogether -- the same fuzzConcurrency
// pattern fuzz.go already uses for its own SecLists-scale wordlist.
const paramDiscoverConcurrency = 10

const politeDelay = 100 * time.Millisecond

// dangerousParamNameRe matches a candidate parameter NAME that looks
// like a destructive action by name alone -- belt-and-braces on top of
// this package's GET-only design (see the package doc comment): never
// even try a name like this, however unlikely a badly-written backend
// acting on it via GET would be.
var dangerousParamNameRe = regexp.MustCompile(`(?i)delete|remove|destroy|deactivate|uninstall|cancel|unsubscribe|purge|drop|truncate|revoke|wipe`)

// linkAttrValuePattern matches the quoted VALUE of an href/src/action
// HTML attribute (either quote style) -- see reflectedOutsideLinks.
var linkAttrValuePattern = regexp.MustCompile(`(?i:href|src|action)\s*=\s*"[^"]*"|(?i:href|src|action)\s*=\s*'[^']*'`)

// reflectedOutsideLinks reports whether value appears in body somewhere
// other than inside an href/src/action attribute value -- the exact
// fix hpp.go already had to make for the identical false-positive
// shape (a pagination/menu widget mechanically carrying the ENTIRE
// current query string into its own same-page links, so literally any
// parameter name -- consumed by the server or not -- shows up
// "reflected" there). Duplicated here rather than exported from hpp
// since that package's own version is deliberately unexported and this
// is a small, self-contained check.
func reflectedOutsideLinks(body, value string) bool {
	if !strings.Contains(body, value) {
		return false
	}
	stripped := linkAttrValuePattern.ReplaceAllString(body, "")
	return strings.Contains(stripped, value)
}

func randomMarker() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "bbtoolpdfallbackmarker"
	}
	return "bbtoolpd" + hex.EncodeToString(b)
}

// baselinesVolatile reports whether two independent samples of the SAME
// unmodified page already disagree enough that a length/status diff
// against a candidate response can't be trusted -- a tighter tolerance
// than diffExceedsThreshold's own, so there's a real safety margin
// between "this is just the baseline's own noise" and "this is a
// genuine signal worth reporting."
func baselinesVolatile(status1, len1, status2, len2 int) bool {
	if status1 != status2 {
		return true
	}
	return diffExceeds(len1, len2, 10, 100)
}

// diffExceeds reports whether a and b differ by more than max(minBytes,
// pct% of their average) -- used both by baselinesVolatile (a tight
// tolerance, to decide whether the baseline itself is stable enough to
// trust) and by the candidate-vs-baseline hit check (a looser
// tolerance, requiring a real margin above that noise floor).
func diffExceeds(a, b, pct, minBytes int) bool {
	delta := a - b
	if delta < 0 {
		delta = -delta
	}
	avg := (a + b) / 2
	threshold := avg * pct / 100
	if threshold < minBytes {
		threshold = minBytes
	}
	return delta > threshold
}

// existingQueryKeys returns the lower-cased query parameter names
// already present on pageURL, so a candidate that would just overwrite
// a real, already-meaningful parameter is never tried.
func existingQueryKeys(pageURL string) map[string]bool {
	out := map[string]bool{}
	u, err := url.Parse(pageURL)
	if err != nil {
		return out
	}
	for k := range u.Query() {
		out[strings.ToLower(k)] = true
	}
	return out
}

// withParam returns pageURL with name=value set (added or overwritten)
// as a query parameter.
func withParam(pageURL, name, value string) string {
	u, err := url.Parse(pageURL)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set(name, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// Discover tests pageURL against the embedded hidden-parameter
// wordlist and returns one widened URL (pageURL plus one discovered
// parameter, set to an inert placeholder value) per parameter that
// demonstrably changed the response -- see the package doc comment for
// exactly what "demonstrably" requires. onLog, if non-nil, is called
// once per genuinely discovered parameter (not once per candidate
// tried -- that would be thousands of near-silent log lines for a
// single page).
func Discover(ctx context.Context, client *http.Client, pageURL string, onLog func(msg string)) []string {
	existing := existingQueryKeys(pageURL)
	if existing == nil {
		return nil
	}

	baseStatus1, baseLen1, baseBody1, _ := httpcheck.FetchPath(ctx, client, pageURL)
	baseStatus2, baseLen2, _, _ := httpcheck.FetchPath(ctx, client, pageURL)
	if baseStatus1 == 0 || baseStatus2 == 0 {
		return nil // page isn't reachable right now -- nothing to diff against
	}
	volatile := baselinesVolatile(baseStatus1, baseLen1, baseStatus2, baseLen2)

	marker := randomMarker()

	nameCh := make(chan string)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var hits []string

	for i := 0; i < paramDiscoverConcurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for name := range nameCh {
				if ctx.Err() != nil {
					continue
				}
				testURL := withParam(pageURL, name, marker)
				if testURL == "" {
					continue
				}
				status, length, body, _ := httpcheck.FetchPath(ctx, client, testURL)
				time.Sleep(politeDelay) // stay a polite scanner, per worker

				hit := false
				switch {
				case status == 0:
					// request failed outright -- not a signal either way
				case reflectedOutsideLinks(body, marker) && !strings.Contains(baseBody1, marker):
					hit = true
				case !volatile && diffExceeds(length, (baseLen1+baseLen2)/2, 15, 200):
					hit = true
				case !volatile && status != baseStatus1 && status != baseStatus2:
					hit = true
				}
				if hit && httpcheck.LooksLikeBlockPage(body) {
					// A WAF that echoes the offending parameter/value into
					// its own generic block page (ModSecurity/Cloudflare-
					// style debug pages are a common real example) both
					// reflects the marker AND differs in length from the
					// baseline -- either signal alone would otherwise read
					// as a genuine hit. Every other "does this exist"
					// checker in this codebase already gates on this same
					// shared filter; paramdiscover needs it too.
					hit = false
				}
				if !hit {
					continue
				}
				mu.Lock()
				hits = append(hits, withParam(pageURL, name, "1"))
				mu.Unlock()
				if onLog != nil {
					onLog("hidden parameter discovered: \"" + name + "\" on " + pageURL)
				}
			}
		}()
	}

	for _, name := range candidateParamNames {
		if ctx.Err() != nil {
			break
		}
		lower := strings.ToLower(name)
		if existing[lower] || dangerousParamNameRe.MatchString(name) {
			continue
		}
		nameCh <- name
	}
	close(nameCh)
	wg.Wait()

	return hits
}
