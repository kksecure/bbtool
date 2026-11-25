// Package cmdinjection tests for OS command injection: a query
// parameter or form field whose value the server passes into a shell
// command, which an attacker can use to inject additional commands via
// shell metacharacters (`;`, `|`, backticks, `$()`, `&&`).
//
// Two independent, real proof techniques are used, in order of how
// definitive they are:
//  1. Marker-echo: inject a payload that echoes a distinctive marker
//     string, then check whether that exact marker appears in the
//     response -- unambiguous proof for an app that reflects command
//     output, the same technique `lfirce` already uses for its
//     LFI-to-RCE escalation.
//  2. Time-based blind: inject a payload that sleeps for a set
//     duration, then compare response time against a same-parameter
//     baseline (a harmless value) -- proof for an app that executes
//     the command but never shows its output. Uses the same absolute-
//     floor-plus-ratio comparison `ssrf`'s port scanner already
//     established, for the same reason: a pure ratio check on two
//     small durations flags at random from ordinary network jitter.
//
// A third technique (see blindoob.go) covers the fully blind,
// non-reflecting, non-delaying injection point (async command
// execution): a real out-of-band DNS/HTTP callback, confirmed via the
// same internal/oob.Confirmer every other OOB-requiring technique in
// this project (`ssrf`, `log4shell`, `wpxmlrpc`, `xxe`) already uses.
// Only attempted when a confirmer is actually configured (no Burp
// Collaborator running is the common case, and means zero behavior
// change), and only after the marker-echo/timing-blind techniques above
// (plain and WAF-bypass-obfuscated) have all failed to confirm anything.
package cmdinjection

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/url"
	"strings"
	"time"

	"bbtool/internal/htmlform"
	"bbtool/internal/httpproxy"
	"bbtool/internal/oob"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const (
	SeverityCritical = "critical"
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

const (
	maxExistingParams = 6
	maxGuessedParams  = 8
)

// candidateParamNames are common real-world command-injection-prone
// parameter names -- ones that plausibly get passed to a shell
// command server-side (a ping/traceroute/DNS-lookup/network-diagnostic
// feature, a file/image conversion tool, a backup/export utility).
// Tried even when not already present on a page/form, same "existing +
// guessed" strategy `lfirce`/`ssrf` already use.
var candidateParamNames = []string{
	"ip", "host", "hostname", "domain", "target", "address", "addr",
	"cmd", "command", "exec", "run", "ping", "traceroute", "nslookup",
	"lookup", "dns", "query", "search", "filename", "file", "path",
	"name", "url", "uri", "input", "arg", "argument", "param", "data",
}

func newClient(ctx context.Context) *http.Client {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(ctx, transport)
	return &http.Client{
		Timeout:   20 * time.Second,
		Transport: ratelimit.WrapTransport(ctx, transport),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// fetchFunc performs one GET/POST attempt with paramValue substituted
// for the candidate parameter, returning the response body, elapsed
// time, and captured raw request. Shared shape between the query-
// parameter and form-field paths below.
type fetchFunc func(paramValue string) (body string, elapsed time.Duration, rawReq string, err error)

func candidateQueryParams(u *url.URL) []string {
	vals := u.Query()
	names := make([]string, 0, len(vals))
	for name := range vals {
		names = append(names, name)
	}
	if len(names) > maxExistingParams {
		names = names[:maxExistingParams]
	}
	guessed := 0
	for _, name := range candidateParamNames {
		if guessed >= maxGuessedParams {
			break
		}
		if _, exists := vals[name]; exists {
			continue
		}
		names = append(names, name)
		guessed++
	}
	return names
}

// candidateFormFields mirrors candidateQueryParams' own "existing +
// guessed" strategy exactly -- found live (2026-09-28): this used to
// ONLY return a field whose NAME matched candidateParamNames, unlike
// candidateQueryParams' sibling (which tests every EXISTING query
// param regardless of name, plus guessed ones on top). A real field
// genuinely passed to a shell command server-side but named something
// outside this list (e.g. "server_address", "device", "backup_target")
// was never tested via the form/POST path at all, even though the
// exact same page's query-string path would have caught an
// identically-named PARAM (since that path tests every existing name
// unconditionally).
func candidateFormFields(form htmlform.Form) []string {
	seen := map[string]bool{}
	var existing []string
	for _, in := range form.Inputs {
		if in.Type == "submit" || in.Type == "button" || in.Type == "file" || in.Type == "hidden" {
			continue
		}
		// Never target a credential field (password, or a pre-filled
		// email/username -- see htmlform.Input.IsCredentialField) with a
		// command-injection payload -- a page reached during the
		// authenticated crawl is routinely the logged-in account's own
		// edit-profile form, and overwriting its password/email/username
		// would silently change the scan's own login credentials
		// mid-scan.
		if in.IsCredentialField() {
			continue
		}
		if in.Name == "" || seen[in.Name] {
			continue
		}
		seen[in.Name] = true
		existing = append(existing, in.Name)
	}
	if len(existing) > maxExistingParams {
		existing = existing[:maxExistingParams]
	}

	guessed := 0
	for _, name := range candidateParamNames {
		if guessed >= maxGuessedParams {
			break
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		existing = append(existing, name)
		guessed++
	}
	return existing
}

// Test runs both detection techniques against pageURL's own query
// parameters plus a bounded set of common-but-possibly-hidden
// parameter names. If form is non-nil, its candidate fields are also
// tested via a real POST submission through client.
//
// onFinding, if non-nil, is called the INSTANT each Finding is
// confirmed -- in addition to it still being included in the returned
// slice -- so a caller can persist/report it right away instead of
// waiting for every remaining candidate parameter/field name to
// finish its own (likely fruitless) full payload battery first. Found
// live (2026-09-29, a real DVWA target): a confirmed command-injection
// finding for the real "ip" field sat completely invisible -- not in
// the findings table, not in the UI, no indication anything was ever
// found -- for the ENTIRE REST of this call (7 more guessed field
// names, each taking minutes on a target where a failed shell
// injection attempt costs a real multi-second delay, e.g. a Windows
// `ping` failing to resolve a bogus hostname), because the old
// all-in-one return value meant NOTHING was ever visible until every
// candidate name was exhausted. Not target-specific: any slow-to-fail
// target (a real per-attempt network/DNS/rate-limit delay, not
// anything about DVWA in particular) hides an already-confirmed,
// serious finding behind however long the REMAINING, unrelated
// candidate names take.
func Test(ctx context.Context, client *http.Client, pageURL string, form *htmlform.Form, confirmer oob.Confirmer, onAttempt func(string), onFinding func(Finding)) []Finding {
	if client == nil {
		client = newClient(ctx)
	}
	var out []Finding
	report := func(f *Finding) {
		out = append(out, *f)
		if onFinding != nil {
			onFinding(*f)
		}
	}

	if u, err := url.Parse(pageURL); err == nil && u.Scheme != "" {
		for _, name := range candidateQueryParams(u) {
			if ctx.Err() != nil {
				break
			}
			get := func(value string) (string, time.Duration, string, error) {
				vals := url.Values{}
				for k, v := range u.Query() {
					vals[k] = v
				}
				vals.Set(name, value)
				testURL := *u
				testURL.RawQuery = vals.Encode()
				if onAttempt != nil {
					onAttempt("trying command-injection payload in parameter " + name + " at " + testURL.String())
				}
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL.String(), nil)
				if err != nil {
					return "", 0, "", err
				}
				rawReq := rawreq.Capture(req)
				start := time.Now()
				resp, err := client.Do(req)
				elapsed := time.Since(start)
				if err != nil {
					return "", elapsed, rawReq, err
				}
				defer resp.Body.Close()
				body := readBody(resp)
				return body, elapsed, rawReq, nil
			}
			if f := testParam(ctx, name, pageURL, get, confirmer); f != nil {
				report(f)
			}
		}
	}

	if form != nil {
		for _, name := range candidateFormFields(*form) {
			if ctx.Err() != nil {
				break
			}
			post := formPostFunc(ctx, client, pageURL, *form, name, onAttempt)
			if f := testParam(ctx, name, pageURL, post, confirmer); f != nil {
				report(f)
			}
		}
	}

	return out
}

func formPostFunc(ctx context.Context, client *http.Client, pageURL string, form htmlform.Form, name string, onAttempt func(string)) fetchFunc {
	actionURL, err := form.ResolveAction(pageURL)
	if err != nil {
		actionURL = pageURL
	}
	method := strings.ToUpper(strings.TrimSpace(form.Method))
	if method == "" {
		method = http.MethodPost
	}
	return func(value string) (string, time.Duration, string, error) {
		vals := url.Values{}
		for _, in := range form.Inputs {
			// Never invent a synthetic value for a credential field (see
			// candidateFormFields' own identical guard) -- submit
			// whatever it already held, possibly empty, rather than risk
			// setting the logged-in account's real password/email/
			// username to a synthesized placeholder as a side effect of
			// testing an unrelated field on the same form.
			if in.IsCredentialField() {
				vals.Set(in.Name, in.Value)
				continue
			}
			vals.Set(in.Name, in.SyntheticValue())
		}
		vals.Set(name, value)
		if onAttempt != nil {
			onAttempt("trying command-injection payload in form field " + name + " at " + actionURL)
		}
		req, err := http.NewRequestWithContext(ctx, method, actionURL, strings.NewReader(vals.Encode()))
		if err != nil {
			return "", 0, "", err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rawReq := rawreq.Capture(req)
		start := time.Now()
		resp, err := client.Do(req)
		elapsed := time.Since(start)
		if err != nil {
			return "", elapsed, rawReq, err
		}
		defer resp.Body.Close()
		return readBody(resp), elapsed, rawReq, nil
	}
}

// TestWithFetcher drives this package's own shared confirmation engine
// (testParam: marker-echo first, then timing-blind, then WAF-bypass-
// obfuscated variants of both -- the identical discipline Test already
// uses) against ANY injection point reachable via a caller-supplied
// fetchFunc, not only a query-string parameter or an HTML <form>
// field. Built for graphqlscan's own GraphQL argument fuzzing (see
// that package's doc comment), but deliberately not GraphQL-specific:
// get is handed the raw payload string and must return exactly what a
// plain HTTP round-trip would (body, elapsed time -- needed for the
// timing-blind technique, a raw request for Repeater, error),
// regardless of what request shape it builds around that payload. name
// and pageURL are used only for the finding's own label/evidence text,
// identical to their role in testParam itself.
func TestWithFetcher(ctx context.Context, name, pageURL string, get func(paramValue string) (body string, elapsed time.Duration, rawReq string, err error), confirmer oob.Confirmer, onAttempt func(string)) *Finding {
	if onAttempt != nil {
		onAttempt("trying command injection techniques (marker-echo, timing-blind) against " + name + " at " + pageURL)
	}
	return testParam(ctx, name, pageURL, fetchFunc(get), confirmer)
}

// testParam tries the marker-echo technique first, then falls back to
// the timing technique (needs its own, separately-fetched timing
// baseline). If NEITHER plain technique confirms anything, falls back
// once more to a curated set of WAF-bypass/obfuscated payload variants
// of both (see wafbypass.go) -- a filter/WAF in front of the target may
// block the obvious, unobfuscated payload shapes while letting an
// equivalent, differently-encoded one straight through. If even THAT
// set is blocked, a final minimal-character-set tier (bare-pipe
// separator + expr/bare-set-/a confirmation, see
// minimalSeparatorPayloads' own doc comment) covers a filter that
// blocks every character the ${IFS}/quote-split tier itself depends on
// ($, quotes, &) -- a real, documented filter shape, not invented for
// this check. Never loosens what counts as confirmed: every fallback
// reuses the exact same confirmation logic (arithmeticConfirmed, the
// timing math in timing.go) the plain techniques already use.
//
// A single content baseline (the untouched page, fetched once here)
// feeds every arithmeticConfirmed-based technique below -- see that
// function's own doc comment for why: excludes a match already
// present in ambient/cached page content, not just one coincidentally
// produced by the payload text itself. A fetch failure here degrades
// to an empty baseline (every technique below still runs, just without
// that extra guard) rather than aborting the whole parameter.
func testParam(ctx context.Context, name, pageURL string, get fetchFunc, confirmer oob.Confirmer) *Finding {
	baselineBody, _, _, _ := get("test")
	if f := testMarkerEcho(ctx, name, pageURL, get, baselineBody); f != nil {
		return f
	}
	if f := testTimingBlind(ctx, name, pageURL, get); f != nil {
		return f
	}
	if f := testObfuscatedMarkerEcho(ctx, name, pageURL, get, baselineBody); f != nil {
		return f
	}
	if f := testObfuscatedTimingBlind(ctx, name, pageURL, get); f != nil {
		return f
	}
	if f := testMinimalSeparator(ctx, name, pageURL, get, baselineBody); f != nil {
		return f
	}
	if f := testMinimalSeparatorTimingBlind(ctx, name, pageURL, get); f != nil {
		return f
	}
	return testBlindOOB(ctx, name, pageURL, get, confirmer)
}
