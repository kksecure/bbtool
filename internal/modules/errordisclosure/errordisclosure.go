// Package errordisclosure generically detects when sending deliberately
// malformed input to an API endpoint (invalid JSON, a mismatched
// Content-Type, a non-numeric value where a numeric path/query
// parameter is expected, a deeply nested body, or a required field
// removed) causes the backend framework to leak an internal debug
// stack trace or raw filesystem path in its response -- the common
// real-world "framework debug/development mode left on in production"
// bug class (Node/Express, Python/Django/Flask, Ruby/Rails, Java/
// Spring, ASP.NET, PHP), independent of any specific target.
//
// FALSE-POSITIVE DISCIPLINE (this project's standing "no false
// positives by design" rule): a bare keyword like "error" or
// "exception" is never enough on its own -- every High-confidence match
// requires a STRUCTURALLY SPECIFIC shape that combines a file-path-like
// token with a line number or stack-frame marker, the same shape a
// generic branded error page ("Oops! Something went wrong") can never
// accidentally produce. Three further guards narrow this even more:
//   - a malformed probe's response is only a candidate at all if it
//     DIFFERS from a normal, valid baseline request to the SAME
//     endpoint -- a framework that already handles malformed input
//     gracefully (identical output either way) produces no finding;
//   - if the valid baseline response itself already contains a
//     stack-trace/raw-path shape (a persistent artifact unrelated to
//     the malformed input, e.g. some unrelated always-on debug widget),
//     that shape is never attributed to the malformed probe;
//   - once one response body has produced a finding, the identical body
//     text from a LATER probe is never reported again, so one
//     generic/dynamic error page doesn't turn into a stack of
//     near-duplicate findings across every probe tried.
package errordisclosure

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"bbtool/internal/modules/apischema"
	"bbtool/internal/rawreq"
)

const (
	SeverityInfo = "info"
	SeverityHigh = "high"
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

// maxFindingsPerEndpoint bounds how many distinct disclosure findings
// one endpoint can produce -- a real, misconfigured target can leak the
// same shape of trace from several different malformed probes; beyond
// a handful that's noise, not new evidence of a different bug.
const maxFindingsPerEndpoint = 3

// stackPattern is one framework's disclosure signature: ALL of its
// requires patterns must match the SAME response body for it to count
// -- e.g. Java's "at Class.method(" alone is too generic (it also
// matches ordinary log lines), but combined with ".java:LINE)" the pair
// is specific to a real stack frame.
type stackPattern struct {
	name     string
	requires []*regexp.Regexp
}

// highConfidencePatterns are real, independently-recognizable stack-
// trace/debug-page shapes across the most common real-world backend
// stacks. Every pattern requires a file-path-like token WITH a line
// number or an explicit stack-frame marker -- never a bare word.
var highConfidencePatterns = []stackPattern{
	{
		name:     "Node.js/V8 stack trace",
		requires: []*regexp.Regexp{regexp.MustCompile(`at [\w.<>]+\s*\([^)]*:\d+:\d+\)`)},
	},
	{
		name: "Python traceback",
		requires: []*regexp.Regexp{
			regexp.MustCompile(`Traceback \(most recent call last\)`),
			regexp.MustCompile(`File "[^"]+", line \d+`),
		},
	},
	{
		name: "Java stack trace",
		requires: []*regexp.Regexp{
			regexp.MustCompile(`at [\w.$]+\(`),
			regexp.MustCompile(`\.java:\d+\)`),
		},
	},
	{
		name:     ".NET stack trace",
		requires: []*regexp.Regexp{regexp.MustCompile(`at [\w.<>+]+\([^)]*\) in [A-Za-z]:\\.+\.cs:line \d+`)},
	},
	{
		name: "ASP.NET debug error page",
		requires: []*regexp.Regexp{
			regexp.MustCompile(`Server Error in '[^']*' Application`),
			regexp.MustCompile(`Exception Details:`),
		},
	},
	{
		name:     "PHP fatal/warning error",
		requires: []*regexp.Regexp{regexp.MustCompile(`(Fatal error|Warning):.+ in .+\.php on line \d+`)},
	},
	{
		name:     "Ruby backtrace",
		requires: []*regexp.Regexp{regexp.MustCompile(`\.rb:\d+:in ` + "`")},
	},
}

// rawPathPatterns are lower-confidence, standalone internal-filesystem-
// path disclosures -- worth a weaker Info signal even with no
// accompanying stack frame.
var rawPathPatterns = []*regexp.Regexp{
	regexp.MustCompile(`/home/[\w.\-/]{1,200}`),
	regexp.MustCompile(`/var/www/[\w.\-/]{0,200}`),
	regexp.MustCompile(`/app/node_modules/[\w.\-/]{1,200}`),
	regexp.MustCompile(`/usr/src/[\w.\-/]{1,200}`),
	regexp.MustCompile(`[A-Za-z]:\\(inetpub|Users|Windows|Program Files|ProgramData)\\[^\s"'<>]{1,200}`),
}

var numericRe = regexp.MustCompile(`^\d+$`)

func looksNumeric(s string) bool { return numericRe.MatchString(s) }

// pathParamRe mirrors apischema's own unexported path-template regex --
// kept in sync by convention, not by sharing (apischema doesn't export
// it), since both only ever need to recognize the identical "{name}"
// placeholder shape.
var pathParamRe = regexp.MustCompile(`\{[^}]+\}`)

func matchStackTrace(body string) (string, bool) {
	for _, p := range highConfidencePatterns {
		matched := true
		for _, re := range p.requires {
			if !re.MatchString(body) {
				matched = false
				break
			}
		}
		if matched {
			return p.name, true
		}
	}
	return "", false
}

func matchRawPath(body string) (string, bool) {
	for _, re := range rawPathPatterns {
		if m := re.FindString(body); m != "" {
			return m, true
		}
	}
	return "", false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "...(truncated)"
}

func methodHasBody(method string) bool {
	return method != http.MethodGet && method != http.MethodHead
}

// deeplyNestedBody returns a syntactically valid JSON document nested
// depth levels deep -- a tiny byte count ({"a": repeated) but a real,
// deeply recursive structure, the shape known to trip a recursive-
// descent JSON parser or body-merge helper's own call-stack limit in
// several real-world frameworks.
func deeplyNestedBody(depth int) string {
	var b strings.Builder
	b.WriteString(strings.Repeat(`{"a":`, depth))
	b.WriteString("1")
	b.WriteString(strings.Repeat("}", depth))
	return b.String()
}

// missingOneField returns a copy of body with its (sorted-)first key
// removed -- simulating a required field missing from the request.
// Sorted order keeps this deterministic across runs/tests.
func missingOneField(body map[string]string) map[string]string {
	keys := make([]string, 0, len(body))
	for k := range body {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]string, len(keys)-1)
	for i, k := range keys {
		if i == 0 {
			continue
		}
		out[k] = body[k]
	}
	return out
}

func firstNumericQueryParam(ep apischema.Endpoint, baselineQuery map[string]string) (string, bool) {
	for _, p := range ep.Params {
		if p.In != "query" {
			continue
		}
		if v, ok := baselineQuery[p.Name]; ok && looksNumeric(v) {
			return p.Name, true
		}
	}
	return "", false
}

func withQueryParam(fullURL, key, value string) (string, error) {
	u, err := url.Parse(fullURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// resolveURLWithPathValue is apischema.ResolveURL's own path-template
// substitution, parameterized on the replacement value instead of
// ResolveURL's hardcoded "1" -- lets a path-parameter probe put a
// non-numeric string or an oversized number where a real ID normally
// goes.
func resolveURLWithPathValue(baseURL string, ep apischema.Endpoint, value string) (string, error) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	path := pathParamRe.ReplaceAllString(ep.Path, value)
	ref, err := url.Parse(path)
	if err != nil {
		return "", err
	}
	return base.ResolveReference(ref).String(), nil
}

type probeResult struct {
	status int
	body   string
}

func doRequest(client *http.Client, req *http.Request) (probeResult, string, error) {
	raw := rawreq.Capture(req)
	resp, err := client.Do(req)
	if err != nil {
		return probeResult{}, raw, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	return probeResult{status: resp.StatusCode, body: string(b)}, raw, nil
}

func newRawBodyRequest(ctx context.Context, method, fullURL, rawBody, contentType string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, fullURL, strings.NewReader(rawBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	return req, nil
}

func buildBaselineRequest(ctx context.Context, method, fullURL string, baselineQuery, baselineBody map[string]string) (*http.Request, error) {
	u := fullURL
	if len(baselineQuery) > 0 {
		full, err := url.Parse(fullURL)
		if err != nil {
			return nil, err
		}
		q := full.Query()
		for k, v := range baselineQuery {
			q.Set(k, v)
		}
		full.RawQuery = q.Encode()
		u = full.String()
	}
	if methodHasBody(method) && len(baselineBody) > 0 {
		raw, err := json.Marshal(baselineBody)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		return req, nil
	}
	return http.NewRequestWithContext(ctx, method, u, nil)
}

type probe struct {
	label string
	build func() (*http.Request, error)
}

// buildProbes returns every malformed-input probe applicable to ep --
// body-shaped probes only when method actually carries a body, path-
// parameter probes only when ep.Path has a "{param}" placeholder,
// falling back to a numeric query-parameter probe otherwise.
func buildProbes(ctx context.Context, baseURL, fullURL, method string, ep apischema.Endpoint, baselineQuery, baselineBody map[string]string) []probe {
	var probes []probe

	if methodHasBody(method) {
		probes = append(probes, probe{
			label: "truncated/invalid JSON body",
			build: func() (*http.Request, error) {
				return newRawBodyRequest(ctx, method, fullURL, `{"bbtool":`, "application/json")
			},
		})

		if len(baselineBody) > 0 {
			if raw, err := json.Marshal(baselineBody); err == nil {
				rawBody := string(raw)
				probes = append(probes, probe{
					label: "valid JSON body with mismatched Content-Type (text/plain)",
					build: func() (*http.Request, error) {
						return newRawBodyRequest(ctx, method, fullURL, rawBody, "text/plain")
					},
				})
			}
		}

		probes = append(probes, probe{
			label: "deeply nested JSON body",
			build: func() (*http.Request, error) {
				return newRawBodyRequest(ctx, method, fullURL, deeplyNestedBody(2000), "application/json")
			},
		})

		if len(baselineBody) > 1 {
			missing := missingOneField(baselineBody)
			if raw, err := json.Marshal(missing); err == nil {
				rawBody := string(raw)
				probes = append(probes, probe{
					label: "JSON body with a required field removed",
					build: func() (*http.Request, error) {
						return newRawBodyRequest(ctx, method, fullURL, rawBody, "application/json")
					},
				})
			}
		}
	}

	if pathParamRe.MatchString(ep.Path) {
		probes = append(probes,
			probe{label: "non-numeric path parameter", build: func() (*http.Request, error) {
				u, err := resolveURLWithPathValue(baseURL, ep, "bbtool-nonnumeric")
				if err != nil {
					return nil, err
				}
				return http.NewRequestWithContext(ctx, method, u, nil)
			}},
			probe{label: "oversized numeric path parameter", build: func() (*http.Request, error) {
				u, err := resolveURLWithPathValue(baseURL, ep, strings.Repeat("9", 300))
				if err != nil {
					return nil, err
				}
				return http.NewRequestWithContext(ctx, method, u, nil)
			}},
		)
	} else if key, ok := firstNumericQueryParam(ep, baselineQuery); ok {
		probes = append(probes,
			probe{label: "non-numeric query parameter (" + key + ")", build: func() (*http.Request, error) {
				u, err := withQueryParam(fullURL, key, "bbtool-nonnumeric")
				if err != nil {
					return nil, err
				}
				return http.NewRequestWithContext(ctx, method, u, nil)
			}},
			probe{label: "oversized numeric query parameter (" + key + ")", build: func() (*http.Request, error) {
				u, err := withQueryParam(fullURL, key, strings.Repeat("9", 300))
				if err != nil {
					return nil, err
				}
				return http.NewRequestWithContext(ctx, method, u, nil)
			}},
		)
	}

	return probes
}

// TestAPIEndpoint tries every applicable malformed-input probe against
// ep, comparing each response to a normal, valid baseline request to
// the same endpoint -- mirrors every other TestAPIEndpoint in this
// project (nosqli/ssti/protopollution) for how a documented endpoint is
// resolved and its baseline fields are filled in.
func TestAPIEndpoint(ctx context.Context, client *http.Client, baseURL string, ep apischema.Endpoint, onAttempt func(string)) []Finding {
	fullURL, err := apischema.ResolveURL(baseURL, ep)
	if err != nil {
		return nil
	}
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method == "" {
		method = http.MethodGet
	}
	_, _, baselineQuery, baselineBody := apischema.BaselineParams(ep)

	baselineReq, err := buildBaselineRequest(ctx, method, fullURL, baselineQuery, baselineBody)
	if err != nil {
		return nil
	}
	baselineResult, baselineRaw, err := doRequest(client, baselineReq)
	if err != nil {
		return nil
	}

	// Pre-seeding the baseline's own body here is what makes a
	// baseline-identical probe response produce no finding (this
	// package's own requirement (c)): such a probe's body is already
	// "seen" before the loop even starts.
	seenBodies := map[string]bool{baselineResult.body: true}
	// Stores the baseline's own matched SHAPE (pattern name / path
	// string), not just a bare "did it have one at all" boolean -- see
	// this function's own probe loop for why: found live (2026-10-23, a
	// project self-audit fork review) that once the baseline leaked ANY
	// stack trace, a blunt boolean suppressed EVERY later probe's own
	// stack trace too, even a completely different, independent
	// exception type/shape that specific malformed input caused --
	// contradicting this package's own doc comment, which says "that
	// SAME shape is never attributed to the malformed probe" (same
	// shape, not any shape). A real, different exception from a
	// DIFFERENT probe is exactly the independent disclosure this
	// package exists to catch, and was being silently thrown away.
	baselineStackName, baselineHasStack := matchStackTrace(baselineResult.body)
	baselinePath, baselineHasPath := matchRawPath(baselineResult.body)

	var out []Finding

	// The baseline itself -- a NORMAL, VALID request, no malformed
	// input at all -- can independently show a real stack-trace/raw-
	// path disclosure, and that's a genuine, separate bug in its own
	// right (some REQUIRED input this endpoint's handler needs, which
	// this scan's generic synthetic baseline value didn't happen to
	// satisfy, triggers an unhandled exception) -- not something to
	// silently discard just because every PROBE's own "did malformed
	// input specifically cause this" comparison (below) correctly
	// treats it as "nothing NEW to attribute to the malformed input."
	// Found live (2026-10-14, OWASP Juice Shop): POSTing a
	// plausible-looking but incomplete body (missing a required
	// "captchaId" field no generic synthetic baseline could have
	// known to include) to /api/Feedbacks throws an unhandled
	// Sequelize exception with a full stack trace and real
	// node_modules file paths -- on the baseline alone, before any
	// malformed-input probe ever ran -- which this package used to
	// discard entirely as "uninteresting baseline noise" instead of
	// reporting as the real, independent disclosure it is.
	if name, ok := matchStackTrace(baselineResult.body); ok {
		out = append(out, Finding{
			Title:     "Verbose error / stack-trace disclosure (" + name + ", on a normal/valid request)",
			Severity:  SeverityHigh,
			Exploited: true,
			Description: fmt.Sprintf("A normal, VALID request (no deliberately malformed input at all) to %s (%s) returned a %s-shaped stack trace in its "+
				"response body -- some input this endpoint's handler requires, which a generic synthetic request body didn't happen to satisfy, triggers "+
				"an unhandled exception that leaks internal file paths, line numbers, and framework/application internals. This commonly indicates the "+
				"framework's debug/development mode is enabled in production, and/or a missing validation check before a required value is used.",
				fullURL, method, name),
			Evidence:   truncate(baselineResult.body, 500),
			URL:        fullURL,
			RawRequest: baselineRaw,
		})
	} else if hit, ok := matchRawPath(baselineResult.body); ok {
		out = append(out, Finding{
			Title:    "Possible internal filesystem path disclosure (on a normal/valid request)",
			Severity: SeverityInfo,
			Description: fmt.Sprintf("A normal, VALID request (no deliberately malformed input at all) to %s (%s) returned what looks like an internal "+
				"filesystem path (%q). No accompanying stack frame/line number was found, so this isn't a confirmed stack-trace leak, but is worth "+
				"manual review.",
				fullURL, method, hit),
			Evidence:   truncate(baselineResult.body, 500),
			URL:        fullURL,
			RawRequest: baselineRaw,
		})
	}

	probes := buildProbes(ctx, baseURL, fullURL, method, ep, baselineQuery, baselineBody)
	if len(probes) == 0 {
		return out
	}
	for _, p := range probes {
		if ctx.Err() != nil {
			return out
		}
		if len(out) >= maxFindingsPerEndpoint {
			break
		}
		req, perr := p.build()
		if perr != nil {
			continue
		}
		if onAttempt != nil {
			onAttempt(fmt.Sprintf("trying malformed-input probe (%s) at %s for error/stack-trace disclosure", p.label, fullURL))
		}
		result, raw, derr := doRequest(client, req)
		if derr != nil {
			continue
		}
		if seenBodies[result.body] {
			// Either identical to the valid baseline (framework already
			// handles this gracefully) or an identical body a previous
			// probe already turned into a finding -- see this package's
			// own doc comment for why both are skipped here.
			continue
		}

		if name, ok := matchStackTrace(result.body); ok && (!baselineHasStack || name != baselineStackName) {
			seenBodies[result.body] = true
			out = append(out, Finding{
				Title:     "Verbose error / stack-trace disclosure (" + name + ")",
				Severity:  SeverityHigh,
				Exploited: true,
				Description: fmt.Sprintf("Sending a deliberately malformed request (%s) to %s (%s) caused the backend to return a %s-shaped stack "+
					"trace in its response body, while a normal, valid request to the same endpoint does not. This leaks internal file paths, line "+
					"numbers, and framework/application internals that help map the backend's technology and source layout, and commonly indicates "+
					"the framework's debug/development mode is enabled in production.",
					p.label, fullURL, method, name),
				Evidence:   truncate(result.body, 500),
				URL:        fullURL,
				RawRequest: raw,
			})
			continue
		}

		if hit, ok := matchRawPath(result.body); ok && (!baselineHasPath || hit != baselinePath) {
			seenBodies[result.body] = true
			out = append(out, Finding{
				Title:     "Possible internal filesystem path disclosure",
				Severity:  SeverityInfo,
				Exploited: false,
				Description: fmt.Sprintf("Sending a deliberately malformed request (%s) to %s (%s) caused the backend to return what looks like an "+
					"internal filesystem path (%q) that a normal, valid request does not. This alone isn't a confirmed stack-trace leak -- no "+
					"accompanying stack frame/line number was found -- but is worth manual review.",
					p.label, fullURL, method, hit),
				Evidence:   truncate(result.body, 500),
				URL:        fullURL,
				RawRequest: raw,
			})
		}
	}
	return out
}
