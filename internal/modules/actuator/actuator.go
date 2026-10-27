// Package actuator does deep, READ-ONLY assessment of an exposed Spring
// Boot Actuator management surface -- the vulnerability class behind a
// long line of real, high-payout bug bounty reports, where the money is
// never in "an actuator endpoint answered 200" but in what can actually
// be PULLED OUT of it: live database credentials and API keys out of a
// heap dump, unmasked secrets out of /env and /configprops, other
// users' session cookies and Authorization headers out of the recorded
// HTTP traces, live session IDs out of /sessions.
//
// Before this package existed, this project's only Spring Boot coverage
// was four passive path checks in webenum's own curated list (/env,
// /health, /metrics, /actuator/metrics) that confirmed an endpoint was
// reachable and stopped there -- it never opened a heap dump, never
// told a masked value from an unmasked one, and never looked at the
// eight other endpoints that carry the real impact. That gap is what
// this package closes.
//
// STRICTLY READ-ONLY, BY DESIGN. Every request this package makes is a
// GET (or, for /shutdown, a GET used purely to observe a 405 Method Not
// Allowed, which proves the endpoint exists WITHOUT ever invoking it).
// It never POSTs to /env, /refresh, /loggers, /gateway/routes or
// /shutdown, never writes an MBean through /jolokia, and never DELETEs
// a session -- all of those mutate a LIVE application's shared
// configuration or state for every one of its real users, which this
// project does not do to a target on its own initiative. For /jolokia
// the package confirms the agent is reachable (the standard version
// probe) and reports the exposure, because an exposed Jolokia agent is
// itself the finding worth reporting; it deliberately stops there.
//
// FALSE-POSITIVE DISCIPLINE (the hard requirement this package is built
// around -- nothing here is reported on a status code alone):
//
//  1. The actuator surface itself must first be CONFIRMED, either by
//     the HAL discovery index (a JSON body with a "_links" object whose
//     entries carry "href" values -- a shape a coincidental JSON
//     endpoint does not have), or, where the index is disabled, by an
//     individual endpoint's own distinctive body signature.
//  2. Every endpoint is then confirmed by its OWN structural signature
//     (see each check's signature func) -- /env must genuinely carry
//     "propertySources", a heap dump must genuinely start with the
//     HPROF magic bytes, /threaddump must genuinely carry a "threads"
//     array, and so on. A 200 with unrelated content never counts.
//  3. Exploited: true is reserved for an actually EXTRACTED secret --
//     a credential read out of a heap dump, a property whose value came
//     back unmasked, a captured Authorization/Cookie header, a live
//     session ID. Mere exposure of an endpoint is reported as its own
//     severity-rated finding with Exploited: false.
//  4. A value that is masked (Spring's own "******"), empty, null, an
//     unresolved "${...}" placeholder, or an obvious dummy
//     ("changeme", "your-password-here") is NOT a secret and is never
//     reported -- those are signs the application is behaving
//     correctly, which is the opposite of a finding.
package actuator

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"

	"bbtool/internal/rawreq"
)

const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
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
	// maxJSONBytes bounds a normal JSON endpoint's body -- /env and
	// /beans on a large application are genuinely megabytes.
	maxJSONBytes = 8 * 1024 * 1024

	// maxHeapdumpBytes bounds how much of a heap dump is downloaded and
	// scanned. A real production dump is routinely 100MB-2GB; this is
	// deliberately NOT "download it all" -- it's a scanner, not a
	// forensics tool, and credentials live in the property/datasource
	// objects which are reachable well inside this window. Scanning is
	// streamed in chunks (see scanHeapdumpStream), so this bound is on
	// bytes READ, never on memory held.
	maxHeapdumpBytes = 96 * 1024 * 1024

	// heapdumpChunkSize/heapdumpOverlap control the streaming scan: each
	// chunk is pattern-matched independently, with the tail of the
	// previous chunk prepended so a credential that straddles a chunk
	// boundary is still matched exactly once.
	heapdumpChunkSize = 1 * 1024 * 1024
	heapdumpOverlap   = 8 * 1024
)

// candidateBases are the management base paths to look for an actuator
// surface under. Spring Boot 2.x defaults to /actuator; 1.x exposed the
// endpoints at the application root; and management.endpoints.web.
// base-path is routinely customised to one of the rest. Checked in this
// order, first confirmed one wins -- see Test.
var candidateBases = []string{
	"/actuator",
	"",
	"/management",
	"/manage",
	"/admin",
	"/monitoring",
	"/system",
}

// maskedRe matches Spring's own redacted-value rendering: a value made
// up only of asterisks (it emits six, but any run is treated the same).
var maskedRe = regexp.MustCompile(`^\*+$`)

// unresolvedPlaceholderRe matches an unresolved Spring property
// placeholder ("${db.password}") -- config plumbing, never a secret.
var unresolvedPlaceholderRe = regexp.MustCompile(`^\$\{[^}]*\}$`)

// sensitiveNameRe matches a property/key NAME that should never come
// back in clear text. Deliberately anchored on whole words/segments
// rather than loose substrings, so "keyboard", "tokenizer" or
// "passwordPolicyEnabled" don't match.
var sensitiveNameRe = regexp.MustCompile(`(?i)(^|[._\-])(password|passwd|pwd|secret|secrets|token|apikey|api_key|accesskey|access_key|secretkey|secret_key|privatekey|private_key|credential|credentials|clientsecret|client_secret|authorization|passphrase|salt)([._\-]|$)`)

// dummyValues are obvious non-secrets that routinely appear as defaults
// in a config file -- reporting one as an extracted credential would be
// a false positive.
var dummyValues = map[string]bool{
	"changeme": true, "change-me": true, "changethis": true,
	"password": true, "secret": true, "yourpassword": true,
	"your-password": true, "your-password-here": true, "xxxxxx": true,
	"none": true, "null": true, "nil": true, "todo": true,
	"example": true, "test": true, "dummy": true, "placeholder": true,
	"redacted": true, "hidden": true, "masked": true, "n/a": true,
}

// isRealSecretValue is the single gate every "we extracted a secret"
// claim in this package passes through -- see the package doc comment's
// false-positive rules 3 and 4.
func isRealSecretValue(v string) bool {
	t := strings.TrimSpace(v)
	if t == "" || len(t) < 4 {
		return false
	}
	if maskedRe.MatchString(t) || unresolvedPlaceholderRe.MatchString(t) {
		return false
	}
	if dummyValues[strings.ToLower(t)] {
		return false
	}
	// A value that is itself obviously a redaction rendering
	// ("***hidden***", "<masked>") is not a leak either. Any run of
	// three or more asterisks is treated as redaction: a genuine
	// credential containing "***" is rare enough that rejecting it
	// (a false negative) is the right trade against reporting a
	// redaction placeholder as an extracted secret.
	if asteriskRunRe.MatchString(t) {
		return false
	}
	lower := strings.ToLower(t)
	if strings.HasPrefix(lower, "<") && strings.HasSuffix(lower, ">") {
		return false
	}
	return true
}

// asteriskRunRe matches three or more consecutive asterisks anywhere in
// a value -- see isRealSecretValue.
var asteriskRunRe = regexp.MustCompile(`\*{3,}`)

// redact renders an extracted secret for evidence without writing the
// whole live credential into the report: enough to prove it was real
// and to recognise it again, never the full usable value.
func redact(v string) string {
	t := strings.TrimSpace(v)
	if len(t) <= 6 {
		return strings.Repeat("*", len(t))
	}
	keep := 3
	return t[:keep] + strings.Repeat("*", len(t)-keep*2) + t[len(t)-keep:]
}

func get(ctx context.Context, client *http.Client, url string) (status int, body []byte, resp *http.Response, rawReq string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, nil, "", err
	}
	req.Header.Set("Accept", "*/*")
	rawReq = rawreq.Capture(req)
	r, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, rawReq, err
	}
	defer r.Body.Close()
	b, rerr := io.ReadAll(io.LimitReader(r.Body, maxJSONBytes))
	if rerr != nil {
		return r.StatusCode, nil, r, rawReq, rerr
	}
	return r.StatusCode, b, r, rawReq, nil
}

// ---- Surface discovery ----

// discovered is a confirmed actuator surface: the base URL it lives
// under, plus whatever the HAL index advertised (empty when the index
// itself is disabled, which is common and not an error).
type discovered struct {
	base      string   // e.g. "https://host/actuator" or "https://host"
	linkPaths []string // endpoint hrefs from the discovery index, when available
	indexBody string
	rawReq    string
}

// linkIndexRe is applied only after the body is confirmed to be JSON --
// it reads the endpoint names out of a HAL "_links" object.
type halIndex struct {
	Links map[string]struct {
		Href string `json:"href"`
	} `json:"_links"`
}

// confirmIndex reports whether body is genuinely a Spring Boot Actuator
// HAL discovery index: valid JSON, a "_links" object, and at least one
// entry carrying an "href". A plain JSON API response does not have
// this shape, which is what makes it safe to trust as confirmation of
// the surface itself.
func confirmIndex(body []byte) (halIndex, bool) {
	var idx halIndex
	if !json.Valid(body) {
		return idx, false
	}
	if err := json.Unmarshal(body, &idx); err != nil {
		return idx, false
	}
	if len(idx.Links) == 0 {
		return idx, false
	}
	hrefs := 0
	for _, l := range idx.Links {
		if l.Href != "" {
			hrefs++
		}
	}
	// "self" alone could conceivably appear on an unrelated HAL API, so
	// require the index to advertise more than just itself.
	return idx, hrefs >= 2
}

// discover finds and CONFIRMS the actuator surface under baseURL, or
// reports that there isn't one. Never guesses from a status code: a
// base only counts when its index body confirms (confirmIndex), or when
// a probe of one of two highly-distinctive endpoints under it confirms
// by that endpoint's own signature.
func discover(ctx context.Context, client *http.Client, baseURL string, onAttempt func(string)) *discovered {
	baseURL = strings.TrimSuffix(baseURL, "/")
	for _, b := range candidateBases {
		if ctx.Err() != nil {
			return nil
		}
		base := baseURL + b
		indexURL := base
		if b == "" {
			// The bare application root is not itself an index; for the
			// 1.x "endpoints at root" layout, confirmation comes from
			// the signature probes below instead.
			indexURL = ""
		}
		if indexURL != "" {
			if onAttempt != nil {
				onAttempt("looking for a Spring Boot Actuator surface at " + indexURL)
			}
			status, body, _, rawReq, err := get(ctx, client, indexURL)
			if err == nil && status == http.StatusOK {
				if idx, ok := confirmIndex(body); ok {
					var paths []string
					for name, l := range idx.Links {
						if name == "self" || l.Href == "" {
							continue
						}
						paths = append(paths, l.Href)
					}
					return &discovered{base: base, linkPaths: paths, indexBody: string(body), rawReq: rawReq}
				}
			}
		}
		// Index disabled (or this is the 1.x root layout): fall back to
		// two endpoints whose own bodies are distinctive enough to
		// confirm the surface on their own.
		for _, probe := range []struct {
			path string
			sig  func([]byte) bool
		}{
			{"/env", isEnvBody},
			{"/health", isHealthBody},
			{"/beans", isBeansBody},
		} {
			if ctx.Err() != nil {
				return nil
			}
			status, body, _, rawReq, err := get(ctx, client, base+probe.path)
			if err != nil || status != http.StatusOK {
				continue
			}
			if probe.sig(body) {
				return &discovered{base: base, rawReq: rawReq}
			}
		}
	}
	return nil
}

// ---- Per-endpoint signatures ----
//
// Each of these answers one question only: "is this body genuinely the
// Spring Boot Actuator endpoint it claims to be?" They are deliberately
// keyed on required STRUCTURAL fields of each endpoint's documented
// response, never on a status code or a loose keyword.

func jsonHas(body []byte, keys ...string) bool {
	if !json.Valid(body) {
		return false
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		return false
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}

func isEnvBody(b []byte) bool { return jsonHas(b, "propertySources") }

func isHealthBody(b []byte) bool {
	if !jsonHas(b, "status") {
		return false
	}
	var m struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return false
	}
	switch strings.ToUpper(m.Status) {
	case "UP", "DOWN", "OUT_OF_SERVICE", "UNKNOWN":
		return true
	}
	return false
}

func isConfigPropsBody(b []byte) bool {
	// 2.x nests under "contexts"; 1.x returns the prefix->properties map
	// directly, so accept either, but require the inner shape in the 1.x
	// case so an arbitrary JSON object can't pass.
	if jsonHas(b, "contexts") {
		return true
	}
	var m map[string]struct {
		Prefix     string          `json:"prefix"`
		Properties json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return false
	}
	for _, v := range m {
		if v.Prefix != "" && len(v.Properties) > 0 {
			return true
		}
	}
	return false
}

func isBeansBody(b []byte) bool {
	if jsonHas(b, "contexts") {
		return true
	}
	// 1.x: an array of context objects each carrying a "beans" array.
	var arr []struct {
		Beans json.RawMessage `json:"beans"`
	}
	if err := json.Unmarshal(b, &arr); err != nil || len(arr) == 0 {
		return false
	}
	return len(arr[0].Beans) > 0
}

func isMappingsBody(b []byte) bool { return jsonHas(b, "contexts") }

func isThreadDumpBody(b []byte) bool { return jsonHas(b, "threads") }

func isHTTPTraceBody(b []byte) bool { return jsonHas(b, "traces") }

func isHTTPExchangesBody(b []byte) bool { return jsonHas(b, "exchanges") }

func isSessionsBody(b []byte) bool { return jsonHas(b, "sessions") }

func isSBOMBody(b []byte) bool { return jsonHas(b, "ids") }

func isLoggersBody(b []byte) bool { return jsonHas(b, "levels", "loggers") }

func isGatewayRoutesBody(b []byte) bool {
	var arr []map[string]json.RawMessage
	if err := json.Unmarshal(b, &arr); err != nil || len(arr) == 0 {
		return false
	}
	_, hasRouteID := arr[0]["route_id"]
	_, hasURI := arr[0]["uri"]
	return hasRouteID || hasURI
}

func isJolokiaBody(b []byte) bool {
	var m struct {
		Value struct {
			Agent    string `json:"agent"`
			Protocol string `json:"protocol"`
		} `json:"value"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return false
	}
	return m.Value.Agent != "" || m.Value.Protocol != ""
}

// hprofMagic is the HPROF heap-dump format header every JVM heap dump
// starts with -- the single most unambiguous signature in this package,
// and the reason a heap-dump finding can never be a false positive.
var hprofMagics = []string{"JAVA PROFILE 1.0.1", "JAVA PROFILE 1.0.2", "JAVA PROFILE 1.0.3"}

func isHeapdumpPrefix(b []byte) bool {
	for _, m := range hprofMagics {
		if len(b) >= len(m) && string(b[:len(m)]) == m {
			return true
		}
	}
	return false
}

// logLineRe recognises a conventional log line (ISO-ish timestamp at the
// start). /logfile is plain text with no structural marker, so a body
// only counts as a real log when several lines match -- one coincidental
// timestamp is not enough.
var logLineRe = regexp.MustCompile(`(?m)^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}`)

func isLogFileBody(b []byte) bool {
	return len(logLineRe.FindAll(b, 4)) >= 3
}
