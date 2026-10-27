package actuator

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// secretHit is one genuinely-extracted secret: a value that passed
// isRealSecretValue (and, where the shape allows it, a structural
// validity check of its own -- a decodable Basic credential pair, a
// parseable JWT header). kind/name describe what it is and where it
// came from; value is kept unredacted internally and redacted at the
// point it's written into a finding.
type secretHit struct {
	kind  string
	name  string
	value string
}

// ---- /env and /configprops ----

type envResponse struct {
	PropertySources []struct {
		Name       string `json:"name"`
		Properties map[string]struct {
			Value json.RawMessage `json:"value"`
		} `json:"properties"`
	} `json:"propertySources"`
}

// rawToString renders a property value that Spring may have serialised
// as a string, number, or bool. Anything structural (object/array) is
// ignored -- a nested object is config plumbing, not a credential.
func rawToString(r json.RawMessage) (string, bool) {
	if len(r) == 0 {
		return "", false
	}
	var s string
	if err := json.Unmarshal(r, &s); err == nil {
		return s, true
	}
	var f float64
	if err := json.Unmarshal(r, &f); err == nil {
		return fmt.Sprintf("%v", f), true
	}
	var b bool
	if err := json.Unmarshal(r, &b); err == nil {
		return fmt.Sprintf("%v", b), true
	}
	return "", false
}

// extractEnvSecrets finds properties whose NAME is credential-shaped
// and whose VALUE came back in clear text. Spring masks these by
// default (rendering them as "******"), so an unmasked one means the
// masking is off or the key name fell outside Spring's own
// sanitise list -- a real, directly-usable secret disclosure.
func extractEnvSecrets(body []byte) []secretHit {
	var env envResponse
	if err := json.Unmarshal(body, &env); err != nil {
		return nil
	}
	var out []secretHit
	seen := map[string]bool{}
	for _, ps := range env.PropertySources {
		for name, prop := range ps.Properties {
			if !sensitiveNameRe.MatchString(name) {
				continue
			}
			v, ok := rawToString(prop.Value)
			if !ok || !isRealSecretValue(v) {
				continue
			}
			key := name + "=" + v
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, secretHit{
				kind:  "unmasked configuration property",
				name:  name + " (property source: " + ps.Name + ")",
				value: v,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

type configPropsResponse struct {
	Contexts map[string]struct {
		Beans map[string]struct {
			Prefix     string         `json:"prefix"`
			Properties map[string]any `json:"properties"`
		} `json:"beans"`
	} `json:"contexts"`
}

// extractConfigPropSecrets is extractEnvSecrets' counterpart for
// /configprops, which renders bound @ConfigurationProperties beans --
// the same secrets, reached through a different endpoint that is
// commonly left exposed when /env is locked down.
func extractConfigPropSecrets(body []byte) []secretHit {
	var cp configPropsResponse
	if err := json.Unmarshal(body, &cp); err != nil {
		return nil
	}
	var out []secretHit
	seen := map[string]bool{}
	for _, ctx := range cp.Contexts {
		for beanName, bean := range ctx.Beans {
			for propName, propVal := range bean.Properties {
				full := propName
				if bean.Prefix != "" {
					full = bean.Prefix + "." + propName
				}
				if !sensitiveNameRe.MatchString(full) {
					continue
				}
				s, ok := propVal.(string)
				if !ok || !isRealSecretValue(s) {
					continue
				}
				key := full + "=" + s
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, secretHit{
					kind:  "unmasked configuration property",
					name:  full + " (bean: " + beanName + ")",
					value: s,
				})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// ---- /httptrace and /httpexchanges ----

type traceResponse struct {
	Traces []struct {
		Timestamp string `json:"timestamp"`
		Request   struct {
			Method  string              `json:"method"`
			URI     string              `json:"uri"`
			Headers map[string][]string `json:"headers"`
		} `json:"request"`
		Response struct {
			Status  int                 `json:"status"`
			Headers map[string][]string `json:"headers"`
		} `json:"response"`
	} `json:"traces"`
}

type exchangesResponse struct {
	Exchanges []struct {
		Timestamp string `json:"timestamp"`
		Request   struct {
			Method  string              `json:"method"`
			URI     string              `json:"uri"`
			Headers map[string][]string `json:"headers"`
		} `json:"request"`
		Response struct {
			Status  int                 `json:"status"`
			Headers map[string][]string `json:"headers"`
		} `json:"response"`
	} `json:"exchanges"`
}

// credentialHeaders are the request/response headers whose captured
// VALUES are directly usable against the application by whoever reads
// them -- the whole reason a recorded-trace endpoint is dangerous.
var credentialHeaders = map[string]string{
	"authorization":       "captured Authorization header",
	"proxy-authorization": "captured Proxy-Authorization header",
	"cookie":              "captured request Cookie (session)",
	"set-cookie":          "captured Set-Cookie (session issued to a real user)",
	"x-api-key":           "captured API key header",
	"x-auth-token":        "captured auth token header",
	"x-csrf-token":        "captured CSRF token header",
}

func harvestHeaderSecrets(headers map[string][]string, where string, seen map[string]bool, out *[]secretHit) {
	for name, values := range headers {
		kind, interesting := credentialHeaders[strings.ToLower(strings.TrimSpace(name))]
		if !interesting {
			continue
		}
		for _, v := range values {
			if !isRealSecretValue(v) {
				continue
			}
			key := name + "=" + v
			if seen[key] {
				continue
			}
			seen[key] = true
			*out = append(*out, secretHit{kind: kind, name: name + " (" + where + ")", value: v})
		}
	}
}

// extractTraceSecrets pulls real credentials out of the recorded HTTP
// exchanges. These belong to whoever actually used the application --
// so a hit here is not just "a secret is reachable", it is other
// people's live session material being handed out unauthenticated.
func extractTraceSecrets(body []byte) []secretHit {
	var out []secretHit
	seen := map[string]bool{}

	var tr traceResponse
	if err := json.Unmarshal(body, &tr); err == nil {
		for _, t := range tr.Traces {
			where := strings.TrimSpace(t.Request.Method + " " + t.Request.URI)
			harvestHeaderSecrets(t.Request.Headers, "request to "+where, seen, &out)
			harvestHeaderSecrets(t.Response.Headers, "response from "+where, seen, &out)
		}
	}

	var ex exchangesResponse
	if err := json.Unmarshal(body, &ex); err == nil {
		for _, t := range ex.Exchanges {
			where := strings.TrimSpace(t.Request.Method + " " + t.Request.URI)
			harvestHeaderSecrets(t.Request.Headers, "request to "+where, seen, &out)
			harvestHeaderSecrets(t.Response.Headers, "response from "+where, seen, &out)
		}
	}
	return out
}

// ---- /sessions ----

type sessionsResponse struct {
	Sessions []struct {
		ID             string `json:"id"`
		CreationTime   string `json:"creationTime"`
		LastAccessTime string `json:"lastAccessedTime"`
	} `json:"sessions"`
}

// extractSessionIDs returns live session identifiers. A session ID is
// directly usable as a cookie value, so these are treated as extracted
// secrets in their own right -- but only when they're substantial
// enough to really be identifiers (a short placeholder is not).
func extractSessionIDs(body []byte) []secretHit {
	var sr sessionsResponse
	if err := json.Unmarshal(body, &sr); err != nil {
		return nil
	}
	var out []secretHit
	for _, s := range sr.Sessions {
		if len(strings.TrimSpace(s.ID)) < 16 || !isRealSecretValue(s.ID) {
			continue
		}
		out = append(out, secretHit{
			kind:  "live session identifier",
			name:  "session created " + s.CreationTime,
			value: s.ID,
		})
	}
	return out
}

// ---- Heap dump ----
//
// Every pattern below is deliberately SELF-CONTAINED: it matches a
// credential that exists as one contiguous string inside the dump (a
// full JDBC URL, a full header line, a properties-file line), never a
// "key here, value somewhere else in the heap" guess. In a real heap
// dump a property NAME and its VALUE are usually separate String
// objects with nothing linking them positionally, so a proximity-based
// match would be a coin flip -- exactly the kind of false positive this
// package refuses to produce. Where a match carries its own internal
// structure (a Basic credential pair, a JWT), that structure is
// verified before the hit is accepted.

// Every value-capturing class below excludes \x00-\x20 (all control
// characters AND space) rather than just \s. A heap dump is binary:
// its strings are separated by NUL and other control bytes, which \s
// does not cover -- found by this package's own test, where a captured
// JDBC password ran straight through a NUL separator and swallowed the
// start of the next string in the dump.
var (
	jdbcInlinePwRe  = regexp.MustCompile(`jdbc:[a-zA-Z0-9]+:[^\x00-\x20"'<>]{0,300}?[?&;](?i:password|pwd)=([^\x00-\x20"'&;<>]{4,200})`)
	jdbcAuthorityRe = regexp.MustCompile(`jdbc:[a-zA-Z0-9]+://([A-Za-z0-9._%+\-]{1,64}):([^@\x00-\x20"'<>/]{4,128})@`)
	basicAuthRe     = regexp.MustCompile(`(?i)authorization:\s*basic\s+([A-Za-z0-9+/]{16,500}={0,2})`)
	// Go's regexp caps a repeat count at 1000, so the JWT payload
	// segment is bounded at 900 rather than an arbitrary larger number
	// -- long enough for any realistic token.
	bearerAuthRe = regexp.MustCompile(`(?i)authorization:\s*bearer\s+([A-Za-z0-9_\-]{8,500}\.[A-Za-z0-9_\-]{8,900}\.[A-Za-z0-9_\-]{8,500})`)
	// Deliberately NOT line-anchored: in a heap dump a "key=value"
	// config string is one object among binary records with no line
	// structure around it at all, so requiring a line start would miss
	// every one of them (again, found by this package's own test). The
	// key pattern itself is what keeps this specific -- it must contain
	// a credential word -- and the captured value still has to pass
	// isRealSecretValue before anything is reported.
	propsLineRe = regexp.MustCompile(`(?i)([a-zA-Z0-9._\-]*(?:password|passwd|secret|apikey|api[._\-]?key|access[._\-]?key|private[._\-]?key|client[._\-]?secret|token)[a-zA-Z0-9._\-]*)[ \t]*[=:][ \t]*([^\x00-\x20"'<>,}]{4,200})`)
)

// looksLikeBasicCredentialPair decodes a candidate Basic-auth payload
// and requires it to really be "user:password" in printable text --
// which rules out any random base64-looking run of characters.
func looksLikeBasicCredentialPair(b64 string) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", false
	}
	s := string(raw)
	idx := strings.IndexByte(s, ':')
	if idx <= 0 || idx == len(s)-1 {
		return "", false
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return "", false
		}
	}
	return s, true
}

// looksLikeJWT requires the first segment to decode to JSON carrying an
// "alg" field -- the same check this project's secretscan already holds
// a JWT candidate to, so a dotted random string is never reported.
func looksLikeJWT(candidate string) bool {
	parts := strings.SplitN(candidate, ".", 3)
	if len(parts) != 3 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var header map[string]any
	if err := json.Unmarshal(decoded, &header); err != nil {
		return false
	}
	_, ok := header["alg"]
	return ok
}

func scanHeapChunk(chunk string, seen map[string]bool, out *[]secretHit) {
	for _, m := range jdbcInlinePwRe.FindAllStringSubmatch(chunk, -1) {
		if len(m) < 2 || !isRealSecretValue(m[1]) || seen[m[0]] {
			continue
		}
		seen[m[0]] = true
		*out = append(*out, secretHit{kind: "database password (JDBC connection string)", name: "jdbc connection string in heap", value: m[1]})
	}
	for _, m := range jdbcAuthorityRe.FindAllStringSubmatch(chunk, -1) {
		if len(m) < 3 || !isRealSecretValue(m[2]) || seen[m[0]] {
			continue
		}
		seen[m[0]] = true
		*out = append(*out, secretHit{kind: "database credentials (JDBC connection string)", name: "jdbc user " + m[1], value: m[2]})
	}
	for _, m := range basicAuthRe.FindAllStringSubmatch(chunk, -1) {
		if len(m) < 2 || seen[m[0]] {
			continue
		}
		pair, ok := looksLikeBasicCredentialPair(m[1])
		if !ok || !isRealSecretValue(pair) {
			continue
		}
		seen[m[0]] = true
		*out = append(*out, secretHit{kind: "HTTP Basic credentials", name: "Authorization: Basic header in heap", value: pair})
	}
	for _, m := range bearerAuthRe.FindAllStringSubmatch(chunk, -1) {
		if len(m) < 2 || seen[m[0]] || !looksLikeJWT(m[1]) {
			continue
		}
		seen[m[0]] = true
		*out = append(*out, secretHit{kind: "bearer token (JWT)", name: "Authorization: Bearer header in heap", value: m[1]})
	}
	for _, m := range propsLineRe.FindAllStringSubmatch(chunk, -1) {
		if len(m) < 3 || !isRealSecretValue(m[2]) || seen[m[0]] {
			continue
		}
		seen[m[0]] = true
		*out = append(*out, secretHit{kind: "credential property", name: m[1] + " (properties/config text in heap)", value: m[2]})
	}
}

// scanHeapdumpStream reads at most maxHeapdumpBytes from r, scanning it
// chunk by chunk so a multi-hundred-megabyte dump is never held in
// memory. Each chunk carries the previous chunk's tail (heapdumpOverlap
// bytes) so a credential straddling a boundary is still matched, with
// the seen set keeping that overlap from double-reporting it.
func scanHeapdumpStream(r io.Reader) (hits []secretHit, bytesRead int64, truncated bool) {
	seen := map[string]bool{}
	buf := make([]byte, heapdumpChunkSize)
	var carry string
	for bytesRead < maxHeapdumpBytes {
		n, err := r.Read(buf)
		if n > 0 {
			bytesRead += int64(n)
			chunk := carry + string(buf[:n])
			scanHeapChunk(chunk, seen, &hits)
			if len(chunk) > heapdumpOverlap {
				carry = chunk[len(chunk)-heapdumpOverlap:]
			} else {
				carry = chunk
			}
		}
		if err != nil {
			return hits, bytesRead, false
		}
	}
	return hits, bytesRead, true
}
