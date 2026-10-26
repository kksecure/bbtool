// Package dataexposure detects excessive data exposure: a perfectly
// ORDINARY, unmodified API response (no injection payload, no malformed
// input -- this package never sends anything a legitimate client
// wouldn't) that leaks a field with no business reaching any client at
// all -- a password hash, a salt, an API/private key, or (in a list of
// OTHER users' own records) someone else's session token. This is the
// generic version of Juice Shop's classic "Admin Section"/
// "Confidential Document"/user-profile-leaks-password-hash challenge
// class, not tied to Juice Shop's own shapes.
//
// THE FALSE-POSITIVE PROBLEM THIS PACKAGE IS BUILT AROUND: a login or
// "my own profile" response LEGITIMATELY contains the caller's OWN
// session token/JWT -- that is not a leak. The bug is specifically
// OTHER people's secrets showing up where they shouldn't. Two
// independent signals are required before anything is reported, and
// they are deliberately different per field class:
//
//  1. Password/hash/salt/secret/API-key/private-key-shaped field NAMES
//     (an exact, normalized match against a small, conservative list --
//     substring matching was deliberately rejected, since it would
//     flag "secretary" or "hashtag"-shaped names) are flagged
//     regardless of context, because these have NO legitimate
//     client-facing use case even for the record's own owner: a site
//     has no reason to ever send a user their own password hash back.
//  2. Session/auth-token-shaped field names are flagged ONLY when found
//     inside an array of 2+ sibling JSON objects (a GET /api/Users-
//     style list response) -- a structural signal that these are OTHER
//     users' own records, not the caller's own single profile/login
//     response, which is the one shape where a token field is normal
//     and expected.
//
// On top of the name match, a field's VALUE must actually be populated
// -- not null, not empty, not an obvious redaction placeholder (see
// isPlaceholderValue) -- before anything is reported. A key named
// "password" holding "null" or "***" is a sign the application already
// redacts it correctly, which is the opposite of a finding.
package dataexposure

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"bbtool/internal/modules/apischema"
	"bbtool/internal/rawreq"
)

const (
	SeverityHigh   = "high"
	SeverityMedium = "medium"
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

// maxResponseBytes bounds how much of a single response body this
// package buffers/parses -- matches every other module's own
// io.LimitReader cap on an untrusted response.
const maxResponseBytes = 4 * 1024 * 1024

// keyNormalizeRe strips everything but lowercase letters/digits from a
// JSON field name before matching it against damningKeys/tokenKeys --
// lets "password_hash", "passwordHash", and "PASSWORD-HASH" all match
// the one normalized entry "passwordhash" without listing every
// separator/casing variant by hand.
var keyNormalizeRe = regexp.MustCompile(`[^a-z0-9]`)

func normalizeKey(key string) string {
	return keyNormalizeRe.ReplaceAllString(strings.ToLower(key), "")
}

// damningKeys: never a legitimate value to return to ANY client,
// including the record's own owner. Exact-match only (see this
// package's own doc comment for why substring matching was rejected).
var damningKeys = map[string]bool{
	"password": true, "passwd": true, "pwd": true,
	"passwordhash": true, "passhash": true, "pwhash": true, "pwdhash": true,
	"salt": true, "passwordsalt": true,
	"secret": true, "secretkey": true, "clientsecret": true,
	"apikey": true, "privatekey": true,
}

// tokenKeys: legitimate when it's the caller's OWN record (a login/
// profile response), a leak only when found on a DIFFERENT record --
// see classifyField's inCollection gating.
var tokenKeys = map[string]bool{
	"token": true, "accesstoken": true, "refreshtoken": true,
	"authtoken": true, "sessiontoken": true, "jwt": true,
	"idtoken": true, "bearertoken": true,
}

// placeholderRe matches a value that's ALL redaction-shaped characters
// (asterisks, x's, dashes, dots, whitespace) -- e.g. "****", "xxxxxxxx",
// "--------" -- every character meaningless on its own, the common shape
// an application uses when it deliberately masks a field it still
// wants to acknowledge exists.
var placeholderRe = regexp.MustCompile(`^[*xX\-_.\s]+$`)

// isPlaceholderValue reports whether s is empty, an explicit
// null/none/n-a marker, an explicit "redacted"-wording marker, or
// entirely composed of redaction-shaped characters -- any of which
// means the application already correctly withheld the real value, the
// opposite of a finding.
func isPlaceholderValue(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return true
	}
	low := strings.ToLower(s)
	switch low {
	case "null", "undefined", "none", "n/a", "na", "nil":
		return true
	}
	if strings.Contains(low, "redact") || strings.Contains(low, "hidden") {
		return true
	}
	return placeholderRe.MatchString(s)
}

var (
	bcryptRe  = regexp.MustCompile(`^\$2[aby]\$\d{2}\$`)
	hexHashRe = regexp.MustCompile(`^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$|^[0-9a-fA-F]{128}$`)
)

// shapeNote is purely corroborating evidence text -- it is never
// REQUIRED to report a damning-key hit (a field literally named
// "passwordHash" is damning on the name alone), only appended when
// present to make the evidence more convincing to a human reviewer.
func shapeNote(s string) string {
	switch {
	case bcryptRe.MatchString(s):
		return " (bcrypt-hash-shaped)"
	case hexHashRe.MatchString(s):
		return fmt.Sprintf(" (hex-hash-shaped, length %d)", len(s))
	default:
		return ""
	}
}

// maskValue never puts the real sensitive value into a Finding's own
// text verbatim -- a report that itself gets stored/displayed should
// not become a second copy of the leaked secret.
func maskValue(s string) string {
	prefix := s
	if len(prefix) > 4 {
		prefix = prefix[:4]
	}
	return fmt.Sprintf("%s***redacted*** (len=%d)", prefix, len(s))
}

// hit is one sensitive field found while walking a JSON response body.
type hit struct {
	path   string
	key    string
	value  string
	bucket string // "damning" or "token"
}

// walkJSON recursively visits every field in node, tracking
// inCollection -- flips true once the walk has passed through an array
// of 2+ sibling OBJECT elements (a GET /api/Users-style list response),
// and stays true for everything nested under it. See classifyField's
// own doc comment and this package's doc comment for why that
// structural signal is what lets a token-shaped field be judged safely
// without ever seeing who the caller's own account actually is.
func walkJSON(node any, path string, inCollection bool, onHit func(hit)) {
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			childPath := path + "." + k
			if s, ok := val.(string); ok {
				classifyField(k, s, inCollection, childPath, onHit)
				continue
			}
			walkJSON(val, childPath, inCollection, onHit)
		}
	case []any:
		objCount := 0
		for _, el := range v {
			if _, ok := el.(map[string]any); ok {
				objCount++
			}
		}
		childInCollection := inCollection || objCount >= 2
		for i, el := range v {
			walkJSON(el, fmt.Sprintf("%s[%d]", path, i), childInCollection, onHit)
		}
	}
}

// classifyField decides whether a single string-valued JSON field
// (key, value) is worth reporting -- see this package's own doc comment
// for the full false-positive-avoidance reasoning behind every branch
// here.
func classifyField(key, value string, inCollection bool, path string, onHit func(hit)) {
	if isPlaceholderValue(value) {
		return
	}
	norm := normalizeKey(key)
	if strings.Contains(norm, "csrf") {
		// A CSRF token is meant to be readable by its own page's client-
		// side JS by design -- never a secret, regardless of field name
		// overlap with the token-family list below.
		return
	}
	if damningKeys[norm] {
		onHit(hit{path: path, key: key, value: value, bucket: "damning"})
		return
	}
	if !inCollection || !tokenKeys[norm] {
		return
	}
	if strings.Contains(norm, "page") || strings.Contains(norm, "cursor") || strings.Contains(norm, "continuation") || strings.Contains(norm, "next") {
		// A pagination cursor (nextPageToken, continuationToken, ...) is
		// not an auth credential even though its name contains "token".
		return
	}
	onHit(hit{path: path, key: key, value: value, bucket: "token"})
}

// sendRequest issues ep's own request exactly as documented/captured --
// baseline query/body values only, never an injection payload, since
// this package looks for over-sharing in an ORDINARY response.
func sendRequest(ctx context.Context, client *http.Client, fullURL, method string, baselineQuery, baselineBody map[string]string) (*http.Response, string, error) {
	u, err := url.Parse(fullURL)
	if err != nil {
		return nil, "", err
	}
	if len(baselineQuery) > 0 {
		q := u.Query()
		for k, v := range baselineQuery {
			q.Set(k, v)
		}
		u.RawQuery = q.Encode()
	}

	var bodyReader io.Reader
	if method != http.MethodGet && method != http.MethodHead && len(baselineBody) > 0 {
		payload := make(map[string]any, len(baselineBody))
		for k, v := range baselineBody {
			payload[k] = v
		}
		raw, merr := json.Marshal(payload)
		if merr != nil {
			return nil, "", merr
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return nil, "", err
	}
	if bodyReader != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rawReqText := rawreq.Capture(req)
	resp, err := client.Do(req)
	return resp, rawReqText, err
}

// TestAPIEndpoint requests ep's own documented endpoint exactly as
// described -- no injection payload at all, unlike every other
// TestAPIEndpoint in this project -- and walks the JSON response body
// for fields that have no business being sent to any client. Mirrors
// this project's other TestAPIEndpoint implementations (nosqli,
// protopollution, ssti) for how a documented endpoint is resolved and
// its baseline fields are filled in, so it drops into the same
// eps/apiBaseURL/formClient loop unchanged.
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

	if onAttempt != nil {
		onAttempt("checking for excessive data exposure at " + fullURL)
	}
	resp, rawReqText, err := sendRequest(ctx, client, fullURL, method, baselineQuery, baselineBody)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil
	}
	return ClassifyJSONBody(body, fullURL, method, rawReqText)
}

// ClassifyJSONBody applies this package's own excessive-data-exposure
// classification (see package doc comment for the two-signal false-
// positive-avoidance rule) to an already-fetched JSON response body,
// independent of how or why it was fetched. TestAPIEndpoint above is
// the REST entry point, driven by its own ordinary GET/POST request;
// graphqlscan's own GraphQL entry point (TestDataExposure, an ordinary
// zero-argument query result) reuses this exact same function rather
// than re-implementing the classification logic, so a leaking field is
// judged identically regardless of API style.
func ClassifyJSONBody(body []byte, fullURL, method, rawReqText string) []Finding {
	var root any
	if err := json.Unmarshal(body, &root); err != nil {
		// Not a JSON response at all -- nothing for this package to walk.
		return nil
	}

	var damningHits, tokenHits []hit
	walkJSON(root, "$", false, func(h hit) {
		if h.bucket == "damning" {
			damningHits = append(damningHits, h)
		} else {
			tokenHits = append(tokenHits, h)
		}
	})

	var out []Finding
	if len(damningHits) > 0 {
		out = append(out, buildFinding(damningHits, "damning", fullURL, method, rawReqText))
	}
	if len(tokenHits) > 0 {
		out = append(out, buildFinding(tokenHits, "token", fullURL, method, rawReqText))
	}
	return out
}

// LooksSensitiveFieldName reports whether name normalizes to a known
// damning or token-shaped field name (see damningKeys/tokenKeys above).
// Exported for graphqlscan's own GraphQL data-exposure wiring, which
// needs to pre-filter a type's field list down to names virtually
// certain to be plain scalars (nobody models a password/token/secret as
// a nested GraphQL object type) before risking an entire batched query
// being invalidated by one unrelated nested-object sibling field.
func LooksSensitiveFieldName(name string) bool {
	norm := normalizeKey(name)
	return damningKeys[norm] || tokenKeys[norm]
}

func buildFinding(hits []hit, bucket, fullURL, method, rawReqText string) Finding {
	evidence := make([]string, 0, len(hits))
	for _, h := range hits {
		evidence = append(evidence, fmt.Sprintf("%s (key %q) = %s%s", h.path, h.key, maskValue(h.value), shapeNote(h.value)))
	}
	evidenceText := strings.Join(evidence, "; ")

	if bucket == "damning" {
		return Finding{
			Title:    "Excessive data exposure: sensitive internal field returned in API response",
			Severity: SeverityHigh,
			Description: fmt.Sprintf(
				"Requesting %s (%s) returned a JSON response containing %d field(s) whose NAME is a password/hash/salt/secret/API-key/"+
					"private-key and whose VALUE is actually populated (not null, empty, or an obvious redaction placeholder). These are "+
					"never legitimate to send to any client, including the record's own owner -- a password hash or API secret has no "+
					"client-side use case. Field(s): %s",
				fullURL, method, len(hits), evidenceText),
			Evidence:   evidenceText,
			URL:        fullURL,
			Exploited:  true,
			RawRequest: rawReqText,
		}
	}
	return Finding{
		Title:    "Possible excessive data exposure: session/auth token present in another record's data",
		Severity: SeverityMedium,
		Description: fmt.Sprintf(
			"Requesting %s (%s) returned a JSON array of multiple sibling objects (consistent with a list of OTHER users' own records, not "+
				"the caller's own single profile/login response) where %d of them carry a populated token/JWT-shaped field. A session token "+
				"legitimately belongs only to its own owner at login/refresh time -- seeing one embedded in a DIFFERENT record returned from "+
				"a list endpoint suggests it is being leaked to every caller who can list that collection. Reported as a lower-confidence, "+
				"needs-manual-verification finding (not auto-confirmed) since some APIs legitimately embed a non-secret, short-lived, "+
				"scope-limited opaque token in list responses. Field(s): %s",
			fullURL, method, len(hits), evidenceText),
		Evidence:   evidenceText,
		URL:        fullURL,
		Exploited:  false,
		RawRequest: rawReqText,
	}
}
