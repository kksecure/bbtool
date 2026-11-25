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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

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
	findings := ClassifyJSONBody(body, fullURL, method, rawReqText)
	// If the ordinary response leaked a full AWS credential PAIR (an
	// AKIA/ASIA key ID + its 40-char secret), verify -- strictly read-only
	// -- whether that credential is actually LIVE. See
	// VerifyLeakedAWSCredentials' own doc comment for the hard
	// read-only/FP-safe constraints. No network call is made unless a
	// pair is actually present, so ordinary responses are unaffected.
	findings = append(findings, VerifyLeakedAWSCredentials(ctx, client, body, fullURL, method, rawReqText)...)
	return findings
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

// ---------------------------------------------------------------------------
// Leaked AWS credential live-validity verification
//
// cloudstorage.CheckAWSKeyLeakage reports a bare AWS access key ID at
// Exploited:false -- a 20-char key ID alone cannot authenticate, so it
// can never be validity-checked. dataexposure, by contrast, is the one
// module that can see a full credential PAIR in a single response: a
// key ID (AKIA/ASIA...) AND a 40-char secret access key sitting in the
// same JSON body. When both are present, the project's house rules
// PERMIT verifying a found credential's validity (never using it to read
// or extract data). The ONLY way to prove an AWS credential is live
// without touching any data is a single AWS STS GetCallerIdentity call:
// it returns who the credential belongs to (ARN/Account/UserId) and
// nothing else -- it reads no S3 object, lists no bucket, touches no
// account data of any kind, and cannot mutate anything.
//
// HARD CONSTRAINTS enforced here:
//   - GetCallerIdentity is the ONLY API ever invoked. No other STS/S3/
//     any-service call is made under any circumstance.
//   - The call goes ONLY to AWS's own public global STS endpoint (the
//     credential owner's own AWS -- the sole party a found credential can
//     legitimately be validity-checked against), never a target-owned or
//     third-party host.
//   - Exploited:true is set ONLY on a real HTTP 200 carrying a
//     well-formed GetCallerIdentityResponse with a populated ARN+Account.
//     A dead credential (403 InvalidClientTokenId / SignatureDoesNotMatch)
//     or any error yields NO confirmed finding -- the generic 40-char
//     secret shape is FP-prone on its own, so a coincidental "pair" that
//     does not verify live is simply never reported from here.
//   - The secret key is never logged, echoed, or placed in any finding.
//     Only the credential's own identity (ARN/Account/UserId) and a
//     masked key-ID prefix appear as evidence.
// ---------------------------------------------------------------------------

// stsEndpoint is the AWS Security Token Service endpoint the validity
// check posts GetCallerIdentity to. It is a package var ONLY so a unit
// test can point it at an httptest server; in production it is always
// AWS's own public global STS endpoint.
var stsEndpoint = "https://sts.amazonaws.com/"

// stsVerifyTimeout bounds the single GetCallerIdentity round-trip.
const stsVerifyTimeout = 8 * time.Second

// maxSTSVerifyAttempts caps how many key-ID x secret-candidate STS calls
// a single response will trigger -- bounded so a response dense with
// 40-char base64-ish strings can't fan out into unbounded network calls.
const maxSTSVerifyAttempts = 12

// leakedAWSKeyIDRe matches AWS access key IDs (AKIA long-term, ASIA
// temporary/STS) -- the same highly-distinctive 20-char shape
// cloudstorage keys on.
var leakedAWSKeyIDRe = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)

// awsSecretRunRe matches a maximal run of AWS-secret-alphabet characters;
// extractAWSSecretCandidates keeps only the runs that are EXACTLY 40 long
// (the AWS secret access key length), so a 20-char key ID or a longer
// base64 blob is never mistaken for a secret.
var awsSecretRunRe = regexp.MustCompile(`[A-Za-z0-9/+]+`)

// awsExamplePlaceholders are AWS's own canonical documentation placeholder
// credentials -- they match the real shapes exactly but authenticate to
// nothing, so they are skipped rather than wasting an STS call that would
// only ever 403.
var awsExamplePlaceholders = map[string]bool{
	"AKIAIOSFODNN7EXAMPLE":                     true,
	"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY": true,
	"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY": true,
}

// awsIdentity is the read-only identity GetCallerIdentity returns --
// never any data, only who the credential belongs to.
type awsIdentity struct {
	Arn     string
	Account string
	UserID  string
}

// getCallerIdentityResponse mirrors the STS GetCallerIdentity XML
// response shape (identity fields only).
type getCallerIdentityResponse struct {
	Result struct {
		Arn     string `xml:"Arn"`
		UserID  string `xml:"UserId"`
		Account string `xml:"Account"`
	} `xml:"GetCallerIdentityResult"`
}

// VerifyLeakedAWSCredentials scans body for a leaked AWS credential PAIR
// (an AKIA/ASIA access key ID + a 40-char secret access key) and, only
// when BOTH are present, performs a strictly read-only STS
// GetCallerIdentity call to confirm the credential is actually live. It
// returns a single Exploited:true finding iff a pair authenticates;
// otherwise nil (see the section comment above for the FP-safe/read-only
// guarantees). It makes NO network call at all when no key ID is present,
// so ordinary responses are unaffected.
func VerifyLeakedAWSCredentials(ctx context.Context, client *http.Client, body []byte, fullURL, method, rawReqText string) []Finding {
	content := string(body)
	keyIDs := dedupeStrings(leakedAWSKeyIDRe.FindAllString(content, -1), 5)
	if len(keyIDs) == 0 {
		return nil
	}
	secrets := extractAWSSecretCandidates(content, 10)
	if len(secrets) == 0 {
		return nil
	}

	attempts := 0
	for _, id := range keyIDs {
		if awsExamplePlaceholders[id] {
			continue
		}
		for _, secret := range secrets {
			if secret == id || awsExamplePlaceholders[secret] {
				continue
			}
			attempts++
			if attempts > maxSTSVerifyAttempts {
				return nil
			}
			identity, live := verifyAWSSTSIdentity(ctx, client, id, secret)
			if live {
				return []Finding{buildAWSCredentialFinding(id, identity, fullURL, method, rawReqText)}
			}
		}
	}
	return nil
}

func buildAWSCredentialFinding(accessKeyID string, id awsIdentity, fullURL, method, rawReqText string) Finding {
	evidence := fmt.Sprintf("access key ID %s (secret withheld) verified live via STS GetCallerIdentity -> ARN %s, Account %s, UserId %s",
		maskKeyID(accessKeyID), id.Arn, id.Account, id.UserID)
	return Finding{
		Title:    "Leaked AWS credential CONFIRMED LIVE (validity verified, no data accessed)",
		Severity: SeverityHigh,
		Description: fmt.Sprintf(
			"Requesting %s (%s) returned a response containing BOTH an AWS access key ID and a matching 40-character secret access key. A "+
				"single strictly read-only, non-mutating AWS STS GetCallerIdentity call -- the ONLY API invoked, reading no S3 object, listing "+
				"no bucket, and touching no account data of any kind -- confirmed the credential is LIVE and valid: it authenticates as ARN %s "+
				"in AWS account %s (UserId %s). This is a confirmed, usable leaked credential and must be revoked/rotated immediately. Only the "+
				"credential's own identity was read to prove validity; the secret key itself is not reproduced in this report.",
			fullURL, method, id.Arn, id.Account, id.UserID),
		Evidence:   evidence,
		URL:        fullURL,
		Exploited:  true,
		RawRequest: rawReqText,
	}
}

// maskKeyID shows only enough of an access key ID to correlate it with
// the raw finding without reproducing the full identifier.
func maskKeyID(k string) string {
	if len(k) <= 8 {
		return k
	}
	return k[:8] + "..." + k[len(k)-4:]
}

// extractAWSSecretCandidates returns distinct, exactly-40-char runs of
// AWS-secret-alphabet characters from content (up to limit).
func extractAWSSecretCandidates(content string, limit int) []string {
	seen := map[string]bool{}
	var out []string
	for _, run := range awsSecretRunRe.FindAllString(content, -1) {
		if len(run) != 40 || seen[run] {
			continue
		}
		seen[run] = true
		out = append(out, run)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func dedupeStrings(in []string, limit int) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// verifyAWSSTSIdentity performs ONE strictly read-only, non-mutating AWS
// STS GetCallerIdentity call, SigV4-signed with the supplied credential
// pair, and reports the caller identity iff the credential is live/valid
// (HTTP 200 with a well-formed GetCallerIdentityResponse carrying a
// populated ARN+Account). A dead credential (403 InvalidClientTokenId /
// SignatureDoesNotMatch) or any error yields live=false. The secret key
// is never logged or returned.
func verifyAWSSTSIdentity(ctx context.Context, client *http.Client, accessKeyID, secretKey string) (awsIdentity, bool) {
	if client == nil {
		client = http.DefaultClient
	}
	ctx, cancel := context.WithTimeout(ctx, stsVerifyTimeout)
	defer cancel()

	body := []byte("Action=GetCallerIdentity&Version=2011-06-15")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, stsEndpoint, bytes.NewReader(body))
	if err != nil {
		return awsIdentity{}, false
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	req.Header.Set("Accept", "application/xml")
	// us-east-1 is the global STS endpoint's signing region.
	signAWSV4(req, body, accessKeyID, secretKey, "us-east-1", "sts", time.Now().UTC())

	resp, err := client.Do(req)
	if err != nil {
		return awsIdentity{}, false
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		// Dead credential (403 InvalidClientTokenId/SignatureDoesNotMatch)
		// or any other non-200 -- not confirmed live.
		return awsIdentity{}, false
	}
	var parsed getCallerIdentityResponse
	if err := xml.Unmarshal(respBody, &parsed); err != nil {
		return awsIdentity{}, false
	}
	id := awsIdentity{Arn: parsed.Result.Arn, Account: parsed.Result.Account, UserID: parsed.Result.UserID}
	if id.Arn == "" || id.Account == "" {
		// 200 but not a real identity response -- do NOT confirm.
		return awsIdentity{}, false
	}
	return id, true
}

// signAWSV4 applies AWS Signature Version 4 to req for the given
// credential pair, region, and service, using stdlib crypto only. It is
// a minimal signer sufficient for the single sts.amazonaws.com
// GetCallerIdentity POST (empty query string, a small form body).
func signAWSV4(req *http.Request, body []byte, accessKeyID, secretKey, region, service string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	req.Header.Set("X-Amz-Date", amzDate)

	host := req.URL.Host
	contentType := strings.TrimSpace(req.Header.Get("Content-Type"))
	payloadHash := hashSHA256Hex(body)

	// Canonical headers, lexically sorted. content-type is signed only when
	// actually present on the request (a real SigV4 signer signs the
	// headers it sends); host and x-amz-date are always signed.
	var canonicalHeaders, signedHeaders string
	if contentType != "" {
		canonicalHeaders = "content-type:" + contentType + "\n" +
			"host:" + host + "\n" +
			"x-amz-date:" + amzDate + "\n"
		signedHeaders = "content-type;host;x-amz-date"
	} else {
		canonicalHeaders = "host:" + host + "\n" +
			"x-amz-date:" + amzDate + "\n"
		signedHeaders = "host;x-amz-date"
	}

	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalQuery := req.URL.RawQuery

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	const algorithm = "AWS4-HMAC-SHA256"
	credentialScope := dateStamp + "/" + region + "/" + service + "/aws4_request"
	stringToSign := strings.Join([]string{
		algorithm,
		amzDate,
		credentialScope,
		hashSHA256Hex([]byte(canonicalRequest)),
	}, "\n")

	signingKey := deriveAWSSigningKey(secretKey, dateStamp, region, service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	req.Header.Set("Authorization", algorithm+" Credential="+accessKeyID+"/"+credentialScope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func hashSHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// deriveAWSSigningKey derives the SigV4 signing key via the documented
// nested-HMAC chain (AWS4<secret> -> date -> region -> service ->
// aws4_request).
func deriveAWSSigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}
