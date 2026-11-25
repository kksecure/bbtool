// Package ssrf tests for Server-Side Request Forgery: a query
// parameter or form field whose value the server uses to make its own
// outbound HTTP(S) request, which an attacker can redirect toward
// internal-only resources (localhost, private IP ranges, cloud
// instance metadata services) or the local filesystem.
//
// Every technique here demands REAL, content-based proof before
// reporting Exploited=true -- a cloud metadata response containing
// that provider's own unmistakable field names, a file:// read
// containing /etc/passwd's real content, or a payload that succeeds
// where the plain, obviously-blocked form of the same target was
// rejected. Nothing here is inferred from a bare 200 status alone.
//
// Deliberately not attempted: SSRF via the TLS SNI value (needs a raw
// TLS handshake against a specific internal hostname with no
// generically-safe way to pick one) and SSRF surfaced through an
// app-specific rendering feature (PDF generation, wget-based file
// import) -- both are real, well-documented techniques, but neither has
// a generic, safe-by-default way to detect without assuming the
// specific feature exists on this target. Actual protocol smuggling
// through gopher:///dict:// (turning SSRF into Redis/Memcached/SMTP
// command injection) is flagged as evidence to verify manually (see
// protocol.go) rather than blindly exploited -- crafting a working
// gopher payload needs to know the specific internal service listening
// on the target port, which this project has no way to safely guess.
// Also deliberately not attempted: SSRF via DNS rebinding (a domain
// name this project doesn't control resolves to a public IP on first
// lookup -- passing any allowlist/IP-validation check done at that
// time -- then is re-pointed at an internal address for the actual
// fetch, which happens on a SEPARATE DNS lookup the target's own HTTP
// client performs later). Detecting this generically would need bbtool
// to own real, attacker-controlled DNS infrastructure (a nameserver
// that serves a different answer to the first vs. second query for the
// same name) -- architecturally a different kind of capability than
// every other technique here, which only ever needs an ordinary HTTP
// request/response, not a live DNS server. A real, documented gap, not
// a silently missed one.
package ssrf

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"bbtool/internal/htmlform"
	"bbtool/internal/httpproxy"
	"bbtool/internal/modules/apischema"
	"bbtool/internal/oob"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const (
	SeverityInfo     = "info"
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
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
	// LeakedContent is set only when a confirmed AWS/GCP/Azure metadata
	// leak (see metadata.go) went one step further and successfully
	// fetched a real credential/token for the instance's own cloud
	// identity (an AWS IAM role's temporary credentials, a GCP service
	// account's OAuth token, an Azure managed identity's OAuth token) --
	// the caller (scan.go) runs this through the exact same secretscan/
	// correlate pipeline every other leaked-secret source already does,
	// turning "metadata leaked" into "here is a live, independently-
	// confirmed cloud credential." Empty for every other finding this
	// package produces.
	LeakedContent string
}

const (
	maxExistingParams = 6
	maxGuessedParams  = 8
)

// candidateParamNames is HackTricks/PayloadsAllTheThings' well-known
// "Top 25 SSRF parameters" list (from the checklist that prompted this
// package), plus a handful of equally common real-world variants
// (image/avatar/webhook/proxy/fetch/source/target/endpoint) seen in
// actual disclosed SSRF reports (image-export, webhook-test, and
// video/thumbnail-fetch features). Tried even when NOT already present
// on a page/form, the same reasoning `lfirce`'s commonLFIParamNames
// uses: a real SSRF-prone parameter is frequently undocumented (an
// internal image-proxy/webhook param never linked in any visible UI).
var candidateParamNames = []string{
	"dest", "redirect", "uri", "path", "continue", "url", "window", "next", "data",
	"reference", "site", "html", "val", "validate", "domain", "callback", "return",
	"page", "feed", "host", "port", "to", "out", "view", "dir",
	"image", "img", "avatar", "photo", "thumbnail", "webhook", "callback_url",
	"proxy", "fetch", "source", "src", "target", "endpoint", "file", "resource",
}

func newClient(ctx context.Context) *http.Client {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(ctx, transport)
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: ratelimit.WrapTransport(ctx, transport),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

type fetchResult struct {
	status  int
	body    string
	rawReq  string
	headers http.Header
}

func fetchWithHeaders(ctx context.Context, client *http.Client, method, targetURL string, extraHeaders map[string]string) (fetchResult, error) {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, nil)
	if err != nil {
		return fetchResult{}, err
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	rawReq := rawreq.CaptureWithCookies(req, client.Jar)
	resp, err := client.Do(req)
	if err != nil {
		return fetchResult{}, err
	}
	defer resp.Body.Close()
	return readFetchBody(resp, rawReq)
}

// readFetchBody reads (and bounds) resp's body into a fetchResult --
// shared by every fetch path in this package so the 256KB cap and
// rawReq association stay in exactly one place. Does NOT close
// resp.Body; the caller owns that.
func readFetchBody(resp *http.Response, rawReq string) (fetchResult, error) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return fetchResult{}, err
	}
	return fetchResult{status: resp.StatusCode, body: string(body), rawReq: rawReq, headers: resp.Header}, nil
}

// candidateQueryParams returns pageURL's own query parameters (bounded
// to maxExistingParams) plus every not-already-present name from
// candidateParamNames (bounded to maxGuessedParams) -- the same
// existing-plus-guessed strategy lfirce.Test uses.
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

// randomDecoyParamName returns a fresh, never-otherwise-used query
// parameter name -- used only to cross-check whether a scheme-based
// status shift is tied to THIS page at all (independent of which
// parameter carries it), not to any real parameter's own semantics.
func randomDecoyParamName() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return "bbtoolctrl" + hex.EncodeToString(b)
}

// withParam returns pageURL with query parameter name set to value,
// every other existing parameter left untouched.
func withParam(u *url.URL, name, value string) string {
	vals := url.Values{}
	for k, v := range u.Query() {
		vals[k] = v
	}
	vals.Set(name, value)
	out := *u
	out.RawQuery = vals.Encode()
	return out.String()
}

// candidateFormFields returns every input on form whose name matches
// candidateParamNames, or whose CURRENT value already looks like a URL
// (http:// or https://) -- the highest-confidence signal that a field
// is meant to carry a server-fetched URL, regardless of its name.
func candidateFormFields(form htmlform.Form) []string {
	seen := map[string]bool{}
	var out []string
	lowerCandidates := map[string]bool{}
	for _, n := range candidateParamNames {
		lowerCandidates[n] = true
	}
	for _, in := range form.Inputs {
		name := strings.ToLower(in.Name)
		looksLikeURL := strings.HasPrefix(in.Value, "http://") || strings.HasPrefix(in.Value, "https://")
		if (lowerCandidates[name] || looksLikeURL) && !seen[in.Name] {
			seen[in.Name] = true
			out = append(out, in.Name)
		}
	}
	return out
}

// Test runs every SSRF technique in this package against pageURL's own
// query parameters plus a bounded set of common-but-possibly-hidden
// parameter names. If form is non-nil, its candidate fields (matching
// candidateParamNames by name, or already holding a URL-shaped value)
// are also tested via a real POST submission through client (which
// should carry whatever session, if any, discovered this form).
// confirmer, when non-nil, additionally attempts a real OOB-callback
// check for a genuinely blind SSRF on any parameter none of the
// content-based techniques already confirmed -- see blindoob.go's own
// doc comment. A nil confirmer (no OOB provider configured) is the
// unconditional, zero-behavior-change case: only today's content-based
// techniques run.
func Test(ctx context.Context, client *http.Client, pageURL string, form *htmlform.Form, confirmer oob.Confirmer, onAttempt func(string)) []Finding {
	if client == nil {
		client = newClient(ctx)
	}
	var out []Finding

	if u, err := url.Parse(pageURL); err == nil && u.Scheme != "" {
		for _, name := range candidateQueryParams(u) {
			if ctx.Err() != nil {
				break
			}
			out = append(out, testQueryParam(ctx, client, u, name, confirmer, onAttempt)...)
		}
	}

	if form != nil {
		for _, name := range candidateFormFields(*form) {
			if ctx.Err() != nil {
				break
			}
			out = append(out, testFormField(ctx, client, pageURL, *form, name, confirmer, onAttempt)...)
		}
	}

	return out
}

// TestAPIEndpoint tests ep's own documented query params AND JSON body
// fields for SSRF -- found live (2026-09-28): Test only ever reaches a
// GET-method page's own query string or an HTML <form>'s fields,
// neither of which exists for a PUT/PATCH/JSON-POST-only endpoint. A
// JSON body field like "webhookUrl"/"avatarUrl"/"callbackUrl" -- likely
// the single most common real-world SSRF delivery shape today -- has no
// <form> equivalent at all, so it was structurally invisible. Mirrors
// blindsqli.TestAPIEndpoint/reflectedxss.TestAPIEndpoint's identical
// 2026-09-25 fix, reusing this package's own confirmable techniques
// (testMetadataParam/testFileReadParam/testBlacklistBypassParam/
// testBlindOOB) exactly as testFormField's chain already does -- a
// generic fetcher shape both this and testFormField already agree on,
// so no new confirmation logic is needed, only a new delivery mechanism.
func TestAPIEndpoint(ctx context.Context, client *http.Client, baseURL string, ep apischema.Endpoint, confirmer oob.Confirmer, onAttempt func(string)) []Finding {
	if client == nil {
		client = newClient(ctx)
	}
	fullURL, err := apischema.ResolveURL(baseURL, ep)
	if err != nil {
		return nil
	}
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method == "" || method == http.MethodGet {
		// A GET-method documented endpoint's query params are already
		// reached by Test via apischema.FuzzableURLs feeding this same
		// URL back into the normal crawl-and-test loop as an ordinary
		// page -- testing it again here would just be redundant work
		// against the identical request shape.
		return nil
	}

	// BaselineParams resolves ep's real captured example values (when
	// this Endpoint came from authcrawl's own passively-captured
	// browser traffic -- see apischema.FromRequest) in preference to
	// the hardcoded "1"/"test" placeholder below, and excludes a
	// credential-shaped field (the logged-in account's own email/
	// password) from ever being chosen as the injection TARGET.
	queryNames, bodyNames, baselineQuery, baselineBody := apischema.BaselineParams(ep)
	if len(queryNames) > maxExistingParams {
		queryNames = queryNames[:maxExistingParams]
	}
	if len(bodyNames) > maxExistingParams {
		bodyNames = bodyNames[:maxExistingParams]
	}
	if len(queryNames) == 0 && len(bodyNames) == 0 {
		return nil
	}

	newFetcher := func(kind, name string) func(string) (fetchResult, string, error) {
		return func(targetValue string) (fetchResult, string, error) {
			u, err := url.Parse(fullURL)
			if err != nil {
				return fetchResult{}, fullURL, err
			}
			if len(baselineQuery) > 0 {
				vals := url.Values{}
				for k, v := range baselineQuery {
					vals.Set(k, v)
				}
				if kind == "query" {
					vals.Set(name, targetValue)
				}
				u.RawQuery = vals.Encode()
			}
			var bodyReader io.Reader
			if len(baselineBody) > 0 {
				fields := make(map[string]string, len(baselineBody))
				for k, v := range baselineBody {
					fields[k] = v
				}
				if kind == "body" {
					fields[name] = targetValue
				}
				raw, jerr := json.Marshal(fields)
				if jerr != nil {
					return fetchResult{}, u.String(), jerr
				}
				bodyReader = bytes.NewReader(raw)
			}
			if onAttempt != nil {
				onAttempt("trying SSRF payload in JSON " + kind + " " + name + " (method " + method + ") at " + u.String())
			}
			req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
			if err != nil {
				return fetchResult{}, u.String(), err
			}
			if bodyReader != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			rawReq := rawreq.CaptureWithCookies(req, client.Jar)
			resp, err := client.Do(req)
			if err != nil {
				return fetchResult{}, u.String(), err
			}
			defer resp.Body.Close()
			res, err := readFetchBody(resp, rawReq)
			return res, u.String(), err
		}
	}

	testChain := func(name string, get func(string) (fetchResult, string, error)) *Finding {
		if f := testMetadataParam(ctx, name, get); f != nil {
			return f
		}
		if f := testFileReadParam(ctx, name, get); f != nil {
			return f
		}
		if testBlacklistBypassParam(ctx, name, get) != nil {
			// A blacklist-bypass hit is a PRECONDITION only -- the app's
			// filter not rejecting the encoded form the same way it rejected
			// the plain form proves the filter is string-shaped, NOT that the
			// request actually reached an internal service (it could fail
			// differently for an unrelated reason). Same precondition-only FP
			// class as the protocol-scheme signal: report the confirmed
			// blind-SSRF ONLY if a real OOB callback confirms, and DROP the
			// unproven signal otherwise (testBlindOOB returns the Critical/
			// Exploited:true finding or nil -- oobConfirmOrDrop's semantics in
			// *Finding form).
			return testBlindOOB(ctx, confirmer, name, get, onAttempt)
		}
		return testBlindOOB(ctx, confirmer, name, get, onAttempt)
	}

	var out []Finding
	for _, name := range queryNames {
		if ctx.Err() != nil {
			break
		}
		if f := testChain("query parameter "+name, newFetcher("query", name)); f != nil {
			out = append(out, *f)
		}
	}
	for _, name := range bodyNames {
		if ctx.Err() != nil {
			break
		}
		if f := testChain("JSON field "+name, newFetcher("body", name)); f != nil {
			out = append(out, *f)
		}
	}
	return out
}

// testQueryParam runs the confirmable-by-content techniques (cloud
// metadata, file read, IP-blacklist bypass) against one query
// parameter, in order of how quickly each can prove itself, stopping
// at the first CONFIRMED finding for this parameter (further payloads
// against an already-proven-vulnerable parameter add nothing) and only
// then trying the internal port scan, which needs a param already
// known to actually reach attacker-influenced targets. Only when NONE
// of those confirm anything is the blind-OOB technique tried (see
// testBlindOOB) -- a parameter already proven vulnerable via real
// content needs no further proof.
func testQueryParam(ctx context.Context, client *http.Client, u *url.URL, name string, confirmer oob.Confirmer, onAttempt func(string)) []Finding {
	get := func(targetValue string) (fetchResult, string, error) {
		testURL := withParam(u, name, targetValue)
		if onAttempt != nil {
			onAttempt("trying SSRF payload in parameter " + name + " at " + testURL)
		}
		res, err := fetchWithHeaders(ctx, client, http.MethodGet, testURL, nil)
		return res, testURL, err
	}
	// decoyGet is the exact same page, with the exact same payload
	// values, but carried by a DIFFERENT, never-otherwise-used
	// parameter name -- lets testProtocolSchemeParam tell "this host/
	// edge layer blocks this scheme no matter what carries it" (a WAF,
	// not a real finding) apart from "this specific parameter's own
	// fetcher treats the scheme differently" (see protocol.go's
	// looksLikeHostWideBlock for the live false positive this fixes).
	decoyParam := randomDecoyParamName()
	decoyGet := func(targetValue string) (fetchResult, string, error) {
		testURL := withParam(u, decoyParam, targetValue)
		res, err := fetchWithHeaders(ctx, client, http.MethodGet, testURL, nil)
		return res, testURL, err
	}

	if f := testMetadataParam(ctx, name, get); f != nil {
		return append([]Finding{*f}, testInternalPortScanIfWarranted(ctx, u, name, onAttempt)...)
	}
	if f := testFileReadParam(ctx, name, get); f != nil {
		return []Finding{*f}
	}
	if testBlacklistBypassParam(ctx, name, get) != nil {
		// A blacklist-bypass hit is a PRECONDITION only, not evidence the
		// request reached an internal service -- on its own it fires just as
		// readily where the encoded form merely fails differently (a parse
		// error, etc.) with no real SSRF. Same precondition-only FP class as
		// the protocol-scheme signal: report the confirmed blind-SSRF ONLY if
		// a real OOB callback confirms the request left the server, and DROP
		// the unproven signal otherwise (see oobConfirmOrDrop). The internal
		// port scan stays gated on this same precondition as its own,
		// independently double-reproduced confirmation path (see portscan.go),
		// appended to whatever the OOB check concludes.
		return append(oobConfirmOrDrop(ctx, confirmer, name, get, onAttempt),
			testInternalPortScanIfWarranted(ctx, u, name, onAttempt)...)
	}
	if testProtocolSchemeParam(ctx, name, get, decoyGet) != nil {
		// A protocol-scheme acceptance is a PRECONDITION, not evidence --
		// on its own it floods tracking/marketing params the app merely
		// reflects (see oobConfirmOrDrop). Report it ONLY if a real OOB
		// callback confirms the request actually left the server; drop it
		// otherwise.
		return oobConfirmOrDrop(ctx, confirmer, name, get, onAttempt)
	}
	if f := testBlindOOB(ctx, confirmer, name, get, onAttempt); f != nil {
		return []Finding{*f}
	}
	return nil
}

// testFormField mirrors testQueryParam for a POST form field: submits
// the form once per payload with every other field kept at its current
// value, only name replaced.
func testFormField(ctx context.Context, client *http.Client, pageURL string, form htmlform.Form, name string, confirmer oob.Confirmer, onAttempt func(string)) []Finding {
	actionURL, err := form.ResolveAction(pageURL)
	if err != nil {
		actionURL = pageURL
	}
	method := strings.ToUpper(strings.TrimSpace(form.Method))
	if method == "" {
		method = http.MethodPost
	}

	post := func(targetValue string) (fetchResult, string, error) {
		vals := url.Values{}
		for _, in := range form.Inputs {
			vals.Set(in.Name, in.SyntheticValue())
		}
		vals.Set(name, targetValue)
		if onAttempt != nil {
			onAttempt("trying SSRF payload in form field " + name + " at " + actionURL)
		}
		req, err := http.NewRequestWithContext(ctx, method, actionURL, strings.NewReader(vals.Encode()))
		if err != nil {
			return fetchResult{}, actionURL, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rawReq := rawreq.CaptureWithCookies(req, client.Jar)
		resp, err := client.Do(req)
		if err != nil {
			return fetchResult{}, actionURL, err
		}
		defer resp.Body.Close()
		res, err := readFetchBody(resp, rawReq)
		return res, actionURL, err
	}

	if f := testMetadataParam(ctx, name, post); f != nil {
		return []Finding{*f}
	}
	if f := testFileReadParam(ctx, name, post); f != nil {
		return []Finding{*f}
	}
	if testBlacklistBypassParam(ctx, name, post) != nil {
		// Precondition-only signal -- confirm via a real OOB callback or drop
		// it, exactly like testQueryParam's identical reasoning (see
		// oobConfirmOrDrop).
		return oobConfirmOrDrop(ctx, confirmer, name, post, onAttempt)
	}
	if f := testBlindOOB(ctx, confirmer, name, post, onAttempt); f != nil {
		return []Finding{*f}
	}
	return nil
}
