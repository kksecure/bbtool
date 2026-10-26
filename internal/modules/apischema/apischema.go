// Package apischema does a minimal, best-effort parse of an OpenAPI/
// Swagger document (v2 or v3 -- both share the same paths/method/
// parameters shape this cares about) OR a Postman Collection (v2.0/
// v2.1 export) just far enough to synthesize fuzzable request URLs
// from it, the same way scan.go's formQueryURLs does for HTML forms:
// nuclei's -dast engine only mutates parameters already present in a
// target URL, so a documented API endpoint that was never actually
// crawled (common -- API docs regularly list endpoints with no
// corresponding link anywhere on the site) would otherwise never get
// tested at all. This is not a schema validator; header and cookie-
// carried parameters are not representable as a query string and are
// intentionally not handled. Request-body field NAMES (not full
// validation, and never a captured example's real VALUES -- those
// could be another user's real data in a Postman export) are extracted
// too -- one level of "$ref" resolution against components/definitions
// for OpenAPI -- since the apibola package needs them to build a same-
// value replay payload for a write endpoint without guessing at its
// shape.
package apischema

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"bbtool/internal/htmlform"
)

// Param is one parameter an operation declares.
type Param struct {
	Name string
	In   string // "query", "path", "header", "cookie", ...
}

// Endpoint is one documented path+method operation.
type Endpoint struct {
	Path       string
	Method     string
	Params     []Param
	BodyFields []string // flat JSON request-body field names, best-effort (see package doc)

	// ExampleQuery/ExampleBody carry a REAL observed value for some or
	// all of Params/BodyFields -- populated only for an Endpoint built
	// by FromRequest from one actual captured browser request, nil for
	// one Parse extracted from a documented OpenAPI/Postman schema
	// (which only ever states field NAMES, never a real example value
	// -- see Parse's own doc comment on why a captured Postman
	// example's real value is deliberately never kept there either).
	// BaselineParams prefers these over the hardcoded "1"/"test"
	// placeholder TestAPIEndpoint has always used otherwise, which a
	// backend doing any real input validation (an email-shaped field,
	// a numeric rating, a specific enum) would just reject outright,
	// masking the actual injection point before a single payload was
	// ever tried.
	ExampleQuery map[string]string
	ExampleBody  map[string]string

	// IsLoginSubmission marks this Endpoint as the captured LOGIN
	// request itself (see authcrawl.LoginResult.CapturedRequest) --
	// the one and only captured request where BaselineParams must NOT
	// exclude a credential-shaped field (the email/password being
	// submitted) from the injection-TARGET list. Every other
	// credential-shaped field this project ever sees is excluded on
	// purpose (see htmlform.Input.IsCredentialField's own doc comment):
	// it's overwhelmingly likely to be the ALREADY-logged-in account's
	// own identity, redisplayed on some later authenticated page, where
	// injecting into it risks silently breaking the scan's own session
	// or changing a real account's real credentials. A login submission
	// is the opposite case -- pre-authentication, nothing logged in
	// yet, and the email/password fields are THE entire point of
	// testing it: Juice Shop's own classic SQL-injection login-bypass
	// (`' OR 1=1--` in the email field) lives exactly here. Found live
	// (2026-10-07, OWASP Juice Shop): without this, FromRequest's own
	// credential-field exclusion applied uniformly meant the captured
	// login request's ONLY two body fields (email, password) were BOTH
	// dropped as targets, leaving literally nothing for
	// blindsqli/reflectedxss/ssrf/ssti to test on the single highest-
	// value captured request this scan had.
	IsLoginSubmission bool

	// IsRegistrationSubmission marks this Endpoint as a captured
	// ACCOUNT-REGISTRATION request (see authcrawl.Browser.
	// AttemptRegistration) -- the same exception IsLoginSubmission
	// documents above, for the opposite side of the same underlying
	// risk. A registration submission creates a brand-new, unrelated
	// account; there is no existing session to accidentally break by
	// injecting into its email/password fields, unlike every OTHER
	// credential-shaped field this project sees (overwhelmingly the
	// ALREADY-logged-in account's own identity redisplayed somewhere).
	// Without this, BaselineParams excluded a captured registration
	// endpoint's email/password fields from testing entirely whenever
	// the browser-driven registration attempt supplied a real example
	// value for them (hasRealValue=true) -- found live (2026-10-22,
	// OWASP Juice Shop): this was the actual reason the "Client-side
	// XSS Protection" bug class (an unescaped value accepted by the raw
	// registration API while the SPA's own client-side form validation
	// would have rejected it) never got tested at all, even though
	// storedxss.TestAPIEndpoint's generic JSON-body-field injection
	// already covers any OTHER non-credential-shaped field on any
	// captured endpoint with zero Juice-Shop-specific code.
	IsRegistrationSubmission bool
}

type rawSchema struct {
	Ref        string                     `json:"$ref"`
	Properties map[string]json.RawMessage `json:"properties"`
}

type openAPIDoc struct {
	Paths map[string]map[string]struct {
		Parameters []struct {
			Name string `json:"name"`
			In   string `json:"in"`
		} `json:"parameters"`
		RequestBody *struct {
			Content map[string]struct {
				Schema rawSchema `json:"schema"`
			} `json:"content"`
		} `json:"requestBody"`
	} `json:"paths"`
	Components struct {
		Schemas map[string]rawSchema `json:"schemas"`
	} `json:"components"`
	// Definitions is Swagger v2's equivalent of components.schemas --
	// kept as a separate field (rather than aliasing) since a v2 doc
	// has no "components" key at all for json.Unmarshal to populate.
	Definitions map[string]rawSchema `json:"definitions"`
}

var httpMethods = map[string]bool{"get": true, "post": true, "put": true, "delete": true, "patch": true, "head": true, "options": true}

// bodyFieldsFrom resolves schema to a flat list of property names: if
// schema is a "$ref", one level of lookup into schemas (v3's
// components.schemas, keyed by bare name -- the "#/components/
// schemas/" prefix is stripped before lookup) or defs (v2's
// definitions) finds the real object; otherwise schema's own
// properties are used directly. Nested/array sub-schemas are not
// resolved further -- only the top-level field NAMES matter to
// apibola's same-value-replay use case, not their full shape.
func bodyFieldsFrom(schema rawSchema, schemas, defs map[string]rawSchema) []string {
	props := schema.Properties
	if schema.Ref != "" {
		name := schema.Ref
		if i := strings.LastIndex(name, "/"); i != -1 {
			name = name[i+1:]
		}
		if resolved, ok := schemas[name]; ok {
			props = resolved.Properties
		} else if resolved, ok := defs[name]; ok {
			props = resolved.Properties
		}
	}
	if len(props) == 0 {
		return nil
	}
	out := make([]string, 0, len(props))
	for name := range props {
		out = append(out, name)
	}
	return out
}

// Parse extracts every endpoint+parameter(+request-body field names)
// from an OpenAPI/Swagger JSON document OR a Postman Collection (v2.0/
// v2.1) export -- tried in that order, since the two formats are
// structurally distinguishable (one has a top-level "paths" object, the
// other a top-level "item" array) with no real ambiguity between them.
// Returns nil if body isn't parseable as either (never an error --
// callers treat "not a usable API doc" as a normal outcome, not a
// failure).
func Parse(body []byte) []Endpoint {
	if eps := parseOpenAPI(body); len(eps) > 0 {
		return eps
	}
	return parsePostmanCollection(body)
}

// FromRequest synthesizes an Endpoint from one REAL observed HTTP
// request -- method, full URL (including its query string, exactly as
// requested), the request's own Content-Type header, and its raw body
// -- rather than from a documented schema. authcrawl's own passively-
// captured browser traffic (see authcrawl.CapturedRequest, built by
// hijacking the live crawl's own XHR/Fetch calls and letting every one
// through unmodified) is the one source that currently feeds this;
// the plain-string signature (rather than taking authcrawl's own
// struct) keeps apischema from needing a dependency on it.
//
// Every value here is REAL, unlike Parse's field names: it's exactly
// what the browser itself sent, which is what lets BaselineParams
// substitute it for TestAPIEndpoint's old hardcoded "test"/"1"
// placeholder.
//
// Only a JSON object-shaped request body is understood (an array or
// scalar top-level body, or any non-JSON Content-Type, yields no
// BodyFields -- query parameters alone can still make ok true). A
// modern SPA's own fetch/XHR calls are overwhelmingly JSON-bodied;
// extending this to form-urlencoded/multipart bodies would mean
// TestAPIEndpoint's own fixed "application/json" replay (every
// existing TestAPIEndpoint implementation's newFetcher/send always
// marshals its baseline+payload map as JSON, regardless of what
// produced the Endpoint) no longer matches what that real backend
// actually expects, undermining the whole point of replaying a REAL
// captured shape in the first place.
//
// Path is set to the request's own FULL absolute URL (scheme+host+
// path), not a bare path the way Parse's schema-sourced endpoints use
// -- url.URL.ResolveReference (which ResolveURL calls) returns an
// absolute reference unchanged regardless of the base URL it's given,
// so this deliberately bypasses whatever (possibly wrong -- e.g. a
// scan's own apiBaseURL is always "https://"+rootDomain, which is
// simply incorrect for a target on a non-standard port or plain HTTP)
// base URL a caller passes to ResolveURL, in favor of the host/port/
// scheme this request was ACTUALLY observed going to.
//
// ok is false for a GET/HEAD request (no body to synthesize, and
// TestAPIEndpoint already treats those as redundant with the ordinary
// query-string crawl-and-test path -- see its own doc comment), an
// unparseable URL, or a request with neither query params nor a
// parseable JSON body.
//
// isLoginSubmission sets the returned Endpoint's own IsLoginSubmission
// field unchanged -- see that field's doc comment for why the one
// captured login request needs different credential-field handling
// than every other captured request.
// MultipartUpload is a captured multipart/form-data request's parsed
// shape: the one file part's own field name/filename/content-type,
// plus every OTHER field's real captured value. Kept separate from
// Endpoint (which FromRequest below builds, JSON-bodied requests
// only) because a file part isn't representable as a plain string
// value the way a JSON field is -- a caller replaying this (see
// xxe.TestMultipartUpload) resubmits every OTHER field at its real
// captured value unchanged and swaps ONLY the file's own CONTENT for
// an attack payload, so a form with another required field (a
// complaint's "message", say) doesn't have its submission rejected
// outright before ever reaching whatever parses the uploaded file.
type MultipartUpload struct {
	FileFieldName    string
	OriginalFilename string
	FileContentType  string
	OtherFields      map[string]string
}

// ParseMultipartCapture parses a captured multipart/form-data
// request's Content-Type (carries the boundary) and raw body (exactly
// as the browser sent it -- see authcrawl.CapturedRequest's own doc
// comment) into a MultipartUpload. Returns ok=false for anything that
// isn't multipart/form-data, has no boundary, fails to parse, or has
// no file part at all -- a plain multipart form with no upload field
// has nothing this exists to test.
func ParseMultipartCapture(contentType, body string) (MultipartUpload, bool) {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.HasPrefix(mediaType, "multipart/") {
		return MultipartUpload{}, false
	}
	boundary := params["boundary"]
	if boundary == "" {
		return MultipartUpload{}, false
	}
	reader := multipart.NewReader(strings.NewReader(body), boundary)
	out := MultipartUpload{OtherFields: map[string]string{}}
	foundFile := false
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
		name := part.FormName()
		if name == "" {
			continue
		}
		if part.FileName() != "" {
			if !foundFile {
				out.FileFieldName = name
				out.OriginalFilename = part.FileName()
				out.FileContentType = part.Header.Get("Content-Type")
				foundFile = true
			}
			continue
		}
		val, _ := io.ReadAll(io.LimitReader(part, 64*1024))
		out.OtherFields[name] = string(val)
	}
	if !foundFile {
		return MultipartUpload{}, false
	}
	return out, true
}

func FromRequest(method, rawURL, contentType, body string, isLoginSubmission bool) (ep Endpoint, ok bool) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" || method == http.MethodGet || method == http.MethodHead {
		return Endpoint{}, false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return Endpoint{}, false
	}

	var params []Param
	exampleQuery := map[string]string{}
	for name, vals := range u.Query() {
		if name == "" || len(vals) == 0 {
			continue
		}
		params = append(params, Param{Name: name, In: "query"})
		exampleQuery[name] = vals[0]
	}

	var bodyFields []string
	exampleBody := map[string]string{}
	if body != "" && strings.Contains(strings.ToLower(contentType), "json") {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(body), &obj); err == nil {
			for name, raw := range obj {
				if name == "" {
					continue
				}
				bodyFields = append(bodyFields, name)
				exampleBody[name] = jsonRawToExampleString(raw)
			}
		}
	}

	if len(params) == 0 && len(bodyFields) == 0 {
		return Endpoint{}, false
	}
	absolute := *u
	absolute.Fragment = ""
	return Endpoint{
		Path:              absolute.String(),
		Method:            method,
		Params:            params,
		BodyFields:        bodyFields,
		ExampleQuery:      exampleQuery,
		ExampleBody:       exampleBody,
		IsLoginSubmission: isLoginSubmission,
	}, true
}

// jsonRawToExampleString renders one top-level JSON field's raw value
// as a plain string example: an already-quoted JSON string is
// unquoted (the common case -- most real request fields are strings),
// while a number/bool/null/nested object/array is kept as its own
// compact JSON text verbatim -- still a reasonable baseline value to
// round-trip unchanged for every field OTHER than the one under test.
func jsonRawToExampleString(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return strings.TrimSpace(string(raw))
}

// FieldLooksLikePassword matches a field NAME that reads as a password
// field -- BaselineParams' own stand-in for the HTML type="password"
// attribute htmlform.Input.IsCredentialField otherwise relies on, which
// a JSON body field obviously never has. Deliberately separate from
// credentialFieldNameRe's own username/login-shaped matching (a
// different, narrower pattern that doesn't cover "password" at all).
// Exported so another package building its own synthetic htmlform.Input
// from a bare field name (e.g. racecheck's own credential-shaped-body-
// field guard) can set Type="password" the same way BaselineParams does
// below, rather than keeping a second, driftable copy of this regex
// (the exact risk this project's own awsMetadataRe drift precedent in
// xxe.go documents happening twice already for a different regex).
//
// "w(?:or)?d", not "w?o?r?d": found live (2026-10-23, a project self-
// audit fork review) that making EVERY character of "word" independently
// optional reduces the whole alternative to matching bare "pass" (plus
// optional separators) alone -- "passenger", "passport", "passcode",
// "passphrase_hint" all matched, silently misclassifying them as
// credential fields and excluding them from BaselineParams' injection-
// target list (so e.g. a "passportNumber" field never got SQLi/XSS/SSTI
// tested on any API endpoint). Requiring the literal "w" and "d" (with
// only the middle "or" optional, so both "password" and "passwd" still
// match) closes that gap while keeping the separator tolerance
// ("pass_word"/"pass-word") the `[\s_-]*` prefix already provided.
var FieldLooksLikePassword = regexp.MustCompile(`(?i)pass[\s_-]*w(?:or)?d|\bpwd\b`)

// BaselineParams resolves ep's query/body field names into the exact
// (injection-TARGET names, baseline-VALUE map) pairs every
// TestAPIEndpoint implementation (blindsqli/reflectedxss/ssrf/ssti)
// needs -- shared so the credential-field exclusion and real-example-
// value preference below are applied identically everywhere, rather
// than copy-pasted per module with the drift risk that implies.
//
// A field whose real example value makes it look like the CURRENTLY
// LOGGED-IN account's own credential (htmlform.Input.IsCredentialField
// -- a password-shaped name/ANY password field regardless of value, or
// a text/email field that already carries a real non-empty value) is
// dropped from the returned TARGET list entirely: on a page/endpoint
// reached during an authenticated crawl, overwriting that field with
// an injection payload risks silently changing the scan's own login
// credentials mid-scan, exactly the same risk every form-based Test
// already guards against (see htmlform.Input.IsCredentialField's own
// doc comment). Its real value is still kept in the returned baseline
// map, so holding every OTHER field at its real captured value doesn't
// also mean sending an empty/missing required credential field that
// gets the whole request rejected before the real target field's
// payload is ever reached.
//
// That exclusion is now ADDITIONALLY conditioned on hasRealValue (the
// field actually has a real captured example, i.e. ep.ExampleQuery/
// ExampleBody has an entry for it): found in the 2026-10-19 codebase
// audit (originally raised as "JS-mined API endpoints get zero SQLi/
// XSS testing whenever every body field happens to be credential-
// shaped") that the guard previously fired on the field's NAME alone,
// regardless of whether there was ever a real value behind it to
// protect. For a schema-sourced (apischema.Parse) or JS-mined
// (jsendpoints.ExtractEndpoints/Extract) Endpoint, ExampleQuery/
// ExampleBody are ALWAYS nil by construction (see each's own doc
// comment -- neither ever captures a real field VALUE, only names), so
// every baseline value for them is already the synthetic "1"/"test"
// placeholder below -- excluding a credential-NAMED field there
// protects nothing, since there was never a real credential value
// present to begin with, only ever a fabricated one this check itself
// just assigned. The real risk this exclusion exists for lives
// entirely in a FromRequest-sourced Endpoint built from NON-login
// captured traffic (ep.IsLoginSubmission false, ExampleQuery/
// ExampleBody POPULATED with real values -- an authenticated PUT to
// /api/profile whose body legitimately contains the logged-in
// account's own real email, say) -- hasRealValue correctly keeps that
// row's protection exactly as before, while finally letting the other
// two rows get real test coverage.
//
// The one exception is ep.IsLoginSubmission: the credential-field
// exclusion above is skipped entirely for it, so a captured login
// request's own email/password fields stay eligible TARGETS -- see
// that field's own doc comment for why a pre-authentication login
// submission needs the opposite treatment from every other captured
// request.
func BaselineParams(ep Endpoint) (queryTargets, bodyTargets []string, baselineQuery, baselineBody map[string]string) {
	baselineQuery = map[string]string{}
	for _, p := range ep.Params {
		if p.In != "query" {
			continue
		}
		val, hasRealValue := "1", false
		if v, ok := ep.ExampleQuery[p.Name]; ok {
			val, hasRealValue = v, true
		}
		baselineQuery[p.Name] = val
		in := htmlform.Input{Name: p.Name, Value: val}
		if in.IsCredentialField() && !ep.IsLoginSubmission && !ep.IsRegistrationSubmission && hasRealValue {
			continue
		}
		queryTargets = append(queryTargets, p.Name)
	}

	baselineBody = map[string]string{}
	for _, name := range ep.BodyFields {
		val, hasRealValue := "test", false
		if v, ok := ep.ExampleBody[name]; ok {
			val, hasRealValue = v, true
		}
		baselineBody[name] = val
		typ := ""
		if FieldLooksLikePassword.MatchString(name) {
			typ = "password"
		}
		in := htmlform.Input{Name: name, Value: val, Type: typ}
		if in.IsCredentialField() && !ep.IsLoginSubmission && !ep.IsRegistrationSubmission && hasRealValue {
			continue
		}
		bodyTargets = append(bodyTargets, name)
	}
	return queryTargets, bodyTargets, baselineQuery, baselineBody
}

// parseOpenAPI is Parse's OpenAPI/Swagger (v2 or v3) half -- split out
// unchanged from Parse's original body so adding Postman support below
// carries zero regression risk to this already-relied-upon path.
func parseOpenAPI(body []byte) []Endpoint {
	var doc openAPIDoc
	if err := json.Unmarshal(body, &doc); err != nil || len(doc.Paths) == 0 {
		return nil
	}
	var out []Endpoint
	for path, methods := range doc.Paths {
		for method, op := range methods {
			if !httpMethods[strings.ToLower(method)] {
				continue
			}
			var params []Param
			for _, p := range op.Parameters {
				if p.Name != "" {
					params = append(params, Param{Name: p.Name, In: p.In})
				}
			}
			var bodyFields []string
			if op.RequestBody != nil {
				for _, content := range op.RequestBody.Content {
					if fields := bodyFieldsFrom(content.Schema, doc.Components.Schemas, doc.Definitions); len(fields) > 0 {
						bodyFields = fields
						break
					}
				}
			}
			out = append(out, Endpoint{Path: path, Method: strings.ToUpper(method), Params: params, BodyFields: bodyFields})
		}
	}
	return out
}

// ---- Postman Collection (v2.0/v2.1) support ----
//
// A Postman collection is a completely different document shape from
// OpenAPI/Swagger, but reduces to the exact same Endpoint struct here
// on purpose: every consumer of Parse's output (apibola's cross-role/
// function-level BOLA testing, FuzzableURLs -> nuclei's DAST engine)
// is already extensively exercised and false-positive-hardened against
// the Endpoint shape, regardless of which document format an endpoint
// actually came from. Adding a second input FORMAT this way means
// zero new detection logic, and therefore no new false-positive
// surface -- a Postman-sourced endpoint gets tested exactly as
// carefully (and exactly as conservatively) as a Swagger-sourced one
// always has.

// postmanCollection is Postman's own top-level export shape --
// "item" nests recursively (a folder's own "item" holds either more
// folders or actual requests), which is why walking it needs recursion
// rather than a flat loop the way OpenAPI's "paths" map allows.
type postmanCollection struct {
	Item []postmanItem `json:"item"`
}

type postmanItem struct {
	Item    []postmanItem   `json:"item"`
	Request *postmanRequest `json:"request"`
}

type postmanRequest struct {
	Method string          `json:"method"`
	URL    json.RawMessage `json:"url"`
	Body   *postmanBody    `json:"body"`
}

// postmanURLObject is url's structured form -- the common case for any
// collection actually recorded/exported from the Postman app (as
// opposed to hand-written). Path is already a pre-split segment list
// with NO scheme/host in it at all (that lives separately in Host,
// which this package never needs), which is exactly why it's used in
// preference to Raw below: Raw commonly starts with a "{{baseUrl}}"-
// style collection variable Postman substitutes at request time, and
// naively keeping that text would corrupt every resulting path.
type postmanURLObject struct {
	Raw   string              `json:"raw"`
	Path  []string            `json:"path"`
	Query []postmanQueryParam `json:"query"`
}

type postmanQueryParam struct {
	Key      string `json:"key"`
	Disabled bool   `json:"disabled"`
}

type postmanBody struct {
	Mode       string             `json:"mode"`
	Raw        string             `json:"raw"`
	URLEncoded []postmanFormParam `json:"urlencoded"`
	FormData   []postmanFormParam `json:"formdata"`
}

type postmanFormParam struct {
	Key      string `json:"key"`
	Disabled bool   `json:"disabled"`
}

// leadingCollectionVarRe strips a leading "{{variable}}/" (or bare
// "{{variable}}") token -- the fallback path taken when a request's
// "url" has no structured Path array at all (an older/hand-written
// collection, say) and Raw is all there is to go on.
var leadingCollectionVarRe = regexp.MustCompile(`^\{\{[^}]+\}\}/?`)

// normalizePostmanPathSegment converts Postman's own path-variable
// syntax (":id", or a literal "{{id}}" used inline in a path segment)
// into the exact "{id}" shape pathParamRe (FuzzableURLs) and OpenAPI
// endpoints already use -- letting a Postman-sourced Endpoint flow
// through every existing path-parameter-substitution call site
// completely unchanged, rather than needing its own parallel syntax
// handling.
func normalizePostmanPathSegment(seg string) string {
	if strings.HasPrefix(seg, ":") && len(seg) > 1 {
		return "{" + seg[1:] + "}"
	}
	if strings.HasPrefix(seg, "{{") && strings.HasSuffix(seg, "}}") && len(seg) > 4 {
		return "{" + seg[2:len(seg)-2] + "}"
	}
	return seg
}

// pathFromRawURL is the fallback used only when a request's "url" has
// no structured Path array -- parses an absolute URL normally, or
// (Postman's usual case even without a Path array) strips a leading
// "{{baseUrl}}"-style variable token from an otherwise-relative raw
// string.
func pathFromRawURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		if u, err := url.Parse(raw); err == nil {
			return u.Path
		}
		return ""
	}
	raw = leadingCollectionVarRe.ReplaceAllString(raw, "")
	if before, _, ok := strings.Cut(raw, "?"); ok {
		raw = before
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	return raw
}

// parsePostmanURL resolves a request's "url" field -- which Postman
// allows to be EITHER a bare string or the structured object form --
// into a path (already using the "{param}" placeholder convention) and
// its query parameters.
func parsePostmanURL(raw json.RawMessage) (path string, query []Param) {
	var obj postmanURLObject
	if err := json.Unmarshal(raw, &obj); err == nil && (len(obj.Path) > 0 || obj.Raw != "") {
		if len(obj.Path) > 0 {
			segs := make([]string, len(obj.Path))
			for i, s := range obj.Path {
				segs[i] = normalizePostmanPathSegment(s)
			}
			path = "/" + strings.Join(segs, "/")
		} else {
			path = pathFromRawURL(obj.Raw)
		}
		for _, q := range obj.Query {
			if q.Key != "" && !q.Disabled {
				query = append(query, Param{Name: q.Key, In: "query"})
			}
		}
		return path, query
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return pathFromRawURL(s), nil
	}
	return "", nil
}

// postmanFormParamNames returns every non-disabled key from a urlencoded/
// form-data param list.
func postmanFormParamNames(params []postmanFormParam) []string {
	var out []string
	for _, p := range params {
		if p.Key != "" && !p.Disabled {
			out = append(out, p.Key)
		}
	}
	return out
}

// postmanBodyFields extracts request-body field NAMES only (matching
// bodyFieldsFrom's own OpenAPI scope: apibola only needs names to build
// a same-value replay payload, never the real values a captured
// Postman example happens to carry, which could be another user's real
// data).
func postmanBodyFields(body *postmanBody) []string {
	if body == nil {
		return nil
	}
	switch body.Mode {
	case "raw":
		var obj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(body.Raw), &obj); err != nil || len(obj) == 0 {
			return nil
		}
		out := make([]string, 0, len(obj))
		for k := range obj {
			out = append(out, k)
		}
		return out
	case "urlencoded":
		return postmanFormParamNames(body.URLEncoded)
	case "formdata":
		return postmanFormParamNames(body.FormData)
	default:
		return nil
	}
}

// parsePostmanCollection extracts every endpoint+parameter(+request-
// body field names) from a Postman Collection v2.0/v2.1 export.
// Returns nil if body isn't parseable as one -- same "not a usable doc
// is a normal outcome" convention as parseOpenAPI.
func parsePostmanCollection(body []byte) []Endpoint {
	var col postmanCollection
	if err := json.Unmarshal(body, &col); err != nil || len(col.Item) == 0 {
		return nil
	}
	var out []Endpoint
	var walk func(items []postmanItem)
	walk = func(items []postmanItem) {
		for _, it := range items {
			if len(it.Item) > 0 {
				walk(it.Item) // a folder -- recurse into its own item list
				continue
			}
			if it.Request == nil || it.Request.Method == "" {
				continue
			}
			method := strings.ToUpper(strings.TrimSpace(it.Request.Method))
			if !httpMethods[strings.ToLower(method)] {
				continue
			}
			path, query := parsePostmanURL(it.Request.URL)
			if path == "" || path == "/" {
				continue
			}
			out = append(out, Endpoint{
				Path:       path,
				Method:     method,
				Params:     query,
				BodyFields: postmanBodyFields(it.Request.Body),
			})
		}
	}
	walk(col.Item)
	return out
}

var pathParamRe = regexp.MustCompile(`\{[^}]+\}`)

// ResolveURL turns ep's {templated} path segments into a placeholder
// value and resolves the result against baseURL -- the same path-only
// half of what FuzzableURLs does for every endpoint at once, exported
// separately so a caller testing ONE endpoint's own query/body
// parameters (blindsqli.TestAPIEndpoint, reflectedxss.TestAPIEndpoint)
// doesn't have to duplicate this path-template substitution itself.
func ResolveURL(baseURL string, ep Endpoint) (string, error) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	path := pathParamRe.ReplaceAllString(ep.Path, "1")
	ref, err := url.Parse(path)
	if err != nil {
		return "", err
	}
	return base.ResolveReference(ref).String(), nil
}

// FuzzableURLs turns every endpoint into an absolute URL against
// baseURL: each {templated} path segment becomes a placeholder value,
// and each query-carried parameter is added to the query string with
// a placeholder value -- giving nuclei's DAST engine an actual
// parameter to mutate. Path- and query-carried parameters are the
// only kinds representable this way; header/cookie/body parameters
// are silently skipped (an endpoint with only those still gets a bare
// URL, since path-level checks can still be worth something).
func FuzzableURLs(baseURL string, endpoints []Endpoint) []string {
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, ep := range endpoints {
		path := pathParamRe.ReplaceAllString(ep.Path, "1")
		ref, err := url.Parse(path)
		if err != nil {
			continue
		}
		full := base.ResolveReference(ref)

		vals := url.Values{}
		for _, p := range ep.Params {
			if p.In == "query" {
				vals.Set(p.Name, "1")
			}
		}
		if len(vals) > 0 {
			full.RawQuery = vals.Encode()
		}

		s := full.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

var namedPathParamRe = regexp.MustCompile(`\{([^}]+)\}`)

// LastPathParam returns the name of the LAST {templated} segment in
// path, if any -- e.g. "userId" for
// "/v1/api/experts/expert-details/{expertId}/{caseId}" would return
// "caseId". The innermost/last param is usually the specific resource
// a route addresses (outer ones tend to be parent-scoping IDs in a
// nested-resource path), which is why apibola groups endpoints by this
// rather than by the full path.
func LastPathParam(path string) (name string, ok bool) {
	matches := namedPathParamRe.FindAllStringSubmatch(path, -1)
	if len(matches) == 0 {
		return "", false
	}
	return matches[len(matches)-1][1], true
}

// GroupByLastPathParam buckets endpoints (any method) that share the
// same LastPathParam name -- e.g. every route ending in "{userId}",
// regardless of which resource path it otherwise lives under. Two
// unrelated endpoints coincidentally sharing a param name is possible
// but rare enough in practice (confirmed against a real 300+-endpoint
// API) to be a solid heuristic; endpoints with no path param at all
// aren't grouped.
func GroupByLastPathParam(endpoints []Endpoint) map[string][]Endpoint {
	groups := map[string][]Endpoint{}
	for _, ep := range endpoints {
		if name, ok := LastPathParam(ep.Path); ok {
			groups[name] = append(groups[name], ep)
		}
	}
	return groups
}

// ListEndpoints returns every GET endpoint with no path parameter at
// all -- the candidate "returns a collection" endpoints worth calling
// once per role to harvest real object IDs from their responses.
func ListEndpoints(endpoints []Endpoint) []Endpoint {
	var out []Endpoint
	for _, ep := range endpoints {
		if ep.Method == "GET" {
			if _, ok := LastPathParam(ep.Path); !ok {
				out = append(out, ep)
			}
		}
	}
	return out
}

// DedupeEndpoints drops repeat (Method, Path) entries, keeping the
// first occurrence -- callers that accumulate endpoints from more than
// one source (e.g. an explicit APIDocsSource plus webenum's own
// auto-discovery both finding and parsing the same Swagger doc
// independently) end up with literal duplicates otherwise, which for
// apibola means firing the same real cross-role request more than
// once for no added evidence.
func DedupeEndpoints(endpoints []Endpoint) []Endpoint {
	seen := map[string]bool{}
	out := make([]Endpoint, 0, len(endpoints))
	for _, ep := range endpoints {
		key := ep.Method + " " + ep.Path
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ep)
	}
	return out
}

// FetchAndParse resolves an explicit, user-given API-docs source
// (from a New Scan form field, say) into endpoints. source is
// interpreted several ways, matching what a user would plausibly paste
// in:
//   - a bare API base URL (no doc path) or a Swagger-UI page URL: GET
//     it and try to Parse the response; if that yields nothing (very
//     likely an HTML page, not JSON), retry once at source+"-json" --
//     NestJS's SwaggerModule convention for the raw doc next to
//     wherever the UI itself is mounted (confirmed against a real
//     API), which covers a source someone copied straight from their
//     browser's address bar rather than the exact JSON endpoint.
//   - a direct Swagger/OpenAPI JSON document URL, or a Postman
//     collection JSON URL (Postman's "share a collection" feature and
//     its own public API both serve one at a stable, directly-
//     fetchable link): GETting it and parsing the response succeeds on
//     the first try, so the retry above is simply never needed.
//   - raw pasted JSON (source doesn't start with "http"): a Swagger/
//     OpenAPI doc or a whole Postman collection exported from the
//     Postman app (File -> Export) and pasted directly, parsed in
//     place, no network request at all.
//
// Parse itself (not this function) is what actually tells a Swagger/
// OpenAPI document apart from a Postman collection -- this function
// stays format-agnostic on purpose, since the URL-shaped-vs-raw-JSON
// and "-json"-suffix-retry questions it answers are orthogonal to
// which of the two document formats eventually comes back.
//
// Returns nil (never an error) if nothing usable came of it, the same
// convention Parse itself uses.
func FetchAndParse(ctx context.Context, client *http.Client, source string) []Endpoint {
	source = strings.TrimSpace(source)
	if source == "" {
		return nil
	}
	if !strings.HasPrefix(source, "http://") && !strings.HasPrefix(source, "https://") {
		return Parse([]byte(source))
	}
	if body, err := fetchBody(ctx, client, source); err == nil {
		if eps := Parse(body); len(eps) > 0 {
			return eps
		}
	}
	if body, err := fetchBody(ctx, client, strings.TrimRight(source, "/")+"-json"); err == nil {
		return Parse(body)
	}
	return nil
}

func fetchBody(ctx context.Context, client *http.Client, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
}
