package jsendpoints

import (
	"reflect"
	"sort"
	"testing"
)

func extractSorted(content, scriptURL string) []string {
	got := Extract(content, scriptURL)
	sort.Strings(got)
	return got
}

func TestExtract_FetchCall(t *testing.T) {
	content := `fetch("/api/v2/internal/users").then(r => r.json());`
	got := extractSorted(content, "https://shop.example.com/assets/app.js")
	want := []string{"https://shop.example.com/api/v2/internal/users"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestExtract_AxiosVerbHelpers(t *testing.T) {
	content := `
		axios.get('/api/v1/orders');
		axios.post("/api/v1/orders/create", payload);
		client.delete("/api/v1/orders/5");
	`
	got := extractSorted(content, "https://shop.example.com/app.js")
	want := []string{
		"https://shop.example.com/api/v1/orders",
		"https://shop.example.com/api/v1/orders/5",
		"https://shop.example.com/api/v1/orders/create",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestExtract_JQueryAjax(t *testing.T) {
	content := `$.get("/rest/v1/profile"); $.ajax({url: "/api/settings", method: "POST"});`
	got := extractSorted(content, "https://shop.example.com/app.js")
	want := []string{
		"https://shop.example.com/api/settings",
		"https://shop.example.com/rest/v1/profile",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestExtract_XMLHttpRequestOpen(t *testing.T) {
	content := `var xhr = new XMLHttpRequest(); xhr.open("GET", "/api/internal/debug");`
	got := extractSorted(content, "https://shop.example.com/app.js")
	want := []string{"https://shop.example.com/api/internal/debug"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestExtract_BareAPIConstant(t *testing.T) {
	content := `const API_BASE = "/api/v2"; function url(p) { return API_BASE + p; }`
	got := extractSorted(content, "https://shop.example.com/app.js")
	want := []string{"https://shop.example.com/api/v2"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// TestExtract_IgnoresOrdinaryStringLiterals proves the bare-path
// extraction stays conservative: a plain "/blog"-shaped literal (no
// api/rest/graphql/etc. prefix) is exactly what the real crawler
// already finds via links, so it must NOT be mined here (would be pure
// noise, not new coverage).
func TestExtract_IgnoresOrdinaryStringLiterals(t *testing.T) {
	content := `const path = "/blog/my-post"; const label = "Welcome to our site";`
	if got := Extract(content, "https://shop.example.com/app.js"); len(got) != 0 {
		t.Errorf("expected no candidates for ordinary non-API strings, got %v", got)
	}
}

// TestExtract_SkipsTemplateLiteralInterpolation proves a dynamic
// template-literal segment (`/api/users/${id}`) is never turned into a
// literally-wrong concrete URL.
func TestExtract_SkipsTemplateLiteralInterpolation(t *testing.T) {
	content := "fetch(`/api/users/${userId}/profile`);"
	if got := Extract(content, "https://shop.example.com/app.js"); len(got) != 0 {
		t.Errorf("expected no candidates for a template-literal interpolation, got %v", got)
	}
}

// TestExtract_SkipsTemplatedRESTPath proves a Swagger/REST-doc-style
// "{id}" placeholder segment in a bare literal is never mistaken for a
// literal, requestable path.
func TestExtract_SkipsTemplatedRESTPath(t *testing.T) {
	content := `const template = "/api/users/{id}/orders";`
	if got := Extract(content, "https://shop.example.com/app.js"); len(got) != 0 {
		t.Errorf("expected no candidates for a templated REST path, got %v", got)
	}
}

// TestExtract_LeadingTemplateLiteralHostPrefixIsResolved locks in the
// fix for a real, generic coverage gap found live (2026-10-12) against
// OWASP Juice Shop's own compiled bundle: a leading `${...}` holding
// just the host/base-URL (Angular's own idiomatic
// `` `${this.hostServer}/rest/2fa/verify` `` HttpClient call shape) was
// being rejected outright by the SAME guard meant for an interpolation
// inside the path itself (`/api/${id}`), silently dropping every
// endpoint called this way on ANY modern Angular/React/Vue target, not
// just this one app.
func TestExtract_LeadingTemplateLiteralHostPrefixIsResolved(t *testing.T) {
	content := "fetch(`${this.hostServer}/rest/2fa/verify`);"
	got := Extract(content, "https://shop.example.com/app.js")
	want := []string{"https://shop.example.com/rest/2fa/verify"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// TestExtract_MidPathInterpolationStillRejectedAfterPrefixFix re-proves
// TestExtract_SkipsTemplateLiteralInterpolation's own guarantee still
// holds when a leading host-prefix interpolation is ALSO present --
// the prefix-stripping fix above must only ever remove a LEADING
// interpolation, never make a genuinely unresolvable mid-path one look
// resolvable.
func TestExtract_MidPathInterpolationStillRejectedAfterPrefixFix(t *testing.T) {
	content := "fetch(`${this.hostServer}/api/users/${userId}/profile`);"
	if got := Extract(content, "https://shop.example.com/app.js"); len(got) != 0 {
		t.Errorf("expected no candidates for a host-prefix PLUS a mid-path interpolation, got %v", got)
	}
}

// TestExtractEndpoints_LeadingTemplateLiteralHostPrefixCapturesMethodAndBody
// is ExtractEndpoints' own counterpart, reproducing the exact real call
// shape found in Juice Shop's compiled bundle (routes/2fa.ts's verify()
// method): `this.http.post(\`${host}/rest/2fa/verify\`, {tmpToken,
// totpToken: e})`. Before the fix, this call was invisible to
// ExtractEndpoints entirely -- no endpoint, no method, no body fields
// -- which is exactly why otpbrute's own scan.go wiring never found a
// candidate verify endpoint to test against a real, live target.
func TestExtractEndpoints_LeadingTemplateLiteralHostPrefixCapturesMethodAndBody(t *testing.T) {
	content := "verify(e){return this.http.post(`${this.hostServer}/rest/2fa/verify`,{tmpToken:localStorage.getItem(`totp_tmp_token`),totpToken:e}).pipe(x)}"
	got := endpointsByURL(ExtractEndpoints(content, "https://shop.example.com/app.js"))
	ep, ok := got["https://shop.example.com/rest/2fa/verify"]
	if !ok {
		t.Fatalf("expected the POST /rest/2fa/verify endpoint to be found, got %+v", got)
	}
	if ep.Method != "POST" {
		t.Errorf("method = %q, want POST", ep.Method)
	}
	wantFields := []string{"tmpToken", "totpToken"}
	if !reflect.DeepEqual(ep.BodyFields, wantFields) {
		t.Errorf("body fields = %v, want %v", ep.BodyFields, wantFields)
	}
}

// TestExtract_IgnoresNonURLVerbCalls locks in a real false-positive
// class found live (2026-10-01, a real target): callPatterns' own
// generic ".get(/.post(/.put(/.delete(/.patch(/.head(" pattern (needed
// for real axios-style clients) also matches Headers.get(), FormData/
// URLSearchParams.get(), and (the dominant real case) the `idb`
// IndexedDB wrapper's own db.get/put/delete(storeName, ...) calls --
// none of which pass a URL, surfacing fake "API endpoints" like
// "Content-Type", "Location", "jobs", "users", "id" once this became a
// visible finding instead of a buried scan_logs line.
func TestExtract_IgnoresNonURLVerbCalls(t *testing.T) {
	content := `
		const ct = response.headers.get("Content-Type");
		const loc = response.headers.get("Location");
		const email = formData.get("email");
		db.put("users", record);
		db.get("jobs", id);
		db.delete("profile", key);
	`
	if got := Extract(content, "https://shop.example.com/app.js"); len(got) != 0 {
		t.Errorf("expected no candidates for non-URL verb calls, got %v", got)
	}
}

func TestExtract_DedupesRepeatedCalls(t *testing.T) {
	content := `fetch("/api/ping"); fetch("/api/ping"); fetch("/api/ping");`
	got := Extract(content, "https://shop.example.com/app.js")
	want := []string{"https://shop.example.com/api/ping"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestExtract_AbsoluteURLPreservedAsIs(t *testing.T) {
	content := `fetch("https://api.example.com/v2/internal/orders");`
	got := extractSorted(content, "https://shop.example.com/app.js")
	want := []string{"https://api.example.com/v2/internal/orders"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestExtract_IgnoresNonHTTPSchemes(t *testing.T) {
	content := `fetch("mailto:someone@example.com"); fetch("javascript:void(0)");`
	if got := Extract(content, "https://shop.example.com/app.js"); len(got) != 0 {
		t.Errorf("expected no candidates for non-http(s) schemes, got %v", got)
	}
}

func TestExtract_RespectsCap(t *testing.T) {
	content := ""
	for i := 0; i < maxPerScript+50; i++ {
		content += `fetch("/api/v1/item` + string(rune('a'+i%26)) + string(rune('0'+i/26)) + `");`
	}
	got := Extract(content, "https://shop.example.com/app.js")
	if len(got) > maxPerScript {
		t.Errorf("expected at most %d candidates, got %d", maxPerScript, len(got))
	}
}

func endpointsByURL(eps []Endpoint) map[string]Endpoint {
	m := map[string]Endpoint{}
	for _, e := range eps {
		m[e.URL] = e
	}
	return m
}

// TestExtractEndpoints_FetchWithMethodAndJSONBody covers the single
// most common real-world REST-write shape: fetch(url, {method, body:
// JSON.stringify({...})}) -- undocumented (no OpenAPI/Swagger/Postman
// schema anywhere), so apischema alone could never find this endpoint
// at all.
func TestExtractEndpoints_FetchWithMethodAndJSONBody(t *testing.T) {
	content := `
		fetch("/api/users/42", {
			method: "PUT",
			headers: {"Content-Type": "application/json"},
			body: JSON.stringify({name: name, email: email})
		});
	`
	got := endpointsByURL(ExtractEndpoints(content, "https://shop.example.com/app.js"))
	ep, ok := got["https://shop.example.com/api/users/42"]
	if !ok {
		t.Fatalf("expected the PUT endpoint to be found, got %+v", got)
	}
	if ep.Method != "PUT" {
		t.Errorf("method = %q, want PUT", ep.Method)
	}
	wantFields := []string{"name", "email"}
	if !reflect.DeepEqual(ep.BodyFields, wantFields) {
		t.Errorf("body fields = %v, want %v", ep.BodyFields, wantFields)
	}
}

// TestExtractEndpoints_FetchWithShorthandBodyFields covers ES6 object
// shorthand ({name, email} instead of {name: name, email: email}) --
// if anything the MORE common real-world style for a body object built
// straight from local variables sharing the field's own name.
func TestExtractEndpoints_FetchWithShorthandBodyFields(t *testing.T) {
	content := `fetch("/api/profile", {method: "PATCH", body: JSON.stringify({name, bio})});`
	got := endpointsByURL(ExtractEndpoints(content, "https://shop.example.com/app.js"))
	ep, ok := got["https://shop.example.com/api/profile"]
	if !ok {
		t.Fatalf("expected the PATCH endpoint to be found, got %+v", got)
	}
	if ep.Method != "PATCH" {
		t.Errorf("method = %q, want PATCH", ep.Method)
	}
	wantFields := []string{"name", "bio"}
	if !reflect.DeepEqual(ep.BodyFields, wantFields) {
		t.Errorf("body fields = %v, want %v", ep.BodyFields, wantFields)
	}
}

// TestExtractEndpoints_PlainFetchDefaultsToGET proves a bare fetch(url)
// with no options argument at all is still captured, correctly labeled
// GET (fetch's own real default) with no fields -- and that no window
// is scanned after it (nothing to find).
func TestExtractEndpoints_PlainFetchDefaultsToGET(t *testing.T) {
	content := `fetch("/api/v2/internal/users").then(r => r.json());`
	got := endpointsByURL(ExtractEndpoints(content, "https://shop.example.com/app.js"))
	ep, ok := got["https://shop.example.com/api/v2/internal/users"]
	if !ok {
		t.Fatalf("expected the endpoint to be found, got %+v", got)
	}
	if ep.Method != "GET" {
		t.Errorf("method = %q, want GET", ep.Method)
	}
	if len(ep.BodyFields) != 0 {
		t.Errorf("expected no body fields for a plain fetch(url) call, got %v", ep.BodyFields)
	}
}

// TestExtractEndpoints_AxiosVerbHelperCapturesMethod covers
// axios.put(url, {...})/client.patch(url, {...})-shaped calls, which
// name their own HTTP method directly (unlike fetch, no options-object
// lookup needed for the method itself).
func TestExtractEndpoints_AxiosVerbHelperCapturesMethod(t *testing.T) {
	content := `axios.put('/api/v1/orders/5', {status: status, note: note});`
	got := endpointsByURL(ExtractEndpoints(content, "https://shop.example.com/app.js"))
	ep, ok := got["https://shop.example.com/api/v1/orders/5"]
	if !ok {
		t.Fatalf("expected the PUT endpoint to be found, got %+v", got)
	}
	if ep.Method != "PUT" {
		t.Errorf("method = %q, want PUT", ep.Method)
	}
	wantFields := []string{"status", "note"}
	if !reflect.DeepEqual(ep.BodyFields, wantFields) {
		t.Errorf("body fields = %v, want %v", ep.BodyFields, wantFields)
	}
}

// TestExtractEndpoints_JQueryAjaxCapturesMethodRegardlessOfPropertyOrder
// proves url/method/data are found no matter which order $.ajax({...})
// lists its own properties in -- unlike Extract's own $.ajax pattern
// (which requires url: to be listed first), since this package now
// searches the whole options-object window instead of anchoring on a
// fixed property order.
func TestExtractEndpoints_JQueryAjaxCapturesMethodRegardlessOfPropertyOrder(t *testing.T) {
	content := `$.ajax({method: "DELETE", url: "/api/settings/5", data: {confirm: confirm}});`
	got := endpointsByURL(ExtractEndpoints(content, "https://shop.example.com/app.js"))
	ep, ok := got["https://shop.example.com/api/settings/5"]
	if !ok {
		t.Fatalf("expected the DELETE endpoint to be found, got %+v", got)
	}
	if ep.Method != "DELETE" {
		t.Errorf("method = %q, want DELETE", ep.Method)
	}
	if !reflect.DeepEqual(ep.BodyFields, []string{"confirm"}) {
		t.Errorf("body fields = %v, want [confirm]", ep.BodyFields)
	}
}

// TestExtractEndpoints_XHROpenWithStringifyBody covers the classic
// XMLHttpRequest shape: .open(method, url) followed later by
// .send(JSON.stringify({...})).
func TestExtractEndpoints_XHROpenWithStringifyBody(t *testing.T) {
	content := `
		var xhr = new XMLHttpRequest();
		xhr.open("PATCH", "/api/internal/settings");
		xhr.setRequestHeader("Content-Type", "application/json");
		xhr.send(JSON.stringify({theme: theme, locale: locale}));
	`
	got := endpointsByURL(ExtractEndpoints(content, "https://shop.example.com/app.js"))
	ep, ok := got["https://shop.example.com/api/internal/settings"]
	if !ok {
		t.Fatalf("expected the PATCH endpoint to be found, got %+v", got)
	}
	if ep.Method != "PATCH" {
		t.Errorf("method = %q, want PATCH", ep.Method)
	}
	wantFields := []string{"theme", "locale"}
	if !reflect.DeepEqual(ep.BodyFields, wantFields) {
		t.Errorf("body fields = %v, want %v", ep.BodyFields, wantFields)
	}
}

// TestExtractEndpoints_WrapperFunctionCallCapturesMethod locks in a
// real gap found live (2026-10-01, a real target): change_password,
// driver/register, and most of this app's own POST endpoints were
// never called via a literal "fetch(" at all -- they go through the
// app's own minified helper function (here standing in as "n", after
// a real build), which fetchURLWithOptionsRe's own hardcoded "fetch("
// anchor could never match. wrappedAPICallRe recovers the real method
// from ANY call shape, as long as a genuine HTTP-verb-valued "method:"
// field is actually present.
func TestExtractEndpoints_WrapperFunctionCallCapturesMethod(t *testing.T) {
	content := `r=await n("/api/pwa/change_password",{method:"POST",body:JSON.stringify(e)})`
	got := endpointsByURL(ExtractEndpoints(content, "https://shop.example.com/app.js"))
	ep, ok := got["https://shop.example.com/api/pwa/change_password"]
	if !ok {
		t.Fatalf("expected the wrapper-function POST endpoint to be found, got %+v", got)
	}
	if ep.Method != "POST" {
		t.Errorf("method = %q, want POST", ep.Method)
	}
}

// TestExtractEndpoints_WrapperCallIgnoresNonHTTPTypeField proves
// wrappedAPICallRe's own deliberately broad call-shape anchor doesn't
// mistake an ordinary React/DOM "type:" field (never an HTTP verb) for
// a real HTTP method -- e.g. React.createElement("input", {type:
// "password"}) -- isHTTPMethod is what keeps this safe.
func TestExtractEndpoints_WrapperCallIgnoresNonHTTPTypeField(t *testing.T) {
	content := `u.jsx("input",{type:"password",placeholder:"/api/looks/like/a/path/but/isnt"})`
	if got := ExtractEndpoints(content, "https://shop.example.com/app.js"); len(got) != 0 {
		t.Errorf("expected no endpoint for a non-HTTP type field, got %+v", got)
	}
}

// TestExtractEndpoints_DedupesByMethodAndURL proves the SAME url called
// with two DIFFERENT methods produces two distinct endpoints (unlike
// Extract's own URL-only dedup), while a truly repeated identical call
// is still deduped down to one.
func TestExtractEndpoints_DedupesByMethodAndURL(t *testing.T) {
	content := `
		fetch("/api/item/9", {method: "PUT", body: JSON.stringify({name})});
		fetch("/api/item/9", {method: "DELETE"});
		fetch("/api/item/9", {method: "PUT", body: JSON.stringify({name})});
	`
	got := ExtractEndpoints(content, "https://shop.example.com/app.js")
	if len(got) != 2 {
		t.Fatalf("expected exactly 2 distinct method+URL endpoints, got %d: %+v", len(got), got)
	}
	byURL := endpointsByURL(got)
	if _, ok := byURL["https://shop.example.com/api/item/9"]; !ok {
		t.Fatalf("expected the URL to be present, got %+v", got)
	}
	methods := map[string]bool{}
	for _, e := range got {
		methods[e.Method] = true
	}
	if !methods["PUT"] || !methods["DELETE"] {
		t.Errorf("expected both PUT and DELETE to be present, got %+v", got)
	}
}

// TestExtractEndpoints_RespectsCap mirrors TestExtract_RespectsCap for
// the richer Endpoint type.
func TestExtractEndpoints_RespectsCap(t *testing.T) {
	content := ""
	for i := 0; i < maxPerScript+50; i++ {
		content += `fetch("/api/v1/item` + string(rune('a'+i%26)) + string(rune('0'+i/26)) + `", {method: "PUT"});`
	}
	got := ExtractEndpoints(content, "https://shop.example.com/app.js")
	if len(got) > maxPerScript {
		t.Errorf("expected at most %d candidates, got %d", maxPerScript, len(got))
	}
}

// TestExtractScripts_FindsCodeSplitChunkReference locks in a real gap
// found live (2026-10-01, a real target): a code-split "config" chunk
// (compiled from config.ts) referenced only as a bare string literal
// feeding a build-tool-internal chunk loader -- never a <script src>
// tag this project's own crawler could discover on its own -- held a
// hardcoded secret this scan would otherwise never have fetched and
// scanned at all.
func TestExtractScripts_FindsCodeSplitChunkReference(t *testing.T) {
	content := `const chunkMap={config:()=>import("./config-a1b2c3.js"),utils:()=>import("./utils-d4e5f6.js")};`
	got := ExtractScripts(content, "https://shop.example.com/assets/index-XYZ.js")
	want := map[string]bool{
		"https://shop.example.com/assets/config-a1b2c3.js": true,
		"https://shop.example.com/assets/utils-d4e5f6.js":  true,
	}
	if len(got) != len(want) {
		t.Fatalf("expected %d referenced scripts, got %d: %v", len(want), len(got), got)
	}
	for _, u := range got {
		if !want[u] {
			t.Errorf("unexpected URL %q", u)
		}
	}
}

// TestExtractScripts_ExcludesSelfReference proves a bundle mentioning
// its own filename (a //# sourceMappingURL comment, a self-referential
// comment) never gets returned as a "new" file to fetch.
func TestExtractScripts_ExcludesSelfReference(t *testing.T) {
	content := `//# sourceMappingURL=index-XYZ.js.map
console.log("loaded index-XYZ.js");`
	got := ExtractScripts(content, "https://shop.example.com/assets/index-XYZ.js")
	for _, u := range got {
		if u == "https://shop.example.com/assets/index-XYZ.js" {
			t.Errorf("expected the script's own URL to be excluded, got %v", got)
		}
	}
}

// TestExtractScripts_RespectsCap mirrors TestExtract_RespectsCap.
func TestExtractScripts_RespectsCap(t *testing.T) {
	content := ""
	for i := 0; i < maxPerScript+50; i++ {
		content += `"./chunk-` + string(rune('a'+i%26)) + string(rune('0'+i/26)) + `.js"`
	}
	got := ExtractScripts(content, "https://shop.example.com/assets/index.js")
	if len(got) > maxPerScript {
		t.Errorf("expected at most %d candidates, got %d", maxPerScript, len(got))
	}
}

func TestExtractScripts_NextBuildManifestChunksResolveToNextRoot(t *testing.T) {
	// A Next.js _buildManifest lists chunk paths relative to /_next/, not
	// to its own directory. They must resolve to /_next/static/chunks/...,
	// never /_next/static/<buildId>/static/chunks/... (a 404).
	manifestURL := "https://app.example.com/_next/static/BuILDiD123/_buildManifest.js"
	body := `self.__BUILD_MANIFEST={"/home":["static/chunks/pages/home-abc123.js"],"/settings":["static/chunks/pages/settings-def456.js"]};`
	got := ExtractScripts(body, manifestURL)
	want := map[string]bool{
		"https://app.example.com/_next/static/chunks/pages/home-abc123.js":     true,
		"https://app.example.com/_next/static/chunks/pages/settings-def456.js": true,
	}
	for _, u := range got {
		if !want[u] {
			t.Errorf("unexpected/mis-resolved chunk URL: %s", u)
		}
		delete(want, u)
	}
	if len(want) != 0 {
		t.Errorf("missing expected chunk URLs: %v (got %v)", want, got)
	}
}

func TestExtractScripts_OrdinaryRelativeChunkStillResolvesNormally(t *testing.T) {
	// A normal bundle's sibling chunk reference must still resolve against
	// the script's own directory (the Next.js correction must not fire).
	got := ExtractScripts(`import("./vendor-1.js")`, "https://app.example.com/assets/app.js")
	if len(got) != 1 || got[0] != "https://app.example.com/assets/vendor-1.js" {
		t.Errorf("ordinary relative chunk mis-resolved: %v", got)
	}
}
