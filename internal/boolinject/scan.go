package boolinject

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"bbtool/internal/htmlform"
	"bbtool/internal/httpproxy"
	"bbtool/internal/modules/apischema"
	"bbtool/internal/oracle"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const maxGuessedParams = 4

// GuessedParamNames are injected as query parameters even when the page
// exposes none of them -- a search/directory parameter is frequently
// undocumented. Shared default; a caller may pass its own.
var GuessedParamNames = []string{"search", "q", "user", "username"}

// Hit is one confirmed boolean injection, with everything a caller needs
// to build its own module-specific Finding.
type Hit struct {
	ParamName  string
	PointLabel string // "query parameter" or "form field"
	Template   string // the confirming template's Name
	URL        string
	RawRequest string
}

// Scan discovers boolean-injection points on a page -- its query
// parameters (existing + guessed) and its HTML <form> text/search/email
// fields -- and runs the gated oracle (Confirm) on each with the given
// templates. It never injects into password/credential fields (wrong
// surface, and avoids overwriting the logged-in account's own creds).
func Scan(ctx context.Context, client *http.Client, pageURL, body string, templates []Template, guessedParams []string, onAttempt func(string)) []Hit {
	if client == nil {
		client = newClient(ctx)
	}
	if guessedParams == nil {
		guessedParams = GuessedParamNames
	}
	u, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}

	var out []Hit

	// --- query parameters (existing + guessed) ---
	seen := map[string]bool{}
	var params []string
	for name := range u.Query() {
		if !seen[name] {
			seen[name] = true
			params = append(params, name)
		}
	}
	guessed := 0
	for _, name := range guessedParams {
		if guessed >= maxGuessedParams || seen[name] {
			continue
		}
		seen[name] = true
		params = append(params, name)
		guessed++
	}
	for _, name := range params {
		if ctx.Err() != nil {
			return out
		}
		fetch, rawOf := queryFetcher(client, u, name)
		if tmpl, ok := Confirm(ctx, fetch, templates, onAttempt); ok {
			out = append(out, Hit{ParamName: name, PointLabel: "query parameter", Template: tmpl, URL: pageURL, RawRequest: rawOf()})
		}
	}

	// --- form text/search/email fields ---
	for _, form := range htmlform.Parse(body) {
		actionURL, err := form.ResolveAction(pageURL)
		if err != nil {
			continue
		}
		baseline := map[string]string{}
		var targets []string
		for _, in := range form.Inputs {
			if in.Name == "" {
				continue
			}
			baseline[in.Name] = in.SyntheticValue()
			switch in.Type {
			case "text", "search", "email", "":
				if !in.IsCredentialField() {
					targets = append(targets, in.Name)
				}
			}
		}
		if name, value, ok := form.SubmitFieldValue(); ok {
			baseline[name] = value
		}
		method := strings.ToUpper(form.Method)
		if method == "" {
			method = http.MethodGet
		}
		for _, name := range targets {
			if ctx.Err() != nil {
				return out
			}
			fetch, rawOf := formFetcher(client, actionURL, method, baseline, name)
			if tmpl, ok := Confirm(ctx, fetch, templates, onAttempt); ok {
				out = append(out, Hit{ParamName: name, PointLabel: "form field", Template: tmpl, URL: actionURL, RawRequest: rawOf()})
			}
		}
	}
	return out
}

// ScanAPIEndpoint runs the same gated oracle against a JSON/REST API
// endpoint's request-body fields and query parameters, the surface Scan
// (HTML pages + <form>s) never reaches. Modern LDAP/XPath back-ends are
// almost always fronted by a JSON login/search API (POST /api/login
// {"username":...}), so without this the two modules would miss their
// single most common real-world injection point. Mirrors
// blindsqli.TestAPIEndpoint: a GET endpoint is skipped (its query string
// is already fed back through the ordinary crawl via
// apischema.FuzzableURLs); credential-shaped fields are excluded by
// apischema.BaselineParams exactly as every other TestAPIEndpoint does.
func ScanAPIEndpoint(ctx context.Context, client *http.Client, baseURL string, ep apischema.Endpoint, templates []Template, onAttempt func(string)) []Hit {
	fullURL, err := apischema.ResolveURL(baseURL, ep)
	if err != nil {
		return nil
	}
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method == "" || method == http.MethodGet {
		return nil
	}
	if client == nil {
		client = newClient(ctx)
	}
	queryNames, bodyNames, baselineQuery, baselineBody := apischema.BaselineParams(ep)

	var out []Hit
	for _, name := range queryNames {
		if ctx.Err() != nil {
			return out
		}
		fetch, rawOf := apiFetcher(client, method, fullURL, baselineQuery, baselineBody, "query", name)
		if tmpl, ok := Confirm(ctx, fetch, templates, onAttempt); ok {
			out = append(out, Hit{ParamName: name, PointLabel: "API query parameter", Template: tmpl, URL: fullURL, RawRequest: rawOf()})
		}
	}
	for _, name := range bodyNames {
		if ctx.Err() != nil {
			return out
		}
		fetch, rawOf := apiFetcher(client, method, fullURL, baselineQuery, baselineBody, "body", name)
		if tmpl, ok := Confirm(ctx, fetch, templates, onAttempt); ok {
			out = append(out, Hit{ParamName: name, PointLabel: "API JSON field", Template: tmpl, URL: fullURL, RawRequest: rawOf()})
		}
	}
	return out
}

// apiFetcher builds a Fetch that reissues the endpoint with every
// baseline field held constant and exactly one -- kind+name -- carrying
// the probe value (query param or JSON body field).
func apiFetcher(client *http.Client, method, fullURL string, baselineQuery, baselineBody map[string]string, kind, name string) (Fetch, func() string) {
	var lastRaw string
	f := func(ctx context.Context, value string) (oracle.Sample, error) {
		u, err := url.Parse(fullURL)
		if err != nil {
			return oracle.Sample{}, err
		}
		if len(baselineQuery) > 0 || kind == "query" {
			vals := url.Values{}
			for k, v := range baselineQuery {
				vals.Set(k, v)
			}
			if kind == "query" {
				vals.Set(name, value)
			}
			u.RawQuery = vals.Encode()
		}
		var body string
		if len(baselineBody) > 0 || kind == "body" {
			fields := make(map[string]string, len(baselineBody)+1)
			for k, v := range baselineBody {
				fields[k] = v
			}
			if kind == "body" {
				fields[name] = value
			}
			raw, jerr := json.Marshal(fields)
			if jerr != nil {
				return oracle.Sample{}, jerr
			}
			body = string(raw)
		}
		s, raw, err := doJSON(ctx, client, method, u.String(), body)
		lastRaw = raw
		return s, err
	}
	return f, func() string { return lastRaw }
}

func doJSON(ctx context.Context, client *http.Client, method, target, body string) (oracle.Sample, string, error) {
	var reqBody io.Reader
	if body != "" {
		reqBody = bytes.NewReader([]byte(body))
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reqBody)
	if err != nil {
		return oracle.Sample{}, "", err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	raw := rawreq.Capture(req)
	if err != nil {
		return oracle.Sample{}, raw, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return oracle.Sample{Status: resp.StatusCode, Body: string(b)}, raw, nil
}

func newClient(ctx context.Context) *http.Client {
	transport := &http.Transport{}
	httpproxy.Apply(ctx, transport)
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: ratelimit.WrapTransport(ctx, transport),
	}
}

// queryFetcher returns a Fetch that sets query parameter name to the
// probe value plus a closure returning the last request's raw bytes.
func queryFetcher(client *http.Client, u *url.URL, name string) (Fetch, func() string) {
	var lastRaw string
	f := func(ctx context.Context, value string) (oracle.Sample, error) {
		vals := url.Values{}
		for k, vs := range u.Query() {
			vals[k] = append([]string(nil), vs...)
		}
		vals.Set(name, value)
		tu := *u
		tu.RawQuery = vals.Encode()
		s, raw, err := do(ctx, client, http.MethodGet, tu.String(), "")
		lastRaw = raw
		return s, err
	}
	return f, func() string { return lastRaw }
}

func formFetcher(client *http.Client, actionURL, method string, baseline map[string]string, name string) (Fetch, func() string) {
	var lastRaw string
	f := func(ctx context.Context, value string) (oracle.Sample, error) {
		vals := url.Values{}
		for k, v := range baseline {
			vals.Set(k, v)
		}
		vals.Set(name, value)
		var s oracle.Sample
		var raw string
		var err error
		if method == http.MethodPost {
			s, raw, err = do(ctx, client, http.MethodPost, actionURL, vals.Encode())
		} else {
			uu, perr := url.Parse(actionURL)
			if perr != nil {
				return oracle.Sample{}, perr
			}
			uu.RawQuery = vals.Encode()
			s, raw, err = do(ctx, client, http.MethodGet, uu.String(), "")
		}
		lastRaw = raw
		return s, err
	}
	return f, func() string { return lastRaw }
}

func do(ctx context.Context, client *http.Client, method, target, body string) (oracle.Sample, string, error) {
	var reqBody io.Reader
	if body != "" {
		reqBody = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reqBody)
	if err != nil {
		return oracle.Sample{}, "", err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := client.Do(req)
	raw := rawreq.Capture(req)
	if err != nil {
		return oracle.Sample{}, raw, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return oracle.Sample{Status: resp.StatusCode, Body: string(b)}, raw, nil
}
