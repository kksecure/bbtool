package correlate

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"bbtool/internal/htmlform"
	"bbtool/internal/httpcheck"
	"bbtool/internal/httpproxy"
	"bbtool/internal/modules/jwtscan"
	"bbtool/internal/rawreq"
)

const (
	severityCritical = "critical"
)

func httpClient(ctx context.Context) *http.Client {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(ctx, transport)
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type fetchResult struct {
	status  int
	bodyLen int
	body    string
	rawReq  string
}

func fetchWith(ctx context.Context, method, targetURL string, headers map[string]string, form url.Values) (fetchResult, error) {
	var bodyReader io.Reader
	if form != nil {
		bodyReader = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return fetchResult{}, err
	}
	req.Header.Set("User-Agent", "bbtool/0.1 (authorized-scan)")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := httpClient(ctx).Do(req)
	if err != nil {
		return fetchResult{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, httpcheck.CompareCap))
	return fetchResult{status: resp.StatusCode, bodyLen: len(body), body: string(body), rawReq: rawreq.Capture(req)}, nil
}

func rootURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func randSuffix() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func cloneValues(v url.Values) url.Values {
	out := url.Values{}
	for k, vals := range v {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

func closeEnough(a, b int) bool {
	if b == 0 {
		return a == 0
	}
	diff := a - b
	if diff < 0 {
		diff = -diff
	}
	return float64(diff) <= 0.1*float64(b)
}

// ==========================================================================
// Cloud-provider credential validation -- fires once per unique credential
// (reactSecretGlobal, called from EmitSecret), regardless of how many
// assets exist in the scan: these don't depend on the target asset at
// all, they validate directly against the provider's own API. Every
// provider here has a stable, documented contract that itself tells
// apart "valid" from "invalid" unambiguously (a distinct status code
// and/or a distinct JSON/XML shape) -- so unlike a same-site login-
// form/API-key reuse attempt below, no baseline/soft-404 comparison or
// reproduce-twice discipline is needed: the provider IS the oracle.
// ==========================================================================

// Provider identity-endpoint base URLs, as vars (not consts) purely so
// tests can point them at an httptest.Server instead of the real
// internet -- production always uses these real defaults.
var (
	awsSTSBaseURL   = "https://sts.amazonaws.com"
	stripeBaseURL   = "https://api.stripe.com"
	githubBaseURL   = "https://api.github.com"
	slackBaseURL    = "https://slack.com"
	sendGridBaseURL = "https://api.sendgrid.com"
)

func (b *Bus) reactSecretGlobal(ctx context.Context, sig SecretSignal) {
	var check func(context.Context) (ok bool, evidence, rawReq string)
	switch sig.Provider {
	case "aws":
		check = func(ctx context.Context) (bool, string, string) {
			return checkAWS(ctx, sig.Username, sig.Value, awsSTSBaseURL)
		}
	case "stripe":
		check = func(ctx context.Context) (bool, string, string) { return checkStripe(ctx, sig.Value, stripeBaseURL) }
	case "github":
		check = func(ctx context.Context) (bool, string, string) { return checkGitHub(ctx, sig.Value, githubBaseURL) }
	case "slack":
		check = func(ctx context.Context) (bool, string, string) { return checkSlack(ctx, sig.Value, slackBaseURL) }
	case "sendgrid":
		check = func(ctx context.Context) (bool, string, string) {
			return checkSendGrid(ctx, sig.Value, sendGridBaseURL)
		}
	case "gcp_access_token":
		check = func(ctx context.Context) (bool, string, string) {
			return checkGCPAccessToken(ctx, sig.Value, gcpTokenInfoBaseURL)
		}
	case "gcp_service_account_key":
		check = func(ctx context.Context) (bool, string, string) {
			return checkGCPServiceAccountKey(ctx, sig.Value, gcpTokenInfoBaseURL, gcpResourceManagerBaseURL)
		}
	case "azure_managed_identity_token":
		check = func(ctx context.Context) (bool, string, string) {
			return checkAzureManagedIdentityToken(ctx, sig.Value, azureManagementBaseURL)
		}
	case "azure_client_credentials":
		check = func(ctx context.Context) (bool, string, string) {
			return checkAzureClientCredentials(ctx, sig.Username, sig.Value, sig.TenantID, azureLoginBaseURL, azureManagementBaseURL)
		}
	default:
		return // generic_login / generic_apikey have no provider identity endpoint -- only reactSecretOnAsset applies to them
	}
	key := triedKey("cloud", sig.Provider, sig.Value)
	if !b.claim(key) {
		return
	}
	label := providerLabel(sig.Provider)
	b.run(func() {
		b.logf("correlate: validating leaked " + label + " credential (found in " + sig.SourceURL + ") against its own identity API...")
		ok, evidence, rawReq := check(ctx)
		if !ok {
			return
		}
		description := "This " + label + " credential, leaked at " + sig.SourceURL + ", is LIVE: " + evidence +
			". This is not just information disclosure -- the credential grants real access to a " + label + " account."
		if sig.FindingID != 0 {
			b.update(sig.FindingID, severityCritical, description, evidence, true)
			return
		}
		b.persist("correlate:secret-reuse", "Leaked "+label+" credential is live", severityCritical,
			description, evidence, sig.SourceURL, true, rawReq)
	})
}

// providerLabel prettifies a SecretSignal.Provider value for
// human-facing description/log text -- the raw provider string is
// still what drives dedup keys and the switch above, this is display
// only.
func providerLabel(provider string) string {
	switch provider {
	case "aws":
		return "AWS"
	case "gcp_access_token":
		return "GCP"
	case "gcp_service_account_key":
		return "GCP service account"
	case "azure_managed_identity_token":
		return "Azure"
	case "azure_client_credentials":
		return "Azure service principal"
	default:
		return provider
	}
}

var awsArnRe = regexp.MustCompile(`<Arn>([^<]+)</Arn>`)
var awsAccountRe = regexp.MustCompile(`<Account>([^<]+)</Account>`)

func checkAWS(ctx context.Context, accessKeyID, secretKey, baseURL string) (ok bool, evidence, rawReq string) {
	if accessKeyID == "" || secretKey == "" {
		return false, "", ""
	}
	amzDate := awsAmzDate()
	auth := signAWSGetCallerIdentity(accessKeyID, secretKey, amzDate)
	res, err := fetchWith(ctx, http.MethodPost, baseURL+"/", map[string]string{
		"Authorization": auth,
		"X-Amz-Date":    amzDate,
	}, url.Values{"Action": {"GetCallerIdentity"}, "Version": {"2011-06-15"}})
	if err != nil || res.status != http.StatusOK || !strings.Contains(res.body, "GetCallerIdentityResult") {
		return false, "", ""
	}
	arn := "unknown"
	if m := awsArnRe.FindStringSubmatch(res.body); m != nil {
		arn = m[1]
	}
	account := "unknown"
	if m := awsAccountRe.FindStringSubmatch(res.body); m != nil {
		account = m[1]
	}
	return true, "AWS STS GetCallerIdentity confirmed this key is live -- Arn=" + arn + ", Account=" + account, res.rawReq
}

func checkStripe(ctx context.Context, key, baseURL string) (ok bool, evidence, rawReq string) {
	res, err := fetchWith(ctx, http.MethodGet, baseURL+"/v1/account", map[string]string{"Authorization": "Bearer " + key}, nil)
	if err != nil || res.status != http.StatusOK {
		return false, "", ""
	}
	if !strings.Contains(res.body, `"object": "account"`) && !strings.Contains(res.body, `"object":"account"`) {
		return false, "", ""
	}
	return true, "Stripe /v1/account returned a real account object for this key (HTTP 200) rather than the 401 an invalid key gets", res.rawReq
}

func checkGitHub(ctx context.Context, token, baseURL string) (ok bool, evidence, rawReq string) {
	res, err := fetchWith(ctx, http.MethodGet, baseURL+"/user", map[string]string{"Authorization": "token " + token}, nil)
	if err != nil || res.status != http.StatusOK {
		return false, "", ""
	}
	var v struct {
		Login string `json:"login"`
	}
	if json.Unmarshal([]byte(res.body), &v) != nil || v.Login == "" {
		return false, "", ""
	}
	return true, "GitHub /user returned account \"" + v.Login + "\" for this token (HTTP 200) rather than the 401 an invalid token gets", res.rawReq
}

func checkSlack(ctx context.Context, token, baseURL string) (ok bool, evidence, rawReq string) {
	res, err := fetchWith(ctx, http.MethodPost, baseURL+"/api/auth.test", map[string]string{"Authorization": "Bearer " + token}, nil)
	if err != nil {
		return false, "", ""
	}
	var v struct {
		Ok   bool   `json:"ok"`
		User string `json:"user"`
		Team string `json:"team"`
	}
	// Slack's own API convention: always HTTP 200, real pass/fail is the
	// "ok" JSON field -- unambiguous either way, not a status-code check.
	if json.Unmarshal([]byte(res.body), &v) != nil || !v.Ok {
		return false, "", ""
	}
	return true, "Slack auth.test confirmed this token is live -- user=" + v.User + ", team=" + v.Team, res.rawReq
}

func checkSendGrid(ctx context.Context, key, baseURL string) (ok bool, evidence, rawReq string) {
	res, err := fetchWith(ctx, http.MethodGet, baseURL+"/v3/user/account", map[string]string{"Authorization": "Bearer " + key}, nil)
	if err != nil || res.status != http.StatusOK {
		return false, "", ""
	}
	var v struct {
		Type string `json:"type"`
	}
	if json.Unmarshal([]byte(res.body), &v) != nil || v.Type == "" {
		return false, "", ""
	}
	return true, "SendGrid /v3/user/account returned a real account (type=" + v.Type + ") for this key (HTTP 200) rather than the 401 an invalid key gets", res.rawReq
}

// ==========================================================================
// Same-host credential/API-key reuse -- host-scoped (see EmitSecret's own
// doc comment for why): a database or application password leaked on
// one host has no reason to work on an unrelated one, so this never
// crosses host boundaries the way JWT replay deliberately does below.
// ==========================================================================

// usernameFieldNeedles mirrors sqliauthbypass's/nosqli's own identical
// list -- the same generic "which input is the username field" problem,
// kept as its own small copy per this project's existing convention of
// each module owning its own copy rather than a shared cross-module
// export for a five-line heuristic.
var usernameFieldNeedles = []string{"email", "username", "user", "login", "uid"}

// formStillPresent is the same login-form-disappeared oracle
// sqliauthbypass.looksLikeLoginFormStillPresent/authcrawl/nosqli already
// use: a login attempt that actually succeeded takes the user somewhere
// that no longer has a password field on it.
func formStillPresent(body string) bool {
	for _, f := range htmlform.Parse(body) {
		if f.HasInputType("password") {
			return true
		}
	}
	return false
}

// buildLoginFormValues fills every field of form with a synthetic
// value EXCEPT the password field (set to password) and the first
// plausible username/email field (set to username) -- returns nil
// values if form has no password field or no recognizable username
// field, the same precondition DetectLoginForm-style checks elsewhere
// in this project require before ever submitting anything.
func buildLoginFormValues(form *htmlform.Form, username, password string) (values url.Values, passwordField string) {
	pwFields := form.InputsOfType("password")
	if len(pwFields) == 0 {
		return nil, ""
	}
	passwordField = pwFields[0].Name
	var userField string
	for _, in := range form.Inputs {
		lname := strings.ToLower(in.Name)
		for _, needle := range usernameFieldNeedles {
			if strings.Contains(lname, needle) {
				userField = in.Name
				break
			}
		}
		if userField != "" {
			break
		}
	}
	if userField == "" {
		return nil, ""
	}
	values = url.Values{}
	for _, in := range form.Inputs {
		switch in.Name {
		case passwordField:
			values.Set(in.Name, password)
		case userField:
			values.Set(in.Name, username)
		default:
			values.Set(in.Name, in.SyntheticValue())
		}
	}
	return values, passwordField
}

func (b *Bus) reactSecretOnAsset(ctx context.Context, sig SecretSignal, asset AssetSignal) {
	switch {
	case sig.Provider == "generic_login" && asset.Kind == KindLoginForm && asset.Form != nil:
		b.tryGenericLogin(ctx, sig, asset)
	case sig.Provider == "generic_apikey" && asset.Kind == KindAPIEndpoint:
		b.tryGenericAPIKey(ctx, sig, asset)
	}
}

// tryGenericLogin submits a leaked username/password pair to a
// discovered login form, using the exact same discipline
// sqliauthbypass.TestLoginBypass already established as this project's
// standard for "did a login attempt actually succeed": a wrong-
// credentials baseline must show the form still present, the real
// attempt must make it disappear, AND a FRESH wrong-credentials re-
// check (sent right after, not a stale pre-attempt snapshot) must show
// the form present again -- ruling out an account-lockout/rate-limit
// policy or a WAF interstitial that would make the form "disappear" for
// ANY submission at that point, not just this one.
func (b *Bus) tryGenericLogin(ctx context.Context, sig SecretSignal, asset AssetSignal) {
	actionURL, err := asset.Form.ResolveAction(asset.URL)
	if err != nil {
		return
	}
	values, passwordField := buildLoginFormValues(asset.Form, sig.Username, sig.Value)
	if values == nil {
		return
	}
	method := strings.ToUpper(strings.TrimSpace(asset.Form.Method))
	if method == "" {
		method = http.MethodPost
	}
	key := triedKey("login", sig.Value, sig.Username, actionURL)
	if !b.claim(key) {
		return
	}
	b.run(func() {
		b.logf("correlate: trying leaked credential (found in " + sig.SourceURL + ") against login form " + actionURL + "...")

		wrongValues := cloneValues(values)
		wrongValues.Set(passwordField, "bbtool-wrong-"+randSuffix())
		baseline, err := fetchWith(ctx, method, actionURL, nil, wrongValues)
		if err != nil || !formStillPresent(baseline.body) {
			return // can't distinguish wrong-vs-right on this form at all
		}

		real, err := fetchWith(ctx, method, actionURL, nil, values)
		if err != nil || formStillPresent(real.body) {
			return // the leaked credential didn't get past this login
		}

		freshWrong, err := fetchWith(ctx, method, actionURL, nil, wrongValues)
		if err != nil || !formStillPresent(freshWrong.body) {
			return // lockout/WAF noise triggered mid-sequence, not a real signal -- see sqliauthbypass's identical concern
		}

		evidence := "Wrong-credentials baseline: login form still present. Leaked credential (username " + sig.Username +
			"): login form disappeared. Fresh wrong-credentials re-check immediately after: login form present again."
		description := "The leaked credential found at " + sig.SourceURL + " successfully logs into " + actionURL +
			" -- confirmed by the login form disappearing only for this credential, not for a wrong-password control or a fresh re-check of that control."
		if sig.FindingID != 0 {
			b.update(sig.FindingID, severityCritical, description, evidence, true)
			return
		}
		b.persist("correlate:secret-reuse", "Leaked credential grants login access", severityCritical,
			description, evidence, actionURL, true, real.rawReq)
	})
}

// tryGenericAPIKey tries a leaked API-key-shaped value as both common
// bearer conventions against a discovered API endpoint, requiring a
// genuine 401/403 (no-auth) -> 200 (with-key) status transition AND a
// body that doesn't resemble this host's own soft-404/catch-all page
// (httpcheck.ResemblesBaseline, the same check forbiddenbypass uses) --
// reproduced once before trusting it, guarding against a flaky endpoint
// that intermittently 200s regardless of credentials.
func (b *Bus) tryGenericAPIKey(ctx context.Context, sig SecretSignal, asset AssetSignal) {
	key := triedKey("apikey", sig.Value, asset.URL)
	if !b.claim(key) {
		return
	}
	b.run(func() {
		noAuth, err := fetchWith(ctx, http.MethodGet, asset.URL, nil, nil)
		if err != nil || (noAuth.status != http.StatusUnauthorized && noAuth.status != http.StatusForbidden) {
			return // only meaningful against an endpoint that was actually gated
		}
		b.logf("correlate: trying leaked API key (found in " + sig.SourceURL + ") against " + asset.URL + "...")

		attempt := func() (fetchResult, string, bool) {
			if r, err := fetchWith(ctx, http.MethodGet, asset.URL, map[string]string{"Authorization": "Bearer " + sig.Value}, nil); err == nil && r.status == http.StatusOK {
				return r, "Authorization: Bearer", true
			}
			if r, err := fetchWith(ctx, http.MethodGet, asset.URL, map[string]string{"X-API-Key": sig.Value}, nil); err == nil && r.status == http.StatusOK {
				return r, "X-API-Key", true
			}
			return fetchResult{}, "", false
		}

		withKey, headerUsed, ok := attempt()
		if !ok {
			return
		}
		client := httpClient(ctx)
		soft404 := httpcheck.FetchBaseline(ctx, client, rootURL(asset.URL))
		if httpcheck.ResemblesBaseline(withKey.bodyLen, withKey.body, soft404) {
			return
		}
		// Reproduce once with the header that worked.
		withKey2, _, ok2 := attempt()
		if !ok2 || httpcheck.ResemblesBaseline(withKey2.bodyLen, withKey2.body, soft404) {
			return
		}

		evidence := "No credentials: HTTP " + itoaStatus(noAuth.status) + ". With leaked key (" + headerUsed + "): HTTP 200, reproduced on a second independent request, body doesn't match this host's own not-found page."
		description := asset.URL + " rejects unauthenticated requests but accepts the leaked API key found at " + sig.SourceURL + " (as " + headerUsed + ") -- confirmed real access, not just a soft-404/catch-all page."
		if sig.FindingID != 0 {
			b.update(sig.FindingID, severityCritical, description, evidence, true)
			return
		}
		b.persist("correlate:secret-reuse", "Leaked API key grants access to a protected endpoint", severityCritical,
			description, evidence, asset.URL, true, withKey2.rawReq)
	})
}

func itoaStatus(status int) string {
	if status == 0 {
		return "(request failed)"
	}
	return strconv.Itoa(status) + " " + http.StatusText(status)
}

// ==========================================================================
// JWT secret cross-replay -- deliberately scan-wide, not host-scoped: a
// shared JWT HMAC secret across microservices/subdomains is exactly the
// high-impact real-world case a single-host scope (jwtscan's own) can
// never reach on its own.
// ==========================================================================

// reactJWTOnAsset forges a token using jwtSig's cracked secret (re-
// signing the SAME original header/claims via jwtscan.Resign -- proving
// the secret works elsewhere is the point, not guessing at a new
// privilege escalation on a host jwtscan never actually visited) and
// replays it against asset.URL. Confirmation mirrors forbiddenbypass's
// own discipline rather than jwtscan's (which requires a known-good
// token from the SAME host to build its baseline -- not available here,
// since this asset was never the one the secret was cracked from): a
// genuinely gated endpoint (no-token request differs from a random-
// nonexistent-path baseline) that starts returning DIFFERENT, non-soft-
// 404 content once the forged token is attached, reproduced on a second
// independent request.
func (b *Bus) reactJWTOnAsset(ctx context.Context, jwtSig JWTSecretSignal, asset AssetSignal) {
	if asset.URL == "" || (asset.Kind != KindPage && asset.Kind != KindAPIEndpoint && asset.Kind != KindGraphQLEndpoint) {
		return
	}
	key := triedKey("jwt", jwtSig.Secret, asset.URL)
	if !b.claim(key) {
		return
	}
	forged, err := jwtscan.Resign(jwtSig.Header, jwtSig.Payload, jwtSig.Secret)
	if err != nil {
		return
	}
	b.run(func() {
		client := httpClient(ctx)
		noToken, err := fetchWith(ctx, http.MethodGet, asset.URL, nil, nil)
		if err != nil {
			return
		}
		soft404 := httpcheck.FetchBaseline(ctx, client, rootURL(asset.URL))
		b.logf("correlate: replaying JWT forged with a secret cracked at " + jwtSig.OriginHost + " against " + asset.URL + "...")

		attempt := func() (fetchResult, bool) {
			r, err := fetchWith(ctx, http.MethodGet, asset.URL, map[string]string{"Authorization": "Bearer " + forged}, nil)
			if err != nil {
				return fetchResult{}, false
			}
			return r, true
		}

		withToken, ok := attempt()
		if !ok || !jwtReplayLooksDifferent(noToken, withToken, soft404) {
			return
		}
		withToken2, ok2 := attempt()
		if !ok2 || !jwtReplayLooksDifferent(noToken, withToken2, soft404) {
			return // didn't reproduce on a fresh, independent request -- don't trust the one-off result
		}

		evidence := "No token: HTTP " + itoaStatus(noToken.status) + ", " + strconv.Itoa(noToken.bodyLen) + " byte body. " +
			"Forged token (secret cracked at " + jwtSig.OriginHost + "): HTTP " + itoaStatus(withToken2.status) + ", " + strconv.Itoa(withToken2.bodyLen) +
			" byte body, reproduced on a second independent request, doesn't match this host's own not-found page."
		description := asset.URL + " accepts a token forged with the JWT signing secret cracked at " + jwtSig.OriginHost +
			" -- this secret is shared across hosts, so cracking it anywhere in this scan compromises every endpoint that trusts it."
		b.persist("correlate:jwt-replay", "Cracked JWT secret accepted on another host/endpoint", severityCritical,
			description, evidence, asset.URL, true, withToken2.rawReq)
	})
}

// jwtReplayLooksDifferent reports whether withToken looks like a
// genuinely different, non-soft-404 response compared to both the
// no-token baseline and a random-nonexistent-path baseline on the same
// host -- the same three-way discipline forbiddenbypass uses, adapted
// here since (unlike jwtscan's own single-host replay) there is no
// known-good "real token" baseline available for an asset the secret
// was never originally cracked against.
func jwtReplayLooksDifferent(noToken, withToken fetchResult, soft404 httpcheck.Baseline) bool {
	if withToken.bodyLen == 0 {
		return false
	}
	// A WAF/edge block page or a client-redirect interstitial commonly
	// comes back as a substantial, distinct-looking body that neither
	// resembles soft404 nor matches noToken -- without this guard,
	// EITHER would already satisfy both checks below and get reported as
	// "the forged token was accepted", a false Critical "cracked secret
	// compromises another host" claim. See httpcheck.LooksLikeBlockPage's
	// own doc comment (expanded 2026-10-19 after a live Cloudflare
	// interstitial false-positived a different oracle this same evening)
	// and httpcheck.LooksPresentAgainstBaselines, which already applies
	// this exact guard for its own callers -- reused directly here rather
	// than switching to that wrapper wholesale, since its status-code
	// allowlist (200/401/403 only) is narrower than a genuinely
	// successful JWT replay can legitimately be (e.g. a 302 to a
	// dashboard).
	if httpcheck.LooksLikeBlockPage(withToken.body) || httpcheck.LooksLikeClientRedirect(withToken.body) {
		return false
	}
	if httpcheck.ResemblesBaseline(withToken.bodyLen, withToken.body, soft404) {
		return false
	}
	if withToken.status == noToken.status && closeEnough(withToken.bodyLen, noToken.bodyLen) {
		return false
	}
	return true
}
