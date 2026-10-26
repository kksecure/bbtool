// Live credential verification: turning a shape-matched secret (from
// ClassifySensitiveContent or any of its own callers) into a
// concretely-proven live compromise, or a confirmed dead one, by asking
// the credential's OWN vendor -- never the scanned target -- whether it
// currently authenticates. Every check here is a single, non-retried,
// read-only "who am I" call against the vendor's own identity/
// introspection endpoint (GitHub's /user, Slack's auth.test, Stripe's
// /v1/balance, SendGrid's /v3/scopes, npm's /-/npm/v1/user) -- never an
// action endpoint, so verification itself can never cause harm. A Slack
// INCOMING WEBHOOK URL is deliberately excluded from this file entirely:
// the only way to "verify" one is to POST to it, which actually sends a
// real message to the channel it's bound to -- a destructive side
// effect this tool must never cause just to confirm a finding.
//
// Before this, every match from ClassifySensitiveContent was reported
// as a confirmed Exploited:true finding on SHAPE ALONE -- a real
// credential-looking string, but never proven to actually still work.
// That's a real false-positive source (a rotated/revoked/example key
// scattered across docs, tests, or old commits looks identical to a
// live one by shape) and a real under-proof source (a genuinely live
// key gets reported with no stronger evidence than "this looks like a
// key"). This file exists to close both gaps, following the same
// "always validate against something real" principle this codebase
// already applies via Burp Collaborator OOB confirmation, headless XSS
// execution verification, and auto-fired sqlmap.
package httpcheck

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"
)

// VerifyStatus is the outcome of trying to live-verify a matched
// credential.
type VerifyStatus int

const (
	// VerifyNotApplicable means the evidence text contained no shape
	// this file knows how to safely verify (a private key block, a SQL
	// dump, a Slack webhook URL, an AWS key alone with no paired
	// secret, ...) -- callers must leave severity/Exploited exactly as
	// they were already about to report it.
	VerifyNotApplicable VerifyStatus = iota
	// VerifyInconclusive means a verifier exists for this shape but
	// didn't get a trustworthy answer this time (network error,
	// timeout, vendor rate limit, unexpected response shape) -- NEVER
	// treated as proof either way, the same "one volatile sample proves
	// nothing" reasoning already applied elsewhere in this codebase
	// (see the timing-check and SSRF baseline-volatility fixes) --
	// callers must leave severity/Exploited exactly as they were
	// already about to report it.
	VerifyInconclusive
	// VerifyLive means the vendor's own API positively confirmed this
	// exact credential authenticates right now.
	VerifyLive
	// VerifyDead means the vendor's own API positively confirmed this
	// credential does NOT authenticate (revoked/rotated/expired/never
	// real) -- a definitive false positive, not a lower-confidence
	// guess.
	VerifyDead
)

// LiveVerifyResult is the outcome of VerifyEvidence.
type LiveVerifyResult struct {
	Status   VerifyStatus
	Evidence string // the vendor's own confirmation detail, set only when Status == VerifyLive
}

// verifyHTTPClient is deliberately its own client, never a per-scan/
// per-target one (which may be routed through a user-configured proxy
// meant for traffic TO THE SCANNED TARGET). Every request here goes
// straight to the credential's own vendor, never to the target, so it
// must never inherit the target's proxy/TLS settings. A short, fixed,
// non-retried timeout: this is one request to a normally-fast,
// well-provisioned vendor API, not a flaky target under test -- a slow
// answer is exactly what VerifyInconclusive exists for.
var verifyHTTPClient = &http.Client{Timeout: 8 * time.Second}

// Endpoint bases are package-level vars, not inlined string literals,
// so tests can point them at an httptest server instead of the real
// vendor -- live-verification tests must never make real network calls
// against real vendor APIs.
var (
	stripeBalanceURL  = "https://api.stripe.com/v1/balance"
	githubUserURL     = "https://api.github.com/user"
	slackAuthTestURL  = "https://slack.com/api/auth.test"
	sendgridScopesURL = "https://api.sendgrid.com/v3/scopes"
	npmUserURL        = "https://registry.npmjs.org/-/npm/v1/user"
)

var (
	stripeKeyRe   = regexp.MustCompile(`\b(?:sk|rk)_live_[0-9a-zA-Z]{10,}\b`)
	githubTokenRe = regexp.MustCompile(`\b(?:ghp_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{60,})\b`)
	slackTokenRe  = regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)
	sendgridKeyRe = regexp.MustCompile(`\bSG\.[0-9A-Za-z_\-]{16,}\.[0-9A-Za-z_\-]{16,}\b`)
	npmTokenRe    = regexp.MustCompile(`\bnpm_[0-9A-Za-z]{30,}\b`)
)

// HasVerifiableCredentialShape is a cheap, pure, no-I/O pre-check so a
// caller can decide whether VerifyEvidence is even worth calling
// (VerifyEvidence makes a real network request) without paying for a
// goroutine/context for the overwhelming majority of findings that will
// never match any of these shapes.
func HasVerifiableCredentialShape(evidence string) bool {
	return stripeKeyRe.MatchString(evidence) || githubTokenRe.MatchString(evidence) ||
		slackTokenRe.MatchString(evidence) || sendgridKeyRe.MatchString(evidence) ||
		npmTokenRe.MatchString(evidence)
}

// VerifyEvidence looks for a known, safely-verifiable vendor-token shape
// anywhere inside evidence (the raw matched secret text a finding is
// about to be, or already was, reported with -- may be a bare token or
// a whole ".env"-style "NAME=value" line; either way the token
// substring itself is extracted and checked) and, if found, makes
// exactly ONE safe, read-only call to that vendor's own API to check
// whether it currently authenticates.
func VerifyEvidence(ctx context.Context, evidence string) LiveVerifyResult {
	switch {
	case stripeKeyRe.MatchString(evidence):
		return verifyStripeKey(ctx, stripeKeyRe.FindString(evidence))
	case githubTokenRe.MatchString(evidence):
		return verifyGitHubToken(ctx, githubTokenRe.FindString(evidence))
	case slackTokenRe.MatchString(evidence):
		return verifySlackToken(ctx, slackTokenRe.FindString(evidence))
	case sendgridKeyRe.MatchString(evidence):
		return verifySendGridKey(ctx, sendgridKeyRe.FindString(evidence))
	case npmTokenRe.MatchString(evidence):
		return verifyNpmToken(ctx, npmTokenRe.FindString(evidence))
	default:
		return LiveVerifyResult{Status: VerifyNotApplicable}
	}
}

func doVerifyRequest(ctx context.Context, method, url, authHeader string) (status int, body []byte, err error) {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return 0, nil, err
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	resp, err := verifyHTTPClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ = io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, body, nil
}

func verifyStripeKey(ctx context.Context, key string) LiveVerifyResult {
	status, body, err := doVerifyRequest(ctx, http.MethodGet, stripeBalanceURL, "Bearer "+key)
	if err != nil {
		return LiveVerifyResult{Status: VerifyInconclusive}
	}
	switch status {
	case 200:
		var parsed struct {
			Livemode bool `json:"livemode"`
		}
		_ = json.Unmarshal(body, &parsed)
		mode := "test"
		if parsed.Livemode {
			mode = "LIVE"
		}
		return LiveVerifyResult{Status: VerifyLive, Evidence: "Stripe's own API confirmed this key is currently active (GET /v1/balance -> 200 OK, mode: " + mode + ")."}
	case 401:
		return LiveVerifyResult{Status: VerifyDead}
	default:
		return LiveVerifyResult{Status: VerifyInconclusive}
	}
}

func verifyGitHubToken(ctx context.Context, token string) LiveVerifyResult {
	// GitHub's REST API accepts "token <PAT>" for both classic (ghp_)
	// and fine-grained (github_pat_) personal access tokens.
	status, body, err := doVerifyRequest(ctx, http.MethodGet, githubUserURL, "token "+token)
	if err != nil {
		return LiveVerifyResult{Status: VerifyInconclusive}
	}
	switch status {
	case 200:
		var parsed struct {
			Login string `json:"login"`
		}
		_ = json.Unmarshal(body, &parsed)
		who := parsed.Login
		if who == "" {
			who = "(login not returned)"
		}
		return LiveVerifyResult{Status: VerifyLive, Evidence: "GitHub's own API confirmed this token is currently active (GET /user -> 200 OK, authenticated as: " + who + ")."}
	case 401:
		return LiveVerifyResult{Status: VerifyDead}
	default:
		return LiveVerifyResult{Status: VerifyInconclusive}
	}
}

func verifySlackToken(ctx context.Context, token string) LiveVerifyResult {
	// auth.test is Slack's own official, documented, side-effect-free
	// way to check whether a token is valid -- unlike a Slack incoming
	// webhook URL (deliberately never verified, see this file's doc
	// comment), this is a real API token, and POSTing to auth.test sends
	// no message and changes no state.
	status, body, err := doVerifyRequest(ctx, http.MethodPost, slackAuthTestURL, "Bearer "+token)
	if err != nil {
		return LiveVerifyResult{Status: VerifyInconclusive}
	}
	if status != 200 {
		return LiveVerifyResult{Status: VerifyInconclusive}
	}
	// Slack's API convention: HTTP 200 is returned regardless of
	// validity, with the real outcome carried in the JSON "ok" field --
	// the HTTP status alone tells us nothing here.
	var parsed struct {
		OK    bool   `json:"ok"`
		Team  string `json:"team"`
		User  string `json:"user"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return LiveVerifyResult{Status: VerifyInconclusive}
	}
	if parsed.OK {
		return LiveVerifyResult{Status: VerifyLive, Evidence: fmt.Sprintf("Slack's own API confirmed this token is currently active (auth.test -> ok:true, team: %s, user: %s).", parsed.Team, parsed.User)}
	}
	switch parsed.Error {
	case "invalid_auth", "token_revoked", "account_inactive", "token_expired":
		return LiveVerifyResult{Status: VerifyDead}
	default:
		// missing_scope, rate_limited (unlikely on auth.test but not
		// worth trusting), or anything else undocumented -- inconclusive
		// rather than assuming either way.
		return LiveVerifyResult{Status: VerifyInconclusive}
	}
}

func verifySendGridKey(ctx context.Context, key string) LiveVerifyResult {
	status, body, err := doVerifyRequest(ctx, http.MethodGet, sendgridScopesURL, "Bearer "+key)
	if err != nil {
		return LiveVerifyResult{Status: VerifyInconclusive}
	}
	switch status {
	case 200:
		var parsed struct {
			Scopes []string `json:"scopes"`
		}
		_ = json.Unmarshal(body, &parsed)
		return LiveVerifyResult{Status: VerifyLive, Evidence: fmt.Sprintf("SendGrid's own API confirmed this key is currently active (GET /v3/scopes -> 200 OK, %d scope(s) granted).", len(parsed.Scopes))}
	case 401, 403:
		return LiveVerifyResult{Status: VerifyDead}
	default:
		return LiveVerifyResult{Status: VerifyInconclusive}
	}
}

func verifyNpmToken(ctx context.Context, token string) LiveVerifyResult {
	status, body, err := doVerifyRequest(ctx, http.MethodGet, npmUserURL, "Bearer "+token)
	if err != nil {
		return LiveVerifyResult{Status: VerifyInconclusive}
	}
	switch status {
	case 200:
		var parsed struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(body, &parsed)
		who := parsed.Name
		if who == "" {
			who = "(name not returned)"
		}
		return LiveVerifyResult{Status: VerifyLive, Evidence: "npm's own registry API confirmed this token is currently active (GET /-/npm/v1/user -> 200 OK, user: " + who + ")."}
	case 401, 403:
		return LiveVerifyResult{Status: VerifyDead}
	default:
		return LiveVerifyResult{Status: VerifyInconclusive}
	}
}
