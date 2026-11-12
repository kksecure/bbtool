// Package captcha is bbtool's generic CAPTCHA-solving client. It exists
// for one concrete, recurring problem: a target whose login (or any gate
// on the path to the real attack surface) sits behind a challenge a
// headless browser cannot clear on its own -- most importantly a
// Cloudflare Turnstile widget, which refuses to issue a token to an
// automated browser no matter how well it's disguised, so neither a
// coordinate-click nor browser stealth can get past a hardened one.
//
// The industry-standard way through such a widget is a solving service:
// you hand it the widget's sitekey and the page URL, it produces a valid
// response token (via its own browser/human farm), and you inject that
// token into the page exactly as a real solve would. This package is the
// client for that exchange, provider-agnostic behind the Solver interface
// so a scan can use whichever service the operator has an account with
// (2Captcha and CapSolver implemented; both share the createTask/
// getTaskResult polling shape, so a third is a small addition).
//
// It is strictly opt-in: a Solver only exists when the operator supplies
// a provider + API key (via scan config or the BBTOOL_CAPTCHA_* env
// vars). With none configured, callers get a nil Solver and fall back to
// their existing best-effort behavior -- bbtool never silently signs a
// target up to a paid third-party service.
package captcha

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Request describes one CAPTCHA to solve.
// SiteKey and PageURL are mandatory; the rest are the extra values a
// Cloudflare *Challenge* page (as opposed to a plain standalone widget on
// a login form) passes to turnstile.render and which the solver needs to
// reproduce a token the backend will accept. They are read off the live
// widget when present and left empty otherwise -- a standalone widget
// needs only SiteKey + PageURL.
type Request struct {
	// Type selects which CAPTCHA this is -- the provider maps it to the
	// right task shape. Defaults to Turnstile when empty (backward compat).
	Type     Type
	SiteKey  string
	PageURL  string
	Action   string // turnstile.render "action" / data-action; reCAPTCHA v3 action
	CData    string // turnstile.render "cData" / the widget's data-cdata
	PageData string // turnstile.render "chlPageData" (challenge pages only)
	// MinScore is the reCAPTCHA v3 minimum score to request (0.1-0.9);
	// ignored for every other type. Zero means the provider default.
	MinScore float64
	// Proxy, when set, is forwarded to the solver so the token is minted
	// through the same egress IP the eventual request will use (some
	// deployments bind the token to the solving IP). Shape:
	// "type:host:port" or "type:host:port:user:pass" (type = http/
	// socks4/socks5). Empty means use the provider's proxyless task type.
	Proxy string
}

// Type is the kind of CAPTCHA to solve. The Turnstile path stays distinct
// from the rest (its detection and token injection differ); reCAPTCHA and
// hCaptcha are handled generically alongside it.
type Type string

const (
	TypeTurnstile   Type = "turnstile"
	TypeRecaptchaV2 Type = "recaptcha_v2"
	TypeRecaptchaV3 Type = "recaptcha_v3"
	TypeHCaptcha    Type = "hcaptcha"
)

// ErrUnsupportedType is returned by a provider that cannot solve the
// requested CAPTCHA type (e.g. a self-hosted Turnstile-only solver asked
// for reCAPTCHA) -- the caller then falls back honestly.
var ErrUnsupportedType = errors.New("captcha: this provider does not support that CAPTCHA type")

// Solution is a solved token plus the user-agent the solver used. For a
// Cloudflare *Challenge* solve the token is only valid when the eventual
// request is sent with this same user-agent, so callers that are driving
// a real browser should align the page's UA with it; for a plain
// standalone login widget the UA rarely matters but is returned for
// completeness.
type Solution struct {
	Token     string
	UserAgent string
}

// Solver is one configured CAPTCHA-solving provider. Implementations must
// be safe for concurrent use (a scan solves many hosts in parallel) and
// must honor ctx for both the initial submit and the result polling.
type Solver interface {
	// Solve returns a response token for the CAPTCHA described by req, or
	// an error if the provider rejected the task, ran out of balance,
	// timed out, ctx was cancelled, or it does not support req.Type
	// (ErrUnsupportedType).
	Solve(ctx context.Context, req Request) (Solution, error)
	// Name is the provider's short identifier, for logging.
	Name() string
}

// Provider identifiers accepted by New and the BBTOOL_CAPTCHA_PROVIDER
// env var.
const (
	Provider2Captcha  = "2captcha"
	ProviderCapSolver = "capsolver"
	// ProviderSelfHosted is the free, no-key path: a locally-run
	// real-browser solver (EzSolver/Theyka/camoufox and their forks).
	ProviderSelfHosted = "selfhosted"
)

// ErrNotConfigured is returned by New/FromEnv helpers' callers when no
// provider/key is configured -- a sentinel so callers can distinguish
// "operator chose not to use a solver" (fall back quietly) from a real
// misconfiguration.
var ErrNotConfigured = errors.New("captcha: no solver configured")

// New builds a Solver for the named provider with the given API key.
// provider is matched case-insensitively against the Provider* constants
// (a couple of common aliases are accepted too). Returns ErrNotConfigured
// if either provider or key is blank, so a half-filled config degrades to
// "no solver" rather than a hard error.
func New(provider, key string) (Solver, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	key = strings.TrimSpace(key)
	if provider == "" {
		return nil, ErrNotConfigured
	}
	switch provider {
	// --- Paid solving services: key is the API key (required). ---
	case Provider2Captcha, "two_captcha", "twocaptcha", "rucaptcha":
		if key == "" {
			return nil, ErrNotConfigured
		}
		return &twoCaptcha{key: key, http: defaultHTTPClient()}, nil
	case ProviderCapSolver, "cap_solver", "capsolver_io":
		if key == "" {
			return nil, ErrNotConfigured
		}
		return &capSolver{key: key, http: defaultHTTPClient()}, nil
	// --- Free self-hosted solvers: no API key. `key` is reused as the
	// optional base URL of the local service; blank uses that flavor's
	// documented default local address. ---
	case ProviderSelfHosted, "self_hosted", "local", "ezsolver", "nodriver":
		return newSelfHosted("ezsolver", key)
	case "theyka", "turnstile-solver", "turnstile_solver", "patchright":
		return newSelfHosted("theyka", key)
	case "camoufox":
		return newSelfHosted("camoufox", key)
	default:
		return nil, fmt.Errorf("captcha: unknown provider %q (supported: %s, %s, %s/ezsolver/theyka/camoufox)", provider, Provider2Captcha, ProviderCapSolver, ProviderSelfHosted)
	}
}

// FromEnv builds a Solver from BBTOOL_CAPTCHA_PROVIDER + BBTOOL_CAPTCHA_KEY,
// or returns ErrNotConfigured when they aren't both set. Lets an operator
// turn captcha solving on for a whole server without touching each scan.
func FromEnv(getenv func(string) string) (Solver, error) {
	return New(getenv("BBTOOL_CAPTCHA_PROVIDER"), getenv("BBTOOL_CAPTCHA_KEY"))
}

// solveTimeout bounds one whole SolveTurnstile call (submit + polling).
// Turnstile solves typically land in 10-30s; 150s leaves generous margin
// for a busy provider queue without letting a login step hang for minutes
// on a provider that will never answer. Callers may impose a shorter
// bound via ctx.
const solveTimeout = 150 * time.Second

// pollInterval is how often getTaskResult is polled. Both providers
// document results arriving in ~1-20s and their own samples poll every
// 1-5s; 3s keeps request volume (and cost of wasted polls) low while
// still returning promptly.
const pollInterval = 3 * time.Second

// httpDoer is the subset of *http.Client the providers use -- an
// interface so tests can inject a fake transport without a live network.
type httpDoer interface {
	Do(*http.Request) (*http.Response, error)
}

func defaultHTTPClient() httpDoer {
	// Per-request timeout well under solveTimeout so one stuck TCP read
	// can't consume the whole budget; the polling loop just retries.
	return &http.Client{Timeout: 30 * time.Second}
}

// postJSON sends body as JSON to url and decodes the JSON response into
// out. Shared by both providers (identical transport, different schemas).
func postJSON(ctx context.Context, c httpDoer, url string, body any, out any) error {
	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("captcha: provider returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("captcha: decoding provider response: %w (body: %s)", err, strings.TrimSpace(string(data)))
	}
	return nil
}

// getJSON issues a GET and decodes the JSON response into out. Used by
// the self-hosted Theyka-style API (GET submit + GET poll).
func getJSON(ctx context.Context, c httpDoer, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("captcha: provider returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("captcha: decoding provider response: %w (body: %s)", err, strings.TrimSpace(string(data)))
	}
	return nil
}

// parseProxy splits a "type:host:port[:user:pass]" proxy string into the
// fields the task schemas want. Returns ok=false for an empty or
// malformed string, so the caller falls back to the proxyless task type.
func parseProxy(s string) (ptype, host string, port string, user, pass string, ok bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) < 3 {
		return "", "", "", "", "", false
	}
	ptype, host, port = strings.ToLower(parts[0]), parts[1], parts[2]
	if ptype == "" || host == "" || port == "" {
		return "", "", "", "", "", false
	}
	if len(parts) >= 5 {
		user, pass = parts[3], parts[4]
	}
	return ptype, host, port, user, pass, true
}
