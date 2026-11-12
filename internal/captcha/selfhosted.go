package captcha

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// selfHosted is a Solver that talks to a FREE, self-hosted Turnstile
// solver running locally -- the no-paid-key path. These tools (EzSolver,
// Theyka/Turnstile-Solver, camoufox-turnstile-solver, and the many forks
// of them) drive a real stealth browser (nodriver/patchright Chrome, or
// camoufox-patched Firefox) that a managed/invisible Turnstile widget
// auto-issues a token to, then hand that token back over a tiny local
// HTTP API. bbtool shells nothing out and bundles no browser of its own
// for this -- the operator runs one of those services once (a single
// `docker run` or `python service.py`), and this provider is the client
// for its API.
//
// Honest scope: a FREE real-browser solver reliably clears the common
// managed/invisible Turnstile (the kind that passes a clean human browser
// with no click). A widget Cloudflare has configured to FORCE an
// interactive challenge can still resist even these -- there is no free
// method that beats that, only a paid human/farm service does. This
// provider never pretends otherwise: a solve that doesn't come back is
// reported as an unsolved wall, same as every other path.
type selfHosted struct {
	flavor string // "ezsolver" | "theyka" | "camoufox"
	base   string // service base URL, e.g. http://127.0.0.1:8191
	http   httpDoer
}

func (s *selfHosted) Name() string { return "selfhosted(" + s.flavor + ")" }

// newSelfHosted builds a self-hosted provider. baseURL is optional: a
// blank one falls back to that flavor's documented default local address,
// so the common "I just started the service on its default port" case
// needs no URL at all.
func newSelfHosted(flavor, baseURL string) (Solver, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		switch flavor {
		case "theyka":
			baseURL = "http://127.0.0.1:5000"
		case "camoufox":
			baseURL = "http://127.0.0.1:8193"
		default: // ezsolver and its nodriver forks
			baseURL = "http://127.0.0.1:8191"
		}
	}
	if !strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://") {
		baseURL = "http://" + baseURL
	}
	return &selfHosted{flavor: flavor, base: baseURL, http: defaultHTTPClient()}, nil
}

func (s *selfHosted) Solve(ctx context.Context, req Request) (Solution, error) {
	if req.Type != TypeTurnstile && req.Type != "" {
		// The free self-hosted solvers (EzSolver/Theyka/camoufox) are
		// Turnstile-only; a reCAPTCHA/hCaptcha request falls back honestly.
		return Solution{}, ErrUnsupportedType
	}
	if req.SiteKey == "" || req.PageURL == "" {
		return Solution{}, fmt.Errorf("captcha(%s): sitekey and pageURL are both required", s.Name())
	}
	ctx, cancel := context.WithTimeout(ctx, solveTimeout)
	defer cancel()
	switch s.flavor {
	case "theyka":
		return s.solveTheyka(ctx, req)
	case "camoufox":
		return s.solveCamoufox(ctx, req)
	default:
		return s.solveEzSolver(ctx, req)
	}
}

// solveEzSolver: synchronous POST /solve {sitekey, siteurl, timeout} ->
// {token, elapsed} (error: {error}). Matches EzSolver and the common
// nodriver-fork shape.
func (s *selfHosted) solveEzSolver(ctx context.Context, req Request) (Solution, error) {
	body := map[string]any{
		"sitekey": req.SiteKey,
		"siteurl": req.PageURL,
		"timeout": int(solveTimeout / time.Second),
	}
	var res struct {
		Token string `json:"token"`
		Error string `json:"error"`
	}
	if err := postJSON(ctx, s.http, s.base+"/solve", body, &res); err != nil {
		return Solution{}, fmt.Errorf("captcha(%s): %w (is the solver running at %s?)", s.Name(), err, s.base)
	}
	if res.Error != "" {
		return Solution{}, fmt.Errorf("captcha(%s): solver error: %s", s.Name(), res.Error)
	}
	if res.Token == "" {
		return Solution{}, fmt.Errorf("captcha(%s): solver returned no token", s.Name())
	}
	return Solution{Token: res.Token}, nil
}

// solveCamoufox: synchronous POST /solve {url, widget_selector,
// max_timeout} -> {ok, token}. Matches camoufox-turnstile-solver.
func (s *selfHosted) solveCamoufox(ctx context.Context, req Request) (Solution, error) {
	body := map[string]any{
		"url":             req.PageURL,
		"widget_selector": ".cf-turnstile",
		"max_timeout":     int(solveTimeout / time.Second),
	}
	var res struct {
		OK    bool   `json:"ok"`
		Token string `json:"token"`
		Error string `json:"error"`
	}
	if err := postJSON(ctx, s.http, s.base+"/solve", body, &res); err != nil {
		return Solution{}, fmt.Errorf("captcha(%s): %w (is the solver running at %s?)", s.Name(), err, s.base)
	}
	if res.Token == "" {
		if res.Error != "" {
			return Solution{}, fmt.Errorf("captcha(%s): solver error: %s", s.Name(), res.Error)
		}
		return Solution{}, fmt.Errorf("captcha(%s): solver returned no token", s.Name())
	}
	return Solution{Token: res.Token}, nil
}

// solveTheyka: async GET /turnstile?url=&sitekey=&action=&cdata= ->
// {task_id}, then poll GET /result?id= -> {value} (or a non-ready/error
// body). Matches Theyka/Turnstile-Solver and its many forks.
func (s *selfHosted) solveTheyka(ctx context.Context, req Request) (Solution, error) {
	q := url.Values{}
	q.Set("url", req.PageURL)
	q.Set("sitekey", req.SiteKey)
	if req.Action != "" {
		q.Set("action", req.Action)
	}
	if req.CData != "" {
		q.Set("cdata", req.CData)
	}
	var created struct {
		TaskID string `json:"task_id"`
		Error  string `json:"error"`
	}
	if err := getJSON(ctx, s.http, s.base+"/turnstile?"+q.Encode(), &created); err != nil {
		return Solution{}, fmt.Errorf("captcha(%s): %w (is the solver running at %s?)", s.Name(), err, s.base)
	}
	if created.TaskID == "" {
		return Solution{}, fmt.Errorf("captcha(%s): no task_id returned (%s)", s.Name(), created.Error)
	}

	timer := time.NewTimer(pollInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return Solution{}, fmt.Errorf("captcha(%s): timed out waiting for a solution: %w", s.Name(), ctx.Err())
		case <-timer.C:
		}
		var res struct {
			Value  string          `json:"value"`
			Status string          `json:"status"`
			Error  json.RawMessage `json:"error"`
		}
		// A not-ready result commonly comes back as a non-200 or a body
		// with no "value" -- both are handled as "keep polling", never a
		// hard failure, since the submit already succeeded.
		if err := getJSON(ctx, s.http, s.base+"/result?id="+url.QueryEscape(created.TaskID), &res); err == nil {
			if res.Value != "" && !strings.EqualFold(res.Value, "CAPTCHA_NOT_READY") {
				return Solution{Token: res.Value}, nil
			}
		}
		timer.Reset(pollInterval)
	}
}
