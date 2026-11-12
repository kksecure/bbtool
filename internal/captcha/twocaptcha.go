package captcha

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"
)

// twoCaptcha implements Solver against the 2Captcha (and API-compatible
// rucaptcha) createTask/getTaskResult API. Verified field shapes:
// https://2captcha.com/api-docs/cloudflare-turnstile
type twoCaptcha struct {
	key  string
	http httpDoer
}

func (t *twoCaptcha) Name() string { return Provider2Captcha }

// twoCaptchaTask is the "task" object. The base type name ("Turnstile",
// "RecaptchaV2", "RecaptchaV3", "HCaptcha") is suffixed "TaskProxyless" or
// "Task" (with the proxy block) by buildTwoCaptchaTask.
type twoCaptchaTask struct {
	Type       string  `json:"type"`
	WebsiteURL string  `json:"websiteURL"`
	WebsiteKey string  `json:"websiteKey"`
	Action     string  `json:"action,omitempty"`   // turnstile.render action / reCAPTCHA v3 pageAction
	Data       string  `json:"data,omitempty"`     // turnstile cData
	PageData   string  `json:"pagedata,omitempty"` // turnstile chlPageData
	MinScore   float64 `json:"minScore,omitempty"` // reCAPTCHA v3
	ProxyType  string  `json:"proxyType,omitempty"`
	ProxyAddr  string  `json:"proxyAddress,omitempty"`
	ProxyPort  int     `json:"proxyPort,omitempty"`
	ProxyLogin string  `json:"proxyLogin,omitempty"`
	ProxyPass  string  `json:"proxyPassword,omitempty"`
}

// twoCaptchaBaseType maps a CAPTCHA type to 2Captcha's task-type prefix.
func twoCaptchaBaseType(ct Type) (string, bool) {
	switch ct {
	case TypeTurnstile, "":
		return "Turnstile", true
	case TypeRecaptchaV2:
		return "RecaptchaV2", true
	case TypeRecaptchaV3:
		return "RecaptchaV3", true
	case TypeHCaptcha:
		return "HCaptcha", true
	default:
		return "", false
	}
}

func (t *twoCaptcha) Solve(ctx context.Context, req Request) (Solution, error) {
	if req.SiteKey == "" || req.PageURL == "" {
		return Solution{}, fmt.Errorf("captcha(2captcha): sitekey and pageURL are both required")
	}
	base, ok := twoCaptchaBaseType(req.Type)
	if !ok {
		return Solution{}, ErrUnsupportedType
	}
	ctx, cancel := context.WithTimeout(ctx, solveTimeout)
	defer cancel()

	task := twoCaptchaTask{
		Type:       base + "TaskProxyless",
		WebsiteURL: req.PageURL,
		WebsiteKey: req.SiteKey,
		Action:     req.Action,
	}
	// Turnstile-only challenge extras.
	if req.Type == TypeTurnstile || req.Type == "" {
		task.Data = req.CData
		task.PageData = req.PageData
	}
	if req.Type == TypeRecaptchaV3 {
		task.MinScore = req.MinScore
	}
	// reCAPTCHA v3 cannot run proxyless on 2Captcha, but v2/turnstile/
	// hcaptcha can; a supplied proxy switches to the non-proxyless task.
	if ptype, host, port, user, pass, ok := parseProxy(req.Proxy); ok {
		if p, err := strconv.Atoi(port); err == nil {
			task.Type = base + "Task"
			task.ProxyType, task.ProxyAddr, task.ProxyPort = ptype, host, p
			task.ProxyLogin, task.ProxyPass = user, pass
		}
	}

	var created struct {
		ErrorID          int             `json:"errorId"`
		ErrorCode        string          `json:"errorCode"`
		ErrorDescription string          `json:"errorDescription"`
		TaskID           json.RawMessage `json:"taskId"`
	}
	body := map[string]any{"clientKey": t.key, "task": task}
	if err := postJSON(ctx, t.http, "https://api.2captcha.com/createTask", body, &created); err != nil {
		return Solution{}, err
	}
	if created.ErrorID != 0 {
		return Solution{}, fmt.Errorf("captcha(2captcha): createTask rejected: %s %s", created.ErrorCode, created.ErrorDescription)
	}
	if len(created.TaskID) == 0 || string(created.TaskID) == "null" {
		return Solution{}, fmt.Errorf("captcha(2captcha): createTask returned no taskId")
	}

	return pollTaskResult(ctx, t.http, "https://api.2captcha.com/getTaskResult", t.key, created.TaskID, t.Name())
}

// pollTaskResult drives the shared getTaskResult polling loop both
// providers use: POST {clientKey, taskId} on an interval until the task
// is "ready" (returns the token), errors out, or ctx/solveTimeout fires.
// taskID is embedded raw so a numeric (2Captcha) and a string (CapSolver)
// id both round-trip exactly as the provider sent it.
func pollTaskResult(ctx context.Context, c httpDoer, endpoint, key string, taskID json.RawMessage, provider string) (Solution, error) {
	// A tiny initial delay: neither provider has a solution in the first
	// moment, so an immediate poll is always a wasted (billable) request.
	timer := time.NewTimer(pollInterval)
	defer timer.Stop()
	body := json.RawMessage(fmt.Sprintf(`{"clientKey":%q,"taskId":%s}`, key, string(taskID)))
	for {
		select {
		case <-ctx.Done():
			return Solution{}, fmt.Errorf("captcha(%s): timed out waiting for a solution: %w", provider, ctx.Err())
		case <-timer.C:
		}
		var res struct {
			ErrorID          int    `json:"errorId"`
			ErrorCode        string `json:"errorCode"`
			ErrorDescription string `json:"errorDescription"`
			Status           string `json:"status"`
			Solution         struct {
				Token     string `json:"token"`
				UserAgent string `json:"userAgent"`
			} `json:"solution"`
		}
		if err := postJSON(ctx, c, endpoint, body, &res); err != nil {
			return Solution{}, err
		}
		if res.ErrorID != 0 {
			return Solution{}, fmt.Errorf("captcha(%s): getTaskResult error: %s %s", provider, res.ErrorCode, res.ErrorDescription)
		}
		if res.Status == "ready" {
			if res.Solution.Token == "" {
				return Solution{}, fmt.Errorf("captcha(%s): task ready but no token returned", provider)
			}
			return Solution{Token: res.Solution.Token, UserAgent: res.Solution.UserAgent}, nil
		}
		// status "processing"/"idle" -> keep polling.
		timer.Reset(pollInterval)
	}
}
