package captcha

import (
	"context"
	"encoding/json"
	"fmt"
)

// capSolver implements Solver against CapSolver's createTask/getTaskResult
// API. Verified field shapes:
// https://docs.capsolver.com/en/guide/captcha/cloudflare_turnstile/
// CapSolver's Turnstile task is proxyless and ignores a custom
// user-agent, so Proxy on the request is not forwarded here.
type capSolver struct {
	key  string
	http httpDoer
}

func (c *capSolver) Name() string { return ProviderCapSolver }

type capSolverMetadata struct {
	Action string `json:"action,omitempty"`
	CData  string `json:"cdata,omitempty"`
}

type capSolverTask struct {
	Type       string             `json:"type"`
	WebsiteURL string             `json:"websiteURL"`
	WebsiteKey string             `json:"websiteKey"`
	PageAction string             `json:"pageAction,omitempty"` // reCAPTCHA action
	MinScore   float64            `json:"minScore,omitempty"`   // reCAPTCHA v3
	Metadata   *capSolverMetadata `json:"metadata,omitempty"`   // Turnstile action/cdata
}

// capSolverTaskType maps a CAPTCHA type to CapSolver's task type name.
func capSolverTaskType(ct Type) (string, bool) {
	switch ct {
	case TypeTurnstile, "":
		return "AntiTurnstileTaskProxyLess", true
	case TypeRecaptchaV2:
		return "ReCaptchaV2TaskProxyLess", true
	case TypeRecaptchaV3:
		return "ReCaptchaV3TaskProxyLess", true
	case TypeHCaptcha:
		return "HCaptchaTaskProxyLess", true
	default:
		return "", false
	}
}

func (c *capSolver) Solve(ctx context.Context, req Request) (Solution, error) {
	if req.SiteKey == "" || req.PageURL == "" {
		return Solution{}, fmt.Errorf("captcha(capsolver): sitekey and pageURL are both required")
	}
	taskType, ok := capSolverTaskType(req.Type)
	if !ok {
		return Solution{}, ErrUnsupportedType
	}
	ctx, cancel := context.WithTimeout(ctx, solveTimeout)
	defer cancel()

	task := capSolverTask{
		Type:       taskType,
		WebsiteURL: req.PageURL,
		WebsiteKey: req.SiteKey,
	}
	switch req.Type {
	case TypeTurnstile, "":
		if req.Action != "" || req.CData != "" {
			task.Metadata = &capSolverMetadata{Action: req.Action, CData: req.CData}
		}
	case TypeRecaptchaV2:
		task.PageAction = req.Action
	case TypeRecaptchaV3:
		task.PageAction = req.Action
		task.MinScore = req.MinScore
	}

	var created struct {
		ErrorID          int             `json:"errorId"`
		ErrorCode        string          `json:"errorCode"`
		ErrorDescription string          `json:"errorDescription"`
		TaskID           json.RawMessage `json:"taskId"`
	}
	body := map[string]any{"clientKey": c.key, "task": task}
	if err := postJSON(ctx, c.http, "https://api.capsolver.com/createTask", body, &created); err != nil {
		return Solution{}, err
	}
	if created.ErrorID != 0 {
		return Solution{}, fmt.Errorf("captcha(capsolver): createTask rejected: %s %s", created.ErrorCode, created.ErrorDescription)
	}
	if len(created.TaskID) == 0 || string(created.TaskID) == "null" {
		return Solution{}, fmt.Errorf("captcha(capsolver): createTask returned no taskId")
	}

	return pollTaskResult(ctx, c.http, "https://api.capsolver.com/getTaskResult", c.key, created.TaskID, c.Name())
}
