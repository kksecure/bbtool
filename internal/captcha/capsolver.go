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
	Metadata   *capSolverMetadata `json:"metadata,omitempty"`
}

func (c *capSolver) SolveTurnstile(ctx context.Context, req TurnstileRequest) (Solution, error) {
	if req.SiteKey == "" || req.PageURL == "" {
		return Solution{}, fmt.Errorf("captcha(capsolver): sitekey and pageURL are both required")
	}
	ctx, cancel := context.WithTimeout(ctx, solveTimeout)
	defer cancel()

	task := capSolverTask{
		Type:       "AntiTurnstileTaskProxyLess",
		WebsiteURL: req.PageURL,
		WebsiteKey: req.SiteKey,
	}
	if req.Action != "" || req.CData != "" {
		task.Metadata = &capSolverMetadata{Action: req.Action, CData: req.CData}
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
