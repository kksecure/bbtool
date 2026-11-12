package captcha

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// fakeDoer serves canned JSON responses in order, recording each request
// body so the test can assert the exact task shape sent to the provider.
type fakeDoer struct {
	responses []string
	bodies    []map[string]any
	urls      []string
	i         int
}

func (f *fakeDoer) Do(req *http.Request) (*http.Response, error) {
	f.urls = append(f.urls, req.URL.String())
	var parsed map[string]any
	if req.Body != nil {
		b, _ := io.ReadAll(req.Body)
		_ = json.Unmarshal(b, &parsed)
	}
	f.bodies = append(f.bodies, parsed)
	resp := f.responses[f.i]
	if f.i < len(f.responses)-1 {
		f.i++
	}
	return &http.Response{
		StatusCode: 200,
		Body:       io.NopCloser(bytes.NewReader([]byte(resp))),
		Header:     make(http.Header),
	}, nil
}

func TestNew_UnknownAndBlank(t *testing.T) {
	if _, err := New("", "k"); err != ErrNotConfigured {
		t.Errorf("blank provider must return ErrNotConfigured, got %v", err)
	}
	if _, err := New("2captcha", ""); err != ErrNotConfigured {
		t.Errorf("blank key must return ErrNotConfigured, got %v", err)
	}
	if _, err := New("nonsense", "k"); err == nil {
		t.Error("unknown provider must error")
	}
	if s, err := New("CapSolver", "k"); err != nil || s.Name() != ProviderCapSolver {
		t.Errorf("case-insensitive provider match failed: %v %v", s, err)
	}
}

func TestTwoCaptcha_SolveTurnstile_SendsCorrectTaskAndParsesToken(t *testing.T) {
	f := &fakeDoer{responses: []string{
		`{"errorId":0,"status":"ready","taskId":123456}`,                                  // createTask
		`{"errorId":0,"status":"processing"}`,                                             // first poll
		`{"errorId":0,"status":"ready","solution":{"token":"TOKENXYZ","userAgent":"UA"}}`, // second poll
	}}
	s := &twoCaptcha{key: "KEY", http: f}
	sol, err := s.Solve(context.Background(), Request{SiteKey: "0xSITEKEY", PageURL: "https://t.example/login", Action: "login"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sol.Token != "TOKENXYZ" || sol.UserAgent != "UA" {
		t.Errorf("wrong solution parsed: %+v", sol)
	}
	// Assert the createTask body carried the right task type + fields.
	task, _ := f.bodies[0]["task"].(map[string]any)
	if task["type"] != "TurnstileTaskProxyless" {
		t.Errorf("expected proxyless task type, got %v", task["type"])
	}
	if task["websiteURL"] != "https://t.example/login" || task["websiteKey"] != "0xSITEKEY" || task["action"] != "login" {
		t.Errorf("task fields wrong: %+v", task)
	}
	// Assert the poll body carried the numeric taskId round-tripped exactly.
	if got := f.bodies[1]["taskId"]; got != float64(123456) {
		t.Errorf("poll taskId not round-tripped as number: %v (%T)", got, got)
	}
}

func TestTwoCaptcha_ProxySwitchesTaskType(t *testing.T) {
	f := &fakeDoer{responses: []string{
		`{"errorId":0,"taskId":1}`,
		`{"errorId":0,"status":"ready","solution":{"token":"T"}}`,
	}}
	s := &twoCaptcha{key: "KEY", http: f}
	_, err := s.Solve(context.Background(), Request{SiteKey: "0xK", PageURL: "https://x/y", Proxy: "http:1.2.3.4:8080:u:p"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	task, _ := f.bodies[0]["task"].(map[string]any)
	if task["type"] != "TurnstileTask" {
		t.Errorf("a proxy must switch to the non-proxyless task type, got %v", task["type"])
	}
	if task["proxyType"] != "http" || task["proxyAddress"] != "1.2.3.4" || task["proxyPort"] != float64(8080) {
		t.Errorf("proxy fields wrong: %+v", task)
	}
}

func TestCapSolver_SolveTurnstile_SendsMetadataAndParsesToken(t *testing.T) {
	f := &fakeDoer{responses: []string{
		`{"errorId":0,"status":"idle","taskId":"uuid-abc"}`,
		`{"errorId":0,"status":"ready","solution":{"token":"CSTOK","type":"turnstile","userAgent":"UA"}}`,
	}}
	s := &capSolver{key: "KEY", http: f}
	sol, err := s.Solve(context.Background(), Request{SiteKey: "0xK", PageURL: "https://x/y", Action: "login", CData: "cd"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sol.Token != "CSTOK" {
		t.Errorf("wrong token: %q", sol.Token)
	}
	task, _ := f.bodies[0]["task"].(map[string]any)
	if task["type"] != "AntiTurnstileTaskProxyLess" {
		t.Errorf("wrong task type: %v", task["type"])
	}
	md, _ := task["metadata"].(map[string]any)
	if md == nil || md["action"] != "login" || md["cdata"] != "cd" {
		t.Errorf("metadata wrong: %+v", md)
	}
	// Assert the poll body carried the STRING taskId round-tripped exactly.
	if got := f.bodies[1]["taskId"]; got != "uuid-abc" {
		t.Errorf("poll taskId not round-tripped as string: %v (%T)", got, got)
	}
}

func TestSolve_ProviderErrorSurfaces(t *testing.T) {
	f := &fakeDoer{responses: []string{
		`{"errorId":1,"errorCode":"ERROR_KEY_DOES_NOT_EXIST","errorDescription":"bad key"}`,
	}}
	s := &capSolver{key: "KEY", http: f}
	if _, err := s.Solve(context.Background(), Request{SiteKey: "0xK", PageURL: "https://x/y"}); err == nil || !strings.Contains(err.Error(), "bad key") {
		t.Errorf("provider createTask error must surface, got %v", err)
	}
}

func TestSolve_MissingSiteKeyErrors(t *testing.T) {
	s := &twoCaptcha{key: "KEY", http: &fakeDoer{responses: []string{`{}`}}}
	if _, err := s.Solve(context.Background(), Request{PageURL: "https://x/y"}); err == nil {
		t.Error("missing sitekey must error before any network call")
	}
}

func TestSelfHosted_NoKeyRequired_DefaultsToLocalURL(t *testing.T) {
	// Free self-hosted providers must configure with NO api key.
	s, err := New("selfhosted", "")
	if err != nil {
		t.Fatalf("selfhosted must configure without a key: %v", err)
	}
	if !strings.Contains(s.Name(), "ezsolver") {
		t.Errorf("default selfhosted flavor should be ezsolver, got %s", s.Name())
	}
	if th, err := New("theyka", ""); err != nil || !strings.Contains(th.Name(), "theyka") {
		t.Errorf("theyka flavor failed: %v %v", th, err)
	}
}

func TestSelfHosted_EzSolver_SyncSolve(t *testing.T) {
	f := &fakeDoer{responses: []string{`{"token":"EZTOKEN","elapsed":12.5}`}}
	s := &selfHosted{flavor: "ezsolver", base: "http://127.0.0.1:8191", http: f}
	sol, err := s.Solve(context.Background(), Request{SiteKey: "0xK", PageURL: "https://x/login"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sol.Token != "EZTOKEN" {
		t.Errorf("wrong token: %q", sol.Token)
	}
	if !strings.HasSuffix(f.urls[0], "/solve") {
		t.Errorf("ezsolver must POST /solve, got %s", f.urls[0])
	}
	if f.bodies[0]["sitekey"] != "0xK" || f.bodies[0]["siteurl"] != "https://x/login" {
		t.Errorf("ezsolver body wrong: %+v", f.bodies[0])
	}
}

func TestSelfHosted_EzSolver_ErrorSurfaces(t *testing.T) {
	f := &fakeDoer{responses: []string{`{"error":"Turnstile token not obtained within 45s"}`}}
	s := &selfHosted{flavor: "ezsolver", base: "http://127.0.0.1:8191", http: f}
	if _, err := s.Solve(context.Background(), Request{SiteKey: "0xK", PageURL: "https://x/login"}); err == nil || !strings.Contains(err.Error(), "not obtained") {
		t.Errorf("solver error must surface, got %v", err)
	}
}

func TestSelfHosted_Theyka_AsyncSubmitPoll(t *testing.T) {
	f := &fakeDoer{responses: []string{
		`{"task_id":"abc-123"}`,                      // GET /turnstile
		`{"status":"processing"}`,                    // GET /result (not ready)
		`{"elapsed_time":7.6,"value":"THEYKATOKEN"}`, // GET /result (ready)
	}}
	s := &selfHosted{flavor: "theyka", base: "http://127.0.0.1:5000", http: f}
	sol, err := s.Solve(context.Background(), Request{SiteKey: "0xK", PageURL: "https://x/login", Action: "login"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sol.Token != "THEYKATOKEN" {
		t.Errorf("wrong token: %q", sol.Token)
	}
	if !strings.Contains(f.urls[0], "/turnstile?") || !strings.Contains(f.urls[0], "sitekey=0xK") || !strings.Contains(f.urls[0], "action=login") {
		t.Errorf("theyka submit URL wrong: %s", f.urls[0])
	}
	if !strings.Contains(f.urls[len(f.urls)-1], "/result?id=abc-123") {
		t.Errorf("theyka poll URL wrong: %s", f.urls[len(f.urls)-1])
	}
}

func TestTwoCaptcha_RecaptchaAndHCaptchaTaskTypes(t *testing.T) {
	for _, tc := range []struct {
		ct   Type
		want string
	}{
		{TypeRecaptchaV2, "RecaptchaV2TaskProxyless"},
		{TypeRecaptchaV3, "RecaptchaV3TaskProxyless"},
		{TypeHCaptcha, "HCaptchaTaskProxyless"},
	} {
		f := &fakeDoer{responses: []string{`{"errorId":0,"taskId":1}`, `{"errorId":0,"status":"ready","solution":{"token":"T"}}`}}
		s := &twoCaptcha{key: "K", http: f}
		if _, err := s.Solve(context.Background(), Request{Type: tc.ct, SiteKey: "k", PageURL: "https://x/y", MinScore: 0.7, Action: "login"}); err != nil {
			t.Fatalf("%s: %v", tc.ct, err)
		}
		task, _ := f.bodies[0]["task"].(map[string]any)
		if task["type"] != tc.want {
			t.Errorf("%s: task type = %v, want %s", tc.ct, task["type"], tc.want)
		}
	}
}

func TestCapSolver_RecaptchaV3TaskTypeAndScore(t *testing.T) {
	f := &fakeDoer{responses: []string{`{"errorId":0,"status":"idle","taskId":"u"}`, `{"errorId":0,"status":"ready","solution":{"token":"T"}}`}}
	s := &capSolver{key: "K", http: f}
	if _, err := s.Solve(context.Background(), Request{Type: TypeRecaptchaV3, SiteKey: "k", PageURL: "https://x/y", Action: "login", MinScore: 0.7}); err != nil {
		t.Fatalf("%v", err)
	}
	task, _ := f.bodies[0]["task"].(map[string]any)
	if task["type"] != "ReCaptchaV3TaskProxyLess" || task["pageAction"] != "login" || task["minScore"] != 0.7 {
		t.Errorf("capsolver v3 task wrong: %+v", task)
	}
}

func TestSelfHosted_RejectsNonTurnstileType(t *testing.T) {
	s := &selfHosted{flavor: "ezsolver", base: "http://127.0.0.1:8191", http: &fakeDoer{responses: []string{`{}`}}}
	if _, err := s.Solve(context.Background(), Request{Type: TypeRecaptchaV2, SiteKey: "k", PageURL: "https://x/y"}); err != ErrUnsupportedType {
		t.Errorf("selfhosted must reject reCAPTCHA with ErrUnsupportedType, got %v", err)
	}
}
