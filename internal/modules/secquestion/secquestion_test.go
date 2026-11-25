package secquestion

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/modules/apischema"
)

// newFakeRecoveryServer mimics a real security-question recovery flow:
// GET /rest/user/security-question?email=X discloses the question for
// a registered email (200 with a question object) but returns an empty
// 200 for anything else -- the exact real shape this package was built
// from (OWASP Juice Shop, 2026-10-12).
func newFakeRecoveryServer(t *testing.T, registeredEmail string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/security-question") {
			email := r.URL.Query().Get("email")
			w.Header().Set("Content-Type", "application/json")
			if email == registeredEmail {
				json.NewEncoder(w).Encode(map[string]any{
					"question": map[string]any{"id": 2, "question": "Mother's maiden name?"},
				})
				return
			}
			w.Write([]byte("{}"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
}

func TestTestAPIEndpoint_ConfirmsEnumerationAndExtractsQuestion(t *testing.T) {
	srv := newFakeRecoveryServer(t, "real@target.test")
	defer srv.Close()

	ep := apischema.Endpoint{
		Path:   "/rest/user/security-question",
		Method: http.MethodGet,
		Params: []apischema.Param{{Name: "email", In: "query"}},
	}

	var events []string
	findings := TestAPIEndpoint(context.Background(), nil, srv.URL, ep, "real@target.test", func(msg string) {
		events = append(events, msg)
	})

	if len(findings) != 2 {
		t.Fatalf("expected 2 findings (enumeration + question disclosure), got %d: %+v", len(findings), findings)
	}
	var sawEnumeration, sawQuestion bool
	for _, f := range findings {
		if strings.Contains(f.Title, "enumeration") {
			sawEnumeration = true
			if !f.Exploited {
				t.Error("expected Exploited=true for the enumeration finding")
			}
		}
		if strings.Contains(f.Title, "question") {
			sawQuestion = true
			if !strings.Contains(f.Evidence, "maiden name") {
				t.Errorf("expected the actual question text in Evidence, got %q", f.Evidence)
			}
		}
	}
	if !sawEnumeration || !sawQuestion {
		t.Errorf("expected both finding types, got: %+v", findings)
	}
	if len(events) == 0 {
		t.Error("expected at least one progress event")
	}
}

func TestTestAPIEndpoint_NoFindingWhenResponsesAreIdentical(t *testing.T) {
	// A server that returns the SAME generic response regardless of
	// email -- the correct, non-vulnerable behavior -- must produce no
	// finding at all.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"message":"If an account exists, you will receive instructions."}`))
	}))
	defer srv.Close()

	ep := apischema.Endpoint{
		Path:   "/rest/user/security-question",
		Method: http.MethodGet,
		Params: []apischema.Param{{Name: "email", In: "query"}},
	}
	findings := TestAPIEndpoint(context.Background(), nil, srv.URL, ep, "real@target.test", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings for identical responses, got %+v", findings)
	}
}

// TestTestAPIEndpoint_NoFindingWhenBothResponsesAreIdenticallyEmpty is
// the regression test for a real logic-inversion bug a project self-
// audit found: when the real and fake probes both return a genuinely
// empty body with the same status (a 204, or a redirect with no body),
// the old "sameStatus && sameShape && realBody != \"\"" guard skipped
// its own early-return (since realBody == "" made that clause false)
// and fell through to report a false "account enumeration" finding,
// even though there was zero observable difference either way.
func TestTestAPIEndpoint_NoFindingWhenBothResponsesAreIdenticallyEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent) // 204, empty body, regardless of which email was queried
	}))
	defer srv.Close()

	ep := apischema.Endpoint{
		Path:   "/rest/user/security-question",
		Method: http.MethodGet,
		Params: []apischema.Param{{Name: "email", In: "query"}},
	}
	findings := TestAPIEndpoint(context.Background(), nil, srv.URL, ep, "real@target.test", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when both responses are identically empty (204/no body), got %+v", findings)
	}
}

func TestTestAPIEndpoint_NoFindingWhenBaselineIsUnstable(t *testing.T) {
	// A page that's non-deterministic even for the SAME known-real
	// email request (a rotating nonce, a live counter) must never be
	// mistaken for a real enumeration signal.
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"nonce":%d,"padding":"%s"}`, n, strings.Repeat("x", n*50))
	}))
	defer srv.Close()

	ep := apischema.Endpoint{
		Path:   "/rest/user/security-question",
		Method: http.MethodGet,
		Params: []apischema.Param{{Name: "email", In: "query"}},
	}
	findings := TestAPIEndpoint(context.Background(), nil, srv.URL, ep, "real@target.test", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the baseline itself isn't stable, got %+v", findings)
	}
}

// TestTestAPIEndpoint_WAFChallengeNotMistakenForEnumeration reproduces
// the exact live confound class found in the 2026-10-19 codebase audit
// (the same evening a WAF block page false-positived blindsqli/nosqli
// live against a real target): a WAF/bot-management rule in front of
// the real app challenges requests carrying a never-seen-before,
// random-looking email address differently from the handful it's
// already seen -- here, the known-real address always reaches the real
// app, but ANY other address (including the fresh, random fakeEmail())
// gets a Cloudflare-style interstitial instead. Before this fix, that
// status/body difference would have been reported as confirmed account
// enumeration; it must not be.
func TestTestAPIEndpoint_WAFChallengeNotMistakenForEnumeration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		email := r.URL.Query().Get("email")
		w.Header().Set("Content-Type", "application/json")
		if email == "real@target.test" {
			w.Write([]byte(`{"question":{"id":2,"question":"Mother's maiden name?"}}`))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("<html><head><title>Attention Required! | Cloudflare</title></head><body>" +
			"<h1>Sorry, you have been blocked</h1>" + strings.Repeat("padding ", 30) + "</body></html>"))
	}))
	defer srv.Close()

	ep := apischema.Endpoint{
		Path:   "/rest/user/security-question",
		Method: http.MethodGet,
		Params: []apischema.Param{{Name: "email", In: "query"}},
	}
	findings := TestAPIEndpoint(context.Background(), nil, srv.URL, ep, "real@target.test", nil)
	if len(findings) != 0 {
		t.Errorf("a WAF challenge page must never be reported as confirmed account enumeration, got: %+v", findings)
	}
}

// newFakeAnswerServer mimics a real "submit the security-question
// answer to reset the password" endpoint: wrong answers get a 200 with
// an error message, the ONE correct answer gets a 200 with a success
// shape.
func newFakeAnswerServer(t *testing.T, correctAnswer string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if strings.EqualFold(body["answer"], correctAnswer) {
			json.NewEncoder(w).Encode(map[string]string{"status": "success", "message": "Password has been reset"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"status": "error", "message": "Wrong answer to security question."})
	}))
}

func TestSubmitAnswer_FindsTheCorrectCommonAnswer(t *testing.T) {
	srv := newFakeAnswerServer(t, "bella") // a real entry in commonSecurityAnswers
	defer srv.Close()

	ep := apischema.Endpoint{
		Path:       "/rest/user/reset-password",
		Method:     http.MethodPost,
		BodyFields: []string{"email", "answer", "new", "repeat"},
	}

	var events []string
	findings := SubmitAnswer(context.Background(), nil, srv.URL, ep, "real@target.test", "ActualRealPass1!", func(msg string) {
		events = append(events, msg)
	})
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding (the successful guess), got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true")
	}
	if !strings.Contains(findings[0].Evidence, "bella") {
		t.Errorf("expected the guessed answer in Evidence, got %q", findings[0].Evidence)
	}
	if len(events) == 0 {
		t.Error("expected at least one progress event")
	}
}

func TestSubmitAnswer_NoFindingWhenNoCommonAnswerWorks(t *testing.T) {
	srv := newFakeAnswerServer(t, "a-real-answer-nobody-would-guess-xyz123")
	defer srv.Close()

	ep := apischema.Endpoint{
		Path:       "/rest/user/reset-password",
		Method:     http.MethodPost,
		BodyFields: []string{"email", "answer", "new", "repeat"},
	}
	findings := SubmitAnswer(context.Background(), nil, srv.URL, ep, "real@target.test", "ActualRealPass1!", nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when no common answer matches, got %+v", findings)
	}
}

// TestSubmitAnswer_ServerStateDriftIsNeverMistakenForABypass covers a
// real false-positive risk: a server-side state change (a degraded
// mode, a session timeout, a lockout worded in a way no content check
// recognizes) that kicks in partway through the candidate loop would,
// without a fresh-baseline recheck, look EXACTLY like a real bypass --
// it differs from the original wrong-answer baseline and reproduces
// (the drifted state persists). A genuinely wrong answer submitted
// after the drift must also show the drifted shape.
func TestSubmitAnswer_ServerStateDriftIsNeverMistakenForABypass(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.Header().Set("Content-Type", "application/json")
		if n >= 4 {
			json.NewEncoder(w).Encode(map[string]string{"status": "degraded", "message": "Service temporarily unavailable, please retry"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"status": "error", "message": "Wrong answer to security question."})
	}))
	defer srv.Close()

	ep := apischema.Endpoint{
		Path:       "/rest/user/reset-password",
		Method:     http.MethodPost,
		BodyFields: []string{"email", "answer", "new", "repeat"},
	}
	findings := SubmitAnswer(context.Background(), nil, srv.URL, ep, "real@target.test", "ActualRealPass1!", nil)
	for _, f := range findings {
		if f.Exploited {
			t.Fatalf("a server-side state drift unrelated to any answer being correct must never be reported as a bypass, got %+v", f)
		}
	}
}

func TestSubmitAnswer_PreservesTheRealPasswordOnSuccess(t *testing.T) {
	// The real safety property this package depends on: a successful
	// guess must set the new/repeat password fields to the account's
	// OWN real, already-working password -- never a synthesized value
	// that would lock the scan's own configured credential out.
	var capturedBody map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		if body["answer"] == "bella" {
			capturedBody = body
			json.NewEncoder(w).Encode(map[string]string{"status": "success"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"status": "error", "message": "no"})
	}))
	defer srv.Close()

	ep := apischema.Endpoint{
		Path:       "/rest/user/reset-password",
		Method:     http.MethodPost,
		BodyFields: []string{"email", "answer", "new", "repeat"},
	}
	findings := SubmitAnswer(context.Background(), nil, srv.URL, ep, "real@target.test", "ActualRealPass1!", nil)
	if len(findings) != 1 {
		t.Fatalf("expected the guess to succeed, got %+v", findings)
	}
	if capturedBody["new"] != "ActualRealPass1!" || capturedBody["repeat"] != "ActualRealPass1!" {
		t.Errorf("expected new/repeat password fields to be the account's REAL password, got new=%q repeat=%q",
			capturedBody["new"], capturedBody["repeat"])
	}
	if capturedBody["email"] != "real@target.test" {
		t.Errorf("expected the email field to be the known-real account, got %q", capturedBody["email"])
	}
}

// TestSubmitAnswer_DifferentialWithoutMarkerIsNotExploited covers
// Upgrade 1: a response that clears the full three-layer differential
// (differs from the wrong-answer baseline, reproduces, survives a
// fresh-wrong re-baseline) but exposes NO positive reset-/auth-success
// marker must still be REPORTED, yet downgraded to Exploited:false --
// never auto-claimed as a proven bypass.
func TestSubmitAnswer_DifferentialWithoutMarkerIsNotExploited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if strings.EqualFold(body["answer"], "bella") {
			// A genuinely DIFFERENT response shape, but with no password-
			// reset/success status and no session/auth token anywhere --
			// the "different but not positively an auth success" case.
			w.Write([]byte(`{"result":"ok","note":"proceed to the next step of the flow now that the challenge check matched the stored value here"}`))
			return
		}
		w.Write([]byte(`{"result":"no"}`))
	}))
	defer srv.Close()

	ep := apischema.Endpoint{
		Path:       "/rest/user/reset-password",
		Method:     http.MethodPost,
		BodyFields: []string{"email", "answer", "new", "repeat"},
	}
	findings := SubmitAnswer(context.Background(), nil, srv.URL, ep, "real@target.test", "ActualRealPass1!", nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 (downgraded) finding for a marker-less differential, got %d: %+v", len(findings), findings)
	}
	if findings[0].Exploited {
		t.Errorf("a differential without a positive auth-success marker must never be Exploited:true, got %+v", findings[0])
	}
	if findings[0].Severity != SeverityHigh || !strings.Contains(findings[0].Title, "not positively confirmed") {
		t.Errorf("expected the downgraded High 'not positively confirmed' finding, got %+v", findings[0])
	}
}

// TestSubmitAnswer_MarkerPresentIsExploited is the positive half of
// Upgrade 1: the SAME differential plus a real reset-success marker
// absent from the wrong baseline keeps Exploited:true Critical.
func TestSubmitAnswer_MarkerPresentIsExploited(t *testing.T) {
	srv := newFakeAnswerServer(t, "bella") // success returns {"status":"success","message":"Password has been reset"}
	defer srv.Close()
	ep := apischema.Endpoint{
		Path:       "/rest/user/reset-password",
		Method:     http.MethodPost,
		BodyFields: []string{"email", "answer", "new", "repeat"},
	}
	findings := SubmitAnswer(context.Background(), nil, srv.URL, ep, "real@target.test", "ActualRealPass1!", nil)
	if len(findings) != 1 || !findings[0].Exploited || findings[0].Severity != SeverityCritical {
		t.Fatalf("expected 1 Critical Exploited:true finding when a reset-success marker is present, got %+v", findings)
	}
}

// TestTestAPIEndpoint_UsernameVsEmailShapeGuard covers Upgrade 2: a
// server that differentiates purely by the identifier's SHAPE (anything
// with an "@" is treated one way, a bare username another) -- NOT by
// account existence. With a username credential, the old code paired it
// against an email-shaped fake and would report a format-driven false
// positive; the guard must instead pair it with a username-shaped fake,
// making both halves identical and producing NO finding.
func TestTestAPIEndpoint_UsernameVsEmailShapeGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("email")
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(id, "@") {
			// Email-shaped input: a long "question disclosed" shape.
			w.Write([]byte(`{"question":{"id":2,"question":"Mother's maiden name?"}}`))
			return
		}
		// Username-shaped input: a short generic shape. The difference here
		// is driven ENTIRELY by format, never by whether the account exists.
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	ep := apischema.Endpoint{
		Path:   "/rest/user/security-question",
		Method: http.MethodGet,
		Params: []apischema.Param{{Name: "email", In: "query"}},
	}
	findings := TestAPIEndpoint(context.Background(), nil, srv.URL, ep, "realuser", nil)
	if len(findings) != 0 {
		t.Errorf("a pure email-vs-username format difference must never be reported as account enumeration, got %+v", findings)
	}
}

// TestTestAPIEndpoint_UnclassifiableIdentifierIsSkipped covers the
// Upgrade-2 fallback: a credential that is neither email- nor username-
// shaped (here, one with whitespace) can't be given a same-shape fake,
// so the comparison is skipped entirely rather than run across a shape
// mismatch.
func TestTestAPIEndpoint_UnclassifiableIdentifierIsSkipped(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.Write([]byte(`{"question":"x"}`))
	}))
	defer srv.Close()
	ep := apischema.Endpoint{
		Path:   "/rest/user/security-question",
		Method: http.MethodGet,
		Params: []apischema.Param{{Name: "email", In: "query"}},
	}
	findings := TestAPIEndpoint(context.Background(), nil, srv.URL, ep, "has a space", nil)
	if len(findings) != 0 || hit {
		t.Errorf("an unclassifiable identifier must skip the comparison entirely (no request, no finding), got findings=%+v hit=%v", findings, hit)
	}
}

func TestRecoveryPath(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"/rest/user/security-question", true},
		{"/forgot-password", true},
		{"/api/account-recovery/start", true},
		{"/rest/user/reset-password", true},
		{"/rest/products/search", false},
		{"/api/users/profile", false},
	}
	for _, c := range cases {
		if got := RecoveryPath(c.path); got != c.want {
			t.Errorf("RecoveryPath(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

func TestHasEmailParam(t *testing.T) {
	yes := apischema.Endpoint{Params: []apischema.Param{{Name: "email", In: "query"}}}
	no := apischema.Endpoint{Params: []apischema.Param{{Name: "id", In: "query"}}}
	noBody := apischema.Endpoint{Params: []apischema.Param{{Name: "email", In: "body"}}} // wrong "In" -- not a query param
	if !HasEmailParam(yes) {
		t.Error("expected true for an email query param")
	}
	if HasEmailParam(no) {
		t.Error("expected false for an unrelated query param")
	}
	if HasEmailParam(noBody) {
		t.Error("expected false when the email-named field isn't actually a query param")
	}
}

func TestHasAnswerField(t *testing.T) {
	yes := apischema.Endpoint{BodyFields: []string{"email", "answer", "new"}}
	no := apischema.Endpoint{BodyFields: []string{"email", "new", "repeat"}}
	if !HasAnswerField(yes) {
		t.Error("expected true when an answer field is present")
	}
	if HasAnswerField(no) {
		t.Error("expected false when no answer field is present")
	}
}
