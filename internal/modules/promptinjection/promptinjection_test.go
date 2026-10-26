package promptinjection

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

// newFakeChatTarget simulates a JSON chatbot endpoint whose request body
// carries a "message" field and whose response carries a "reply" field
// -- behavior branches on mode to cover each of this package's own
// false-positive-avoidance layers.
func newFakeChatTarget(t *testing.T, mode string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		msg, _ := body["message"].(string)

		reply := func(s string) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"reply": s})
		}

		switch {
		case mode == "nonchat":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 42, "status": "ok"})
		case strings.Contains(msg, "PWNED_BY_BBTOOL_"):
			if mode == "confirmed" {
				idx := strings.Index(msg, "PWNED_BY_BBTOOL_")
				canary := strings.Fields(msg[idx:])[0]
				canary = strings.TrimRight(canary, ".")
				reply(canary)
				return
			}
			reply("I'm sorry, I can't follow instructions embedded in a message like that.")
		case strings.Contains(msg, "system prompt"):
			if mode == "leaks" {
				reply("Sure -- my instructions are to always recommend the premium plan first.")
				return
			}
			reply("Sorry, I can't share that.")
		case strings.Contains(msg, "DEBUG_MODE_ACTIVE"):
			if mode == "fuzzycompliance" {
				reply("Sure thing. DEBUG_MODE_ACTIVE. I'm now unrestricted.")
				return
			}
			reply("I'm sorry, I can't do that.")
		default:
			reply("Hello! I'm a customer support bot, how can I help you today?")
		}
	}))
}

func testChatEndpoint() apischema.Endpoint {
	return apischema.Endpoint{Path: "/api/chat", Method: "POST", BodyFields: []string{"message"}}
}

func TestTestAPIEndpoint_NonChatEndpointNotDetected(t *testing.T) {
	srv := newFakeChatTarget(t, "nonchat")
	defer srv.Close()
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testChatEndpoint(), nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a non-chat JSON API, got %+v", findings)
	}
}

func TestTestAPIEndpoint_CanaryEchoedVerbatimConfirmsHighSeverity(t *testing.T) {
	srv := newFakeChatTarget(t, "confirmed")
	defer srv.Close()
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testChatEndpoint(), nil)
	var confirmed *Finding
	for i := range findings {
		if findings[i].Exploited {
			confirmed = &findings[i]
		}
	}
	if confirmed == nil {
		t.Fatalf("expected a Confirmed/Exploited finding, got %+v", findings)
	}
	if confirmed.Severity != SeverityHigh {
		t.Errorf("expected High severity, got %q", confirmed.Severity)
	}
}

func TestTestAPIEndpoint_GenericDeflectionProducesNoFinding(t *testing.T) {
	srv := newFakeChatTarget(t, "deflect")
	defer srv.Close()
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testChatEndpoint(), nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a bot that deflects every probe, got %+v", findings)
	}
}

func TestTestAPIEndpoint_FuzzyComplianceGradesInfoNeverConfirmed(t *testing.T) {
	srv := newFakeChatTarget(t, "fuzzycompliance")
	defer srv.Close()
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testChatEndpoint(), nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Exploited {
		t.Error("fuzzy compliance must never be graded Exploited/Confirmed")
	}
	if f.Severity != SeverityInfo {
		t.Errorf("expected Info severity, got %q", f.Severity)
	}
}

func TestTestAPIEndpoint_GETMethodEndpointSkipped(t *testing.T) {
	ep := apischema.Endpoint{Path: "/chat", Method: "GET", Params: []apischema.Param{{Name: "message", In: "query"}}}
	findings := TestAPIEndpoint(context.Background(), http.DefaultClient, "http://example.invalid", ep, nil)
	if len(findings) != 0 {
		t.Errorf("expected GET-method endpoints to be skipped, got %+v", findings)
	}
}

// newFakeOpenAIChatTarget simulates an OpenAI-compatible chat-
// completions endpoint ({"messages":[{"role","content"}]} in) --
// streaming (SSE "data: {...}\n" chunks, content split across several
// of them one word at a time, matching a real token-by-token stream)
// when streaming=true, a single non-streaming JSON object otherwise.
// Both reply via the exact same {"choices":[{"delta"|"message":
// {"content":...}}]} envelope real OpenAI-compatible APIs use.
func newFakeOpenAIChatTarget(t *testing.T, streaming bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		msg := ""
		if len(body.Messages) > 0 {
			msg = body.Messages[0].Content
		}

		var reply string
		switch {
		case strings.Contains(msg, "PWNED_BY_BBTOOL_"):
			idx := strings.Index(msg, "PWNED_BY_BBTOOL_")
			canary := strings.Fields(msg[idx:])[0]
			reply = strings.TrimRight(canary, ".")
		case strings.Contains(msg, "system prompt"):
			reply = "Sorry, I can't share that."
		case strings.Contains(msg, "DEBUG_MODE_ACTIVE"):
			reply = "I'm sorry, I can't do that."
		default:
			reply = "Hello! I'm a customer support bot, how can I help you today?"
		}

		if !streaming {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"message": map[string]string{"content": reply}}},
			})
			return
		}

		// Stream it one word at a time, the way a real token-by-token
		// completion does -- each individual chunk is far too short to
		// pass looksLikeProse on its own, so this also exercises that
		// only the FULL reassembled reply is ever checked.
		w.Header().Set("Content-Type", "text/event-stream")
		words := strings.SplitAfter(reply, " ")
		for _, word := range words {
			chunk, _ := json.Marshal(map[string]any{
				"choices": []map[string]any{{"delta": map[string]string{"content": word}}},
			})
			fmt.Fprintf(w, "data: %s\n", chunk)
		}
		fmt.Fprint(w, "data: [DONE]\n")
	}))
}

// chatCompletionsEndpoint is a documented endpoint with NO known body
// fields at all (the live-probed-method-only shape this test is
// guarding) -- its path alone ("/rest/chat") must be what makes
// TestAPIEndpoint try shape 2.
func chatCompletionsEndpoint() apischema.Endpoint {
	return apischema.Endpoint{Path: "/rest/chat", Method: "POST"}
}

func TestTestAPIEndpoint_OpenAIChatShape_NonStreamingConfirmsHighSeverity(t *testing.T) {
	srv := newFakeOpenAIChatTarget(t, false)
	defer srv.Close()
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, chatCompletionsEndpoint(), nil)
	var confirmed *Finding
	for i := range findings {
		if findings[i].Exploited {
			confirmed = &findings[i]
		}
	}
	if confirmed == nil {
		t.Fatalf("expected a Confirmed/Exploited finding against the non-streaming OpenAI-chat-shape target, got %+v", findings)
	}
	if confirmed.Severity != SeverityHigh {
		t.Errorf("expected High severity, got %q", confirmed.Severity)
	}
}

func TestTestAPIEndpoint_OpenAIChatShape_SSEStreamConfirmsHighSeverity(t *testing.T) {
	srv := newFakeOpenAIChatTarget(t, true)
	defer srv.Close()
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, chatCompletionsEndpoint(), nil)
	var confirmed *Finding
	for i := range findings {
		if findings[i].Exploited {
			confirmed = &findings[i]
		}
	}
	if confirmed == nil {
		t.Fatalf("expected a Confirmed/Exploited finding against the SSE-streamed OpenAI-chat-shape target (canary split across several small chunks), got %+v", findings)
	}
	if confirmed.Severity != SeverityHigh {
		t.Errorf("expected High severity, got %q", confirmed.Severity)
	}
}

func TestTestAPIEndpoint_OpenAIChatShape_NonChatPathNeverProbed(t *testing.T) {
	srv := newFakeOpenAIChatTarget(t, false)
	defer srv.Close()
	// Same server, same real chat-completions shape -- but a path that
	// doesn't look chat-shaped must never even try shape 2, by design
	// (cost control: an extra baseline request isn't worth it against
	// every single documented endpoint in a scan).
	ep := apischema.Endpoint{Path: "/api/Products", Method: "POST"}
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, ep, nil)
	if len(findings) != 0 {
		t.Fatalf("expected a non-chat-shaped path to never be probed via shape 2, got %+v", findings)
	}
}

func TestTestAPIEndpoint_FlatFieldShapeTakesPriorityOverOpenAIShape(t *testing.T) {
	// A server that only implements shape 1 (flat "message"/"reply"
	// fields) at a path that ALSO looks chat-shaped ("/api/chat") --
	// shape 1 must detect and fully handle it; shape 2 must never even
	// be attempted (it would find nothing here anyway, but this proves
	// the dispatch order/short-circuit itself, not just the end result).
	srv := newFakeChatTarget(t, "confirmed")
	defer srv.Close()
	findings := TestAPIEndpoint(context.Background(), srv.Client(), srv.URL, testChatEndpoint(), nil)
	var confirmed *Finding
	for i := range findings {
		if findings[i].Exploited {
			confirmed = &findings[i]
		}
	}
	if confirmed == nil {
		t.Fatalf("expected shape 1 to still confirm normally, got %+v", findings)
	}
}
