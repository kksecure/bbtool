package scan

import (
	"context"
	"strings"
	"testing"
	"time"

	"bbtool/internal/sse"
	"bbtool/internal/store"
)

// TestLog_PublishesLiveNarration locks in the current (2026-09-05)
// user decision: log() must actually publish every progress-narration
// call, reversing an earlier (2026-09-02) decision that made it a
// no-op -- the user explicitly asked for full step-by-step verbosity
// again. This test fails loudly if a future change accidentally turns
// it back into a no-op without that being a deliberate choice.
func TestLog_PublishesLiveNarration(t *testing.T) {
	st := store.OpenTest(t)
	hub := sse.NewHub()
	o := New(st, hub)

	ch, unsubscribe := hub.Subscribe("s1")
	defer unsubscribe()

	o.log("s1", "some progress narration that should now be visible")

	select {
	case ev := <-ch:
		if ev.Type != "log" {
			t.Errorf("expected a \"log\" event, got type %q", ev.Type)
		}
		data, ok := ev.Data.(map[string]any)
		if !ok || data["message"] != "some progress narration that should now be visible" {
			t.Errorf("expected the exact message to be published, got %+v", ev.Data)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected log() to publish an event, got nothing")
	}
}

// TestPersistFinding_LogLineDistinguishesExploited confirms the
// user's explicit 2026-09-05 ask: a confirmed-exploited finding's live
// log line must be visibly, literally distinct ("EXPLOITED [...]")
// from a plain one ("finding [...]"), not just a flag buried in the
// finding's own data -- the frontend styles a line entirely off this
// leading word (see ScanDetail.tsx's classifyLogLine).
func TestPersistFinding_LogLineDistinguishesExploited(t *testing.T) {
	st := store.OpenTest(t)
	if err := st.CreateScan(context.Background(), store.Scan{ID: "s2", TargetDomain: "example.com", ScopeJSON: "{}", Status: store.StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	hub := sse.NewHub()
	o := New(st, hub)

	logCh, unsubLog := hub.Subscribe("s2")
	defer unsubLog()

	o.persistFinding(context.Background(), "s2", nil, "webenum", "Plain finding", "info", "desc", "", "https://example.com", false)
	plainMsg := waitForLogMessage(t, logCh)
	if !strings.HasPrefix(plainMsg, "finding [") {
		t.Errorf("expected a non-exploited finding's log line to start with \"finding [\", got %q", plainMsg)
	}

	o.persistFinding(context.Background(), "s2", nil, "sqlmap:hoh-exploit", "Real exploit", "critical", "desc", "", "https://example.com", true)
	exploitedMsg := waitForLogMessage(t, logCh)
	if !strings.HasPrefix(exploitedMsg, "EXPLOITED [") {
		t.Errorf("expected an exploited finding's log line to start with \"EXPLOITED [\", got %q", exploitedMsg)
	}
}

// waitForLogMessage drains SSE events on ch until it finds a "log"
// event's message (skipping the "finding" event each persistFinding
// call also publishes), or fails the test after a timeout.
func waitForLogMessage(t *testing.T, ch <-chan sse.Event) string {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev := <-ch:
			if ev.Type != "log" {
				continue
			}
			data, ok := ev.Data.(map[string]any)
			if !ok {
				t.Fatalf("log event had unexpected Data shape: %+v", ev.Data)
			}
			msg, _ := data["message"].(string)
			return msg
		case <-deadline:
			t.Fatal("timed out waiting for a \"log\" event")
		}
	}
}
