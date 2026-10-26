// Package sse implements a minimal per-scan Server-Sent Events hub so
// the dashboard can watch scan progress live.
package sse

import (
	"encoding/json"
	"sync"
)

// Event is a single progress update for a scan.
type Event struct {
	Type string `json:"type"` // "phase", "asset", "finding", "log", "done"
	Data any    `json:"data"`
}

// Hub fans out events to subscribers, keyed by scan ID.
type Hub struct {
	mu   sync.Mutex
	subs map[string]map[chan Event]struct{}
}

func NewHub() *Hub {
	return &Hub{subs: make(map[string]map[chan Event]struct{})}
}

// Subscribe registers a new listener for scanID. Call the returned
// unsubscribe func when the client disconnects.
func (h *Hub) Subscribe(scanID string) (ch chan Event, unsubscribe func()) {
	// Buffered generously: verbose per-host/per-path progress logging can
	// burst well beyond a small buffer during the probe/webenum phases,
	// and a dropped event there is a dropped line of the live activity
	// feed the dashboard is built around.
	ch = make(chan Event, 1024)

	h.mu.Lock()
	if h.subs[scanID] == nil {
		h.subs[scanID] = make(map[chan Event]struct{})
	}
	h.subs[scanID][ch] = struct{}{}
	h.mu.Unlock()

	unsubscribe = func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if set, ok := h.subs[scanID]; ok {
			delete(set, ch)
			if len(set) == 0 {
				delete(h.subs, scanID)
			}
		}
		close(ch)
	}
	return ch, unsubscribe
}

// Publish delivers ev to every current subscriber of scanID. Slow
// subscribers that would block are skipped rather than stalling the scan.
func (h *Hub) Publish(scanID string, ev Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs[scanID] {
		select {
		case ch <- ev:
		default:
		}
	}
}

// PublishAll delivers ev to every current subscriber of every scan --
// used for alerts that aren't about one particular scan's progress (a
// MySQL/MariaDB outage, an internet connectivity outage) but need to
// reach whichever scan's live view happens to be open right now,
// without the publisher needing to track which scan IDs currently have
// listeners.
func (h *Hub) PublishAll(ev Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, set := range h.subs {
		for ch := range set {
			select {
			case ch <- ev:
			default:
			}
		}
	}
}

// MarshalSSE renders ev as a single "data: ...\n\n" SSE frame. Only
// ev.Data is marshaled into the payload -- ev.Type is already carried by
// the SSE "event:" field, so clients get the flat object they expect
// (e.g. {"message":...,"at":...} for a "log" event, not a re-wrapped
// {"type":"log","data":{...}}).
func MarshalSSE(ev Event) ([]byte, error) {
	payload, err := json.Marshal(ev.Data)
	if err != nil {
		return nil, err
	}
	out := append([]byte("event: "+ev.Type+"\ndata: "), payload...)
	out = append(out, '\n', '\n')
	return out, nil
}
