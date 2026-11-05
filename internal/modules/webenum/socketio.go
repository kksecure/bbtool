package webenum

import (
	"context"
	"io"
	"net/http"
	"strings"

	"bbtool/internal/rawreq"
)

// CheckSocketIO detects an exposed Socket.IO / Engine.IO endpoint that
// completes an UNAUTHENTICATED transport handshake. It requests the
// conventional handshake URL and only reports when the response is an
// unmistakable Engine.IO open packet (a "0{...}" JSON frame carrying the
// server-assigned "sid" plus the protocol's own ping/upgrade fields).
// Found live (pre-prodsocket.edutech.zone): the handshake returned a sid
// to an anonymous client. The handshake itself issuing a session before
// any auth means the real-time event surface -- whatever messages the
// app accepts/emits over that socket -- is reachable for manual review
// and is frequently where missing authorization actually lives.
//
// FP-safety: the match requires the exact Engine.IO open-frame shape
// (leading "0", a JSON object, and both "sid" and "pingInterval"/
// "upgrades" keys), which no ordinary HTML/JSON page produces, so a
// plain 200 can never be mistaken for a Socket.IO endpoint.
func CheckSocketIO(ctx context.Context, client *http.Client, baseURL string) []Finding {
	base := strings.TrimRight(baseURL, "/")
	// Try Engine.IO v4 then v3 (EIO=4/3) -- a server may pin either.
	for _, eio := range []string{"4", "3"} {
		if ctx.Err() != nil {
			return nil
		}
		probeURL := base + "/socket.io/?EIO=" + eio + "&transport=polling"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
		resp.Body.Close()
		sid, ok := engineIOHandshake(string(body))
		if !ok {
			continue
		}
		return []Finding{{
			Title:    "Exposed Socket.IO endpoint (unauthenticated handshake)",
			Severity: SeverityLow,
			Description: "A Socket.IO / Engine.IO endpoint at /socket.io/ completed a transport handshake for an anonymous request (Engine.IO protocol v" + eio + "), " +
				"issuing a server session id before any authentication. This is the real-time/WebSocket surface of the application. " +
				"The handshake being open is not itself a breach, but every event the socket accepts or broadcasts is now reachable for testing -- " +
				"real-time endpoints very commonly skip the authorization checks their HTTP counterparts enforce, so this is the entry point for message-level IDOR/authorization testing, unauthenticated subscription to other users' events, and input-validation on socket payloads.",
			Evidence:   "GET " + probeURL + "\nEngine.IO open frame returned sid=" + sid,
			URL:        probeURL,
			RawRequest: rawreq.Capture(req),
			Exploited:  false,
		}}
	}
	return nil
}

// engineIOHandshake returns the session id and true when body is an
// Engine.IO "open" packet: it begins with the '0' packet type, is a JSON
// object, and carries both a "sid" and one of the protocol's own
// handshake fields. Anything else returns false.
func engineIOHandshake(body string) (string, bool) {
	b := strings.TrimSpace(body)
	// Engine.IO v4 polling prefixes the frame with "0"; some responses
	// carry a length prefix (v3: `96:0{...}`) -- locate the first "0{".
	idx := strings.Index(b, "0{")
	if idx < 0 || idx > 16 {
		return "", false
	}
	j := b[idx+1:]
	if !strings.Contains(j, `"sid"`) {
		return "", false
	}
	if !strings.Contains(j, `"pingInterval"`) && !strings.Contains(j, `"upgrades"`) {
		return "", false
	}
	// Extract the sid value for evidence (best-effort, no full JSON parse
	// needed just for a short evidence string).
	if k := strings.Index(j, `"sid"`); k >= 0 {
		rest := j[k+5:]
		if c := strings.Index(rest, ":"); c >= 0 {
			rest = rest[c+1:]
			rest = strings.TrimSpace(rest)
			rest = strings.TrimPrefix(rest, `"`)
			if q := strings.IndexAny(rest, `",}`); q >= 0 {
				return rest[:q], true
			}
		}
	}
	return "unknown", true
}
