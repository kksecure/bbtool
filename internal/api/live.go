package api

import (
	"bytes"
	"net/http"
	"strconv"
	"strings"
	"time"

	"bbtool/internal/livetap"
	"bbtool/internal/sse"
)

const liveSnapshotRows = 400

// liveStream streams a scan's Live Tap traffic (scope.EnableLiveBrowser)
// as SSE: one "snapshot" event (newest captured requests + totals), then
// "batch" events of newly captured requests (the tap batches every
// ~250ms, so a scan firing thousands of requests can't flood the UI)
// and periodic "stats" events. Ends with "stopped" when the scan's tap
// stops. A scan whose tap is gone (finished, server restarted) still
// gets its stored traffic as a snapshot followed by "stopped". 404 only
// when nothing was ever captured -- the UI retries while the scan runs.
func (s *Server) liveStream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tap := livetap.Lookup(id)
	var stored map[string]any
	if tap == nil {
		counts, total, err := s.st.LiveModuleCounts(r.Context(), id)
		if err != nil || total == 0 {
			writeError(w, http.StatusNotFound, "no live traffic for this scan (Live Browser not enabled, or the scan hasn't sent anything yet)")
			return
		}
		entries, err := s.st.QueryLiveRequests(r.Context(), id, "", "", 0, liveSnapshotRows)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		reverse(entries) // snapshot is oldest-first, like the tap's
		stored = map[string]any{"stats": livetap.Stats{Total: total, ByModule: counts}, "entries": entries}
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	send := func(typ string, data any) bool {
		frame, err := sse.MarshalSSE(sse.Event{Type: typ, Data: data})
		if err != nil {
			return true
		}
		if _, err := w.Write(frame); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	if stored != nil {
		if send("snapshot", stored) {
			send("stopped", stored["stats"])
		}
		return
	}

	snapshot, ch, cancel := tap.Subscribe()
	defer cancel()
	if !send("snapshot", map[string]any{"stats": tap.Stats(), "entries": snapshot}) {
		return
	}
	stats := time.NewTicker(2 * time.Second)
	defer stats.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case batch, ok := <-ch:
			if !ok {
				send("stopped", tap.Stats())
				return
			}
			if !send("batch", batch) {
				return
			}
		case <-stats.C:
			if !send("stats", tap.Stats()) {
				return
			}
		}
	}
}

func reverse[T any](s []T) {
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
}

// liveQuery pages through a scan's ENTIRE stored traffic, newest first:
// ?module= (one check), ?q= (URL substring, raw or decoded), ?before=
// (only requests older than this id -- pass the last id shown to load
// the next page), ?limit= (default 500, max 2000).
func (s *Server) liveQuery(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	qv := r.URL.Query()
	limit := 500
	if n, err := strconv.Atoi(qv.Get("limit")); err == nil && n > 0 && n <= 2000 {
		limit = n
	}
	before, _ := strconv.ParseInt(qv.Get("before"), 10, 64)
	out, err := s.st.QueryLiveRequests(r.Context(), id, qv.Get("module"), qv.Get("q"), before, limit)
	if err != nil {
		// DB unavailable: fall back to what the running tap holds in memory.
		if tap := livetap.Lookup(id); tap != nil && before == 0 {
			writeJSON(w, http.StatusOK, tap.Query(qv.Get("module"), qv.Get("q"), limit))
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// liveEntryResponse is one captured request with its bodies as text.
type liveEntryResponse struct {
	*livetap.Entry
	ReqBody    string `json:"reqBody"`
	RespBody   string `json:"respBody"`
	RespBinary bool   `json:"respBinary"`
}

// liveEntry returns one captured request/response in full: from the
// running tap's memory when it's recent, else from the database (every
// request is stored).
func (s *Server) liveEntry(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	eid, err := strconv.ParseInt(r.PathValue("entryId"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad entry id")
		return
	}
	var e *livetap.Entry
	if tap := livetap.Lookup(id); tap != nil {
		e, _ = tap.Get(eid)
	}
	if e == nil {
		stored, found, err := s.st.GetLiveRequest(r.Context(), id, eid)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !found {
			writeError(w, http.StatusNotFound, "request not found (it may still be being saved -- try again in a moment)")
			return
		}
		e = stored
	}
	body := e.DecodedRespBody()
	out := liveEntryResponse{Entry: e, ReqBody: string(e.ReqBody)}
	// A capture cut mid-rune is still text; only NUL bytes mark binary.
	if bytes.IndexByte(body[:min(len(body), 1024)], 0) >= 0 {
		out.RespBinary = true
	} else {
		out.RespBody = strings.ToValidUTF8(string(body), "�")
	}
	writeJSON(w, http.StatusOK, out)
}
