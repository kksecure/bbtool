package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-rod/rod/lib/proto"
	"golang.org/x/net/websocket"

	"bbtool/internal/livebrowser"
	"bbtool/internal/livetap"
	"bbtool/internal/modules/authcrawl"
	"bbtool/internal/scope"
)

// newBrowserManager wires the Live Browser pane's real browser to this
// server's stored traffic and scan scopes.
func (s *Server) newBrowserManager() *livebrowser.Manager {
	load := func(ctx context.Context, scanID string, id int64) (*livetap.Entry, error) {
		if tap := livetap.Lookup(scanID); tap != nil {
			if e, ok := tap.Get(id); ok {
				return e, nil
			}
		}
		e, found, err := s.st.GetLiveRequest(ctx, scanID, id)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, errors.New("request not found (it may still be being saved -- try again in a moment)")
		}
		return e, nil
	}
	seeds := func(ctx context.Context, scanID string) []*proto.NetworkCookieParam {
		sc, err := s.st.GetScan(ctx, scanID)
		if err != nil {
			return nil
		}
		var sp scope.Scope
		if json.Unmarshal([]byte(sc.ScopeJSON), &sp) != nil {
			return nil
		}
		var out []*proto.NetworkCookieParam
		for _, cc := range sp.CookieCredentials {
			host := strings.TrimSpace(strings.ToLower(cc.Host))
			wildcard := strings.HasPrefix(host, "*.")
			host = strings.TrimPrefix(host, "*.")
			if host == "" {
				continue
			}
			for _, p := range authcrawl.NetworkCookieParams(authcrawl.ParseCookieText(cc.Cookie), "https://"+host+"/") {
				if wildcard && p.Domain == "" {
					p.Domain = "." + host
				}
				if p.Path == "" {
					p.Path = "/"
				}
				out = append(out, p)
			}
		}
		return out
	}
	return livebrowser.NewManager(load, seeds)
}

// CloseBrowsers shuts down every Live Browser session (server shutdown).
func (s *Server) CloseBrowsers() {
	if s.browsers != nil {
		s.browsers.CloseAll()
	}
}

type wsConn struct{ ws *websocket.Conn }

func (c wsConn) SendText(b []byte) error   { return websocket.Message.Send(c.ws, string(b)) }
func (c wsConn) SendBinary(b []byte) error { return websocket.Message.Send(c.ws, b) }
func (c wsConn) Close() error              { return c.ws.Close() }
func (c wsConn) Receive() ([]byte, error) {
	var b []byte
	err := websocket.Message.Receive(c.ws, &b)
	return b, err
}

// browserOriginOK only lets the dashboard itself (same host, or the Vite
// dev server on localhost) drive the browser: any other web page the
// operator has open must not be able to connect and control it.
// Non-browser clients send no Origin and aren't a cross-site risk.
func browserOriginOK(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	h := u.Hostname()
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// browserSocket is the Live Browser pane's WebSocket: JPEG frames of the
// active tab go out as binary messages, tab/dialog state as JSON text;
// the viewer's input and commands come back as JSON (see
// livebrowser.Session.handle).
func (s *Server) browserSocket(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !browserOriginOK(r) {
		writeError(w, http.StatusForbidden, "origin not allowed")
		return
	}
	if _, err := s.st.GetScan(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}
	sess, err := s.browsers.Get(id)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "could not start the browser: "+err.Error())
		return
	}
	websocket.Server{
		Handshake: func(*websocket.Config, *http.Request) error { return nil }, // origin checked above
		Handler: func(ws *websocket.Conn) {
			ws.PayloadType = websocket.BinaryFrame
			sess.Serve(wsConn{ws})
		},
	}.ServeHTTP(w, r)
}
