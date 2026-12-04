// Package livebrowser is the real browser behind the scan page's
// "bbtool Browser" pane: one headless Chrome per scan being viewed,
// whose active tab is streamed to the dashboard as JPEG frames
// (Page.startScreencast) while the viewer's mouse/keyboard/scroll go
// back in as real input events. Pages therefore load exactly as in a
// normal browser -- CSS, JavaScript, images, fonts and cookies all work,
// and a JavaScript dialog (an XSS payload's alert()) shows up in the UI.
//
// Showing a captured scan request never re-sends it: the tab navigates
// to the request's URL and the main document is answered from the
// captured response (Fetch.fulfillRequest), so the page shows exactly
// what the scanner got back while its subresources load live, with the
// scan's own session cookies.
package livebrowser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"

	"bbtool/internal/browserlaunch"
	"bbtool/internal/livetap"
)

const (
	userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	// idleClose: a session with no viewer for this long shuts its Chrome down.
	idleClose = 5 * time.Minute
	// maxTabs per session; a popup beyond it is closed with a notice.
	maxTabs = 12
	// maxSessions: opening one more closes the least recently viewed idle one.
	maxSessions = 4

	defaultW, defaultH = 1280, 800
	jpegQuality        = 75
)

// EntryLoader fetches one captured request of a scan (running tap's
// memory or the database).
type EntryLoader func(ctx context.Context, scanID string, id int64) (*livetap.Entry, error)

// CookieSeeder returns the session cookies a scan was configured with
// (scope cookie credentials), applied when its browser starts.
type CookieSeeder func(ctx context.Context, scanID string) []*proto.NetworkCookieParam

// Manager owns every scan's browser session.
type Manager struct {
	load  EntryLoader
	seeds CookieSeeder

	mu       sync.Mutex
	sessions map[string]*Session
	closed   bool
}

func NewManager(load EntryLoader, seeds CookieSeeder) *Manager {
	return &Manager{load: load, seeds: seeds, sessions: map[string]*Session{}}
}

// Get returns the scan's session, launching its browser on first use.
func (m *Manager) Get(scanID string) (*Session, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, errors.New("server shutting down")
	}
	if s := m.sessions[scanID]; s != nil && !s.isClosed() {
		m.mu.Unlock()
		return s, nil
	}
	// Make room: close the least recently viewed session nobody watches.
	if len(m.sessions) >= maxSessions {
		var victim *Session
		for _, s := range m.sessions {
			if s.viewerCount() == 0 && (victim == nil || s.lastSeen().Before(victim.lastSeen())) {
				victim = s
			}
		}
		if victim != nil {
			delete(m.sessions, victim.scanID)
			go victim.Close()
		}
	}
	m.mu.Unlock()

	s, err := newSession(m, scanID)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if old := m.sessions[scanID]; old != nil && !old.isClosed() {
		// Lost a race with another viewer opening the same scan.
		go s.Close()
		return old, nil
	}
	if m.closed {
		go s.Close()
		return nil, errors.New("server shutting down")
	}
	m.sessions[scanID] = s
	return s, nil
}

func (m *Manager) drop(s *Session) {
	m.mu.Lock()
	if m.sessions[s.scanID] == s {
		delete(m.sessions, s.scanID)
	}
	m.mu.Unlock()
}

// CloseAll shuts every browser down (server shutdown).
func (m *Manager) CloseAll() {
	m.mu.Lock()
	m.closed = true
	list := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		list = append(list, s)
	}
	m.sessions = map[string]*Session{}
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, s := range list {
		wg.Add(1)
		go func() { defer wg.Done(); s.Close() }()
	}
	wg.Wait()
}

// guard runs f in a new goroutine and turns a panic into a log line:
// this package runs inside bbtool-server next to live scans, and a bug
// here must never take the whole process (and those scans) down.
func guard(what string, f func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("livebrowser: recovered panic in %s: %v", what, r)
			}
		}()
		f()
	}()
}

// ---------------------------------------------------------------------

type tab struct {
	id      proto.TargetTargetID
	page    cdpSession // the tab's own (auto-attached) CDP session
	kind    string     // "scan" (shows the scan's requests) or "user"
	title   string
	url     string
	loading bool
	canBack bool
	canFwd  bool
	// captured: the tab currently shows a captured scan response (the
	// entry id), until the user navigates elsewhere.
	captured int64
	capURL   string

	pending   *livetap.Entry // next main-document load is answered with this
	pendingAt time.Time
	dialog    *Dialog
}

func (t *tab) frameID() proto.PageFrameID { return proto.PageFrameID(t.id) }

// cdpSession sends CDP commands to one attached target (flat session).
// Tabs use it directly instead of rod.Page: rod's own page attach can
// block forever on a popup that is still paused at creation.
type cdpSession struct {
	b   *rod.Browser
	id  proto.TargetSessionID
	ctx context.Context
}

func (c cdpSession) Call(ctx context.Context, _, method string, params interface{}) ([]byte, error) {
	return c.b.Call(ctx, string(c.id), method, params)
}
func (c cdpSession) GetSessionID() proto.TargetSessionID { return c.id }
func (c cdpSession) GetContext() context.Context         { return c.ctx }

// Dialog is an open JavaScript dialog (alert/confirm/prompt/beforeunload).
type Dialog struct {
	Tab           string `json:"tab"`
	Kind          string `json:"kind"`
	Message       string `json:"message"`
	URL           string `json:"url"`
	DefaultPrompt string `json:"defaultPrompt,omitempty"`
}

// TabInfo is a tab as shown in the UI's tab strip.
type TabInfo struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Title    string `json:"title"`
	URL      string `json:"url"`
	Loading  bool   `json:"loading"`
	CanBack  bool   `json:"canBack"`
	CanFwd   bool   `json:"canFwd"`
	Captured int64  `json:"captured,omitempty"`
}

type viewer struct {
	frames chan []byte
	ctrl   chan []byte
	done   chan struct{}
}

// Session is one scan's browser.
type Session struct {
	m      *Manager
	scanID string
	ctx    context.Context
	cancel context.CancelFunc
	l      *launcher.Launcher
	b      *rod.Browser

	mu        sync.Mutex
	tabs      []*tab
	active    *tab
	vw, vh    int
	viewers   map[*viewer]struct{}
	seen      time.Time
	idle      *time.Timer
	closed    bool
	casting   *tab // tab whose screencast is running
	inq       chan []byte
	wantKinds []string // kinds of tabs newTab is opening, oldest first
	closeOnce sync.Once
}

func newSession(m *Manager, scanID string) (*Session, error) {
	l := browserlaunch.New().Headless(true).Leakless(false).
		Set("ignore-certificate-errors").
		Set("user-agent", userAgent).
		Set("disable-blink-features", "AutomationControlled").
		Set("window-size", fmt.Sprintf("%d,%d", defaultW, defaultH)).
		Set("disable-extensions").
		Set("disable-sync").
		Set("disable-default-apps").
		Set("mute-audio").
		Set("hide-scrollbars", "false")
	if bin, ok := launcher.LookPath(); ok {
		l = l.Bin(bin) // never go-rod's auto-download (OOM history)
	}
	u, err := browserlaunch.Launch(l)
	if err != nil {
		browserlaunch.Release(l)
		return nil, fmt.Errorf("launching browser: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := rod.New().ControlURL(u).Context(ctx)
	if err := b.Connect(); err != nil {
		cancel()
		l.Kill()
		browserlaunch.Release(l)
		return nil, fmt.Errorf("connecting to browser: %w", err)
	}
	s := &Session{m: m, scanID: scanID, ctx: ctx, cancel: cancel, l: l, b: b,
		vw: defaultW, vh: defaultH, viewers: map[*viewer]struct{}{}, seen: time.Now(), inq: make(chan []byte, 1024)}
	guard("input worker", s.work)

	if m.seeds != nil {
		seedCtx, c := context.WithTimeout(ctx, 10*time.Second)
		if cookies := m.seeds(seedCtx, scanID); len(cookies) > 0 {
			_ = b.SetCookies(cookies)
		}
		c()
	}

	// Every page target (our own tabs and popups alike) is attached
	// while still paused, so its events are wired before any of its
	// JavaScript runs -- a popup that calls alert() on load would
	// otherwise block attaching to it forever. Targets that already
	// existed (Chrome's own startup tab) are closed.
	pre, _ := proto.TargetGetTargets{}.Call(b)
	_ = proto.TargetSetDiscoverTargets{Discover: true}.Call(b)
	events := b.Event()
	guard("event router", func() {
		for msg := range events {
			s.route(msg)
		}
	})
	if err := (proto.TargetSetAutoAttach{AutoAttach: true, WaitForDebuggerOnStart: true, Flatten: true}).Call(b); err != nil {
		s.Close()
		return nil, fmt.Errorf("browser auto-attach: %w", err)
	}
	if pre != nil {
		for _, ti := range pre.TargetInfos {
			if ti.Type == proto.TargetTargetInfoTypePage {
				_, _ = proto.TargetCloseTarget{TargetID: ti.TargetID}.Call(b)
			}
		}
	}

	if _, err := s.newTab("scan", ""); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Session) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Session) viewerCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.viewers)
}

func (s *Session) lastSeen() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen
}

// Close shuts the browser down and removes its profile.
func (s *Session) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		if s.idle != nil {
			s.idle.Stop()
		}
		for v := range s.viewers {
			close(v.done)
		}
		s.viewers = map[*viewer]struct{}{}
		s.mu.Unlock()
		s.m.drop(s)
		_ = s.b.Close()
		s.cancel()
		browserlaunch.Release(s.l)
	})
}

// ---------------------------------------------------------------------
// tabs

func (s *Session) newTab(kind, rawURL string) (*tab, error) {
	s.mu.Lock()
	n := len(s.tabs)
	s.mu.Unlock()
	if n >= maxTabs {
		return nil, fmt.Errorf("tab limit reached (%d) -- close a tab first", maxTabs)
	}
	s.mu.Lock()
	s.wantKinds = append(s.wantKinds, kind)
	s.mu.Unlock()
	res, err := proto.TargetCreateTarget{URL: "about:blank"}.Call(s.b)
	if err != nil {
		s.mu.Lock()
		if n := len(s.wantKinds); n > 0 {
			s.wantKinds = s.wantKinds[:n-1]
		}
		s.mu.Unlock()
		return nil, fmt.Errorf("opening tab: %w", err)
	}
	// onAttached registers it.
	deadline := time.Now().Add(10 * time.Second)
	for {
		if t := s.find(string(res.TargetID)); t != nil {
			if rawURL != "" {
				s.navigate(t, rawURL)
			}
			return t, nil
		}
		if time.Now().After(deadline) || s.isClosed() {
			return nil, errors.New("opening tab: the browser never attached to it")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// attach registers a new (still paused) tab, sets it up, resumes it
// and makes it active. The tab is registered first so none of its
// events are dropped. Its setup commands are sent together with the
// resume rather than before it, the way Puppeteer does: a paused popup
// doesn't answer Page.enable until it runs.
func (s *Session) attach(t *tab, resume func()) {
	s.mu.Lock()
	s.tabs = append(s.tabs, t)
	s.mu.Unlock()

	var wg sync.WaitGroup
	run := func(what string, f func(c cdpSession) error) {
		wg.Add(1)
		guard("tab setup", func() {
			defer wg.Done()
			if err := f(t.bounded(setupTimeout)); err != nil && !s.isClosed() {
				log.Printf("livebrowser: %s on new tab: %v", what, err)
			}
		})
	}
	// Document-only interception so a captured response can answer the
	// main document; every other request is never intercepted.
	run("Fetch.enable", func(c cdpSession) error {
		return proto.FetchEnable{Patterns: []*proto.FetchRequestPattern{{
			URLPattern: "*", ResourceType: proto.NetworkResourceTypeDocument, RequestStage: proto.FetchRequestStageRequest,
		}}}.Call(c)
	})
	run("Page.enable", func(c cdpSession) error { return proto.PageEnable{}.Call(c) })
	run("lifecycle events", func(c cdpSession) error { return proto.PageSetLifecycleEventsEnabled{Enabled: true}.Call(c) })
	run("viewport", func(c cdpSession) error { return s.viewportCall(c) })
	time.Sleep(30 * time.Millisecond) // let the setup commands go out first
	resume()
	wg.Wait()
	s.activate(t)
}

func (s *Session) find(id string) *tab {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tabs {
		if string(t.id) == id {
			return t
		}
	}
	return nil
}

func (s *Session) scanTab() *tab {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tabs {
		if t.kind == "scan" {
			return t
		}
	}
	return nil
}

func (s *Session) activate(t *tab) {
	s.mu.Lock()
	prev := s.casting
	s.active = t
	hasViewers := len(s.viewers) > 0
	s.mu.Unlock()
	if prev != nil && prev != t {
		_ = proto.PageStopScreencast{}.Call(prev.bounded(setupTimeout))
	}
	_ = proto.PageBringToFront{}.Call(t.bounded(setupTimeout))
	s.applyViewport(t)
	if hasViewers {
		s.startCast(t)
	}
	s.broadcastState()
}

func (s *Session) startCast(t *tab) {
	s.mu.Lock()
	w, h := s.vw, s.vh
	s.casting = t
	s.mu.Unlock()
	q, ew := jpegQuality, 1
	_ = proto.PageStopScreencast{}.Call(t.bounded(setupTimeout))
	_ = proto.PageStartScreencast{Format: proto.PageStartScreencastFormatJpeg, Quality: &q, MaxWidth: &w, MaxHeight: &h, EveryNthFrame: &ew}.Call(t.bounded(setupTimeout))
}

func (s *Session) stopCast() {
	s.mu.Lock()
	t := s.casting
	s.casting = nil
	s.mu.Unlock()
	if t != nil {
		_ = proto.PageStopScreencast{}.Call(t.bounded(setupTimeout))
	}
}

func (s *Session) applyViewport(t *tab) {
	_ = s.viewportCall(t.bounded(setupTimeout))
}

func (s *Session) viewportCall(c cdpSession) error {
	s.mu.Lock()
	w, h := s.vw, s.vh
	s.mu.Unlock()
	return proto.EmulationSetDeviceMetricsOverride{Width: w, Height: h, DeviceScaleFactor: 1, Mobile: false}.Call(c)
}

func (s *Session) closeTab(t *tab) {
	s.mu.Lock()
	idx := -1
	for i, x := range s.tabs {
		if x == t {
			idx = i
		}
	}
	if idx < 0 {
		s.mu.Unlock()
		return
	}
	// The scan tab is permanent (it is where scan requests open); closing
	// it just blanks it.
	if t.kind == "scan" {
		s.mu.Unlock()
		s.navigate(t, "about:blank")
		return
	}
	s.tabs = append(s.tabs[:idx], s.tabs[idx+1:]...)
	var next *tab
	if s.active == t && len(s.tabs) > 0 {
		next = s.tabs[min(idx, len(s.tabs)-1)]
	}
	if s.casting == t {
		s.casting = nil
	}
	s.mu.Unlock()
	_, _ = proto.TargetCloseTarget{TargetID: t.id}.Call(s.b)
	if next != nil {
		s.activate(next)
	} else {
		s.broadcastState()
	}
}

// route dispatches one CDP event: browser-level ones (no session) and
// those of each tab's session. It must stay fast -- every event of the
// browser passes through here.
func (s *Session) route(msg *rod.Message) {
	if msg.SessionID == "" {
		switch msg.Method {
		case (proto.TargetAttachedToTarget{}).ProtoEvent():
			var e proto.TargetAttachedToTarget
			if msg.Load(&e) {
				guard("attach", func() { s.onAttached(&e) })
			}
		case (proto.TargetTargetInfoChanged{}).ProtoEvent():
			var e proto.TargetTargetInfoChanged
			if msg.Load(&e) {
				s.onTargetInfo(e.TargetInfo)
			}
		case (proto.TargetTargetDestroyed{}).ProtoEvent():
			var e proto.TargetTargetDestroyed
			if msg.Load(&e) {
				id := e.TargetID
				guard("tab gone", func() { s.onTargetGone(id) })
			}
		}
		return
	}
	t := s.bySession(msg.SessionID)
	if t == nil {
		return
	}
	switch msg.Method {
	case (proto.PageScreencastFrame{}).ProtoEvent():
		var e proto.PageScreencastFrame
		if msg.Load(&e) {
			s.onFrame(t, &e)
		}
	case (proto.FetchRequestPaused{}).ProtoEvent():
		var e proto.FetchRequestPaused
		if msg.Load(&e) {
			guard("fulfill", func() { s.onPaused(t, &e) })
		}
	case (proto.PageJavascriptDialogOpening{}).ProtoEvent():
		var e proto.PageJavascriptDialogOpening
		if msg.Load(&e) {
			s.onDialog(t, &e)
		}
	case (proto.PageJavascriptDialogClosed{}).ProtoEvent():
		s.onDialogClosed(t)
	case (proto.PageFrameStartedLoading{}).ProtoEvent():
		var e proto.PageFrameStartedLoading
		if msg.Load(&e) && e.FrameID == t.frameID() {
			s.setLoading(t, true)
		}
	case (proto.PageFrameStoppedLoading{}).ProtoEvent():
		var e proto.PageFrameStoppedLoading
		if msg.Load(&e) && e.FrameID == t.frameID() {
			s.setLoading(t, false)
		}
	case (proto.PageFrameNavigated{}).ProtoEvent():
		var e proto.PageFrameNavigated
		if msg.Load(&e) && e.Frame != nil && e.Frame.ParentID == "" {
			s.onNavigated(t, e.Frame.URL)
		}
	case (proto.PageNavigatedWithinDocument{}).ProtoEvent():
		var e proto.PageNavigatedWithinDocument
		if msg.Load(&e) && e.FrameID == t.frameID() {
			s.onNavigated(t, e.URL)
		}
	}
}

func (s *Session) bySession(id proto.TargetSessionID) *tab {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tabs {
		if t.page.id == id {
			return t
		}
	}
	return nil
}

// onAttached adopts a newly created page target as a tab: one this
// package opened (newTab queued its kind) or a popup a page opened
// (target=_blank link, window.open), which becomes a tab of its own.
func (s *Session) onAttached(e *proto.TargetAttachedToTarget) {
	info := e.TargetInfo
	// Auto-attach pauses every new target until its events are wired.
	if info == nil || s.find(string(info.TargetID)) != nil {
		return
	}
	sess := cdpSession{b: s.b, id: e.SessionID, ctx: s.ctx}
	resume := func() { _ = proto.RuntimeRunIfWaitingForDebugger{}.Call(sess) }
	if info.Type != proto.TargetTargetInfoTypePage || s.isClosed() {
		resume()
		return
	}
	s.mu.Lock()
	kind := "user"
	if info.OpenerID == "" && len(s.wantKinds) > 0 {
		kind = s.wantKinds[0]
		s.wantKinds = s.wantKinds[1:]
	}
	full := len(s.tabs) >= maxTabs
	s.mu.Unlock()
	if full {
		resume()
		_, _ = proto.TargetCloseTarget{TargetID: info.TargetID}.Call(s.b)
		s.notice(fmt.Sprintf("A page tried to open a new tab, but the %d-tab limit is reached -- close a tab first.", maxTabs))
		return
	}
	t := &tab{id: info.TargetID, page: sess, kind: kind, title: info.Title, url: info.URL}
	s.attach(t, resume)
}

func (s *Session) onTargetInfo(info *proto.TargetTargetInfo) {
	if info == nil {
		return
	}
	s.mu.Lock()
	changed := false
	for _, t := range s.tabs {
		if t.id == info.TargetID {
			if t.title != info.Title || t.url != info.URL {
				t.title, t.url = info.Title, info.URL
				changed = true
			}
		}
	}
	s.mu.Unlock()
	if changed {
		s.broadcastState()
	}
}

func (s *Session) onTargetGone(id proto.TargetTargetID) {
	if t := s.find(string(id)); t != nil && t.kind != "scan" {
		s.closeTab(t)
	}
}

func (s *Session) setLoading(t *tab, v bool) {
	s.mu.Lock()
	t.loading = v
	s.mu.Unlock()
	s.broadcastState()
	if !v {
		guard("history", func() { s.refreshHistory(t) })
	}
}

func (s *Session) onNavigated(t *tab, u string) {
	s.mu.Lock()
	t.url = u
	if t.pending == nil && t.captured != 0 && !sameDoc(u, t.capURL) {
		t.captured = 0
	}
	s.mu.Unlock()
	s.broadcastState()
	guard("history", func() { s.refreshHistory(t) })
}

func sameDoc(a, b string) bool {
	strip := func(s string) string {
		if i := strings.IndexByte(s, '#'); i >= 0 {
			return s[:i]
		}
		return s
	}
	return strip(a) == strip(b)
}

func (s *Session) refreshHistory(t *tab) {
	h, err := proto.PageGetNavigationHistory{}.Call(t.bounded(setupTimeout))
	if err != nil {
		return
	}
	s.mu.Lock()
	t.canBack = h.CurrentIndex > 0
	t.canFwd = h.CurrentIndex < len(h.Entries)-1
	// The page's own document.title (set by its JavaScript too).
	if h.CurrentIndex >= 0 && h.CurrentIndex < len(h.Entries) && h.Entries[h.CurrentIndex].Title != "" {
		t.title = h.Entries[h.CurrentIndex].Title
	}
	s.mu.Unlock()
	s.broadcastState()
}

// ---------------------------------------------------------------------
// navigation

func normalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "about:blank"
	}
	low := strings.ToLower(raw)
	for _, p := range []string{"http://", "https://", "about:", "data:", "view-source:", "file:"} {
		if strings.HasPrefix(low, p) {
			return raw
		}
	}
	if !strings.Contains(raw, " ") && (strings.Contains(raw, ".") || strings.Contains(raw, ":") || strings.HasPrefix(low, "localhost")) {
		// Like a browser's address bar: local/IP hosts default to http,
		// everything else to https.
		host := low
		if i := strings.IndexAny(host, "/?#"); i >= 0 {
			host = host[:i]
		}
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || net.ParseIP(strings.Trim(host, "[]")) != nil {
			return "http://" + raw
		}
		return "https://" + raw
	}
	return "https://www.google.com/search?q=" + url.QueryEscape(raw)
}

func (s *Session) navigate(t *tab, raw string) {
	s.dismissDialog(t)
	s.mu.Lock()
	t.captured = 0
	t.pending = nil
	s.mu.Unlock()
	_, _ = proto.PageNavigate{URL: normalizeURL(raw)}.Call(t.bounded(navTimeout))
}

func (s *Session) history(t *tab, delta int) {
	s.dismissDialog(t)
	h, err := proto.PageGetNavigationHistory{}.Call(t.bounded(setupTimeout))
	if err != nil {
		return
	}
	i := h.CurrentIndex + delta
	if i < 0 || i >= len(h.Entries) {
		return
	}
	_ = proto.PageNavigateToHistoryEntry{EntryID: h.Entries[i].ID}.Call(t.bounded(inputTimeout))
}

// openEntry shows a captured scan request in a tab: the tab navigates to
// its URL and the main document is answered from the captured response.
func (s *Session) openEntry(t *tab, e *livetap.Entry) error {
	if e.Tunnel {
		return errors.New("this request went through an encrypted tunnel; its response was never decrypted, so there is nothing to render")
	}
	if e.Error != "" {
		return fmt.Errorf("this request failed (%s); there is no response to render", e.Error)
	}
	target := e.URL
	if i := strings.IndexByte(target, '#'); i >= 0 {
		target = target[:i]
	}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("cannot open %q in the browser", e.URL)
	}
	// The scan's own cookies for this request, so subresources and
	// anything the page fetches run in the same session.
	if raw := e.ReqHeader("Cookie"); raw != "" {
		var params []*proto.NetworkCookieParam
		for _, c := range (&http.Request{Header: http.Header{"Cookie": {raw}}}).Cookies() {
			params = append(params, &proto.NetworkCookieParam{
				Name: c.Name, Value: c.Value, URL: u.Scheme + "://" + u.Host + "/", Path: "/",
				Secure: u.Scheme == "https",
			})
		}
		if len(params) > 0 {
			_ = proto.NetworkSetCookies{Cookies: params}.Call(t.bounded(setupTimeout))
		}
	}
	s.dismissDialog(t)
	s.mu.Lock()
	t.pending = e
	t.pendingAt = time.Now()
	t.captured = e.ID
	t.capURL = target
	s.mu.Unlock()
	if _, err := (proto.PageNavigate{URL: target}).Call(t.bounded(navTimeout)); err != nil {
		s.mu.Lock()
		t.pending = nil
		t.captured = 0
		s.mu.Unlock()
		return err
	}
	s.broadcastState()
	return nil
}

var hopHeaders = map[string]bool{
	"content-encoding": true, "content-length": true, "transfer-encoding": true,
	"connection": true, "keep-alive": true, "proxy-connection": true, "upgrade": true, "trailer": true,
}

func (s *Session) onPaused(t *tab, e *proto.FetchRequestPaused) {
	s.mu.Lock()
	entry := t.pending
	if entry != nil && (e.FrameID != t.frameID() || time.Since(t.pendingAt) > 30*time.Second) {
		if time.Since(t.pendingAt) > 30*time.Second {
			t.pending = nil
		}
		entry = nil
	}
	if entry != nil {
		t.pending = nil
	}
	s.mu.Unlock()
	if entry == nil {
		_ = proto.FetchContinueRequest{RequestID: e.RequestID}.Call(t.bounded(setupTimeout))
		return
	}
	status, pairs := entry.RespHeaderPairs()
	if status < 200 || status > 599 {
		status = 200
	}
	headers := make([]*proto.FetchHeaderEntry, 0, len(pairs))
	for _, p := range pairs {
		if hopHeaders[strings.ToLower(p[0])] {
			continue
		}
		headers = append(headers, &proto.FetchHeaderEntry{Name: p[0], Value: p[1]})
	}
	body := entry.DecodedRespBody()
	if err := (proto.FetchFulfillRequest{RequestID: e.RequestID, ResponseCode: status, ResponseHeaders: headers, Body: body}).Call(t.bounded(setupTimeout)); err != nil {
		_ = proto.FetchContinueRequest{RequestID: e.RequestID}.Call(t.bounded(setupTimeout))
	}
}

// ---------------------------------------------------------------------
// dialogs

func (s *Session) onDialog(t *tab, e *proto.PageJavascriptDialogOpening) {
	d := &Dialog{Tab: string(t.id), Kind: string(e.Type), Message: e.Message, URL: e.URL, DefaultPrompt: e.DefaultPrompt}
	s.mu.Lock()
	t.dialog = d
	s.mu.Unlock()
	s.broadcast(map[string]any{"type": "dialog", "dialog": d})
}

func (s *Session) onDialogClosed(t *tab) {
	s.mu.Lock()
	had := t.dialog != nil
	t.dialog = nil
	s.mu.Unlock()
	if had {
		s.broadcast(map[string]any{"type": "dialogClosed", "tab": string(t.id)})
	}
}

func (s *Session) answerDialog(t *tab, accept bool, text string) {
	_ = proto.PageHandleJavaScriptDialog{Accept: accept, PromptText: text}.Call(t.bounded(setupTimeout))
}

// dismissDialog closes an open dialog before navigating: a page blocked
// on alert() cannot navigate.
func (s *Session) dismissDialog(t *tab) {
	s.mu.Lock()
	open := t.dialog != nil
	s.mu.Unlock()
	if open {
		s.answerDialog(t, true, "")
	}
}

// ---------------------------------------------------------------------
// streaming

func (s *Session) onFrame(t *tab, e *proto.PageScreencastFrame) {
	go func() { _ = proto.PageScreencastFrameAck{SessionID: e.SessionID}.Call(t.bounded(setupTimeout)) }()
	s.mu.Lock()
	if s.active != t {
		s.mu.Unlock()
		return
	}
	vs := make([]*viewer, 0, len(s.viewers))
	for v := range s.viewers {
		vs = append(vs, v)
	}
	s.mu.Unlock()
	for _, v := range vs {
		// Latest frame wins: a slow viewer skips frames instead of lagging.
		select {
		case v.frames <- e.Data:
		default:
			select {
			case <-v.frames:
			default:
			}
			select {
			case v.frames <- e.Data:
			default:
			}
		}
	}
}

func (s *Session) stateMsg() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	tabs := make([]TabInfo, 0, len(s.tabs))
	var dialogs []*Dialog
	for _, t := range s.tabs {
		tabs = append(tabs, TabInfo{ID: string(t.id), Kind: t.kind, Title: t.title, URL: t.url, Loading: t.loading,
			CanBack: t.canBack, CanFwd: t.canFwd, Captured: t.captured})
		if t.dialog != nil {
			dialogs = append(dialogs, t.dialog)
		}
	}
	active := ""
	if s.active != nil {
		active = string(s.active.id)
	}
	return map[string]any{"type": "state", "tabs": tabs, "active": active, "dialogs": dialogs, "viewport": []int{s.vw, s.vh}}
}

func (s *Session) broadcastState() { s.broadcast(s.stateMsg()) }

func (s *Session) notice(msg string) { s.broadcast(map[string]any{"type": "notice", "message": msg}) }

func (s *Session) broadcast(msg any) {
	b, err := json.Marshal(msg)
	if err != nil {
		return
	}
	s.mu.Lock()
	vs := make([]*viewer, 0, len(s.viewers))
	for v := range s.viewers {
		vs = append(vs, v)
	}
	s.mu.Unlock()
	for _, v := range vs {
		select {
		case v.ctrl <- b:
		default: // viewer hopelessly behind; it gets the next full state
		}
	}
}

// ---------------------------------------------------------------------
// viewer connection

// Conn is the transport a viewer is attached through (a WebSocket).
type Conn interface {
	SendText([]byte) error
	SendBinary([]byte) error
	Receive() ([]byte, error)
	Close() error
}

// Serve runs one viewer until it disconnects or the session closes.
func (s *Session) Serve(c Conn) {
	v := &viewer{frames: make(chan []byte, 1), ctrl: make(chan []byte, 256), done: make(chan struct{})}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = c.Close()
		return
	}
	s.viewers[v] = struct{}{}
	s.seen = time.Now()
	if s.idle != nil {
		s.idle.Stop()
		s.idle = nil
	}
	active := s.active
	s.mu.Unlock()

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-v.done:
				return
			case b := <-v.ctrl:
				if c.SendText(b) != nil {
					return
				}
			case f := <-v.frames:
				if c.SendBinary(f) != nil {
					return
				}
			}
		}
	}()
	s.broadcastState()
	if active != nil {
		// (Re)starting the cast makes Chrome emit a frame right away, so
		// a newly attached viewer never sits on a blank screen.
		s.startCast(active)
	}

	readErr := make(chan struct{})
	go func() {
		defer close(readErr)
		for {
			b, err := c.Receive()
			if err != nil {
				return
			}
			if isDialogAnswer(b) {
				// Must never wait behind a click that is itself
				// blocked on this very dialog.
				guard("dialog answer", func() { s.handle(b) })
				continue
			}
			select {
			case s.inq <- b:
			default: // hopelessly behind; drop (mouse moves mostly)
			}
		}
	}()
	select {
	case <-readErr:
	case <-writerDone:
	case <-v.done:
	}
	_ = c.Close()

	s.mu.Lock()
	if _, ok := s.viewers[v]; ok {
		delete(s.viewers, v)
		close(v.done)
	}
	last := len(s.viewers) == 0 && !s.closed
	s.seen = time.Now()
	if last {
		s.idle = time.AfterFunc(idleClose, func() {
			if s.viewerCount() == 0 {
				s.Close()
			}
		})
	}
	s.mu.Unlock()
	if last {
		s.stopCast()
	}
}

type inMsg struct {
	Type       string   `json:"type"`
	Tab        string   `json:"tab"`
	URL        string   `json:"url"`
	W          int      `json:"w"`
	H          int      `json:"h"`
	Event      string   `json:"event"`
	X          float64  `json:"x"`
	Y          float64  `json:"y"`
	DX         float64  `json:"dx"`
	DY         float64  `json:"dy"`
	Button     string   `json:"button"`
	Buttons    int      `json:"buttons"`
	ClickCount int      `json:"clickCount"`
	Modifiers  int      `json:"modifiers"`
	Key        string   `json:"key"`
	Code       string   `json:"code"`
	KeyCode    int      `json:"keyCode"`
	Text       string   `json:"text"`
	Accept     bool     `json:"accept"`
	EntryID    int64    `json:"entryId"`
	NewTab     bool     `json:"newTab"`
	Activate   bool     `json:"activate"`
	Commands   []string `json:"commands"`
}

// Input and navigation calls are bounded: a click that opens alert()
// does not return until the dialog is answered, and a navigation to a
// slow server does not return until it commits. The event itself is
// already delivered when the bound expires, so giving up waiting is
// harmless -- and it keeps one stuck call from freezing the viewer.
const (
	inputTimeout = 3 * time.Second
	setupTimeout = 10 * time.Second // any other single CDP command
	navTimeout   = 20 * time.Second
)

// bounded returns the tab's page with a deadline for one CDP call. The
// context is released by the timer itself.
func (t *tab) bounded(d time.Duration) cdpSession {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	time.AfterFunc(d, cancel)
	c := t.page
	c.ctx = ctx
	return c
}

func (s *Session) target(id string) *tab {
	if id != "" {
		if t := s.find(id); t != nil {
			return t
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

func isDialogAnswer(b []byte) bool {
	var m struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(b, &m) == nil && m.Type == "dialog"
}

// work applies viewer messages in order (input must not be reordered).
func (s *Session) work() {
	for {
		select {
		case <-s.ctx.Done():
			return
		case b := <-s.inq:
			func() {
				defer func() {
					if r := recover(); r != nil {
						log.Printf("livebrowser: recovered panic handling %s: %v", b, r)
					}
				}()
				s.handle(b)
			}()
		}
	}
}

func (s *Session) handle(raw []byte) {
	var m inMsg
	if json.Unmarshal(raw, &m) != nil {
		return
	}
	s.mu.Lock()
	s.seen = time.Now()
	s.mu.Unlock()
	switch m.Type {
	case "viewport":
		if m.W < 200 || m.H < 150 || m.W > 3840 || m.H > 2400 {
			return
		}
		s.mu.Lock()
		changed := s.vw != m.W || s.vh != m.H
		s.vw, s.vh = m.W, m.H
		a := s.active
		s.mu.Unlock()
		if changed && a != nil {
			s.applyViewport(a)
			s.startCast(a)
			s.broadcastState()
		}
	case "navigate":
		if t := s.target(m.Tab); t != nil {
			s.navigate(t, m.URL)
		}
	case "back":
		if t := s.target(m.Tab); t != nil {
			s.history(t, -1)
		}
	case "forward":
		if t := s.target(m.Tab); t != nil {
			s.history(t, 1)
		}
	case "reload":
		if t := s.target(m.Tab); t != nil {
			s.dismissDialog(t)
			_ = proto.PageReload{}.Call(t.bounded(inputTimeout))
		}
	case "stop":
		if t := s.target(m.Tab); t != nil {
			_ = proto.PageStopLoading{}.Call(t.bounded(setupTimeout))
		}
	case "newTab":
		if _, err := s.newTab("user", m.URL); err != nil {
			s.notice(err.Error())
		}
	case "closeTab":
		if t := s.find(m.Tab); t != nil {
			s.closeTab(t)
		}
	case "activate":
		if t := s.find(m.Tab); t != nil {
			s.activate(t)
		}
	case "dialog":
		if t := s.find(m.Tab); t != nil {
			s.answerDialog(t, m.Accept, m.Text)
		}
	case "mouse":
		t := s.target("")
		if t == nil {
			return
		}
		typ := map[string]proto.InputDispatchMouseEventType{
			"down": proto.InputDispatchMouseEventTypeMousePressed,
			"up":   proto.InputDispatchMouseEventTypeMouseReleased,
			"move": proto.InputDispatchMouseEventTypeMouseMoved,
		}[m.Event]
		if typ == "" {
			return
		}
		btn := proto.InputMouseButton(m.Button)
		if btn == "" {
			btn = proto.InputMouseButtonNone
		}
		buttons := m.Buttons
		_ = proto.InputDispatchMouseEvent{Type: typ, X: m.X, Y: m.Y, Button: btn, Buttons: &buttons, ClickCount: m.ClickCount, Modifiers: m.Modifiers}.Call(t.bounded(inputTimeout))
	case "wheel":
		if t := s.target(""); t != nil {
			_ = proto.InputDispatchMouseEvent{Type: proto.InputDispatchMouseEventTypeMouseWheel, X: m.X, Y: m.Y, DeltaX: m.DX, DeltaY: m.DY, Modifiers: m.Modifiers}.Call(t.bounded(inputTimeout))
		}
	case "key":
		t := s.target("")
		if t == nil {
			return
		}
		ev := proto.InputDispatchKeyEvent{Key: m.Key, Code: m.Code, WindowsVirtualKeyCode: m.KeyCode, NativeVirtualKeyCode: m.KeyCode, Modifiers: m.Modifiers, Commands: m.Commands}
		switch m.Event {
		case "down":
			if m.Text != "" {
				ev.Type = proto.InputDispatchKeyEventTypeKeyDown
				ev.Text = m.Text
				ev.UnmodifiedText = m.Text
			} else {
				ev.Type = proto.InputDispatchKeyEventTypeRawKeyDown
			}
		case "up":
			ev.Type = proto.InputDispatchKeyEventTypeKeyUp
		default:
			return
		}
		_ = ev.Call(t.bounded(inputTimeout))
	case "insertText":
		if t := s.target(""); t != nil && m.Text != "" {
			_ = proto.InputInsertText{Text: m.Text}.Call(t.bounded(inputTimeout))
		}
	case "openEntry":
		s.handleOpenEntry(m)
	}
}

func (s *Session) handleOpenEntry(m inMsg) {
	ctx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
	defer cancel()
	e, err := s.m.load(ctx, s.scanID, m.EntryID)
	if err != nil || e == nil {
		s.notice(fmt.Sprintf("could not load request #%d: %v", m.EntryID, err))
		return
	}
	var t *tab
	if m.NewTab {
		t, err = s.newTab("user", "")
		if err != nil {
			s.notice(err.Error())
			return
		}
	} else if t = s.scanTab(); t == nil {
		if t, err = s.newTab("scan", ""); err != nil {
			s.notice(err.Error())
			return
		}
	}
	if err := s.openEntry(t, e); err != nil {
		s.notice(err.Error())
		return
	}
	if m.Activate || m.NewTab {
		s.mu.Lock()
		already := s.active == t
		s.mu.Unlock()
		if !already {
			s.activate(t)
		}
	}
}
