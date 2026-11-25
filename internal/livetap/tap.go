// Package livetap is bbtool's per-scan "Live Tap": a small in-process
// recording HTTP(S) proxy that every outbound request of a scan with
// scope.EnableLiveBrowser routes through (via httpproxy.Apply), so the
// UI can show -- live, per request -- what each vulnerability check is
// actually sending and what the target answered.
//
// It is OBSERVE-ONLY by design. It must never change what a check sees:
//   - responses are streamed through (flushed per read), never buffered,
//     so timing-based checks (blind SQLi, cmd injection sleep payloads)
//     don't pick up extra latency;
//   - an upstream failure is passed on as a closed connection -- the
//     tap never synthesizes its own error page (the exact bug shape
//     Burp's own synthetic TLS-error page caused before);
//   - no Content-Type / Date header is ever added to a response that
//     didn't have one (net/http's server would otherwise sniff/add);
//   - the Host header, request-target encoding and body are forwarded
//     as received (hostheader/path-traversal payloads stay intact);
//   - a client that verifies TLS keeps verifying: the tap then verifies
//     the real upstream certificate itself; a client whose TLS config
//     the tap can't vouch for is blind-tunnelled (not decrypted).
//
// If an upstream proxy (BBTOOL_PROXY / Burp) is configured, the tap
// chains to it, so Burp still sees every request exactly as before.
package livetap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxReqBody  = 16 << 10 // request body bytes kept per entry
	maxRespBody = 64 << 10 // response body bytes kept per entry
	// Bodies are kept per module (a module firing thousands of payloads
	// can't push every OTHER module's recent requests out) under one
	// overall memory budget.
	detailPerModule = 400      // newest entries WITH bodies, per module
	detailBudget    = 96 << 20 // total body bytes kept per scan
	summaryRing     = 5000     // newest entries kept as summaries (all modules)
	// Summaries are ALSO kept per module, so filtering the list to a quiet
	// module still finds its requests after a noisy one (fuzz: 50k+
	// requests) has rolled the shared ring over many times.
	summaryPerModule = 1000
	snapshotSize     = 400 // summaries sent to a newly-connected viewer
	flushInterval    = 250 * time.Millisecond
	subscriberBuf    = 64
	keepStoppedTap   = 4 // finished scans whose captured traffic stays viewable
)

// Mode values carried as the proxy-URL password (see ProxyURL).
const (
	ModeMITM   = "m" // client skips TLS verification: decrypt, upstream skips too
	ModeVerify = "v" // client verifies and trusts our CA: decrypt, upstream VERIFIES
	ModeTunnel = "t" // don't decrypt: blind CONNECT tunnel
)

// Summary is one captured request as the live list shows it.
type Summary struct {
	ID          int64     `json:"id"`
	Time        time.Time `json:"time"`
	Module      string    `json:"module"`
	Method      string    `json:"method"`
	URL         string    `json:"url"`
	Host        string    `json:"host"`
	Status      int       `json:"status"`
	ReqSize     int64     `json:"reqSize"`
	RespSize    int64     `json:"respSize"`
	ContentType string    `json:"contentType,omitempty"`
	DurationMs  int64     `json:"durationMs"`
	Error       string    `json:"error,omitempty"`
	Tunnel      bool      `json:"tunnel,omitempty"`
}

// Entry is a Summary plus the captured request/response.
type Entry struct {
	Summary
	ReqHeaders    string `json:"reqHeaders"`
	ReqBody       []byte `json:"-"`
	ReqTruncated  bool   `json:"reqTruncated"`
	RespHeaders   string `json:"respHeaders"`
	RespBody      []byte `json:"-"`
	RespTruncated bool   `json:"respTruncated"`
}

// Stats is the tap's running totals.
type Stats struct {
	Active   bool             `json:"active"`
	Total    int64            `json:"total"`
	ByModule map[string]int64 `json:"byModule"`
	// PersistLost counts requests that could not be saved to the
	// database (queue overflow / DB error) -- shown so a gap is never silent.
	PersistLost int64 `json:"persistLost,omitempty"`
}

// Tap is one scan's recording proxy.
type Tap struct {
	scanID string
	ca     *certAuthority
	ln     net.Listener
	mitmLn *chanListener
	srv    *http.Server
	addr   string

	upInsecure *http.Transport
	upVerify   *http.Transport
	upstream   *url.URL

	nextID atomic.Int64

	sink        Sink
	persistCh   chan *Entry
	persistDone chan struct{}
	persistLost atomic.Int64
	stopped     atomic.Bool

	mu          sync.Mutex
	summaries   []Summary // ring, oldest first after wrap via sumStart
	sumStart    int
	details     map[int64]*Entry
	byModQueue  map[string][]int64 // per-module FIFO of kept detail IDs
	globalQueue []int64            // all kept detail IDs, oldest first (lazily compacted)
	detailBytes int
	byModule    map[string]int64
	modSums     map[string][]Summary // per-module summaries, oldest first
	total       int64
	pending     []Summary
	subs        map[chan []Summary]struct{}

	toolMu  sync.Mutex
	toolLns map[string]net.Listener // label -> dedicated listener (ToolProxyURL)

	tunnelsMu sync.Mutex
	tunnels   map[net.Conn]struct{}

	done chan struct{}
}

var (
	regMu    sync.Mutex
	registry = map[string]*Tap{}
	stopped  []string // scanIDs of stopped taps, oldest first
)

// Start launches a tap for scanID on a random loopback port. upstream
// is the proxy the tap itself forwards through ("" for direct).
// Sink persists captured requests (store.Store implements it), so a
// scan's ENTIRE traffic stays viewable -- memory only holds the newest.
type Sink interface {
	SaveLiveRequests(ctx context.Context, scanID string, entries []*Entry) error
}

// Config configures a tap. FirstID continues entry numbering (a resumed
// scan's earlier requests are already stored); BaseCounts seeds the
// per-module totals with what's already stored.
type Config struct {
	ScanID     string
	Upstream   string // proxy the tap forwards through ("" = direct)
	Sink       Sink
	FirstID    int64
	BaseCounts map[string]int64
}

const (
	persistQueue    = 50000 // entries waiting to be written
	persistBatchMax = 500
)

// Start launches a tap with no persistence (tests, or no DB).
func Start(scanID, upstream string) (*Tap, error) {
	return StartWith(Config{ScanID: scanID, Upstream: upstream})
}

// StartWith launches a tap for cfg.ScanID on a random loopback port.
func StartWith(cfg Config) (*Tap, error) {
	scanID, upstream := cfg.ScanID, cfg.Upstream
	ca, err := getCA()
	if err != nil {
		return nil, err
	}
	var upURL *url.URL
	if upstream != "" {
		upURL, err = url.Parse(upstream)
		if err != nil {
			return nil, fmt.Errorf("livetap: bad upstream proxy %q: %w", upstream, err)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	t := &Tap{
		scanID:     scanID,
		ca:         ca,
		ln:         ln,
		mitmLn:     newChanListener(ln.Addr()),
		addr:       ln.Addr().String(),
		upstream:   upURL,
		details:    map[int64]*Entry{},
		byModQueue: map[string][]int64{},
		byModule:   map[string]int64{},
		modSums:    map[string][]Summary{},
		subs:       map[chan []Summary]struct{}{},
		tunnels:    map[net.Conn]struct{}{},
		done:       make(chan struct{}),
		sink:       cfg.Sink,
	}
	if cfg.FirstID > 1 {
		t.nextID.Store(cfg.FirstID - 1)
	}
	for m, n := range cfg.BaseCounts {
		t.byModule[m] += n
		t.total += n
	}
	if t.sink != nil {
		t.persistCh = make(chan *Entry, persistQueue)
		t.persistDone = make(chan struct{})
		go t.persistLoop(t.persistCh)
	}
	t.upInsecure = t.newUpstreamTransport(true)
	t.upVerify = t.newUpstreamTransport(false)
	t.srv = &http.Server{
		Handler:     http.HandlerFunc(t.serveHTTP),
		IdleTimeout: 2 * time.Minute,
		// Far above net/http's 1MB default so the tap never answers an
		// oversized-header payload with its own 431 instead of forwarding it.
		MaxHeaderBytes: 16 << 20,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			switch lc := c.(type) {
			case *mitmConn:
				return context.WithValue(ctx, connInfoKey{}, lc.info)
			case *labeledConn:
				return context.WithValue(ctx, defaultLabelKey{}, lc.label)
			}
			return ctx
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go func() { _ = t.srv.Serve(t.ln) }()
	go func() { _ = t.srv.Serve(t.mitmLn) }()
	go t.flushLoop()

	regMu.Lock()
	if old := registry[scanID]; old != nil {
		old.Stop()
	}
	registry[scanID] = t
	regMu.Unlock()
	return t, nil
}

// persistLoop writes captured entries to the sink in batches until the
// channel is closed (Stop), then exits.
func (t *Tap) persistLoop(ch <-chan *Entry) {
	defer close(t.persistDone)
	batch := make([]*Entry, 0, persistBatchMax)
	write := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		if err := t.sink.SaveLiveRequests(ctx, t.scanID, batch); err != nil {
			t.persistLost.Add(int64(len(batch)))
		}
		cancel()
		batch = batch[:0]
	}
	for e := range ch {
		batch = append(batch, e)
	drain:
		for len(batch) < persistBatchMax {
			select {
			case more, ok := <-ch:
				if !ok {
					break drain
				}
				batch = append(batch, more)
			default:
				break drain
			}
		}
		write()
	}
	write()
}

// Lookup returns the tap (running or stopped-but-kept) for scanID.
func Lookup(scanID string) *Tap {
	regMu.Lock()
	defer regMu.Unlock()
	return registry[scanID]
}

func (t *Tap) newUpstreamTransport(insecure bool) *http.Transport {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: insecure}, //nolint:gosec // mirrors the client's own choice
		DisableCompression:  true,                                      // pass Content-Encoding through untouched
		ForceAttemptHTTP2:   false,
		TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     60 * time.Second,
		DialContext:         (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	}
	if t.upstream != nil {
		tr.Proxy = http.ProxyURL(t.upstream)
	}
	return tr
}

// Addr is the tap's listen address (host:port).
func (t *Tap) Addr() string { return t.addr }

// Active reports whether the tap is still accepting traffic.
func (t *Tap) Active() bool { return t != nil && !t.stopped.Load() }

// RootCAs is the pool a verifying client must use to accept the tap's
// decrypted connections (system roots + the tap CA).
func (t *Tap) RootCAs() *x509.CertPool { return t.ca.pool }

// ProxyURL returns the proxy URL a client should use, carrying the
// module label and mode as basic-auth credentials (Go sends them as
// Proxy-Authorization on CONNECT / plain-HTTP requests; the tap strips
// them before forwarding). Different labels are different proxy URLs,
// so net/http never shares a pooled connection across two labels.
func (t *Tap) ProxyURL(label, mode string) *url.URL {
	return &url.URL{Scheme: "http", Host: t.addr, User: url.UserPassword(label, mode)}
}

// ToolProxyURL returns a plain proxy URL (no credentials) on a listener
// dedicated to label, for external tools: nuclei hands its -proxy value
// to its own headless Chrome, and Chrome's --proxy-server can't carry
// credentials (and nuclei itself mis-parsed them), so the label is
// carried by the PORT instead. Traffic through it is decrypted (tools
// are run with TLS verification off). One listener per label, reused.
func (t *Tap) ToolProxyURL(label string) (*url.URL, error) {
	t.toolMu.Lock()
	defer t.toolMu.Unlock()
	if t.stopped.Load() {
		return nil, errors.New("livetap: stopped")
	}
	if l, ok := t.toolLns[label]; ok {
		return &url.URL{Scheme: "http", Host: l.Addr().String()}, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	if t.toolLns == nil {
		t.toolLns = map[string]net.Listener{}
	}
	t.toolLns[label] = ln
	go func() { _ = t.srv.Serve(&labelListener{Listener: ln, label: label}) }()
	return &url.URL{Scheme: "http", Host: ln.Addr().String()}, nil
}

type defaultLabelKey struct{}

// labelListener tags every accepted connection with a fixed label.
type labelListener struct {
	net.Listener
	label string
}

func (l *labelListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &labeledConn{Conn: c, label: l.label}, nil
}

type labeledConn struct {
	net.Conn
	label string
}

// Stop closes the listeners and every open tunnel. Captured traffic is
// kept (viewable) for the newest few stopped scans.
func (t *Tap) Stop() {
	if t == nil || !t.stopped.CompareAndSwap(false, true) {
		return
	}
	close(t.done)
	_ = t.ln.Close()
	_ = t.mitmLn.Close()
	t.toolMu.Lock()
	for _, l := range t.toolLns {
		_ = l.Close()
	}
	t.toolMu.Unlock()
	_ = t.srv.Close()
	t.tunnelsMu.Lock()
	for c := range t.tunnels {
		_ = c.Close()
	}
	t.tunnels = map[net.Conn]struct{}{}
	t.tunnelsMu.Unlock()
	t.upInsecure.CloseIdleConnections()
	t.upVerify.CloseIdleConnections()
	t.flush()
	t.mu.Lock()
	for ch := range t.subs {
		close(ch)
	}
	t.subs = map[chan []Summary]struct{}{}
	// Detach the persist queue under mu (record enqueues under mu, so no
	// late request can send on it after close), then let the writer
	// finish storing what's queued.
	pch := t.persistCh
	t.persistCh = nil
	t.mu.Unlock()
	if pch != nil {
		close(pch)
		select {
		case <-t.persistDone:
		case <-time.After(60 * time.Second):
		}
	}

	regMu.Lock()
	defer regMu.Unlock()
	if registry[t.scanID] != t {
		return
	}
	stopped = append(stopped, t.scanID)
	for len(stopped) > keepStoppedTap {
		old := stopped[0]
		stopped = stopped[1:]
		if r := registry[old]; r != nil && r.stopped.Load() {
			delete(registry, old)
		}
	}
}

func (t *Tap) trackTunnel(c net.Conn, add bool) {
	t.tunnelsMu.Lock()
	defer t.tunnelsMu.Unlock()
	if add {
		if t.stopped.Load() {
			_ = c.Close()
			return
		}
		t.tunnels[c] = struct{}{}
	} else {
		delete(t.tunnels, c)
	}
}

// record stores a finished entry and queues its summary for viewers.
func (t *Tap) record(e *Entry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.total++
	t.byModule[e.Module]++
	if len(t.summaries) < summaryRing {
		t.summaries = append(t.summaries, e.Summary)
	} else {
		t.summaries[t.sumStart] = e.Summary
		t.sumStart = (t.sumStart + 1) % summaryRing
	}
	ms := append(t.modSums[e.Module], e.Summary)
	if len(ms) > 2*summaryPerModule { // amortized trim
		ms = append([]Summary(nil), ms[len(ms)-summaryPerModule:]...)
	}
	t.modSums[e.Module] = ms
	t.keepDetailLocked(e)
	if t.persistCh != nil {
		select {
		case t.persistCh <- e:
		default:
			// DB far behind (or down): never stall the scan over the
			// live view; the loss is counted and shown in the pane.
			t.persistLost.Add(1)
		}
	}
	if len(t.subs) > 0 {
		t.pending = append(t.pending, e.Summary)
	}
}

func entryBytes(e *Entry) int {
	return len(e.ReqBody) + len(e.RespBody) + len(e.ReqHeaders) + len(e.RespHeaders) + 256
}

// keepDetailLocked stores e's bodies, evicting the module's own oldest
// beyond detailPerModule, then the globally oldest while over budget.
func (t *Tap) keepDetailLocked(e *Entry) {
	t.details[e.ID] = e
	t.detailBytes += entryBytes(e)
	q := append(t.byModQueue[e.Module], e.ID)
	for len(q) > detailPerModule {
		t.dropDetailLocked(q[0])
		q = q[1:]
	}
	t.byModQueue[e.Module] = q
	t.globalQueue = append(t.globalQueue, e.ID)
	for t.detailBytes > detailBudget && len(t.globalQueue) > 0 {
		id := t.globalQueue[0]
		t.globalQueue = t.globalQueue[1:]
		if old, ok := t.details[id]; ok {
			t.dropDetailLocked(id)
			mq := t.byModQueue[old.Module]
			for i, v := range mq {
				if v == id {
					t.byModQueue[old.Module] = append(mq[:i:i], mq[i+1:]...)
					break
				}
			}
		}
	}
	// globalQueue keeps IDs already dropped via the per-module cap; compact
	// it so it can't grow without bound.
	if len(t.globalQueue) > 4*len(t.details)+1024 {
		live := t.globalQueue[:0]
		for _, id := range t.globalQueue {
			if _, ok := t.details[id]; ok {
				live = append(live, id)
			}
		}
		t.globalQueue = live
	}
}

func (t *Tap) dropDetailLocked(id int64) {
	if e, ok := t.details[id]; ok {
		t.detailBytes -= entryBytes(e)
		delete(t.details, id)
	}
}

func (t *Tap) flushLoop() {
	tk := time.NewTicker(flushInterval)
	defer tk.Stop()
	for {
		select {
		case <-t.done:
			return
		case <-tk.C:
			t.flush()
		}
	}
}

// flush delivers queued summaries to every viewer in one batch. A
// viewer that can't keep up loses batches rather than stalling the
// tap (and therefore the scan).
func (t *Tap) flush() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.pending) == 0 {
		return
	}
	batch := t.pending
	t.pending = nil
	for ch := range t.subs {
		select {
		case ch <- batch:
		default:
		}
	}
}

// Subscribe returns the newest summaries so far plus a channel of new
// batches; cancel must be called when the viewer leaves. The channel is
// closed when the tap stops.
func (t *Tap) Subscribe() (snapshot []Summary, ch <-chan []Summary, cancel func()) {
	c := make(chan []Summary, subscriberBuf)
	t.mu.Lock()
	snapshot = t.orderedSummariesLocked(snapshotSize)
	if t.stopped.Load() {
		close(c)
	} else {
		t.subs[c] = struct{}{}
	}
	t.mu.Unlock()
	return snapshot, c, func() {
		t.mu.Lock()
		if _, ok := t.subs[c]; ok {
			delete(t.subs, c)
			close(c)
		}
		t.mu.Unlock()
	}
}

func (t *Tap) orderedSummariesLocked(limit int) []Summary {
	n := len(t.summaries)
	out := make([]Summary, 0, n)
	out = append(out, t.summaries[t.sumStart:]...)
	out = append(out, t.summaries[:t.sumStart]...)
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

// Query returns up to limit newest-first summaries, optionally only one
// module's and/or only those whose URL (raw or percent-decoded)
// contains q (case-insensitive).
func (t *Tap) Query(module, q string, limit int) []Summary {
	q = strings.ToLower(strings.TrimSpace(q))
	t.mu.Lock()
	var src []Summary
	if module != "" {
		src = t.modSums[module]
		if len(src) > summaryPerModule {
			src = src[len(src)-summaryPerModule:]
		}
		src = append([]Summary(nil), src...)
	} else {
		src = t.orderedSummariesLocked(0)
	}
	t.mu.Unlock()
	out := make([]Summary, 0, min(limit, len(src)))
	for i := len(src) - 1; i >= 0 && len(out) < limit; i-- {
		if q == "" || urlMatches(src[i].URL, q) {
			out = append(out, src[i])
		}
	}
	return out
}

func urlMatches(raw, q string) bool {
	l := strings.ToLower(raw)
	if strings.Contains(l, q) {
		return true
	}
	if dec, err := url.QueryUnescape(raw); err == nil {
		return strings.Contains(strings.ToLower(dec), q)
	}
	return false
}

// Get returns a captured entry with bodies, if still kept.
func (t *Tap) Get(id int64) (*Entry, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.details[id]
	return e, ok
}

// Stats returns the running totals.
func (t *Tap) Stats() Stats {
	t.mu.Lock()
	defer t.mu.Unlock()
	m := make(map[string]int64, len(t.byModule))
	for k, v := range t.byModule {
		m[k] = v
	}
	return Stats{Active: !t.stopped.Load(), Total: t.total, ByModule: m, PersistLost: t.persistLost.Load()}
}

// headerText renders headers deterministically for display.
func headerText(first string, h http.Header, host string) string {
	var b strings.Builder
	b.WriteString(first)
	b.WriteString("\r\n")
	if host != "" {
		b.WriteString("Host: " + host + "\r\n")
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			b.WriteString(k + ": " + v + "\r\n")
		}
	}
	return b.String()
}

// chanListener is a net.Listener fed by the tap itself with the
// decrypted (or plain-in-tunnel) connections it pulls out of CONNECT,
// so one http.Server handles both proxy and decrypted traffic.
type chanListener struct {
	addr   net.Addr
	ch     chan net.Conn
	once   sync.Once
	closed chan struct{}
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{addr: addr, ch: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) push(c net.Conn) error {
	select {
	case l.ch <- c:
		return nil
	case <-l.closed:
		return errors.New("livetap: stopped")
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }
