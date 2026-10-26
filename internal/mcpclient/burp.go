// Package mcpclient is a minimal MCP (Model Context Protocol) client
// for Burp Suite's built-in MCP server (Burp -> MCP tab), used to push
// a finding's exact raw request into a new Burp Repeater tab via
// Burp's own create_repeater_tab tool -- the "Send to Repeater" button
// on a finding.
//
// This is deliberately narrow: a full general-purpose MCP client
// would handle arbitrary transports/capabilities/resources; this only
// implements what was directly, live-confirmed against a real running
// Burp Suite Professional 2026.7.3 instance to be necessary --
// specifically its HTTP+SSE transport (MCP protocol revision
// 2024-11-05, NOT the newer Streamable-HTTP revision some other MCP
// servers use): a GET to the server's root opens a persistent SSE
// stream whose first event ("endpoint") names a session-scoped POST
// URL; every JSON-RPC request is POSTed there (which itself only ever
// returns "202 Accepted", never the actual result), and every
// response/notification arrives asynchronously as a "message" SSE
// event on the SAME GET stream, matched back to its request by JSON-
// RPC id. There is no other way to get a response out of this
// transport, so a client MUST keep the GET stream open for the whole
// exchange -- there is no simpler synchronous request/response mode.
package mcpclient

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"bbtool/internal/httpproxy"
)

const (
	protocolVersion = "2024-11-05"
	clientName      = "bbtool"
	clientVersion   = "0.1"

	// connectTimeout bounds waiting for the initial "endpoint" SSE
	// event that tells this client where to POST -- Burp's MCP server
	// sends this immediately on connecting, so a real server should
	// never take long here.
	connectTimeout = 10 * time.Second
	// callTimeout bounds waiting for one tool call's async reply. Burp
	// requires manual approval for some tool categories ("Require
	// approval for HTTP requests" in its MCP settings) -- if that's on
	// for a tool this client calls, the reply won't arrive until a
	// person clicks Allow in Burp's own UI, so this is generous enough
	// to allow for that, not just network latency.
	callTimeout = 2 * time.Minute
)

// BurpClient is one connected session to a Burp MCP server. Callers
// MUST call Close when done -- it owns a background goroutine reading
// the SSE stream for the lifetime of the connection.
type BurpClient struct {
	postURL string
	client  *http.Client

	mu       sync.Mutex
	nextID   int
	pending  map[int]chan rpcResponse
	closed   bool
	closeErr error

	cancel context.CancelFunc
	done   chan struct{}
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	ID      int             `json:"id"`
	JSONRPC string          `json:"jsonrpc"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Connect opens an SSE stream to addr (e.g. "127.0.0.1:9876" or
// "http://127.0.0.1:9876"), waits for the endpoint event, and
// performs the MCP initialize handshake. The returned client's
// background SSE-reading goroutine keeps running until Close is
// called or ctx is cancelled.
func Connect(ctx context.Context, addr string) (*BurpClient, error) {
	base := addr
	if !strings.Contains(base, "://") {
		base = "http://" + base
	}
	base = strings.TrimRight(base, "/")

	sseCtx, cancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(sseCtx, http.MethodGet, base+"/", nil)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("mcpclient: building SSE request: %w", err)
	}
	req.Header.Set("Accept", "text/event-stream")

	transport := &http.Transport{}
	httpproxy.Apply(ctx, transport)
	httpClient := &http.Client{Transport: transport} // no overall Timeout: this is a long-lived streaming connection

	resp, err := httpClient.Do(req)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("mcpclient: connecting to %s: %w", base, err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("mcpclient: %s returned HTTP %d (is the Burp MCP server running and reachable?)", base, resp.StatusCode)
	}

	c := &BurpClient{
		client:  httpClient,
		pending: map[int]chan rpcResponse{},
		cancel:  cancel,
		done:    make(chan struct{}),
	}

	endpointCh := make(chan string, 1)
	go c.readLoop(resp.Body, endpointCh)

	select {
	case ep, ok := <-endpointCh:
		if !ok {
			c.Close()
			return nil, fmt.Errorf("mcpclient: SSE stream closed before an endpoint event arrived")
		}
		if strings.HasPrefix(ep, "?") {
			c.postURL = base + "/" + ep
		} else if strings.HasPrefix(ep, "/") {
			c.postURL = base + ep
		} else {
			c.postURL = ep
		}
	case <-time.After(connectTimeout):
		c.Close()
		return nil, fmt.Errorf("mcpclient: timed out waiting for the MCP endpoint event from %s", base)
	case <-ctx.Done():
		c.Close()
		return nil, ctx.Err()
	}

	initCtx, initCancel := context.WithTimeout(ctx, connectTimeout)
	defer initCancel()
	_, err = c.call(initCtx, "initialize", map[string]any{
		"protocolVersion": protocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": clientName, "version": clientVersion},
	})
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("mcpclient: initialize: %w", err)
	}
	if err := c.notify(initCtx, "notifications/initialized", nil); err != nil {
		c.Close()
		return nil, fmt.Errorf("mcpclient: notifications/initialized: %w", err)
	}
	return c, nil
}

// Close tears down the SSE connection and fails any still-pending call.
func (c *BurpClient) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
	c.mu.Unlock()
	c.cancel()
	<-c.done
	return nil
}

// readLoop parses Server-Sent Events off body until it's closed.
// endpointCh receives the first "endpoint" event's data (once); every
// "message" event is decoded as a JSON-RPC response and routed to its
// pending caller by id.
func (c *BurpClient) readLoop(body io.ReadCloser, endpointCh chan<- string) {
	defer close(c.done)
	defer body.Close()
	defer close(endpointCh) // no-op if already sent to; safe double-close guarded by the send being buffered+best-effort below

	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024) // a tool result (e.g. proxy history) can be large
	var eventName, dataBuf string
	sentEndpoint := false

	flush := func() {
		if eventName == "" && dataBuf == "" {
			return
		}
		switch eventName {
		case "endpoint":
			if !sentEndpoint {
				sentEndpoint = true
				select {
				case endpointCh <- dataBuf:
				default:
				}
			}
		case "message", "":
			var resp rpcResponse
			if err := json.Unmarshal([]byte(dataBuf), &resp); err == nil && resp.ID != 0 {
				c.mu.Lock()
				ch, ok := c.pending[resp.ID]
				if ok {
					delete(c.pending, resp.ID)
				}
				c.mu.Unlock()
				if ok {
					ch <- resp
					close(ch)
				}
			}
		}
		eventName, dataBuf = "", ""
	}

	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "event:"):
			eventName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			if dataBuf != "" {
				dataBuf += "\n"
			}
			dataBuf += strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		}
	}
	flush()

	c.mu.Lock()
	defer c.mu.Unlock()
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
}

// call sends a JSON-RPC request and blocks for its async reply on the
// SSE stream.
func (c *BurpClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, fmt.Errorf("mcpclient: connection closed")
	}
	c.nextID++
	id := c.nextID
	ch := make(chan rpcResponse, 1)
	c.pending[id] = ch
	c.mu.Unlock()

	body, err := json.Marshal(rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.postURL, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("mcpclient: posting %s: %w", method, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mcpclient: %s returned HTTP %d", method, resp.StatusCode)
	}

	select {
	case rpcResp, ok := <-ch:
		if !ok {
			return nil, fmt.Errorf("mcpclient: connection closed while waiting for %s's reply", method)
		}
		if rpcResp.Error != nil {
			return nil, fmt.Errorf("mcpclient: %s: %s (code %d)", method, rpcResp.Error.Message, rpcResp.Error.Code)
		}
		return rpcResp.Result, nil
	case <-time.After(callTimeout):
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, fmt.Errorf("mcpclient: timed out waiting for %s's reply (if Burp's MCP settings require approval for this tool, check Burp for a pending approval prompt)", method)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// notify sends a JSON-RPC notification (no id, no reply expected).
func (c *BurpClient) notify(ctx context.Context, method string, params any) error {
	body, err := json.Marshal(rpcRequest{JSONRPC: "2.0", Method: method, Params: params})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.postURL, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// Tool is one entry from tools/list -- only the fields this client needs.
type Tool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// ListTools returns every tool the connected MCP server exposes.
func (c *BurpClient) ListTools(ctx context.Context) ([]Tool, error) {
	raw, err := c.call(ctx, "tools/list", nil)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Tools []Tool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("mcpclient: parsing tools/list result: %w", err)
	}
	return parsed.Tools, nil
}

// CallTool invokes a tool by name with the given arguments and returns
// its result's concatenated text content.
func (c *BurpClient) CallTool(ctx context.Context, name string, arguments map[string]any) (string, error) {
	raw, err := c.call(ctx, "tools/call", map[string]any{"name": name, "arguments": arguments})
	if err != nil {
		return "", err
	}
	var parsed struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("mcpclient: parsing tools/call result: %w", err)
	}
	var sb strings.Builder
	for _, c := range parsed.Content {
		sb.WriteString(c.Text)
	}
	if parsed.IsError {
		return sb.String(), fmt.Errorf("mcpclient: %s reported an error: %s", name, sb.String())
	}
	return sb.String(), nil
}

// SendToRepeater calls Burp's create_repeater_tab tool with rawRequest
// (must be a complete, valid raw HTTP/1.1 request -- request line,
// headers, blank line, optional body, using \r\n line endings) against
// targetHost:targetPort, creating a new Repeater tab named tabName (if
// non-empty).
func (c *BurpClient) SendToRepeater(ctx context.Context, rawRequest, targetHost string, targetPort int, usesHTTPS bool, tabName string) error {
	args := map[string]any{
		"content":        rawRequest,
		"targetHostname": targetHost,
		"targetPort":     targetPort,
		"usesHttps":      usesHTTPS,
	}
	if tabName != "" {
		args["tabName"] = tabName
	}
	_, err := c.CallTool(ctx, "create_repeater_tab", args)
	return err
}

// GenerateCollaboratorPayload asks Burp to mint a fresh Collaborator
// payload (a unique subdomain of its own collaborator server, e.g.
// oastify.com) and returns the full host to embed in a real payload,
// plus the payload ID PollCollaboratorInteractions needs to check it
// later. Burp's own tool returns this as PLAIN TEXT ("Payload: <host>
// \nPayload ID: <id>\nCollaborator server: <domain>"), not JSON --
// confirmed live against a real running Burp Suite instance.
func (c *BurpClient) GenerateCollaboratorPayload(ctx context.Context) (host, payloadID string, err error) {
	raw, err := c.CallTool(ctx, "generate_collaborator_payload", map[string]any{})
	if err != nil {
		return "", "", err
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Payload:"):
			host = strings.TrimSpace(strings.TrimPrefix(line, "Payload:"))
		case strings.HasPrefix(line, "Payload ID:"):
			payloadID = strings.TrimSpace(strings.TrimPrefix(line, "Payload ID:"))
		}
	}
	if host == "" || payloadID == "" {
		return "", "", fmt.Errorf("mcpclient: could not parse a payload/payload ID from generate_collaborator_payload's response: %q", raw)
	}
	return host, payloadID, nil
}

// PollCollaboratorInteractions checks whether any real interaction
// (DNS, HTTP, SMTP) has arrived for payloadID. found is true only when
// Burp's own response isn't the literal "No interactions detected" --
// confirmed live: that exact phrase is what a genuinely empty result
// looks like.
func (c *BurpClient) PollCollaboratorInteractions(ctx context.Context, payloadID string) (detail string, found bool, err error) {
	raw, err := c.CallTool(ctx, "get_collaborator_interactions", map[string]any{"payloadId": payloadID})
	if err != nil {
		return "", false, err
	}
	if strings.Contains(raw, "No interactions detected") {
		return raw, false, nil
	}
	return raw, true, nil
}

// DefaultCollaboratorWait is how long BurpOOBConfirmer pauses between
// triggering a callback and polling for it -- confirmed live that 15s
// can be too tight against a real network round-trip; 45s reliably
// caught a real interaction with margin in that same test.
const DefaultCollaboratorWait = 45 * time.Second

// BurpOOBConfirmer adapts a connected BurpClient to bbtool's
// oob.Confirmer interface (internal/oob), using Burp's own real
// Collaborator client to turn a timing-only guess into a definitive
// yes/no. Does not import internal/oob itself -- this type's Confirm
// method just needs to structurally match that interface, so mcpclient
// stays independent of which detection modules use it.
type BurpOOBConfirmer struct {
	Client *BurpClient
	// Wait overrides DefaultCollaboratorWait when non-zero -- mainly
	// for tests.
	Wait time.Duration
}

// Confirm generates a real Collaborator payload, lets send trigger a
// real interaction with it, waits, then polls for one. A failure to
// reach Burp itself (connection lost, tool error) is returned as err;
// a clean "nothing arrived" result is confirmed=false, err=nil -- both
// are meaningfully different outcomes callers must not conflate.
func (b *BurpOOBConfirmer) Confirm(ctx context.Context, send func(host string) error) (confirmed bool, detail string, err error) {
	host, payloadID, err := b.Client.GenerateCollaboratorPayload(ctx)
	if err != nil {
		return false, "", err
	}
	if err := send(host); err != nil {
		return false, "", err
	}
	wait := b.Wait
	if wait <= 0 {
		wait = DefaultCollaboratorWait
	}
	select {
	case <-time.After(wait):
	case <-ctx.Done():
		return false, "", ctx.Err()
	}
	detail, found, err := b.Client.PollCollaboratorInteractions(ctx, payloadID)
	return found, detail, err
}

// LazyBurpConfirmer wraps a Burp MCP address, deferring the actual
// connection attempt until Confirm is called for the FIRST time --
// found live as a real regression risk: Addr defaults to
// "127.0.0.1:9876" for every scan (scope.Scope.Normalized() fills it
// in even when the user never set one), so an eager connection
// attempt at scan start would cost every single scan a real
// connection-timeout delay whenever Burp isn't actually running,
// including the vast majority of scans whose checks never even hit a
// timing anomaly needing OOB confirmation in the first place. This
// type makes that cost pay-per-use instead: a scan that never
// generates a log4shell/pingback timing hit never attempts to reach
// Burp at all; one that does pays the connection cost once, reusing
// the same connection for every subsequent hit. Safe for concurrent
// use across multiple goroutines within one scan.
// lazyConnectDefaultTimeout bounds LazyBurpConfirmer's one-time
// connection attempt -- deliberately much shorter than the general
// connectTimeout (10s, tuned for the interactive "Send to Repeater"
// button click, where a person is willingly waiting on a single
// action). Here, a timing hit during an otherwise-automated scan
// triggers this, so a slow/failed attempt must not meaningfully stall
// the whole scan -- found live as a real regression: an occasional
// coincidental timing hit during a real end-to-end test against
// example.com, with no Burp listening, ate a full 10s connect timeout
// and pushed the scan past a test's own 10s completion deadline.
const lazyConnectDefaultTimeout = 3 * time.Second

type LazyBurpConfirmer struct {
	Addr string
	// ConnectTimeout overrides lazyConnectDefaultTimeout when non-zero.
	ConnectTimeout time.Duration
	// Wait is passed through to the underlying BurpOOBConfirmer.
	Wait time.Duration

	once   sync.Once
	client *BurpClient
	err    error
}

func (l *LazyBurpConfirmer) ensureConnected(ctx context.Context) (*BurpClient, error) {
	l.once.Do(func() {
		timeout := l.ConnectTimeout
		if timeout <= 0 {
			timeout = lazyConnectDefaultTimeout
		}
		connectCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		l.client, l.err = Connect(connectCtx, l.Addr)
	})
	return l.client, l.err
}

// Confirm lazily connects (once) then delegates to a BurpOOBConfirmer.
// A failed one-time connection attempt is cached and returned as err
// on every subsequent call too -- callers already treat a Confirm err
// as "OOB provider unreachable, fall back to the timing-only hedge",
// so this doesn't retry a connection that's already known to be dead
// for the rest of this scan.
func (l *LazyBurpConfirmer) Confirm(ctx context.Context, send func(host string) error) (confirmed bool, detail string, err error) {
	client, err := l.ensureConnected(ctx)
	if err != nil {
		return false, "", err
	}
	return (&BurpOOBConfirmer{Client: client, Wait: l.Wait}).Confirm(ctx, send)
}

// Close releases the underlying connection, if Confirm ever actually
// established one. Always safe to call.
func (l *LazyBurpConfirmer) Close() error {
	if l.client != nil {
		return l.client.Close()
	}
	return nil
}

// ParseHostPort splits a "host:port" or bare host string (as found in
// a request's own URL) into a hostname and port, defaulting the port
// to 443 (https) or 80 (http) when absent.
func ParseHostPort(host string, https bool) (hostname string, port int) {
	if i := strings.LastIndex(host, ":"); i != -1 {
		if p, err := strconv.Atoi(host[i+1:]); err == nil {
			return host[:i], p
		}
	}
	if https {
		return host, 443
	}
	return host, 80
}
