// Package native implements a self-contained, Burp-free out-of-band (OOB)
// interaction provider for bbtool's oob.Confirmer interface.
//
// Unlike the Burp Collaborator client (internal/mcpclient/burp.go), which
// silently never succeeds unless the operator happens to have Burp running,
// this provider is bbtool's OWN authoritative DNS + HTTP canary listener. The
// operator delegates a callback base domain (NS + wildcard A) to the host
// running bbtool; every blind/timing check can then embed a fresh per-Confirm
// token subdomain in its payload and get a REAL confirmation the moment the
// target performs an outbound DNS lookup or HTTP request for that token.
//
// FP-safety is by design: Confirm reports confirmed=true ONLY when a genuine
// interaction carrying the exact per-Confirm token is received. A timeout is a
// legitimate "no interaction" (confirmed=false, err=nil), never an error, and
// no state leaks between tokens.
package native

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"bbtool/internal/oob"
)

// compile-time guarantee that *Server satisfies the shared OOB interface.
var _ oob.Confirmer = (*Server)(nil)

// Config configures the native OOB listener.
type Config struct {
	// Domain is the OOB callback base domain the operator has delegated
	// (NS/wildcard) to this host, e.g. "oob.example.com". Required.
	Domain string
	// PublicIPv4 is the A-record value answered for wildcard DNS queries
	// (this host's public IP) so that HTTP callbacks resolve. If empty,
	// DNS queries are still recorded but answered with no A record.
	PublicIPv4 string
	// DNSAddr is the UDP+TCP listen address for the DNS server (e.g. ":53").
	// Use ":0" for an ephemeral port in tests.
	DNSAddr string
	// HTTPAddr is the HTTP listen address (e.g. ":80"). Use ":0" for an
	// ephemeral port in tests.
	HTTPAddr string
}

// Interaction is a single real received callback carrying a token.
type Interaction struct {
	Type       string    // "dns" or "http"
	Token      string    // the token label/segment that matched
	RemoteAddr string    // source IP[:port] observed
	Name       string    // DNS qname, or HTTP host+path
	Time       time.Time // when it arrived
}

// String renders an interaction as human-readable evidence.
func (it Interaction) String() string {
	return fmt.Sprintf("%s interaction from %s for %q at %s",
		it.Type, it.RemoteAddr, it.Name, it.Time.UTC().Format(time.RFC3339))
}

const (
	// maxInteractionsPerToken bounds memory per registered token.
	maxInteractionsPerToken = 32
	// defaultWait is the Confirm polling budget when ctx has no sooner deadline.
	defaultWait = 10 * time.Second
	// pollInterval is how often Confirm checks the registry.
	pollInterval = 150 * time.Millisecond
)

// Server is a running native OOB listener. It is safe for concurrent use and
// implements oob.Confirmer.
type Server struct {
	cfg    Config
	domain string // normalized, lowercased, no leading/trailing dot

	mu     sync.Mutex
	tokens map[string][]Interaction // registered token -> received interactions
	ipv4   net.IP

	// published maps "host/path" -> content served verbatim by handleHTTP
	// (see Publish). Separate from tokens: serving a body is never itself
	// evidence of anything.
	published map[string]publishedDoc

	udpSrv  *dns.Server
	tcpSrv  *dns.Server
	httpSrv *http.Server

	dnsUDPConn net.PacketConn
	dnsTCPLn   net.Listener
	httpLn     net.Listener

	closeOnce sync.Once
}

// New validates cfg, starts the DNS (UDP+TCP) and HTTP listeners in background
// goroutines and returns a running *Server. The caller owns it and must Close.
func New(cfg Config) (*Server, error) {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cfg.Domain)), ".")
	if domain == "" {
		return nil, fmt.Errorf("native oob: Domain must be non-empty")
	}
	s := &Server{
		cfg:    cfg,
		domain: domain,
		tokens: make(map[string][]Interaction),
	}
	if cfg.PublicIPv4 != "" {
		s.ipv4 = net.ParseIP(cfg.PublicIPv4).To4()
		if s.ipv4 == nil {
			return nil, fmt.Errorf("native oob: PublicIPv4 %q is not a valid IPv4 address", cfg.PublicIPv4)
		}
	}

	if err := s.startDNS(cfg.DNSAddr); err != nil {
		return nil, err
	}
	if err := s.startHTTP(cfg.HTTPAddr); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Server) startDNS(addr string) error {
	if addr == "" {
		addr = ":53"
	}
	// Bind UDP.
	udpConn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("native oob: DNS udp listen %q: %w", addr, err)
	}
	// Bind TCP on the SAME port the UDP bind actually resolved to, so ":0"
	// gives a single shared ephemeral port for both.
	tcpAddr := addr
	if ua, ok := udpConn.LocalAddr().(*net.UDPAddr); ok {
		host, _, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			host = ""
		}
		tcpAddr = net.JoinHostPort(host, fmt.Sprintf("%d", ua.Port))
	}
	tcpLn, err := net.Listen("tcp", tcpAddr)
	if err != nil {
		_ = udpConn.Close()
		return fmt.Errorf("native oob: DNS tcp listen %q: %w", tcpAddr, err)
	}

	s.dnsUDPConn = udpConn
	s.dnsTCPLn = tcpLn

	handler := dns.HandlerFunc(s.handleDNS)
	s.udpSrv = &dns.Server{PacketConn: udpConn, Handler: handler}
	s.tcpSrv = &dns.Server{Listener: tcpLn, Handler: handler}

	go func() { _ = s.udpSrv.ActivateAndServe() }()
	go func() { _ = s.tcpSrv.ActivateAndServe() }()
	return nil
}

func (s *Server) startHTTP(addr string) error {
	if addr == "" {
		addr = ":80"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("native oob: HTTP listen %q: %w", addr, err)
	}
	s.httpLn = ln
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleHTTP)
	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = s.httpSrv.Serve(ln) }()
	return nil
}

// DNSAddr returns the actually-bound DNS address (useful when ":0" was used).
func (s *Server) DNSAddr() string {
	if s.dnsUDPConn != nil {
		return s.dnsUDPConn.LocalAddr().String()
	}
	return ""
}

// HTTPAddr returns the actually-bound HTTP address (useful when ":0" was used).
func (s *Server) HTTPAddr() string {
	if s.httpLn != nil {
		return s.httpLn.Addr().String()
	}
	return ""
}

// Close shuts down both listeners cleanly. Safe to call more than once.
func (s *Server) Close() error {
	var firstErr error
	s.closeOnce.Do(func() {
		if s.httpSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			if err := s.httpSrv.Shutdown(ctx); err != nil && firstErr == nil {
				firstErr = err
			}
			cancel()
		}
		if s.udpSrv != nil {
			if err := s.udpSrv.Shutdown(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if s.tcpSrv != nil {
			if err := s.tcpSrv.Shutdown(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	})
	return firstErr
}

// Confirm implements oob.Confirmer. It mints a fresh token subdomain under
// Domain, registers it, invokes send(host), then polls for a real interaction
// carrying that exact token until ctx's deadline or the default wait elapses.
func (s *Server) Confirm(ctx context.Context, send func(host string) error) (bool, string, error) {
	token, err := newToken()
	if err != nil {
		return false, "", fmt.Errorf("native oob: token generation: %w", err)
	}
	host := token + "." + s.domain

	s.register(token)
	defer s.unregister(token)

	if send != nil {
		if err := send(host); err != nil {
			return false, "", err
		}
	}

	// Compute the deadline: the sooner of ctx's deadline and now+defaultWait.
	deadline := time.Now().Add(defaultWait)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(deadline) {
		deadline = ctxDL
	}

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		if it, ok := s.firstInteraction(token); ok {
			return true, it.String(), nil
		}
		if time.Now().After(deadline) {
			return false, "", nil
		}
		select {
		case <-ctx.Done():
			// Final check for a race where the interaction landed just now.
			if it, ok := s.firstInteraction(token); ok {
				return true, it.String(), nil
			}
			return false, "", nil
		case <-ticker.C:
		}
	}
}

func (s *Server) register(token string) {
	s.mu.Lock()
	s.tokens[token] = nil
	s.mu.Unlock()
}

func (s *Server) unregister(token string) {
	s.mu.Lock()
	delete(s.tokens, token)
	s.mu.Unlock()
}

func (s *Server) firstInteraction(token string) (Interaction, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if its := s.tokens[token]; len(its) > 0 {
		return its[0], true
	}
	return Interaction{}, false
}

// record attaches an interaction to every REGISTERED token that appears in
// name. This is the only path that can set confirmed=true, and it only fires
// on a real received callback. Unregistered tokens are ignored (evicted), so
// memory is bounded and no state leaks between Confirm calls.
func (s *Server) record(typ, name, remoteAddr string) {
	lname := strings.ToLower(name)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for token := range s.tokens {
		if token == "" || !strings.Contains(lname, token) {
			continue
		}
		if len(s.tokens[token]) >= maxInteractionsPerToken {
			continue
		}
		s.tokens[token] = append(s.tokens[token], Interaction{
			Type:       typ,
			Token:      token,
			RemoteAddr: remoteAddr,
			Name:       name,
			Time:       now,
		})
	}
}

func (s *Server) handleDNS(w dns.ResponseWriter, r *dns.Msg) {
	// Never panic on a malformed request.
	defer func() { _ = recover() }()

	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true

	remote := ""
	if a := w.RemoteAddr(); a != nil {
		remote = a.String()
	}

	for _, q := range r.Question {
		qname := strings.TrimSuffix(strings.ToLower(q.Name), ".")
		if !isUnderDomain(qname, s.domain) {
			continue
		}
		s.record("dns", qname, remote)

		// Answer A/AAAA so the subsequent HTTP callback can resolve.
		if s.ipv4 != nil {
			switch q.Qtype {
			case dns.TypeA:
				rr := &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
					A:   s.ipv4,
				}
				m.Answer = append(m.Answer, rr)
			}
		}
	}

	_ = w.WriteMsg(m)
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() { _ = recover() }()

	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	// Name combines host subdomain and URL path so the token is caught
	// whether the technique embedded it in the Host header or the path.
	name := host + r.URL.Path
	s.record("http", name, r.RemoteAddr)

	s.mu.Lock()
	doc, ok := s.published[strings.ToLower(name)]
	s.mu.Unlock()
	if ok {
		w.Header().Set("Content-Type", doc.contentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(doc.body)
		return
	}

	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

type publishedDoc struct {
	body        []byte
	contentType string
}

// Publish serves body (with contentType) at a fresh, unguessable URL under
// this listener's domain and returns that URL plus a cleanup that stops
// serving it. Used by checks that need the TARGET to fetch attacker-hosted
// content (e.g. a JWKS referenced by a forged JWT's jku header). Requires
// PublicIPv4 so the HTTP host actually resolves to this listener.
func (s *Server) Publish(body []byte, contentType, ext string) (string, func(), error) {
	if s.ipv4 == nil {
		return "", func() {}, fmt.Errorf("native oob: Publish needs PublicIPv4 so the URL resolves here")
	}
	tok, err := newToken()
	if err != nil {
		return "", func() {}, err
	}
	file, err := newToken()
	if err != nil {
		return "", func() {}, err
	}
	host := tok + "." + s.domain
	path := "/" + file + ext
	key := strings.ToLower(host + path)
	s.mu.Lock()
	if s.published == nil {
		s.published = map[string]publishedDoc{}
	}
	s.published[key] = publishedDoc{body: append([]byte(nil), body...), contentType: contentType}
	s.mu.Unlock()
	scheme := "http://"
	if _, port, err := net.SplitHostPort(s.cfg.HTTPAddr); err == nil && port != "" && port != "80" && port != "0" {
		host += ":" + port
	}
	return scheme + host + path, func() {
		s.mu.Lock()
		delete(s.published, key)
		s.mu.Unlock()
	}, nil
}

// isUnderDomain reports whether qname equals domain or is a subdomain of it.
func isUnderDomain(qname, domain string) bool {
	return qname == domain || strings.HasSuffix(qname, "."+domain)
}

// newToken returns a fresh 16-hex-char lowercase token from crypto/rand.
func newToken() (string, error) {
	b := make([]byte, 8) // 8 bytes -> 16 hex chars
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return strings.ToLower(hex.EncodeToString(b)), nil
}
