// Package api exposes the REST + SSE surface the dashboard talks to.
package api

import (
	"bbtool/internal/evidenceshot"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"bbtool/internal/httpproxy"
	"bbtool/internal/livebrowser"
	"bbtool/internal/mcpclient"
	"bbtool/internal/modules/authcrawl"
	"bbtool/internal/modules/blindsqli"
	"bbtool/internal/modules/csrfactive"
	"bbtool/internal/modules/reverseip"
	"bbtool/internal/modules/sqlmap"
	"bbtool/internal/modules/webenum"
	"bbtool/internal/modules/wp2shell"
	"bbtool/internal/report"
	"bbtool/internal/scan"
	"bbtool/internal/scope"
	"bbtool/internal/sse"
	"bbtool/internal/store"
)

type Server struct {
	st   *store.Store
	hub  *sse.Hub
	orch *scan.Orchestrator

	browsers *livebrowser.Manager // Live Browser pane's real browsers
	purges   purger               // background scan deletions (see purge.go)
}

func NewServer(st *store.Store, hub *sse.Hub, orch *scan.Orchestrator) *Server {
	s := &Server{st: st, hub: hub, orch: orch}
	s.browsers = s.newBrowserManager()
	return s
}

// Routes builds the HTTP handler. If webFS is non-nil, its contents are
// served for any path not matched by /api/*, so the built React app can
// be embedded straight into the binary.
func (s *Server) Routes(webFS fs.FS) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/scans", s.createScan)
	mux.HandleFunc("GET /api/scans", s.listScans)
	mux.HandleFunc("GET /api/stats", s.getGlobalStats)
	mux.HandleFunc("GET /api/scans/{id}", s.getScan)
	mux.HandleFunc("POST /api/scans/{id}/cancel", s.cancelScan)
	mux.HandleFunc("POST /api/scans/{id}/resume", s.resumeScan)
	mux.HandleFunc("POST /api/scans/{id}/session-cookie", s.submitSessionCookie)
	mux.HandleFunc("POST /api/scans/{id}/pages/skip", s.skipPage)
	mux.HandleFunc("GET /api/scans/{id}/pages/skipped", s.listSkippedPages)
	mux.HandleFunc("DELETE /api/scans/{id}", s.deleteScan)
	mux.HandleFunc("GET /api/scans/{id}/events", s.scanEvents)
	mux.HandleFunc("GET /api/scans/{id}/live/stream", s.liveStream)
	mux.HandleFunc("GET /api/scans/{id}/live/entries", s.liveQuery)
	mux.HandleFunc("GET /api/scans/{id}/live/entries/{entryId}", s.liveEntry)
	mux.HandleFunc("GET /api/scans/{id}/browser/ws", s.browserSocket)
	mux.HandleFunc("GET /api/scans/{id}/assets", s.listAssets)
	mux.HandleFunc("GET /api/scans/{id}/findings", s.listFindings)
	mux.HandleFunc("GET /api/scans/{id}/logs", s.listLogs)
	mux.HandleFunc("POST /api/scans/{id}/findings/{findingId}/send-to-repeater", s.sendFindingToRepeater)
	mux.HandleFunc("POST /api/scans/{id}/findings/{findingId}/exploit", s.hohExploit)
	mux.HandleFunc("GET /api/scans/{id}/findings/{findingId}/screenshot", s.getFindingScreenshot)
	mux.HandleFunc("GET /api/scans/{id}/report", s.getReport)

	if webFS != nil {
		fileServer := http.FileServer(http.FS(webFS))
		mux.Handle("/", spaFallback(webFS, fileServer))
	}

	return withCORS(mux)
}

// spaFallback serves static files, falling back to index.html for any
// path that doesn't exist so client-side routing works on refresh --
// e.g. reloading /scans/abc123 (a route react-router owns, not a real
// file) still needs to load the app shell, not 404.
func spaFallback(webFS fs.FS, fileServer http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path == "/" {
			path = "/index.html"
		}
		if _, err := fs.Stat(webFS, path[1:]); errors.Is(err, fs.ErrNotExist) {
			// Serve index.html's bytes directly rather than rewriting
			// the request path and re-invoking fileServer: http.
			// FileServer has a built-in special case that 301-redirects
			// any request whose path ends in "/index.html" (stripping
			// it, for URL canonicalization) -- routing back through it
			// that way turns every unknown deep link into a redirect
			// loop that ultimately 404s, instead of loading the app.
			index, err := fs.ReadFile(webFS, "index.html")
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(index)
			return
		}
		fileServer.ServeHTTP(w, r)
	})
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Local dev convenience: allow the Vite dev server origin to call the API.
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// ---- handlers ----

type createScanRequest struct {
	TargetDomain                  string                   `json:"targetDomain"`
	AllowPatterns                 []string                 `json:"allowPatterns"`
	DenyPatterns                  []string                 `json:"denyPatterns"`
	EnablePortScan                bool                     `json:"enablePortScan"`
	EnableWPScan                  bool                     `json:"enableWPScan"`
	EnableDirectoryFuzzing        bool                     `json:"enableDirectoryFuzzing"`
	EnableHiddenParamDiscovery    bool                     `json:"enableHiddenParamDiscovery"`
	AuthCredentials               []scope.AuthCredential   `json:"authCredentials"`
	EnableFileUploadTest          bool                     `json:"enableFileUploadTest"`
	CheckCDNScripts               bool                     `json:"checkCDNScripts"`
	BOLACredentials               []scope.BOLACredential   `json:"bolaCredentials"`
	CookieCredentials             []scope.CookieCredential `json:"cookieCredentials"`
	EnableAuthHardeningTest       bool                     `json:"enableAuthHardeningTest"`
	EnableBusinessLogicTest       bool                     `json:"enableBusinessLogicTest"`
	EnableRaceConditionTest       bool                     `json:"enableRaceConditionTest"`
	APIDocsSource                 string                   `json:"apiDocsSource"`
	MaxRPS                        int                      `json:"maxRps"`
	EnableMassAssignmentTest      bool                     `json:"enableMassAssignmentTest"`
	EnableStoredXSSTest           bool                     `json:"enableStoredXSSTest"`
	EnableRequestSmugglingTest    bool                     `json:"enableRequestSmugglingTest"`
	EnableVerticalBOLAWriteTest   bool                     `json:"enableVerticalBOLAWriteTest"`
	EnableAggressiveExploit       bool                     `json:"enableAggressiveExploit"`
	EnableBlindSQLiExtractionTest bool                     `json:"enableBlindSQLiExtractionTest"`
	EnableCVELookup               bool                     `json:"enableCVELookup"`
	EnableVisibleBrowserDemo      bool                     `json:"enableVisibleBrowserDemo"`
	EnableLiveBrowser             bool                     `json:"enableLiveBrowser"`
	SingleHostOnly                bool                     `json:"singleHostOnly"`
	SinglePageURL                 string                   `json:"singlePageURL"`
	CrawlFromSinglePageURL        bool                     `json:"crawlFromSinglePageURL"`
	EnableCredentialCorrelation   bool                     `json:"enableCredentialCorrelation"`
	EnableSubdomainBruteforce     bool                     `json:"enableSubdomainBruteforce"`
	EnableAutoRegisterTest        bool                     `json:"enableAutoRegisterTest"`
	BurpMCPAddr                   string                   `json:"burpMCPAddr"`
}

// toScope converts the wire request shape into a scope.Scope -- shared
// by createScan and resumeScan's optional "edit settings" body, so the
// field list only needs to be kept in sync in one place.
func (req createScanRequest) toScope() scope.Scope {
	return scope.Scope{
		RootDomain:                    req.TargetDomain,
		AllowPatterns:                 req.AllowPatterns,
		DenyPatterns:                  req.DenyPatterns,
		EnablePortScan:                req.EnablePortScan,
		EnableDirectoryFuzzing:        req.EnableDirectoryFuzzing,
		EnableHiddenParamDiscovery:    req.EnableHiddenParamDiscovery,
		EnableWPScan:                  req.EnableWPScan,
		AuthCredentials:               req.AuthCredentials,
		EnableFileUploadTest:          req.EnableFileUploadTest,
		CheckCDNScripts:               req.CheckCDNScripts,
		BOLACredentials:               req.BOLACredentials,
		CookieCredentials:             req.CookieCredentials,
		EnableAuthHardeningTest:       req.EnableAuthHardeningTest,
		EnableBusinessLogicTest:       req.EnableBusinessLogicTest,
		EnableRaceConditionTest:       req.EnableRaceConditionTest,
		APIDocsSource:                 req.APIDocsSource,
		MaxRPS:                        req.MaxRPS,
		EnableMassAssignmentTest:      req.EnableMassAssignmentTest,
		EnableStoredXSSTest:           req.EnableStoredXSSTest,
		EnableRequestSmugglingTest:    req.EnableRequestSmugglingTest,
		EnableVerticalBOLAWriteTest:   req.EnableVerticalBOLAWriteTest,
		EnableAggressiveExploit:       req.EnableAggressiveExploit,
		EnableBlindSQLiExtractionTest: req.EnableBlindSQLiExtractionTest,
		EnableCVELookup:               req.EnableCVELookup,
		EnableVisibleBrowserDemo:      req.EnableVisibleBrowserDemo,
		EnableLiveBrowser:             req.EnableLiveBrowser,
		SingleHostOnly:                req.SingleHostOnly,
		SinglePageURL:                 req.SinglePageURL,
		CrawlFromSinglePageURL:        req.CrawlFromSinglePageURL,
		EnableCredentialCorrelation:   req.EnableCredentialCorrelation,
		EnableSubdomainBruteforce:     req.EnableSubdomainBruteforce,
		EnableAutoRegisterTest:        req.EnableAutoRegisterTest,
		BurpMCPAddr:                   req.BurpMCPAddr,
	}
}

// scanCreateError carries the HTTP status createOneScan's caller
// should report alongside its message -- preserves the exact
// pre-existing status codes (400 for an invalid scope, 409 for an
// already-running duplicate, 500 for a storage failure) through
// createOneScan's shared use by both the plain single-domain path and
// createScansFromIP's per-domain loop, where a 409 for ONE already-
// running discovered domain must never be confused with, or escalate
// to, a hard failure of the whole IP scan.
type scanCreateError struct {
	status int
	msg    string
}

func (e *scanCreateError) Error() string { return e.msg }

// createOneScan validates, normalizes, and launches a single scan from
// req -- the shared core both the plain single-domain path and every
// scan createScansFromIP spawns go through, so a reverse-IP-discovered
// domain gets EXACTLY the same validation/duplicate-check/persistence
// treatment as a domain a user typed in directly, with no separate
// code path to drift out of sync with it over time.
func (s *Server) createOneScan(ctx context.Context, req createScanRequest) (id string, err error) {
	sc := req.toScope()
	if verr := sc.Validate(); verr != nil {
		return "", &scanCreateError{http.StatusBadRequest, verr.Error()}
	}
	norm := sc.Normalized()

	// Reject a second concurrent scan against a domain already running
	// or pending one -- found live: nothing previously stopped the same
	// domain from having 2 scans going at once, doubling load on both
	// this machine (2x the browser/nuclei/wpscan resource usage) and
	// the target itself (2x the request volume it sees), with the two
	// scans completely uncoordinated.
	if existing, found, ferr := s.st.FindActiveScanByDomain(ctx, norm.RootDomain); ferr != nil {
		return "", &scanCreateError{http.StatusInternalServerError, "checking for an already-running scan: " + ferr.Error()}
	} else if found {
		return "", &scanCreateError{http.StatusConflict, fmt.Sprintf(
			"a scan of %s is already %s (id %s) -- cancel it first, or wait for it to finish, before starting another",
			norm.RootDomain, existing.Status, existing.ID)}
	}

	scopeJSON, _ := json.Marshal(norm)

	id = uuid.NewString()
	rec := store.Scan{
		ID:           id,
		TargetDomain: norm.RootDomain,
		ScopeJSON:    string(scopeJSON),
		Status:       store.StatusPending,
		CreatedAt:    time.Now(),
	}
	if cerr := s.st.CreateScan(ctx, rec); cerr != nil {
		return "", &scanCreateError{http.StatusInternalServerError, "creating scan: " + cerr.Error()}
	}

	s.orch.Start(id, norm)
	return id, nil
}

func (s *Server) createScan(w http.ResponseWriter, r *http.Request) {
	var req createScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}

	// A bare IP address as the target (rather than a domain) means
	// "find and scan everything actually hosted here" -- see
	// createScansFromIP's own doc comment for the full reverse-IP
	// discovery flow this branches into instead of the plain single-
	// domain path below.
	if net.ParseIP(strings.TrimSpace(req.TargetDomain)) != nil {
		s.createScansFromIP(w, r, req)
		return
	}

	id, err := s.createOneScan(r.Context(), req)
	if err != nil {
		var sce *scanCreateError
		if errors.As(err, &sce) {
			writeError(w, sce.status, sce.msg)
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

// createScansFromIP implements the reverse-IP scan entry point: req's
// TargetDomain is a bare IP, already confirmed by createScan's own
// net.ParseIP check. Runs reverseip.Discover (two independent, free,
// keyless sources, each verified-resolving before being trusted -- see
// that package's own doc comment for why a reverse-IP data source's
// raw output alone is never good enough to call "found" by itself),
// then launches one independent, FULLY NORMAL scan per discovered
// domain through the exact same createOneScan every other scan in this
// project goes through -- no special-cased scanning logic exists for
// an IP-sourced domain anywhere past this point, so it gets every
// existing fix/safeguard (false-positive guards, auth handling, the
// whole vuln battery) for free, automatically, forever.
//
// A single discovered domain failing (already running, invalid scope)
// is reported per-domain in the response and otherwise ignored -- it
// must never abort the other, perfectly fine domains alongside it.
// Found live (2026-10-11): a real shared-hosting IP can trivially
// return 20+ completely unrelated real organizations' domains -- every
// one is reported back by name in the response (and in a log line on
// each scan it did create) specifically so nothing about which domains
// got included, or why, is ever silently hidden from whoever reads the
// scan results afterward.
func (s *Server) createScansFromIP(w http.ResponseWriter, r *http.Request, req createScanRequest) {
	ip := strings.TrimSpace(req.TargetDomain)

	discoverCtx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()

	var discoveryLog []string
	results := reverseip.Discover(discoverCtx, ip, func(msg string) {
		discoveryLog = append(discoveryLog, msg)
		log.Printf("reverseip scan of %s: %s", ip, msg)
	})
	if len(results) == 0 {
		// No independent third-party domain is currently discoverable on
		// this IP via any of the three free sources reverseip.Discover
		// checks -- but the IP itself can still be a perfectly real,
		// directly-reachable target with no domain name at all (a lab/
		// personal test box, commonly reached only by bare IP -- found
		// live, 2026-10-26: a real practice/test web app served straight
		// off an IP with zero DNS record anywhere pointing at it). Fall
		// back to scanning the IP itself as its own single target --
		// exactly the same path a bare-IP scan took before this reverse-
		// IP discovery feature existed -- rather than reporting "nothing
		// to scan" when there's something real sitting right there.
		id, err := s.createOneScan(r.Context(), req)
		if err != nil {
			var sce *scanCreateError
			if errors.As(err, &sce) {
				writeError(w, sce.status, sce.msg)
			} else {
				writeError(w, http.StatusInternalServerError, err.Error())
			}
			return
		}
		if logErr := s.st.AddLog(r.Context(), id, fmt.Sprintf(
			"reverseip: no independent domain found resolving to %s via hackertarget.com/Shodan InternetDB/reverse DNS -- "+
				"scanning the bare IP directly as its own target instead", ip), time.Now()); logErr != nil {
			log.Printf("reverseip scan of %s: recording bare-IP-fallback log line for scan %s: %v", ip, id, logErr)
		}
		writeJSON(w, http.StatusCreated, map[string]string{"id": id})
		return
	}

	out := s.launchScansForDomains(r.Context(), req, ip, results)
	writeJSON(w, http.StatusCreated, map[string]any{
		"sourceIP": ip,
		"scans":    out,
	})
}

// ipScanResult is one entry in createScansFromIP's response: either a
// successfully created+launched scan (ID set) or a per-domain failure
// (Error set) that must never abort the other, perfectly fine domains
// alongside it.
type ipScanResult struct {
	Domain  string   `json:"domain"`
	ID      string   `json:"id,omitempty"`
	Error   string   `json:"error,omitempty"`
	Sources []string `json:"sources"`
}

// launchScansForDomains is createScansFromIP's own core, split out
// purely so a test can exercise the "launch one real scan per already-
// discovered domain" behavior directly, with a hand-built []reverseip.Result,
// instead of needing a real network call to reverseip.Discover's own
// external sources just to reach it.
func (s *Server) launchScansForDomains(ctx context.Context, req createScanRequest, ip string, results []reverseip.Result) []ipScanResult {
	names := domainNames(results)
	out := make([]ipScanResult, 0, len(results))

	for _, res := range results {
		domainReq := req
		domainReq.TargetDomain = res.Domain
		// SinglePageURL/CrawlFromSinglePageURL/SingleHostOnly were (if
		// set at all) authored against whatever the user originally had
		// in mind for the bare IP itself -- meaningless, or actively
		// wrong (a page URL on a completely different real domain),
		// once re-targeted at one of potentially many unrelated
		// discovered domains. Every OTHER toggle (which vuln checks to
		// run, credentials, allow/deny patterns, ...) still applies
		// identically to each one.
		domainReq.SinglePageURL = ""
		domainReq.CrawlFromSinglePageURL = false
		domainReq.SingleHostOnly = false

		id, err := s.createOneScan(ctx, domainReq)
		if err != nil {
			out = append(out, ipScanResult{Domain: res.Domain, Error: err.Error(), Sources: res.Sources})
			continue
		}
		if logErr := s.st.AddLog(ctx, id, fmt.Sprintf(
			"reverseip: this scan was created as part of a reverse-IP scan of %s, which found %d domain(s) total: %s",
			ip, len(results), strings.Join(names, ", ")), time.Now()); logErr != nil {
			log.Printf("reverseip scan of %s: recording source-IP log line for %s (scan %s): %v", ip, res.Domain, id, logErr)
		}
		out = append(out, ipScanResult{Domain: res.Domain, ID: id, Sources: res.Sources})
	}
	return out
}

func domainNames(results []reverseip.Result) []string {
	names := make([]string, len(results))
	for i, r := range results {
		names[i] = r.Domain
	}
	return names
}

func (s *Server) listScans(w http.ResponseWriter, r *http.Request) {
	scans, err := s.st.ListScans(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, scans)
}

func (s *Server) getGlobalStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.st.GetGlobalStats(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, err := s.st.GetScan(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}
	writeJSON(w, http.StatusOK, sc)
}

func (s *Server) deleteScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, err := s.st.GetScan(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}
	if sc.Status == store.StatusRunning || sc.Status == store.StatusPending {
		writeError(w, http.StatusConflict, "cancel this scan before deleting it -- it's still running")
		return
	}
	// A big scan holds close to a million captured requests; deleting it
	// takes minutes. Mark it "deleting" and answer now -- the data is
	// removed in the background (see purge.go) and the scan disappears
	// from the list when it's done.
	found, err := s.st.MarkScanDeleting(r.Context(), id)
	if errors.Is(err, store.ErrScanActive) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "deleting scan: "+err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}
	s.startPurge(id)
	writeJSON(w, http.StatusAccepted, map[string]string{"status": store.StatusDeleting})
}

// submitSessionCookie applies a freshly-pasted session cookie for one
// host of a running scan -- what the "session expired" popup submits
// to, after the person logs back in (through an OTP/2FA step bbtool
// couldn't automate) and pastes the new cookie. See
// Orchestrator.SubmitSessionCookie for exactly what this does and does
// not affect.
func (s *Server) submitSessionCookie(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Host   string `json:"host"`
		Role   string `json:"role"`
		Cookie string `json:"cookie"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	if req.Host == "" || req.Cookie == "" {
		writeError(w, http.StatusBadRequest, "host and cookie are both required")
		return
	}
	if err := s.orch.SubmitSessionCookie(id, req.Host, req.Role, req.Cookie); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "applied"})
}

// pageRequest is the shared body shape for skipPage: the exact
// host+page URL the Live Activity view's own per-page Skip control is
// acting on.
type pageRequest struct {
	Host string `json:"host"`
	URL  string `json:"url"`
}

// skipPage is the Live Activity view's "Skip" control: no further
// vulnerability check will run against this page (or, if it's a
// directory, anything discovered under it) for the rest of the scan,
// effective immediately, and whatever it already completed stays
// recorded -- see Orchestrator.SkipPage for exactly how that's
// enforced. One-way and permanent for the rest of the scan -- there is
// no "Start Again".
func (s *Server) skipPage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req pageRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	if req.Host == "" || req.URL == "" {
		writeError(w, http.StatusBadRequest, "host and url are both required")
		return
	}
	if err := s.orch.SkipPage(r.Context(), id, req.Host, req.URL); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "skipped"})
}

// listSkippedPages is what the Live Activity view's initial page load
// calls to learn which pages are already marked skipped, before any
// live "page-skip" SSE event has told it anything -- see
// Store.AllSkippedPages for why a flat list of URLs is enough.
func (s *Server) listSkippedPages(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	urls, err := s.st.AllSkippedPages(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]string, 0, len(urls))
	for u := range urls {
		out = append(out, u)
	}
	writeJSON(w, http.StatusOK, map[string]any{"urls": out})
}

func (s *Server) cancelScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.orch.Cancel(id) {
		writeError(w, http.StatusNotFound, "no running scan with that id")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "cancelling"})
}

// resumeScan continues a cancelled or failed scan from the phase it
// was in when it stopped -- see Orchestrator.Resume for exactly what
// that does and doesn't re-run. An optional JSON body (the same shape
// createScan takes) edits the scan's settings before resuming, from
// the "edit settings & resume" flow; a request with no body (or an
// empty one) just resumes as-is, same as before this existed.
func (s *Server) resumeScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var newScope *scope.Scope
	if r.ContentLength != 0 {
		var req createScanRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
			writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
			return
		}
		if req.TargetDomain != "" {
			sc := req.toScope()
			newScope = &sc
		}
	}

	// Same duplicate-scan guard as createScan: resuming scan A must not
	// be allowed to start running alongside an already-active scan B of
	// the identical domain. Resolve the domain to check from newScope
	// when an edit-and-resume changed it, otherwise from the scan's own
	// stored record.
	domain := ""
	if newScope != nil {
		domain = newScope.Normalized().RootDomain
	} else if existingScan, err := s.st.GetScan(r.Context(), id); err == nil {
		domain = existingScan.TargetDomain
	}
	if domain != "" {
		if active, found, err := s.st.FindActiveScanByDomain(r.Context(), domain); err != nil {
			writeError(w, http.StatusInternalServerError, "checking for an already-running scan: "+err.Error())
			return
		} else if found && active.ID != id {
			writeError(w, http.StatusConflict, fmt.Sprintf(
				"a scan of %s is already %s (id %s) -- cancel it first, or wait for it to finish, before resuming this one",
				domain, active.Status, active.ID))
			return
		}
	}

	if err := s.orch.Resume(id, newScope); err != nil {
		status := http.StatusConflict
		if errors.Is(err, scan.ErrScanNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "resuming"})
}

// listLogs returns every Activity line ever recorded for a scan, so
// the frontend can repopulate its Activity view on page load/reload
// instead of starting blank until the next live SSE "log" event --
// most importantly, this is what makes a resumed scan's Activity view
// pick up the earlier run's whole history instead of looking like it
// started from nothing.
// defaultLogsLimit/maxLogsLimit cap how many scan_logs rows one
// request can pull back -- see store.ListLogs' own doc comment for the
// live incident (a single scan with ~6 million log rows, from a
// since-fixed crawler-trap bug, made its own page permanently
// unopenable) this guards against. A caller that genuinely wants more
// than the default can ask via ?limit=, up to maxLogsLimit; beyond
// that, use the Activity view's own "clear" + DB-level pagination
// instead of one giant fetch.
const (
	defaultLogsLimit = 5000
	maxLogsLimit     = 20000
)

func (s *Server) listLogs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	limit := defaultLogsLimit
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > maxLogsLimit {
		limit = maxLogsLimit
	}
	logs, err := s.st.ListLogs(r.Context(), id, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) listAssets(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	assets, err := s.st.ListAssets(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, assets)
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	severity := r.URL.Query().Get("severity")
	findings, err := s.st.ListFindings(r.Context(), id, severity)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, findings)
}

// getFindingScreenshot serves the raw proof-of-execution screenshot
// bytes attached to one finding (see store.InsertFindingScreenshot) --
// findingID's ownership by scan id is confirmed via ListFindings the
// same way sendFindingToRepeater/hohExploit already do, so one scan
// can never fetch another scan's screenshot by guessing a raw finding
// id.
func (s *Server) getFindingScreenshot(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	findingID, err := strconv.ParseInt(r.PathValue("findingId"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	if _, err := s.st.GetScan(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}
	findings, err := s.st.ListFindings(r.Context(), id, "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	owned := false
	for i := range findings {
		if findings[i].ID == findingID {
			owned = true
			break
		}
	}
	if !owned {
		writeError(w, http.StatusNotFound, "finding not found")
		return
	}
	data, mimeType, found, err := s.st.GetFindingScreenshot(r.Context(), findingID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "this finding has no screenshot attached")
		return
	}
	w.Header().Set("Content-Type", mimeType)
	w.Write(data)
}

// sendFindingToRepeater pushes one finding's exact captured raw
// request into a new Burp Repeater tab, via Burp's own MCP server
// (see internal/mcpclient) at the scan's configured BurpMCPAddr. A
// fresh MCP connection is opened and closed per call -- simple and
// safe for an interactive, infrequent button click; no session
// pooling needed.
func (s *Server) sendFindingToRepeater(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	findingID, err := strconv.ParseInt(r.PathValue("findingId"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid finding id")
		return
	}

	sc, err := s.st.GetScan(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}
	var scopeVal scope.Scope
	if err := json.Unmarshal([]byte(sc.ScopeJSON), &scopeVal); err != nil {
		writeError(w, http.StatusInternalServerError, "parsing scan scope: "+err.Error())
		return
	}
	if scopeVal.BurpMCPAddr == "" {
		writeError(w, http.StatusBadRequest, "this scan has no Burp MCP address configured -- set one via \"Edit settings & Resume\"")
		return
	}

	findings, err := s.st.ListFindings(r.Context(), id, "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var target *store.Finding
	for i := range findings {
		if findings[i].ID == findingID {
			target = &findings[i]
			break
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, "finding not found")
		return
	}
	if target.RawRequest == "" {
		writeError(w, http.StatusBadRequest, "no raw request was captured for this finding -- this check hasn't been wired up to capture one")
		return
	}

	u, err := url.Parse(target.URL)
	if err != nil || u.Host == "" {
		writeError(w, http.StatusBadRequest, "could not determine the target host/port from this finding's URL")
		return
	}
	https := u.Scheme == "https"
	host, port := mcpclient.ParseHostPort(u.Host, https)

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	client, err := mcpclient.Connect(ctx, scopeVal.BurpMCPAddr)
	if err != nil {
		writeError(w, http.StatusBadGateway, "connecting to Burp's MCP server: "+err.Error())
		return
	}
	defer client.Close()

	tabName := target.Source + ": " + target.Title
	if len(tabName) > 60 {
		tabName = tabName[:60]
	}
	if err := client.SendToRepeater(ctx, target.RawRequest, host, port, https, tabName); err != nil {
		writeError(w, http.StatusBadGateway, "sending to Burp Repeater: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}

// hohNotExploitableReasons gives an honest, specific, per-category
// reason a finding's own category has no further automated hand-to-hand
// action available -- either it's already heuristic-only with no
// stronger proof obtainable from bbtool's own logic (confirmed against
// the per-module Exploited-flag audit: every category listed here can
// reach this handler with Exploited still false), or the only "deeper"
// action imaginable would itself be unsafe/destructive/out of scope for
// automated testing (a real larger brute-force attack, registering a
// real cloud storage bucket, executing a downloaded third-party
// exploit-db PoC blindly). Every finding category bbtool can emit is
// accounted for here, in hohExploit's own switch, or reaches Exploited
// at detection time (see the universal short-circuit below) -- nothing
// falls through to a generic, unexplained "not built yet" message.
var hohNotExploitableReasons = map[string]string{
	"cloudstorage": "This bucket is either already correctly non-public (nothing to demonstrate further) or referenced but " +
		"doesn't currently exist -- registering that exact bucket name to prove the takeover risk would mean creating a " +
		"real AWS/GCP/Azure resource outside bbtool's control, which this tool won't do automatically.",
	"deserialization": "This is signature-only detection (a Java/PHP/.NET serialized-object byte pattern was seen in real content) " +
		"-- turning that into an actual RCE needs a gadget chain built for the target's exact classpath/library versions " +
		"(the ysoserial/ysoserial.net approach), which can't be attempted blindly without knowing what's on the target.",
	"oauthscan": "This is a passive observation from the authorization URL itself (implicit flow or a missing state parameter) " +
		"-- demonstrating real impact needs a genuine OAuth consent flow with a real user session, which this tool can't " +
		"complete on its own.",
	"webenum": "This is a passive observation (a missing security header, a cookie flag, a technology fingerprint) with no " +
		"active exploitation step to attempt -- there's nothing to \"run\" for the absence of a header.",
	"webenum:cert": "The certificate/keystore content here didn't independently confirm real private key material -- there's " +
		"nothing further to demonstrate beyond what's already in this finding's own Evidence.",
	"webenum:cors": "Access-Control-Allow-Credentials wasn't \"true\" on this response, so no cookies would actually be sent " +
		"with a cross-origin read -- there's no real data-theft path to demonstrate here, only the (already-reported) " +
		"missing origin allowlist.",
	"webenum:fuzz": "This path was reachable, but its content didn't independently confirm a real secret (credentials, keys, " +
		"a config dump) when checked -- re-running the same check wouldn't produce a different, stronger result.",
	"dork:google": "This URL was reachable when re-verified, but its content didn't independently confirm a real secret -- " +
		"same reasoning as an unconfirmed fuzz hit.",
	"wpscan": "This plugin/theme/core CVE was already automatically tried the moment the scan found it, against " +
		"wpplugincve's small curated catalog of hand-built, verified exploit techniques -- either this specific CVE isn't " +
		"in that catalog yet (there's no safe, generic way to auto-run arbitrary third-party exploit code for every " +
		"WordPress CVE), or the target genuinely wasn't vulnerable despite the version match. Check this finding's own " +
		"cvematch entry (if one exists) for a real PoC/exploit-db reference to verify by hand.",
	"authcrawl": "This is a login status report (the crawl's own credentials worked or didn't), not a vulnerability finding -- " +
		"there's nothing to exploit here.",
	"uploadtest": "This upload was accepted or produced ambiguous evidence (EICAR/timing/size-limit), but real code execution " +
		"couldn't be independently confirmed -- re-attempting the same upload wouldn't produce a different result.",
	"uploadtest:js": "Same reasoning as the HTTP-based upload check: this attempt didn't independently confirm real code " +
		"execution, and re-running it through the browser wouldn't change that.",
	"jwtscan": "A missing \"exp\" claim alone is a passive observation -- proving it's actually exploitable needs a real " +
		"replay window later, which this check doesn't wait around for.",
	"authharden": "No lockout was observed in this test, but the only way to \"exploit\" that further is a real, larger " +
		"password-guessing attack against the actual account -- this tool deliberately won't automate that against a live " +
		"account beyond the bounded test already run.",
	"jslibs": "This is a library-version-to-known-CVE match, not a live exploitation attempt -- one exploit per CVE per " +
		"library isn't something this can automate generically; check cvematch for the same CVE if it also matched there.",
	"smuggling": "The repeat-confirmation probe already ran for this finding and did NOT reproduce the hang a second time -- " +
		"re-running it again would just be another coin flip against the same one-off timing signal, documented as " +
		"unconfirmed rather than a real desync.",
	"bizlogic": "This tampering attempt got an ambiguous response (neither a clear rejection nor a clear reflected-value " +
		"acceptance) -- confirming real impact needs domain knowledge of what a \"successful\" outcome looks like on this " +
		"specific site, which this generic check doesn't have.",
	"bizlogic:stepskip": "Reaching a later workflow step directly is a heuristic signal, not proof -- confirming it actually " +
		"skipped required state needs knowing what that state should have been, which this generic check can't know.",
	"middlewarebypass": "The bypass attempt was already made once and didn't hold up (the before/after comparison didn't " +
		"confirm it) -- re-running the identical attempt wouldn't produce a different result.",
	"forbiddenbypass": "Same as middleware bypass: this technique was already attempted and didn't reproduce a genuine " +
		"blocked-then-bypassed difference.",
	"cvematch": "This tool deliberately never downloads or runs a third-party exploit-db/PoC automatically (executing " +
		"unvetted code from the internet against a live target is its own serious risk) -- use the real PoC/reference " +
		"links already attached to this finding to verify manually.",
	"system": "This is an operational/system note about the scan itself, not a vulnerability finding -- there's nothing to " +
		"exploit here.",
}

// hohNotExploitablePrefixes covers the two dynamic, per-instance source
// prefixes (a distinct source string per nmap script ID / nuclei
// template ID, so a fixed map key can't cover them).
var hohNotExploitablePrefixes = []struct{ prefix, reason string }{
	{"nmap:", "nmap's own vulnerability script already ran against this port and did not assert \"VULNERABLE\" (an ambiguous " +
		"or explicitly \"not vulnerable\" result) -- there's no independent re-verification to run on top of nmap's own script output."},
	{"nuclei:", "This matched nuclei's default signature/CVE template corpus, not its active-fuzzing (-dast) pass -- a " +
		"template match here means a fingerprint/version was recognized, not that nuclei independently confirmed " +
		"exploitation, and there's no generic per-template re-verification built. Check cvematch for a real PoC/exploit-db " +
		"link if this template corresponds to a known CVE."},
}

func hohNotExploitableReason(source string) (string, bool) {
	if r, ok := hohNotExploitableReasons[source]; ok {
		return r, true
	}
	for _, p := range hohNotExploitablePrefixes {
		if strings.HasPrefix(source, p.prefix) {
			return p.reason, true
		}
	}
	return "", false
}

// hohExploit is the "hand-to-hand exploitation" button's backend. Every
// finding category bbtool can emit reaches one of three honest
// outcomes here -- there is no remaining "not built yet" catch-all:
//  1. A real, dedicated deeper-exploitation routine exists for this
//     category: run it (SQL injection via sqlmap, in the background)
//     or generate it synchronously (a CSRF proof-of-concept page).
//     Checked FIRST, even for a finding already Exploited:true at
//     detection -- e.g. blindsqli's own detector already proves
//     injectability, but sqlmap's job is to go further still, so
//     "already exploited" is the normal case to act on here, not a
//     reason to short-circuit.
//  2. No dedicated routine, but already exploited at detection time
//     (target.Exploited): say so and point back at the finding's own
//     Evidence, since there's nothing further to prove.
//  3. Neither of the above: hohNotExploitableReason gives the specific,
//     honest reason this category has nothing further to automate,
//     rather than a generic unexplained message.
func (s *Server) hohExploit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	findingID, err := strconv.ParseInt(r.PathValue("findingId"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	if _, err := s.st.GetScan(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}

	findings, err := s.st.ListFindings(r.Context(), id, "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var target *store.Finding
	for i := range findings {
		if findings[i].ID == findingID {
			target = &findings[i]
			break
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, "finding not found")
		return
	}

	// Categories with a real "go deeper" routine are dispatched FIRST,
	// even if the finding is already Exploited:true at detection --
	// e.g. blindsqli's own boolean-blind detector already proves
	// injectability, but sqlmap's job here is to go further still (real
	// DBMS identification, an actual bounded data dump), so an
	// already-exploited finding in one of these categories is exactly
	// the normal case to act on, not a reason to short-circuit.
	switch target.Source {
	case "blindsqli":
		if target.RawRequest == "" {
			writeError(w, http.StatusBadRequest, "no raw request was captured for this finding -- nothing to replay")
			return
		}
		paramName, ok := blindsqli.ExtractParamName(target.Title)
		if !ok {
			writeError(w, http.StatusBadRequest, "could not determine which parameter to target from this finding's title")
			return
		}
		if !sqlmap.Available() {
			writeError(w, http.StatusBadRequest, "sqlmap is not installed on the machine running bbtool -- install it (pip install sqlmap, or see sqlmap.org) and restart the server to use hand-to-hand exploitation for SQL injection findings")
			return
		}
		targetCopy := *target
		go s.runSqlmapExploit(id, targetCopy, paramName)
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "started"})
		return
	case "webenum:csrf":
		s.generateCSRFPoC(w, r, *target)
		return
	case "wp2shell":
		if !target.Exploited {
			writeError(w, http.StatusBadRequest, "SQL injection was not independently confirmed for this finding (route-confusion precondition only) -- the full administrator-takeover chain needs a confirmed injection to build on; re-scan or verify manually first")
			return
		}
		if target.URL == "" {
			writeError(w, http.StatusBadRequest, "no URL was captured for this finding -- nothing to target")
			return
		}
		targetCopy := *target
		go s.runWP2ShellExploit(id, targetCopy)
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "started"})
		return
	}

	// No dedicated deeper-exploitation routine for this category: if
	// it's already Exploited:true at detection, that's the definitive,
	// honest answer. A guide is offered here ONLY because target is
	// already Exploited:true -- i.e. bbtool's own detection logic (see
	// this project's confirmation-logic audit) already cross-verified
	// this specific finding with real proof, never a guess -- so it's
	// safe to tell the user concretely how to take it further by hand.
	if target.Exploited {
		if guide, ok := exploitGuideFor(*target); ok {
			writeJSON(w, http.StatusOK, map[string]any{
				"status":  "exploit-guide",
				"message": guide.Summary,
				"summary": guide.Summary,
				"steps":   guide.Steps,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"status": "already-exploited",
			"message": "This finding was already independently confirmed as exploited when it was detected -- see its own " +
				"Evidence field for the real proof captured then. There's nothing further to run for this one.",
		})
		return
	}

	if reason, ok := hohNotExploitableReason(target.Source); ok {
		writeJSON(w, http.StatusOK, map[string]string{"status": "not-exploitable", "message": reason})
		return
	}
	writeError(w, http.StatusNotImplemented, "no dedicated hand-to-hand exploitation routine is built for this finding type yet")
}

// generateCSRFPoC re-fetches target.URL (the same page CheckCSRFProtection
// looked at) live -- the finding's own body was never persisted, so this
// is the only way to get the form's own current field values back --
// and builds a real, ready-to-use auto-submitting CSRF proof-of-concept
// from it, synchronously (this is a single GET plus string parsing, not
// a background exploitation attempt like sqlmap's). target.Evidence
// carries the form's resolved action URL, exactly as
// CheckCSRFProtection stored it.
func (s *Server) generateCSRFPoC(w http.ResponseWriter, r *http.Request, target store.Finding) {
	if target.URL == "" || target.Evidence == "" {
		writeError(w, http.StatusBadRequest, "this finding is missing the page URL or form action needed to regenerate its PoC")
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target.URL, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, "building request for "+target.URL+": "+err.Error())
		return
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(r.Context(), transport)
	client := &http.Client{Timeout: 15 * time.Second, Transport: transport}
	resp, err := client.Do(req)
	if err != nil {
		writeError(w, http.StatusBadGateway, "re-fetching "+target.URL+" to regenerate the PoC: "+err.Error())
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		writeError(w, http.StatusBadGateway, "reading response from "+target.URL+": "+err.Error())
		return
	}

	poc, ok := webenum.GenerateCSRFPoC(target.URL, target.Evidence, string(body))
	if !ok {
		writeJSON(w, http.StatusOK, map[string]string{
			"status": "not-exploitable",
			"message": "The page at " + target.URL + " no longer contains a form matching this finding's recorded action URL (" +
				target.Evidence + ") -- it may have changed since the scan ran. Re-scan to get a fresh finding before trying again.",
		})
		return
	}

	// If the operator supplied a current session cookie for the target,
	// go beyond a static PoC and ACTIVELY prove the CSRF: fire the forged
	// cross-origin request in a real headless browser carrying that
	// session, then confirm a unique marker persisted on the
	// authenticated page. This is a genuine state change, so it runs only
	// on this explicit, cookie-bearing operator action -- never
	// automatically. (The scan's own live session is cleared once the
	// scan ends, which is why the cookie is re-supplied here.)
	if cookieText := strings.TrimSpace(sessionCookieFromExploitBody(r)); cookieText != "" {
		cookies := authcrawl.ParseCookieText(cookieText)
		if len(cookies) == 0 {
			writeError(w, http.StatusBadRequest, "could not parse the supplied session cookie")
			return
		}
		res, perr := csrfactive.Prove(r.Context(), cookies, target.URL, string(body), nil)
		if perr != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"status":  "poc-generated",
				"message": "A CSRF PoC was generated, but the active proof could not run: " + perr.Error(),
				"poc":     poc,
			})
			return
		}
		if res.Confirmed {
			// Persist the proof: upgrade the stored finding to Exploited
			// with the real evidence, and keep the screenshot, so the
			// confirmation survives beyond this HTTP response (mandatory
			// screenshot for a confirmed exploit).
			_ = s.st.UpdateFindingResult(r.Context(), target.ID, target.Severity, target.Description+"\n\nActively confirmed: "+res.Evidence, res.Evidence, true)
			if len(res.Screenshot) > 0 {
				_, _ = s.st.InsertFindingScreenshotIfAbsent(r.Context(), target.ID, "image/png", res.Screenshot)
			}
			shot := ""
			if len(res.Screenshot) > 0 {
				shot = base64.StdEncoding.EncodeToString(res.Screenshot)
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"status":        "exploited",
				"message":       "CSRF actively confirmed: the forged cross-origin request changed server state using the supplied session.",
				"evidence":      res.Evidence,
				"poc":           res.PoC,
				"marker":        res.Marker,
				"field":         res.FieldName,
				"screenshotPng": shot,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "poc-generated",
			"message": "A CSRF PoC was generated and fired, but no state change was confirmed (" + res.Detail + "). The static PoC is still provided.",
			"poc":     poc,
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status": "poc-generated",
		"message": "A real CSRF proof-of-concept was generated from this form's own current field values. Host it on any " +
			"origin and open it in a browser with an active session against the target to demonstrate the finding. " +
			"Supply a current session cookie with this action to have bbtool actively fire and confirm it for you.",
		"poc": poc,
	})
}

// sessionCookieFromExploitBody reads an optional {"sessionCookie": "..."}
// field from the exploit request body without disturbing callers that
// send no body at all.
func sessionCookieFromExploitBody(r *http.Request) string {
	if r.Body == nil {
		return ""
	}
	var body struct {
		SessionCookie string `json:"sessionCookie"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 64*1024))
	_ = dec.Decode(&body)
	return body.SessionCookie
}

// runSqlmapExploit runs in its own goroutine (started by hohExploit,
// which already returned 202 to the caller) -- progress and the final
// result are published to the scan's existing SSE channel exactly like
// every other in-scan finding, so the dashboard's already-open live
// view picks them up with no new frontend polling mechanism.
func (s *Server) runSqlmapExploit(scanID string, target store.Finding, paramName string) {
	// AllowBackgroundRetry: this goroutine already returned 202 to the
	// caller and isn't tied to any live HTTP response -- a MySQL/MariaDB
	// outage partway through a real sqlmap run should pause the final
	// persistExploitFinding write and wait it out, not silently drop a
	// confirmed exploit result. See store.AllowBackgroundRetry's own doc
	// comment.
	ctx := store.AllowBackgroundRetry(context.Background())
	logMsg := func(msg string) {
		s.hub.Publish(scanID, sse.Event{Type: "log", Data: map[string]any{"message": "hoh-exploit: " + msg, "at": time.Now().UnixMilli()}})
	}
	logMsg(fmt.Sprintf("starting hand-to-hand SQL injection exploitation via sqlmap for finding #%d", target.ID))

	// sqlmap's -r request-file parsing defaults to plain http:// unless
	// told otherwise (confirmed against its own source -- see sqlmap.Run's
	// doc comment) -- the original finding's own URL scheme is the only
	// place bbtool actually knows whether this was an HTTPS target.
	useHTTPS := false
	if u, err := url.Parse(target.URL); err == nil {
		useHTTPS = u.Scheme == "https"
	}

	// 0/false (no hints): this manual re-run only has the persisted
	// store.Finding's free-text Evidence, not blindsqli's own structured
	// TrueStatusCode -- see sqlmap.Run's own doc comment for what these
	// hints are for, and why only a blindsqli.Finding (guaranteed
	// boolean-blind by construction) can safely supply them.
	res, err := sqlmap.Run(ctx, target.RawRequest, paramName, useHTTPS, 0, false, logMsg)
	if err != nil {
		logMsg("sqlmap run failed: " + err.Error())
	} else {
		logMsg(fmt.Sprintf("sqlmap finished -- injectable=%v currentDB=%q currentUser=%q", res.Injectable, res.CurrentDB, res.CurrentUser))
	}
	title, severity, desc, evidence, exploited := sqlmap.DescribeResult(res, err)
	s.persistExploitFinding(ctx, scanID, "sqlmap:hoh-exploit", target, title, severity, desc, exploited, evidence)
}

// runWP2ShellExploit runs the full wp2shell pre-authentication
// administrator-takeover + plugin-webshell RCE chain in its own
// goroutine (started by hohExploit, which already returned 202 to the
// caller) -- same persist-first-then-background-enrich pattern
// runSqlmapExploit uses above. Unlike a confirmed SQLi finding alone
// (Detect in scan.go only ever proves the injection primitive, read-
// only), this creates a REAL administrator account and uploads a REAL
// plugin webshell to the target -- both are always removed again
// before this function returns, win or lose, the same "clean up
// regardless of outcome" discipline the underlying wp2shell-poc PoC
// itself applies.
func (s *Server) runWP2ShellExploit(scanID string, target store.Finding) {
	ctx := store.AllowBackgroundRetry(context.Background())
	logMsg := func(msg string) {
		s.hub.Publish(scanID, sse.Event{Type: "log", Data: map[string]any{"message": "hoh-exploit: " + msg, "at": time.Now().UnixMilli()}})
	}
	logMsg(fmt.Sprintf("starting hand-to-hand wp2shell administrator-takeover + RCE chain for finding #%d", target.ID))

	root := target.URL
	if u, err := url.Parse(target.URL); err == nil {
		root = u.Scheme + "://" + u.Host
	}

	admin, err := wp2shell.CreateAdmin(ctx, root, logMsg)
	if err != nil {
		logMsg("administrator-takeover bridge failed: " + err.Error())
		s.persistExploitFinding(ctx, scanID, "wp2shell:hoh-exploit", target,
			"wp2shell hand-to-hand exploitation: administrator-takeover bridge failed",
			"medium",
			"The confirmed SQL injection primitive could not be escalated into a real administrator account: "+err.Error()+
				". This does not disprove the underlying SQLi finding (still confirmed separately) -- the escalation chain "+
				"has more preconditions (a public post/page to seed the oEmbed cache from, an existing administrator account "+
				"to discover, no WAF filtering the UNION technique specifically) than the bare injection does.",
			false, "")
		return
	}
	logMsg(fmt.Sprintf("administrator created: %s (email: %s)", admin.Username, admin.Email))

	session := wp2shell.NewAdminSession(ctx, root)
	cleanupAdmin := func(shellPath string) {
		logMsg("removing generated administrator " + admin.Username)
		if session.DeleteUserWithShell(ctx, shellPath, admin.Username, admin.SourceAdminID) {
			logMsg("generated administrator removed")
		} else {
			logMsg(fmt.Sprintf("WARNING: could not auto-remove generated administrator -- remove manually: %s / %s", admin.Username, admin.Password))
		}
	}

	loggedIn, err := session.Login(ctx, admin.Username, admin.Password)
	if err != nil || !loggedIn {
		reason := "login did not return an authenticated session (a WAF/edge rule may have blocked it)"
		if err != nil {
			reason = err.Error()
		}
		logMsg("login as generated administrator failed: " + reason)
		s.persistExploitFinding(ctx, scanID, "wp2shell:hoh-exploit", target,
			"wp2shell hand-to-hand exploitation: administrator created, but auto-login failed",
			"high",
			fmt.Sprintf("A real administrator account WAS created on the target via the pre-auth SQLi-to-customizer bridge "+
				"(username: %s, email: %s), proving the full chain's precondition for remote code execution -- but automatic "+
				"login failed (%s). The account is NOT auto-removed in this case (no webshell session to remove it through); "+
				"log in manually and delete it when done: %s / %s", admin.Username, admin.Email, reason, admin.Username, admin.Password),
			true, "")
		return
	}
	logMsg("authenticated as generated administrator")

	shellPath, err := session.DeployWebshell(ctx)
	if err != nil {
		logMsg("webshell deployment failed: " + err.Error())
		s.persistExploitFinding(ctx, scanID, "wp2shell:hoh-exploit", target,
			"wp2shell hand-to-hand exploitation: administrator created, but webshell deployment failed",
			"high",
			"A real administrator account was created and logged in, but deploying the plugin webshell failed: "+err.Error()+
				". The generated administrator could not be auto-removed either (no webshell session to remove it through) -- "+
				"remove it manually: "+admin.Username+" / "+admin.Password,
			true, "")
		return
	}
	logMsg("webshell deployed at " + shellPath)

	output, ran, err := session.Run(ctx, shellPath, "id; echo ---; hostname; echo ---; whoami")
	var evidence, title, severity string
	exploited := false
	if err != nil || !ran {
		title = "wp2shell hand-to-hand exploitation: webshell deployed, but did not respond"
		severity = "high"
		evidence = "Administrator account created and webshell uploaded successfully, but it did not respond to a proof command -- the upload may have been rejected (file-type restriction, disk quota) without the usual visible error."
	} else {
		title = "wp2shell: confirmed remote code execution via pre-auth SQLi-to-administrator-takeover chain"
		severity = "critical"
		evidence = "Real command output from the target, via the deployed webshell:\n" + output
		exploited = true
	}

	logMsg("cleaning up webshell and generated administrator")
	cleanupAdmin(shellPath)
	if session.Cleanup(ctx, shellPath) {
		logMsg("webshell removed")
	} else {
		logMsg("WARNING: webshell cleanup may have failed -- verify manually: " + root + shellPath)
	}

	s.persistExploitFinding(ctx, scanID, "wp2shell:hoh-exploit", target, title, severity,
		fmt.Sprintf("%s\n\nAdministrator used: %s (auto-removed). Webshell path (auto-removed): %s", evidenceDescription(exploited), admin.Username, shellPath),
		exploited, evidence)
}

func evidenceDescription(exploited bool) string {
	if exploited {
		return "The full wp2shell chain was run end-to-end against this target: a real administrator account was created " +
			"through the pre-authentication SQLi-to-customizer bridge with zero credentials, used to upload a plugin " +
			"webshell, and that webshell executed a real command on the target -- concrete, unauthenticated remote code " +
			"execution, not just a SQL injection primitive."
	}
	return "The wp2shell chain ran partway before stopping -- see this finding's own title/evidence for exactly which step didn't complete."
}

// persistExploitFinding stores one hand-to-hand-exploit result as a
// finding under source, the same store/SSE path every other finding in
// this project already goes through, and publishes it live --
// RawRequest deliberately carries the ORIGINAL confirmed request (still
// a real, useful "Send to Repeater" starting point), not one specific
// request out of however many the deeper exploit routine itself made.
func (s *Server) persistExploitFinding(ctx context.Context, scanID, source string, target store.Finding, title, severity, description string, exploited bool, evidence string) {
	f := store.Finding{
		ScanID: scanID, AssetID: target.AssetID, Source: source,
		Title: title, Severity: severity, Description: description, Evidence: evidence,
		URL: target.URL, Exploited: exploited, RawRequest: target.RawRequest,
	}
	id, err := s.st.InsertFinding(ctx, f)
	if err != nil {
		log.Printf("scan %s: insert hoh-exploit finding: %v", scanID, err)
		return
	}
	var assetIDVal any
	if target.AssetID != nil {
		assetIDVal = *target.AssetID
	}
	s.hub.Publish(scanID, sse.Event{Type: "finding", Data: map[string]any{
		"id": id, "title": title, "severity": severity, "source": source, "url": target.URL,
		"assetId": assetIDVal, "evidence": evidence, "exploited": exploited,
		"hasRawRequest": target.RawRequest != "", "rawRequest": target.RawRequest,
	}})

	// Same literal "EXPLOITED [...]" / "finding [...]" leading-word
	// convention scan.go's own persistFindingWithRequest uses (see its
	// doc comment) -- the frontend's live-log styling keys off this
	// exact prefix, so a hand-to-hand exploit result must match it too,
	// not just land silently in the findings table below.
	tag := "finding"
	if exploited {
		tag = "EXPLOITED"
	}
	suffix := ""
	if target.URL != "" {
		suffix = " -> " + target.URL
	}
	s.hub.Publish(scanID, sse.Event{Type: "log", Data: map[string]any{
		"message": fmt.Sprintf("%s [%s] %s (%s)%s", tag, strings.ToUpper(severity), title, source, suffix),
		"at":      time.Now().UnixMilli(),
	}})
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "md"
	}

	sc, err := s.st.GetScan(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}
	assets, err := s.st.ListAssets(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	findings, err := s.st.ListFindings(r.Context(), id, "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// An "ids" query param -- a comma-separated list of finding IDs --
	// restricts the report to exactly those findings, in whatever order
	// they were already in. Absent entirely (the default: nobody
	// touched a selection checkbox), every finding is included, exactly
	// as before this existed.
	if idsParam := r.URL.Query().Get("ids"); idsParam != "" {
		wanted := make(map[int64]bool)
		for _, idStr := range strings.Split(idsParam, ",") {
			if n, err := strconv.ParseInt(strings.TrimSpace(idStr), 10, 64); err == nil {
				wanted[n] = true
			}
		}
		filtered := findings[:0]
		for _, f := range findings {
			if wanted[f.ID] {
				filtered = append(filtered, f)
			}
		}
		findings = filtered
	}

	// Every finding in the report gets an image: existing ones
	// (proof-of-execution captures, evidence images the scan already took)
	// are loaded, and any finding still without one is captured now in
	// the headless evidence browser (live page + recorded evidence) and
	// stored, so the report never carries an empty screenshot box.
	screenshots := map[int64][]byte{}
	var missing []store.Finding
	for _, f := range findings {
		if f.HasScreenshot {
			if data, _, found, err := s.st.GetFindingScreenshot(r.Context(), f.ID); err == nil && found {
				screenshots[f.ID] = data
				continue
			}
		}
		missing = append(missing, f)
	}
	if len(missing) > 0 {
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Minute)
		got, errs := evidenceshot.Backfill(ctx, s.st, missing, 3)
		cancel()
		for id, data := range got {
			screenshots[id] = data
		}
		for _, err := range errs {
			log.Printf("report %s: evidence capture: %v", id, err)
		}
	}

	switch format {
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(report.HTML(sc, assets, findings, screenshots)))
	case "md":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, reportFileName(sc, "md")))
		_, _ = w.Write([]byte(report.Markdown(sc, assets, findings, screenshots)))
	case "docx":
		data, err := report.DOCX(sc, assets, findings, screenshots)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, reportFileName(sc, "docx")))
		_, _ = w.Write(data)
	default:
		writeError(w, http.StatusBadRequest, "format must be 'md', 'html', or 'docx'")
	}
}

// reportFileName builds the downloaded report's file name from the
// scan's own target domain (e.g. "shop.example.com-security-assessment-report.docx")
// rather than a bare scan UUID -- the client-facing deliverable should be
// named after what was actually tested, not an internal identifier. Falls
// back to the scan ID only when the domain is somehow empty.
func reportFileName(sc store.Scan, ext string) string {
	name := sc.TargetDomain
	if name == "" {
		name = sc.ID
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	return fmt.Sprintf("%s-security-assessment-report.%s", b.String(), ext)
}

func (s *Server) scanEvents(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// A database-unavailable error deliberately does NOT 404 here (see
	// store.ErrDatabaseUnavailable's own doc comment on why this
	// endpoint's own r.Context() fails fast rather than hanging): this
	// live event stream is exactly the channel the "database
	// unavailable"/"database restored" alert travels over, so refusing
	// to open it BECAUSE the database is down would make the alert
	// about that same outage unreachable -- the one time it matters
	// most. A scan that genuinely doesn't exist still 404s normally.
	if _, err := s.st.GetScan(r.Context(), id); err != nil && !errors.Is(err, store.ErrDatabaseUnavailable) {
		writeError(w, http.StatusNotFound, "scan not found")
		return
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
	flusher.Flush()

	ch, unsubscribe := s.hub.Subscribe(id)
	defer unsubscribe()

	// A client connecting WHILE already down would otherwise never
	// learn that -- the down->up transition event already fired (to
	// whoever was subscribed at the time) before this subscriber
	// joined. Send it directly, once, right away.
	if s.st.IsUnavailable() {
		if frame, err := sse.MarshalSSE(sse.Event{Type: "dbUnavailable", Data: map[string]any{
			"message": "Database connection lost -- scans are paused and will resume automatically once MySQL/MariaDB is reachable again.",
		}}); err == nil {
			w.Write(frame)
			flusher.Flush()
		}
	}

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			frame, err := sse.MarshalSSE(ev)
			if err != nil {
				continue
			}
			if _, err := w.Write(frame); err != nil {
				return
			}
			flusher.Flush()
		case <-keepalive.C:
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
