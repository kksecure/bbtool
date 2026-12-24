// Command server runs the bbtool backend: REST + SSE API and, in
// production, the built React dashboard embedded into the binary.
package main

import (
	"context"
	"io/fs"
	"log"
	"net/http"
	_ "net/http/pprof" // registers /debug/pprof/* on http.DefaultServeMux -- see debugPprofAddr's own doc comment
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-sql-driver/mysql"

	"bbtool/internal/api"
	"bbtool/internal/browserlaunch"
	"bbtool/internal/httpproxy"
	"bbtool/internal/modules/authcrawl"
	"bbtool/internal/modules/cvematch"
	"bbtool/internal/modules/dorking"
	"bbtool/internal/modules/nuclei"
	"bbtool/internal/modules/webanalyze"
	"bbtool/internal/modules/wpscan"
	"bbtool/internal/scan"
	"bbtool/internal/sse"
	"bbtool/internal/store"
	"bbtool/web"
)

// redactDSN returns dsn with its password (if any) replaced, so the
// startup log line never prints a credential -- it's read straight
// back on every restart via BBTOOL_DB, so leaking it into a log file
// serves no purpose.
func redactDSN(dsn string) string {
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		return dsn
	}
	if cfg.Passwd != "" {
		cfg.Passwd = "***"
	}
	return cfg.FormatDSN()
}

func main() {
	// Default port is fixed at 9090, not 8080 -- on this machine, Windows'
	// Hyper-V/WSL2 NAT (winnat) dynamically reserves 8080 in an excluded
	// port range, so binding to it fails with a permissions error. This
	// default is baked into the binary so the port stays the same
	// regardless of which terminal or session launches it; override with
	// BBTOOL_ADDR if 9090 is ever unavailable too.
	addr := os.Getenv("BBTOOL_ADDR")
	if addr == "" {
		addr = ":9090"
	}
	dbDSN := os.Getenv("BBTOOL_DB")
	if dbDSN == "" {
		// Local MySQL/MariaDB (e.g. XAMPP/phpMyAdmin) with its common
		// default account: root, no password. Override with BBTOOL_DB (a
		// github.com/go-sql-driver/mysql DSN, e.g.
		// "user:pass@tcp(host:3306)/dbname") for anything else -- the
		// database itself is created automatically if it doesn't exist.
		dbDSN = "root:@tcp(127.0.0.1:3306)/bbtool"
	}

	dorking.Configure(os.Getenv("BBTOOL_GOOGLE_API_KEY"), os.Getenv("BBTOOL_GOOGLE_CSE_ID"))
	if dorking.Available() {
		log.Print("google dorking enabled (BBTOOL_GOOGLE_API_KEY / BBTOOL_GOOGLE_CSE_ID set)")
	} else {
		log.Print("google dorking disabled: set BBTOOL_GOOGLE_API_KEY and BBTOOL_GOOGLE_CSE_ID to enable")
	}

	cvematch.Configure(os.Getenv("BBTOOL_NVD_API_KEY"))
	if os.Getenv("BBTOOL_NVD_API_KEY") != "" {
		log.Print("NVD API key configured (BBTOOL_NVD_API_KEY): CVE-lookup rate limit raised to 50 req/30s")
	} else {
		log.Print("no NVD API key configured: CVE lookups (when enabled per-scan) limited to 5 req/30s -- set BBTOOL_NVD_API_KEY (free: https://nvd.nist.gov/developers/request-an-api-key) to raise it")
	}

	wpscan.Configure(os.Getenv("BBTOOL_WPSCAN_API_TOKEN"))
	if wpscan.Available() {
		log.Print("wpscan installed: WordPress-fingerprinted hosts will be scanned")
		if wpscan.TokenConfigured() {
			log.Print("wpscan API token configured (BBTOOL_WPSCAN_API_TOKEN): plugin/theme findings will include real CVE data")
		} else {
			log.Print("no wpscan API token configured: plugins/themes will still be enumerated, but without CVE data -- set BBTOOL_WPSCAN_API_TOKEN (free tier: https://wpscan.com/register) to get real vulnerability matches")
		}
	} else {
		log.Print("wpscan not installed: WordPress-specific scanning will be skipped (see README)")
	}

	if webanalyze.Available() {
		// Run in the background, never on the startup critical path --
		// same reasoning as the nuclei OOB connectivity check below: a
		// network that silently drops packets to this fetch's target
		// can hang well past any context timeout (a stuck cgo DNS
		// resolution isn't reliably interrupted by context
		// cancellation), and a one-time technologies-database fetch
		// must never be able to block bbtool-server from ever binding
		// its port.
		go func() {
			fetchCtx, cancelFetch := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancelFetch()
			if err := webanalyze.EnsureAppsDatabase(fetchCtx); err != nil {
				log.Printf("webanalyze installed, but the technologies database couldn't be fetched (%v): application-level tech detection will return nothing until one exists -- run `webanalyze -update` manually", err)
			} else {
				log.Print("webanalyze installed: application-level tech (CMS/framework/JS libraries), not just the CDN/reverse-proxy layer, will be detected per host")
			}
		}()
	} else {
		log.Print("webanalyze not installed: tech detection stays limited to header/cookie substrings (Server/X-Powered-By/cookie names) -- install from https://github.com/rverton/webanalyze for real Wappalyzer-database-backed detection")
	}

	nuclei.ConfigureInteractsh(os.Getenv("BBTOOL_INTERACTSH_SERVER"), os.Getenv("BBTOOL_INTERACTSH_TOKEN"))
	if nuclei.Available() {
		updateCtx, cancelUpdate := context.WithTimeout(context.Background(), 2*time.Minute)
		if err := nuclei.UpdateTemplates(updateCtx); err != nil {
			log.Printf("nuclei: template update failed (%v) -- scans will use whatever templates are already cached locally, "+
				"which may be stale enough to run an outdated (possibly weaker) revision of a given CVE template; "+
				"run `nuclei -update-templates` manually to retry", err)
		} else {
			log.Print("nuclei: template corpus is up to date")
		}
		cancelUpdate()

		if os.Getenv("BBTOOL_INTERACTSH_SERVER") != "" {
			log.Printf("nuclei OOB (interactsh) configured to use self-hosted server %s (BBTOOL_INTERACTSH_SERVER)", os.Getenv("BBTOOL_INTERACTSH_SERVER"))
		} else {
			// Run in the background, never on the startup critical path:
			// this is a diagnostic-only reachability probe, and a
			// network that silently drops (rather than rejects) packets
			// to these domains can make the DNS lookup inside it hang
			// well past its own context timeout -- Go's context
			// cancellation isn't guaranteed to interrupt a stuck cgo-based
			// resolver call. Confirmed live: this exact check blocked
			// bbtool-server from ever reaching ListenAndServe on a
			// network where these domains are blackholed, making the
			// whole tool unusable instead of just disabling OOB
			// detection as intended.
			go func() {
				checkCtx, cancelCheck := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancelCheck()
				if ok, detail := nuclei.CheckInteractshConnectivity(checkCtx); ok {
					log.Printf("nuclei OOB (interactsh) connectivity OK via %s: blind SSRF/command-injection/SSTI templates can report findings", detail)
				} else {
					log.Printf("nuclei OOB (interactsh) connectivity FAILED for every default server (%s) -- "+
						"every OOB-tagged template (blind SSRF, blind command injection, blind SSTI, ...) will silently find "+
						"nothing this scan, with no error surfaced anywhere else. This is a network-level block (a firewall/"+
						"proxy resetting connections to these domains), not a bbtool bug -- if you need OOB detection, either "+
						"fix that network path or self-host an interactsh server and set BBTOOL_INTERACTSH_SERVER "+
						"(+ BBTOOL_INTERACTSH_TOKEN if it requires auth).", detail)
				}
			}()
		}
	}

	// Browser profiles / nuclei temp dirs a previous crash or kill left
	// in the system temp dir (normal runs delete their own on close).
	// Ones a still-running browser holds are never touched.
	if n := browserlaunch.SweepStale(); n > 0 {
		log.Printf("temp cleanup: removed %d leftover browser-profile / nuclei temp dir(s)", n)
	}
	// ...and keep doing it while running, so a killed run's leftovers
	// don't wait for the next restart.
	go browserlaunch.SweepPeriodically(10*time.Minute, nil, func(n int) {
		log.Printf("temp cleanup: removed %d leftover browser-profile / nuclei temp dir(s)", n)
	})

	if v := strings.TrimSpace(os.Getenv("BBTOOL_MAX_BROWSER_TABS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			browserlaunch.ConfigureMaxTabs(n)
			log.Printf("browser tab ceiling set to %d (BBTOOL_MAX_BROWSER_TABS): at most that many go-rod tabs open at once, process-wide", n)
		} else {
			log.Printf("BBTOOL_MAX_BROWSER_TABS=%q ignored (must be a positive integer); using default", v)
		}
	}

	authcrawl.Configure(os.Getenv("BBTOOL_VISIBLE_BROWSER") == "1" || os.Getenv("BBTOOL_VISIBLE_BROWSER") == "true")
	if authcrawl.Visible() {
		log.Print("visible browser mode enabled (BBTOOL_VISIBLE_BROWSER): the authenticated-crawl browser window will be shown, not run headless")
	} else {
		log.Print("visible browser mode disabled: authenticated-crawl runs headless (set BBTOOL_VISIBLE_BROWSER=1 to watch, or use the per-scan \"Watch it happen\" option in the New Scan form instead)")
	}

	if err := httpproxy.Configure(os.Getenv("BBTOOL_PROXY")); err != nil {
		log.Fatalf("BBTOOL_PROXY: %v", err)
	}
	if httpproxy.Configured(context.Background()) {
		log.Printf("outbound requests will be routed through proxy %s (BBTOOL_PROXY) -- covers every active-testing HTTP client and nuclei's own requests (the authenticated-crawl browser deliberately skips it -- a full page load pays a real proxy's per-request overhead dozens of times over, which measured out to turning authcrawl into the slowest phase in the tool). A scan can also set its own proxy that overrides this one.", httpproxy.URL(context.Background()))
		if ok, err := httpproxy.CheckReachable(); !ok {
			log.Printf("WARNING: %s is not accepting connections (%v) -- every outbound request bbtool makes will silently fail until this proxy is actually running. Start it (e.g. Burp Suite listening on that address) or unset BBTOOL_PROXY and restart.", httpproxy.URL(context.Background()), err)
		}
	} else {
		log.Print("no default HTTP proxy configured (set BBTOOL_PROXY, e.g. http://127.0.0.1:8081, to route bbtool's requests through Burp/ZAP/mitmproxy by default) -- a scan can still set its own proxy via the New Scan form")
	}

	st, err := store.Open(dbDSN)
	if err != nil {
		log.Fatalf("opening database: %v", err)
	}
	defer st.Close()

	if n, err := st.RecoverInterruptedScans(context.Background()); err != nil {
		log.Printf("recovering interrupted scans: %v", err)
	} else if n > 0 {
		log.Printf("marked %d scan(s) left running from a previous server instance as failed", n)
	}

	hub := sse.NewHub()

	// A MySQL/MariaDB outage (the server stopped, a network drop) must
	// never silently lose an in-progress scan's findings or crash it --
	// store.retryingDB already pauses and transparently retries every
	// query until the connection comes back; this just makes that
	// outage VISIBLE, the instant it starts and the instant it's
	// resolved, on whichever scan's live view happens to be open.
	st.SetConnectivityHooks(
		func(err error) {
			log.Printf("WARNING: MySQL/MariaDB connection lost (%v) -- every running scan is paused and will resume automatically the moment it's reachable again", err)
			hub.PublishAll(sse.Event{Type: "dbUnavailable", Data: map[string]any{
				"message": "Database connection lost -- scans are paused and will resume automatically once MySQL/MariaDB is reachable again.",
			}})
		},
		func() {
			log.Print("MySQL/MariaDB connection restored -- resuming")
			hub.PublishAll(sse.Event{Type: "dbRestored", Data: map[string]any{}})
		},
	)

	orch := scan.New(st, hub)
	orch.StartEvidenceCapture()
	if n, err := orch.ReclassifyErroredScans(context.Background()); err != nil {
		log.Printf("re-checking completed scans for failed parts: %v", err)
	} else if n > 0 {
		log.Printf("marked %d earlier \"completed\" scan(s) whose tools failed as \"error\" (full report in each scan)", n)
	}
	srv := api.NewServer(st, hub, orch)
	srv.ResumePendingDeletes(context.Background())

	webFS, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		log.Fatalf("mounting embedded frontend: %v", err)
	}

	handler := srv.Routes(webFS)
	httpSrv := &http.Server{Addr: addr, Handler: handler}

	// Graceful shutdown: without this, a plain kill (even a "soft" one,
	// not just taskkill /F) never gives a running scan's authcrawl phase
	// a chance to call browser.Close() -- Chrome gets orphaned every
	// single time the server restarts. Found live: this project's own
	// restart cycles today left 45+ zombie chrome.exe processes running
	// (multiple full browser trees from past server instances, none
	// ever cleaned up), which was itself measurably slowing down the
	// one legitimate scan's browser by starving it of CPU. Ctrl+C
	// (os.Interrupt) and a normal `taskkill` (SIGTERM, no /F) now both
	// cancel every running scan and wait (up to 30s) for real cleanup
	// before the process exits; only a forceful kill (taskkill /F,
	// SIGKILL) still bypasses this entirely -- that's an OS-level hard
	// kill no process can intercept.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		log.Printf("received %s: cancelling running scans and waiting for cleanup (up to 30s)...", sig)
		if ok := orch.Shutdown(30 * time.Second); !ok {
			log.Print("shutdown timed out waiting for scans to clean up -- exiting anyway")
		}
		srv.CloseBrowsers()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	// debugPprofAddr serves Go's own runtime profiler (goroutine stacks,
	// heap, CPU profile) on loopback ONLY -- never the same addr the
	// public API/frontend listens on, which this session's own target
	// (challenge-1026.challenges.intigriti.io) is reachable over the
	// internet, and pprof's own handlers have no auth of their own.
	// Found live (2026-10-19): a real authcrawl-phase stall with zero
	// outbound network activity to the target and near-flat CPU on both
	// the browser tab and this process itself -- every external signal
	// (netstat, CPU deltas) available without this could only narrow
	// down WHERE the stall plausibly was, never confirm the exact
	// blocked goroutine/line, the same class of uncertainty this
	// project's own 2026-09-11 "10hr authcrawl hang" investigation
	// already hit once before. `go tool pprof http://127.0.0.1:6060/
	// debug/pprof/goroutine?debug=2` against a live, stuck process gives
	// a real stack trace instead of an external guess next time.
	go func() {
		if err := http.ListenAndServe("127.0.0.1:6060", nil); err != nil {
			log.Printf("pprof debug listener on 127.0.0.1:6060 failed to start: %v", err)
		}
	}()

	log.Printf("bbtool listening on %s (db: %s)", addr, redactDSN(dbDSN))
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
