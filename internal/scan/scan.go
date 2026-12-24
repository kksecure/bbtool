// Package scan orchestrates a full scan job: recon, live-host probing,
// web enumeration, and nuclei vulnerability scanning, publishing
// fine-grained live progress via SSE and persisting results as they're
// produced (never in a silent batch at the end of a phase).
package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"bbtool/internal/attackchain"
	"bbtool/internal/correlate"
	"bbtool/internal/htmlform"
	"bbtool/internal/httpcheck"
	"bbtool/internal/httpproxy"
	"bbtool/internal/livetap"
	"bbtool/internal/mcpclient"
	"bbtool/internal/modules/actuator"
	"bbtool/internal/modules/apibola"
	"bbtool/internal/modules/apischema"
	"bbtool/internal/modules/authcrawl"
	"bbtool/internal/modules/authharden"
	"bbtool/internal/modules/autoregister"
	"bbtool/internal/modules/bizlogic"
	"bbtool/internal/modules/blindsqli"
	"bbtool/internal/modules/bolacheck"
	"bbtool/internal/modules/cachedeception"
	"bbtool/internal/modules/cachepoison"
	"bbtool/internal/modules/clientproto"
	"bbtool/internal/modules/cloudstorage"
	"bbtool/internal/modules/cmdinjection"
	"bbtool/internal/modules/couponabuse"
	"bbtool/internal/modules/cspinject"
	"bbtool/internal/modules/csvinjection"
	"bbtool/internal/modules/cvematch"
	"bbtool/internal/modules/dataexposure"
	"bbtool/internal/modules/demobrowser"
	"bbtool/internal/modules/depconfusion"
	"bbtool/internal/modules/deserialization"
	"bbtool/internal/modules/domtaint"
	"bbtool/internal/modules/domxss"
	"bbtool/internal/modules/dorking"
	"bbtool/internal/modules/emailinject"
	"bbtool/internal/modules/emailsec"
	"bbtool/internal/modules/errordisclosure"
	"bbtool/internal/modules/forbiddenbypass"
	"bbtool/internal/modules/fuzz"
	"bbtool/internal/modules/gitsecrets"
	"bbtool/internal/modules/graphqlscan"
	"bbtool/internal/modules/grpcscan"
	"bbtool/internal/modules/h2smuggling"
	"bbtool/internal/modules/headerxss"
	"bbtool/internal/modules/hostheader"
	"bbtool/internal/modules/hpp"
	"bbtool/internal/modules/imagessrf"
	"bbtool/internal/modules/jsendpoints"
	"bbtool/internal/modules/jslibs"
	"bbtool/internal/modules/jwtscan"
	"bbtool/internal/modules/ldapinjection"
	"bbtool/internal/modules/lfirce"
	"bbtool/internal/modules/log4shell"
	"bbtool/internal/modules/massassign"
	"bbtool/internal/modules/middlewarebypass"
	"bbtool/internal/modules/nextcachepoison"
	"bbtool/internal/modules/nextjsog"
	"bbtool/internal/modules/nextmetaimage"
	"bbtool/internal/modules/node2shell"
	"bbtool/internal/modules/nosqli"
	"bbtool/internal/modules/nuclei"
	"bbtool/internal/modules/oauthscan"
	"bbtool/internal/modules/openredirect"
	"bbtool/internal/modules/otpbrute"
	"bbtool/internal/modules/outofscope"
	"bbtool/internal/modules/pagesroutercachepoison"
	"bbtool/internal/modules/paramdiscover"
	"bbtool/internal/modules/php2shell"
	"bbtool/internal/modules/portscan"
	"bbtool/internal/modules/probe"
	"bbtool/internal/modules/promptinjection"
	"bbtool/internal/modules/protopollution"
	"bbtool/internal/modules/racecheck"
	"bbtool/internal/modules/ratelimitcheck"
	"bbtool/internal/modules/reflectedxss"
	"bbtool/internal/modules/rscdos"
	"bbtool/internal/modules/secquestion"
	"bbtool/internal/modules/secretscan"
	"bbtool/internal/modules/smuggling"
	"bbtool/internal/modules/sourcemap"
	"bbtool/internal/modules/sqliauthbypass"
	"bbtool/internal/modules/sqlmap"
	"bbtool/internal/modules/ssrf"
	"bbtool/internal/modules/ssti"
	"bbtool/internal/modules/storedxss"
	"bbtool/internal/modules/subdomain"
	"bbtool/internal/modules/takeover"
	"bbtool/internal/modules/tickettrick"
	"bbtool/internal/modules/tildeenum"
	"bbtool/internal/modules/tlscheck"
	"bbtool/internal/modules/tokenpredict"
	"bbtool/internal/modules/uploadtest"
	"bbtool/internal/modules/wayback"
	"bbtool/internal/modules/webanalyze"
	"bbtool/internal/modules/webenum"
	"bbtool/internal/modules/wp2shell"
	"bbtool/internal/modules/wppagetemplate"
	"bbtool/internal/modules/wpplugincve"
	"bbtool/internal/modules/wpscan"
	"bbtool/internal/modules/wpxmlrpc"
	"bbtool/internal/modules/wsscan"
	"bbtool/internal/modules/xpathinjection"
	"bbtool/internal/modules/xssverify"
	"bbtool/internal/modules/xxe"
	"bbtool/internal/modules/zonetransfer"
	"bbtool/internal/oob"
	oobnative "bbtool/internal/oob/native"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
	"bbtool/internal/scope"
	"bbtool/internal/sse"
	"bbtool/internal/store"

	"github.com/go-rod/rod"
)

// ErrScanNotFound and ErrScanNotResumable are returned by
// Orchestrator.Resume; callers (the API layer) can errors.Is against
// them to pick an appropriate HTTP status.
var (
	ErrScanNotFound     = errors.New("scan not found")
	ErrScanNotResumable = errors.New("scan not resumable")
)

const (
	PhaseRecon     = "recon"
	PhaseProbe     = "probe"
	PhasePortScan  = "portscan"
	PhaseWebEnum   = "webenum"
	PhaseDorking   = "dorking"
	PhaseWPScan    = "wpscan"
	PhaseAuthCrawl = "authcrawl"
	PhaseVuln      = "vuln"
	PhaseReport    = "report"
	PhaseDone      = "done"
)

// Phases lists every phase in run order, for the frontend's phase track.
var Phases = []string{PhaseRecon, PhaseProbe, PhasePortScan, PhaseWebEnum, PhaseDorking, PhaseWPScan, PhaseAuthCrawl, PhaseVuln, PhaseReport, PhaseDone}

const (
	// probeConcurrency was 10 -- raised to 25 as part of the 2026-09-28
	// speed-optimization pass. probe.Probe is a single lightweight
	// fingerprint GET per host (no login, no state-changing request,
	// nothing resembling the credential-stuffing/rate-limit-shaped
	// traffic authCrawlConcurrency/wpscanConcurrency/dorkingConcurrency
	// are deliberately kept low for below), so this is a low-risk,
	// high-value throughput win, unlike those.
	probeConcurrency   = 25
	webenumConcurrency = 5

	// formChecksConcurrency governs the CSRF/NoSQLi-bypass form-checks
	// phase (~18 read-only HTTP checks per page, no login involved at
	// all). This used to reuse authCrawlConcurrency (2) purely by copy-
	// paste -- that constant is deliberately low for a login-rate-
	// limiting reason (see its own comment) that doesn't apply here.
	// Sized like probe/webenum, the other plain-HTTP phases, not like
	// authcrawl's browser-driven one.
	formChecksConcurrency = 8

	// paramDiscoverConcurrency governs how many hosts run hidden-
	// parameter discovery at once -- deliberately lower than
	// formChecksConcurrency: paramdiscover.Discover already parallelizes
	// ~6,450 candidate requests internally (its own paramDiscoverConcurrency,
	// 10 workers) against the ONE representative page each host gets
	// tested with here, so the real aggregate peak is this number times
	// that one, not just this number.
	paramDiscoverConcurrency = 5

	nucleiHeartbeatInterval = 5 * time.Second

	// portScanConcurrency is deliberately low: each nmap run is a full
	// 65535-port scan with version detection and vuln scripts, which is
	// heavy on both CPU/bandwidth and the target. Running many of these
	// in parallel is impolite and can look like a denial-of-service.
	portScanConcurrency = 2

	// maxPortScanTargets bounds how many unique IPs get a full nmap scan.
	// A full -p- scan can take many minutes per host, so scanning every
	// resolved IP from a large recon result is impractical; hosts sharing
	// an IP are grouped and scanned once.
	maxPortScanTargets = 20

	// dorkingConcurrency is 1 (sequential across hosts, not just within
	// one host): every host's queries draw from the same Google Custom
	// Search API quota/rate limit, so running hosts in parallel wouldn't
	// finish any faster and would just risk tripping the rate limit sooner.
	dorkingConcurrency = 1

	// maxDorkHosts bounds how many in-scope hosts get dorked. Google's
	// Custom Search API free tier is 100 queries/day total, and each host
	// issues dorking.QueryCount() queries, so dorking every subdomain from
	// a large recon result would blow through that budget in one scan.
	maxDorkHosts = 20

	// wpscanConcurrency is 1: wpscan's own "aggressive" plugin detection
	// already fires a large burst of requests per host, so running
	// multiple hosts at once would multiply that load rather than just
	// taking longer -- same reasoning as portScanConcurrency.
	wpscanConcurrency = 1

	// maxWPScanHosts bounds how many WordPress-fingerprinted hosts get a
	// full wpscan run, since each one can take many minutes with
	// aggressive plugin detection enabled.
	maxWPScanHosts = 10

	wpscanHeartbeatInterval = 5 * time.Second

	// authCrawlConcurrency is deliberately low: each host gets a real
	// login attempt (submitting real credentials) followed by a crawl,
	// and running many at once looks a lot more like a credential-
	// stuffing pass than considerate recon. This is what actually bounds
	// resource usage (concurrent browser tabs) -- there's no separate
	// cap on how many hosts get crawled; every live host does.
	authCrawlConcurrency = 2

	// There used to be a per-host wall-clock crawl time budget here
	// (publicCrawlBudget/authCrawlBudget, 20/45 minutes). Removed on
	// explicit user instruction: no page -- reached via a plain link,
	// AJAX-revealed content, or a dismissed popup -- should ever be
	// silently left uncrawled/untested because an arbitrary clock ran
	// out. Every live host's crawl now runs until it naturally
	// exhausts its own queue, or the scan is cancelled manually.
	//
	// maxAuthCrawlPages/maxPublicCrawlPages are the one remaining
	// backstop -- not a real limit, just large enough to keep a truly
	// pathological/infinite site (calendar "next day" links, faceted
	// search generating endless URL combinations) from building an
	// unbounded in-memory page list; see also queueGrowthCap in
	// authcrawl/crawl.go, the same kind of pure memory-safety valve.
	maxAuthCrawlPages   = 100000
	maxPublicCrawlPages = 100000

	// maxDiscoveredDirectories is the same kind of pure memory/request-
	// volume safety valve on the recursive directory crawl+fuzz below
	// (candidateFuzzDirectories, the per-host worklist loop in the
	// authcrawl phase) -- NOT a coverage limit. Previously that loop
	// only ran once, non-recursively, capped at 40 directories; the
	// user explicitly rejected that: "recursion per jitne bhi path mile
	// un sab per sab kuch fuzz hona chahiye" (whatever paths are found
	// through recursion, everything must be fuzzed on all of them, no
	// caps). Every newly discovered directory -- however deep -- now
	// gets the full crawl-into + sensitive-path + fuzz battery too;
	// this only stops a truly pathological/infinite site from building
	// an unbounded worklist, same reasoning as maxAuthCrawlPages above.
	maxDiscoveredDirectories = 20000

	// hostHangCircuitBreaker is NOT the wall-clock budget removed above --
	// that was a coverage cutoff ("stop crawling this host after N
	// minutes even if there's more to see") and stays gone on purpose.
	// This is a hang-prevention valve for a host that never finishes at
	// all: authCrawlConcurrency is a fixed-size worker pool (2 slots), so
	// a single host whose browser tab wedges forever (observed cause: a
	// native JS dialog -- alert/confirm/prompt -- opened by one of the
	// crawler's own automated toggle clicks, which can block further CDP
	// calls to that tab past their own per-call timeouts) permanently
	// occupies one of only 2 slots and starves every other host queued
	// behind it -- exactly what happened to the goallsecure.com scan
	// stuck in authcrawl for ~10 hours with zero hosts completed. Kept
	// deliberately generous (hours, not minutes) so it only ever fires
	// for a genuine hang, never as a thoroughness cutoff.
	hostHangCircuitBreaker = 3 * time.Hour

	// nucleiPhaseCircuitBreaker is the same kind of hang-prevention valve
	// as hostHangCircuitBreaker, sized for the vuln phase's own shape:
	// nuclei runs as a single process against every live host/extra
	// target at once (two full template passes), so there's no per-host
	// pool to starve -- but if the nuclei binary itself wedges, the
	// entire phase (every target) hangs with nothing but the manual
	// cancel button to recover. Sized well above how long two real
	// passes over a large target list can legitimately take.
	nucleiPhaseCircuitBreaker = 4 * time.Hour

	// maxUploadTestHosts bounds how many hosts get checked for upload
	// forms when file-upload testing is enabled -- every attempt writes
	// a real file to the target, so this is deliberately conservative.
	maxUploadTestHosts = 20

	// maxUploadTestPagesPerHost bounds how many known pages (homepage +
	// authenticated crawl results) are checked for an upload form before
	// giving up on that host.
	maxUploadTestPagesPerHost = 10

	// maxJSReferenceDepth bounds scanOneScript's own recursion into
	// OTHER JS files a script references (jsendpoints.ExtractScripts)
	// and sourcemap-recovered original sources -- a pure safety valve
	// against a pathological/circular chunk-reference chain (script A
	// references B references A), not a coverage limit: real code-split
	// apps are rarely more than 1-2 chunk-reference hops deep from their
	// own entry bundle.
	maxJSReferenceDepth = 3

	// bizLogicOncePerHostSentinel/raceCheckOncePerHostSentinel are
	// reserved "page" keys used with page_progress's own
	// MarkPageProgress/CompletedPagesForPhase to persist the formchecks
	// loop's own once-per-host (not once-per-page) test gates --
	// bizLogicTested/raceTested -- across a resume. Never a real URL
	// (colons make them unparseable as one, and no real crawled page
	// could ever equal one by coincidence), so they can't collide with
	// an actual page in the same table.
	bizLogicOncePerHostSentinel  = "urn:bbtool:bizlogic-once-per-host"
	raceCheckOncePerHostSentinel = "urn:bbtool:racecheck-once-per-host"
	// raceCheckAPIOncePerHostSentinel is raceCheckOncePerHostSentinel's
	// own independent counterpart for racecheck.TestAPIEndpoint (a
	// documented REST endpoint reached via fetch()/XHR, never an
	// htmlform.Form) -- kept as a SEPARATE sentinel rather than reusing
	// raceCheckOncePerHostSentinel, since a host's <form>-based
	// candidate and its JSON-API candidate are genuinely different
	// attack surfaces that can each independently have (or lack) a race
	// condition; testing one must never suppress testing the other.
	raceCheckAPIOncePerHostSentinel = "urn:bbtool:racecheck-api-once-per-host"

	// authHardenTrackingPhase is a reserved pseudo-phase name (never one
	// of the real Phases values) used purely as a MarkHostPhaseDone/
	// CompletedHostsForPhase namespace to record "runAuthHardenTests
	// already ran for this host", independent of PhaseAuthCrawl's own
	// real per-host completion tracking. Deliberately NOT page_progress
	// under PhaseAuthCrawl itself: that gets wiped by ClearPageProgress
	// the instant a host's authcrawl phase is marked done (see that call
	// site's own comment), which is exactly the moment this needs to
	// start being durable -- a LATER resume re-enters through the
	// separate "reconstruct authenticated sessions for already-done
	// hosts" relogin-only path (not the main crawl loop at all), which
	// had no record of this host ever having been through
	// runAuthHardenTests once PhaseAuthCrawl's own progress was cleared.
	// Found live (2026-10-26, 37.27.30.183): every single resume of this
	// scan re-ran authharden's brute-force/lockout test (5 wrong
	// attempts + the real password) against the same real account from
	// scratch, with no gate at all -- this host's own authcrawl phase
	// had already fully completed, so each resume took the relogin-only
	// path, which called runAuthHardenTests unconditionally every time.
	authHardenTrackingPhase = "authharden"

	// postLoginAnalysisTrackingPhase is authHardenTrackingPhase's own
	// sibling for the main crawl closure's JWT-token analysis
	// (jwtscan.AnalyzeClaims/TestNoneAlgorithm/CrackWeakSecret/
	// TestWeakSecretEscalation) and deserialization-signature cookie
	// scan -- both unconditional (not gated behind
	// EnableAuthHardeningTest, unlike authHardenTrackingPhase), so this
	// is a SEPARATE marker rather than folded into that one: toggling
	// auth-hardening on/off via "edit settings & resume" must not force
	// this unrelated, always-on analysis to redo too, and vice versa.
	// Same real risk class as authHardenTrackingPhase's own doc comment
	// describes: a host whose authcrawl attempt is interrupted AFTER a
	// fresh login but BEFORE MarkHostPhaseDone(PhaseAuthCrawl) re-enters
	// this exact closure from scratch on the next resume (CrawlResumeState
	// correctly skips pages already crawled, but this block isn't
	// page-scoped at all -- it fires once per login, unconditionally)
	// and would otherwise re-run TestNoneAlgorithm/TestWeakSecretEscalation
	// (real forged-token requests against the live target) again.
	postLoginAnalysisTrackingPhase = "postloginanalysis"

	// uploadTestTrackingPhase/autoRegisterTrackingPhase are the same
	// MarkHostPhaseDone/CompletedHostsForPhase pattern as
	// authHardenTrackingPhase, for the two highest-real-world-severity
	// gaps found in the same audit that found it (2026-10-26): the
	// file-upload-exploitation and auto-registration sections (both
	// still nested in the authcrawl-phase outer block, never reached by
	// the fresh-host crawlTargets filter above, which only covers the
	// CRAWL itself) had NO per-host completion tracking at all -- only
	// their own opt-in EnableFileUploadTest/EnableAutoRegisterTest flag
	// check, with zero resume-awareness underneath it. A scan interrupted
	// (and resumed) repeatedly while sc.Phase is still "authcrawl" --
	// which uploadtest/autoregister run inside of, AFTER the main crawl,
	// not inside PhaseVuln proper -- re-ran EVERY live host's single
	// upload-form/registration-form attempt from scratch on every single
	// resume, each one its own genuine extra file write / extra real
	// account created on the target, exactly the account-lockout-style
	// risk class authHardenTrackingPhase's own fix addresses, just for a
	// different pair of checks.
	uploadTestTrackingPhase   = "uploadtest"
	autoRegisterTrackingPhase = "autoregister"

	// bolaCheckTrackingPhase covers the ENTIRE BOLA/IDOR cross-account
	// testing section (bolacheck.TestCrossAccess, apibola.TestCrossRole/
	// TestFunctionLevelAccess, and -- highest severity of all of them --
	// TestFunctionLevelWriteAccess/TestBodyFieldCrossRole/
	// graphqlscan.TestMutationVerticalBOLA when EnableVerticalBOLAWriteTest
	// is on, each a call whose own comment already says "genuinely
	// performs the action, not a safe replay"), which was a plain
	// sequential `for host, creds := range bolaHosts` loop with NO
	// resume-completion tracking at all. Same real-duplicate-side-effect
	// risk class as uploadTestTrackingPhase/autoRegisterTrackingPhase --
	// a scan resumed repeatedly while still in the authcrawl section
	// re-ran every real cross-account write attempt again each time.
	bolaCheckTrackingPhase = "bolacheck"

	// paramDiscoverTrackingPhase covers hidden/unlinked-parameter
	// discovery (paramdiscover.Discover), which had no host-level resume
	// tracking either -- its own doc comment already flags its ~6,450-
	// entry wordlist per host as "real request volume, the same category
	// of concern that made EnableDirectoryFuzzing opt-in after a live
	// IP-ban", making repeating it on every resume a real risk of
	// triggering exactly that kind of ban, not just wasted time.
	paramDiscoverTrackingPhase = "paramdiscover"

	// nucleiTrackingPhase records that the vuln phase's own nuclei scan
	// (two passes -- default templates then DAST/fuzzing -- against EVERY
	// live host + crawl-discovered target) already finished once. nuclei
	// runs at the START of the vuln phase, before the per-page formchecks
	// battery, and has NO per-target progress of its own -- so without this
	// marker, every resume of a scan that was stopped anywhere in the vuln
	// phase (even deep into formchecks, long after nuclei finished) re-ran
	// the ENTIRE nuclei scan against all targets from scratch, which on a
	// large target set (5000+ URLs x two passes) dominates the whole
	// resume and makes it look like the scan "restarts" instead of
	// continuing. Found live (salesflare.com, 2026-11-05). Keyed on a
	// single scan-wide sentinel host, not per-host, since nuclei is one
	// bulk invocation over all targets at once.
	nucleiTrackingPhase = "nuclei"
	nucleiDoneSentinel  = "urn:bbtool:nuclei-done"

	// sessionCookieSampleCount is how many real logins
	// runAuthHardenTests' own session-cookie-predictability check
	// performs in a row -- small and bounded for the same real-side-
	// effect reason wrongPasswordAttempts (authcrawl/bruteforce.go) is:
	// each one is a genuine login against the real account, and
	// minSamplesForPatternSignal (tokenpredict) only needs 3 to test
	// its sequential/timestamp/entropy signals, so a small margin above
	// that is enough without multiplying the real side effect further.
	sessionCookieSampleCount = 5

	// maxAutoRegisterHosts bounds how many hosts get checked for a
	// registration form when auto-register testing is enabled -- every
	// successful attempt creates a real account on the target, same
	// conservative-cap reasoning as maxUploadTestHosts.
	maxAutoRegisterHosts = 20

	// maxAutoRegisterPagesPerHost mirrors maxUploadTestPagesPerHost for
	// the same reason.
	maxAutoRegisterPagesPerHost = 10

	// maxJSUploadTestsPerHost/maxDomXSSTestsPerHost/
	// maxProtoPollutionTestsPerHost used to bound how many distinct
	// crawled pages got the browser-driven upload test / postMessage
	// DOM-XSS probe / prototype-pollution probe per host, inside the
	// live crawl's own per-page browser hook. Removed on the same
	// explicit user instruction as everywhere else in this file: every
	// page the crawl reaches gets every one of these too, not just the
	// first 5/25/10.

	// The per-page vulnerability-check loop below used to stop early
	// once a 30-minute wall-clock budget (formCheckTimeBudgetPerHost)
	// was reached. Removed on the same explicit user instruction as
	// the crawl-phase budgets above: every discovered page/candidate
	// form gets every check below run against it, full stop, with no
	// clock able to cut that short -- see the historical lfirce/ssrf/
	// blindsqli/storedxss/smuggling/ssti comments this already replaced
	// once before (each was itself a fix for a genuinely vulnerable
	// page sitting past some arbitrary small page-count cutoff and
	// silently never being tested at all), just carried one step
	// further now: the replacement bound (a time budget) turned out to
	// have the exact same failure shape as the page-count ceilings it
	// replaced, just measured differently.

	// storedXSSRecheckPageCap used to bound how many OTHER already-known
	// pages got re-checked for a submitted stored-XSS marker's
	// persistence (a real quadratic-cost concern: every submission
	// re-checking every other page). Removed on the same explicit user
	// instruction as everywhere else here -- a stored payload can
	// render on any other page on the site, so all of them are checked
	// now, accepting the O(forms x pages) cost as the price of not
	// silently missing a stored XSS that only shows up past page 25.

	// maxBOLAPagesPerPair bounds how many "only found under this other
	// role" pages get cross-tested per role pair in the BOLA/IDOR check,
	// so a host with a huge per-role page-count difference doesn't turn
	// into an unbounded number of extra requests.
	maxBOLAPagesPerPair = 30

	// ssti/reflectedxss/hpp/storedxss/hostheader/cachedeception/
	// smuggling/blindsqli/lfirce/ssrf per-page checks below all used to
	// have their own separate max*TestsPerHost page-count ceiling here
	// (several independently fixed live over time after a genuinely
	// vulnerable page sat past whatever arbitrary count a given check's
	// ceiling allowed and was silently never tested) -- all now run
	// against every discovered page, with no ceiling and no time budget
	// left to fall back on either.

	// maxCVELookupsPerScan bounds total distinct product@version NVD
	// queries across the whole scan, not just per host -- protects
	// against NVD's unauthenticated rate limit (5 req/30s) turning a
	// many-host scan into a very slow one.
	maxCVELookupsPerScan = 20
)

// Orchestrator runs and tracks in-flight scans.
type Orchestrator struct {
	st  *store.Store
	hub *sse.Hub

	mu      sync.Mutex
	cancels map[string]context.CancelFunc
	wg      sync.WaitGroup // tracks every in-flight scan goroutine AND the detached triggerAutoSqlmap/triggerAutoWPPluginExploit/verifyCredentialFindingAsync background goroutines (all Add(1)'d from within a still-running tracked goroutine, so the count never touches zero prematurely), so Shutdown can wait for real cleanup (e.g. authcrawl's browser.Close(), or a live sqlmap subprocess) instead of the process just dying mid-scan

	// sessionWatches tracks, per running scan+host, the authenticated
	// session a supplied cookie or successful login established --
	// see sessioncookie.go. Keyed by scanID+"|"+host.
	sessionWatchesMu sync.Mutex
	sessionWatches   map[string]*sessionWatch

	// skippedPages is the live, in-memory mirror of the page_skip table
	// (see pageskip.go) -- consulted between every individual check in
	// the formchecks per-page battery AND every domxss/upload sub-test
	// in the authcrawl per-page callback, so a Skip clicked mid-battery
	// or mid-crawl takes effect within moments, not on the next DB poll.
	// Keyed by scanID+"|"+host, value is the set of page URLs directly
	// skipped for that host -- a directory URL in that set (see
	// isDirectoryURL) also covers every page discovered under it, per
	// isPageSkipped's own prefix check. Skipping is one-way/permanent
	// for the rest of a scan; there is no "Start Again". The DB row is
	// still the durable source of truth (survives a server restart, is
	// what a resumed scan re-hydrates this map from) -- this cache
	// exists purely so the hot per-check loop never pays a DB round
	// trip just to ask "was Skip clicked?".
	skippedPagesMu sync.Mutex
	skippedPages   map[string]map[string]bool

	// oobNative is a process-wide native OOB (out-of-band) interaction
	// listener -- bbtool's own authoritative DNS + HTTP canary server
	// (internal/oob/native) -- used to confirm genuinely blind findings
	// (blind SSRF, blind cmd injection, XXE, log4shell JNDI, email
	// header injection) with a REAL observed callback instead of a
	// timing guess, WITHOUT the operator needing Burp running. It is nil
	// unless BBTOOL_OOB_DOMAIN is set (the operator must delegate that
	// domain's NS/wildcard to this host); see initNativeOOB. Shared
	// across every scan and every module -- the DNS/HTTP ports can only
	// be bound once per process, so this is a singleton, not per-scan.
	// oobNativeNote is a one-line status (why native OOB is or isn't
	// active) logged into each scan's activity log at startup.
	oobNative     oob.Confirmer
	oobNativeNote string

	// evidenceQ feeds the evidence-image workers (see evidence.go).
	evidenceQ chan evidenceJob
}

func New(st *store.Store, hub *sse.Hub) *Orchestrator {
	o := &Orchestrator{
		st:             st,
		hub:            hub,
		cancels:        make(map[string]context.CancelFunc),
		sessionWatches: make(map[string]*sessionWatch),
		skippedPages:   make(map[string]map[string]bool),
	}
	o.initNativeOOB()
	return o
}

// initNativeOOB starts the process-wide native OOB listener when the
// operator has configured a delegated callback domain via environment,
// so blind/OOB confirmation works without Burp. It is best-effort: any
// failure (e.g. :53/:80 needs privilege and couldn't bind) leaves
// oobNative nil and records a note -- it NEVER prevents the server from
// starting or a scan from running, and with no BBTOOL_OOB_DOMAIN set it
// is a complete no-op (zero behavior change from before this existed).
func (o *Orchestrator) initNativeOOB() {
	domain := strings.TrimSpace(os.Getenv("BBTOOL_OOB_DOMAIN"))
	if domain == "" {
		return // native OOB not configured -- Burp-only, exactly as before
	}
	dnsAddr := strings.TrimSpace(os.Getenv("BBTOOL_OOB_DNS_ADDR"))
	if dnsAddr == "" {
		dnsAddr = ":53"
	}
	httpAddr := strings.TrimSpace(os.Getenv("BBTOOL_OOB_HTTP_ADDR"))
	if httpAddr == "" {
		httpAddr = ":80"
	}
	srv, err := oobnative.New(oobnative.Config{
		Domain:     domain,
		PublicIPv4: strings.TrimSpace(os.Getenv("BBTOOL_OOB_PUBLIC_IP")),
		DNSAddr:    dnsAddr,
		HTTPAddr:   httpAddr,
	})
	if err != nil {
		o.oobNativeNote = "native OOB listener configured (BBTOOL_OOB_DOMAIN=" + domain + ") but FAILED to start: " + err.Error() + " -- blind/OOB confirmation will use Burp Collaborator only"
		return
	}
	o.oobNative = srv
	o.oobNativeNote = "native OOB listener active on *." + domain + " (DNS " + srv.DNSAddr() + ", HTTP " + srv.HTTPAddr() + ") -- blind SSRF/cmd-injection/XXE/log4shell/email-injection can be confirmed via real callbacks without Burp"
}

// Start launches a scan in the background. The caller must have already
// created the scan row in the store with status=pending.
func (o *Orchestrator) Start(scanID string, sc scope.Scope) {
	o.start(scanID, sc, "")
}

// Resume continues a previously cancelled or failed scan from the
// phase it was in when it stopped, instead of starting over: every
// phase strictly before that one is skipped, reusing what it already
// discovered (persisted in the assets/scan_targets tables) rather than
// re-running it; the phase the scan was in, and every phase after it,
// run in full. Before resuming, any finding an interrupted attempt of
// that same phase already persisted is deleted (found via the
// phase's own last-started timestamp), so resuming doesn't duplicate
// findings for a phase that only partly finished before the scan
// stopped. Returns an error if scanID doesn't exist or isn't in a
// resumable state (only "cancelled" and "failed" are -- a "completed"
// scan has nothing left to resume, and "running"/"pending" already
// have an active orchestrator goroutine).
//
// newScope is optional (nil for a plain "just continue" resume). When
// given (the "edit settings & resume" flow), it's validated, persisted
// over the scan's stored scope, and diffed against the OLD scope via
// earliestAffectedPhase: if the edit touched a field that only takes
// effect in a phase already completed and about to be skipped (adding
// BOLA credentials when the scan stopped in "vuln", say), resumeFrom
// is pulled back to that earlier phase instead, so the new setting
// actually gets exercised rather than silently doing nothing. Findings
// from any phase between that earlier point and the originally-
// recorded one -- phases that had already fully completed before this
// edit -- are NOT cleaned up first (their own start time isn't kept
// once a later phase begins, only the latest one is), so re-running
// them this way can leave a few duplicate findings behind; this is a
// known, accepted trade-off rather than a bug -- see
// [[project-next-steps]].
func (o *Orchestrator) Resume(scanID string, newScope *scope.Scope) error {
	ctx := context.Background()
	sc, err := o.st.GetScan(ctx, scanID)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrScanNotFound, scanID)
	}
	if sc.Status != store.StatusCancelled && sc.Status != store.StatusFailed && sc.Status != store.StatusError {
		return fmt.Errorf("%w: scan is %s (only a cancelled, failed or errored scan can be resumed)", ErrScanNotResumable, sc.Status)
	}

	var scopeVal scope.Scope
	if err := json.Unmarshal([]byte(sc.ScopeJSON), &scopeVal); err != nil {
		return fmt.Errorf("reading scan's stored scope: %w", err)
	}

	resumeFrom := sc.Phase
	// An "error" scan ran to the end (phase "done"); resuming it redoes
	// only what failed, from the earliest failed phase -- every host and
	// page already finished is skipped via the usual checkpoints.
	var errPlan errorResumePlan
	if sc.Status == store.StatusError {
		notes, err := o.st.ListSystemNotes(ctx, scanID, store.StatusError)
		if err != nil {
			return fmt.Errorf("reading the scan's failed parts: %w", err)
		}
		errPlan = planErrorResume(notes)
		if errPlan.fromPhase != "" {
			resumeFrom = errPlan.fromPhase
		}
	}
	if resumeFrom == "" || resumeFrom == PhaseDone {
		resumeFrom = PhaseRecon // nothing usable was recorded -- just start over
	}

	if newScope != nil {
		normalized := newScope.Normalized()
		if err := normalized.Validate(); err != nil {
			return fmt.Errorf("%w: %v", ErrScanNotResumable, err)
		}
		// Diff against scopeVal.Normalized(), not scopeVal itself: the
		// stored scope was normalized when the scan was first created,
		// but a resumed scan resumed again without edits would compare
		// its own already-normalized value against itself, and (more
		// subtly) Normalized() itself turns a nil slice into a non-nil
		// empty one -- comparing a raw, never-normalized old value
		// against an always-normalized new one would make an untouched
		// field look changed (nil != []string{} under reflect.DeepEqual)
		// and wrongly force the resume point earlier than it needs to be.
		if forced := earliestAffectedPhase(scopeVal.Normalized(), normalized); forced != "" && phaseIndex(forced) < phaseIndex(resumeFrom) {
			resumeFrom = forced
		}
		// A host already marked done for any of these phases (see
		// MarkHostPhaseDone) was finished under the OLD settings -- if
		// this edit pulled resumeFrom back to a phase at or before it,
		// that host must be reprocessed under the NEW ones (credentials
		// just added, CVE lookups just enabled, say) rather than skipped
		// as if nothing changed. A plain resume with no edits never
		// reaches this branch at all -- newScope is nil, so every
		// existing checkpoint is trusted and reused exactly as intended.
		for _, phase := range []string{PhaseProbe, PhasePortScan, PhaseWebEnum, PhaseDorking, PhaseWPScan, PhaseAuthCrawl, PhaseVuln} {
			if phaseIndex(resumeFrom) <= phaseIndex(phase) {
				if err := o.st.ClearHostPhaseProgress(ctx, scanID, phase); err != nil {
					log.Printf("scan %s: resume: clearing %s host progress after an edit: %v", scanID, phase, err)
				}
				// The page-level detail (crawl_progress for authcrawl's own
				// BFS crawl, page_progress for every other phase's per-page
				// battery) has to be cleared right alongside the host-level
				// progress above, for the identical reason -- an edit that
				// forces this phase to be redone (new credentials, a newly
				// enabled check, ...) must actually redo it, not silently
				// skip every page a stale "already done under the OLD
				// settings" row still claims is finished. Found live
				// (2026-09-29): this loop only ever cleared
				// scan_host_progress, leaving crawl_progress/page_progress
				// rows from before the edit fully intact.
				//
				// PhaseAuthCrawl now has TWO independent page-level
				// trackers, not one: crawl_progress for the main per-host
				// BFS crawl, AND page_progress (keyed the same way
				// PhaseVuln's own formchecks battery uses it) for the
				// recursive discovered-directory crawl+fuzz worklist --
				// see that worklist's own doc comment for why it needed
				// this at all. Both must be cleared together here.
				if phase == PhaseAuthCrawl {
					if err := o.st.ClearAllCrawlProgress(ctx, scanID); err != nil {
						log.Printf("scan %s: resume: clearing crawl progress after an edit: %v", scanID, err)
					}
					// authHardenTrackingPhase is its own separate
					// MarkHostPhaseDone namespace (see its own doc
					// comment), so clearing PhaseAuthCrawl's own host
					// progress above does NOT also clear it -- without
					// this, a host reprocessed here under genuinely new
					// settings (fresh credentials, hardening just enabled)
					// would still be treated as "already authharden-tested"
					// from before the edit.
					if err := o.st.ClearHostPhaseProgress(ctx, scanID, authHardenTrackingPhase); err != nil {
						log.Printf("scan %s: resume: clearing authharden host progress after an edit: %v", scanID, err)
					}
					// See postLoginAnalysisTrackingPhase's own doc comment --
					// same reasoning as authHardenTrackingPhase just above.
					if err := o.st.ClearHostPhaseProgress(ctx, scanID, postLoginAnalysisTrackingPhase); err != nil {
						log.Printf("scan %s: resume: clearing post-login-analysis host progress after an edit: %v", scanID, err)
					}
					// Same reasoning again for uploadTestTrackingPhase/
					// autoRegisterTrackingPhase -- both their own separate
					// MarkHostPhaseDone namespaces too.
					if err := o.st.ClearHostPhaseProgress(ctx, scanID, uploadTestTrackingPhase); err != nil {
						log.Printf("scan %s: resume: clearing uploadtest host progress after an edit: %v", scanID, err)
					}
					if err := o.st.ClearHostPhaseProgress(ctx, scanID, autoRegisterTrackingPhase); err != nil {
						log.Printf("scan %s: resume: clearing autoregister host progress after an edit: %v", scanID, err)
					}
					// Same reasoning again for bolaCheckTrackingPhase/
					// paramDiscoverTrackingPhase.
					if err := o.st.ClearHostPhaseProgress(ctx, scanID, bolaCheckTrackingPhase); err != nil {
						log.Printf("scan %s: resume: clearing bolacheck host progress after an edit: %v", scanID, err)
					}
					if err := o.st.ClearHostPhaseProgress(ctx, scanID, paramDiscoverTrackingPhase); err != nil {
						log.Printf("scan %s: resume: clearing paramdiscover host progress after an edit: %v", scanID, err)
					}
				}
				// An edit that forces the vuln phase to re-run must also
				// clear the "nuclei already done" marker, so nuclei actually
				// re-runs under the new settings instead of being skipped as
				// done-under-the-old-ones (see nucleiTrackingPhase).
				if phase == PhaseVuln {
					if err := o.st.ClearHostPhaseProgress(ctx, scanID, nucleiTrackingPhase); err != nil {
						log.Printf("scan %s: resume: clearing nuclei-done marker after an edit: %v", scanID, err)
					}
				}
				if err := o.st.ClearAllPageProgress(ctx, scanID, phase); err != nil {
					log.Printf("scan %s: resume: clearing %s page progress after an edit: %v", scanID, phase, err)
				}
			}
		}
		scopeJSON, err := json.Marshal(normalized)
		if err != nil {
			return fmt.Errorf("encoding edited scope: %w", err)
		}
		if err := o.st.UpdateScanScope(ctx, scanID, string(scopeJSON)); err != nil {
			return fmt.Errorf("persisting edited scope: %w", err)
		}
		scopeVal = normalized
	}

	for _, hp := range errPlan.unmark {
		if err := o.st.UnmarkHostPhaseDone(ctx, scanID, hp.phase, hp.host); err != nil {
			return fmt.Errorf("re-queuing %s for %s: %w", hp.host, hp.phase, err)
		}
	}
	if err := o.st.DeleteSystemNotes(ctx, scanID, errPlan.titles); err != nil {
		return fmt.Errorf("clearing the scan's old failure notes: %w", err)
	}

	if cutoff, err := o.st.GetScanPhaseStartedAt(ctx, scanID); err != nil {
		log.Printf("scan %s: resume: reading phase start time: %v", scanID, err)
	} else if !cutoff.IsZero() {
		// A plain resume (no edit) never clears host-progress above, so
		// resumeFrom's own CompletedHostsForPhase still holds every host
		// that genuinely finished before the interruption -- those hosts
		// are about to be SKIPPED on this run (not regenerated), so their
		// findings must survive the cleanup below instead of being wiped
		// with nothing to replace them. Only the host(s) that were
		// actually mid-flight when this scan was cancelled (never marked
		// done) get their partial findings cleaned up, same as before
		// per-host tracking existed.
		var keepAssetIDs []int64
		if ids, err := completedAssetIDsForPhase(ctx, o.st, scanID, resumeFrom); err != nil {
			log.Printf("scan %s: resume: computing already-done hosts to preserve for %s: %v", scanID, resumeFrom, err)
		} else {
			keepAssetIDs = ids
		}
		// A host with page-level crawl_progress (see CrawlResumeState)
		// is about to have its already-visited pages SKIPPED on this
		// resume too, just like a scan_host_progress-completed host is
		// -- so their findings must survive the cleanup below the same
		// way, even though the host as a WHOLE was never marked fully
		// done (it's still mid-crawl, just further along than "nothing
		// done at all"). Relevant whenever this resume will EVENTUALLY
		// reach PhaseAuthCrawl again in this same attempt (resuming at
		// or before it), not only when resumeFrom == PhaseAuthCrawl
		// exactly. Found live (2026-09-29, a real gap this same session
		// introduced): authcrawl's own phase-entry gate (see its own
		// `if resumeIdx > phaseIndex(PhaseAuthCrawl)` check) already
		// per-HOST-filters via CompletedHostsForPhase regardless of which
		// EARLIER phase resumeFrom actually is -- a resume landing in,
		// say, PhaseWebEnum still runs authcrawl afterward and still
		// correctly skips a host CrawlResumeState says is already
		// partially done. The old `==` comparison silently deleted that
		// host's real, already-earned findings on any resume that didn't
		// happen to land EXACTLY on PhaseAuthCrawl, even though its
		// crawl_progress rows (and therefore its "don't re-test these
		// pages" behavior) survived untouched -- pages that would never
		// be re-tested again, with their findings gone forever.
		if phaseIndex(resumeFrom) <= phaseIndex(PhaseAuthCrawl) {
			if ids, err := partialCrawlAssetIDs(ctx, o.st, scanID); err != nil {
				log.Printf("scan %s: resume: computing partially-crawled hosts to preserve: %v", scanID, err)
			} else {
				keepAssetIDs = append(keepAssetIDs, ids...)
			}
			// A host can ALSO be partway through authcrawl's own
			// recursive discovered-directory crawl+fuzz worklist with no
			// crawl_progress rows at all (the main per-host BFS crawl
			// can finish instantly -- a single-page site, say -- while
			// the worklist itself, unbounded by design, is what was
			// actually mid-flight at interruption time) -- see that
			// worklist's own doc comment for why it tracks its progress
			// via page_progress instead.
			if ids, err := partialPageProgressAssetIDs(ctx, o.st, scanID, PhaseAuthCrawl); err != nil {
				log.Printf("scan %s: resume: computing partially-directory-crawled hosts to preserve: %v", scanID, err)
			} else {
				keepAssetIDs = append(keepAssetIDs, ids...)
			}
		}
		// Same reasoning as the PhaseAuthCrawl case above, applied to
		// PhaseVuln's own page_progress tracking (formchecks' per-page
		// battery -- see page_progress's own migration comment). Not
		// scoped to "resumeFrom == PhaseVuln" alone: a resume landing
		// anywhere at or before PhaseVuln in the phase order still lets
		// PhaseVuln's own per-host loop run again later in this same
		// resumed attempt (it's gated on its own CompletedHostsForPhase
		// check, unaffected by resumeFrom), so a host with partial
		// page_progress from an EARLIER interrupted attempt still needs
		// its findings preserved here regardless of which earlier phase
		// this particular resume happens to restart from.
		if phaseIndex(resumeFrom) <= phaseIndex(PhaseVuln) {
			if ids, err := partialPageProgressAssetIDs(ctx, o.st, scanID, PhaseVuln); err != nil {
				log.Printf("scan %s: resume: computing partially-form-checked hosts to preserve: %v", scanID, err)
			} else {
				keepAssetIDs = append(keepAssetIDs, ids...)
			}
		}
		if err := o.st.DeleteFindingsSinceExcept(ctx, scanID, cutoff, keepAssetIDs); err != nil {
			log.Printf("scan %s: resume: cleaning up findings from the interrupted attempt: %v", scanID, err)
		}
	}

	o.start(scanID, scopeVal, resumeFrom)
	return nil
}

// completedAssetIDsForPhase returns the DB asset IDs of every host
// CompletedHostsForPhase already has recorded as fully done for phase --
// used by Resume to know which findings DeleteFindingsSinceExcept must
// preserve. Resolves the completion-record key correctly whether phase
// tracks by hostname (every phase except portscan) or by resolved IP
// (portscan's real unit of work, since several hostnames commonly share
// one scanned IP). Returns (nil, nil) for a phase with no per-host
// tracking at all (recon, dorking's own domain-level tickettrick check,
// vuln) or one with nothing yet marked done.
func completedAssetIDsForPhase(ctx context.Context, st *store.Store, scanID, phase string) ([]int64, error) {
	switch phase {
	case PhaseProbe, PhasePortScan, PhaseWebEnum, PhaseDorking, PhaseWPScan, PhaseAuthCrawl:
	default:
		return nil, nil
	}
	completed, err := st.CompletedHostsForPhase(ctx, scanID, phase)
	if err != nil || len(completed) == 0 {
		return nil, err
	}
	assets, err := st.ListAssets(ctx, scanID)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for _, a := range assets {
		key := a.Subdomain
		if phase == PhasePortScan {
			if a.ResolvedIPs == "" {
				continue
			}
			key = strings.Split(a.ResolvedIPs, ", ")[0]
		}
		if completed[key] {
			ids = append(ids, a.ID)
		}
	}
	return ids, nil
}

// partialCrawlAssetIDs returns the DB asset IDs of every host with ANY
// recorded crawl_progress for scanID (see store.HostsWithCrawlProgress) --
// used by Resume alongside completedAssetIDsForPhase to also preserve
// findings for a host that's only PARTWAY crawled (not yet
// scan_host_progress-complete), since its already-visited pages won't
// be reprocessed on this resume either (see CrawlResumeState). Always
// keyed by hostname (crawl_progress has no portscan-style IP unit of
// work at all).
func partialCrawlAssetIDs(ctx context.Context, st *store.Store, scanID string) ([]int64, error) {
	hosts, err := st.HostsWithCrawlProgress(ctx, scanID)
	if err != nil || len(hosts) == 0 {
		return nil, err
	}
	return assetIDsForHosts(ctx, st, scanID, hosts)
}

// partialPageProgressAssetIDs is partialCrawlAssetIDs' counterpart for
// ANY phase with page_progress tracking (currently PhaseVuln's own
// formchecks battery -- see page_progress's own migration comment for
// why this is phase-parameterized rather than hardcoded to one phase).
// A host with partial page-level progress for phase is about to have
// its already-checked pages skipped on resume, not regenerated, so
// their findings must survive Resume's own cleanup the same way a
// scan_host_progress-completed host's do.
func partialPageProgressAssetIDs(ctx context.Context, st *store.Store, scanID, phase string) ([]int64, error) {
	hosts, err := st.HostsWithPageProgress(ctx, scanID, phase)
	if err != nil || len(hosts) == 0 {
		return nil, err
	}
	return assetIDsForHosts(ctx, st, scanID, hosts)
}

// assetIDsForHosts resolves each of hosts (keyed by subdomain) to its
// DB asset ID -- the shared last step both partialCrawlAssetIDs and
// partialPageProgressAssetIDs need, factored out so the two page-level
// resume mechanisms (crawl_progress for authcrawl, page_progress for
// any other phase) don't duplicate this lookup.
func assetIDsForHosts(ctx context.Context, st *store.Store, scanID string, hosts map[string]bool) ([]int64, error) {
	assets, err := st.ListAssets(ctx, scanID)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for _, a := range assets {
		if hosts[a.Subdomain] {
			ids = append(ids, a.ID)
		}
	}
	return ids, nil
}

// earliestAffectedPhase compares oldScope and newScope field by field
// and returns the earliest phase whose behavior a changed field
// affects, or "" if nothing relevant changed. Used only by Resume's
// "edit settings" path to decide whether resumeFrom needs to be pulled
// back earlier than the phase the scan actually stopped in.
func earliestAffectedPhase(oldScope, newScope scope.Scope) string {
	earliest := -1
	consider := func(same bool, phase string) {
		if same {
			return
		}
		if pi := phaseIndex(phase); earliest == -1 || pi < earliest {
			earliest = pi
		}
	}
	consider(oldScope.RootDomain == newScope.RootDomain, PhaseRecon)
	consider(reflect.DeepEqual(oldScope.AllowPatterns, newScope.AllowPatterns), PhaseRecon)
	consider(reflect.DeepEqual(oldScope.DenyPatterns, newScope.DenyPatterns), PhaseRecon)
	consider(oldScope.SingleHostOnly == newScope.SingleHostOnly, PhaseRecon)
	consider(oldScope.SinglePageURL == newScope.SinglePageURL, PhaseRecon)
	consider(oldScope.EnableSubdomainBruteforce == newScope.EnableSubdomainBruteforce, PhaseRecon)
	consider(oldScope.EnablePortScan == newScope.EnablePortScan, PhasePortScan)
	consider(oldScope.EnableWPScan == newScope.EnableWPScan, PhaseWPScan)
	consider(oldScope.CheckCDNScripts == newScope.CheckCDNScripts, PhaseWebEnum)
	consider(oldScope.EnableDirectoryFuzzing == newScope.EnableDirectoryFuzzing, PhaseWebEnum)
	consider(oldScope.EnableHiddenParamDiscovery == newScope.EnableHiddenParamDiscovery, PhaseWebEnum)
	consider(reflect.DeepEqual(oldScope.AuthCredentials, newScope.AuthCredentials), PhaseAuthCrawl)
	consider(reflect.DeepEqual(oldScope.CookieCredentials, newScope.CookieCredentials), PhaseAuthCrawl)
	consider(oldScope.EnableFileUploadTest == newScope.EnableFileUploadTest, PhaseAuthCrawl)
	// EnableAutoRegisterTest had no entry here at all before this fix --
	// found alongside autoRegisterTrackingPhase's own gap: toggling it
	// on via "edit settings & resume" from a scan already past
	// PhaseAuthCrawl silently never got a chance to run at all, since
	// autoregister's own section lives inside PhaseAuthCrawl's resume
	// gate (resumeIdx > phaseIndex(PhaseAuthCrawl) skips it entirely).
	consider(oldScope.EnableAutoRegisterTest == newScope.EnableAutoRegisterTest, PhaseAuthCrawl)
	consider(reflect.DeepEqual(oldScope.BOLACredentials, newScope.BOLACredentials), PhaseAuthCrawl)
	consider(oldScope.EnableAuthHardeningTest == newScope.EnableAuthHardeningTest, PhaseAuthCrawl)
	consider(oldScope.EnableBusinessLogicTest == newScope.EnableBusinessLogicTest, PhaseAuthCrawl)
	consider(oldScope.EnableRaceConditionTest == newScope.EnableRaceConditionTest, PhaseAuthCrawl)
	consider(oldScope.APIDocsSource == newScope.APIDocsSource, PhaseAuthCrawl)
	consider(oldScope.EnableMassAssignmentTest == newScope.EnableMassAssignmentTest, PhaseAuthCrawl)
	consider(oldScope.EnableStoredXSSTest == newScope.EnableStoredXSSTest, PhaseAuthCrawl)
	consider(oldScope.EnableRequestSmugglingTest == newScope.EnableRequestSmugglingTest, PhaseAuthCrawl)
	consider(oldScope.EnableVerticalBOLAWriteTest == newScope.EnableVerticalBOLAWriteTest, PhaseAuthCrawl)
	consider(oldScope.EnableBlindSQLiExtractionTest == newScope.EnableBlindSQLiExtractionTest, PhaseAuthCrawl)
	consider(oldScope.EnableCVELookup == newScope.EnableCVELookup, PhaseProbe)
	// EnableCredentialCorrelation: corrBus.EmitAsset calls happen inline
	// starting from the probe phase (page/tech assets) through webenum,
	// wayback merge, authcrawl (login-form/API-endpoint/secret assets),
	// and secretscan -- PhaseProbe is the earliest of those, so rolling
	// back that far is the only way flipping this on ever gets a chance
	// to correlate assets from hosts whose earlier phases already
	// completed in a prior run.
	consider(oldScope.EnableCredentialCorrelation == newScope.EnableCredentialCorrelation, PhaseProbe)
	if earliest == -1 {
		return ""
	}
	return Phases[earliest]
}

func (o *Orchestrator) start(scanID string, sc scope.Scope, resumeFrom string) {
	// AllowBackgroundRetry: a scan's own persistence (every finding/log
	// this run's goroutine writes) should pause and wait out a MySQL/
	// MariaDB outage rather than fail -- see that function's own doc
	// comment for why this must NOT apply to a plain API request's
	// context (r.Context() in api.go), which needs to fail fast instead.
	// Applied exactly once here, at the root of every context this
	// scan's whole call tree derives from, so every downstream
	// persistFinding*/log call inherits it automatically.
	ctx, cancel := context.WithCancel(store.AllowBackgroundRetry(context.Background()))
	o.mu.Lock()
	o.cancels[scanID] = cancel
	o.mu.Unlock()
	o.wg.Add(1)

	go func() {
		defer func() {
			o.mu.Lock()
			delete(o.cancels, scanID)
			o.mu.Unlock()
			o.wg.Done()
		}()
		o.run(ctx, scanID, sc, resumeFrom)
	}()
}

// Shutdown cancels every currently-running scan and blocks until each
// one's goroutine actually returns (up to timeout), so real per-scan
// cleanup -- most importantly authcrawl's browser.Close() -- gets a
// chance to run instead of Chrome being orphaned by the process simply
// dying. Call this from a signal handler before the process exits.
// Returns false if the timeout elapsed with scans still running.
func (o *Orchestrator) Shutdown(timeout time.Duration) bool {
	o.mu.Lock()
	for _, cancel := range o.cancels {
		cancel()
	}
	o.mu.Unlock()

	// Release the process-wide native OOB listener's DNS/HTTP ports, if
	// one was started. Close() is idempotent, so a double shutdown is safe.
	if c, ok := o.oobNative.(interface{ Close() error }); ok {
		_ = c.Close()
	}

	done := make(chan struct{})
	go func() {
		o.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// Cancel stops a running scan, if any. Returns false if no such scan is running.
func (o *Orchestrator) Cancel(scanID string) bool {
	o.mu.Lock()
	cancel, ok := o.cancels[scanID]
	o.mu.Unlock()
	if !ok {
		return false
	}
	cancel()
	return true
}

func (o *Orchestrator) run(ctx context.Context, scanID string, sc scope.Scope, resumeFrom string) {
	matcher := scope.New(sc)
	bg := context.Background() // used for final status writes even if ctx was cancelled
	defer o.clearSessionWatches(scanID)

	// Install the scan-wide request-rate cap (scope MaxRPS) on ctx BEFORE
	// any HTTP client is built, so every phase from recon onward draws from
	// one global token budget (see internal/ratelimit). 0 = no limit (the
	// historical default). This is a TOTAL cap across all hosts/subdomains/
	// modules, not per-host -- the point is to stay under a bug-bounty
	// program's stated rate (e.g. 10 req/s), which scanning 80+ subdomains
	// in parallel at even a modest per-host rate would otherwise blow past.
	if rps := matcher.Scope().MaxRPS; rps > 0 {
		ctx = ratelimit.WithLimiter(ctx, ratelimit.NewLimiter(rps))
		o.log(scanID, fmt.Sprintf("rate-limit: capping this scan to a total of %d request(s)/second across every host, subdomain, and module", rps))
	}

	o.setStatus(bg, scanID, store.StatusRunning, "")

	// Live Tap (scope.EnableLiveBrowser): every outbound request this
	// scan sends from here on goes through the scan's own in-process
	// recording proxy (chained to BBTOOL_PROXY when that is set), so the
	// UI's live pane can show what each module sends and gets back.
	// Installed on ctx BEFORE any client is built (httpproxy.Apply reads
	// it at transport construction). Failing to start it never blocks
	// the scan -- it then simply runs without the live view.
	if matcher.Scope().EnableLiveBrowser {
		// Every request is also saved to the database (live_requests), so
		// the pane can page through the scan's ENTIRE traffic and it
		// survives a restart; a resumed scan continues numbering and
		// per-module totals from what's already stored.
		cfg := livetap.Config{ScanID: scanID, Upstream: httpproxy.URL(ctx), Sink: o.st}
		if maxSeq, err := o.st.MaxLiveSeq(ctx, scanID); err == nil {
			cfg.FirstID = maxSeq + 1
		}
		if counts, _, err := o.st.LiveModuleCounts(ctx, scanID); err == nil {
			cfg.BaseCounts = counts
		}
		if tap, err := livetap.StartWith(cfg); err != nil {
			o.log(scanID, "live browser: could not start the live tap ("+err.Error()+") -- continuing without the live view; testing itself is unaffected")
		} else {
			ctx = httpproxy.WithTap(ctx, tap)
			defer tap.Stop()
			o.log(scanID, "live browser: every request this scan sends is now visible live in the Live pane (tap on "+tap.Addr()+")")
		}
	}

	// A dead configured proxy (Burp/ZAP/mitmproxy not actually running)
	// makes every outbound request this scan sends fail silently -- the
	// same generic connection error a genuinely-down target would
	// produce, so nothing in the findings/log distinguishes "target is
	// down" from "bbtool can't even reach the internet." Checked once
	// per scan (not just at server startup) since Burp can be started
	// or closed at any point in the server's lifetime. Advisory only --
	// never blocks the scan, since the proxy could come up moments later.
	if ok, err := httpproxy.CheckReachable(); !ok {
		o.systemFinding(scanID, "Configured proxy is not reachable",
			fmt.Sprintf("BBTOOL_PROXY is set to %s, but it refused the connection (%v). Every request this scan makes "+
				"will fail until that proxy is actually running -- start it (e.g. Burp Suite listening on that address) "+
				"or restart bbtool_server without BBTOOL_PROXY set.", httpproxy.URL(ctx), err))
		o.log(scanID, "WARNING: configured proxy is unreachable -- every request this scan makes will silently fail until it's running")
	}

	// ctx.Err() is checked even when runPhases returns a nil error: most
	// of runPhases' internal work is guarded by its own "if ctx.Err() !=
	// nil { break/continue/return }" checks scattered through each phase
	// (cancellation is cooperative, not a single choke point), so a
	// cancel partway through often makes every remaining phase quietly
	// no-op its way to the end rather than bubbling an error back up
	// here. Without this check, that reads as "runPhases succeeded" and
	// the scan gets marked completed -- with phase "done" and whatever
	// partial (possibly empty) results it had -- even though it was
	// actually cut short. Found live: resuming the goallsecure.com scan,
	// cancelling it ~30s into authcrawl, and watching it still turn into
	// a "completed" scan with zero pages crawled.
	if err := o.runPhases(ctx, scanID, matcher, resumeFrom); err != nil || ctx.Err() != nil {
		if ctx.Err() != nil {
			o.log(scanID, "scan cancelled")
			o.setStatus(bg, scanID, store.StatusCancelled, "")
		} else {
			o.log(scanID, "scan failed: "+err.Error())
			o.setStatus(bg, scanID, store.StatusFailed, err.Error())
		}
		o.hub.Publish(scanID, sse.Event{Type: "done", Data: map[string]string{"status": "failed"}})
		return
	}

	o.setPhase(bg, scanID, PhaseDone)
	// A scan where any part failed (nuclei crashed, a tool errored or
	// could not run) must never read as "completed": those results are
	// missing. It finishes as "error" with the full report instead.
	report, rerr := o.scanErrorReport(bg, scanID)
	if rerr != nil {
		report = "Could not check this scan for failed parts (" + rerr.Error() + ") -- treat its results as possibly incomplete."
	}
	if report != "" {
		o.log(scanID, "scan finished WITH ERRORS:\n"+report)
		o.setStatus(bg, scanID, store.StatusError, report)
		o.hub.Publish(scanID, sse.Event{Type: "done", Data: map[string]string{"status": store.StatusError}})
		return
	}
	o.setStatus(bg, scanID, store.StatusCompleted, "")
	o.hub.Publish(scanID, sse.Event{Type: "done", Data: map[string]string{"status": "completed"}})
}

// phaseIndex returns phase's position in Phases, or 0 (recon, i.e.
// "start from the very beginning") if phase is empty or unrecognized.
func phaseIndex(phase string) int {
	for i, p := range Phases {
		if p == phase {
			return i
		}
	}
	return 0
}

func (o *Orchestrator) runPhases(ctx context.Context, scanID string, matcher *scope.Matcher, resumeFrom string) error {
	resumeIdx := phaseIndex(resumeFrom)
	if resumeIdx > 0 {
		o.log(scanID, "resuming from the \""+resumeFrom+"\" phase -- every phase before it is skipped, reusing what it already found")
	}

	// singlePageHost/singlePageURLNormalized/filterSinglePage implement
	// SinglePageURL (see scope.Scope's own doc comment): a single,
	// shared guard applied at EVERY point in this function that writes
	// a discovered URL into hostPages or extraTargets, rather than at
	// the many places that later read from them -- there are far fewer
	// write sites than read sites, and a filter here means no future
	// discovery mechanism added to this function needs its own
	// single-page-mode awareness to stay correct: whatever it writes
	// passes through here first, or it doesn't reach the per-page
	// vulnerability battery at all. singlePageHost stays "" (never
	// equal to a real host) unless SinglePageURL is set, making
	// filterSinglePage a no-op pass-through for every ordinary scan.
	var singlePageHost, singlePageURLNormalized, singlePagePort string
	// crawlFromSinglePage (CrawlFromSinglePageURL in scope.Scope) is the
	// opt-in escape hatch for a target whose host:port combo can't be
	// expressed any other way (SinglePageURL is the only field in the
	// whole scope model that can carry a non-standard port -- RootDomain's
	// own Validate() rejects a colon outright): it reuses SinglePageURL
	// purely as a CRAWL SEED/port-pin, not as the one-and-only page.
	// When it's on, filterSinglePage below becomes a no-op for this host
	// (every discovered page passes through) and the crawl-budget branch
	// near crawlSeedURL uses the normal multi-page budget instead of 1.
	// Default false (zero value) keeps every existing scan -- including
	// every one already saved/running without this field -- byte-for-byte
	// identical to its old behavior.
	crawlFromSinglePage := matcher.Scope().CrawlFromSinglePageURL
	if spURL := matcher.Scope().SinglePageURL; spURL != "" {
		if u, err := url.Parse(spURL); err == nil {
			singlePageHost = strings.ToLower(u.Hostname())
			singlePagePort = u.Port()
		}
		singlePageURLNormalized = strings.TrimSuffix(spURL, "/")
		// Loud and early, not buried: the single most common cause of
		// a confused "why did the crawl only test one page?" report is
		// this exact setting being on without the user realizing it
		// (the "Scan only this exact page" field is a separate,
		// easy-to-miss input from "Target root domain" in the New Scan
		// form) -- so every scan that has it set says so plainly as
		// the very first Live Activity log line, before any real work
		// starts.
		if crawlFromSinglePage {
			o.log(scanID, "CRAWL-FROM-SINGLE-PAGE MODE IS ON: "+spURL+" is used only to pin the exact host/port to scan -- the crawl will still follow links and test every page it discovers on that host, not just this one.")
		} else {
			o.log(scanID, "SINGLE-PAGE MODE IS ON: this scan will crawl/test ONLY "+spURL+" -- no other page will ever be discovered or tested (host-wide checks like ports/TLS/DNS/WordPress are unaffected). Leave the \"Scan only this exact page\" field empty on a new scan to crawl the whole site instead.")
		}
	}
	// alsoAllow is an OPTIONAL extra set of exact URLs to keep even
	// though they aren't the configured SinglePageURL -- passed only by
	// mergeCrawlResult, with authcrawl.CrawlResult's own PopupPages (see
	// its doc comment for the real gap this closes): a page reached via
	// a JS-opener/popup call FROM the single page being tested (DVWA's
	// own "SQL Injection" High challenge, whose one injectable field
	// lives on a popup page reached exactly this way) is conceptually
	// part of testing that one page, not a second, out-of-scope page --
	// the SAME distinction crawl.go's own popup-follow exception already
	// draws at the crawl-discovery level; without this, that exception
	// would still be silently undone one layer up here, discarding the
	// popup page before any per-page battery reading from hostPages
	// (blindsqli, storedxss, ...) ever saw it. Every OTHER call site
	// passes none, unaffected.
	filterSinglePage := func(host string, urls []string, alsoAllow ...string) []string {
		if singlePageHost == "" || !strings.EqualFold(host, singlePageHost) || crawlFromSinglePage {
			return urls
		}
		allow := map[string]bool{}
		for _, a := range alsoAllow {
			allow[strings.ToLower(strings.TrimSuffix(a, "/"))] = true
		}
		var out []string
		for _, u := range urls {
			trimmed := strings.ToLower(strings.TrimSuffix(u, "/"))
			if trimmed == strings.ToLower(singlePageURLNormalized) || allow[trimmed] {
				out = append(out, u)
			}
		}
		return out
	}

	// hostAuthority returns the "host:port" to actually DIAL for host --
	// host itself, unchanged, UNLESS host is the one SinglePageURL pins
	// AND that URL carries a non-standard port (the only place bbtool's
	// scope model can express one at all: RootDomain's own Validate()
	// rejects a colon outright). Used everywhere a bare host string would
	// otherwise be turned directly into a URL (probe's own liveness
	// fetch, and every baseURL built from p.host below) so that pinning a
	// port via SinglePageURL/CrawlFromSinglePageURL actually reaches
	// every phase that touches this host, not just the authcrawl crawl
	// seed. A plain host (no port set, or this isn't the pinned host)
	// passes through unchanged -- zero effect on any other scan.
	hostAuthority := func(host string) string {
		if singlePagePort == "" || singlePageHost == "" || !strings.EqualFold(host, singlePageHost) {
			return host
		}
		return host + ":" + singlePagePort
	}

	// Real OOB (out-of-band) confirmation, via the user's own Burp
	// Suite MCP extension (the exact same connection "Send to
	// Repeater" already uses) -- when reachable, this turns
	// log4shell's ambiguous blackhole-timing signal into a definitive
	// yes/no using Burp's own real Collaborator client, instead of the
	// honest-but-inherently-ambiguous timing-only hedge (confirmed
	// live, 2026-09-08: a real Collaborator check definitively cleared
	// a timing-flagged finding that looked identical to a real one on
	// timing alone).
	//
	// LazyBurpConfirmer, not an eager connection here: BurpMCPAddr
	// defaults to "127.0.0.1:9876" for EVERY scan (scope.Scope.
	// Normalized() fills it in even when the user never set one), so
	// connecting up front would cost every single scan a real
	// connection-timeout delay whenever Burp isn't running -- found
	// live as a real regression (a resumed-scan test started timing
	// out) before switching to this lazy wrapper, which only attempts
	// a connection the first time a check actually has a timing hit
	// needing OOB confirmation. Every check still falls back to its
	// existing timing-only hedge completely unchanged whenever that
	// lazy connection attempt fails -- this must never turn a working
	// scan into a failed one just because Burp isn't running.
	//
	// Two providers can back OOB confirmation, tried in order via
	// oob.Composite: the lazy Burp Collaborator client (when a Burp MCP
	// address is set) and, as a Burp-independent fallback, the process-
	// wide native DNS/HTTP canary listener (o.oobNative, active only when
	// BBTOOL_OOB_DOMAIN was configured at startup). Composite uses
	// whichever actually works, so a scan gets real blind/OOB proof even
	// when Burp isn't running -- the gap that previously left the entire
	// blind class (blind SSRF/cmd-injection/XXE/log4shell/email-injection)
	// unable to reach Exploited:true on a typical scan.
	var oobConfirmer oob.Confirmer
	var oobProviders []oob.Confirmer
	burpConfigured := false
	if addr := matcher.Scope().BurpMCPAddr; addr != "" {
		lazyBurp := &mcpclient.LazyBurpConfirmer{Addr: addr}
		defer lazyBurp.Close()
		oobProviders = append(oobProviders, lazyBurp)
		burpConfigured = true
	}
	if o.oobNative != nil {
		oobProviders = append(oobProviders, o.oobNative)
	}
	oobConfirmer = oob.Composite(oobProviders...)
	if o.oobNativeNote != "" {
		o.log(scanID, "oob: "+o.oobNativeNote)
	}
	switch {
	case oobConfirmer == nil:
		o.log(scanID, "oob: no OOB provider configured (no Burp MCP address, and BBTOOL_OOB_DOMAIN not set) -- blind/OOB confirmation is DISABLED for this scan: blind SSRF, blind command injection, XXE, log4shell JNDI and email header-injection cannot reach a confirmed/Exploited result and fall back to their timing-only hedges. Set BBTOOL_OOB_DOMAIN (native listener) or a Burp MCP address to enable real callback confirmation.")
	case burpConfigured && o.oobNative == nil:
		o.log(scanID, "oob: blind/OOB confirmation will use Burp Collaborator -- it only succeeds while Burp is actually running; if Burp is down these checks silently fall back to timing-only. Set BBTOOL_OOB_DOMAIN for a native, Burp-independent OOB listener.")
	}

	// log4shellAgg enables Log4Shell's opt-in BENIGN remote-code-execution
	// escalation (a malicious LDAP referral + served class whose only act is
	// a unique out-of-band callback -- never a shell/command). It needs all
	// of: EnableAggressiveExploit opted in, a native OOB listener running,
	// and a reachable public IP the target can call back to / fetch the
	// class from. nil (any condition unmet) = complete no-op, so default
	// behavior is unchanged. Env BBTOOL_OOB_LDAP_ADDR / BBTOOL_OOB_CLASS_HTTP_ADDR
	// pin the listener ports (empty = ephemeral); a public, reachable port is
	// usually required for the target to reach them.
	var log4shellAgg *log4shell.AggressiveConfig
	if matcher.Scope().EnableAggressiveExploit && o.oobNative != nil {
		if pub := strings.TrimSpace(os.Getenv("BBTOOL_OOB_PUBLIC_IP")); pub != "" {
			log4shellAgg = &log4shell.AggressiveConfig{
				PublicHost: pub,
				LDAPAddr:   os.Getenv("BBTOOL_OOB_LDAP_ADDR"),
				HTTPAddr:   os.Getenv("BBTOOL_OOB_CLASS_HTTP_ADDR"),
			}
		}
	}

	// A real, visible browser tab for watching this scan happen live --
	// purely cosmetic (see demobrowser's own doc comment: it never
	// participates in confirming any finding), opted into per-scan via
	// scope.EnableVisibleBrowserDemo -- unlike authcrawl's own
	// process-wide BBTOOL_VISIBLE_BROWSER env var (login/crawl phase
	// only, needs a server restart to change), this is a per-scan
	// choice covering every phase that has a natural per-page URL to
	// show. demo is nil (a safe no-op via Demo.Show's nil-receiver
	// guard) for every scan that didn't opt in, so call sites never
	// need to check the scope flag themselves.
	var demo *demobrowser.Demo
	if matcher.Scope().EnableVisibleBrowserDemo {
		d, err := demobrowser.Launch(ctx)
		if err != nil {
			o.log(scanID, "demobrowser: could not launch a visible browser tab ("+err.Error()+") -- continuing without one, this does not affect testing itself")
		} else {
			demo = d
			defer demo.Close()
			o.log(scanID, "demobrowser: visible browser tab opened -- it will navigate to whatever page is currently being tested")
		}
	}

	// One shared, headless browser for reflectedxss/storedxss to
	// independently re-verify that a heuristically-confirmed candidate
	// actually EXECUTES JavaScript in a real browser, not merely that
	// its marker survived unescaped -- see xssverify's own doc comment.
	// Launched unconditionally (unlike the cosmetic demo tab above,
	// this only ever improves accuracy and is never user-visible), once
	// per scan and reused for every candidate across every host/page.
	// A launch failure degrades gracefully: xssVerify stays nil, and
	// every Confirm* call becomes a safe, silent "not confirmed" (see
	// xssverify.Verifier's own nil-receiver convention) -- reflectedxss/
	// storedxss still report the heuristic-only finding, just at the
	// more conservative Medium/Exploited:false a result this project
	// can't independently confirm deserves.
	xssVerify, err := xssverify.Launch(ctx, 4)
	if err != nil {
		o.log(scanID, "xssverify: could not launch a headless browser ("+err.Error()+") -- reflectedxss/storedxss findings will be reported at heuristic-only confidence (SeverityMedium/Exploited:false) instead of independently re-verified")
		xssVerify = nil
	} else {
		defer xssVerify.Close()
	}

	// waybackURLs holds every archived URL wayback.FetchURLs surfaces
	// during the recon phase below -- declared here (rather than inside
	// that phase's own block) because hostPages/addExtraTargets, which
	// this list needs to feed into, aren't declared until further down
	// this function (first needed by the probe/webenum phases); the
	// small block right after hostPages/addExtraTargets ARE declared is
	// what actually consumes this.
	var waybackURLs []string

	// ---- Phase: recon ----
	var inScope []string
	if resumeIdx <= phaseIndex(PhaseRecon) {
		o.setPhase(ctx, scanID, PhaseRecon)
		root := matcher.EnumerationRoot()
		entered := matcher.Scope().RootDomain
		if root != entered {
			o.log(scanID, fmt.Sprintf("recon: target %s is a subdomain -- enumerating the whole %s apex (its real attack surface lives across the apex's other subdomains, not just under %s)", entered, root, entered))
		}

		hosts := []string{root}
		if matcher.Scope().SingleHostOnly {
			o.log(scanID, fmt.Sprintf("recon: \"single domain only\" is on, skipping subdomain enumeration -- scanning only %s", root))
		} else {
			if !subdomain.Available() {
				o.log(scanID, "recon: subfinder is not installed -- still querying crt.sh's certificate-transparency log (and amass, if installed) for subdomains")
			}
			bruteEnabled := matcher.Scope().EnableSubdomainBruteforce
			if bruteEnabled {
				o.log(scanID, fmt.Sprintf("recon: discovering subdomains of %s (subfinder, then crt.sh, then amass, then active DNS brute force/permutation)", root))
			} else {
				o.log(scanID, fmt.Sprintf("recon: discovering subdomains of %s (subfinder, then crt.sh, then amass -- active DNS brute force/permutation is off; enable it in scan settings to also run it)", root))
			}
			discovered, err := subdomain.Discover(ctx, root, bruteEnabled, func(host string) {
				o.log(scanID, "recon: discovered "+host)
			}, func(msg string) {
				o.log(scanID, "recon: "+msg)
			})
			if err != nil {
				o.systemFinding(scanID, "Subdomain enumeration failed", err.Error())
				o.log(scanID, "recon: subdomain discovery failed: "+err.Error())
				// Discover now returns whatever it found before the failure
				// (e.g. a cancelled context after crt.sh/subfinder already
				// completed) rather than discarding it -- use that partial
				// result instead of falling back to just the root domain
				// whenever it's non-empty.
				if len(discovered) > 0 {
					hosts = discovered
					o.log(scanID, fmt.Sprintf("recon: using %d host(s) discovered before the failure", len(hosts)))
				}
			} else {
				hosts = discovered
				o.log(scanID, fmt.Sprintf("recon: subdomain discovery finished, %d unique host(s) found", len(hosts)))
			}
			// The explicitly-entered host must never be dropped just
			// because enumeration keyed off its apex (e.g. target
			// www.edutech.zone, enumeration root edutech.zone) and no
			// source happened to echo that exact label back.
			if entered != root {
				seen := false
				for _, h := range hosts {
					if h == entered {
						seen = true
						break
					}
				}
				if !seen {
					hosts = append(hosts, entered)
				}
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		inScopeSet := map[string]bool{}
		for _, h := range hosts {
			if skip, reason := outofscope.DetectByHostname(h); skip {
				o.log(scanID, "recon: skipped "+h+" -- "+reason)
				continue
			}
			if matcher.Allowed(h) {
				inScope = append(inScope, h)
				inScopeSet[h] = true
			} else {
				o.log(scanID, "recon: skipped out-of-scope host: "+h)
			}
		}

		// ---- Wayback Machine URL mining (free, keyless recon source)
		// ---- bbtool's own crawl can only ever find what's reachable
		// from the homepage RIGHT NOW; the Internet Archive's CDX API
		// surfaces URLs that USED to be reachable -- old/forgotten
		// endpoints and parameters the application may still accept,
		// and (via matchType=domain) subdomains subfinder/crt.sh never
		// found at all. See wayback's own doc comment. Deliberately NOT
		// gated behind "!SingleHostOnly" alone: that option only
		// restricts which HOSTS end up in scope (matcher.Allowed already
		// rejects every subdomain a Wayback URL might belong to when
		// it's set -- see scope.TestAllowed_SingleHostOnlyExcludesSubdomains),
		// and mining the root domain's OWN historical URLs is exactly as
		// valuable in that mode as any other.
		//
		// SinglePageURL is different and DOES skip this entirely: that
		// mode restricts testing to one EXACT page, and every URL this
		// query could possibly surface gets filtered out further down
		// (see filterSinglePage's own doc comment) except, at best, that
		// one page itself -- so the whole query is pure wasted network
		// calls and log noise with no possible effect on what gets
		// tested. Found live (2026-09-25): a single-page portswigger.net
		// scan still ran a full Wayback query and logged hundreds of
		// "wayback: found ..." lines, none of which could ever have
		// become a scan target.
		if singlePageHost != "" && !crawlFromSinglePage {
			o.log(scanID, "wayback: single-page mode is on, skipping -- every archived URL would be filtered out anyway except the one page already being tested")
		} else {
			o.log(scanID, fmt.Sprintf("wayback: querying the Internet Archive's Wayback Machine for historical URLs under %s and its subdomains", root))
			waybackURLs = wayback.FetchURLs(ctx, root, func(u string) {
				o.log(scanID, "wayback: found "+u)
			})
			if len(waybackURLs) == 0 {
				o.log(scanID, "wayback: no archived URLs found (or the Wayback Machine was unreachable right now) -- continuing without this source")
			} else {
				// Only the in-scope/new-host bookkeeping happens here --
				// feeding these URLs into hostPages/extraTargets happens
				// later, once those are declared (see waybackURLs' own doc
				// comment above).
				newHosts, waybackHosts := 0, map[string]bool{}
				var inScopeWaybackURLs []string
				for _, raw := range waybackURLs {
					u, err := url.Parse(raw)
					if err != nil || u.Hostname() == "" {
						continue
					}
					h := strings.ToLower(u.Hostname())
					if !matcher.Allowed(h) {
						continue // rejects every non-root-domain host when SingleHostOnly is set, same as any other discovery source
					}
					waybackHosts[h] = true
					inScopeWaybackURLs = append(inScopeWaybackURLs, raw)
					if !inScopeSet[h] {
						if skip, _ := outofscope.DetectByHostname(h); skip {
							continue
						}
						inScope = append(inScope, h)
						inScopeSet[h] = true
						newHosts++
						o.log(scanID, "wayback: "+h+" was never found by subfinder/crt.sh -- adding as a newly-discovered host")
					}
				}
				waybackURLs = inScopeWaybackURLs // drop out-of-scope URLs before they ever reach hostPages/extraTargets
				o.log(scanID, fmt.Sprintf("wayback: found %d archived URL(s) across %d in-scope host(s) (%d newly-discovered host(s) not seen by subfinder/crt.sh)", len(waybackURLs), len(waybackHosts), newHosts))
			}
		}

		// www.X and X (its bare apex) are, for scanning purposes, the
		// same site the overwhelming majority of the time -- requested
		// directly by the user, who wanted exactly one of the pair
		// scanned rather than every phase's work (probing, crawling,
		// every vuln check) duplicated across both. Applies uniformly
		// here regardless of how hosts was built above (single-host-only
		// or full subdomain discovery, both of which always include the
		// apex domain itself), so this one filter covers "domain scan or
		// subdomain scan dono mai" without needing separate logic per
		// mode. Reuses dedupeWWWForPortScan's own wwwSkip pairing
		// (drop www, keep the apex) -- that function's own doc comment
		// used to say this dedup was port-scan-only because served
		// content COULD differ between www/apex; the user's explicit ask
		// here overrides that for the whole scan, not just port
		// scanning.
		hostResolves := func(h string) bool {
			rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			ips, err := probe.Resolve(rctx, h)
			return err == nil && len(ips) > 0
		}
		if apexDeduped, wwwSkipped := dedupeWWWApex(inScope, hostResolves); len(wwwSkipped) > 0 {
			inScope = apexDeduped
			for _, s := range wwwSkipped {
				if s.keptWWW {
					o.log(scanID, fmt.Sprintf("recon: skipping %s (bare apex) -- it has no DNS address record while %s does, so %s is the real site and is scanned instead", s.apex, s.www, s.www))
					continue
				}
				o.log(scanID, fmt.Sprintf("recon: skipping %s -- %s (its apex domain) is already in scope; scanning both would just duplicate every phase's work against the same site", s.www, s.apex))
			}
		}
		for _, h := range inScope {
			id, err := o.st.UpsertAsset(ctx, store.Asset{ScanID: scanID, Subdomain: h, TechJSON: "[]", PortsJSON: "[]"})
			if err != nil {
				log.Printf("scan %s: upsert asset %s: %v", scanID, h, err)
				continue
			}
			o.hub.Publish(scanID, sse.Event{Type: "asset", Data: map[string]any{"id": id, "host": h}})
		}
		o.log(scanID, fmt.Sprintf("recon: %d host(s) in scope, proceeding to live-host probing", len(inScope)))
	} else {
		assets, err := o.st.ListAssets(ctx, scanID)
		if err != nil {
			return fmt.Errorf("resume: loading previously discovered hosts: %w", err)
		}
		for _, a := range assets {
			inScope = append(inScope, a.Subdomain)
		}
		o.log(scanID, fmt.Sprintf("recon: already completed before this scan was interrupted, reusing %d previously in-scope host(s)", len(inScope)))
	}

	// ---- Phase: probe (native DNS + HTTP liveness) ----
	client := probe.NewClient(ctx)

	if isWildcard, evidence := probe.DetectWildcardDNS(ctx, client, matcher.Scope().RootDomain); isWildcard {
		o.log(scanID, "recon: wildcard DNS detected on "+matcher.Scope().RootDomain+" -- subdomain counts/per-subdomain findings below should be treated with suspicion")
		o.systemFinding(scanID, "Wildcard DNS detected", evidence)
	}

	o.log(scanID, "recon: checking "+matcher.Scope().RootDomain+"'s own SPF/DMARC email-authentication records")
	for _, f := range emailsec.Check(ctx, matcher.Scope().RootDomain) {
		o.persistFinding(ctx, scanID, nil, "emailsec", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited)
	}

	o.log(scanID, "recon: checking "+matcher.Scope().RootDomain+"'s own nameservers for an open DNS zone transfer (AXFR)")
	for _, f := range zonetransfer.Check(ctx, matcher.Scope().RootDomain) {
		o.log(scanID, "zonetransfer: "+f.Title)
		o.persistFinding(ctx, scanID, nil, "zonetransfer", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited)
	}

	assetIDs := &assetIndex{m: map[string]int64{}}

	// hostIPs records one representative resolved IP per host (DNS can
	// return several; the first is enough to group hosts that share
	// infrastructure for port scanning). Populated for every host that
	// resolved, regardless of whether it served HTTP -- a host can expose
	// SSH/FTP/DB ports with no web server at all.
	hostIPs := struct {
		mu sync.Mutex
		m  map[string]string
	}{m: map[string]string{}}

	var liveHosts struct {
		mu    sync.Mutex
		items []probeResult
	}

	var wpHosts struct {
		mu    sync.Mutex
		items []probeResult
	}

	// hostTech records each host's fingerprinted tech tags in memory
	// (asset.TechJSON persists them to the DB, but later phases -- the
	// fuzzer -- need them in hand without re-querying).
	hostTech := struct {
		mu sync.Mutex
		m  map[string][]string
	}{m: map[string][]string{}}

	// hostSecretDedup shares one fuzz.SecretDedup per host across every
	// Fuzz/FuzzAPI call made against it (the top-level generic + API
	// passes, and any recursive Fuzz call into a discovered
	// subdirectory) -- see fuzz.SecretDedup's own doc comment for the
	// live duplicate-"Exploited" bug this closes.
	hostSecretDedup := struct {
		mu sync.Mutex
		m  map[string]*fuzz.SecretDedup
	}{m: map[string]*fuzz.SecretDedup{}}
	getSecretDedup := func(host string) *fuzz.SecretDedup {
		hostSecretDedup.mu.Lock()
		defer hostSecretDedup.mu.Unlock()
		d := hostSecretDedup.m[host]
		if d == nil {
			d = fuzz.NewSecretDedup()
			hostSecretDedup.m[host] = d
		}
		return d
	}

	// hostUploadDir remembers, per host, the real upload storage
	// directory uploadtest.Test/TestViaBrowser have already CONFIRMED
	// with real evidence (see either function's own doc comment for
	// seedDir/learnedDir) -- so a directory learned while testing one
	// page's upload form on a host also helps every OTHER page's own
	// upload-form battery on that SAME host, instead of each one
	// starting from zero. Found live (2026-09-28, a real 37.27.30.183
	// scan, the same re-audit that produced uploadtest's own
	// retryUnresolvedLocations/discoverCommonAssetDirectory): the
	// authenticated-crawl loop below calls TestViaBrowser once per page
	// that has a live file input (deduplicated only by exact URL, never
	// by host), so a host with several such pages was getting several
	// fully independent, from-scratch attempts at the identical problem.
	hostUploadDir := struct {
		mu sync.Mutex
		m  map[string]string
	}{m: map[string]string{}}

	// hostWebanalyzeTech records each host's webanalyze matches WITH
	// their version (hostTech above only ever keeps the bare name) --
	// the vuln phase's own CVE-lookup step needs the version to
	// correlate against, see that call site's own doc comment.
	hostWebanalyzeTech := struct {
		mu sync.Mutex
		m  map[string][]webanalyze.TechMatch
	}{m: map[string][]webanalyze.TechMatch{}}

	// hostPages records every page known for a host -- seeded with just
	// the homepage, extended with whatever the authenticated crawl finds
	// -- so the (optional) file-upload test phase has somewhere to look
	// for upload forms beyond the homepage alone.
	hostPages := struct {
		mu sync.Mutex
		m  map[string][]string
	}{m: map[string][]string{}}

	// hostDiscoverySeeds records every directory/page-shaped URL the
	// webenum phase's own discovery checks (curated sensitive paths,
	// certificate-file checks, tech-aware fuzzing) found genuinely LIVE
	// (not 403/401-blocked) for a host -- e.g. "/admin" -- so the
	// authcrawl phase below can crawl INTO each of them (not just probe
	// the one discovered URL), the exact same way it already crawls
	// from the homepage. Requested directly by the user: a discovered
	// directory getting only nuclei's generic template coverage, never
	// bbtool's own per-page battery (reflectedxss/storedxss/ssti/
	// blindsqli/hpp/ssrf/formchecks/uploadtest/...) the way a homepage-
	// linked page does, was a real, confirmed coverage gap -- see
	// isDirectoryShapedDiscovery's own doc comment for why not every
	// discovered URL qualifies (a discovered backup.sql/.env file has
	// nothing to crawl into and no form/XSS surface to test).
	hostDiscoverySeeds := struct {
		mu sync.Mutex
		m  map[string][]string
	}{m: map[string][]string{}}

	// addDiscoverySeed records url as an additional crawl seed for host
	// if it looks directory/page-shaped (see isDirectoryShapedDiscovery)
	// -- called from every webenum-phase discovery check below, right
	// alongside where each one already decides whether a hit is
	// genuinely live (not blocked) enough to persist as its own finding.
	addDiscoverySeed := func(host, rawURL string) {
		if !isDirectoryShapedDiscovery(rawURL) {
			return
		}
		hostDiscoverySeeds.mu.Lock()
		hostDiscoverySeeds.m[host] = append(hostDiscoverySeeds.m[host], rawURL)
		hostDiscoverySeeds.mu.Unlock()
	}

	// hostAuthClient records the authenticated *http.Client for any host
	// where login succeeded, so the file-upload test phase can submit
	// forms as that logged-in session instead of anonymously.
	hostAuthClient := struct {
		mu sync.Mutex
		m  map[string]*http.Client
	}{m: map[string]*http.Client{}}

	// refreshAuthClientCookies applies a crawl's own FINAL cookie state
	// (CrawlResult.Cookies) back onto host's entry in hostAuthClient, if
	// one exists -- see CrawlResult.Cookies' own doc comment for why
	// this matters: a form submission during the crawl (uploadtest
	// driving the page's own <form>, e.g.) can regenerate/invalidate the
	// session server-side, and the static client would otherwise keep
	// using the now-dead pre-crawl snapshot for the rest of the scan
	// while the live browser tab (which auto-tracks the server's own
	// cookie updates) stayed authenticated the whole time. Only logged
	// when the session actually changed, to stay silent on the (normal)
	// case where nothing rotated. A no-op when host has no authenticated
	// client at all (a public/anonymous crawl) or cookies is empty.
	// refreshAuthClientCookies also refreshes this SAME client's own
	// captured "Authorization" header (authHeader, see
	// CrawlResult.CapturedAuthHeader's own doc comment) in place --
	// deliberately NOT gated behind "cookies is non-empty" (a Bearer-
	// header-only app like OWASP Juice Shop never has any cookie at
	// all, and must still get its header refreshed here) or vice versa:
	// either, both, or neither may be non-empty depending on which
	// mechanism(s) the real target actually uses.
	refreshAuthClientCookies := func(host, baseURL string, cookies []*http.Cookie, authHeader string) {
		hostAuthClient.mu.Lock()
		client, hadClient := hostAuthClient.m[host]
		hostAuthClient.mu.Unlock()
		if !hadClient {
			return
		}
		if authHeader != "" {
			authcrawl.RefreshAuthHeader(client, authHeader)
		}
		if len(cookies) == 0 || client.Jar == nil {
			return
		}
		if authcrawl.SetJarCookies(client.Jar, baseURL, cookies) {
			o.log(scanID, "authcrawl: "+host+": the crawl's own session cookie changed during crawling (likely a form submission rotated it) -- refreshed the authenticated client so later checks use the still-live session")
		}
	}

	// hostLoginURL records each host's own login page URL, wherever a
	// login attempt was made (successful or not -- see result.LoginURL's
	// own merge into hostPages below for why it's tracked either way).
	// Read by the formchecks loop so a page whose URL IS this host's own
	// login page gets tested with a fresh, cookie-less client instead of
	// the host's live authenticated one -- see that loop's own comment
	// for the exact live incident (dssectrainer.241livehost.com) this
	// exists to prevent: hammering the login page with dozens of
	// XSS/LFI/XXE/HPP payload requests, EACH one carrying the real
	// session cookie, repeatedly triggering whatever this particular
	// login page's own server-side logic does on any GET to it (a common
	// pattern, especially on training/demo apps -- reset any existing
	// session so the login form is always presented fresh) -- with no
	// literal "/logout" link ever clicked. A login page never needs
	// authentication to reach in the first place, so testing it
	// unauthenticated loses no real coverage.
	hostLoginURL := struct {
		mu sync.Mutex
		m  map[string]string
	}{m: map[string]string{}}

	// hostScripts records every external <script src> URL seen on any
	// crawled page for a host, for the JS-library vulnerability check.
	hostScripts := struct {
		mu sync.Mutex
		m  map[string][]string
	}{m: map[string][]string{}}

	// hostScriptPages is hostScripts' own reverse index: for each host,
	// every script URL's full list of referencing pages (merged from
	// CrawlResult.ScriptPages -- see that field's own doc comment for
	// why). Requested directly by the user: when jslibs confirms a
	// known-vulnerable library on one script URL, this is what lets
	// that finding also say every page across the site that actually
	// loads it, not just the script file's own URL.
	hostScriptPages := struct {
		mu sync.Mutex
		m  map[string]map[string][]string // host -> script URL -> page URLs
	}{m: map[string]map[string][]string{}}

	// graphqlEndpoints/graphqlSchemas record every confirmed GraphQL
	// endpoint (and its introspected Schema, when available) found per
	// host during the webenum phase -- read later by the formchecks
	// phase, where an authenticated client actually exists, for the
	// checks that only matter with a real session (CSRF, operation
	// chaining, WS CSWSH with cookies).
	graphqlEndpoints := struct {
		mu sync.Mutex
		m  map[string][]string
	}{m: map[string][]string{}}
	graphqlSchemas := struct {
		mu sync.Mutex
		m  map[string]graphqlscan.Schema
	}{m: map[string]graphqlscan.Schema{}}

	// extraTargets accumulates every URL worth handing to the nuclei
	// vulnerability scan beyond each host's bare homepage: crawled
	// pages (public, authenticated, and BOLA-role), and query-string
	// URLs synthesized from discovered <form> fields. nuclei's -dast
	// engine only fuzzes parameters already present in a target URL --
	// it never crawls links or extracts form fields itself (confirmed
	// by direct testing) -- so without this, a scan against a site
	// whose interesting pages are all behind a login or a form finds
	// nothing to inject into at all, regardless of how many DAST
	// templates are loaded.
	var extraTargets struct {
		mu    sync.Mutex
		items []string
	}
	var persistedExtraTargets []string
	if persisted, err := o.st.ListScanTargets(ctx, scanID); err != nil {
		log.Printf("scan %s: loading persisted extra targets: %v", scanID, err)
	} else if len(persisted) > 0 {
		extraTargets.items = append(extraTargets.items, persisted...)
		persistedExtraTargets = persisted
		o.log(scanID, fmt.Sprintf("resume: recovered %d previously-discovered extra vulnerability-scan target(s) from an earlier, already-completed phase", len(persisted)))
	}

	// addExtraTargets both appends to extraTargets.items in memory and
	// persists each URL to the scan_targets table, so a later resume
	// that skips whichever phase discovered it (because that phase
	// already fully completed) doesn't lose it -- ListScanTargets
	// above is the read side of this same round-trip. This is the
	// SINGLE funnel every extra vulnerability-scan target (nuclei DAST,
	// and -- via hostPages, elsewhere -- the formchecks battery) has to
	// pass through no matter which discovery mechanism found it (a
	// crawled page's own link, a <form action=...> pointing somewhere
	// else entirely, a JS bundle's API base URL, a fuzzed path, ...),
	// so the matcher.Allowed scope check happens exactly once, here,
	// rather than relying on every current and future call site to
	// remember its own pre-filter -- found live (2026-09-29): several
	// callers (form-action-derived URLs in particular) fed this with NO
	// host check at all, meaning a page's own <form action="https://
	// totally-different-site.example/..."> (a payment gateway, an OAuth
	// provider, a completely unrelated third party) could become a real
	// nuclei -dast fuzzing target -- active vulnerability testing
	// against a site this scan was never authorized to touch. Some
	// callers (wayback, jsendpoints) already apply their own
	// matcher.Allowed check earlier for their own additional reasons
	// (deciding whether to also promote a newly-seen host, logging a
	// clear "off-target" reason inline); this backstop is a no-op for
	// those, since it re-confirms what they already filtered to true.
	addExtraTargets := func(urls ...string) {
		var filtered []string
		for _, u := range urls {
			if u == "" {
				continue
			}
			parsed, err := url.Parse(u)
			if err != nil || parsed.Hostname() == "" || !matcher.Allowed(parsed.Hostname()) {
				continue // out-of-scope host (an external site, or a subdomain SingleHostOnly excludes) -- never becomes a live vulnerability-scan target
			}
			filtered = append(filtered, u)
		}
		if len(filtered) == 0 {
			return
		}
		extraTargets.mu.Lock()
		extraTargets.items = append(extraTargets.items, filtered...)
		extraTargets.mu.Unlock()
		for _, u := range filtered {
			if err := o.st.AddScanTarget(ctx, scanID, u); err != nil {
				log.Printf("scan %s: persisting extra target %s: %v", scanID, u, err)
			}
		}
	}

	// corrBus is the cross-finding correlation engine (see
	// internal/correlate's own doc comment): nil unless the scan opted
	// in via EnableCredentialCorrelation, in which case every emit*
	// call below is a genuine no-op guard, not a silent behavior change
	// for scans that didn't ask for this more invasive testing.
	var corrBus *correlate.Bus
	if matcher.Scope().EnableCredentialCorrelation {
		corrBus = correlate.NewBus(
			func(source, title, severity, description, evidence, url string, exploited bool, rawRequest string) int64 {
				return o.persistFindingWithRequest(ctx, scanID, nil, source, title, severity, description, evidence, url, exploited, rawRequest)
			},
			func(id int64, severity, description, evidence string, exploited bool) {
				o.updateFindingResult(ctx, scanID, id, severity, description, evidence, exploited)
			},
			func(msg string) { o.logRaw(scanID, msg) },
		)
	}
	emitPageAsset := func(host, pageURL string) {
		if corrBus == nil || host == "" || pageURL == "" {
			return
		}
		corrBus.EmitAsset(ctx, correlate.AssetSignal{Host: host, URL: pageURL, Kind: correlate.KindPage})
	}
	emitAPIEndpointAsset := func(host, endpointURL string) {
		if corrBus == nil || host == "" || endpointURL == "" {
			return
		}
		corrBus.EmitAsset(ctx, correlate.AssetSignal{Host: host, URL: endpointURL, Kind: correlate.KindAPIEndpoint})
	}

	// Feeds the recon phase's own waybackURLs (see its doc comment for
	// why this couldn't just happen inline there) into hostPages -- so
	// every one of bbtool's own per-page checks tests these exactly
	// like a page found via the normal crawl -- and extraTargets (for
	// nuclei), grouped by each URL's own host.
	if len(waybackURLs) > 0 {
		safeWaybackURLs := make([]string, 0, len(waybackURLs))
		hostPages.mu.Lock()
		for _, raw := range waybackURLs {
			if authcrawl.IsDangerousURL(raw) {
				// A logout/delete/deactivate-shaped URL is exactly what an
				// authenticated crawl already refuses to navigate to (see
				// IsDangerousURL's own doc comment) -- the Wayback Machine
				// routinely archives a site's own "/logout" nav link, and
				// feeding it into hostPages/extraTargets would have the
				// per-page battery (or an authenticated nuclei request)
				// GET it with the scan's live session cookie, actually
				// logging the scan itself out.
				continue
			}
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				h := strings.ToLower(u.Hostname())
				if len(filterSinglePage(h, []string{raw})) == 0 {
					continue // single-page mode targets h, and raw isn't that page
				}
				hostPages.m[h] = append(hostPages.m[h], raw)
				emitPageAsset(h, raw)
				safeWaybackURLs = append(safeWaybackURLs, raw)
			}
		}
		hostPages.mu.Unlock()
		addExtraTargets(safeWaybackURLs...)
	}

	// appendNewStrings appends every entry of add not already present in
	// existing, preserving existing's order -- the plain de-dup pattern
	// mergeCrawlResult needs in more than one place below (each call
	// site had its own copy of this before being factored out here).
	appendNewStrings := func(existing, add []string) []string {
		seen := make(map[string]bool, len(existing))
		for _, s := range existing {
			seen[s] = true
		}
		for _, s := range add {
			if !seen[s] {
				seen[s] = true
				existing = append(existing, s)
			}
		}
		return existing
	}

	// Routes every persisted extra-target URL (loaded just above, before
	// appendNewStrings existed yet to use) back into hostPages, keyed by
	// its own hostname -- found live (2026-09-22): resuming past an
	// already-completed authcrawl phase left hostPages holding only that
	// host's bare homepage (reconstructProbedHost's own single seed),
	// even though the ENTIRE page set a completed crawl found was
	// sitting right here in scan_targets the whole time (every
	// mergeCrawlResult call below already persists result.Pages via
	// addExtraTargets, see its own doc comment) -- formchecks/uploadtest/
	// BOLA then only ever tested that one page for such a host, silently
	// losing coverage for everything else the crawl had actually found.
	// hostPages is only ever added to (never overwritten) everywhere
	// else it's touched, so restoring it here can't clobber anything a
	// later phase still adds for the same host.
	if len(persistedExtraTargets) > 0 {
		hostPages.mu.Lock()
		for _, raw := range persistedExtraTargets {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				h := strings.ToLower(u.Hostname())
				hostPages.m[h] = appendNewStrings(hostPages.m[h], []string{raw})
			}
		}
		hostPages.mu.Unlock()
	}

	// mergeCrawlResult folds one authcrawl.Crawl call's result into
	// every shared, host-keyed structure that feeds the rest of this
	// scan's testing -- extraTargets (nuclei), hostPages (the per-page
	// vulnerability battery: reflectedxss/storedxss/ssti/blindsqli/hpp/
	// ssrf/formchecks/uploadtest/...), hostScripts/hostScriptPages
	// (jslibs). Used both for a host's main, homepage-started crawl AND
	// (see hostDiscoverySeeds' own doc comment) for each additional
	// crawl started from a webenum-phase-discovered directory -- same
	// merge either way, so a page found by crawling INTO "/admin" gets
	// exactly the same downstream testing a page found from the
	// homepage crawl does.
	//
	// De-duplicates against what's already recorded for host: unlike
	// the single-Crawl-call case (internally de-duplicated already, via
	// Crawl's own visited/visitedScripts maps), a discovered directory
	// often links back to already-crawled pages (a shared header/nav),
	// so merging a second (or third, ...) Crawl call's result for the
	// same host without this would double up entries -- and, downstream,
	// double-test an already-tested page for no reason.
	mergeCrawlResult := func(host string, result authcrawl.CrawlResult) {
		// Single-page mode's real enforcement point: no matter which
		// Crawl call produced this result -- the main homepage-started
		// crawl, the plain-HTTP fallback, or a directory-recursion
		// crawl-into -- only the one page this scan is scoped to ever
		// survives into hostPages/extraTargets for that host.
		result.Pages = filterSinglePage(host, result.Pages, result.PopupPages...)

		// Scope enforcement, independent of (and in addition to)
		// addExtraTargets' own matcher.Allowed check just below --
		// found live (2026-09-29): authcrawl.Browser.Crawl's own
		// enqueue() keeps a SINGLE crawl call on one host (it rejects
		// any link whose host isn't effectiveHost), but effectiveHost
		// itself is deliberately re-based, once, to wherever this
		// host's own first page actually redirected to (see its own
		// doc comment in crawl.go -- needed for the ordinary apex<->www
		// case, or every link on a site that 301s bare-domain-to-www
		// would otherwise be rejected as "different host" forever).
		// FallbackLinkCrawl does the same thing for its own plain-HTTP
		// fallback pass. Neither of those functions has any scope
		// awareness of its own (crawl.go doesn't import internal/scope
		// at all), so if a host's very first page ever redirects
		// somewhere genuinely different -- not a www/apex variant of
		// itself, but a real third party (an SSO/identity provider, a
		// site that's changed hands, a hosting quirk) -- every link
		// Crawl treats as "internal" could actually all be on that
		// unrelated site instead, handing it hostPages' FULL active
		// battery (SSRF/XXE/cmdinjection/SQLi/stored-XSS/...), not just
		// nuclei's DAST pass. pageBelongsToHost keeps the same apex/www
		// tolerance the crawl needs to function.
		var inScopePages []string
		for _, pg := range result.Pages {
			if pageBelongsToHost(matcher, pg, host) {
				inScopePages = append(inScopePages, pg)
			} else {
				o.log(scanID, fmt.Sprintf("authcrawl: %s: dropping %s -- redirected/linked to a host outside this scan's scope, never tested", host, pg))
			}
		}
		result.Pages = inScopePages

		addExtraTargets(result.Pages...)

		hostPages.mu.Lock()
		hostPages.m[host] = appendNewStrings(hostPages.m[host], result.Pages)
		hostPages.mu.Unlock()
		if corrBus != nil {
			for _, pg := range result.Pages {
				emitPageAsset(host, pg)
			}
		}

		hostScripts.mu.Lock()
		hostScripts.m[host] = appendNewStrings(hostScripts.m[host], result.Scripts)
		hostScripts.mu.Unlock()

		hostScriptPages.mu.Lock()
		if hostScriptPages.m[host] == nil {
			hostScriptPages.m[host] = map[string][]string{}
		}
		for scriptURL, referencingPages := range result.ScriptPages {
			hostScriptPages.m[host][scriptURL] = appendNewStrings(hostScriptPages.m[host][scriptURL], referencingPages)
		}
		hostScriptPages.mu.Unlock()
	}

	// apiEndpoints accumulates every API endpoint known for this scan,
	// documented or not -- from the explicit APIDocsSource field below
	// (parsed unconditionally, regardless of resume phase, since it
	// doesn't depend on anything probe/webenum discovers), additively
	// from whatever webenum's own Swagger/OpenAPI auto-discovery finds
	// later (skipped on a resume past webenum, a known, accepted gap --
	// see [[project-next-steps]]), and additively again from
	// checkJSEndpoints' own jsendpoints.ExtractEndpoints call further
	// down -- a PUT/PATCH (or JSON-body POST) call mined straight out of
	// a JS bundle with no published schema anywhere at all, the
	// overwhelmingly common case for an ordinary app. apibola's BOLA-on-
	// APIs check (further down, alongside bolacheck) and blindsqli.
	// TestAPIEndpoint/reflectedxss.TestAPIEndpoint (the vuln loop) both
	// read whatever's here once the authcrawl phase's role logins are
	// available.
	// capturedMultipartUpload pairs a captured multipart/form-data
	// request's resolved endpoint (its real URL and HTTP method, as
	// actually observed) with its parsed apischema.MultipartUpload
	// shape (the file field + every other real field value) -- see
	// multipartUploadEndpoints' own doc comment for why this exists
	// alongside apiEndpoints rather than folded into it.
	type capturedMultipartUpload struct {
		URL, Method string
		Upload      apischema.MultipartUpload
	}
	var apiEndpoints struct {
		mu    sync.Mutex
		items []apischema.Endpoint
	}
	// harvestedCodes accumulates every coupon/promo/voucher code this
	// scan has discovered "for real" so far -- mined from a crawled
	// page's own marketing text (couponabuse.MineAdvertisedCodes, fed
	// from the formchecks pages loop further down) and/or actively
	// harvested from a newsletter/signup-shaped endpoint's own JSON
	// response (couponabuse.Test's own probe, fed from the eps block
	// further down). Shared across both so a code mined from page text
	// is available to the apischema-endpoint-driven replay test even
	// though the two live in different loops over the same host's data.
	var harvestedCodes struct {
		mu    sync.Mutex
		codes map[string]bool
	}
	harvestedCodes.codes = map[string]bool{}
	// multipartUploadEndpoints is apiEndpoints' counterpart for a
	// captured multipart/form-data request (apischema.FromRequest
	// itself only ever handles a JSON body -- see its own doc comment
	// -- so a captured file-upload submission would otherwise just be
	// silently dropped by addCapturedEndpoints below, exactly the real,
	// live-caught gap xxe.TestMultipartUpload (further down) exists to
	// close: discover the real upload endpoint + its real other-field
	// values by actually submitting a harmless file (authcrawl.
	// FillAndSubmitForms), then replay that exact shape with the file's
	// CONTENT swapped for a real XXE payload.
	var multipartUploadEndpoints struct {
		mu    sync.Mutex
		items []capturedMultipartUpload
	}
	apiBaseURL := "https://" + matcher.Scope().RootDomain
	if src := matcher.Scope().APIDocsSource; src != "" {
		if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
			if u, err := url.Parse(src); err == nil {
				apiBaseURL = u.Scheme + "://" + u.Host
			}
		}
		o.log(scanID, "apischema: parsing the provided API docs source")
		eps := apischema.FetchAndParse(ctx, client, src)
		if len(eps) == 0 {
			o.systemFinding(scanID, "Could not parse the provided API docs source",
				"The API base URL/Swagger URL/JSON given for this scan didn't parse into any documented endpoints -- "+
					"double-check it's a reachable Swagger/OpenAPI URL or valid JSON.")
			o.log(scanID, "apischema: the provided API docs source didn't yield any endpoints")
		} else {
			o.log(scanID, fmt.Sprintf("apischema: parsed %d endpoint(s) from the provided API docs source, adding fuzzable URLs to the vulnerability scan", len(eps)))
			apiEndpoints.items = append(apiEndpoints.items, eps...)
			addExtraTargets(apischema.FuzzableURLs(apiBaseURL, eps)...)
		}
	}

	// addCapturedEndpoints folds authcrawl's own passively-captured
	// browser traffic (see authcrawl.CapturedRequest's doc comment: an
	// XHR/Fetch call the live crawl's browser session actually made,
	// continued through to the real server completely unmodified) into
	// the SAME apiEndpoints accumulator the "documented" API-docs path
	// above feeds -- blindsqli/reflectedxss/ssrf/ssti's TestAPIEndpoint
	// (the vuln loop, further down) already reads from here, so this is
	// the one place real SPA backend traffic needs to be added for
	// every one of those modules to reach it, with zero changes to any
	// of them. Found live (2026-10-07, OWASP Juice Shop): with nothing
	// feeding this, every one of those modules had ZERO coverage of 37
	// real, authenticated, discovered pages, because a JS-rendered SPA
	// has no classic HTML <form> (what their OWN non-API Test() path
	// needs) and commonly no published API schema either.
	//
	// Scope-checked the same way mergeCrawlResult checks result.Pages
	// (pageBelongsToHost, not just the capture-time effectiveHost
	// filter authcrawl.Crawl already applies) -- the same "never let an
	// incidentally-observed third-party host become an injection-
	// testing target" discipline applied everywhere else a discovered
	// URL enters this scan.
	addCapturedEndpoints := func(host string, captured []authcrawl.CapturedRequest, isLoginSubmission, isRegistrationSubmission bool) {
		if len(captured) == 0 {
			return
		}
		added := 0
		for _, req := range captured {
			if !pageBelongsToHost(matcher, req.URL, host) {
				continue
			}
			if authcrawl.IsRealtimeTransportURL(req.URL) {
				// Found live (2026-10-13, OWASP Juice Shop): the
				// Socket.IO/SockJS transport-URL exclusion below (the
				// GET/HEAD->hostPages branch) was the only one of this
				// function's several branches that actually checked
				// IsRealtimeTransportURL -- a captured POST (Engine.IO's
				// own long-polling transport sends data via POST, not
				// just GET) reached FromRequest unchecked and became a
				// real "documented endpoint" every JSON-body-oriented
				// module (nosqli/protopollution/dataexposure/
				// errordisclosure/ratelimitcheck/promptinjection/
				// tokenpredict/...) then spent real testing budget on,
				// confirmed live as one of only 6 total entries in a
				// real scan's own "eps" list. Same bug CLASS as the
				// apiEndpoints.items append further down (ExtractEndpoints
				// loop) -- see that site's own fix for why a single
				// earlier guard not being applied project-wide is the
				// recurring shape of this mistake.
				continue
			}
			ep, ok := apischema.FromRequest(req.Method, req.URL, req.ContentType, req.Body, isLoginSubmission)
			if ok {
				ep.IsRegistrationSubmission = isRegistrationSubmission
				apiEndpoints.mu.Lock()
				apiEndpoints.items = append(apiEndpoints.items, ep)
				apiEndpoints.mu.Unlock()
				added++
				continue
			}
			// Not a JSON body FromRequest could parse -- try the
			// multipart/form-data shape instead (a captured file-upload
			// submission) before giving up on this request entirely.
			if upload, ok := apischema.ParseMultipartCapture(req.ContentType, req.Body); ok {
				multipartUploadEndpoints.mu.Lock()
				multipartUploadEndpoints.items = append(multipartUploadEndpoints.items, capturedMultipartUpload{URL: req.URL, Method: req.Method, Upload: upload})
				multipartUploadEndpoints.mu.Unlock()
				added++
				continue
			}
			// A GET/HEAD request has no JSON/form body FromRequest could
			// ever parse (by design -- see its own doc comment: "already
			// redundant with the ordinary query-string crawl-and-test
			// path"), but that assumption only holds if this URL actually
			// REACHES that path -- an XHR/Fetch call fired by in-page JS
			// (a search box's own live results/autocomplete call is the
			// overwhelmingly common real shape) is never a page the
			// crawler NAVIGATED to, so it never enters hostPages/pages
			// any other way at all. Without this, it was tested by
			// NEITHER path: FromRequest correctly declines it (nothing to
			// parse), and it was never a "page" either -- silently
			// invisible to blindsqli/reflectedxss/ssti/ssrf's own query-
			// param testing, no matter how real the endpoint is. Folding
			// it into hostPages here, the exact same way jsendpoints'
			// own discovered URLs already do (see that loop just above),
			// is what actually makes FromRequest's own assumption true
			// instead of a structural gap. Found live (2026-10-08): a
			// real, independently-confirmed SQL injection AND reflected
			// XSS pair on a GET-based product-search XHR endpoint (the
			// exact shape a search box's own live results call fires)
			// had zero coverage from either path -- see
			// [[project_juiceshop_generic_fixes_2026-10-08]] for the
			// research that surfaced this. IsDangerousURL excluded for
			// the identical reason jsendpoints' own loop excludes it: a
			// captured logout/account-deletion-shaped GET must never be
			// re-fetched with injected payloads later.
			if (strings.EqualFold(req.Method, http.MethodGet) || strings.EqualFold(req.Method, http.MethodHead)) &&
				!authcrawl.IsDangerousURL(req.URL) && !authcrawl.IsRealtimeTransportURL(req.URL) &&
				inScopeURL(matcher, req.URL) {
				// inScopeURL gate: a captured request can point at a third-
				// party OAuth/SSO/CDN host the login flow touched -- it must
				// never enter the per-page battery (addExtraTargets below has
				// its own scope check, but this hostPages write bypassed it).
				hostPages.mu.Lock()
				hostPages.m[host] = appendNewStrings(hostPages.m[host], []string{req.URL})
				hostPages.mu.Unlock()
				addExtraTargets(req.URL)
				added++
			}
		}
		if added > 0 {
			o.log(scanID, fmt.Sprintf("authcrawl: %s: captured %d real backend API request(s) from the live browser session, adding to the vulnerability scan's documented-endpoint testing", host, added))
		}
	}

	// cloudBucketsTested tracks every distinct cloud storage bucket/
	// container (AWS S3, GCS, Azure Blob) already checked this scan,
	// scan-wide rather than per-host -- the same bucket is often
	// referenced from multiple pages or subdomains (a shared CDN/asset
	// bucket), and it only needs testing once.
	cloudBucketsTested := struct {
		mu     sync.Mutex
		tested map[string]bool
	}{tested: map[string]bool{}}

	// cveLookupsTested dedupes cvematch NVD queries scan-wide by
	// "product@version" -- shared hosting infra commonly puts the
	// identical Server/X-Powered-By version on many hosts, and NVD's
	// unauthenticated rate limit (5 req/30s) makes redundant lookups
	// costly, not just wasteful. Also caps total distinct lookups for
	// the same reason.
	cveLookupsTested := struct {
		mu     sync.Mutex
		tested map[string]bool
	}{tested: map[string]bool{}}

	// checkCloudRefs scans content (a page or script body) for AWS
	// key leakage and cloud storage bucket references, persisting
	// findings under assetIDPtr/sourceURL. Safe to call repeatedly
	// with the same content from different phases -- bucket checks
	// dedupe scan-wide via cloudBucketsTested; key-leakage findings
	// aren't deduped (the same key found again is still worth its own
	// row against whichever page it was seen on).
	checkCloudRefs := func(content, sourceURL, rawReq string, assetIDPtr *int64) {
		for _, f := range cloudstorage.CheckAWSKeyLeakage(content, sourceURL, rawReq) {
			o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "cloudstorage:keys", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
		}
		for _, ref := range cloudstorage.DetectBucketRefs(content) {
			cloudBucketsTested.mu.Lock()
			already := cloudBucketsTested.tested[ref.Key()]
			cloudBucketsTested.tested[ref.Key()] = true
			cloudBucketsTested.mu.Unlock()
			if already {
				continue
			}
			o.log(scanID, "cloudstorage: found reference to "+ref.Provider+" bucket "+ref.Name+" (on "+sourceURL+"), checking exposure")
			for _, f := range cloudstorage.CheckBucketExposure(ctx, client, ref) {
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "cloudstorage", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
			}
			for _, f := range cloudstorage.CheckTLSEnforcement(ctx, client, ref) {
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "cloudstorage", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
			}
		}
	}

	// checkDeserialization scans content (a page or script body) for
	// Java/PHP/.NET serialization signatures -- passive, default-on,
	// same reasoning as checkCloudRefs.
	checkDeserialization := func(content, sourceURL, kind, rawReq string, assetIDPtr *int64) {
		for _, f := range deserialization.DetectSignatures(content, sourceURL, kind, rawReq) {
			o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "deserialization", f.Title, f.Severity, f.Description, f.Evidence, f.URL, false, f.RawRequest)
		}
	}

	// wsTested dedupes the WebSocket Origin-validation check scan-wide
	// (like cloudBucketsTested) -- the same endpoint is often referenced
	// from many pages.
	wsTested := struct {
		mu     sync.Mutex
		tested map[string]bool
	}{tested: map[string]bool{}}
	checkWebSockets := func(content, pageURL string, assetIDPtr *int64, hc *http.Client) {
		for _, wsURL := range wsscan.DetectWSURLs(content) {
			wsTested.mu.Lock()
			already := wsTested.tested[wsURL]
			wsTested.tested[wsURL] = true
			wsTested.mu.Unlock()
			if already {
				continue
			}
			o.log(scanID, "wsscan: found WebSocket endpoint "+wsURL+" (referenced on "+pageURL+"), checking Origin validation")
			for _, f := range wsscan.CheckOriginValidation(ctx, wsURL, originOf(pageURL), cookieHeaderForWS(hc, wsURL), matcher.Scope().EnableAggressiveExploit) {
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "wsscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
			}
		}
	}

	// oauthTested dedupes the OAuth authorize-URL checks scan-wide, same
	// reasoning as wsTested/cloudBucketsTested.
	oauthTested := struct {
		mu     sync.Mutex
		tested map[string]bool
	}{tested: map[string]bool{}}
	checkOAuth := func(content, pageURL, pageRawReq string, assetIDPtr *int64, hc *http.Client) {
		for _, authURL := range oauthscan.DetectAuthorizeURLs(content) {
			oauthTested.mu.Lock()
			already := oauthTested.tested[authURL]
			oauthTested.tested[authURL] = true
			oauthTested.mu.Unlock()
			if already {
				continue
			}
			o.log(scanID, "oauthscan: found OAuth authorization request at "+authURL+" (referenced on "+pageURL+")")
			for _, f := range oauthscan.AnalyzeAuthorizeURL(authURL, pageRawReq) {
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "oauthscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
			}
			if u, err := url.Parse(authURL); err == nil && matcher.Allowed(u.Hostname()) {
				o.log(scanID, "oauthscan: authorization endpoint "+u.Hostname()+" is in-scope, testing redirect_uri validation")
				for _, f := range oauthscan.CheckRedirectURIValidation(ctx, hc, authURL) {
					o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "oauthscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
				}
				// OIDC discovery hardening (PKCE "plain", ...), once per
				// authorization-server host -- the discovery doc is per-host,
				// not per-authorize-URL, so dedupe on hostname.
				oauthTested.mu.Lock()
				discoveryKey := "oidc-discovery|" + u.Hostname()
				discoveryAlready := oauthTested.tested[discoveryKey]
				oauthTested.tested[discoveryKey] = true
				oauthTested.mu.Unlock()
				if !discoveryAlready {
					for _, f := range oauthscan.CheckOIDCConfiguration(ctx, hc, authURL) {
						o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "oauthscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
					}
				}
			}
		}
	}

	// secretSeen dedupes checkSecrets findings by their exact evidence
	// (the "name = value" pair actually matched) across every page/JS
	// bundle in this scan -- same established pattern as oauthTested
	// just above. Found live (2026-10-02, slice.bank.in's help center):
	// a single shared template/widget constant (the same literal
	// `token = "c76d709cc3f74b9890edf4836533d42c"`, present identically
	// on every one of 264+ distinct help-center pages) produced 264+
	// separate "Possible hardcoded secret" findings -- the exact same
	// underlying value is overwhelming evidence it's a site-wide public
	// constant (a widget/analytics app key baked into a shared
	// template), not a per-page leaked credential, and even if it
	// somehow were real, reporting it 264 times adds nothing a human
	// reviewer needs that reporting it once doesn't.
	secretSeen := struct {
		mu   sync.Mutex
		seen map[string]bool
	}{seen: map[string]bool{}}
	// checkSecrets scans content (a page or JS bundle body) for
	// hardcoded credentials/tokens -- passive, default-on, same
	// reasoning as checkCloudRefs (which only ever looks for AWS keys
	// specifically; this is the general case). See secretscan's own
	// doc comment for why a Google API key/hardcoded JWT are reported
	// at an honest lower confidence than a confirmed vendor-token
	// secret, never as Exploited:true on their own.
	checkSecrets := func(content, sourceURL, sourceLabel, rawReq string, assetIDPtr *int64) {
		for _, f := range secretscan.Scan(content, sourceURL, sourceLabel, rawReq) {
			secretSeen.mu.Lock()
			dup := secretSeen.seen[f.Evidence]
			secretSeen.seen[f.Evidence] = true
			secretSeen.mu.Unlock()
			if dup {
				continue
			}
			o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "secretscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
		}
		// Feeds internal/correlate (see its own doc comment): every
		// distinct, provider-typed credential this content carries gets a
		// chance to be actively reused elsewhere in the scan -- turning
		// this passive "secret found" into a confirmed "secret grants
		// real access" wherever that's genuinely reproducible. Only runs
		// when the scan opted in (EnableCredentialCorrelation): unlike
		// the always-on passive detection above, this issues real login
		// attempts/forged-auth replays using material this scan itself
		// recovered.
		if corrBus != nil {
			host := ""
			if u, err := url.Parse(sourceURL); err == nil {
				host = strings.ToLower(u.Hostname())
			}
			for _, cred := range httpcheck.ExtractReusableCredentials(content) {
				corrBus.EmitSecret(ctx, correlate.SecretSignal{
					Host: host, SourceURL: sourceURL, Provider: cred.Provider,
					Value: cred.Value, Username: cred.Username, TenantID: cred.TenantID, Snippet: cred.Snippet,
				})
			}
		}
	}

	// jsEndpointsTested dedupes mined-endpoint URLs scan-wide -- the
	// same endpoint constant is frequently referenced from many
	// bundled scripts.
	jsEndpointsTested := struct {
		mu     sync.Mutex
		tested map[string]bool
	}{tested: map[string]bool{}}

	// jsEndpointsByHost collects every endpoint checkJSEndpoints mines
	// (across every script on this host), purely so the scan can hand
	// the user back an actual visible list of them -- found live
	// (2026-10-01, a real target): checkJSEndpoints correctly mined
	// dozens of real `/api/pwa/...` endpoints straight out of the real
	// bundle, but NONE of them were ever surfaced anywhere a user could
	// see -- only silently folded into hostPages/addExtraTargets to
	// widen the vulnerability battery's own test surface, with the only
	// trace being a scan_logs line. "Referencing an endpoint isn't a
	// bug" is true and is why this was never meant to be a per-endpoint
	// vulnerability finding, but the full discovered API surface IS
	// itself real, actionable bug-bounty recon value on its own (the
	// whole point of mining a JS bundle for hidden endpoints in the
	// first place) -- so it now gets reported, once per host, as its
	// own Info-severity "the account to review" summary finding, not
	// buried in a log line.
	jsEndpointsByHost := struct {
		mu  sync.Mutex
		eps map[string][]string
	}{eps: map[string][]string{}}

	// hostJSLibs accumulates every library+exact-version identified
	// inside a host's JS bundles (jslibs.DetectLibraries), regardless of
	// whether any KNOWN vulnerability affects that version. Two reasons
	// this is kept separately rather than folded into the jslibs finding
	// loop: (1) it feeds the host's tech fingerprint so the Tech column/
	// report shows the EXACT version (e.g. "Next.js 13.5.6"), which a
	// bare X-Powered-By header never carries; (2) it's correlated
	// against live CVE data via cvematch below -- found live
	// (citytechinnsg.com, Next.js 13.5.6 / CVE-2025-29927): the version
	// only lives in the bundle, so header-only and webanalyze-only CVE
	// correlation never saw it at all.
	hostJSLibs := struct {
		mu   sync.Mutex
		libs map[string][]jslibs.LibVersion
	}{libs: map[string][]jslibs.LibVersion{}}

	// jsEndpointsWithMethodTested is jsEndpointsTested's counterpart for
	// checkJSEndpoints' own ExtractEndpoints call further down, keyed by
	// METHOD+URL rather than URL alone -- the same URL called with two
	// different methods (a GET to list, a PUT to update) are two
	// distinct, both-worth-testing endpoints, not a duplicate, so a
	// bare-URL key here would wrongly suppress the second one.
	jsEndpointsWithMethodTested := struct {
		mu     sync.Mutex
		tested map[string]bool
	}{tested: map[string]bool{}}

	// checkJSEndpoints mines content (a JS bundle body) for hidden API
	// endpoints referenced via fetch()/axios/jQuery.ajax/XHR calls or
	// endpoint-base constants -- see jsendpoints' own doc comment. Never
	// a finding on its own (referencing an endpoint isn't a bug); every
	// newly-discovered in-scope endpoint is folded directly into
	// hostPages AND addExtraTargets, so whatever real vulnerability it
	// has gets caught by bbtool's own normal per-page battery, the same
	// "widen the surface, let the existing checks do the finding"
	// pattern Wayback URL mining already uses (see its own hostPages
	// write for the identical reasoning). This block (the jslibs/script
	// pass) runs strictly AFTER the authcrawl phase's own per-host
	// crawl loop has already finished for every host, so a plain
	// addDiscoverySeed here would never be read again -- writing
	// straight into hostPages.m works because the formchecks loop right
	// below (the one that actually runs ssrf/xxe/cmdinjection/storedxss/
	// etc.) re-reads hostPages.m[p.host] FRESH for each host, after this
	// block has already run.
	checkJSEndpoints := func(content, scriptURL string) {
		// epMethodsByURL maps a URL to every HTTP method
		// jsendpoints.ExtractEndpoints could actually DETERMINE for it
		// from a real call shape (fetch's own method option, axios's own
		// verb-helper name, $.ajax's method field, XHR.open's own
		// explicit first argument) -- a URL can legitimately answer to
		// more than one (GET to list, POST to create). Found live
		// (2026-10-01, a real target): the user-visible endpoint summary
		// below used to hardcode every single URL as "GET", including
		// ones a real browser only ever calls with POST (login, change_
		// password) -- jsendpoints.Extract (looped below) only ever
		// recovers a bare URL, NEVER a method, so labeling every one of
		// its results "GET" was always a confident guess dressed up as
		// a finding, not an actual observation. This map is this
		// package's ONLY source of real, observed method information,
		// and is now the ONLY thing the summary below trusts for a
		// method label.
		epMethodsByURL := map[string][]string{}
		for _, ep := range jsendpoints.ExtractEndpoints(content, scriptURL) {
			epMethodsByURL[ep.URL] = append(epMethodsByURL[ep.URL], ep.Method)
		}

		for _, epURL := range jsendpoints.Extract(content, scriptURL) {
			u, err := url.Parse(epURL)
			if err != nil || !matcher.Allowed(u.Hostname()) {
				continue // off-target endpoint (e.g. a 3rd-party API base URL bundled in) -- never test out of scope
			}
			if authcrawl.IsDangerousURL(epURL) {
				// A JS bundle's own logout button is commonly wired to a
				// fetch('/api/.../logout')-shaped call -- see
				// IsDangerousURL's own doc comment for why feeding that
				// into hostPages/extraTargets would actually log the
				// scan's own session out.
				continue
			}
			if authcrawl.IsRealtimeTransportURL(epURL) {
				// A Socket.IO/SockJS client bundle's own source commonly
				// contains its transport path as a literal string (the
				// library building its own handshake URL) -- see
				// IsRealtimeTransportURL's own doc comment for why this
				// is never real application surface worth a full battery.
				continue
			}
			jsEndpointsTested.mu.Lock()
			already := jsEndpointsTested.tested[epURL]
			jsEndpointsTested.tested[epURL] = true
			jsEndpointsTested.mu.Unlock()
			if already {
				continue
			}
			if !inScopeURL(matcher, epURL) {
				continue // a JS-referenced endpoint on a third-party host -- never add it to the test battery
			}
			o.log(scanID, "jsendpoints: found API endpoint "+epURL+" referenced in "+scriptURL+", adding to scan targets")
			addExtraTargets(epURL)
			hostPages.mu.Lock()
			hostPages.m[u.Hostname()] = appendNewStrings(hostPages.m[u.Hostname()], []string{epURL})
			hostPages.mu.Unlock()
			jsEndpointsByHost.mu.Lock()
			if methods := epMethodsByURL[epURL]; len(methods) > 0 {
				for _, m := range methods {
					jsEndpointsByHost.eps[u.Hostname()] = append(jsEndpointsByHost.eps[u.Hostname()], m+" "+epURL)
				}
			} else {
				// This URL was found ONLY via Extract's own
				// bareAPIPathRe (an endpoint-base CONSTANT, e.g. `const
				// API_BASE = "/api/v2"`, never itself a call site) --
				// genuinely no method was ever OBSERVED for it from the
				// JS source alone. Rather than leaving it as a dead-end
				// "UNKNOWN" label, actually ask the live target: probe
				// it with every common method and see whether one
				// produces a response genuinely unlike the rest (see
				// detectEndpointMethod's own doc comment). Only when
				// the live target itself can't tell them apart either
				// does this fall back to "UNKNOWN".
				detected := detectEndpointMethod(ctx, client, epURL)
				if len(detected) == 0 {
					jsEndpointsByHost.eps[u.Hostname()] = append(jsEndpointsByHost.eps[u.Hostname()], "UNKNOWN "+epURL)
				} else {
					for _, m := range detected {
						jsEndpointsByHost.eps[u.Hostname()] = append(jsEndpointsByHost.eps[u.Hostname()], m+" "+epURL)
					}
					// Found live (2026-10-13, OWASP Juice Shop): a
					// live-DETECTED non-GET method used to go ONLY into
					// jsEndpointsByHost -- the user-visible endpoint
					// summary -- and never into apiEndpoints.items, the
					// actual list nosqli/protopollution/openredirect/
					// dataexposure/errordisclosure/ratelimitcheck/
					// promptinjection/tokenpredict's TestAPIEndpoint loop
					// (further down, scan.go's own "eps" variable) reads
					// from. A bare-constant-referenced endpoint with no
					// observable call-site verb (no JS source method to
					// feed epMethodsByURL at all, exactly why this branch
					// runs) is also, structurally, one this package has
					// the LEAST independent evidence about from static
					// analysis alone -- the live probe is the only signal
					// that ever existed for it, so dropping that signal
					// here, rather than forwarding it, meant real POST
					// endpoints like Juice Shop's /rest/chat (a chatbot --
					// promptinjection's exact intended target),
					// /rest/continue-code* (tokenpredict's exact intended
					// target), and /api/Users (dataexposure's exact
					// intended target) were discovered, GET-battery-tested
					// via hostPages above, yet INVISIBLE to every single
					// one of those JSON-body-oriented modules -- starving
					// them of the very endpoints they exist to test,
					// confirmed live: this scan's "eps" list had only 6
					// entries total for a target with 39+ real API paths.
					// Mirrors the sibling ExtractEndpoints loop just below
					// (ep.Method directly observed from a call site) --
					// same apiEndpoints.items shape, just sourced from the
					// live probe instead of static JS analysis.
					for _, m := range detected {
						if m == "" || m == http.MethodGet || m == http.MethodHead {
							continue // already covered via hostPages' normal GET page battery
						}
						var params []apischema.Param
						for name := range u.Query() {
							params = append(params, apischema.Param{Name: name, In: "query"})
						}
						bareURL := *u
						bareURL.RawQuery = ""
						apiEndpoints.mu.Lock()
						apiEndpoints.items = append(apiEndpoints.items, apischema.Endpoint{Path: bareURL.String(), Method: m, Params: params})
						apiEndpoints.mu.Unlock()
					}
				}
			}
			jsEndpointsByHost.mu.Unlock()
			// A JS-mined endpoint is exactly what KindAPIEndpoint is for --
			// see EmitAsset's own doc comment for why this is what makes a
			// secret found BEFORE this endpoint was ever discovered still
			// get tried against it now.
			emitAPIEndpointAsset(u.Hostname(), epURL)
		}

		// PUT/PATCH (or JSON-body POST) calls this same script makes --
		// jsendpoints.Extract above only ever recovers a bare URL,
		// which the normal per-page GET-based battery above already
		// covers via hostPages; a call whose real method ISN'T GET
		// needs its own method+JSON-body-aware request shape (see
		// blindsqli.TestAPIEndpoint/reflectedxss.TestAPIEndpoint's own
		// doc comments for why: a native HTML <form> element, and a
		// plain GET request, can never reach a raw JSON PUT/PATCH body
		// field at all). Found live (2026-09-25): a trainer app's own
		// author asked point-blank whether bbtool tests PUT/PATCH
		// bodies for SQLi/XSS -- schema-documented ones now do (see
		// apiEndpoints' own doc comment), but an ordinary app calling
		// its own undocumented endpoint straight from JS, with no
		// OpenAPI/Swagger/Postman schema published anywhere, needed
		// this second source too.
		for _, ep := range jsendpoints.ExtractEndpoints(content, scriptURL) {
			if ep.Method == "" || ep.Method == http.MethodGet {
				continue // already covered above via jsendpoints.Extract feeding hostPages' normal GET page battery
			}
			u, err := url.Parse(ep.URL)
			if err != nil || !matcher.Allowed(u.Hostname()) {
				continue // off-target endpoint -- never test out of scope
			}
			if authcrawl.IsDangerousURL(ep.URL) {
				continue // see the identical guard above -- a mined logout/destructive call
			}
			if authcrawl.IsRealtimeTransportURL(ep.URL) {
				continue // see the identical guard above -- never real application surface worth a full battery
			}
			key := ep.Method + " " + ep.URL
			jsEndpointsWithMethodTested.mu.Lock()
			already := jsEndpointsWithMethodTested.tested[key]
			jsEndpointsWithMethodTested.tested[key] = true
			jsEndpointsWithMethodTested.mu.Unlock()
			if already {
				continue
			}
			o.log(scanID, fmt.Sprintf("jsendpoints: found %s API endpoint %s referenced in %s (no published schema), adding to SQLi/XSS testing", ep.Method, ep.URL, scriptURL))
			// jsEndpointsByHost (the user-visible endpoint summary) is
			// already populated above, from epMethodsByURL -- which is
			// built from this exact same jsendpoints.ExtractEndpoints
			// call, so every non-GET method found here was already
			// recorded there with its real method label; appending
			// again here would only add an exact duplicate.
			var params []apischema.Param
			for name := range u.Query() {
				params = append(params, apischema.Param{Name: name, In: "query"})
			}
			u.RawQuery = ""
			apiEndpoints.mu.Lock()
			apiEndpoints.items = append(apiEndpoints.items, apischema.Endpoint{Path: u.String(), Method: ep.Method, Params: params, BodyFields: ep.BodyFields})
			apiEndpoints.mu.Unlock()
			emitAPIEndpointAsset(u.Hostname(), ep.URL)
		}
	}

	// autoSqlmapSem bounds how many automatic sqlmap hand-to-hand runs
	// can execute concurrently for THIS scan -- sqlmap is a genuinely
	// heavy subprocess (many real HTTP requests, up to sqlmap.runTimeout
	// each), and a host with many confirmed injection points firing all
	// of them at once would be a real resource/noise problem, the same
	// bounded-pool reasoning every other concurrent operation in this
	// file already follows.
	const maxConcurrentAutoSqlmap = 2
	autoSqlmapSem := make(chan struct{}, maxConcurrentAutoSqlmap)

	// triggerAutoSqlmap fires the moment blindsqli confirms a real SQL
	// injection (Exploited:true, a capturable raw request, and a named
	// query-parameter/field -- see blindsqli.ExtractParamName's own doc
	// comment for why a URL-path-segment finding is never eligible)
	// -- requested directly by the user after a hand-to-hand exploit
	// attempt on produccionvegetalunrc.org silently failed with an
	// unhelpful "exit status 1" (see sqlmap.extractFailureReason's own
	// doc comment for that fix): sqlmap should run automatically, in
	// the background, for every confirmed injection, on every scan, not
	// wait for a manual button click.
	//
	// Runs on its own goroutine against context.Background() (survives
	// scan cancellation/completion, identical to the manual HtoH-E
	// button's own runSqlmapExploit in internal/api) so it never blocks
	// or slows down the rest of THIS scan, which keeps running
	// everything else concurrently. CRITICAL, permanent rule (see
	// sqlmap's own package doc comment): never passes --dump -- only
	// --banner/--current-db/--current-user, real proof of database
	// access without ever reading a row of the target's actual data.
	//
	// The result is embedded directly into the SAME finding row
	// (updateFindingResult) rather than creating a second, disconnected
	// row -- explicitly requested: "jis row mein who sql injection aaya
	// hai waha per ye result update ho jaaye." A negative/erroring
	// sqlmap outcome NEVER downgrades or overwrites the original,
	// already-confirmed finding -- only a genuinely stronger result (an
	// independent re-confirmation, optionally with real current-db/
	// current-user access) enriches it further.
	// cred.Username == "" (the zero value, for any caller with no
	// credential for this host -- e.g. an unauthenticated finding)
	// means triggerAutoSqlmap below just skips the relogin retry
	// entirely, same as if LooksLikeAuthFailure never fired.
	triggerAutoSqlmap := func(findingID int64, f blindsqli.Finding, baseURL string, cred scope.AuthCredential) {
		paramName, ok := autoSqlmapEligible(findingID, f, sqlmap.Available())
		if !ok {
			return
		}
		o.wg.Add(1)
		go func() {
			defer o.wg.Done()
			autoSqlmapSem <- struct{}{}
			defer func() { <-autoSqlmapSem }()

			useHTTPS := false
			if u, err := url.Parse(f.URL); err == nil {
				useHTTPS = u.Scheme == "https"
			}
			bgCtx := context.Background()
			o.log(scanID, fmt.Sprintf("sqlmap: auto-exploit: starting hand-to-hand SQL injection exploitation for finding #%d (parameter %s)", findingID, paramName))
			res, err := sqlmap.Run(bgCtx, f.RawRequest, paramName, useHTTPS, f.TrueStatusCode, true, func(msg string) {
				o.log(scanID, "sqlmap: auto-exploit: "+msg)
			})

			// A captured RawRequest is a frozen snapshot of whatever
			// session was live at confirmation time -- if THIS host's
			// authhardening (runAuthHardenTests, deliberately the LAST
			// authenticated check) real-logged the session out in the
			// meantime (or it simply expired), sqlmap's replay of that
			// now-stale request fails with a 401 having never reached
			// its own injection tests at all. Found live (2026-10-07,
			// OWASP Juice Shop): a real, independently-confirmed boolean-
			// blind SQLi in the login endpoint's own email field --
			// sqlmap gave up with exactly this 401, even though the
			// injection itself was never in question. One single relogin
			// + retry, not a loop: if the fresh session ALSO 401s,
			// something else is wrong and repeating won't fix it.
			if err != nil && sqlmap.LooksLikeAuthFailure(err) && cred.Username != "" {
				o.log(scanID, fmt.Sprintf("sqlmap: auto-exploit: finding #%d -- the captured session looks like it expired (got a 401) -- logging back in and retrying once with a fresh session", findingID))
				// A fresh, one-off, throwaway browser just for this single
				// relogin -- the SAME pattern resumeReloginAlreadyCrawledHosts'
				// own reloginBrowser already uses for an identical "need to
				// log in again, outside the main per-host crawl's own
				// browser lifetime" situation. maxTabs=1: this never does
				// more than the one login it was launched for.
				retryBrowser, launchErr := authcrawl.Launch(bgCtx, 1, false)
				if launchErr != nil {
					o.log(scanID, fmt.Sprintf("sqlmap: auto-exploit: finding #%d -- couldn't launch a browser to relogin (%v), giving up", findingID, launchErr))
				} else {
					relogin := retryBrowser.Login(bgCtx, baseURL, cred.Username, cred.Password, cred.LoginURL)
					retryBrowser.Close()
					if !relogin.Success {
						o.log(scanID, fmt.Sprintf("sqlmap: auto-exploit: finding #%d -- relogin attempt failed (%s), giving up", findingID, relogin.Reason))
					} else if refreshed, ok := sqlmap.ReplaceCookies(f.RawRequest, relogin.Cookies); ok {
						res, err = sqlmap.Run(bgCtx, refreshed, paramName, useHTTPS, f.TrueStatusCode, true, func(msg string) {
							o.log(scanID, "sqlmap: auto-exploit (after relogin): "+msg)
						})
					} else {
						o.log(scanID, fmt.Sprintf("sqlmap: auto-exploit: finding #%d -- relogin succeeded but couldn't rebuild the captured request with the fresh session, giving up", findingID))
					}
				}
			}

			_, severity, description, evidence, exploited := sqlmap.DescribeResult(res, err)
			if !exploited {
				o.log(scanID, fmt.Sprintf("sqlmap: auto-exploit: finding #%d -- %s", findingID, description))
				return
			}
			o.updateFindingResult(bgCtx, scanID, findingID, severity, combineAutoSqlmapDescription(f.Description, description), evidence, true)
		}()
	}

	// autoWPPluginSem bounds concurrent native WordPress-plugin-CVE
	// auto-exploit attempts for THIS scan, same reasoning as
	// autoSqlmapSem above.
	const maxConcurrentAutoWPPlugin = 2
	autoWPPluginSem := make(chan struct{}, maxConcurrentAutoWPPlugin)

	// triggerAutoWPPluginExploit fires the moment a wpscan finding
	// matches one of wpplugincve's curated, hand-built CVE exploiters
	// (see that package's own doc comment for why this catalog is
	// small and deliberately excludes arbitrary third-party exploit
	// code) -- requested directly by the user: every wpscan-reported
	// vulnerability should be actively exploited against its own
	// domain, with the result embedded into the SAME finding row, the
	// same "jis row mein vulnerability aayi hai waha per result update
	// ho jaaye" pattern already established for blindsqli/sqlmap. Runs
	// on its own goroutine against context.Background() so it never
	// blocks or slows down the rest of this scan. A no-match or
	// no-confirmation outcome NEVER alters the original wpscan finding
	// -- only a genuine, independently-confirmed exploit enriches it
	// further, per this project's permanent no-false-positives rule.
	//
	// wpplugincve's own catalog is deliberately tiny (4 CVEs total, see
	// its doc comment) -- the overwhelming majority of wpscan's CVE
	// findings have no native exploiter and never will (many require
	// an authenticated Contributor+/Admin session bbtool doesn't have,
	// or are CSRF/logic bugs with no standalone remote-exploit form).
	// Rather than leave those with nothing but a "not exploitable"
	// message, this same goroutine also cross-references cvematch's
	// own real NVD/trickest/ExploitDB PoC research (poc.go) against
	// every CVE ID this finding actually carries -- giving each one a
	// real, independently-verifiable public PoC/exploit-db reference
	// to follow up on by hand, the same standard cvematch already
	// holds itself to elsewhere (correlation/reference-surfacing only,
	// bbtool never downloads or runs a third-party exploit itself).
	// Both enrichments are folded into ONE updateFindingResult call so
	// a real wpplugincve exploit result can never be raced/clobbered
	// by the PoC-research half finishing second.
	triggerAutoWPPluginExploit := func(findingID int64, f wpscan.Finding, siteRoot string) {
		if findingID == 0 || !strings.HasPrefix(f.Description, "wpscan matched a known vulnerability against") {
			return
		}
		o.wg.Add(1)
		go func() {
			defer o.wg.Done()
			autoWPPluginSem <- struct{}{}
			defer func() { <-autoWPPluginSem }()

			bgCtx := context.Background()
			description, evidence, severity, exploited, changed := f.Description, f.Evidence, f.Severity, false, false
			attemptedNote := false

			if result, ok := wpplugincve.MatchAndRun(bgCtx, siteRoot, f.Description, f.Evidence); ok {
				o.log(scanID, fmt.Sprintf("wpplugincve: auto-exploit: finding #%d -- %s", findingID, result.Title))
				switch {
				case result.Exploited:
					description += "\n\nNative CVE exploit attempt: [" + result.ConfirmabilityTier + "] " + result.Description
					if result.Evidence != "" {
						evidence += "\n\n" + result.Evidence
					}
					severity, exploited, changed = result.Severity, true, true
				case result.ConfirmabilityTier == wpplugincve.TierExploitablePrimitive:
					// The vulnerable code path was proven real and reachable
					// (a differential signature, a live endpoint only the
					// real plugin code answers, ...) but bbtool deliberately
					// stopped short of independently witnessing the actual
					// impact -- either doing so would require a destructive/
					// irreversible action (see wpplugincve's own doc
					// comment) or the vulnerable operation happens on a
					// later request/session bbtool has no way to reach
					// unauthenticated (the same restraint
					// internal/modules/deserialization's own
					// ProbeJBossInvoker already holds itself to). This is
					// materially stronger evidence than a plain "attempted,
					// blocked" note, so it adopts the entry's own severity
					// assessment too -- but Exploited stays false; only an
					// entry that sets Exploited=true ever upgrades that.
					description += "\n\nNative CVE exploit attempt: [exploitable-primitive, not fully exploited] " + result.Description
					if result.Evidence != "" {
						evidence += "\n\n" + result.Evidence
					}
					severity, changed = result.Severity, true
				case result.Description != "":
					// A live, non-destructive exploit attempt genuinely ran
					// against this real target for this exact CVE but wasn't
					// confirmed (a WAF blocked the request, an auth wall
					// rejected it, ...) -- surfaced as an honest "attempted"
					// note rather than staying silent, per explicit user
					// request that every wpscan-matched CVE at least says
					// whether bbtool tried and, if so, why it didn't work.
					description += "\n\nNative CVE exploit attempt (not confirmed): " + result.Description
					changed, attemptedNote = true, true
				}
			}

			allCVEs := wpplugincve.ExtractCVEs(f.Evidence)

			// nuclei CVE-template auto-fire: wpplugincve's own native
			// catalog above is deliberately tiny (hand-verified Go code
			// per CVE, see that package's doc comment) -- for every
			// OTHER CVE this finding names, check whether nuclei's own
			// official, community-maintained template corpus has an
			// entry tagged with that exact CVE ID and, if so, run ONLY
			// that one template against this exact host. Skipped
			// entirely once wpplugincve already confirmed real
			// exploitation above (a hand-verified native technique is
			// the higher-trust result when both exist) -- requested
			// directly by the user so future scans get broad
			// auto-exploit coverage across wpscan's full CVE surface,
			// not just the handful of plugins wpplugincve knows natively.
			if !exploited {
				for _, cve := range allCVEs {
					nucCtx, cancel := context.WithTimeout(bgCtx, 3*time.Minute)
					nf, ok := nuclei.RunCVETemplate(nucCtx, siteRoot, cve)
					cancel()
					if !ok {
						continue
					}
					o.log(scanID, fmt.Sprintf("nuclei: auto-exploit: finding #%d -- %s template confirmed (%s)", findingID, cve, nf.TemplateID))
					description += fmt.Sprintf("\n\nNative CVE exploit attempt: nuclei's own official template %q "+
						"(tagged %s) independently confirmed this vulnerability against %s.", nf.TemplateID, cve, siteRoot)
					if nf.MatchedAt != "" {
						evidence += fmt.Sprintf("\n\nnuclei template %s matched at %s", nf.TemplateID, nf.MatchedAt)
					}
					severity, exploited, changed = nf.Severity, true, true
					break // one confirmed template is enough; don't keep firing more against the same host
				}
			}

			if len(allCVEs) > 0 {
				cves := allCVEs
				// Bounded to 2 -- some wpscan findings bundle several
				// CVE IDs into one finding (e.g. "WPML < 3.1.9 -
				// Multiple Vulnerabilities" carries 3); researching
				// every one is diminishing return and multiplies
				// outbound NVD/GitHub/GitLab requests for a scan with
				// hundreds of wpscan CVE findings.
				if len(cves) > 2 {
					cves = cves[:2]
				}
				var lines []string
				for _, cve := range cves {
					for _, r := range cvematch.ResearchPoCs(bgCtx, nil, cve, func(msg string) { o.log(scanID, "cvematch: "+msg) }) {
						line := fmt.Sprintf("[%s] %s: %s", cve, r.Source, r.URL)
						if r.Note != "" {
							line += " (" + r.Note + ")"
						}
						lines = append(lines, line)
					}
				}
				if len(lines) > 0 {
					o.log(scanID, fmt.Sprintf("cvematch: finding #%d -- found %d real PoC reference(s)", findingID, len(lines)))
					evidence += "\n\nResearched PoC references (trickest/cve, ExploitDB -- verify manually, bbtool never runs these):\n  " + strings.Join(lines, "\n  ")
					changed = true
				} else if !exploited && !attemptedNote {
					description += "\n\nWhy this wasn't auto-exploited: " + wpscanUnexploitableReason(f.Title)
					changed = true
				}
			} else if !exploited && !attemptedNote {
				// No CVE ID at all to research a PoC against (a small
				// minority of wpscan's own vulnerability entries carry no
				// CVE, only a wpvulndb reference) -- still give a reason
				// rather than silence.
				description += "\n\nWhy this wasn't auto-exploited: " + wpscanUnexploitableReason(f.Title)
				changed = true
			}

			if changed {
				o.updateFindingResult(bgCtx, scanID, findingID, severity, description, evidence, exploited)
			}
		}()
	}

	// reconstructProbedHost rebuilds every in-memory map a live probe of
	// a's host would have populated, straight from its already-persisted
	// asset row -- used both by a resumed scan that skips this WHOLE
	// phase (it was already fully completed) and, per-host, by a
	// resumed scan that was interrupted PARTWAY through it (see
	// CompletedHostsForPhase below): either way, an already-probed host
	// must never be re-probed for nothing, just have its results handed
	// back to every later phase exactly like a fresh probe would.
	reconstructProbedHost := func(a store.Asset) {
		assetID := a.ID
		assetIDs.mu.Lock()
		assetIDs.m[a.Subdomain] = assetID
		assetIDs.mu.Unlock()

		var tech []string
		_ = json.Unmarshal([]byte(a.TechJSON), &tech)
		hostTech.mu.Lock()
		hostTech.m[a.Subdomain] = tech
		hostTech.mu.Unlock()

		if a.ResolvedIPs != "" {
			hostIPs.mu.Lock()
			hostIPs.m[a.Subdomain] = strings.Split(a.ResolvedIPs, ", ")[0]
			hostIPs.mu.Unlock()
		}

		// A live host's http_status/final_url are only ever set
		// together, in the same code path below -- so a nonzero
		// status is as reliable a "was this host live" signal as
		// the probe.Result.Live bool itself, without needing to
		// have persisted that bool separately.
		if a.HTTPStatus != 0 {
			scheme := "https"
			if u, err := url.Parse(a.FinalURL); err == nil && u.Scheme != "" {
				scheme = u.Scheme
			}
			hostIPs.mu.Lock()
			ip := hostIPs.m[a.Subdomain]
			hostIPs.mu.Unlock()
			res := probe.Result{
				Host: a.Subdomain, IPs: []string{ip}, Live: true,
				Scheme: scheme, FinalURL: a.FinalURL, StatusCode: a.HTTPStatus, Title: a.Title,
			}
			// Re-check the same out-of-scope signal a resumed scan's
			// original probe pass would already have applied -- this
			// reconstructed Result never had Cookies/Headers to begin
			// with, but the Title/FinalURL-based signals (the vast
			// majority of matches) still work identically here.
			if skip, _ := outofscope.Detect(res); !skip {
				liveHosts.mu.Lock()
				liveHosts.items = append(liveHosts.items, probeResult{host: a.Subdomain, res: res})
				liveHosts.mu.Unlock()

				// appendNewStrings, not a plain overwrite: a.Subdomain may
				// already have wayback-discovered URLs seeded into
				// hostPages during recon (see waybackURLs' own doc
				// comment) -- overwriting here would silently throw all
				// of them away, meaning the formchecks/uploadtest per-page
				// battery (SSTI/XSS/SQLi/SSRF/business-logic/... -- see
				// hostPages.m's own consumers) would NEVER actually run
				// against a single Wayback-Machine-discovered URL, only
				// nuclei would (via the separate extraTargets list).
				// inScopeURL gate: a host whose probe FOLLOWED an off-site
				// redirect (e.g. an in-scope host that just 302s to a
				// third-party OAuth/SSO login) has a FinalURL on that other
				// host -- never seed the per-page battery with it; the host's
				// own in-scope pages still arrive via persistedExtraTargets.
				if inScopeURL(matcher, a.FinalURL) {
					hostPages.mu.Lock()
					hostPages.m[a.Subdomain] = appendNewStrings(hostPages.m[a.Subdomain], filterSinglePage(a.Subdomain, []string{a.FinalURL}))
					hostPages.mu.Unlock()
				}

				if hostIsWordPress(res, tech) {
					wpHosts.mu.Lock()
					wpHosts.items = append(wpHosts.items, probeResult{host: a.Subdomain, res: res})
					wpHosts.mu.Unlock()
				}
			}
		}
	}

	if resumeIdx <= phaseIndex(PhaseProbe) {
		o.setPhase(ctx, scanID, PhaseProbe)

		// Per-host resume: a scan interrupted partway through probing
		// (say, 40 of 90 hosts already probed) restarted this ENTIRE
		// phase from host 1 before this -- silently re-probing every
		// already-finished host from scratch, along with its webanalyze/
		// cvematch/tlscheck/takeover work. Same fix, same mechanism, as
		// authcrawl's own MarkHostPhaseDone/CompletedHostsForPhase.
		alreadyProbed, err := o.st.CompletedHostsForPhase(ctx, scanID, PhaseProbe)
		if err != nil {
			log.Printf("scan %s: resume: reading probe host progress: %v", scanID, err)
			alreadyProbed = map[string]bool{}
		}
		var hostsToProbe []string
		for _, h := range inScope {
			if alreadyProbed[h] {
				continue
			}
			hostsToProbe = append(hostsToProbe, h)
		}
		if len(alreadyProbed) > 0 {
			assets, err := o.st.ListAssets(ctx, scanID)
			if err != nil {
				return fmt.Errorf("resume: loading already-probed hosts: %w", err)
			}
			for _, a := range assets {
				if alreadyProbed[a.Subdomain] {
					reconstructProbedHost(a)
				}
			}
			o.log(scanID, fmt.Sprintf("probe: resuming -- skipping %d host(s) already fully probed before this scan was interrupted, %d remaining", len(alreadyProbed), len(hostsToProbe)))
		}

		var probeDone int32
		probeTotal := len(hostsToProbe)
		o.forEach(ctx, hostsToProbe, probeConcurrency, func(host string) {
			o.log(scanID, "probe: resolving + probing "+host)
			res := probe.ProbeAuthority(ctx, client, host, hostAuthority(host))

			if len(res.IPs) > 0 {
				hostIPs.mu.Lock()
				hostIPs.m[host] = res.IPs[0]
				hostIPs.mu.Unlock()
			}

			findings, tech := webenum.Analyze(res)
			// webenum.fingerprint only ever sees 4 response headers and
			// cookie names -- it structurally can't detect anything that
			// only lives in the HTML body (a <meta name="generator"> tag,
			// a JS framework's own marker, a bundler's asset-path
			// convention), which is where most real application-level
			// tech signals actually are. webanalyze (an optional external
			// tool, same Available()-gated pattern as wpscan/nmap/sqlmap)
			// runs Wappalyzer's own real fingerprint database against the
			// live page for that -- merged in here rather than replacing
			// fingerprint()'s output, since the two draw from different
			// signal sources and neither subsumes the other.
			var waDetailedForDisplay []webanalyze.TechMatch
			if res.Live {
				// probeConcurrency is 10 -- a webanalyze call with no
				// bound of its own beyond the whole-scan ctx could still
				// let enough simultaneously-wedged hosts starve the pool,
				// the same shape as the authcrawl/wpscan hangs above.
				// webanalyze fingerprinting one already-fetched page
				// should never legitimately take more than a couple of
				// minutes, so this is generous purely as a hang guard.
				waCtx, waCancel := context.WithTimeout(ctx, 3*time.Minute)
				waDetailed, err := webanalyze.ScanDetailed(waCtx, res.FinalURL, func(msg string) {
					o.log(scanID, "webanalyze: "+host+": "+msg)
				})
				waCancel()
				if err != nil {
					o.log(scanID, "webanalyze: "+host+": fingerprinting failed, Tech column will only show header/cookie-derived tech: "+err.Error())
				} else {
					waDetailedForDisplay = waDetailed
					waNames := make([]string, 0, len(waDetailed))
					for _, m := range waDetailed {
						waNames = append(waNames, m.Name)
					}
					tech = mergeTech(tech, waNames)
					hostWebanalyzeTech.mu.Lock()
					hostWebanalyzeTech.m[host] = waDetailed
					hostWebanalyzeTech.mu.Unlock()
				}
			}
			// Laravel, detected robustly from its encrypted-cookie
			// envelope / XSRF-TOKEN cookie / default welcome title --
			// catches it even when the session cookie is renamed, which
			// both webenum's cookie signatures and webanalyze (each keyed
			// only on the literal `laravel_session` name) otherwise miss.
			var laravelVer, phpVer string
			if laravelDetected(res.Cookies, res.Title) {
				tech = mergeTech(tech, []string{"Laravel"})
				// The default Laravel welcome page (v8 and earlier) prints
				// "Laravel vX.Y.Z (PHP vA.B.C)" in its footer -- the one
				// spot a Laravel app's EXACT version, and the PHP runtime
				// version, are exposed client-side with no file exposure or
				// debug mode. Pull both straight from the page body.
				if body, _, ferr := fetchPageBody(ctx, client, res.FinalURL); ferr == nil {
					if lv, pv := laravelWelcomeVersions(body); lv != "" {
						laravelVer, phpVer = lv, pv
						if pv != "" {
							tech = mergeTech(tech, []string{"PHP"})
						}
					}
				}
			}
			techJSON, _ := json.Marshal(tech)
			techDetail := buildTechDetail(tech, waDetailedForDisplay, res.Headers)
			if laravelVer != "" {
				pairs := []struct{ Name, Version string }{{"Laravel", laravelVer}}
				if phpVer != "" {
					pairs = append(pairs, struct{ Name, Version string }{"PHP", phpVer})
				}
				techDetail = mergeLibsIntoDetail(techDetail, pairs)
			}
			techDetailJSON, _ := json.Marshal(techDetail)

			hostTech.mu.Lock()
			hostTech.m[host] = tech
			hostTech.mu.Unlock()

			assetID, err := o.st.UpsertAsset(ctx, store.Asset{
				ScanID:         scanID,
				Subdomain:      host,
				ResolvedIPs:    strings.Join(res.IPs, ", "),
				HTTPStatus:     res.StatusCode,
				Title:          res.Title,
				TechJSON:       string(techJSON),
				TechDetailJSON: string(techDetailJSON),
				FinalURL:       res.FinalURL,
				PortsJSON:      "[]",
			})
			if err != nil {
				log.Printf("scan %s: update asset %s: %v", scanID, host, err)
			} else {
				assetIDs.mu.Lock()
				assetIDs.m[host] = assetID
				assetIDs.mu.Unlock()

				o.hub.Publish(scanID, sse.Event{Type: "asset", Data: map[string]any{
					"id": assetID, "host": host, "ips": res.IPs, "status": res.StatusCode, "title": res.Title, "tech": tech, "techDetail": techDetail, "finalUrl": res.FinalURL,
				}})
				for _, f := range findings {
					o.persistFindingWithRequest(ctx, scanID, &assetID, "webenum", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
				}

				// Subdomain/CNAME takeover -- independent of res.Live
				// (a takeover candidate's response shape is exactly
				// what's unusual about it, so it shouldn't have to
				// pass a normal-page liveness check first). Tries
				// https then http; either scheme finding it is enough.
				takeoverFinding := takeover.Check(ctx, host, "https", func(msg string) { o.log(scanID, msg) })
				if takeoverFinding == nil {
					takeoverFinding = takeover.Check(ctx, host, "http", func(msg string) { o.log(scanID, msg) })
				}
				if takeoverFinding != nil {
					o.persistFindingWithRequest(ctx, scanID, &assetID, "takeover", takeoverFinding.Title, takeoverFinding.Severity,
						takeoverFinding.Description, takeoverFinding.Evidence, takeoverFinding.URL, takeoverFinding.Exploited, takeoverFinding.RawRequest)
				}

				// Header-based fingerprint extraction, and the precise,
				// hand-verified php2shell version-range check built on top
				// of it, both ALWAYS run -- independent of EnableCVELookup
				// below. Neither makes any network call of its own (pure
				// parsing of headers this probe already fetched, then a
				// local version-range comparison; see php2shell's own
				// package doc comment), so there's no real cost to gate
				// behind the opt-in flag that exists specifically to bound
				// NVD API call volume. Found live (2026-10-30): a scan
				// with EnableCVELookup off (the field's own default)
				// against a real PHP2Shell CTF target never even
				// extracted the PHP version fingerprint, let alone ran
				// php2shell.Check on it -- a scan-config toggle for an
				// unrelated, genuinely costly feature silently skipped a
				// free, always-safe check that has nothing to do with
				// NVD lookups. Never attempts exploitation.
				fps := cvematch.ExtractFingerprints(res.Headers)
				// Versions pulled from the Laravel welcome-page banner
				// (laravelVer/phpVer above) feed the SAME correlation paths
				// as the header fingerprints: the always-on php2shell range
				// check (for PHP) and, under EnableCVELookup, cvematch.Lookup
				// against NVD. The welcome footer is the ONLY client-side
				// source of this exact Laravel/PHP build -- ExtractFingerprints
				// sees no version-bearing header and webanalyze reports Laravel
				// with no version -- so without this a real CVE on this precise
				// build (e.g. EOL Laravel 8.x, an outdated PHP) is never
				// surfaced. Deduped so a version a header already exposed isn't
				// correlated (or php2shell-checked) twice.
				for _, wf := range []cvematch.Fingerprint{
					{Product: "Laravel", Version: laravelVer, Source: "welcome-page banner"},
					{Product: "PHP", Version: phpVer, Source: "welcome-page banner"},
				} {
					if wf.Version == "" {
						continue
					}
					dup := false
					for _, fp := range fps {
						if strings.EqualFold(fp.Product, wf.Product) && fp.Version == wf.Version {
							dup = true
							break
						}
					}
					if !dup {
						fps = append(fps, wf)
					}
				}
				for _, fp := range fps {
					if fp.Product == "PHP" {
						// Check now performs the SAFE, non-destructive corroboration
						// itself and uses it as a SEVERITY GATE: a vulnerable version
						// banner is only Critical when a genuine live PHP interpreter
						// is corroborated here (not a spoofed/CDN/reverse-proxy banner);
						// otherwise it is capped at Low, and EOL-branch hits are always
						// Low (distro backports patch without bumping the version string).
						// Never changes Exploited. See php2shell/corroborate.go.
						if f := php2shell.Check(ctx, client, fp.Version, res.FinalURL, res.RawRequest); f != nil {
							o.persistFindingWithRequest(ctx, scanID, &assetID, "php2shell", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
						}
					}
				}

				if matcher.Scope().EnableCVELookup {
					for _, fp := range fps {
						key := fp.Product + "@" + fp.Version
						cveLookupsTested.mu.Lock()
						alreadyOrFull := cveLookupsTested.tested[key] || len(cveLookupsTested.tested) >= maxCVELookupsPerScan
						if !alreadyOrFull {
							cveLookupsTested.tested[key] = true
						}
						cveLookupsTested.mu.Unlock()
						if alreadyOrFull {
							continue
						}
						for _, f := range cvematch.Lookup(ctx, client, fp, res.FinalURL, res.RawRequest, func(msg string) {
							o.log(scanID, "cvematch: "+host+": "+msg)
						}) {
							o.persistFindingWithRequest(ctx, scanID, &assetID, "cvematch", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
						}
					}
					// webanalyze's own body-content-based detections (CMS,
					// JS frameworks, generator meta tags) reach FAR more
					// products/versions than the handful of HTTP headers
					// ExtractFingerprints looks at -- found live
					// (2026-09-28): none of them were ever correlated
					// against real CVE data at all, so a real CVE on a
					// detected-but-header-invisible product/version was
					// silently never surfaced.
					hostWebanalyzeTech.mu.Lock()
					waMatches := hostWebanalyzeTech.m[host]
					hostWebanalyzeTech.mu.Unlock()
					for _, m := range waMatches {
						if m.Version == "" {
							continue
						}
						fp := cvematch.Fingerprint{Product: m.Name, Version: m.Version, Source: "webanalyze: " + m.Name + " " + m.Version}
						key := fp.Product + "@" + fp.Version
						cveLookupsTested.mu.Lock()
						alreadyOrFull := cveLookupsTested.tested[key] || len(cveLookupsTested.tested) >= maxCVELookupsPerScan
						if !alreadyOrFull {
							cveLookupsTested.tested[key] = true
						}
						cveLookupsTested.mu.Unlock()
						if alreadyOrFull {
							continue
						}
						for _, f := range cvematch.Lookup(ctx, client, fp, res.FinalURL, res.RawRequest, func(msg string) {
							o.log(scanID, "cvematch: "+host+": "+msg)
						}) {
							o.persistFindingWithRequest(ctx, scanID, &assetID, "cvematch", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
						}
					}
				}

				// Certificate-chain/cipher-suite analysis off the SAME
				// TLS handshake this probe request already completed --
				// zero new network operations, not a separate check
				// that connects again. See tlscheck's own doc comment
				// for why protocol-downgrade enumeration and crafted-
				// packet checks (Heartbleed/POODLE/ROBOT) are
				// deliberately NOT here: nuclei's own default template
				// corpus already covers the former and (for Heartbleed)
				// part of the latter, and POODLE/ROBOT aren't worth
				// their real engineering cost in 2026.
				for _, f := range tlscheck.Analyze(res.PeerCertificates, res.CipherSuite, res.FinalURL, res.RawRequest) {
					o.persistFindingWithRequest(ctx, scanID, &assetID, "tlscheck", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
				}
			}

			if res.Live {
				if skip, reason := outofscope.Detect(res); skip {
					o.log(scanID, fmt.Sprintf("probe: %s is live but out of scope for active testing -- %s", host, reason))
					var assetIDPtr *int64
					if err == nil {
						assetIDPtr = &assetID
					}
					o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "scope",
						"Active testing skipped: "+reason, webenum.SeverityInfo,
						"bbtool detected this host as third-party or provider-owned infrastructure rather than the "+
							"in-scope application's own logic, and does not run any active vulnerability testing "+
							"against it -- testing it would target infrastructure/customers this scan was never "+
							"authorized to touch. Basic recon (this asset entry) is still recorded for visibility.",
						"", res.FinalURL, false, res.RawRequest)
				} else {
					o.log(scanID, fmt.Sprintf("probe: %s is live (%s, HTTP %d, %d tech signal(s))", host, res.Scheme, res.StatusCode, len(tech)))
					liveHosts.mu.Lock()
					liveHosts.items = append(liveHosts.items, probeResult{host: host, res: res})
					liveHosts.mu.Unlock()

					// appendNewStrings, not a plain overwrite -- see the
					// resume-reconstruction path's identical fix (above,
					// same doc comment) for why: host may already have
					// wayback-discovered URLs seeded into hostPages during
					// recon, and overwriting here would silently discard
					// them before formchecks/uploadtest ever gets a
					// chance to test any of them.
					hostPages.mu.Lock()
					hostPages.m[host] = appendNewStrings(hostPages.m[host], filterSinglePage(host, []string{res.FinalURL}))
					hostPages.mu.Unlock()

					if hostIsWordPress(res, tech) {
						o.log(scanID, "probe: "+host+" is running WordPress")
						wpHosts.mu.Lock()
						wpHosts.items = append(wpHosts.items, probeResult{host: host, res: res})
						wpHosts.mu.Unlock()
					}

					// IIS tilde/8.3 short-filename enumeration --
					// gated on an actual IIS/ASP.NET fingerprint (see
					// tildeenum.LooksLikeIIS's own doc comment) so this
					// never spends a single request against a non-IIS
					// host. Runs inline here (like takeover/cvematch/
					// tlscheck above), not as its own resumable phase,
					// since its own request-count safety valve plus
					// this timeout keep its worst-case cost small
					// enough not to need one. A launch/confirm failure
					// degrades to silently reporting nothing, same as
					// every other optional check in this loop.
					if tildeenum.LooksLikeIIS(res.Server, res.Headers, tech) {
						o.log(scanID, "tildeenum: "+host+" fingerprinted as IIS/ASP.NET -- checking for short-filename (tilde) enumeration")
						var assetIDPtr *int64
						if err == nil {
							assetIDPtr = &assetID
						}
						tCtx, tCancel := context.WithTimeout(ctx, 90*time.Second)
						findings := tildeenum.Scan(tCtx, client, res.FinalURL, xssVerify, func(msg string) { o.log(scanID, msg) })
						tCancel()
						for _, f := range findings {
							o.persistFindingWithScreenshot(ctx, scanID, assetIDPtr, "tildeenum", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest, f.Screenshot)
						}
					}

					// wp2shell: unauthenticated SQL injection via
					// WordPress core's REST batch route-confusion bug
					// (CVE-2026-63030 + CVE-2026-60137). Runs inline
					// here, gated purely on hostIsWordPress's own tech
					// fingerprint -- independent of wpscan/EnableWPScan
					// (which require the external wpscan binary and can
					// be disabled per-scan) -- the same reasoning
					// tildeenum/takeover/cvematch above already apply to
					// their own tech-gated, always-on checks. See
					// wp2shell's own package doc comment for the full
					// chain and the sources this was cross-checked
					// against.
					if hostIsWordPress(res, tech) {
						o.log(scanID, "wp2shell: "+host+": checking for WordPress core REST batch route-confusion SQLi (CVE-2026-63030 + CVE-2026-60137)")
						var assetIDPtr *int64
						if err == nil {
							assetIDPtr = &assetID
						}
						wCtx, wCancel := context.WithTimeout(ctx, 60*time.Second)
						if f, ok := wp2shell.Detect(wCtx, res.FinalURL, func(msg string) { o.log(scanID, msg) }); ok {
							o.log(scanID, "wp2shell: "+host+": "+f.Title)
							o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "wp2shell", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
						}
						wCancel()
					}

					// nextcachepoison: CVE-2026-94484 / GHSA-mcj8-r9mp-w47p
					// (Next.js SSG/ISR response-cache insufficiently
					// scoped to its source route on a root-level
					// catch-all). Gated on webanalyze's own Next.js
					// fingerprint purely as a request-saving filter --
					// see hostIsNextJS's own doc comment for why that
					// can only cause a missed test, never a false
					// positive; nextcachepoison.Check re-confirms
					// Next.js itself before doing anything active, and
					// only ever reports a finding after a twice-
					// reproduced, differentially-controlled persisted
					// 500 (see its own package doc comment for the live
					// lab work this was built and validated against,
					// including why the cross-user content-substitution
					// half of the advisory is deliberately NOT
					// attempted).
					if hostIsNextJS(tech) {
						o.log(scanID, "nextcachepoison: "+host+": checking for Next.js SSG/ISR cache poisoning (CVE-2026-94484)")
						var assetIDPtr *int64
						if err == nil {
							assetIDPtr = &assetID
						}
						ncpCtx, ncpCancel := context.WithTimeout(ctx, 60*time.Second)
						hostPages.mu.Lock()
						ncpRoutes := append([]string(nil), hostPages.m[host]...)
						hostPages.mu.Unlock()
						for _, f := range nextcachepoison.Check(ncpCtx, res.FinalURL, matcher.Scope().EnableAggressiveExploit, ncpRoutes, func(msg string) { o.log(scanID, msg) }) {
							o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "nextcachepoison", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
						}
						ncpCancel()
					}

					// imagessrf: CVE-2026-94483 (SSRF in Next.js's
					// built-in /_next/image Image Optimization route).
					// Gated on webanalyze's own Next.js fingerprint
					// purely as a request-saving filter, like
					// nextcachepoison above -- imagessrf.Check still
					// independently confirms the /_next/image route
					// exists before doing anything active. Only ever
					// reports a finding after a REAL, independently
					// observed out-of-band callback (see its own
					// package doc comment) -- never from a status code
					// or timing guess, and never attempted at all when
					// no OOB provider (Burp Collaborator) is configured
					// for this scan.
					if hostIsNextJS(tech) && oobConfirmer != nil {
						o.log(scanID, "imagessrf: "+host+": checking for SSRF via Next.js Image Optimization (CVE-2026-94483)")
						var assetIDPtr *int64
						if err == nil {
							assetIDPtr = &assetID
						}
						isCtx, isCancel := context.WithTimeout(ctx, 90*time.Second)
						for _, f := range imagessrf.Check(isCtx, res.FinalURL, oobConfirmer, func(msg string) { o.log(scanID, msg) }) {
							o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "imagessrf", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
						}
						isCancel()
					}

					// middlewarebypass: CVE-2025-29927 (Next.js middleware
					// auth/redirect gating skipped via a spoofed
					// x-middleware-subrequest header). Previously ONLY
					// ever triggered by a nuclei template match first
					// (isMiddlewareBypassMatch, below) -- found live
					// (2026-11-02, the same audit that found the
					// php2shell/actuator gaps): a vulnerable Next.js app
					// whose nuclei template simply never fired (nuclei not
					// installed, template corpus stale, or the specific
					// route nuclei happened to probe wasn't gated) never
					// got checked at all, with no independent fallback --
					// unlike forbiddenbypass, which has exactly this same
					// nuclei-triggered path PLUS an independent one off
					// CheckSensitivePaths. Gated on webanalyze's own
					// Next.js fingerprint purely as a request-saving
					// filter, same reasoning as nextcachepoison/imagessrf
					// above -- middlewarebypass.Confirm still independently
					// re-verifies real gating via two baselines before
					// trusting anything, and only ever reports
					// Exploited=true on a genuinely reproduced bypass.
					if hostIsNextJS(tech) {
						o.log(scanID, "middlewarebypass: "+host+": checking for Next.js middleware auth bypass (CVE-2025-29927)")
						var assetIDPtr *int64
						if err == nil {
							assetIDPtr = &assetID
						}
						mbCtx, mbCancel := context.WithTimeout(ctx, 60*time.Second)
						mf := middlewarebypass.Confirm(mbCtx, res.FinalURL)
						mbCancel()
						if mf.Title != "" {
							o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "middlewarebypass", mf.Title, mf.Severity, mf.Description, mf.Evidence, mf.URL, mf.Exploited, mf.RawRequest)
							o.log(scanID, fmt.Sprintf("middlewarebypass: %s (exploited=%v)", mf.Title, mf.Exploited))
						}
					}
				}
			} else {
				reason := res.Error
				if reason == "" {
					reason = "no response"
				}
				o.log(scanID, fmt.Sprintf("probe: %s is not live (%s)", host, reason))
			}

			// Guarded on ctx.Err(): if the scan was cancelled WHILE this
			// host was mid-probe, its work didn't actually finish (the
			// various calls above just quietly no-op/error against the
			// cancelled context rather than stopping this closure early),
			// so it must not be marked done -- a resume needs to redo
			// this exact host, same as authcrawl's own guard.
			if ctx.Err() == nil {
				if err := o.st.MarkHostPhaseDone(ctx, scanID, PhaseProbe, host); err != nil {
					log.Printf("scan %s: marking %s done for probe: %v", scanID, host, err)
				}
			}
			done := atomic.AddInt32(&probeDone, 1)
			o.progress(scanID, PhaseProbe, int(done), probeTotal)
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		o.log(scanID, fmt.Sprintf("probe: finished, %d/%d host(s) live", len(liveHosts.items), len(inScope)))
	} else {
		assets, err := o.st.ListAssets(ctx, scanID)
		if err != nil {
			return fmt.Errorf("resume: loading previously probed hosts: %w", err)
		}
		for _, a := range assets {
			reconstructProbedHost(a)
		}
		o.log(scanID, fmt.Sprintf("probe: already completed before this scan was interrupted, reusing %d previously probed host(s) (%d live)", len(assets), len(liveHosts.items)))
	}

	// ---- Phase: port scan (nmap -sT -sC -sV -p- --script vuln) ----
	if resumeIdx > phaseIndex(PhasePortScan) {
		o.log(scanID, "portscan: already completed before this scan was interrupted, skipping")
	} else if !matcher.Scope().EnablePortScan {
		// Skipped entirely at the user's request -- don't even switch the
		// scan into this phase, so the dashboard's phase tracker (which
		// hides this step when disabled) never has to reconcile a phase
		// index it isn't displaying.
		o.log(scanID, "portscan: disabled for this scan, skipping")
	} else {
		o.setPhase(ctx, scanID, PhasePortScan)
		if !portscan.Available() {
			o.systemFinding(scanID, "Port scan skipped", "nmap is not installed; open-port/service/version enumeration and nmap vulnerability scripts were not run.")
			o.log(scanID, "portscan: nmap not installed, skipping")
		} else {
			portScanHosts, skippedWWW := dedupeWWWForPortScan(hostIPs.m)
			for _, s := range skippedWWW {
				o.log(scanID, fmt.Sprintf("portscan: skipping %s for port scanning, %s (its apex domain) is already covered", s.www, s.apex))
			}
			groups := groupHostsByIP(portScanHosts)

			// Per-IP resume: a scan interrupted partway through port
			// scanning (a full -p- nmap run per IP can take a long time)
			// restarted this ENTIRE phase from the first IP before this --
			// silently re-running nmap against every already-scanned IP.
			// Same mechanism as probe/authcrawl's own MarkHostPhaseDone/
			// CompletedHostsForPhase, keyed on the IP (the real unit of
			// work here, since several hostnames can share one IP and only
			// get scanned once).
			alreadyScanned, err := o.st.CompletedHostsForPhase(ctx, scanID, PhasePortScan)
			if err != nil {
				log.Printf("scan %s: resume: reading portscan progress: %v", scanID, err)
				alreadyScanned = map[string]bool{}
			}
			if len(alreadyScanned) > 0 {
				var remaining []ipGroup
				for _, g := range groups {
					if !alreadyScanned[g.ip] {
						remaining = append(remaining, g)
					}
				}
				o.log(scanID, fmt.Sprintf("portscan: resuming -- skipping %d IP(s) already scanned before this scan was interrupted, %d remaining", len(groups)-len(remaining), len(remaining)))
				groups = remaining
			}

			if len(groups) == 0 {
				o.log(scanID, "portscan: no resolved hosts to scan, skipping")
			} else {
				if len(groups) > maxPortScanTargets {
					o.systemFinding(scanID, "Port scan target list truncated",
						fmt.Sprintf("%d unique IP address(es) resolved from in-scope hosts, which exceeds the port-scan cap of %d. "+
							"A full nmap -p- scan is expensive per host, so only the first %d (by IP) were scanned; this is a "+
							"safety limit, not a malfunction.", len(groups), maxPortScanTargets, maxPortScanTargets))
					o.log(scanID, fmt.Sprintf("portscan: truncating %d target(s) down to the %d cap", len(groups), maxPortScanTargets))
					groups = groups[:maxPortScanTargets]
				}
				o.log(scanID, fmt.Sprintf(
					"portscan: starting full-port nmap scan (-sT -sC -sV -p- --script vuln) against %d unique IP(s) -- this can take a long time per host",
					len(groups)))

				var portscanDone int32
				portscanTotal := len(groups)
				runPool(ctx, groups, portScanConcurrency, func(g ipGroup) {
					o.log(scanID, fmt.Sprintf("portscan: scanning %s (%s)", g.ip, strings.Join(g.hosts, ", ")))
					start := time.Now()

					result, err := portscan.Scan(ctx, g.ip, func(line string) {
						o.log(scanID, fmt.Sprintf("portscan: %s: %s", g.ip, line))
					})

					done := atomic.AddInt32(&portscanDone, 1)
					o.progress(scanID, PhasePortScan, int(done), portscanTotal)

					if err != nil {
						if ctx.Err() != nil {
							return
						}
						o.log(scanID, fmt.Sprintf("portscan: %s failed: %v", g.ip, err))
						o.systemFinding(scanID, fmt.Sprintf("Port scan failed for %s", g.ip), err.Error())
						return
					}

					elapsed := time.Since(start).Round(time.Second)
					o.log(scanID, fmt.Sprintf("portscan: %s finished in %s, %d open port(s), %d vuln script hit(s)",
						g.ip, elapsed, len(result.Ports), len(result.Vulns)))
					o.applyPortScanResult(ctx, scanID, g, result, assetIDs)

					// Guarded on ctx.Err(): a cancel arriving while this IP's
					// scan was still running already returned above (err != nil
					// from the interrupted nmap process), so reaching here at
					// all means it genuinely finished -- but check again anyway
					// in case cancellation landed in the narrow window right
					// after Scan returned.
					if ctx.Err() == nil {
						if err := o.st.MarkHostPhaseDone(ctx, scanID, PhasePortScan, g.ip); err != nil {
							log.Printf("scan %s: marking %s done for portscan: %v", scanID, g.ip, err)
						}
					}
				})
			}
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}

	// ---- Phase: web enumeration (sensitive-path checks) ----
	if resumeIdx > phaseIndex(PhaseWebEnum) {
		o.log(scanID, "webenum: already completed before this scan was interrupted, skipping")
	} else if matcher.Scope().SinglePageURL != "" && !crawlFromSinglePage {
		// This whole phase enumerates sensitive paths, certificate/key
		// files, and API endpoints across the ENTIRE host -- exactly the
		// kind of host-wide discovery single-page mode exists to avoid.
		// Every one of its checks would either be irrelevant (a curated
		// sensitive-path guess has nothing to do with the one exact page
		// being tested) or, worse, silently widen what actually gets
		// touched beyond the one URL the user asked for. Found live
		// (2026-09-25): a single-page portswigger.net scan still ran the
		// full curated-path/certificate/directory-fuzz/API-fuzz sweep
		// against the whole host, the same shape of gap wayback mining
		// had (see that phase's own doc comment).
		o.log(scanID, "webenum: single-page mode is on, skipping -- this phase enumerates sensitive paths/certificates/APIs across the whole host, not the one page being tested")

		// NARROW EXCEPTION: when the single page the user pointed at is
		// itself a Spring Boot Actuator endpoint, assessing the rest of
		// that actuator surface is not host-wide discovery -- it is the
		// thing they aimed at. Skipping it here is actively backwards:
		// found live (2026-10-27), a scan whose single-page URL was
		// literally ".../actuator/health" never ran the actuator
		// assessment at all, because this phase (where it lives) is
		// skipped wholesale in single-page mode. Only the actuator
		// module runs here -- the curated-path/certificate/fuzz sweep
		// this branch exists to prevent stays skipped.
		if base, ok := singlePageActuatorBase(matcher.Scope().SinglePageURL); ok {
			host := hostOfURL(matcher.Scope().SinglePageURL)
			assetIDs.mu.Lock()
			id, haveID := assetIDs.m[host]
			assetIDs.mu.Unlock()
			var assetIDPtr *int64
			if haveID {
				assetIDPtr = &id
			}
			o.log(scanID, "actuator: "+host+": single-page URL is itself an Actuator endpoint -- assessing the actuator surface at "+base+" (and nothing else on this host)")
			for _, f := range actuator.Test(ctx, client, base, func(msg string) {
				o.log(scanID, "actuator: "+host+": "+msg)
			}) {
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "actuator", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
			}
		}
	} else {
		o.setPhase(ctx, scanID, PhaseWebEnum)

		// Per-host resume: a scan interrupted partway through webenum
		// (curated sensitive paths + certificate paths + tech-aware
		// fuzzing, run against every live host) restarted this ENTIRE
		// phase from the first host before this. Same mechanism as
		// probe/portscan/authcrawl's own MarkHostPhaseDone/
		// CompletedHostsForPhase.
		//
		// Known limitation: skipping an already-done host here also skips
		// re-populating graphqlEndpoints/graphqlSchemas/apiEndpoints for
		// it -- in-memory-only maps the later authcrawl/formchecks phase
		// reads for THIS run, with no DB-backed equivalent to reload them
		// from. A host that fully finished webenum in an earlier,
		// interrupted attempt therefore won't get formchecks' GraphQL/
		// API-schema-derived checks on the resumed run, even though
		// authcrawl still processes it fully otherwise. This only
		// affects hosts finished before an interruption that hasn't yet
		// been resumed -- accepted as the simpler fix, since the
		// alternative (persisting these maps too) is a much bigger
		// schema change for what's already a narrow edge case, and the
		// actual complaint this fixes is redoing the SLOW per-host work
		// (curated-path/certificate/fuzz probing) on every resume.
		alreadyEnumerated, err := o.st.CompletedHostsForPhase(ctx, scanID, PhaseWebEnum)
		if err != nil {
			log.Printf("scan %s: resume: reading webenum progress: %v", scanID, err)
			alreadyEnumerated = map[string]bool{}
		}
		var hostsToEnumerate []probeResult
		for _, p := range liveHosts.items {
			if !alreadyEnumerated[p.host] {
				hostsToEnumerate = append(hostsToEnumerate, p)
			}
		}
		if len(alreadyEnumerated) > 0 {
			o.log(scanID, fmt.Sprintf("webenum: resuming -- skipping the slow curated-path/certificate/fuzz checks on %d host(s) already fully enumerated before this scan was interrupted, %d remaining", len(alreadyEnumerated), len(hostsToEnumerate)))
		}

		var webenumDone int32
		webenumTotal := len(hostsToEnumerate)
		o.forEachProbed(ctx, hostsToEnumerate, webenumConcurrency, func(p probeResult) {
			baseURL := p.res.Scheme + "://" + hostAuthority(p.host)
			o.log(scanID, fmt.Sprintf("webenum: checking %d curated sensitive path(s) and %d certificate/key path(s) on %s",
				webenum.SensitivePathCount(), webenum.CertificatePathCount(), p.host))

			assetIDs.mu.Lock()
			id, ok := assetIDs.m[p.host]
			assetIDs.mu.Unlock()
			var assetIDPtr *int64
			if ok {
				assetIDPtr = &id
			}

			// Spring Boot Actuator: a full read-only assessment of the
			// management surface, not just "is /env reachable". Runs
			// here, in webenum, because it's host-level recon like every
			// other check in this phase -- and ahead of the curated-path
			// loop below so an actuator surface is already confirmed by
			// the time that loop reports its own four narrower actuator
			// paths. See the actuator package's own doc comment for why
			// every request it makes is read-only.
			for _, f := range actuator.Test(ctx, client, baseURL, func(msg string) {
				o.log(scanID, "actuator: "+p.host+": "+msg)
			}) {
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "actuator", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
			}

			findings := webenum.CheckSensitivePaths(ctx, client, baseURL, func(path string) {
				o.log(scanID, fmt.Sprintf("webenum: checking %s%s", baseURL, path))
			})
			for _, f := range findings {
				// A path that came back blocked (403/401) is NOT actually
				// "Exposed" -- reporting it as such while the very same
				// finding's Evidence says "HTTP 403 Forbidden" is a direct
				// contradiction a client will (rightly) call out. Per the
				// project's listing rule, this only belongs in the report
				// once a real bypass is independently confirmed --
				// tryForbiddenBypass persists ITS OWN, better-labeled "403/
				// 401 bypass confirmed" finding when that happens, so the
				// generic "Exposed" finding is simply never persisted for
				// a still-blocked path (nothing silently lost: the
				// bypass-confirmed case is still reported, just under its
				// own honest title).
				if isBlockedEvidence(f.Evidence) {
					o.tryForbiddenBypass(ctx, scanID, assetIDPtr, f.Evidence, f.URL)
					continue
				}
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
				// See hostDiscoverySeeds' own doc comment: a genuinely
				// live, directory/page-shaped discovery (not a config/
				// backup dump like .env/.git/HEAD) becomes an additional
				// crawl seed for the authcrawl phase below.
				addDiscoverySeed(p.host, f.URL)

				// An exposed Composer lockfile names Laravel's exact
				// resolved framework version -- the only remote source for
				// it. Merge that version into the host's Tech column,
				// upgrading the bare "Laravel" the probe phase already
				// detected from the app's cookies/welcome page. Not gated
				// on EnableCVELookup: this is local tech enrichment, no
				// outbound CVE-database lookup.
				var composerLaravelVer string
				if strings.HasSuffix(strings.ToLower(f.URL), "/composer.lock") {
					if body, _, ferr := fetchPageBody(ctx, client, f.URL); ferr == nil {
						if ver := webenum.LaravelFrameworkVersion(f.URL, body); ver != "" {
							composerLaravelVer = ver
							if existingJSON, gerr := o.st.GetAssetTechDetail(ctx, scanID, p.host); gerr == nil {
								var existing []TechDetail
								_ = json.Unmarshal([]byte(existingJSON), &existing)
								merged := mergeLibsIntoDetail(existing, []struct{ Name, Version string }{{"Laravel", ver}})
								mergedJSON, _ := json.Marshal(merged)
								if string(mergedJSON) != existingJSON {
									if _, uerr := o.st.UpsertAsset(ctx, store.Asset{ScanID: scanID, Subdomain: p.host, TechDetailJSON: string(mergedJSON)}); uerr == nil && assetIDPtr != nil {
										o.hub.Publish(scanID, sse.Event{Type: "asset", Data: map[string]any{"id": *assetIDPtr, "host": p.host, "techDetail": merged}})
									}
									o.log(scanID, fmt.Sprintf("laravel: %s: resolved exact Laravel version %s from exposed composer.lock", p.host, ver))
								}
							}
						}
					}
				}

				// An exposed dependency manifest names exact runtime/library
				// versions bbtool otherwise has no way to observe -- feed
				// them through the same NVD correlation every other
				// cvematch fingerprint gets (e.g. HackerOne report #988103
				// / CVE-2020-8265, a Node.js core use-after-free: detecting
				// that class of bug at all starts with knowing the target's
				// declared Node version).
				if matcher.Scope().EnableCVELookup {
					var fps []cvematch.Fingerprint
					var manifestBody string
					var haveManifestBody bool
					switch {
					case strings.HasSuffix(f.URL, "/package.json"):
						if body, _, err := fetchPageBody(ctx, client, f.URL); err == nil {
							fps = cvematch.ExtractFingerprintsFromPackageJSON(body)
							manifestBody, haveManifestBody = body, true
						}
					case strings.HasSuffix(f.URL, "/package-lock.json"):
						if body, _, err := fetchPageBody(ctx, client, f.URL); err == nil {
							fps = cvematch.ExtractFingerprintsFromPackageLock(body)
						}
					case strings.HasSuffix(f.URL, "/requirements.txt"), strings.HasSuffix(f.URL, "/Gemfile.lock"):
						if body, _, err := fetchPageBody(ctx, client, f.URL); err == nil {
							manifestBody, haveManifestBody = body, true
						}
					}
					// The exact Laravel framework version already resolved from
					// this same composer.lock (above, for Tech enrichment) is
					// correlated against NVD here too -- reusing the parsed
					// version so the lockfile isn't fetched a second time.
					if composerLaravelVer != "" {
						fps = append(fps, cvematch.Fingerprint{Product: "Laravel", Version: composerLaravelVer, Source: "composer.lock: laravel/framework " + composerLaravelVer})
					}
					for _, fp := range fps {
						key := fp.Product + "@" + fp.Version
						cveLookupsTested.mu.Lock()
						alreadyOrFull := cveLookupsTested.tested[key] || len(cveLookupsTested.tested) >= maxCVELookupsPerScan
						if !alreadyOrFull {
							cveLookupsTested.tested[key] = true
						}
						cveLookupsTested.mu.Unlock()
						if alreadyOrFull {
							continue
						}
						for _, cf := range cvematch.Lookup(ctx, client, fp, f.URL, f.RawRequest, func(msg string) {
							o.log(scanID, "cvematch: "+p.host+": "+msg)
						}) {
							o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "cvematch", cf.Title, cf.Severity, cf.Description, cf.Evidence, cf.URL, cf.Exploited, cf.RawRequest)
						}
					}

					// Same exposed manifest, a completely different question:
					// does one of its declared dependency names not exist yet
					// on the real public registry -- the "dependency
					// confusion" precondition (HackerOne #925585, PayPal).
					if haveManifestBody {
						o.log(scanID, "depconfusion: "+p.host+": checking dependency names in "+f.URL+" against the public registry")
						var depFindings []depconfusion.Finding
						switch {
						case strings.HasSuffix(f.URL, "/package.json"):
							depFindings = depconfusion.CheckNpmManifest(ctx, client, f.URL, manifestBody)
						case strings.HasSuffix(f.URL, "/requirements.txt"):
							depFindings = depconfusion.CheckRequirementsTxt(ctx, client, f.URL, manifestBody)
						case strings.HasSuffix(f.URL, "/Gemfile.lock"):
							depFindings = depconfusion.CheckGemfileLock(ctx, client, f.URL, manifestBody)
						}
						for _, df := range depFindings {
							o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "depconfusion", df.Title, df.Severity, df.Description, df.Evidence, df.URL, df.Exploited, df.RawRequest)
						}
					}
				}

				// An exposed .git directory means its ENTIRE commit
				// history -- not just the current file listing -- is
				// reconstructible over plain HTTP, which can recover
				// secrets that were committed and later deleted (a
				// plain "fetch current files" check, including the
				// CheckSensitivePaths finding that triggers this very
				// block, can never see those). Deliberately NOT gated
				// behind EnableCVELookup: that flag is specifically
				// about opting into outbound CVE-database lookups, an
				// unrelated concern, and this only ever runs at all
				// once webenum has already independently confirmed an
				// exposed .git directory exists -- it's not a broad,
				// always-firing check that needs its own opt-out.
				if strings.Contains(f.Title, "Exposed .git directory") {
					o.log(scanID, "gitsecrets: "+p.host+": reconstructing exposed .git history to check for secrets deleted from the working tree")
					for _, gf := range gitsecrets.Scan(ctx, client, baseURL, func(msg string) {
						o.log(scanID, "gitsecrets: "+p.host+": "+msg)
					}) {
						o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "gitsecrets", gf.Title, gf.Severity, gf.Description, gf.Evidence, gf.URL, gf.Exploited, gf.RawRequest)
					}
				}
			}

			// GraphQL introspection/batching, and OpenAPI/Swagger-driven
			// target enrichment: chained off whatever CheckSensitivePaths
			// just found, since it's the thing that already knows whether
			// this host has a GraphQL/Swagger/OpenAPI endpoint at all.
			// hostAPIFuzzableURLs collects this host's own documented API
			// URLs as they're discovered below, for webenum.CheckCORS's
			// own per-endpoint pass right after this loop -- found live
			// (2026-09-28): CheckCORS only ever ran once against the bare
			// homepage, never against a discovered API route, even though
			// real-world permissive/reflective CORS is overwhelmingly
			// found on API routes, not static homepages.
			var hostAPIFuzzableURLs []string
			for _, f := range findings {
				switch {
				case strings.Contains(f.Title, "GraphQL"):
					if !graphqlscan.IsGraphQLEndpoint(ctx, f.URL) {
						continue // curated-path GET alone was a false positive -- confirm before spending more requests
					}
					o.log(scanID, "graphqlscan: "+p.host+": confirmed GraphQL endpoint at "+f.URL+", running the full check set")
					persistGQL := func(gf graphqlscan.Finding) {
						if gf.Title == "" {
							return
						}
						o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "graphqlscan", gf.Title, gf.Severity, gf.Description, gf.Evidence, gf.URL, gf.Exploited, gf.RawRequest)
					}

					graphqlEndpoints.mu.Lock()
					graphqlEndpoints.m[p.host] = append(graphqlEndpoints.m[p.host], f.URL)
					graphqlEndpoints.mu.Unlock()
					if corrBus != nil {
						corrBus.EmitAsset(ctx, correlate.AssetSignal{Host: p.host, URL: f.URL, Kind: correlate.KindGraphQLEndpoint})
					}

					persistGQL(graphqlscan.FingerprintEngine(ctx, f.URL))

					gf, schema, ok := graphqlscan.TestIntrospection(ctx, f.URL)
					if ok && gf.Title != "" {
						persistGQL(gf)
						graphqlSchemas.mu.Lock()
						graphqlSchemas.m[p.host] = schema
						graphqlSchemas.mu.Unlock()
					} else {
						// Introspection didn't answer plainly -- try the
						// naive-filter bypass, then fall back to
						// reconstructing a partial schema from error text.
						if bypassF := graphqlscan.TestIntrospectionBypass(ctx, f.URL); bypassF.Title != "" {
							persistGQL(bypassF)
						} else {
							persistGQL(graphqlscan.ReconstructSchemaFromErrors(ctx, f.URL))
						}
					}

					persistGQL(graphqlscan.TestBatching(ctx, f.URL))
					persistGQL(graphqlscan.TestArrayBatchDoS(ctx, f.URL))
					persistGQL(graphqlscan.TestAliasOverload(ctx, f.URL))
					persistGQL(graphqlscan.TestDirectiveOverload(ctx, f.URL))
					persistGQL(graphqlscan.TestFieldDuplication(ctx, f.URL))
					persistGQL(graphqlscan.TestCircularFragmentComplexity(ctx, f.URL))
					for _, redosF := range graphqlscan.TestArgumentReDoS(ctx, f.URL, schema, func(msg string) {
						o.log(scanID, "graphqlscan: "+p.host+": "+msg)
					}) {
						persistGQL(redosF)
					}
					// SQLi/SSTI/command-injection through every String-typed
					// query/mutation argument introspection discovered --
					// reuses blindsqli/ssti/cmdinjection's own, already-
					// vetted confirmation engines (see argfuzz.go's own
					// doc comment for exactly why this isn't a GraphQL-
					// specific reimplementation of any of them). Not
					// gated behind a separate opt-in: EnableBlindSQLiExtractionTest
					// only controls whether a CONFIRMED SQLi oracle goes on
					// to extract real data, same role it already plays for
					// every other blindsqli call site in this file.
					for _, argF := range graphqlscan.TestArgumentInjection(ctx, f.URL, schema, matcher.Scope().EnableBlindSQLiExtractionTest, oobConfirmer, func(msg string) {
						o.log(scanID, "graphqlscan: "+p.host+": "+msg)
					}) {
						persistGQL(argF)
					}
					persistGQL(graphqlscan.TestPersistedQueryBypass(ctx, f.URL))
					persistGQL(graphqlscan.TestWebSocketSchemaLeak(ctx, f.URL))
					for _, wsF := range graphqlscan.TestWebSocketCSWSH(ctx, f.URL, baseURL, "", matcher.Scope().EnableAggressiveExploit) {
						persistGQL(wsF)
					}
				case strings.Contains(f.Title, "Swagger") || strings.Contains(f.Title, "OpenAPI"):
					docURL := f.URL
					body, _, err := fetchPageBody(ctx, client, docURL)
					if err != nil {
						continue
					}
					endpoints := apischema.Parse([]byte(body))
					if len(endpoints) == 0 {
						// f.URL was very likely a Swagger UI HTML page,
						// not the raw JSON doc -- NestJS (and some other
						// setups) serve the raw JSON one path segment
						// over, at "<mount>-json", regardless of where
						// the UI itself is actually mounted (unlike the
						// few fixed conventions curatedPaths already
						// tries directly). Worth one extra fetch before
						// giving up on a page that already looked like
						// API docs.
						jsonURL := docURL + "-json"
						o.log(scanID, "apischema: "+p.host+": "+docURL+" didn't parse as a JSON doc, trying "+jsonURL)
						if jsonBody, _, err := fetchPageBody(ctx, client, jsonURL); err == nil {
							if jsonEndpoints := apischema.Parse([]byte(jsonBody)); len(jsonEndpoints) > 0 {
								docURL, endpoints = jsonURL, jsonEndpoints
							}
						}
					}
					if len(endpoints) == 0 {
						continue
					}
					apiTargets := apischema.FuzzableURLs(baseURL, endpoints)
					o.log(scanID, fmt.Sprintf("apischema: %s: parsed %d documented endpoint(s) from %s, adding %d fuzzable URL(s) to the vulnerability scan",
						p.host, len(endpoints), docURL, len(apiTargets)))
					addExtraTargets(apiTargets...)
					hostAPIFuzzableURLs = append(hostAPIFuzzableURLs, apiTargets...)
					apiEndpoints.mu.Lock()
					apiEndpoints.items = append(apiEndpoints.items, endpoints...)
					apiEndpoints.mu.Unlock()
					for _, apiTarget := range apiTargets {
						emitAPIEndpointAsset(p.host, apiTarget)
					}
				}
			}

			certFindings := webenum.CheckCertificateFiles(ctx, client, baseURL, func(path string) {
				o.log(scanID, fmt.Sprintf("webenum: checking %s%s", baseURL, path))
			})
			for _, f := range certFindings {
				// Same listing rule as the curated-sensitive-paths loop
				// above: a still-blocked (403/401) path isn't "exposed" --
				// withhold this finding unless tryForbiddenBypass
				// independently confirms a real bypass (which persists its
				// own, honestly-titled finding when it does).
				if isBlockedEvidence(f.Evidence) {
					o.tryForbiddenBypass(ctx, scanID, assetIDPtr, f.Evidence, f.URL)
					continue
				}
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum:cert", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
				addDiscoverySeed(p.host, f.URL)
			}

			// An exposed directory LISTING of a log/support subpath (e.g.
			// /support/logs, /logs) -- a real, generic finding class the
			// curated-filename check above can't reach at all: it only
			// ever tries exact ROOT-level filenames, never a subdirectory,
			// and has no concept of "this response IS a listing page"
			// as its own distinct signal. Found live (2026-10-14, OWASP
			// Juice Shop): `app.use('/support/logs', serveIndex('logs',
			// {...}))` exposes exactly this, via the real, popular
			// serve-index npm package -- a common real-world misconfig
			// shape, not Juice-Shop-specific.
			for _, f := range webenum.TestLogDirectoryListing(ctx, client, baseURL, func(msg string) {
				o.log(scanID, "webenum: "+msg)
			}) {
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum:logs", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
				addDiscoverySeed(p.host, f.URL)
			}

			corsFindings := webenum.CheckCORS(ctx, client, baseURL)
			for _, f := range corsFindings {
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum:cors", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
			}

			// Does the host trust a client-supplied forwarded-for header
			// (spoofable source IP)? See CheckForwardedForTrust's own doc
			// comment -- FP-safe via an inert marker + baseline guard.
			for _, f := range webenum.CheckForwardedForTrust(ctx, client, baseURL) {
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum:xfftrust", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
			}
			// Is there an exposed, unauthenticated Socket.IO/Engine.IO
			// real-time endpoint? See CheckSocketIO's own doc comment.
			for _, f := range webenum.CheckSocketIO(ctx, client, baseURL) {
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum:socketio", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
			}
			// Is a WebDAV handler enabled (PROPFIND 207 Multi-Status)?
			// Confirmed via the protocol's own response shape, never the
			// OPTIONS Allow header alone -- see CheckWebDAV's doc comment.
			for _, f := range webenum.CheckWebDAV(ctx, client, baseURL) {
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum:webdav", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
			}
			// SAML/SSO attack surface (recon only -- XSW/assertion bugs
			// need a valid signed assertion). See CheckSAML's doc comment.
			for _, f := range webenum.CheckSAML(ctx, client, baseURL) {
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum:saml", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
			}
			// HTTP/2 smuggling surface: h2c prior-knowledge on the cleartext
			// port, and h2 header-value CRLF injection. Both confirmed via
			// the raw h2 framer (internal/h2raw) -- see h2smuggling's doc.
			for _, f := range h2smuggling.Test(ctx, baseURL, func(msg string) { o.log(scanID, "h2smuggling: "+p.host+": "+msg) }) {
				o.persistFinding(ctx, scanID, assetIDPtr, "h2smuggling", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited)
			}
			// gRPC service + Server Reflection (unauth API-surface dump).
			// See grpcscan's own doc comment -- FP-safe via application/grpc
			// + grpc-status, never a plain-200 guess.
			for _, f := range grpcscan.Test(ctx, baseURL, matcher.Scope().EnableAggressiveExploit, func(msg string) { o.log(scanID, "grpcscan: "+p.host+": "+msg) }) {
				o.persistFinding(ctx, scanID, assetIDPtr, "grpcscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited)
			}
			// Same check, now also against this host's own documented API
			// routes -- see hostAPIFuzzableURLs' own doc comment above for
			// why the bare homepage alone isn't enough.
			seenCORSURL := map[string]bool{baseURL: true}
			for _, apiURL := range hostAPIFuzzableURLs {
				if ctx.Err() != nil {
					break
				}
				if seenCORSURL[apiURL] {
					continue
				}
				seenCORSURL[apiURL] = true
				for _, f := range webenum.CheckCORS(ctx, client, apiURL) {
					o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum:cors", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
				}
			}

			var fuzzFindings []fuzz.Finding
			if matcher.Scope().EnableDirectoryFuzzing {
				hostTech.mu.Lock()
				tech := hostTech.m[p.host]
				hostTech.mu.Unlock()
				o.log(scanID, fmt.Sprintf("webenum: fuzzing %d tech-aware path(s) on %s (tech: %v)", fuzz.CandidateCount(tech), p.host, tech))
				fuzzFindings = fuzz.Fuzz(ctx, client, baseURL, tech, func(path string) {
					o.log(scanID, fmt.Sprintf("webenum: fuzzing %s%s", baseURL, path))
				}, func(hits, total int) {
					o.log(scanID, fmt.Sprintf("webenum:fuzz: %s: looks like a wildcard/catch-all host (%d/%d candidate paths returned \"present\") -- suppressing this pass's results", p.host, hits, total))
				}, getSecretDedup(p.host))
				for _, f := range fuzzFindings {
					// Same listing rule as the curated-sensitive-paths loop
					// above: a still-blocked (403/401) path isn't "exposed" --
					// withhold this finding unless tryForbiddenBypass
					// independently confirms a real bypass (which persists its
					// own, honestly-titled finding when it does). fuzzFindings
					// itself is untouched below (still used to seed extra
					// fuzz-target URLs regardless of persistence).
					if isBlockedEvidence(f.Evidence) {
						o.tryForbiddenBypass(ctx, scanID, assetIDPtr, f.Evidence, f.URL)
						continue
					}
					o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum:fuzz", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
					addDiscoverySeed(p.host, f.URL)
				}
				if len(fuzzFindings) > 0 {
					fuzzURLs := make([]string, 0, len(fuzzFindings))
					for _, f := range fuzzFindings {
						fuzzURLs = append(fuzzURLs, f.URL)
					}
					addExtraTargets(fuzzURLs...)
				}
			} else {
				o.log(scanID, fmt.Sprintf("webenum: fuzz phase skipped for %s (Directory Fuzzing not enabled for this scan)", p.host))
			}

			// Dedicated API-endpoint discovery -- a SEPARATE pass (its own
			// REST-resource-shaped wordlist, its own labeled findings) from
			// the generic content-discovery fuzzing just above: an
			// undocumented API's real sub-resources (api/users, api/auth/
			// login, api/cart/create, ...) follow naming conventions a
			// website-directory wordlist was never built to guess at. See
			// fuzz.apiWordlist's own doc comment for why this project's own
			// APIDocsSource/webenum curated-path checks never covered this
			// on their own -- both need the API to already be documented or
			// self-describing; this is the blind-discovery gap that leaves.
			o.log(scanID, fmt.Sprintf("webenum:apifuzz: fuzzing %d API-endpoint candidate(s) on %s", fuzz.APICandidateCount(), p.host))
			apiFuzzFindings := fuzz.FuzzAPI(ctx, client, baseURL, func(path string) {
				o.log(scanID, fmt.Sprintf("webenum: apifuzz: fuzzing %s%s", baseURL, path))
			}, func(hits, total int) {
				o.log(scanID, fmt.Sprintf("webenum:apifuzz: %s: looks like a wildcard/catch-all host (%d/%d candidate paths returned \"present\") -- suppressing this pass's results", p.host, hits, total))
			}, getSecretDedup(p.host))
			for _, f := range apiFuzzFindings {
				if isBlockedEvidence(f.Evidence) {
					o.tryForbiddenBypass(ctx, scanID, assetIDPtr, f.Evidence, f.URL)
					continue
				}
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum:apifuzz", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
				addDiscoverySeed(p.host, f.URL)
			}
			if len(apiFuzzFindings) > 0 {
				apiFuzzURLs := make([]string, 0, len(apiFuzzFindings))
				for _, f := range apiFuzzFindings {
					apiFuzzURLs = append(apiFuzzURLs, f.URL)
				}
				addExtraTargets(apiFuzzURLs...)
			}

			o.log(scanID, "deserialization: "+p.host+": checking for a live legacy JBoss invoker servlet (JMXInvokerServlet/EJBInvokerServlet)")
			jbossFindings := deserialization.ProbeJBossInvoker(ctx, baseURL)
			for _, f := range jbossFindings {
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "deserialization", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
			}

			if ctx.Err() == nil {
				if err := o.st.MarkHostPhaseDone(ctx, scanID, PhaseWebEnum, p.host); err != nil {
					log.Printf("scan %s: marking %s done for webenum: %v", scanID, p.host, err)
				}
			}
			done := atomic.AddInt32(&webenumDone, 1)
			o.progress(scanID, PhaseWebEnum, int(done), webenumTotal)
			o.log(scanID, fmt.Sprintf("webenum: finished %s (%d finding(s))", p.host, len(findings)+len(certFindings)+len(fuzzFindings)+len(apiFuzzFindings)+len(corsFindings)+len(jbossFindings)))
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}

	// ---- Phase: Google dorking (public exposure recon per host) ----
	if resumeIdx > phaseIndex(PhaseDorking) {
		o.log(scanID, "dorking: already completed before this scan was interrupted, skipping")
	} else {
		o.setPhase(ctx, scanID, PhaseDorking)

		// Ticket Trick precondition check: a single, company-name-level
		// lookup (not per-host, and not gated behind the Google dorking
		// API) for a live third-party helpdesk subdomain -- see
		// internal/modules/tickettrick for what this does and doesn't
		// check.
		root := matcher.Scope().RootDomain
		o.log(scanID, fmt.Sprintf("tickettrick: checking for a live helpdesk subdomain matching %q (Zendesk/Freshdesk)", root))
		ticketFindings := tickettrick.Scan(ctx, root)
		for _, f := range ticketFindings {
			o.persistFindingWithRequest(ctx, scanID, nil, "tickettrick", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
		}
		o.log(scanID, fmt.Sprintf("tickettrick: finished (%d finding(s))", len(ticketFindings)))
		if ctx.Err() != nil {
			return ctx.Err()
		}

		if !dorking.Available() {
			o.systemFinding(scanID, "Google dorking skipped",
				"BBTOOL_GOOGLE_API_KEY and BBTOOL_GOOGLE_CSE_ID are not both set; Google dorking for exposed files/credentials "+
					"was not run. See the README for how to create a Custom Search Engine (configured to search the entire "+
					"web) and API key.")
			o.log(scanID, "dorking: google api key/cse id not configured, skipping")
		} else {
			dorkHosts := inScope

			// Per-host resume: a scan interrupted partway through dorking
			// restarted this ENTIRE phase from the first host before this
			// -- silently re-spending Google's small daily free quota (100
			// queries/day) re-querying hosts already dorked. Same
			// mechanism as probe/portscan/webenum/authcrawl's own
			// MarkHostPhaseDone/CompletedHostsForPhase.
			alreadyDorked, err := o.st.CompletedHostsForPhase(ctx, scanID, PhaseDorking)
			if err != nil {
				log.Printf("scan %s: resume: reading dorking progress: %v", scanID, err)
				alreadyDorked = map[string]bool{}
			}
			if len(alreadyDorked) > 0 {
				var remaining []string
				for _, h := range dorkHosts {
					if !alreadyDorked[h] {
						remaining = append(remaining, h)
					}
				}
				o.log(scanID, fmt.Sprintf("dorking: resuming -- skipping %d host(s) already dorked before this scan was interrupted, %d remaining", len(dorkHosts)-len(remaining), len(remaining)))
				dorkHosts = remaining
			}

			if len(dorkHosts) > maxDorkHosts {
				o.systemFinding(scanID, "Google dorking host list truncated",
					fmt.Sprintf("%d in-scope host(s) discovered, which exceeds the dorking cap of %d. Google's Custom Search "+
						"API has a small daily free quota (100 queries/day) and each host issues %d queries, so only the "+
						"first %d hosts were dorked; this is a safety limit to protect your API quota, not a malfunction.",
						len(dorkHosts), maxDorkHosts, dorking.QueryCount(), maxDorkHosts))
				o.log(scanID, fmt.Sprintf("dorking: truncating %d host(s) down to the %d cap", len(dorkHosts), maxDorkHosts))
				dorkHosts = dorkHosts[:maxDorkHosts]
			}
			o.log(scanID, fmt.Sprintf("dorking: running %d google dork query template(s) against %d host(s)", dorking.QueryCount(), len(dorkHosts)))

			var dorkingDone int32
			dorkingTotal := len(dorkHosts)
			var quotaHit atomic.Bool
			runPool(ctx, dorkHosts, dorkingConcurrency, func(host string) {
				if quotaHit.Load() || ctx.Err() != nil {
					return
				}
				assetIDs.mu.Lock()
				id, ok := assetIDs.m[host]
				assetIDs.mu.Unlock()
				var assetIDPtr *int64
				if ok {
					assetIDPtr = &id
				}

				findings, err := dorking.Scan(ctx, host, func(q string) {
					o.log(scanID, "dorking: querying "+q)
				})
				for _, f := range findings {
					o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "dork:google", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
				}
				if err != nil {
					if errors.Is(err, dorking.ErrQuotaExceeded) {
						quotaHit.Store(true)
						o.systemFinding(scanID, "Google dorking stopped: API quota exceeded",
							"Google's Custom Search API reported the daily quota exhausted; remaining hosts were not dorked. "+
								"Wait for the quota to reset or enable billing on the Custom Search API to continue.")
						o.log(scanID, "dorking: google api quota exceeded, stopping dorking for the rest of this scan")
					} else if ctx.Err() == nil {
						o.systemFinding(scanID, fmt.Sprintf("Google dorking failed for %s", host), err.Error())
						o.log(scanID, fmt.Sprintf("dorking: %s: %v", host, err))
					}
				}

				// Only marked done on a genuine clean success: a quota-
				// exceeded host didn't actually get dorked (the query
				// itself never completed), and a cancelled context didn't
				// let it finish either -- both need a real retry on the
				// next resume, not a permanent skip.
				if err == nil && ctx.Err() == nil {
					if err := o.st.MarkHostPhaseDone(ctx, scanID, PhaseDorking, host); err != nil {
						log.Printf("scan %s: marking %s done for dorking: %v", scanID, host, err)
					}
				}
				done := atomic.AddInt32(&dorkingDone, 1)
				o.progress(scanID, PhaseDorking, int(done), dorkingTotal)
				o.log(scanID, fmt.Sprintf("dorking: finished %s (%d finding(s))", host, len(findings)))
			})
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}

	// ---- Phase: wpscan (WordPress-specific vulnerability enumeration) ----
	if resumeIdx > phaseIndex(PhaseWPScan) {
		o.log(scanID, "wpscan: already completed before this scan was interrupted, skipping")
	} else if !matcher.Scope().EnableWPScan {
		// Skipped entirely at the user's request -- don't even switch the
		// scan into this phase, mirroring EnablePortScan above, so the
		// dashboard's phase tracker (which hides this step when disabled)
		// never has to reconcile a phase index it isn't displaying.
		o.log(scanID, "wpscan: disabled for this scan, skipping")
	} else {
		o.setPhase(ctx, scanID, PhaseWPScan)
		if len(wpHosts.items) == 0 {
			o.log(scanID, "wpscan: no WordPress hosts detected, skipping")
		} else if !wpscan.Available() {
			o.systemFinding(scanID, "WPScan skipped",
				"wpscan is not installed; WordPress-specific vulnerability enumeration was not performed for the "+
					"WordPress host(s) detected. See the README for installation instructions.")
			o.log(scanID, "wpscan: wpscan not installed, skipping")
		} else {
			wpTargets := dedupeSameWordPressSite(wpHosts.items)
			if deduped := len(wpHosts.items) - len(wpTargets); deduped > 0 {
				o.log(scanID, fmt.Sprintf("wpscan: %d WordPress host(s) resolve to a site already covered by another host in the list, skipping the duplicates", deduped))
			}

			// Per-host resume: a scan interrupted partway through wpscan
			// (each host is itself a slow full plugin/theme enumeration
			// run, easily minutes per host) restarted this ENTIRE phase
			// from the first host before this -- silently re-running
			// wpscan against every already-finished host. Same mechanism
			// as probe/portscan/webenum/dorking/authcrawl's own
			// MarkHostPhaseDone/CompletedHostsForPhase.
			alreadyScanned, err := o.st.CompletedHostsForPhase(ctx, scanID, PhaseWPScan)
			if err != nil {
				log.Printf("scan %s: resume: reading wpscan progress: %v", scanID, err)
				alreadyScanned = map[string]bool{}
			}
			if len(alreadyScanned) > 0 {
				var remaining []probeResult
				for _, p := range wpTargets {
					if !alreadyScanned[p.host] {
						remaining = append(remaining, p)
					}
				}
				o.log(scanID, fmt.Sprintf("wpscan: resuming -- skipping %d WordPress host(s) already scanned before this scan was interrupted, %d remaining", len(wpTargets)-len(remaining), len(remaining)))
				wpTargets = remaining
			}

			if len(wpTargets) > maxWPScanHosts {
				o.systemFinding(scanID, "WPScan host list truncated",
					fmt.Sprintf("%d WordPress host(s) detected, which exceeds the wpscan cap of %d. A full wpscan run "+
						"with aggressive plugin detection can take many minutes per host, so only the first %d were "+
						"scanned; this is a safety limit, not a malfunction.", len(wpTargets), maxWPScanHosts, maxWPScanHosts))
				o.log(scanID, fmt.Sprintf("wpscan: truncating %d WordPress host(s) down to the %d cap", len(wpTargets), maxWPScanHosts))
				wpTargets = wpTargets[:maxWPScanHosts]
			}
			o.log(scanID, fmt.Sprintf("wpscan: running against %d WordPress host(s)", len(wpTargets)))

			// Once any host's vulnerable-only (vp/vt) attempt aborts --
			// almost always the WPScan API's small daily quota (25
			// requests/day on the free tier) exhausted after just the
			// first host or two -- nothing about the token/quota changes
			// for the rest of THIS scan run, so every subsequent host
			// skips straight to the full-wordlist fallback instead of
			// repeating the same doomed vp/vt attempt (and its own
			// multi-minute API-call wait) only to fall back anyway. Found
			// live: a real scan against yellowtail.nl and divd.fund where
			// the first host's "Your API limit has been reached" abort
			// meant the second host's own vp/vt attempt was ALWAYS going
			// to hit the identical wall.
			var vulnOnlyDisabled atomic.Bool

			var wpscanDone int32
			wpscanTotal := len(wpTargets)
			o.forEachProbed(ctx, wpTargets, wpscanConcurrency, func(p probeResult) {
				assetIDs.mu.Lock()
				id, ok := assetIDs.m[p.host]
				assetIDs.mu.Unlock()
				var assetIDPtr *int64
				if ok {
					assetIDPtr = &id
				}

				// wpscanConcurrency is 1 -- a single WordPress host whose
				// wpscan run wedges (network stall, a plugin-list fetch
				// that never returns, an API rate-limit wait with no
				// internal deadline) would otherwise block 100% of this
				// phase forever, since wpscan.Scan below was only ever
				// bounded by the whole-scan ctx. Same hang-prevention
				// valve as authcrawl's hostHangCircuitBreaker -- generous
				// enough to never cut off a real, slow-but-progressing
				// wpscan run.
				hostCtx, hostCancel := context.WithTimeout(ctx, hostHangCircuitBreaker)
				defer hostCancel()

				targetURL := p.res.FinalURL
				o.log(scanID, "wpscan: starting "+targetURL)
				start := time.Now()

				// lastStatus mirrors wpscan's most recent status line so the
				// heartbeat below can show what it was last confirmed doing,
				// not just a bare elapsed timer. wpscan itself gives no
				// finer-grained progress than "this category just finished"
				// in --format jsonl mode (its per-item progress bar is
				// hardcoded to the human-facing cli format only), so this is
				// the most specific live status actually available.
				var lastStatus struct {
					mu  sync.Mutex
					msg string
				}

				type wpscanResult struct {
					findings []wpscan.Finding
					err      error
				}
				resultCh := make(chan wpscanResult, 1)
				go func() {
					f, vulnOnlyFailed, err := wpscan.Scan(hostCtx, targetURL, vulnOnlyDisabled.Load(), func(msg string) {
						o.log(scanID, "wpscan: "+p.host+": "+msg)
						lastStatus.mu.Lock()
						lastStatus.msg = msg
						lastStatus.mu.Unlock()
					})
					if vulnOnlyFailed {
						vulnOnlyDisabled.Store(true)
					}
					resultCh <- wpscanResult{findings: f, err: err}
				}()

				var res wpscanResult
				ticker := time.NewTicker(wpscanHeartbeatInterval)
			heartbeat:
				for {
					select {
					case res = <-resultCh:
						ticker.Stop()
						break heartbeat
					case <-ticker.C:
						lastStatus.mu.Lock()
						status := lastStatus.msg
						lastStatus.mu.Unlock()
						o.log(scanID, fmt.Sprintf("wpscan: %s still running (%s elapsed) -- last update: %s",
							p.host, time.Since(start).Round(time.Second), status))
					case <-hostCtx.Done():
						ticker.Stop()
						res = <-resultCh // exec.CommandContext kills wpscan promptly on cancellation
						if ctx.Err() == nil {
							o.log(scanID, fmt.Sprintf("wpscan: %s: hit the per-host hang-safety timeout (%s) with no result -- killed and moving on to the next host", p.host, hostHangCircuitBreaker))
						}
						break heartbeat
					}
				}

				verified := wpscan.VerifyFindings(ctx, res.findings)
				for _, f := range verified {
					id := o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "wpscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
					triggerAutoWPPluginExploit(id, f, targetURL)
				}
				if res.err != nil && ctx.Err() == nil {
					o.systemFinding(scanID, fmt.Sprintf("WPScan reported an error for %s", p.host), res.err.Error())
					o.log(scanID, fmt.Sprintf("wpscan: %s: error: %v", p.host, res.err))
				}

				// WP REST API (/wp-json/) unauthenticated user
				// enumeration -- a separate endpoint from wpscan's own
				// ?author=1 redirect check above; a hardening rule that
				// blocks that redirect commonly forgets to also disable
				// this REST endpoint.
				if f, ok := wpscan.CheckRESTUserEnumeration(ctx, targetURL); ok {
					o.log(scanID, "wpscan: "+p.host+": "+f.Title)
					o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "wpscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
				}

				// XML-RPC (xmlrpc.php): availability, system.multicall
				// brute-force-amplification confirmation, and a pingback.ping
				// SSRF timing check -- none of wpscan's own checks or any
				// other bbtool module test this interface at all.
				o.log(scanID, "wpxmlrpc: "+p.host+": checking XML-RPC (xmlrpc.php) availability")
				if f, ok := wpxmlrpc.CheckAvailable(ctx, targetURL); ok {
					o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "wpxmlrpc", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)

					if f, ok := wpxmlrpc.CheckMulticallAmplification(ctx, targetURL); ok {
						o.log(scanID, "wpxmlrpc: "+p.host+": "+f.Title)
						o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "wpxmlrpc", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
					}

					if postURL, ok := wpxmlrpc.DiscoverRealPostURL(ctx, targetURL); ok {
						o.log(scanID, "wpxmlrpc: "+p.host+": trying pingback.ping SSRF timing check against "+postURL)
						if f, ok := wpxmlrpc.CheckPingbackTiming(ctx, targetURL, postURL, oobConfirmer); ok {
							o.log(scanID, "wpxmlrpc: "+p.host+": "+f.Title)
							o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "wpxmlrpc", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
						}
					}
				}

				// CVE-2026-87902: unauthenticated path-traversal in
				// WordPress core's page-template resolution, actively
				// exploited in the wild within hours of disclosure
				// (2026-09-22) -- see wppagetemplate's own package doc
				// comment for the full technical chain. Runs
				// unconditionally for every WordPress host reached here,
				// independent of the plugin/theme enumeration above:
				// it's a handful of plain HTTP requests, not the
				// wpscan binary, so there's no reason to gate it behind
				// wpscan.Available() the way the enumeration itself is.
				o.log(scanID, "wppagetemplate: "+p.host+": checking for CVE-2026-87902 (WordPress core page-template path traversal)")
				if f, ok := wppagetemplate.Test(ctx, nil, targetURL, func(msg string) {
					o.log(scanID, "wppagetemplate: "+p.host+": "+msg)
				}); ok {
					o.log(scanID, "wppagetemplate: "+p.host+": "+f.Title)
					o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "wppagetemplate", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
				}

				elapsed := time.Since(start).Round(time.Second)
				o.log(scanID, fmt.Sprintf("wpscan: finished %s in %s (%d finding(s))", p.host, elapsed, len(res.findings)))

				// Guarded on the OUTER ctx (the whole scan's cancellation),
				// not hostCtx (this host's own hang-safety timeout): a host
				// that hit the per-host circuit breaker still genuinely
				// finished being PROCESSED (wpscan was killed and this
				// closure ran to completion) and shouldn't be retried on
				// every future resume only to hang again the same way --
				// but a host cut off because the whole scan was cancelled
				// did not, and must be redone on the next resume.
				if ctx.Err() == nil {
					if err := o.st.MarkHostPhaseDone(ctx, scanID, PhaseWPScan, p.host); err != nil {
						log.Printf("scan %s: marking %s done for wpscan: %v", scanID, p.host, err)
					}
				}
				done := atomic.AddInt32(&wpscanDone, 1)
				o.progress(scanID, PhaseWPScan, int(done), wpscanTotal)
			})
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}

	// ---- Resume: reconstruct authenticated sessions for hosts whose
	// authcrawl phase ALREADY fully completed in an earlier, interrupted
	// attempt of this scan -- covers BOTH ways that can be true: the
	// scan's own phase pointer already advanced past authcrawl entirely
	// (resumeIdx > phaseIndex(PhaseAuthCrawl), the check right below this
	// block), or this specific host was individually marked done before
	// the scan was interrupted mid-phase (MarkHostPhaseDone). Either way,
	// such a host is never re-entered by the main crawl loop below, so
	// without this, hostAuthClient/hostLoginURL are NEVER populated for
	// it on a resumed process (the map starts empty every restart -- a
	// session cookie is never persisted anywhere, unlike a page URL) --
	// found live (2026-09-22): every later phase (formchecks/uploadtest/
	// BOLA/jslibs) then silently tested such a host as an anonymous
	// visitor for the rest of the scan, no error, no log line. This also
	// covers the identical gap for authharden's session-fixation/
	// brute-force/logout-invalidation checks, which need a FRESH login's
	// own loginPreCookies/loginCookies/loginURLForHardening to run at
	// all (see runAuthHardenTests) -- those are plain local variables
	// inside the main crawl closure below, which a skipped-as-done host
	// never enters, so EnableAuthHardeningTest silently never ran for
	// such a host either. Deliberately does NOT redo the full page
	// crawl (the expensive part) -- hostPages for these hosts is already
	// recovered separately, from the persisted scan_targets table, right
	// after this scan's own extraTargets are loaded above.
	{
		authCred := matcher.Scope()
		completedAuthHosts, err := o.st.CompletedHostsForPhase(ctx, scanID, PhaseAuthCrawl)
		if err != nil {
			log.Printf("scan %s: reading authcrawl host progress for resume-relogin: %v", scanID, err)
			completedAuthHosts = nil
		}
		// See authHardenTrackingPhase's own doc comment: without this,
		// every resume that takes this relogin-only path re-ran the real
		// brute-force/lockout test against the real account again, with
		// no gate at all.
		completedAuthHardenHosts, ahErr := o.st.CompletedHostsForPhase(ctx, scanID, authHardenTrackingPhase)
		if ahErr != nil {
			log.Printf("scan %s: reading authharden host progress for resume-relogin: %v", scanID, ahErr)
			completedAuthHardenHosts = nil
		}
		var reloginTargets []probeResult
		for _, p := range liveHosts.items {
			if !completedAuthHosts[p.host] {
				continue
			}
			_, hasCred := authCred.CredentialFor(p.host)
			_, hasCookieCred := authCred.CookieCredentialFor(p.host)
			if hasCred || hasCookieCred {
				reloginTargets = append(reloginTargets, p)
			}
		}
		if len(reloginTargets) > 0 {
			o.log(scanID, fmt.Sprintf("authcrawl: resume: re-establishing %d already-authenticated session(s) from an earlier attempt of this scan (not re-crawling -- their pages were already recovered)", len(reloginTargets)))
			var reloginBrowser *authcrawl.Browser
			if hasAnyAuthCredTarget := func() bool {
				for _, p := range reloginTargets {
					if _, hasCred := authCred.CredentialFor(p.host); hasCred {
						return true
					}
				}
				return false
			}(); hasAnyAuthCredTarget {
				b, err := authcrawl.Launch(ctx, authCrawlConcurrency, authCred.EnableVisibleBrowserDemo)
				if err != nil {
					o.log(scanID, "authcrawl: resume: browser launch failed, could not re-establish password-based sessions: "+err.Error())
				} else {
					// See Browser.SetAllowedHost's own doc comment: without
					// this, a first-page redirect during resume could hand
					// effectiveHost to an unrelated external host, exactly
					// like the live incident that introduced this method.
					b.SetAllowedHost(matcher.Allowed)
					reloginBrowser = b
				}
			}
			o.forEachProbed(ctx, reloginTargets, authCrawlConcurrency, func(p probeResult) {
				assetIDs.mu.Lock()
				id, ok := assetIDs.m[p.host]
				assetIDs.mu.Unlock()
				var assetIDPtr *int64
				if ok {
					assetIDPtr = &id
				}
				baseURL := p.res.Scheme + "://" + hostAuthority(p.host)

				if cookieCred, hasCookieCred := authCred.CookieCredentialFor(p.host); hasCookieCred {
					cookies := authcrawl.ParseCookieText(cookieCred.Cookie)
					if len(cookies) == 0 {
						return
					}
					client := authcrawl.HTTPClient(ctx, cookies, baseURL, "")
					hostAuthClient.mu.Lock()
					hostAuthClient.m[p.host] = client
					hostAuthClient.mu.Unlock()
					o.watchForExpiredSession(ctx, scanID, assetIDPtr, p.host, baseURL, client)
					o.log(scanID, "authcrawl: resume: "+p.host+": re-applied the provided session cookie")
					return
				}
				cred, hasCred := authCred.CredentialFor(p.host)
				if !hasCred || reloginBrowser == nil {
					return
				}
				hostCtx, hostCancel := context.WithTimeout(ctx, hostHangCircuitBreaker)
				defer hostCancel()
				result := reloginBrowser.Login(hostCtx, baseURL, cred.Username, cred.Password, cred.LoginURL)
				if !result.Success {
					o.log(scanID, fmt.Sprintf("authcrawl: resume: %s: could not re-establish the session (%s) -- this host's remaining phases will run unauthenticated", p.host, result.Reason))
					return
				}
				// "" for authHeader: Login() alone (no Crawl() in this
				// resume-relogin-only path) never observes a real
				// authenticated XHR/Fetch call to capture one from -- the
				// NEXT full Crawl() pass this host gets, if any, will
				// pick one up and refresh this same client via
				// RefreshAuthHeader, same as it already does for cookies.
				client := authcrawl.HTTPClient(ctx, result.Cookies, baseURL, "")
				hostAuthClient.mu.Lock()
				hostAuthClient.m[p.host] = client
				hostAuthClient.mu.Unlock()
				hostLoginURL.mu.Lock()
				hostLoginURL.m[p.host] = result.LoginURL
				hostLoginURL.mu.Unlock()
				o.watchForExpiredSessionWithRelogin(ctx, scanID, assetIDPtr, p.host, baseURL, client, cred.Username, cred.Password, result.LoginURL)
				o.log(scanID, "authcrawl: resume: "+p.host+": re-logged in successfully ("+result.Reason+")")

				if authCred.EnableAuthHardeningTest && !completedAuthHardenHosts[p.host] {
					hostPages.mu.Lock()
					pages := append([]string(nil), hostPages.m[p.host]...)
					hostPages.mu.Unlock()
					o.runAuthHardenTests(ctx, scanID, assetIDPtr, reloginBrowser, hostCtx, p.host, baseURL, cred, result.PreLoginCookies, result.Cookies, result.LoginURL, pages)
					if hostCtx.Err() == nil {
						if err := o.st.MarkHostPhaseDone(context.Background(), scanID, authHardenTrackingPhase, p.host); err != nil {
							log.Printf("scan %s: persisting authharden completion for %s: %v", scanID, p.host, err)
						}
					}
				} else if authCred.EnableAuthHardeningTest {
					o.log(scanID, "authharden: "+p.host+": already tested in an earlier attempt of this scan, skipping -- brute-force/lockout testing never repeats against the same real account")
				}
			})
			if reloginBrowser != nil {
				// Explicit, not deferred: this whole block sits directly in
				// RunScan's own body, not a separate function, so a defer
				// here would hold the browser process open until the ENTIRE
				// rest of the scan finishes (hours, on a long one) instead
				// of right after this short-lived relogin pass is done.
				reloginBrowser.Close()
			}
		}
	}

	// ---- Phase: browser-driven crawl (every live host; login attempted where credentials were given) ----
	// Every page visited here -- before login and after -- is opened in
	// a real (headless) browser tab, not fetched via a bare HTTP GET:
	// that's the only way to see JS-rendered forms/links the way an
	// actual visitor would, and it's what makes the login step itself
	// trustworthy (typing into the real form fields and submitting them,
	// rather than crafting an HTTP POST by hand).
	if resumeIdx > phaseIndex(PhaseAuthCrawl) {
		o.log(scanID, "authcrawl: already completed before this scan was interrupted, skipping")
	} else {
		o.setPhase(ctx, scanID, PhaseAuthCrawl)
		authScope := matcher.Scope()
		// singlePageHost/filterSinglePage (single-page mode) are
		// computed once, near the top of run, and reused here -- see
		// their own doc comment there.
		if len(liveHosts.items) == 0 {
			o.log(scanID, "authcrawl: no live hosts to crawl, skipping")
		} else {
			// No host-count cap: every live host gets crawled. What actually
			// bounds this phase is a time budget per host (below) plus the
			// tab-concurrency limit, not an arbitrary "first N hosts" cutoff
			// that would silently leave some subdomains completely unchecked.
			//
			// A host already recorded as fully done (MarkHostPhaseDone,
			// from an earlier attempt of this same phase before an
			// interruption) is filtered out here -- resuming a scan used
			// to always restart this ENTIRE phase from the first host,
			// silently redoing every already-finished host's login/crawl/
			// DOM-XSS-testing from scratch, which on a project resumed
			// many times over one long day was pure wasted time.
			completedHosts, err := o.st.CompletedHostsForPhase(ctx, scanID, PhaseAuthCrawl)
			if err != nil {
				log.Printf("scan %s: reading authcrawl host progress: %v", scanID, err)
				completedHosts = nil
			}
			// See authHardenTrackingPhase's own doc comment: a host whose
			// authcrawl work is interrupted AFTER runAuthHardenTests
			// already ran but BEFORE MarkHostPhaseDone(PhaseAuthCrawl)
			// saves re-enters this exact closure from scratch on the next
			// resume (completedHosts above doesn't have it yet) -- without
			// this, that re-run would fire the real brute-force/lockout
			// test against the real account a second time too.
			completedAuthHardenHosts, ahErr := o.st.CompletedHostsForPhase(ctx, scanID, authHardenTrackingPhase)
			if ahErr != nil {
				log.Printf("scan %s: reading authharden host progress: %v", scanID, ahErr)
				completedAuthHardenHosts = nil
			}
			// See postLoginAnalysisTrackingPhase's own doc comment.
			completedPostLoginHosts, plErr := o.st.CompletedHostsForPhase(ctx, scanID, postLoginAnalysisTrackingPhase)
			if plErr != nil {
				log.Printf("scan %s: reading post-login-analysis host progress: %v", scanID, plErr)
				completedPostLoginHosts = nil
			}
			var crawlTargets []probeResult
			for _, p := range liveHosts.items {
				if completedHosts[p.host] {
					continue
				}
				crawlTargets = append(crawlTargets, p)
			}
			if skipped := len(liveHosts.items) - len(crawlTargets); skipped > 0 {
				o.log(scanID, fmt.Sprintf("authcrawl: %d host(s) already fully crawled in an earlier attempt of this scan, skipping them", skipped))
			}

			if len(crawlTargets) == 0 {
				o.log(scanID, "authcrawl: every live host was already fully crawled in an earlier attempt, nothing left to do")
			} else {

				// One shared browser process for this entire phase (many tabs,
				// bounded by authCrawlConcurrency, never one process per host)
				// -- the actual safeguard against this turning into dozens of
				// Chromium processes and hanging the machine.
				browser, err := authcrawl.Launch(ctx, authCrawlConcurrency, matcher.Scope().EnableVisibleBrowserDemo)
				if err != nil {
					o.systemFinding(scanID, "Browser-driven crawl unavailable",
						fmt.Sprintf("Could not launch the headless browser used for login/crawl: %v. Pages beyond each "+
							"host's homepage were not crawled for this scan.", err))
					o.log(scanID, "authcrawl: browser launch failed: "+err.Error())
				} else {
					// defer, not the bare trailing call this replaced --
					// that call sat ~1000 lines below, reached only by
					// falling through this entire authcrawl+vuln-testing
					// block's normal happy path. Found live (2026-10-08):
					// cancelling a scan mid-authcrawl (ctx cancelled, the
					// scattered ctx.Err() checks scattered through that
					// block make forEachProbed's per-host goroutines
					// no-op their way to an early return) could still
					// leave this call unreached on some exit path --
					// confirmed by an orphaned chrome.exe process group,
					// parented by a long-dead PID, still alive and
					// competing for the same machine's CPU/network with a
					// LATER scan's own freshly-launched browser against
					// the same target, degrading that browser's render
					// timing enough to make its own login-page detection
					// miss the password field within its retry budget. A
					// defer right after a successful launch is reached on
					// every exit from this function -- cancellation,
					// panic, or the normal path alike -- the same
					// guarantee Shutdown's own doc comment already
					// promised but this bare call didn't actually provide.
					defer browser.Close()
					// See Browser.SetAllowedHost's own doc comment: without
					// this, a first-page redirect (the main crawl itself, a
					// "crawl into discovered directory" sub-crawl, etc.)
					// could hand effectiveHost to an unrelated external
					// host -- the live incident that introduced this method.
					browser.SetAllowedHost(matcher.Allowed)

					o.log(scanID, fmt.Sprintf("authcrawl: crawling %d host(s) in a real browser (logging in where credentials were given)", len(crawlTargets)))

					var authDone int32
					authTotal := len(crawlTargets)
					o.forEachProbed(ctx, crawlTargets, authCrawlConcurrency, func(p probeResult) {
						assetIDs.mu.Lock()
						id, ok := assetIDs.m[p.host]
						assetIDs.mu.Unlock()
						var assetIDPtr *int64
						if ok {
							assetIDPtr = &id
						}

						// Hydrate this host's skip cache BEFORE the crawl (and its
						// onPageLoaded domxss/upload sub-tests) starts, not only
						// later when formchecks' own loadSkippedPages call runs --
						// found live (2026-09-29, server.vulnapp.id/mutillidae/):
						// isPageSkipped is a pure in-memory-cache read with "not
						// yet known to be skipped" as its safe default for a host
						// this process hasn't hydrated yet. That default is wrong
						// for a page that was durably skipped in an EARLIER attempt
						// of this same scan (a crash/resume, or simply the server
						// restarting) -- a fresh process has an empty cache for
						// every host until something hydrates it, and formchecks'
						// own call happens only much later. Without this, every
						// onPageLoaded skip-gate added above (and the mid-callback
						// ones between each domxss sub-test) read that cold, empty
						// cache and let every already-skipped page's domxss/upload
						// testing run again in full on the very next resume.
						o.loadSkippedPages(ctx, scanID, p.host)

						baseURL := p.res.Scheme + "://" + hostAuthority(p.host)
						cred, hasCred := authScope.CredentialFor(p.host)
						cookieCred, hasCookieCred := authScope.CookieCredentialFor(p.host)

						// No per-host coverage budget: explicit user instruction
						// is that every page of an in-scope host -- reached via
						// a plain link, AJAX-revealed content, or a dismissed
						// popup -- gets crawled and tested, with no arbitrary
						// clock cutting it short. That stays gone. hostHangCtx
						// only guards against the host never finishing at all
						// (see hostHangCircuitBreaker) -- it's sized in hours,
						// so it never trims a slow-but-progressing host's
						// coverage, only frees the worker slot for a genuinely
						// wedged one. hostCtx is used for every browser call
						// below instead of ctx directly, kept as its own
						// variable so this stays a small, obvious diff.
						hostCtx, hostCancel := context.WithTimeout(ctx, hostHangCircuitBreaker)
						defer hostCancel()

						crawlLabel := "public pages"
						crawlBudget := maxPublicCrawlPages
						var loginCookies []*http.Cookie
						// loginAuthHeader mirrors loginCookies for a real
						// browser session's own "Authorization" header
						// instead of its cookie jar -- see
						// CrawlResult.CapturedAuthHeader's own doc comment.
						// Starts "" (Login() alone never observes one,
						// only a subsequent Crawl() pass does) and gets
						// refreshed via authcrawl.RefreshAuthHeader once
						// Crawl() returns, exactly like loginCookies
						// itself gets refreshed via
						// refreshAuthClientCookies.
						var loginAuthHeader string
						var loginLocalStorage map[string]string
						var loginPreCookies []*http.Cookie
						var loginURLForHardening string
						// reloginCred carries this host's real username/password
						// (plus the resolved login page) into every browser.Crawl()
						// call below and into uploadtest.TestViaBrowser -- see
						// authcrawl/relogin.go's own doc comment for why a mid-
						// battery/mid-crawl session death needs this to recover
						// in place, on the SAME live tab, rather than silently
						// "crawling"/"testing" a login page for the rest of the
						// scan. Left zero-value (cred.Username == "") whenever
						// login wasn't attempted or didn't succeed -- Relogin
						// itself already treats that as "nothing to retry with"
						// and reports an honest failure rather than guessing.
						var reloginCred authcrawl.ReloginCredentials
						// loginExtraSeeds carries result.PostLoginURL (declared
						// out here since the login result itself is scoped to
						// the "case hasCred" block below) into the main Crawl
						// call further down -- see PostLoginURL's own doc
						// comment for why the crawl needs this seed at all.
						// Left nil (so Crawl behaves exactly as it always has)
						// whenever login wasn't attempted, didn't succeed, or a
						// session cookie was supplied instead of a scripted
						// login.
						var loginExtraSeeds []string
						switch {
						case hasCookieCred:
							// A supplied session cookie always wins over a
							// scripted username/password login and skips it
							// entirely -- this exists specifically for logins
							// bbtool cannot automate (OTP/2FA, SSO, CAPTCHA),
							// so there is no login page to drive here at all.
							cookies := authcrawl.ParseCookieText(cookieCred.Cookie)
							if len(cookies) == 0 {
								o.log(scanID, "authcrawl: "+p.host+": the provided session cookie had no parseable name=value pairs, crawling public pages")
							} else {
								crawlLabel = "authenticated pages"
								crawlBudget = maxAuthCrawlPages
								loginCookies = cookies
								client := authcrawl.HTTPClient(ctx, cookies, baseURL, "")
								hostAuthClient.mu.Lock()
								hostAuthClient.m[p.host] = client
								hostAuthClient.mu.Unlock()
								o.watchForExpiredSession(ctx, scanID, assetIDPtr, p.host, baseURL, client)
								// Verify the cookie actually keeps the app logged in before
								// claiming it. A client-side SPA can accept the cookie (and
								// even /api/auth/session) yet still bounce to /login when its
								// own token-refresh handshake fails on a replayed session --
								// in which case we'd otherwise silently crawl only public
								// pages while reporting "authenticated." See
								// VerifyCookieSession's own doc comment (confirmed live on
								// arkenone.arken.legal). Fails open, so a browser hiccup never
								// wrongly blocks a working crawl.
								if authed, landed := browser.VerifyCookieSession(hostCtx, baseURL, cookies); !authed {
									o.log(scanID, fmt.Sprintf("authcrawl: %s: the supplied session cookie did NOT keep the app logged in -- it bounced to %s (a client-side login redirect, common when a replayed/rotated SSO session can't refresh its token). Paste a FRESH cookie to crawl authenticated pages.", p.host, landed))
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "authcrawl", "Supplied session cookie is not keeping the app logged in",
										webenum.SeverityInfo,
										fmt.Sprintf("A session cookie was provided for %s and accepted at the HTTP layer, but loading the app in a real browser "+
											"with it still redirected to a login page (%s). This is common when the cookie's SSO/refresh token has already been "+
											"rotated by the live session it was copied from -- the app's client-side token handshake then fails and logs the "+
											"browser out. Only this host's PUBLIC pages will be crawled until a fresh cookie is supplied. Fix: re-export the "+
											"cookie immediately before the scan and don't keep using that browser session afterwards.", p.host, landed),
										"", baseURL, false, "")
									o.triggerCookiePopup(ctx, scanID, assetIDPtr, p.host, "")
									// The crawl below still runs (public pages), so label it
									// honestly rather than "authenticated pages" -- the cookie
									// didn't hold. If a fresh cookie is pasted into the popup,
									// the watch's client picks it up for the later vuln phase.
									crawlLabel = "public pages"
								} else if landed == "" {
									// VerifyCookieSession fails open when the browser can't
									// even load the page -- nothing was verified, so don't
									// claim it was.
									o.log(scanID, "authcrawl: "+p.host+": using the provided session cookie, but could NOT verify it -- the browser failed to load "+baseURL+" (possible bot-detection/WAF block); crawling with the cookie anyway")
								} else {
									o.log(scanID, "authcrawl: "+p.host+": using the provided session cookie -- the app did not bounce to a login page ("+landed+"), crawling authenticated, no login attempted")
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "authcrawl", "Session cookie supplied for this host",
										webenum.SeverityInfo,
										fmt.Sprintf("A session cookie was provided for %s -- the automated login form was skipped entirely, the session was verified "+
											"as logged in (the app did not bounce to a login page), and this host is being crawled as an authenticated user.", p.host),
										"", baseURL, false, "")
								}
							}
						case hasCred:
							o.log(scanID, "authcrawl: checking "+baseURL+" for a login page")
							result := browser.Login(hostCtx, baseURL, cred.Username, cred.Password, cred.LoginURL)
							switch {
							case !result.Attempted:
								// Only reachable when no LoginURL was given at all --
								// see Login's own doc comment: a provided LoginURL that
								// turns out to have no password field is reported as
								// Attempted=true/Success=false instead (the !Success
								// case below), with a specific reason, since the user
								// pointed bbtool at an exact page.
								o.log(scanID, "authcrawl: "+p.host+": no login page found, crawling public pages")
							case !result.Success:
								o.log(scanID, fmt.Sprintf("authcrawl: %s: login failed -- %s -- crawling public pages", p.host, result.Reason))
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "authcrawl", "Login attempt did not succeed",
									webenum.SeverityInfo,
									fmt.Sprintf("Tried the provided credentials against the login page found at %s, but they "+
										"did not appear to work (%s). This host's public pages were still crawled/tested.",
										result.LoginURL, result.Reason),
									"", result.LoginURL, false, result.RawRequest)
							default:
								o.log(scanID, fmt.Sprintf("authcrawl: %s: login succeeded (%s) -- crawling authenticated", p.host, result.Reason))
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "authcrawl", "Login succeeded",
									webenum.SeverityInfo,
									fmt.Sprintf("The provided credentials were accepted at the login page found at %s (%s). "+
										"This host is now being crawled as an authenticated user, not just its public pages.",
										result.LoginURL, result.Reason),
									"", result.LoginURL, false, result.RawRequest)
								// The login submission itself (NoSQLi/SQLi login-bypass's
								// single highest-value target -- see
								// addCapturedEndpoints' own doc comment) is captured here
								// too, not just the crawl's later XHR/Fetch traffic: it
								// fires before Crawl() is even called, so Crawl's own
								// hijack router never sees it.
								addCapturedEndpoints(p.host, []authcrawl.CapturedRequest{result.CapturedRequest}, true, false)
								crawlLabel = "authenticated pages"
								crawlBudget = maxAuthCrawlPages
								loginCookies = result.Cookies
								loginLocalStorage = result.LocalStorage
								loginPreCookies = result.PreLoginCookies
								loginURLForHardening = result.LoginURL
								reloginCred = authcrawl.ReloginCredentials{Username: cred.Username, Password: cred.Password, LoginURL: result.LoginURL}
								if result.PostLoginURL != "" {
									loginExtraSeeds = []string{result.PostLoginURL}
								}
								// "" for authHeader here too: this is the
								// SCRIPTED-login moment, before the main
								// Crawl() call below has ever observed a
								// real authenticated request. This same
								// client gets refreshed via
								// authcrawl.RefreshAuthHeader once that
								// crawl returns with a real captured value.
								client := authcrawl.HTTPClient(ctx, result.Cookies, baseURL, "")
								hostAuthClient.mu.Lock()
								hostAuthClient.m[p.host] = client
								hostAuthClient.mu.Unlock()
								// WithRelogin (not the plain watchForExpiredSession the
								// CookieCredential branch above uses): a real username/
								// password is on file for this host, so a later session
								// death can be resolved by automatically logging in
								// again instead of always pausing the whole host and
								// asking a human to paste a fresh cookie.
								o.watchForExpiredSessionWithRelogin(ctx, scanID, assetIDPtr, p.host, baseURL, client, cred.Username, cred.Password, result.LoginURL)
							}
							if result.LoginURL != "" {
								// The login page itself carries real form fields
								// (username/password, sometimes more) worth testing
								// for injection regardless of whether the scripted
								// login attempt succeeded -- previously this page was
								// discarded entirely whenever Login did not report
								// Success, since the crawl that follows starts fresh
								// from baseURL and has no reason to ever reach an
								// unlinked login URL the user typed in by hand (not
								// discovered via link-following or directory fuzzing).
								// Found live: a login.php with a real password field
								// never got fed to blindsqli/sqliauthbypass/nosqli at
								// all because the login attempt against it failed.
								//
								// result.DiscoveredLinks (a "Register"/"Signup" link was
								// the real case that surfaced this) are included here too
								// -- this Login() call is the only point in the whole
								// scan that ever loads the login page's real,
								// unauthenticated content in a browser, so a link that
								// exists ONLY there is otherwise never discovered by
								// anything else (see DiscoveredLinks's own doc comment).
								mergeCrawlResult(p.host, authcrawl.CrawlResult{Pages: append([]string{result.LoginURL}, result.DiscoveredLinks...)})
								hostLoginURL.mu.Lock()
								hostLoginURL.m[p.host] = result.LoginURL
								hostLoginURL.mu.Unlock()
							}
							// Attempted regardless of whether the login itself
							// succeeded -- registration is its own pre-
							// authentication flow (see authcrawl.Browser.
							// AttemptRegistration's own package doc comment):
							// a modern SPA's client-side-only form validation
							// can reject a dangerous value the raw JSON API
							// underneath accepts outright with zero
							// sanitization, a real, common gap this closes
							// generically (the captured endpoint feeds the
							// same storedxss/blindsqli/... TestAPIEndpoint
							// battery every other captured endpoint already
							// does, with no app-specific code needed).
							regResult := browser.AttemptRegistration(hostCtx, baseURL, result.DiscoveredLinks)
							if regResult.Attempted && regResult.Success && regResult.CapturedRequest.Method != "" {
								o.log(scanID, fmt.Sprintf("authcrawl: %s: registration form submitted at %s, captured for testing", p.host, regResult.RegisterURL))
								addCapturedEndpoints(p.host, []authcrawl.CapturedRequest{regResult.CapturedRequest}, false, true)
							} else if regResult.Attempted {
								o.log(scanID, fmt.Sprintf("authcrawl: %s: registration attempt at %s did not complete (%s)", p.host, regResult.RegisterURL, regResult.Reason))
							}
							// Same gap, same fix shape, for a contact/
							// feedback/review-style free-text message
							// form (see authcrawl.Browser.AttemptMessageForm's
							// own package doc comment) -- also handles a
							// "weak" CAPTCHA whose own challenge text is
							// plainly readable in the DOM, generically
							// (never hardcoded to one target's markup).
							msgResult := browser.AttemptMessageForm(hostCtx, baseURL, result.DiscoveredLinks)
							if msgResult.Attempted && msgResult.Success && msgResult.CapturedRequest.Method != "" {
								o.log(scanID, fmt.Sprintf("authcrawl: %s: message/feedback form submitted at %s, captured for testing", p.host, msgResult.FormURL))
								addCapturedEndpoints(p.host, []authcrawl.CapturedRequest{msgResult.CapturedRequest}, false, false)
							} else if msgResult.Attempted {
								o.log(scanID, fmt.Sprintf("authcrawl: %s: message/feedback form attempt at %s did not complete (%s)", p.host, msgResult.FormURL, msgResult.Reason))
							}
						default:
							o.log(scanID, "authcrawl: "+p.host+": no credentials provided, crawling public pages")
						}

						// Browser-driven file-upload testing (any live file
						// input, form-wrapped or not -- see jsupload.go for why
						// a <form> ancestor doesn't mean the classic static-
						// HTML path already covers it) has to happen
						// synchronously during the crawl, right when each page
						// is live -- there's no action URL to hand a plain HTTP
						// client afterward the way the classic-form path works
						// for a page whose form a plain GET can actually see.
						// Runs on every distinct page the crawl reaches, not
						// just the first N -- a real site can have more than
						// one upload widget (a profile picture AND a document-
						// attachment form, say), and stopping early would
						// silently skip the rest. No per-host counter/ceiling
						// here anymore, per explicit user instruction: every
						// page goes through every check.
						// uploadTestedURLs dedupes browser-driven upload
						// testing by exact page URL, host-scoped: declared
						// once here and shared by EVERY browser.Crawl() call
						// for this host below -- the main crawl AND each of
						// the directory-recursion loop's own sub-crawls,
						// which otherwise each independently rediscover (and
						// re-test) the same globally-linked page. Found live
						// (2026-09-24): a page linked from every page's own
						// nav/footer (e.g. testimonials.php) got its upload
						// widget tested 3-4 times in one scan -- once per
						// directory-recursion sub-crawl that happened to walk
						// back to it via that shared link, since
						// authcrawl.Browser.Crawl's own visited-set is local
						// to a single call and has no cross-call memory. The
						// same pattern already exists for cloudBucketsTested/
						// wsTested/oauthTested/jsEndpointsTested above -- this
						// was the one missing "already tested" guard.
						uploadTestedURLs := struct {
							mu     sync.Mutex
							tested map[string]bool
						}{tested: map[string]bool{}}

						// jsFormsTested/domxssTested are uploadTestedURLs' own
						// missing siblings -- found live (stagingadmin.
						// expertwitnessgateway.co.uk, 2026-10-19): /dashboard
						// got its JS-rendered-form extraction (+ active form
						// submission, + icon-revealed search box) and its
						// entire 6-technique domxss battery re-run 7 times in
						// one scan, because EVERY page linked to /login (its
						// own nav, present on every authenticated page), and
						// for an already-logged-in session /login always
						// redirects straight back to /dashboard -- each of
						// the main crawl AND every "discovered directory"
						// sub-crawl that independently walked back to /login
						// landed back on /dashboard and reran its full
						// battery, since (exactly like uploadTestedURLs'
						// own doc comment already explains) authcrawl.
						// Browser.Crawl's visited-set is local to one call,
						// with no cross-call memory. uploadTestedURLs itself
						// already guards against this for upload testing;
						// these two never got the same guard for the two
						// OTHER per-page batteries that run earlier in this
						// same callback.
						jsFormsTested := struct {
							mu     sync.Mutex
							tested map[string]bool
						}{tested: map[string]bool{}}
						domxssTested := struct {
							mu     sync.Mutex
							tested map[string]bool
						}{tested: map[string]bool{}}

						onPageLoaded := func(livePage *rod.Page, loadedURL string) {
							// Honor a live "Skip" click the same way the
							// formchecks battery's own runCheck/isPageSkipped
							// gate does below -- found live (2026-09-29):
							// this callback runs entirely during the
							// authcrawl crawl phase, before formchecks'
							// per-host loadSkippedPages/runCheck gating ever
							// applies to this URL, so a page skipped mid-crawl
							// kept getting every domxss sub-test (and upload
							// testing) run against it anyway. isPageSkipped
							// reads the live in-memory cache that SkipPage
							// updates immediately, so this is safe to check
							// even before loadSkippedPages has hydrated this
							// host -- "not yet known to be skipped" is still
							// the correct default in that case.
							if o.isPageSkipped(scanID, p.host, loadedURL) {
								return
							}
							// pageSkippedNow is re-checked between EVERY
							// sub-test in this callback, not just once at
							// the top -- found live (2026-09-29, server.
							// vulnapp.id/phpMyAdmin/): a single up-front
							// isPageSkipped check (above) only catches a
							// Skip click that landed BEFORE this page's
							// callback started. Every real browser
							// navigation/interaction this callback makes
							// (JS-rendered form extraction+active
							// submission, each of the 6 domxss sub-tests)
							// runs one after another with no yield point
							// re-checked in between otherwise, so a Skip
							// clicked mid-callback had nothing to stop
							// the REST of it from firing anyway against
							// that same "already skipped" page. Every
							// call site below bails the instant the flag
							// flips, exactly like runCheck's own
							// per-check gate does for the formchecks
							// battery (see pageskip.go). Defined here,
							// before the JS-rendered-form extraction
							// immediately below, rather than its
							// original spot right before the domxss
							// block -- found live (2026-10-08): the
							// active-form-submission gate added above
							// that point had no way to honor a Skip
							// click either, since this closure didn't
							// exist yet at that point in the function.
							pageSkippedNow := func() bool { return o.isPageSkipped(scanID, p.host, loadedURL) }
							jsFormsTested.mu.Lock()
							alreadyJSFormsTested := jsFormsTested.tested[loadedURL]
							jsFormsTested.tested[loadedURL] = true
							jsFormsTested.mu.Unlock()
							// JS-rendered forms (a React/Vue contact,
							// search, or newsletter form that only exists
							// after client-side rendering -- invisible to
							// htmlform.Parse's static-HTML path) get the
							// same query-string synthesis static forms
							// already get, so nuclei's -dast engine has an
							// actual parameter to fuzz on a modern SPA
							// site that would otherwise contribute nothing
							// to the vulnerability scan at all. Passive
							// (a single in-page eval, no submission), so
							// it runs unconditionally like domxss below,
							// not gated behind an opt-in flag.
							//
							// The whole block through the search-box
							// trigger below is skipped on a repeat visit to
							// this exact URL (see jsFormsTested's own doc
							// comment) -- a plain `if`, not a `return`, so
							// the independent domxss/upload sections below
							// still get their OWN chance to run (they may
							// not have been reached yet the first time this
							// URL was visited, e.g. if a Skip landed
							// between sections then).
							if !alreadyJSFormsTested {
								// Mine the LIVE, JS-RENDERED page text (not
								// fetchPageBody's raw server HTML, which a
								// client-side-rendered SPA never puts any real
								// content in at all) for every advertised
								// coupon/promo code -- see couponabuse.
								// MineAdvertisedCodes' own doc comment for why
								// EVERY match is kept, not just the first.
								// Passive (one in-page eval, no submission), so
								// this runs unconditionally like the domxss
								// battery below, not gated behind an opt-in flag.
								if text, terr := authcrawl.PageBodyText(livePage); terr == nil {
									for _, code := range couponabuse.MineAdvertisedCodes(text) {
										harvestedCodes.mu.Lock()
										isNew := !harvestedCodes.codes[code]
										harvestedCodes.codes[code] = true
										harvestedCodes.mu.Unlock()
										if isNew {
											o.log(scanID, fmt.Sprintf("couponabuse: %s: found an advertised promo/coupon code on %s: %s", p.host, loadedURL, code))
										}
									}
								}

								o.log(scanID, "authcrawl: "+p.host+": extracting JS-rendered forms at "+loadedURL)
								renderedForms := authcrawl.RenderedForms(livePage)
								addExtraTargets(formsToQueryURLs(loadedURL, renderedForms)...)

								// Actively fill and submit every JS-rendered
								// form found above (gated behind
								// EnableStoredXSSTest -- the SAME opt-in flag
								// that already represents "this scan is
								// allowed to write real, possibly-visible
								// data into the target", since that's exactly
								// what clicking a real Submit button does):
								// the query-string synthesis just above is the
								// ONLY thing standing in for a submission
								// otherwise, and a hash-routed SPA's router
								// can only ever read that synthesized query
								// back out on the one route whose component
								// happens to initialize its own state FROM
								// the URL (a search box is the common case
								// that accidentally works) -- any form that
								// only reacts to a real click (a feedback/
								// complaint/comment form posting through the
								// framework's own HTTP client) contributed
								// NOTHING to the vulnerability scan at all
								// without this. The resulting real POST/PUT
								// is picked up automatically by this same
								// page's already-active network hijack (see
								// Crawl's own CapturedRequest plumbing) --
								// feeding apiEndpoints exactly like the login
								// capture already does, so blindsqli/
								// reflectedxss/ssrf/ssti's TestAPIEndpoint
								// family can test its real JSON body fields.
								// Found live (2026-10-08, Juice Shop): the
								// #/contact and #/complain forms' real POST
								// endpoints were never once discovered any
								// other way.
								if authScope.EnableStoredXSSTest && len(renderedForms) > 0 && !pageSkippedNow() {
									if n := authcrawl.FillAndSubmitForms(livePage, renderedForms); n > 0 {
										o.log(scanID, fmt.Sprintf("authcrawl: %s: actively filled and submitted %d JS-rendered form(s) at %s to discover their real POST/PUT endpoint(s)", p.host, n, loadedURL))
									}
								}

								// Click every generic, non-<form>, non-chrome,
								// non-destructive-sounding button/link/
								// [role=button] on the page -- see
								// authcrawl.TriggerActionButtons' own doc
								// comment. Same EnableStoredXSSTest gate as
								// FillAndSubmitForms just above (this is the
								// identical "writes real, possibly-visible
								// data into the target" risk category: an
								// "Add to bag"/"Vote"/"Apply [coupon]"-shaped
								// button with no <form> ancestor at all was
								// otherwise COMPLETELY invisible to this
								// project, for ANY target using this common
								// modern-SPA pattern, not just one site --
								// found live (2026-10-19, the real Intigriti
								// "Halloween Store" challenge): its own real
								// "Add to bag" and "Apply" buttons are both
								// bare <button type="button">s, so the real
								// POST /api/cart/items and POST /api/cart/
								// coupon endpoints this scan needs for
								// couponabuse's own coupon-reuse check were
								// never discovered any other way.
								if authScope.EnableStoredXSSTest && !pageSkippedNow() {
									if n := authcrawl.TriggerActionButtons(livePage); n > 0 {
										o.log(scanID, fmt.Sprintf("authcrawl: %s: clicked %d generic formless action button(s) at %s to discover their real POST/PUT endpoint(s)", p.host, n, loadedURL))
									}
								}

								// Reveal-and-fire an icon-triggered search box
								// (a form-less <input> that sits invisible
								// until a magnifying-glass-style icon button is
								// clicked -- an extremely common real-world UI
								// convention the form-based synthesis above
								// can never reach at all, confirmed live
								// 2026-10-14 against OWASP Juice Shop's own
								// mat-search-bar component). Unconditional, not
								// gated behind EnableStoredXSSTest -- unlike a
								// real form POST/PUT, firing a search is a
								// read-only GET, no riskier than any other page
								// this crawl already visits on its own. The
								// resulting real GET (with a real "q" value)
								// is picked up automatically by this same
								// page's already-active network capture,
								// feeding hostPages/apiEndpoints exactly like
								// every other captured request -- found live:
								// this project's own query-string-synthesis
								// fallback for a hash-routed SPA ONLY works
								// when a route's component happens to read
								// location.search itself, which a component-
								// state-driven search box (the common case)
								// never does, so the search endpoint -- and
								// whatever SQL injection/reflected-content
								// vulnerability its own query handling has --
								// had ZERO coverage from anything else in this
								// project before this.
								if !pageSkippedNow() {
									if authcrawl.TriggerSearchBox(livePage, "test") {
										o.log(scanID, "authcrawl: "+p.host+": triggered an icon-revealed search box at "+loadedURL+" to discover its real search endpoint")
									}
								}
							} // !alreadyJSFormsTested

							domxssTested.mu.Lock()
							alreadyDomxssTested := domxssTested.tested[loadedURL]
							domxssTested.tested[loadedURL] = true
							domxssTested.mu.Unlock()
							// See jsFormsTested's own doc comment -- same
							// cross-crawl-call repeat-visit guard, for the
							// domxss battery below instead.
							if !alreadyDomxssTested {
								// Extra tabs in this same browser (same
								// logged-in cookie store) so a test's
								// independent page loads run 4 at a time
								// instead of one by one -- same attempts,
								// same reported finding (domxss.runAttempts).
								helperTabs := domxss.TabOpener(func() (*rod.Page, func(), bool) {
									return browser.TryOpenHelperTab(hostCtx)
								})
								// DOM-XSS-via-postMessage probing is passive
								// (no server request, no state change) and
								// cheap (one in-page eval plus a bounded
								// settle wait), so unlike upload testing it
								// always runs, on every crawled page -- not
								// gated behind an opt-in flag.
								//
								// Each sub-check gets its own "starting" log
								// line even though it only used to log on a
								// positive result -- found live: without this,
								// every one of these checks (each a real
								// navigation the browser actually makes) ran
								// completely silently in the common (no
								// finding) case, so the live activity feed went
								// quiet for the whole time they were running,
								// with nothing distinguishing "still crawling",
								// "logging in", or "testing for DOM-XSS" -- bad
								// enough that the only way to see what was
								// actually happening was reading Chrome's own
								// History DB directly.
								o.log(scanID, "domxss: "+p.host+": testing for DOM-XSS via postMessage at "+loadedURL)
								if f := domxss.Test(livePage, loadedURL); f != nil {
									o.log(scanID, "domxss: "+p.host+": "+f.Title+" at "+loadedURL)
									o.persistFindingWithScreenshot(ctx, scanID, assetIDPtr, "domxss", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest, f.Screenshot)
								}
								if pageSkippedNow() {
									return
								}
								o.log(scanID, "domxss: "+p.host+": testing for DOM-XSS via URL fragment (location.hash) at "+loadedURL)
								if f := domxss.TestLocationHash(livePage, loadedURL, helperTabs); f != nil {
									o.log(scanID, "domxss: "+p.host+": "+f.Title+" at "+loadedURL)
									o.persistFindingWithScreenshot(ctx, scanID, assetIDPtr, "domxss", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest, f.Screenshot)
								}
								if pageSkippedNow() {
									return
								}
								o.log(scanID, "domxss: "+p.host+": testing redirect parameters for a javascript: URI scheme at "+loadedURL)
								if f := domxss.TestRedirectParamScheme(livePage, loadedURL, helperTabs); f != nil {
									o.log(scanID, "domxss: "+p.host+": "+f.Title+" at "+loadedURL)
									o.persistFindingWithScreenshot(ctx, scanID, assetIDPtr, "domxss", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest, f.Screenshot)
								}
								if pageSkippedNow() {
									return
								}
								o.log(scanID, "domxss: "+p.host+": testing for DOM-XSS via URL query string (location.search) at "+loadedURL)
								if f := domxss.TestLocationSearch(livePage, loadedURL, helperTabs); f != nil {
									o.log(scanID, "domxss: "+p.host+": "+f.Title+" at "+loadedURL)
									o.persistFindingWithScreenshot(ctx, scanID, assetIDPtr, "domxss", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest, f.Screenshot)
								}
								if pageSkippedNow() {
									return
								}
								o.log(scanID, "domxss: "+p.host+": testing for Reflected DOM-XSS via eval() of an XHR/fetch response at "+loadedURL)
								if f := domxss.TestLocationSearchJSEval(livePage, loadedURL, helperTabs); f != nil {
									o.log(scanID, "domxss: "+p.host+": "+f.Title+" at "+loadedURL)
									o.persistFindingWithScreenshot(ctx, scanID, assetIDPtr, "domxss", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest, f.Screenshot)
								}
								if pageSkippedNow() {
									return
								}
								o.log(scanID, "domxss: "+p.host+": testing for DOM-XSS via a hashchange event listener at "+loadedURL)
								if f := domxss.TestHashChangeEvent(livePage, loadedURL); f != nil {
									o.log(scanID, "domxss: "+p.host+": "+f.Title+" at "+loadedURL)
									o.persistFindingWithScreenshot(ctx, scanID, assetIDPtr, "domxss", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest, f.Screenshot)
								}
								// Generic source->sink DOM taint tracing (complements
								// domxss's execution proofs): seeds a unique marker into
								// each DOM source and reports every flow it takes into a
								// dangerous sink -- catches DOM cookie manipulation, DOM
								// open redirect, and client-side injection that the
								// execution-based testers above don't cover. Runs LAST
								// on this page since it taints non-session cookies and
								// navigates to a marker-bearing URL.
								if pageSkippedNow() {
									return
								}
								o.log(scanID, "domtaint: "+p.host+": tracing DOM source->sink taint flows at "+loadedURL)
								for _, f := range domtaint.Trace(livePage, loadedURL) {
									o.log(scanID, "domtaint: "+p.host+": "+f.Title+" at "+loadedURL)
									o.persistFindingWithScreenshot(ctx, scanID, assetIDPtr, "domtaint", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest, f.Screenshot)
								}
							} // !alreadyDomxssTested

							if pageSkippedNow() || !authScope.EnableFileUploadTest {
								return
							}
							uploadTestedURLs.mu.Lock()
							alreadyUploadTested := uploadTestedURLs.tested[loadedURL]
							uploadTestedURLs.tested[loadedURL] = true
							uploadTestedURLs.mu.Unlock()
							if alreadyUploadTested {
								return
							}
							if !uploadtest.FindJSFileInput(livePage) {
								return
							}
							hostTech.mu.Lock()
							tech := hostTech.m[p.host]
							hostTech.mu.Unlock()
							uploadClient := authcrawl.HTTPClient(ctx, nil, "", "")
							if hasCred {
								uploadClient = authcrawl.HTTPClient(ctx, loginCookies, baseURL, loginAuthHeader)
							}
							o.log(scanID, "uploadtest: "+p.host+": found a live file input at "+loadedURL+", testing via browser")
							hostUploadDir.mu.Lock()
							knownDir := hostUploadDir.m[p.host]
							hostUploadDir.mu.Unlock()
							findings, learnedDir := uploadtest.TestViaBrowser(hostCtx, uploadClient, livePage, loadedURL, tech, knownDir, reloginCred, func(msg string) {
								o.log(scanID, "uploadtest: "+p.host+": "+msg)
							})
							if learnedDir != "" {
								hostUploadDir.mu.Lock()
								hostUploadDir.m[p.host] = learnedDir
								hostUploadDir.mu.Unlock()
							}
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "uploadtest:js", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							o.log(scanID, fmt.Sprintf("uploadtest: %s: finished JS-driven upload test (%d finding(s))", p.host, len(findings)))
						}

						crawlSeedURL := baseURL
						if singlePageHost != "" && strings.EqualFold(p.host, singlePageHost) {
							crawlSeedURL = authScope.SinglePageURL
							if crawlFromSinglePage {
								// Crawl-from-single-page mode: SinglePageURL is
								// only here to pin the right host:port (e.g. a
								// non-standard port RootDomain can't carry) --
								// seed the crawl at it but keep the NORMAL
								// multi-page budget so the crawl still follows
								// links and discovers every other page on this
								// host, same as if no SinglePageURL were set at
								// all. filterSinglePage (above) is a no-op for
								// this host too, so none of what gets
								// discovered here is filtered back down later.
								crawlBudget = maxAuthCrawlPages
								o.log(scanID, "authcrawl: "+p.host+": crawl-from-single-page mode -- seeding the crawl at "+crawlSeedURL+" (to pin this exact host/port) and then following links across the whole site")
							} else {
								// Single-page mode: visit exactly this one URL and
								// stop -- crawlBudget=1 combined with seeding the
								// queue at the exact page (instead of baseURL's
								// bare host root) means Crawl's own loop (queue
								// processed FIFO, capped at len(pages) < maxPages)
								// visits this page and returns before ever
								// dequeuing a single discovered link or extra seed.
								// Login (above, if credentials were given) still ran
								// against baseURL's own guessed/given login page
								// first, unaffected by this -- only the crawl seed
								// changes here.
								crawlBudget = 1
								o.log(scanID, "authcrawl: "+p.host+": single-page mode -- crawling exactly "+crawlSeedURL+" only, no link-following")
							}
						}
						// Real, page-granular resume (not just the whole-host
						// skip scan_host_progress already provides): an
						// earlier, interrupted attempt of THIS host's crawl
						// may have already fully processed some pages (and
						// discovered others it never reached) before getting
						// cancelled/hung/crashing -- found live (2026-09-28,
						// a real hang on one page of a large multi-app host):
						// without this, resuming such a host silently redid
						// its ENTIRE crawl (every page's login/domxss/
						// uploadtest work included) from the bare host root,
						// even though most of it had already genuinely
						// finished. See authcrawl.CrawlResumeState's own doc
						// comment for exactly what "visited" vs "queued"
						// means and why OnVisited only fires once a page's
						// checks are truly done, not merely navigated to.
						crawlResumeVisited, crawlResumeQueue, rpErr := o.st.CrawlResumeState(ctx, scanID, p.host)
						if rpErr != nil {
							log.Printf("scan %s: reading crawl resume state for %s: %v", scanID, p.host, rpErr)
						}
						if len(crawlResumeVisited) > 0 || len(crawlResumeQueue) > 0 {
							o.log(scanID, fmt.Sprintf("authcrawl: %s: resuming crawl -- %d page(s) already fully processed, %d pending in queue from an earlier attempt",
								p.host, len(crawlResumeVisited), len(crawlResumeQueue)))
						}
						crawlResume := authcrawl.CrawlResumeState{
							Visited: crawlResumeVisited,
							Queue:   crawlResumeQueue,
							OnVisited: func(u string) {
								if err := o.st.MarkCrawlVisited(context.Background(), scanID, p.host, u); err != nil {
									log.Printf("scan %s: persisting crawl-visited page for %s: %v", scanID, p.host, err)
								}
							},
							OnQueued: func(u string, pos int) {
								if err := o.st.MarkCrawlQueued(context.Background(), scanID, p.host, u, pos); err != nil {
									log.Printf("scan %s: persisting crawl-queued page for %s: %v", scanID, p.host, err)
								}
							},
						}
						result := browser.Crawl(hostCtx, crawlSeedURL, crawlBudget, loginCookies, func(pageURL string) {
							o.log(scanID, "authcrawl: "+p.host+": crawling "+pageURL)
						}, onPageLoaded, reloginCred, crawlResume, loginExtraSeeds...)
						if result.SessionRecoveries > 0 {
							o.log(scanID, fmt.Sprintf("authcrawl: %s: session appeared to die mid-crawl %d time(s) -- automatically re-logged in and resumed each time", p.host, result.SessionRecoveries))
						}
						pages := result.Pages
						if hasCred && len(pages) > 1 {
							o.persistFinding(ctx, scanID, assetIDPtr, "authcrawl", "Crawled "+crawlLabel,
								webenum.SeverityInfo,
								fmt.Sprintf("Crawled %d %s at %s; those pages are included in the vulnerability scan phase.",
									len(pages), crawlLabel, baseURL),
								"", baseURL, false)
						}
						o.log(scanID, fmt.Sprintf("authcrawl: %s: crawled %d %s, found %d script(s)", p.host, len(pages), crawlLabel, len(result.Scripts)))
						mergeCrawlResult(p.host, result)
						addCapturedEndpoints(p.host, result.CapturedRequests, false, false)
						refreshAuthClientCookies(p.host, baseURL, result.Cookies, result.CapturedAuthHeader)

						// A real browser crawl blocked at the very first page
						// (bot-detection/a WAF fingerprinting headless Chrome --
						// confirmed live against a Wordfence-protected target)
						// used to silently return 0 pages with no error at all,
						// starving every module below that reads hostPages.
						// NavigateFailures makes that visible, and this plain-
						// HTTP fallback (no browser fingerprint) gives formchecks
						// something real to test even when the browser itself
						// can't get through -- discovery only, never a basis for
						// any Exploited verdict by itself.
						if len(pages) == 0 && result.NavigateFailures > 0 {
							o.log(scanID, fmt.Sprintf("authcrawl: %s: crawl found 0 pages after %d navigation failure(s) -- possible bot-detection/WAF block, trying a plain-HTTP fallback", p.host, result.NavigateFailures))
							fallbackClient := authcrawl.HTTPClient(hostCtx, loginCookies, baseURL, loginAuthHeader)
							fallbackPages := authcrawl.FallbackLinkCrawl(hostCtx, fallbackClient, baseURL, matcher.Allowed)
							if len(fallbackPages) > 0 {
								o.log(scanID, fmt.Sprintf("authcrawl: %s: plain-HTTP fallback found %d page(s) the browser crawl couldn't reach", p.host, len(fallbackPages)))
								mergeCrawlResult(p.host, authcrawl.CrawlResult{Pages: fallbackPages})
							}
						} else if len(result.FailedURLs) > 0 {
							// A PARTIAL failure -- most of the crawl succeeded, so the
							// zero-pages fallback above never triggers, but every URL
							// in FailedURLs already exhausted navigateWithRetry's
							// retries and is gone from this scan for good. Surfacing
							// this (even though there's no good automatic recovery for
							// a partial failure the way there is for a total one) is
							// the fix for exactly the gap that lost blog-posts.php/
							// offers.php/about-us.php silently: see FailedURLs' own
							// doc comment.
							o.log(scanID, fmt.Sprintf("authcrawl: %s: %d page(s) failed to load after retries and were dropped from this scan: %s", p.host, len(result.FailedURLs), strings.Join(result.FailedURLs, ", ")))
						}

						// Single-page mode's own last-resort net: every write
						// into hostPages for this host is filtered down to
						// exactly authScope.SinglePageURL (see
						// filterSinglePage/mergeCrawlResult), which is correct
						// but means a redirect/URL-normalization mismatch
						// between what was requested and what Crawl actually
						// recorded (or a fully failed crawl the plain-HTTP
						// fallback also couldn't rescue) could otherwise leave
						// hostPages completely empty for this host -- silently
						// skipping the very page this scan exists to test. If
						// nothing survived the filter by this point, seed the
						// literal target URL directly: every per-page check
						// below still fetches its own page content over plain
						// HTTP regardless of whether the crawl itself ever
						// rendered it, the same as any other hostPages entry.
						if singlePageHost != "" && strings.EqualFold(p.host, singlePageHost) {
							hostPages.mu.Lock()
							stillEmpty := len(hostPages.m[p.host]) == 0
							if stillEmpty {
								hostPages.m[p.host] = []string{authScope.SinglePageURL}
							}
							hostPages.mu.Unlock()
							if stillEmpty {
								o.log(scanID, "authcrawl: "+p.host+": single-page mode -- the crawl never recorded the exact target URL (likely a redirect/normalization mismatch), seeding it directly so it still gets the full vulnerability battery")
								addExtraTargets(authScope.SinglePageURL)
							}
						}

						// ---- Recursive directory crawl+fuzz -- requested
						// directly by the user, TWICE: first "a discovered
						// directory should get the full per-page battery,
						// not just nuclei" (shipped as a single non-
						// recursive pass), then explicitly rejected as
						// insufficient: "recursion per jitne bhi path mile
						// un sab per sab kuch fuzz hona chahiye" (whatever
						// paths recursion finds, everything must be fuzzed
						// on ALL of them -- no caps). So this is now a
						// worklist, not a one-shot loop: every directory
						// discovered by ANY means -- an earlier-phase
						// webenum/cert-file hit, the homepage crawl's own
						// pages, or a hit found WHILE processing this very
						// worklist -- gets crawled into (same browser, same
						// login session) AND sensitive-path/fuzz-tested,
						// and anything IT turns up that looks directory-
						// shaped is queued too. Depth is unbounded; only
						// maxDiscoveredDirectories (a pure safety valve,
						// see its own doc comment) and hostCtx cancellation
						// stop it. See candidateFuzzDirectories' own doc
						// comment for the extraction rules and why neither
						// CheckSensitivePaths nor fuzz.Fuzz needed any
						// change to support this. ----
						//
						// This worklist's own progress is persisted via
						// page_progress (phase=PhaseAuthCrawl, url=the
						// directory seed) -- a REAL, live-reported gap
						// found 2026-10-27: unlike the main per-host BFS
						// crawl above (which already has real, page-
						// granular crawl_progress resume), this worklist
						// used to keep dirProcessed/dirQueue as PLAIN LOCAL
						// variables with no durable state at all. A host
						// interrupted mid-worklist (this loop is
						// unbounded, exactly where a long scan is most
						// likely to be cancelled/killed) was never marked
						// MarkHostPhaseDone, so a resume correctly
						// reprocessed the host -- but then rebuilt
						// dirQueue from scratch and redid EVERY directory's
						// crawl+fuzz+sensitive-path battery again from the
						// top, even ones a previous attempt had already
						// fully finished: real duplicate work and real
						// duplicate requests against the live target,
						// which is exactly the "resume doesn't actually
						// resume from where it stopped" symptom reported
						// repeatedly against this exact phase. Seeding
						// dirProcessed from CompletedPagesForPhase below
						// (BEFORE any seed is ever enqueued) makes
						// enqueueDir's own existing dirProcessed[dirURL]
						// check skip already-completed directories for
						// free, no other logic change needed.
						completedDirs, cdErr := o.st.CompletedPagesForPhase(ctx, scanID, PhaseAuthCrawl, p.host)
						if cdErr != nil {
							log.Printf("scan %s: reading directory-worklist resume state for %s: %v", scanID, p.host, cdErr)
							completedDirs = map[string]bool{}
						}
						if len(completedDirs) > 0 {
							o.log(scanID, fmt.Sprintf("authcrawl: %s: resuming directory crawl+fuzz worklist -- %d director(ies) already fully processed from an earlier attempt", p.host, len(completedDirs)))
						}
						dirProcessed := map[string]bool{}
						for d := range completedDirs {
							dirProcessed[d] = true
						}
						var dirQueue []string
						enqueueDir := func(dirURL string) {
							if singlePageHost != "" && strings.EqualFold(p.host, singlePageHost) {
								// Single-page mode: never recurse into ANY
								// directory for this host -- mergeCrawlResult's
								// own filterSinglePage call would strip
								// everything this recursion found anyway, so
								// skip the (otherwise wasted) directory-fuzz/
								// sensitive-path requests entirely instead of
								// firing them just to discard every result.
								return
							}
							dirURL = strings.TrimSuffix(dirURL, "/")
							if dirURL == "" || dirProcessed[dirURL] || len(dirProcessed)+len(dirQueue) >= maxDiscoveredDirectories {
								return
							}
							if isAPITreePath(dirURL) || isFrameworkStaticPath(dirURL) {
								// Never recursed, but not silently dropped either
								// -- dirProcessed still gets marked so a later
								// candidateFuzzDirectories pass over the same
								// URL doesn't keep re-evaluating (and re-
								// logging, if that's ever added) it. isFrameworkStaticPath
								// keeps a framework build dir (/_next/, /_nuxt/, ...)
								// out of the recursive directory-fuzz worklist -- see
								// frameworkStaticSegments for why fuzzing into it is
								// pure waste that can stall a whole scan.
								dirProcessed[dirURL] = true
								return
							}
							dirQueue = append(dirQueue, dirURL)
						}

						hostDiscoverySeeds.mu.Lock()
						for _, s := range hostDiscoverySeeds.m[p.host] {
							enqueueDir(s)
						}
						hostDiscoverySeeds.mu.Unlock()

						hostPages.mu.Lock()
						knownPages := append([]string(nil), hostPages.m[p.host]...)
						hostPages.mu.Unlock()
						for _, dir := range candidateFuzzDirectories(knownPages) {
							enqueueDir(baseURL + dir)
						}

						hostTech.mu.Lock()
						tech := hostTech.m[p.host]
						hostTech.mu.Unlock()
						dirFuzzClient := authcrawl.HTTPClient(ctx, nil, "", "")
						if hasCred {
							dirFuzzClient = authcrawl.HTTPClient(ctx, loginCookies, baseURL, loginAuthHeader)
						}

						// Next.js page-route mining. A Next.js app's own
						// _buildManifest.js enumerates EVERY page route
						// (sortedPages + the route->chunk map keys), including
						// authenticated dashboard pages (e.g. /clients,
						// /analytics) that are reachable only through client-side
						// nav the crawler might never click-discover. It is the
						// single most reliable SPA-route source there is -- no
						// rendering, no session needed to ENUMERATE -- so fetch the
						// manifest (already among this host's discovered scripts)
						// and feed each real route into the SAME recursive-crawl
						// worklist as a discovered directory, so it gets a full
						// authenticated crawl (its own links/forms harvested too).
						if bu, err := url.Parse(baseURL); err == nil {
							hostScripts.mu.Lock()
							hostScriptURLs := append([]string(nil), hostScripts.m[p.host]...)
							hostScripts.mu.Unlock()
							for _, su := range hostScriptURLs {
								if !strings.Contains(su, "_buildManifest") || hostCtx.Err() != nil {
									continue
								}
								body, _, ferr := fetchScriptBody(hostCtx, dirFuzzClient, su)
								if ferr != nil {
									continue
								}
								routes := jsendpoints.ExtractNextRoutes(body, bu)
								if len(routes) == 0 {
									continue
								}
								o.log(scanID, fmt.Sprintf("authcrawl: %s: Next.js build manifest (%s) lists %d page route(s) -- enqueuing for authenticated crawl", p.host, su, len(routes)))
								for _, r := range routes {
									enqueueDir(r)
								}
							}
						}

						if len(dirQueue) > 0 {
							o.log(scanID, fmt.Sprintf("webenum: %s: recursively crawling + fuzzing discovered directories (%d to start)", p.host, len(dirQueue)))
						}

						for len(dirQueue) > 0 && hostCtx.Err() == nil {
							seed := dirQueue[0]
							dirQueue = dirQueue[1:]
							if dirProcessed[seed] {
								continue
							}
							dirProcessed[seed] = true

							if looksLikeAlreadyAFile(hostCtx, dirFuzzClient, seed) {
								o.log(scanID, "webenum: "+p.host+": "+seed+" looks like a single static file (content-negotiated, or a non-HTML Content-Type), not a real directory -- skipping recursive crawl/fuzz into it")
								if err := o.st.MarkPageProgress(ctx, scanID, PhaseAuthCrawl, p.host, seed); err != nil {
									log.Printf("scan %s: persisting directory-worklist progress for %s (%s): %v", scanID, p.host, seed, err)
								}
								continue
							}

							o.log(scanID, "authcrawl: "+p.host+": crawling into discovered directory "+seed)
							seedResult := browser.Crawl(hostCtx, seed, crawlBudget, loginCookies, func(pageURL string) {
								o.log(scanID, "authcrawl: "+p.host+": crawling "+pageURL)
							}, onPageLoaded, reloginCred, authcrawl.CrawlResumeState{})
							o.log(scanID, fmt.Sprintf("authcrawl: %s: crawling %s found %d page(s), %d script(s)", p.host, seed, len(seedResult.Pages), len(seedResult.Scripts)))
							if len(seedResult.Pages) == 0 && seedResult.NavigateFailures > 0 {
								o.log(scanID, fmt.Sprintf("authcrawl: %s: crawl into %s found 0 pages after %d navigation failure(s) -- possible bot-detection/WAF block", p.host, seed, seedResult.NavigateFailures))
							} else if len(seedResult.FailedURLs) > 0 {
								o.log(scanID, fmt.Sprintf("authcrawl: %s: %d page(s) under %s failed to load after retries and were dropped from this scan: %s", p.host, len(seedResult.FailedURLs), seed, strings.Join(seedResult.FailedURLs, ", ")))
							}
							mergeCrawlResult(p.host, seedResult)
							addCapturedEndpoints(p.host, seedResult.CapturedRequests, false, false)
							refreshAuthClientCookies(p.host, baseURL, seedResult.Cookies, seedResult.CapturedAuthHeader)

							var hitURLs []string
							for _, f := range webenum.CheckSensitivePaths(hostCtx, dirFuzzClient, seed, func(reqPath string) {
								o.log(scanID, "webenum: checking "+seed+reqPath)
							}) {
								if isBlockedEvidence(f.Evidence) {
									o.tryForbiddenBypass(ctx, scanID, assetIDPtr, f.Evidence, f.URL)
									continue
								}
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
								hitURLs = append(hitURLs, f.URL)
							}

							if matcher.Scope().EnableDirectoryFuzzing {
								fuzzHits := fuzz.Fuzz(hostCtx, dirFuzzClient, seed, tech, func(reqPath string) {
									o.log(scanID, "webenum: fuzzing "+seed+reqPath)
								}, func(hits, total int) {
									o.log(scanID, fmt.Sprintf("webenum:fuzz: %s: %s looks like a wildcard/catch-all directory (%d/%d candidate paths returned \"present\") -- suppressing this pass's results and not recursing into it", p.host, seed, hits, total))
								}, getSecretDedup(p.host))
								if len(fuzzHits) > 0 {
									fuzzURLs := make([]string, 0, len(fuzzHits))
									for _, f := range fuzzHits {
										if isBlockedEvidence(f.Evidence) {
											o.tryForbiddenBypass(ctx, scanID, assetIDPtr, f.Evidence, f.URL)
											continue
										}
										o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum:fuzz", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
										hitURLs = append(hitURLs, f.URL)
										fuzzURLs = append(fuzzURLs, f.URL)
									}
									addExtraTargets(fuzzURLs...)
								}
							}

							// The actual recursion: anything just found --
							// a crawled page or a sensitive-path/fuzz hit
							// -- that is itself directory-shaped becomes a
							// new seed, no depth limit.
							for _, dir := range candidateFuzzDirectories(append(seedResult.Pages, hitURLs...)) {
								enqueueDir(baseURL + dir)
							}

							// seed's own crawl+sensitive-path-check+fuzz
							// battery is now genuinely, fully done --
							// persist that BEFORE moving on to the next
							// queued seed, so a resume after an
							// interruption anywhere past this point (including
							// mid-way through a LATER seed) correctly skips
							// this one instead of redoing it. See this
							// worklist's own doc comment above for the real
							// gap this closes.
							if err := o.st.MarkPageProgress(ctx, scanID, PhaseAuthCrawl, p.host, seed); err != nil {
								log.Printf("scan %s: persisting directory-worklist progress for %s (%s): %v", scanID, p.host, seed, err)
							}
						}

						// ---- JWT testing (only when login actually produced a
						// cookie jar and/or localStorage to look in) ----
						// See postLoginAnalysisTrackingPhase's own doc comment --
						// gated so a host re-entering this closure after an
						// earlier interrupted attempt (one that already got
						// this far) doesn't repeat it.
						if (len(loginCookies) > 0 || len(loginLocalStorage) > 0) && !completedPostLoginHosts[p.host] {
							cookieValues := map[string]string{}
							for _, c := range loginCookies {
								cookieValues[c.Name] = c.Value
							}
							var tokens []jwtscan.Token
							tokens = append(tokens, jwtscan.ExtractCandidates("cookie", cookieValues)...)
							tokens = append(tokens, jwtscan.ExtractCandidates("localStorage", loginLocalStorage)...)
							if len(tokens) > 0 {
								replayTarget := baseURL
								if len(pages) > 0 {
									replayTarget = pages[0]
								}
								o.log(scanID, fmt.Sprintf("jwtscan: %s: found %d JWT-shaped token(s), testing against %s", p.host, len(tokens), replayTarget))
								for _, tok := range tokens {
									for _, f := range jwtscan.AnalyzeClaims(tok, replayTarget) {
										o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "jwtscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
									}
									if f := jwtscan.TestNoneAlgorithm(hostCtx, tok, replayTarget); f.Title != "" {
										o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "jwtscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
									}
									for _, f := range jwtscan.TestHeaderInjection(hostCtx, tok, replayTarget, oobConfirmer, func(msg string) { o.log(scanID, msg) }) {
										o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "jwtscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
									}
									if secret, _, cracked := jwtscan.CrackWeakSecret(tok); cracked {
										for _, f := range jwtscan.TestWeakSecretEscalation(hostCtx, tok, secret, replayTarget) {
											o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "jwtscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
										}
										// Feeds internal/correlate: this secret is
										// far more valuable than the one host/
										// endpoint jwtscan itself can replay it
										// against -- see EmitJWTSecret's own doc
										// comment for the scan-wide, shared-secret-
										// across-microservices case this exists for.
										if corrBus != nil {
											if header, payload, _, _, ok := jwtscan.Decode(tok.Raw); ok {
												corrBus.EmitJWTSecret(ctx, correlate.JWTSecretSignal{
													OriginHost: p.host, Secret: secret, Header: header, Payload: payload,
												})
											}
										}
									}

									// Generic identity escalation: once ANY technique
									// above can forge this token, re-forge it with an
									// admin identity and confirm privileged access
									// against discovered admin areas (see
									// jwtscan.RunEscalationSuite -- strict positive +
									// negative controls, so it is never claimed on a
									// page that is simply public). Only the escalation
									// finding is persisted here; the signature-bypass
									// itself is already reported by the calls above.
									// jku hosting is attempted only if the native OOB
									// listener can serve a JWKS the target can fetch.
									var jwtPub jwtscan.Publisher
									if p, ok := o.oobNative.(jwtscan.Publisher); ok && p != nil {
										jwtPub = p
									}
									esc, _ := jwtscan.RunEscalationSuite(hostCtx, baseURL, replayTarget, tok, nil, jwtPub)
									for _, f := range esc {
										if !strings.Contains(f.Title, "identity escalation") {
											continue
										}
										o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "jwtscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
									}
								}
							}
							for name, val := range cookieValues {
								// "" for rawReq: this cookie value came from the
								// authenticated browser session (go-rod), not a
								// Go http.Request bbtool built itself -- there's
								// no raw request to attach.
								for _, f := range deserialization.DetectSignatures(val, baseURL, "cookie ("+name+")", "") {
									o.persistFinding(ctx, scanID, assetIDPtr, "deserialization", f.Title, f.Severity, f.Description, f.Evidence, f.URL, false)
								}
							}
							if ctx.Err() == nil {
								if err := o.st.MarkHostPhaseDone(context.Background(), scanID, postLoginAnalysisTrackingPhase, p.host); err != nil {
									log.Printf("scan %s: persisting post-login-analysis completion for %s: %v", scanID, p.host, err)
								}
							}
						}

						// ---- Authentication hardening (optional, opt-in): session-
						// fixation (safe, read-only) and brute-force/lockout testing
						// (a real test against the real account -- runs last, after
						// the main crawl and JWT testing above already got their
						// value from this login, since a lockout here could affect
						// this session going forward). ---- Factored out into
						// runAuthHardenTests so the resume-relogin pass below (for a
						// host whose authcrawl already fully completed in an earlier,
						// interrupted run) can call the exact same checks -- see that
						// function's own doc comment for why this used to silently
						// never run at all for such a host.
						if hasCred && authScope.EnableAuthHardeningTest && loginURLForHardening != "" && !completedAuthHardenHosts[p.host] {
							o.runAuthHardenTests(ctx, scanID, assetIDPtr, browser, hostCtx, p.host, baseURL, cred, loginPreCookies, loginCookies, loginURLForHardening, pages)
							if hostCtx.Err() == nil {
								if err := o.st.MarkHostPhaseDone(context.Background(), scanID, authHardenTrackingPhase, p.host); err != nil {
									log.Printf("scan %s: persisting authharden completion for %s: %v", scanID, p.host, err)
								}
							}
						} else if hasCred && authScope.EnableAuthHardeningTest && loginURLForHardening != "" {
							o.log(scanID, "authharden: "+p.host+": already tested in an earlier attempt of this scan, skipping -- brute-force/lockout testing never repeats against the same real account")
						}

						// Recorded only now, at the true end of this host's work
						// (every check above has run) -- see MarkHostPhaseDone's
						// own doc comment for why: a scan resumed after this
						// point will skip this host entirely instead of
						// redoing its login/crawl/DOM-XSS-testing from scratch.
						// Guarded on ctx.Err(): if the scan was cancelled WHILE
						// this host was mid-flight, its work was aborted
						// partway (the various ctx.Err() checks above break/
						// return early), so it did NOT actually finish and
						// must not be marked done -- a resume needs to redo
						// this exact host, same as before this feature existed.
						if ctx.Err() == nil {
							if err := o.st.MarkHostPhaseDone(context.Background(), scanID, PhaseAuthCrawl, p.host); err != nil {
								log.Printf("scan %s: marking %s done for authcrawl: %v", scanID, p.host, err)
							}
							// The page-level crawl_progress detail no longer
							// serves any purpose once the host is marked fully
							// done above -- scan_host_progress's own coarser
							// tracking skips this host wholesale on any future
							// resume, never re-crawling it at all.
							if err := o.st.ClearCrawlProgress(context.Background(), scanID, p.host); err != nil {
								log.Printf("scan %s: clearing crawl progress for %s: %v", scanID, p.host, err)
							}
							// Same reasoning, for the directory-worklist's own
							// page_progress tracking (see that worklist's own
							// doc comment).
							if err := o.st.ClearPageProgress(context.Background(), scanID, PhaseAuthCrawl, p.host); err != nil {
								log.Printf("scan %s: clearing directory-worklist progress for %s: %v", scanID, p.host, err)
							}
						}

						done := atomic.AddInt32(&authDone, 1)
						o.progress(scanID, PhaseAuthCrawl, int(done), authTotal)
					})

					// ---- BOLA/IDOR cross-account testing (optional, opt-in via
					// the New Scan form's "BOLA Check" section) ---- Reuses the
					// same shared browser; runs after the main per-host crawl
					// above so it never interferes with a host's regular
					// AuthCredentials-based login/crawl.
					bolaHosts := map[string][]scope.BOLACredential{}
					for _, c := range authScope.BOLACredentials {
						bolaHosts[c.Host] = append(bolaHosts[c.Host], c)
					}
					// See bolaCheckTrackingPhase's own doc comment: without
					// this, every host here redid its full (real, write-
					// capable) cross-account battery on every resume.
					completedBOLAHosts, bcErr := o.st.CompletedHostsForPhase(ctx, scanID, bolaCheckTrackingPhase)
					if bcErr != nil {
						log.Printf("scan %s: reading bolacheck host progress: %v", scanID, bcErr)
						completedBOLAHosts = nil
					}
					for host, creds := range bolaHosts {
						if ctx.Err() != nil {
							break
						}
						if completedBOLAHosts[host] {
							o.log(scanID, fmt.Sprintf("bolacheck: %s: already fully tested in an earlier attempt of this scan, skipping", host))
							continue
						}
						if len(creds) < 2 {
							o.log(scanID, fmt.Sprintf("bolacheck: %s: only one role configured, need at least two to cross-test, skipping", host))
							continue
						}

						assetIDs.mu.Lock()
						id, ok := assetIDs.m[host]
						assetIDs.mu.Unlock()
						var assetIDPtr *int64
						if ok {
							assetIDPtr = &id
						}

						scheme := "https"
						for _, p := range liveHosts.items {
							if p.host == host {
								scheme = p.res.Scheme
								break
							}
						}
						baseURL := scheme + "://" + hostAuthority(host)

						o.log(scanID, fmt.Sprintf("bolacheck: %s: logging in as %d role(s) for BOLA/IDOR cross-account testing", host, len(creds)))

						type roleSession struct {
							role   string
							client *http.Client
							pages  []string
							// fp is a stable fingerprint of this role's session
							// cookies (sorted name=value pairs). Two roles that
							// resolve to the SAME session -- most commonly because
							// neither carried its own cookie and both fell back to
							// the one host-level CookieCredential, but also if a
							// user pastes the same account's cookie twice -- would
							// otherwise be "cross-tested" against each other, and
							// every owner-only page the one account can see it can
							// trivially see again, reporting a bogus BOLA/IDOR. We
							// dedupe on fp before cross-testing so same-vs-same is
							// never compared.
							fp string
						}
						var sessions []roleSession
						for _, c := range creds {
							if ctx.Err() != nil {
								break
							}
							// No per-host coverage budget here either -- same
							// reasoning as the main authcrawl phase above.
							// hostCtx only guards against this role's
							// login+crawl never finishing at all (see
							// hostHangCircuitBreaker) -- explicitly cancelled
							// at the end of each iteration (not deferred,
							// since this is a loop body, not its own call).
							hostCtx, hostCancel := context.WithTimeout(ctx, hostHangCircuitBreaker)
							// A supplied per-role session cookie wins over a
							// scripted username/password login and skips it
							// entirely -- the same escape hatch the main authcrawl
							// phase's CookieCredential branch gives, for exactly the
							// logins bbtool cannot automate (OTP/2FA, SSO, a
							// Cloudflare-Turnstile wall). Without it, a
							// Turnstile-protected app could never have its
							// cross-account BOLA tested at all, since every role's
							// scripted login would fail at the challenge.
							var roleCookies []*http.Cookie
							var rolePostLoginURL, roleLoginURL string
							// Resolve this role's session cookie. A per-role cookie
							// on the BOLA credential wins; failing that, fall back to
							// the host-level CookieCredential if one was supplied.
							// The whole point of either is to skip a scripted login
							// bbtool cannot drive (OTP/2FA, SSO, a Cloudflare-
							// Turnstile wall): if the user already handed us an
							// authenticated session for this host, dying at the
							// challenge instead of using it is just a bug. Sharing
							// the one host cookie across roles only yields a same-user
							// comparison, but the fp-dedupe below drops that safely,
							// so this is strictly better than failing every role.
							roleCookieText := strings.TrimSpace(c.Cookie)
							cookieSource := "the role's own supplied session cookie"
							if roleCookieText == "" {
								if cc, ok := authScope.CookieCredentialFor(host); ok && strings.TrimSpace(cc.Cookie) != "" {
									roleCookieText = strings.TrimSpace(cc.Cookie)
									cookieSource = "the host's session cookie (no per-role cookie was set for this role)"
								}
							}
							if roleCookieText != "" {
								roleCookies = authcrawl.ParseCookieText(roleCookieText)
								if len(roleCookies) == 0 {
									o.log(scanID, fmt.Sprintf("bolacheck: %s: role %q had a session cookie with no parseable name=value pairs, skipping this role", host, c.Role))
									hostCancel()
									continue
								}
								o.log(scanID, fmt.Sprintf("bolacheck: %s: role %q using %s -- no login attempted", host, c.Role, cookieSource))
								// Verify the role's cookie actually keeps the app logged
								// in before crawling/cross-testing with it. The passive
								// HTTP expiry watch registered later cannot see a modern
								// SPA's logged-out shape -- a client-side JS bounce to
								// /login (the Go HTTP client only ever gets the 200 SPA
								// shell, never executes the JS that redirects) or a 401
								// JSON API reply -- so without this a dead role cookie would
								// silently crawl only public pages and never tell the user
								// WHICH role to refresh. A dead-on-arrival role is excluded
								// from cross-account testing with a clear, role-named
								// finding (not a resumable popup: the BOLA cross-test runs
								// here in this loop, so a cookie pasted later can't re-run
								// it -- a fresh-cookie rescan is the real fix). Fails open.
								if authed, landed := browser.VerifyCookieSession(hostCtx, baseURL, roleCookies); !authed {
									o.log(scanID, fmt.Sprintf("bolacheck: %s: role %q session cookie did NOT keep the app logged in -- it bounced to %s; excluding this role from cross-account testing (supply a fresh cookie for it and re-run)", host, c.Role, landed))
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "bolacheck", fmt.Sprintf("BOLA role %q session cookie is not keeping the app logged in", c.Role),
										webenum.SeverityInfo,
										fmt.Sprintf("The session cookie supplied for the %q role on %s was accepted at the HTTP layer but loading the app in a real "+
											"browser with it redirected to a login page (%s) -- most likely its SSO/refresh token has already been rotated by the "+
											"live session it was copied from. This role is EXCLUDED from cross-account BOLA/IDOR testing (that test needs two genuinely "+
											"logged-in roles). Fix: re-export THIS role's cookie immediately before the scan, from a browser you then stop using.", c.Role, host, landed),
										"", baseURL, false, "")
									hostCancel()
									continue
								}
							} else {
								result := browser.Login(hostCtx, baseURL, c.Username, c.Password, "")
								if !result.Success {
									o.log(scanID, fmt.Sprintf("bolacheck: %s: login as role %q did not succeed (%s), skipping this role", host, c.Role, result.Reason))
									hostCancel()
									continue
								}
								roleCookies = result.Cookies
								rolePostLoginURL = result.PostLoginURL
								roleLoginURL = result.LoginURL
							}
							var roleExtraSeeds []string
							if rolePostLoginURL != "" {
								roleExtraSeeds = []string{rolePostLoginURL}
							}
							crawl := browser.Crawl(hostCtx, baseURL, maxAuthCrawlPages, roleCookies, func(pageURL string) {
								o.log(scanID, fmt.Sprintf("bolacheck: %s (role %s): crawling %s", host, c.Role, pageURL))
							}, func(livePage *rod.Page, loadedURL string) {
								// Same JS-rendered-form-to-nuclei-target wiring as the
								// main crawl above -- a BOLA-role login often reaches
								// pages the public/main-credential crawl never does.
								addExtraTargets(formsToQueryURLs(loadedURL, authcrawl.RenderedForms(livePage))...)
							}, authcrawl.ReloginCredentials{Username: c.Username, Password: c.Password, LoginURL: roleLoginURL}, authcrawl.CrawlResumeState{}, roleExtraSeeds...)
							// Same scope check mergeCrawlResult applies to every
							// OTHER crawl's result -- this role-login crawl manages
							// its own page list outside hostPages entirely, so it
							// needs its own filter rather than inheriting theirs.
							// Matters doubly here: crawl.Pages is used both to add
							// nuclei targets AND to fetch pages under this role's
							// own authenticated session for the owner/tester BOLA
							// comparison below -- an out-of-scope page slipping in
							// would mean firing an authenticated request at a host
							// this scan was never authorized to touch, not merely a
							// mis-scoped nuclei target.
							var inScopeRolePages []string
							for _, pg := range crawl.Pages {
								if pageBelongsToHost(matcher, pg, host) {
									inScopeRolePages = append(inScopeRolePages, pg)
								} else {
									o.log(scanID, fmt.Sprintf("bolacheck: %s: dropping %s -- redirected/linked to a host outside this scan's scope, never tested", host, pg))
								}
							}
							crawl.Pages = inScopeRolePages
							roleClient := authcrawl.HTTPClient(ctx, roleCookies, baseURL, crawl.CapturedAuthHeader)
							// Watch THIS role's session for mid-scan expiry too, tagged
							// with the role name so the "session expired" popup tells the
							// user which role's fresh session to paste (several roles
							// share one host, so host alone is ambiguous). A role that
							// used a scripted login passes its username/password so an
							// expiry can auto-relogin; a cookie-supplied role passes ""
							// for both (login bbtool cannot automate -- OTP/2FA/SSO/
							// Turnstile), going straight to the human cookie popup, same
							// as the main cookie path.
							var roleReloginUser, roleReloginPass string
							if roleCookieText == "" {
								roleReloginUser, roleReloginPass = c.Username, c.Password
							}
							o.watchForExpiredRoleSession(ctx, scanID, assetIDPtr, host, baseURL, c.Role, roleClient, roleReloginUser, roleReloginPass, roleLoginURL)
							sessions = append(sessions, roleSession{role: c.Role, client: roleClient, pages: crawl.Pages, fp: sessionCookieFingerprint(roleCookies)})
							o.log(scanID, fmt.Sprintf("bolacheck: %s: role %q crawled %d page(s)", host, c.Role, len(crawl.Pages)))

							// Feed these pages into the vulnerability scan's
							// target list too -- a BOLA role login often reaches
							// far more parameterized pages than the public/main-
							// credential crawl ever finds, and nuclei's -dast
							// engine only fuzzes parameters already present in a
							// target URL (it never crawls or extracts forms on
							// its own), so these would otherwise never get tested
							// for anything beyond the BOLA check itself.
							addExtraTargets(crawl.Pages...)
							hostCancel()
						}

						// Drop roles that resolved to an identical session (same
						// cookie fingerprint) -- keeping only the first. Without
						// this, two roles backed by the same account would be
						// cross-tested against each other and every page the one
						// account can see would read back as a BOLA/IDOR "cross-
						// account access", a pure false positive. An empty
						// fingerprint (no identifying cookies at all) is never
						// treated as a duplicate of another empty one.
						if len(sessions) > 1 {
							seenFP := map[string]string{}
							deduped := sessions[:0:0]
							for _, s := range sessions {
								if s.fp != "" {
									if firstRole, dup := seenFP[s.fp]; dup {
										o.log(scanID, fmt.Sprintf("bolacheck: %s: role %q resolved to the SAME authenticated session as role %q (identical session cookies) -- dropping it; real cross-account BOLA needs two genuinely different accounts", host, s.role, firstRole))
										continue
									}
									seenFP[s.fp] = s.role
								}
								deduped = append(deduped, s)
							}
							sessions = deduped
						}

						if len(sessions) < 2 {
							o.log(scanID, fmt.Sprintf("bolacheck: %s: fewer than two distinct role sessions, skipping cross-account testing", host))
							continue
						}

						for i, owner := range sessions {
							for j, tester := range sessions {
								if i == j || ctx.Err() != nil {
									continue
								}
								ownerOnly := bolacheck.OwnerOnlyPages(owner.pages, tester.pages)
								// Same "no further vulnerability testing"
								// contract as every other per-page check --
								// TestCrossAccess below makes a real request to
								// each of these URLs under tester's session,
								// which is exactly the kind of test a skipped
								// page is supposed to be exempt from.
								filteredOwnerOnly := ownerOnly[:0:0]
								for _, u := range ownerOnly {
									if !o.isPageSkipped(scanID, host, u) {
										filteredOwnerOnly = append(filteredOwnerOnly, u)
									}
								}
								ownerOnly = filteredOwnerOnly
								if len(ownerOnly) == 0 {
									continue
								}
								if len(ownerOnly) > maxBOLAPagesPerPair {
									ownerOnly = ownerOnly[:maxBOLAPagesPerPair]
								}
								var testerOwnPage string
								if len(tester.pages) > 0 {
									testerOwnPage = tester.pages[0]
								}
								o.log(scanID, fmt.Sprintf("bolacheck: %s: trying role %q's session against %d page(s) only found under role %q",
									host, tester.role, len(ownerOnly), owner.role))
								findings := bolacheck.TestCrossAccess(ctx, tester.client, baseURL, testerOwnPage, owner.role, tester.role, ownerOnly, func(msg string) {
									o.log(scanID, "bolacheck: "+host+": "+msg)
								})
								for _, f := range findings {
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "bolacheck", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
								}
							}
						}

						// ---- BOLA on documented API endpoints (apibola) ----
						// Reuses these same role sessions -- no extra logins --
						// against whatever endpoints APIDocsSource/webenum's own
						// discovery found, regardless of which host that doc
						// URL is actually on: the role sessions' cookie jar may
						// or may not carry over cross-subdomain, but if it
						// doesn't, apibola's own baseline comparison just finds
						// nothing (safe -- never a false positive either way).
						apiEndpoints.mu.Lock()
						eps := apischema.DedupeEndpoints(apiEndpoints.items)
						apiEndpoints.mu.Unlock()
						eps = inScopeEndpoints(matcher, apiBaseURL, eps) // never test a third-party/out-of-scope endpoint
						if len(eps) > 0 {
							var apibolaSessions []apibola.RoleSession
							for _, s := range sessions {
								apibolaSessions = append(apibolaSessions, apibola.RoleSession{Role: s.role, Client: s.client})
							}
							o.log(scanID, fmt.Sprintf("apibola: %s: cross-testing object-level authorization across %d role(s) against %d documented API endpoint(s)", host, len(apibolaSessions), len(eps)))
							findings := apibola.TestCrossRole(ctx, apiBaseURL, eps, apibolaSessions, authScope.EnableAggressiveExploit, func(msg string) {
								o.log(scanID, "apibola: "+host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "apibola", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}

							funcFindings := apibola.TestFunctionLevelAccess(ctx, apiBaseURL, eps, apibolaSessions, func(msg string) {
								o.log(scanID, "apibola: "+host+": "+msg)
							})
							for _, f := range funcFindings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "apibola:function-level", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}

							if authScope.EnableVerticalBOLAWriteTest {
								o.log(scanID, fmt.Sprintf("apibola: %s: vertical write-endpoint testing enabled -- a successful call below genuinely performs the action, not a safe replay", host))
								writeFindings := apibola.TestFunctionLevelWriteAccess(ctx, apiBaseURL, eps, apibolaSessions, func(msg string) {
									o.log(scanID, "apibola: "+host+": "+msg)
								})
								for _, f := range writeFindings {
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "apibola:function-level-write", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
								}

								// Same real-write gating, different ownership
								// carrier: a body field (userId/ownerId/...)
								// rather than a URL path parameter -- see
								// HackerOne #983070 (Streamlabs).
								bodyFieldFindings := apibola.TestBodyFieldCrossRole(ctx, apiBaseURL, eps, apibolaSessions, func(msg string) {
									o.log(scanID, "apibola: "+host+": "+msg)
								})
								for _, f := range bodyFieldFindings {
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "apibola:body-field", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
								}

								// Same real-write gating, GraphQL's own
								// surface instead of documented REST
								// endpoints: a mutation discovered via
								// introspection gets called with a lower-
								// privileged role's session -- see
								// HackerOne #980511/#981472 (Shopify).
								graphqlEndpoints.mu.Lock()
								gqlURLsForBOLA := append([]string(nil), graphqlEndpoints.m[host]...)
								graphqlEndpoints.mu.Unlock()
								if len(gqlURLsForBOLA) > 0 {
									graphqlSchemas.mu.Lock()
									gqlSchemaForBOLA := graphqlSchemas.m[host]
									graphqlSchemas.mu.Unlock()
									var gqlSessions []graphqlscan.RoleSession
									for _, s := range sessions {
										gqlSessions = append(gqlSessions, graphqlscan.RoleSession{Role: s.role, Client: s.client})
									}
									gqlMutationFindings := graphqlscan.TestMutationVerticalBOLA(ctx, gqlURLsForBOLA[0], gqlSchemaForBOLA, gqlSessions, func(msg string) {
										o.log(scanID, "graphqlscan: "+host+": "+msg)
									})
									for _, f := range gqlMutationFindings {
										o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "graphqlscan:mutation-bola", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
									}
								}
							}
						}
						if ctx.Err() == nil {
							if err := o.st.MarkHostPhaseDone(context.Background(), scanID, bolaCheckTrackingPhase, host); err != nil {
								log.Printf("scan %s: persisting bolacheck completion for %s: %v", scanID, host, err)
							}
						}
					}
				}
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		// ---- Vulnerable JS library detection (Retire.js-style, native) ----
		o.log(scanID, "jslibs: checking discovered <script> files for known-vulnerable JS libraries")
		hostScripts.mu.Lock()
		scriptsCopy := make(map[string][]string, len(hostScripts.m))
		for h, s := range hostScripts.m {
			scriptsCopy[h] = s
		}
		hostScripts.mu.Unlock()

		type jsJob struct{ host, url string }
		var jsJobs []jsJob
		for host, urls := range scriptsCopy {
			for _, u := range urls {
				parsed, err := url.Parse(u)
				if err != nil {
					continue
				}
				if !authScope.CheckCDNScripts && !matcher.Allowed(parsed.Host) {
					continue // off-target script (e.g. a public CDN); skip unless explicitly opted in
				}
				jsJobs = append(jsJobs, jsJob{host: host, url: u})
			}
		}

		if len(jsJobs) == 0 {
			o.log(scanID, "jslibs: no in-scope scripts found (enable \"check CDN scripts\" to also check off-target scripts), skipping")
		} else {
			o.log(scanID, fmt.Sprintf("jslibs: checking %d script reference(s)", len(jsJobs)))

			type jsCacheEntry struct {
				findings []jslibs.Finding
				err      error
			}
			jsCache := map[string]jsCacheEntry{}
			jsCacheDone := map[string]chan struct{}{}
			var jsCacheMu sync.Mutex

			// scanOneScript fetches and scans ONE script URL -- pulled
			// out of the runPool callback (rather than left inline) so
			// it can call ITSELF for every OTHER JS file this one
			// references (see jsendpoints.ExtractScripts' own doc
			// comment for why that discovery matters: a code-split
			// chunk a real browser only ever loads lazily, which this
			// project's own crawl never executes JS to observe, is
			// otherwise completely invisible) and for its own sourcemap
			// (see sourcemap package's own doc comment -- the SAME
			// checks run again against each original, unminified source
			// file a sourcemap hands back, since that's exactly the
			// form a hardcoded secret/endpoint the compiled bundle
			// obscures through minification is actually readable in).
			// depth bounds the referenced-script recursion --
			// maxJSReferenceDepth is a safety valve against a
			// pathological/circular reference chain, not a coverage
			// limit (see its own doc comment).
			var scanOneScript func(scriptURL, host string, assetIDPtr *int64, depth int) jsCacheEntry
			scanOneScript = func(scriptURL, host string, assetIDPtr *int64, depth int) jsCacheEntry {
				jsCacheMu.Lock()
				if entry, cached := jsCache[scriptURL]; cached {
					jsCacheMu.Unlock()
					return entry
				}
				// Claim this URL before releasing the lock: without this,
				// two goroutines discovering the SAME chunk URL at the
				// same time (a real shape -- e.g. sw.js and the main
				// bundle both reference each other, and runPool itself
				// runs 5 scripts concurrently) both see "not cached" and
				// both fetch/scan/log it, found live (2026-10-01, a real
				// target): index-CiGxzFsc.js.map's own "exposed sourcemap
				// ... recovered 100" log line appeared TWICE in one scan.
				// A second caller now waits on the first caller's own
				// in-flight result instead of duplicating the work.
				if wait, inFlight := jsCacheDone[scriptURL]; inFlight {
					jsCacheMu.Unlock()
					<-wait
					jsCacheMu.Lock()
					entry := jsCache[scriptURL]
					jsCacheMu.Unlock()
					return entry
				}
				done := make(chan struct{})
				jsCacheDone[scriptURL] = done
				jsCacheMu.Unlock()

				hostAuthClient.mu.Lock()
				client, hasAuth := hostAuthClient.m[host]
				hostAuthClient.mu.Unlock()
				if !hasAuth {
					client = authcrawl.HTTPClient(ctx, nil, "", "")
				}
				body, jsRaw, err := fetchScriptBody(ctx, client, scriptURL)
				var findings []jslibs.Finding
				if err != nil {
					// Explicit, not silent: a recursively-discovered
					// chunk (vendor/workbox/etc., never crawled as its
					// own page) that fails to fetch previously vanished
					// without a trace -- the only visible log was "found
					// referenced script X ... fetching and scanning it
					// too", then nothing, indistinguishable from the
					// fetch having quietly succeeded with zero findings.
					// Found live (2026-10-01, a real target): this is
					// exactly what happened to two of its own real,
					// reachable chunks.
					o.log(scanID, fmt.Sprintf("jslibs: %s: found script reference %s but could not fetch it (%v) -- skipping", host, scriptURL, err))
				} else {
					findings = jslibs.ScanScript(scriptURL, []byte(body), jsRaw)
					if libs := jslibs.DetectLibraries(scriptURL, []byte(body)); len(libs) > 0 {
						hostJSLibs.mu.Lock()
						hostJSLibs.libs[host] = append(hostJSLibs.libs[host], libs...)
						hostJSLibs.mu.Unlock()
					}
					checkCloudRefs(body, scriptURL, jsRaw, assetIDPtr)
					checkDeserialization(body, scriptURL, "script body", jsRaw, assetIDPtr)
					checkWebSockets(body, scriptURL, assetIDPtr, client)
					checkOAuth(body, scriptURL, jsRaw, assetIDPtr, client)
					checkSecrets(body, scriptURL, "JS bundle", jsRaw, assetIDPtr)
					checkJSEndpoints(body, scriptURL)

					// This script's OWN exposed sourcemap (if any) is
					// checked regardless of depth -- recovering ITS OWN
					// original source never recurses any further, so it
					// has nothing to do with maxJSReferenceDepth's own
					// purpose (bounding how deep the CHUNK-DISCOVERY
					// chain goes). Found live (2026-10-01, a real
					// target): this used to be wrongly nested inside the
					// same depth gate as chunk discovery below, which
					// would have silently skipped a real exposed
					// sourcemap for any chunk discovered at or past
					// maxJSReferenceDepth -- a coverage loss with no
					// relationship to recursion safety at all.
					if smURL := sourcemap.ExtractURL(body, scriptURL); smURL != "" && !strings.HasPrefix(smURL, "data:") {
						smBody, _, smErr := fetchSourcemapBody(ctx, client, smURL)
						if smErr != nil {
							// Explicit, not silent: found live
							// (2026-10-01) that a real target's own
							// large sourcemap was failing here --
							// request timeout, the overwhelmingly
							// likely cause for a multi-MB download,
							// but could also be a genuine network
							// error or the URL 404ing -- and the
							// ONLY prior behavior was indistinguishable
							// silence, identical to "no sourcemap was
							// ever exposed here at all." This is the
							// single most useful line for diagnosing
							// a real target where this whole feature
							// appears to do nothing.
							o.log(scanID, fmt.Sprintf("jslibs: %s: found a sourcemap reference at %s but could not fetch it (%v) -- skipping", host, smURL, smErr))
						} else {
							if sm, ok := sourcemap.Parse(smBody); !ok {
								o.log(scanID, fmt.Sprintf("jslibs: %s: fetched sourcemap at %s (%d bytes) but it didn't parse as a valid sourcemap (or has no Sources at all) -- skipping", host, smURL, len(smBody)))
							} else {
								origs := sourcemap.OriginalSources(sm)
								firstPartyCount := 0
								for path := range origs {
									if !sourcemap.IsThirdPartySourcePath(path) {
										firstPartyCount++
									}
								}
								if firstPartyCount > 0 {
									o.log(scanID, fmt.Sprintf("jslibs: %s: exposed sourcemap at %s recovered %d original first-party source file(s) -- re-scanning each one's real, unminified source", host, smURL, firstPartyCount))
								}
								for path, content := range origs {
									// A sourcemap bundles EVERY file the
									// build pulled in, overwhelmingly
									// dominated by third-party
									// dependencies -- found live
									// (2026-10-01, a real target): its own
									// react-prop-types dependency embeds a
									// literal, famous, PUBLICLY-documented
									// non-secret string named exactly
									// "...Secret" purely to detect misuse
									// (`'SECRET_DO_NOT_PASS_THIS_OR_YOU_
									// WILL_BE_FIRED'`) -- a textbook false
									// positive for a name-based heuristic,
									// and not even this application's OWN
									// code to begin with (the target's
									// developers have no control over a
									// dependency's own internal constants
									// anyway, making a report here pure
									// noise, never actionable). Skipping
									// any path containing "node_modules"
									// (the universal, package-manager-
									// agnostic convention every major JS
									// bundler's sourcemap already uses for
									// a dependency's own original path)
									// keeps this scoped to the
									// application's own first-party source,
									// where a real hardcoded secret
									// actually matters.
									if sourcemap.IsThirdPartySourcePath(path) {
										continue
									}
									origLabel := "original source (" + path + ", recovered via exposed sourcemap " + smURL + ")"
									// checkSecrets, not a direct secretscan.Scan
									// call, so a credential recovered ONLY
									// through a sourcemap still feeds
									// internal/correlate the exact same way
									// one found in the compiled bundle
									// already does (see checkSecrets' own
									// doc comment) -- it's just as real a
									// potential credential either way.
									checkSecrets(content, scriptURL, origLabel, jsRaw, assetIDPtr)
									checkJSEndpoints(content, scriptURL)
								}
							}
						}
					}

					if depth < maxJSReferenceDepth {
						for _, chunkURL := range jsendpoints.ExtractScripts(body, scriptURL) {
							cu, uerr := url.Parse(chunkURL)
							if uerr != nil || (!authScope.CheckCDNScripts && !matcher.Allowed(cu.Hostname())) {
								continue
							}
							jsCacheMu.Lock()
							_, already := jsCache[chunkURL]
							_, inFlight := jsCacheDone[chunkURL]
							jsCacheMu.Unlock()
							if already || inFlight {
								continue
							}
							o.log(scanID, "jslibs: "+host+": found referenced script "+chunkURL+" inside "+scriptURL+" (a code-split chunk this crawl's own link-following could never discover), fetching and scanning it too")
							sub := scanOneScript(chunkURL, host, assetIDPtr, depth+1)
							findings = append(findings, sub.findings...)
						}
					}
				}
				entry := jsCacheEntry{findings: findings, err: err}
				jsCacheMu.Lock()
				jsCache[scriptURL] = entry
				delete(jsCacheDone, scriptURL)
				jsCacheMu.Unlock()
				close(done)
				return entry
			}

			runPool(ctx, jsJobs, 5, func(j jsJob) {
				if ctx.Err() != nil {
					return
				}
				assetIDs.mu.Lock()
				id, ok := assetIDs.m[j.host]
				assetIDs.mu.Unlock()
				var assetIDPtr *int64
				if ok {
					assetIDPtr = &id
				}

				entry := scanOneScript(j.url, j.host, assetIDPtr, 0)
				if entry.err != nil || len(entry.findings) == 0 {
					return
				}

				hostScriptPages.mu.Lock()
				affectedPages := hostScriptPages.m[j.host][j.url]
				hostScriptPages.mu.Unlock()
				pagesNote := describeScriptAffectedPages(affectedPages)

				for _, f := range entry.findings {
					o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "jslibs", f.Title, f.Severity, f.Description+pagesNote, f.Evidence, f.URL, false, f.RawRequest)
				}
			})

			// Fold every exact library version mined out of each host's
			// JS bundles into (a) that host's tech fingerprint, so the
			// Tech column/report shows e.g. "Next.js 13.5.6" rather than
			// a version-less "Next.js", and (b) live CVE correlation, so
			// a version that ONLY appears in the bundle (never in a
			// header or webanalyze's body scan) still gets checked --
			// found live (citytechinnsg.com): Next.js 13.5.6 is in the
			// CVE-2025-29927 affected range, but header/webanalyze-only
			// correlation never saw the version at all.
			hostJSLibs.mu.Lock()
			jsLibsSnapshot := make(map[string][]jslibs.LibVersion, len(hostJSLibs.libs))
			for h, l := range hostJSLibs.libs {
				jsLibsSnapshot[h] = l
			}
			hostJSLibs.mu.Unlock()
			for host, libs := range jsLibsSnapshot {
				// Dedup (name@version) -- the same chunk version can be
				// seen across several pages' script references.
				seenLib := map[string]bool{}
				var uniq []jslibs.LibVersion
				for _, l := range libs {
					k := strings.ToLower(l.Name) + "@" + l.Version
					if seenLib[k] {
						continue
					}
					seenLib[k] = true
					uniq = append(uniq, l)
				}
				if len(uniq) == 0 {
					continue
				}

				assetIDs.mu.Lock()
				id, hasID := assetIDs.m[host]
				assetIDs.mu.Unlock()

				// (a) Merge versions into the stored tech fingerprint.
				existingJSON, err := o.st.GetAssetTechDetail(ctx, scanID, host)
				if err != nil {
					o.log(scanID, fmt.Sprintf("jslibs: %s: could not read stored tech detail to merge JS-bundle versions (%v)", host, err))
				} else {
					var existing []TechDetail
					_ = json.Unmarshal([]byte(existingJSON), &existing)
					pairs := make([]struct{ Name, Version string }, 0, len(uniq))
					for _, l := range uniq {
						pairs = append(pairs, struct{ Name, Version string }{l.Name, l.Version})
					}
					merged := mergeLibsIntoDetail(existing, pairs)
					mergedJSON, _ := json.Marshal(merged)
					if string(mergedJSON) != existingJSON {
						if _, uerr := o.st.UpsertAsset(ctx, store.Asset{
							ScanID: scanID, Subdomain: host, TechDetailJSON: string(mergedJSON),
						}); uerr != nil {
							o.log(scanID, fmt.Sprintf("jslibs: %s: could not persist merged tech detail (%v)", host, uerr))
						} else if hasID {
							o.hub.Publish(scanID, sse.Event{Type: "asset", Data: map[string]any{
								"id": id, "host": host, "techDetail": merged,
							}})
						}
						var labels []string
						for _, l := range uniq {
							labels = append(labels, jsLibDisplayName(l.Name)+" "+l.Version)
						}
						o.log(scanID, fmt.Sprintf("jslibs: %s: identified exact framework/library version(s) from JS bundle: %s", host, strings.Join(labels, ", ")))
					}
				}

				// (b) CVE-correlate each JS-derived version.
				if matcher.Scope().EnableCVELookup {
					var assetIDPtr *int64
					if hasID {
						assetIDPtr = &id
					}
					cveClient := authcrawl.HTTPClient(ctx, nil, "", "")
					for _, l := range uniq {
						product := jsLibDisplayName(l.Name)
						fp := cvematch.Fingerprint{Product: product, Version: l.Version, Source: "js-bundle: " + product + " " + l.Version}
						key := fp.Product + "@" + fp.Version
						cveLookupsTested.mu.Lock()
						alreadyOrFull := cveLookupsTested.tested[key] || len(cveLookupsTested.tested) >= maxCVELookupsPerScan
						if !alreadyOrFull {
							cveLookupsTested.tested[key] = true
						}
						cveLookupsTested.mu.Unlock()
						if alreadyOrFull {
							continue
						}
						for _, f := range cvematch.Lookup(ctx, cveClient, fp, "https://"+host, "", func(msg string) {
							o.log(scanID, "cvematch: "+host+": "+msg)
						}) {
							o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "cvematch", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
						}
					}
				}
			}

			// Hand the user back the actual discovered API surface --
			// see jsEndpointsByHost's own doc comment for the real gap
			// this closes. One Info finding per host, not one per
			// endpoint (a real app can easily reference dozens), with
			// every endpoint+method listed in Evidence so it reads as
			// a usable recon deliverable, not scan-log noise.
			jsEndpointsByHost.mu.Lock()
			for host, eps := range jsEndpointsByHost.eps {
				sort.Strings(eps)
				deduped := eps[:0]
				var prev string
				for i, e := range eps {
					if i == 0 || e != prev {
						deduped = append(deduped, e)
						prev = e
					}
				}
				assetIDs.mu.Lock()
				id, ok := assetIDs.m[host]
				assetIDs.mu.Unlock()
				var assetIDPtr *int64
				if ok {
					assetIDPtr = &id
				}
				o.persistFinding(ctx, scanID, assetIDPtr, "jsendpoints",
					fmt.Sprintf("%d API endpoint(s) discovered via JS bundle analysis", len(deduped)),
					"info",
					fmt.Sprintf("These endpoints were mined directly out of %s's own JS bundle(s) (fetch/axios/XHR calls and endpoint-base constants, including code-split chunks and recovered sourcemap sources) -- not a vulnerability on their own, but the real, actionable API surface for manual review: undocumented/internal routes, parameter tampering, missing auth checks, and anything else bbtool's own automated battery didn't already confirm. Every one of these was also already fed into bbtool's normal per-page vulnerability testing.", host),
					strings.Join(deduped, "\n"),
					"https://"+host,
					false,
				)
			}
			jsEndpointsByHost.mu.Unlock()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		// ---- Hidden/unlinked parameter discovery ---- opt-in (see
		// EnableHiddenParamDiscovery's own doc comment for why: its
		// ~6,450-entry wordlist, tried against every host, is real
		// request volume, the same category of concern that made
		// EnableDirectoryFuzzing opt-in after a live IP-ban). Runs here,
		// BEFORE the formchecks loop below takes its own per-host
		// snapshot of hostPages, so any parameter genuinely discovered
		// is included in that snapshot rather than needing a second
		// pass -- same timing/wiring reasoning as checkJSEndpoints
		// above. Deliberately once per HOST (one representative page,
		// the first hostPages already knows about -- normally the
		// homepage), not once per PAGE: the wordlist is already large
		// enough per host alone, and a hidden parameter a page-specific
		// endpoint accepts is a narrower, less common case than one a
		// site-wide router/middleware layer accepts on every page,
		// which testing just the one representative page still catches.
		if !matcher.Scope().EnableHiddenParamDiscovery {
			o.log(scanID, "paramdiscover: disabled for this scan, skipping")
		} else if len(liveHosts.items) == 0 {
			o.log(scanID, "paramdiscover: no live hosts to check, skipping")
		} else {
			// See paramDiscoverTrackingPhase's own doc comment.
			completedParamDiscoverHosts, pdErr := o.st.CompletedHostsForPhase(ctx, scanID, paramDiscoverTrackingPhase)
			if pdErr != nil {
				log.Printf("scan %s: reading paramdiscover host progress: %v", scanID, pdErr)
				completedParamDiscoverHosts = nil
			}
			var paramDiscoverTargets []probeResult
			for _, p := range liveHosts.items {
				if completedParamDiscoverHosts[p.host] {
					continue
				}
				paramDiscoverTargets = append(paramDiscoverTargets, p)
			}
			if skipped := len(liveHosts.items) - len(paramDiscoverTargets); skipped > 0 {
				o.log(scanID, fmt.Sprintf("paramdiscover: %d host(s) already fully probed in an earlier attempt of this scan, skipping them", skipped))
			}
			o.log(scanID, fmt.Sprintf("paramdiscover: probing for hidden/unlinked GET parameters across %d host(s)", len(paramDiscoverTargets)))
			o.forEachProbed(ctx, paramDiscoverTargets, paramDiscoverConcurrency, func(p probeResult) {
				defer func() {
					if ctx.Err() == nil {
						if err := o.st.MarkHostPhaseDone(context.Background(), scanID, paramDiscoverTrackingPhase, p.host); err != nil {
							log.Printf("scan %s: persisting paramdiscover completion for %s: %v", scanID, p.host, err)
						}
					}
				}()
				hostPages.mu.Lock()
				pages := hostPages.m[p.host]
				var page string
				if len(pages) > 0 {
					page = pages[0]
				}
				hostPages.mu.Unlock()
				if page == "" {
					return
				}

				hostAuthClient.mu.Lock()
				client, hasAuth := hostAuthClient.m[p.host]
				hostAuthClient.mu.Unlock()
				if !hasAuth {
					client = authcrawl.HTTPClient(ctx, nil, "", "")
				}

				discovered := paramdiscover.Discover(ctx, client, page, func(msg string) {
					o.log(scanID, "paramdiscover: "+p.host+": "+msg)
				})
				if len(discovered) == 0 {
					return
				}
				hostPages.mu.Lock()
				hostPages.m[p.host] = appendNewStrings(hostPages.m[p.host], discovered)
				hostPages.mu.Unlock()
				o.log(scanID, fmt.Sprintf("paramdiscover: %s: %d hidden parameter(s) found, widened into the normal per-page vulnerability battery below", p.host, len(discovered)))
			})
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		// ---- Form-based checks: CSRF token presence, NoSQL injection
		// login bypass, and (below, same closure) the entire per-page
		// vulnerability battery -- reflectedxss/storedxss/ssti/blindsqli/
		// hpp/ssrf/xxe/cmdinjection/log4shell/hostheader/cachedeception/
		// smuggling/jwtscan/bolacheck/apibola/graphqlscan/bizlogic/
		// massassign. Read-only for the CSRF/NoSQLi part specifically, so
		// it runs by default, not gated behind an opt-in the way
		// uploadtest is -- individual checks further down still respect
		// their own EnableX gates. resumeIdx/CompletedHostsForPhase-gated
		// like every other phase now (found live, 2026-09-22: this,
		// bbtool's single most expensive phase by far, had NO resume
		// tracking at all -- neither a whole-phase resumeIdx skip nor a
		// per-host MarkHostPhaseDone -- so it silently redid 100% of its
		// ~15-check battery for 100% of hosts on every single resume, no
		// matter how many hosts had already fully finished).
		if resumeIdx > phaseIndex(PhaseVuln) {
			o.log(scanID, "formchecks: already completed before this scan was interrupted, skipping")
		} else if len(liveHosts.items) == 0 {
			o.log(scanID, "formchecks: no live hosts to check, skipping")
		} else {
			o.setPhase(ctx, scanID, PhaseVuln)
			completedFormChecksHosts, err := o.st.CompletedHostsForPhase(ctx, scanID, PhaseVuln)
			if err != nil {
				log.Printf("scan %s: reading formchecks host progress: %v", scanID, err)
				completedFormChecksHosts = nil
			}
			var formCheckTargets []probeResult
			for _, p := range liveHosts.items {
				if completedFormChecksHosts[p.host] {
					continue
				}
				formCheckTargets = append(formCheckTargets, p)
			}
			if skipped := len(liveHosts.items) - len(formCheckTargets); skipped > 0 {
				o.log(scanID, fmt.Sprintf("formchecks: %d host(s) already fully checked in an earlier attempt of this scan, skipping them", skipped))
			}
			if len(formCheckTargets) == 0 {
				o.log(scanID, "formchecks: every live host was already fully checked in an earlier attempt, nothing left to do")
			} else {
				o.log(scanID, fmt.Sprintf("formchecks: checking CSRF-token presence and NoSQL-injection login bypass across %d host(s)", len(formCheckTargets)))
				o.forEachProbed(ctx, formCheckTargets, formChecksConcurrency, func(p probeResult) {
					assetIDs.mu.Lock()
					id, ok := assetIDs.m[p.host]
					assetIDs.mu.Unlock()
					var assetIDPtr *int64
					if ok {
						assetIDPtr = &id
					}

					hostAuthClient.mu.Lock()
					formClient, hasAuth := hostAuthClient.m[p.host]
					hostAuthClient.mu.Unlock()
					if !hasAuth {
						formClient = authcrawl.HTTPClient(ctx, nil, "", "")
					}

					hostPages.mu.Lock()
					pages := append([]string(nil), hostPages.m[p.host]...)
					hostPages.mu.Unlock()

					hostLoginURL.mu.Lock()
					loginURL := hostLoginURL.m[p.host]
					hostLoginURL.mu.Unlock()

					// Real, page-granular resume for THIS phase too (not
					// just authcrawl's own crawl) -- see page_progress's
					// own migration comment: an interrupted attempt of
					// this exact battery (blindsqli/cmdinjection/hpp/
					// ssti/csrf/storedxss/reflectedxss/lfirce/ssrf/
					// hostheader/cachedeception/smuggling/log4shell/
					// nextjsog, all of it) can easily span many minutes
					// PER PAGE across a dozen+ check types -- without
					// this, resuming redid every page already fully
					// checked, not just the one genuinely mid-flight
					// when the scan stopped.
					completedFormCheckPages, cfcpErr := o.st.CompletedPagesForPhase(ctx, scanID, PhaseVuln, p.host)
					if cfcpErr != nil {
						log.Printf("scan %s: reading formchecks page progress for %s: %v", scanID, p.host, cfcpErr)
						completedFormCheckPages = nil
					}
					if len(completedFormCheckPages) > 0 {
						o.log(scanID, fmt.Sprintf("formchecks: %s: resuming -- %d page(s) already fully checked in an earlier attempt, skipping them", p.host, len(completedFormCheckPages)))
					}

					// Hydrates the live Skip/Start-Again cache for this
					// host BEFORE its first page runs -- see loadSkippedPages'
					// own doc comment for why this can't just be "check the
					// DB lazily on first use" (a page skipped minutes before
					// this host's own turn came up must still be honored on
					// its very first check, not just skips that land after
					// this host is already mid-battery).
					o.loadSkippedPages(ctx, scanID, p.host)

					// bizLogicTested/raceTested gate BusinessLogic/RaceCondition
					// testing to fire only ONCE per host (on the first
					// qualifying page), not once per page -- real, live-
					// site-shaped checks (racecheck fires 10 real
					// concurrent requests at whatever form qualifies) that
					// would be wasteful and potentially side-effecting to
					// repeat on every page. Found live (2026-09-29): as
					// plain local bools, resuming a host whose ORIGINAL
					// qualifying page is now skipped (already in
					// completedFormCheckPages) reset them to false and
					// fired the check AGAIN on a different page -- not just
					// a duplicate log line, a second real battery of live
					// requests against the target. Seeded from
					// completedFormCheckPages using the same page_progress
					// mechanism with a reserved sentinel "page" (never a
					// real URL, so it can't collide with an actual page)
					// rather than a new table -- persisted the instant the
					// check actually fires, below.
					bizLogicTested := completedFormCheckPages[bizLogicOncePerHostSentinel]
					raceTested := completedFormCheckPages[raceCheckOncePerHostSentinel]
					raceAPITested := completedFormCheckPages[raceCheckAPIOncePerHostSentinel]
					var sstiTestsDone, reflectedXSSTestsDone, storedXSSTestsDone, hostHeaderTestsDone, cacheDeceptionTestsDone, smugglingTestsDone, blindSQLiTestsDone, nosqliWhereJSTestsDone, lfirceTestsDone, ssrfTestsDone, log4shellHeaderTestsDone, hppTestsDone, nextjsogTestsDone int
					// testedPageSignatures collapses a crawler trap -- a
					// search/filter/"related results" form whose own result
					// pages link back to itself with a different query VALUE
					// each time (e.g. /support/search?term=X for thousands of
					// distinct X) -- down to one real battery per distinct
					// injectable SURFACE. Found live (2026-10-04, slice.bank.in
					// help center): the exact same /support/search form was
					// retested end-to-end ~10,716 times (once per crawled
					// query-string variant), because every check below gates
					// purely on the full pageURL string, and two URLs that
					// differ only in a query VALUE are never the same string.
					// Every check in this battery injects its OWN payload into
					// a param/field by NAME regardless of whatever value the
					// crawler originally saw there, so same path + same set of
					// query parameter NAMES is USUALLY the same surface to
					// test. "Usually" turned out to matter: found live
					// (2026-10-12, sipower.us), the original version of this
					// dedup keyed purely on path+param-names and trusted that
					// assumption unconditionally -- but a product page's own
					// "contact about this product" inquiry form (a real,
					// confirmed reflected-XSS vector) only rendered for SOME
					// product ids sharing the identical "/?id" signature, not
					// others. Whichever id the crawler happened to reach FIRST
					// decided the fate of every other id sharing that
					// signature, silently losing the vulnerable ones whenever
					// that first id's page didn't carry the form. Each
					// signature now maps to the SET of distinct form-field
					// fingerprints (formFieldFingerprint) already fully
					// tested under it, not a bare boolean -- a page is only
					// skipped once a page with its EXACT same form shape has
					// already run the full battery, not merely one sharing
					// its query-parameter names.
					// Deliberately keyed on path+param-names (plus form
					// shape) rather than the full URL, and deliberately NOT
					// persisted across a resume (unlike
					// completedFormCheckPages): this is purely an in-run
					// anti-explosion valve, not a correctness resume-progress
					// record.
					testedPageSignatures := map[string]map[string]bool{}
					// pageTestSignature is a package-level function (see its
					// own doc comment, and pageTestSignature_test.go) --
					// extracted out of this closure so its hash-route
					// handling is unit-tested directly.
					for _, pageURL := range pages {
						if ctx.Err() != nil {
							return
						}
						// Never run the vulnerability battery against an
						// OUT-OF-SCOPE URL, no matter which in-scope host it was
						// filed under. A crawl that follows an OAuth/SSO redirect
						// off-site (confirmed live, salesflare.com: the login
						// flow redirects to github.com/login/oauth/authorize, and
						// every hidden-param-discovery variant of that third-party
						// page got filed under the originating in-scope host) must
						// never have injection payloads (SSRF/SQLi/XSS/...) sent to
						// that third party, and testing hundreds of such variants
						// also makes the phase run effectively forever. The host-
						// level scope check that admits pages elsewhere can't catch
						// this -- the OWNING host is in scope -- so this per-URL
						// gate on the page's ACTUAL hostname is the backstop.
						if !inScopeURL(matcher, pageURL) {
							continue
						}
						if completedFormCheckPages[pageURL] {
							continue
						}
						if o.isPageSkipped(scanID, p.host, pageURL) {
							// Skipped before this loop ever reached it (or
							// skipped on a previous, interrupted attempt and
							// never un-skipped) -- don't even fetch the page.
							// A check's own runCheck gate below (live, re-
							// evaluated per check) is what stops a page that
							// gets skipped MID-battery; this is purely the
							// zero-work fast path for one skipped up front.
							continue
						}
						completedChecks, ccErr := o.st.CompletedChecksForPage(ctx, scanID, PhaseVuln, p.host, pageURL)
						if ccErr != nil {
							log.Printf("scan %s: reading check progress for %s %s: %v", scanID, p.host, pageURL, ccErr)
							completedChecks = nil
						}
						if completedChecks == nil {
							completedChecks = map[string]bool{}
						}
						// Shadows the outer formClient for this iteration only (Go
						// scoping -- every use of formClient below, for the rest
						// of THIS loop body, resolves to this local one; the
						// outer host client is untouched for every other page and
						// every other host). See clientForPage's own doc comment
						// for why.
						formClient := clientForPage(ctx, formClient, loginURL, pageURL)
						// Fetched here, BEFORE the signature dedup decision below,
						// so that decision can check this page's own actual form
						// FIELDS rather than trusting path+query-parameter-NAMES
						// alone -- see testedPageSignatures' own doc comment above
						// for why same parameter names is not always the same
						// testable surface (found live, 2026-10-12, sipower.us: a
						// product page's own "contact about this product" inquiry
						// form -- Name/CompanyName/Telephone/Email/Message, with a
						// real reflected-XSS vulnerability -- only renders for SOME
						// product ids, not others; whichever id the crawler
						// happened to reach FIRST for the shared "/?id" signature
						// decided the fate of every other id sharing it, silently
						// losing the vulnerable ones whenever that first id's page
						// didn't carry the form at all).
						body, pageRaw, err := fetchPageBody(ctx, formClient, pageURL)
						if err != nil {
							continue
						}
						// Passive, read-only text mining for every advertised
						// coupon/promo code (a site banner: "NIGHT20 gives 20%
						// off ...") -- unconditional, not gated behind
						// EnableBusinessLogicTest, the same way domxss's own
						// passive checks always run: this only ever reads
						// already-fetched page text, no extra request and no
						// state change. See couponabuse.MineAdvertisedCodes'
						// own doc comment for why EVERY match is kept (a wrong
						// guess here is safe -- it just fails to apply later,
						// never becomes a false finding on its own).
						for _, code := range couponabuse.MineAdvertisedCodes(body) {
							harvestedCodes.mu.Lock()
							isNew := !harvestedCodes.codes[code]
							harvestedCodes.codes[code] = true
							harvestedCodes.mu.Unlock()
							if isNew {
								o.log(scanID, fmt.Sprintf("couponabuse: %s: found an advertised promo/coupon code on %s: %s", p.host, pageURL, code))
							}
						}
						sig := pageTestSignature(pageURL)
						fp := formFieldFingerprint(htmlform.Parse(body))
						if seen := testedPageSignatures[sig]; seen != nil {
							if seen[fp] {
								o.log(scanID, fmt.Sprintf("formchecks: %s: skipping %s -- same path+query-parameter-name signature (%s) AND same form-field shape as an already fully-tested page, avoiding a duplicate full battery run", p.host, pageURL, sig))
								continue
							}
							seen[fp] = true
						} else {
							testedPageSignatures[sig] = map[string]bool{fp: true}
						}
						// xssVerify's own headless browser is a completely
						// separate, anonymous session from formClient by
						// default (see Verifier.SetCookies' own doc comment
						// for the real, live-caught bug this fixes: a fully
						// proven stored-XSS finding downgraded to unconfirmed
						// because re-verification navigated logged OUT and
						// saw a login wall instead of the stored payload).
						// Refreshed on every page, not just once per host, so
						// it automatically picks up a mid-scan auto-relogin's
						// fresh cookies too -- cheap (an in-memory map write)
						// and harmless to repeat.
						if u, uerr := url.Parse(pageURL); uerr == nil && formClient != nil && formClient.Jar != nil {
							xssVerify.SetCookies(p.host, formClient.Jar.Cookies(u))
						}
						// Best-effort, purely cosmetic -- see demobrowser's own
						// doc comment. This is the primary place a person
						// watching the demo tab sees "now testing this page"
						// for SQLi/XSS/SSRF/SSTI/etc, since every check below
						// runs against this exact pageURL. formClient (just
						// resolved above) carries this host's authenticated
						// session, if any, so the demo tab shows the real
						// page instead of a login wall.
						demo.Show(ctx, pageURL, formClient)
						if hasAuth {
							// Diagnostic visibility into exactly what an
							// authenticated fetch actually got back, for every
							// page -- found live (2026-09-25): a page's own
							// real <form> (with genuinely vulnerable fields)
							// silently produced ZERO SQLi/XSS/SSTI/HPP test
							// attempts because htmlform.Parse(body) found no
							// form at all, with no visibility anywhere into
							// WHY (an auth-wall response? a redirect? the real
							// page but somehow empty?) -- this makes that
							// question answerable directly from the live log
							// on the next run instead of re-investigating
							// blind. formCount==0 on a page authcrawl itself
							// already crawled successfully earlier is the
							// single most actionable signal here.
							formCount := len(htmlform.Parse(body))
							cookieDiag := "no Jar"
							if formClient.Jar != nil {
								if u, uerr := url.Parse(pageURL); uerr == nil {
									var parts []string
									for _, c := range formClient.Jar.Cookies(u) {
										parts = append(parts, c.Name+"="+c.Value)
									}
									if len(parts) == 0 {
										cookieDiag = "EMPTY -- jar has no cookie for this URL"
									} else {
										cookieDiag = strings.Join(parts, "; ")
									}
								}
							}
							o.log(scanID, fmt.Sprintf("formchecks: %s: fetched %s as the authenticated session (%d bytes, %d form(s) found, Cookie header would be: %s)", p.host, pageURL, len(body), formCount, cookieDiag))
						}

						if corrBus != nil {
							emitPageAsset(p.host, pageURL)
							// A login form encountered on ANY crawled page (not just
							// the one authcrawl itself logged into) is exactly what a
							// leaked username/password pair is for -- see
							// EmitAsset's own doc comment for why a secret found
							// before or after this form was discovered is tried
							// against it either way.
							parsedForms := htmlform.Parse(body)
							for i := range parsedForms {
								if parsedForms[i].HasInputType("password") {
									corrBus.EmitAsset(ctx, correlate.AssetSignal{
										Host: p.host, URL: pageURL, Kind: correlate.KindLoginForm, Form: &parsedForms[i],
									})
								}
							}
						}

						if o.runCheck(scanID, p.host, pageURL, "csrf", completedChecks) {
							for _, f := range webenum.CheckCSRFProtection(pageURL, body, pageRaw) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum:csrf", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							// A token-protected form is exactly the case
							// CheckCSRFProtection above skips -- see
							// CheckCSRFTokenPresent's own doc comment for why an
							// Info-severity finding is persisted for it anyway:
							// it feeds attackchain's "xss-csrf" rule, which still
							// needs to fire when a confirmed XSS on this same
							// host is present, even though the token itself is
							// genuinely well-implemented.
							for _, f := range webenum.CheckCSRFTokenPresent(pageURL, body, pageRaw) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum:csrf", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							// Session cookie's own SameSite attribute -- the
							// browser-level mechanism that decides whether this
							// cookie is even SENT cross-site in the first
							// place, independent of whether a token was found
							// above. Only meaningful for a host with a real
							// authenticated session; the cookie's SameSite
							// value is only visible on a response that
							// actually RE-ISSUES Set-Cookie (many apps don't do
							// this on every page), so an extra direct fetch
							// here -- cheap, same shape as the two extra
							// anonymous fetches CheckCSRFTokenNotSessionBound
							// already does just below -- is the only way to
							// observe it; coming back empty on a page that
							// doesn't reissue the cookie is expected and
							// simply means no finding from this specific page,
							// not a false negative worth chasing further.
							if _, hasCred := authScope.CredentialFor(p.host); hasCred {
								if resp, cerr := formClient.Get(pageURL); cerr == nil {
									resp.Body.Close()
									hasToken := webenum.HasTokenProtectedForm(body)
									for _, f := range webenum.CheckCookieSameSite(pageURL, resp.Cookies(), hasToken) {
										o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum:csrf", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
									}
								}
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "csrf", completedChecks)
						}

						// A form whose token IS present is exactly the case
						// CheckCSRFProtection above skips -- confirm the token is
						// at least session-bound (report #994504, Shopify: a
						// present-looking token that the server never actually
						// validated). Two brand-new, cookie-less clients so this
						// never reuses formClient's jar (which may have
						// accumulated cookies from earlier pages this loop).
						if o.runCheck(scanID, p.host, pageURL, "csrf-token-bound", completedChecks) {
							if webenum.HasTokenProtectedForm(body) {
								anonA := authcrawl.HTTPClient(ctx, nil, "", "")
								bodyA, rawA, errA := fetchPageBody(ctx, anonA, pageURL)
								anonB := authcrawl.HTTPClient(ctx, nil, "", "")
								bodyB, _, errB := fetchPageBody(ctx, anonB, pageURL)
								if errA == nil && errB == nil {
									for _, f := range webenum.CheckCSRFTokenNotSessionBound(pageURL, bodyA, bodyB, rawA) {
										o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "webenum:csrf", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
									}
								}
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "csrf-token-bound", completedChecks)
						}

						if o.runCheck(scanID, p.host, pageURL, "misc-scan", completedChecks) {
							checkCloudRefs(body, pageURL, pageRaw, assetIDPtr)
							checkDeserialization(body, pageURL, "page body", pageRaw, assetIDPtr)
							checkWebSockets(body, pageURL, assetIDPtr, formClient)
							checkOAuth(body, pageURL, pageRaw, assetIDPtr, formClient)
							checkSecrets(body, pageURL, "page", pageRaw, assetIDPtr)
							o.markCheckDone(ctx, scanID, p.host, pageURL, "misc-scan", completedChecks)
						}

						if o.runCheck(scanID, p.host, pageURL, "hostheader", completedChecks) {
							hostHeaderTestsDone++
							for _, f := range hostheader.Test(ctx, formClient, pageURL, func(msg string) {
								o.log(scanID, "hostheader: "+p.host+": "+msg)
							}) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "hostheader", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "hostheader", completedChecks)
						}

						if hasAuth && o.runCheck(scanID, p.host, pageURL, "cachedeception", completedChecks) {
							cacheDeceptionTestsDone++
							for _, f := range cachedeception.Test(ctx, formClient, pageURL, func(msg string) {
								o.log(scanID, "cachedeception: "+p.host+": "+msg)
							}) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "cachedeception", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "cachedeception", completedChecks)
						}

						if authScope.EnableRequestSmugglingTest && o.runCheck(scanID, p.host, pageURL, "smuggling", completedChecks) {
							smugglingTestsDone++
							for _, f := range smuggling.Test(ctx, pageURL, func(msg string) {
								o.log(scanID, "smuggling: "+p.host+": "+msg)
							}) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "smuggling", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}

							// Reuses the same opt-in flag as the desync probe
							// above rather than the unconditional cachedeception
							// call below it: unlike cachedeception (which
							// explicitly never poisons a real shared cache --
							// see its own package doc comment), a CONFIRMED
							// finding here means this check just actually did
							// poison a real cache entry, which can affect other
							// real visitors until it expires -- the same
							// authorized-real-world-risk profile
							// EnableRequestSmugglingTest already exists for.
							for _, f := range cachepoison.Test(ctx, formClient, pageURL, func(msg string) {
								o.log(scanID, "cachepoison: "+p.host+": "+msg)
							}) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "cachepoison", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "smuggling", completedChecks)
						}

						if (strings.Contains(pageURL, "?") || strings.Contains(body, "<form")) && o.runCheck(scanID, p.host, pageURL, "ssti", completedChecks) {
							sstiTestsDone++
							findings := ssti.Test(ctx, formClient, pageURL, body, matcher.Scope().EnableAggressiveExploit, func(msg string) {
								o.log(scanID, "ssti: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "ssti", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "ssti", completedChecks)
						}

						if (strings.Contains(pageURL, "?") || strings.Contains(body, "<form")) && o.runCheck(scanID, p.host, pageURL, "reflectedxss", completedChecks) {
							reflectedXSSTestsDone++
							// onFinding persists each confirmed reflected-XSS the
							// INSTANT it's found, rather than waiting for
							// reflectedxss.Test's own return value (which only
							// comes back once EVERY remaining check -- path
							// segments, every other form field, three AngularJS
							// CSTI passes, dangling-markup's own OOB wait -- has
							// also finished) -- see Test's own doc comment for the
							// live incident (an already-confirmed finding hidden
							// for minutes behind unrelated, still-running checks)
							// this fixes.
							reflectedxss.Test(ctx, formClient, pageURL, body, xssVerify, oobConfirmer, func(msg string) {
								o.log(scanID, "reflectedxss: "+p.host+": "+msg)
							}, func(f reflectedxss.Finding) {
								o.persistFindingWithScreenshot(ctx, scanID, assetIDPtr, "reflectedxss", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest, f.Screenshot)
							})
							o.markCheckDone(ctx, scanID, p.host, pageURL, "reflectedxss", completedChecks)
						}

						if (strings.Contains(pageURL, "?") || strings.Contains(body, "<form")) && o.runCheck(scanID, p.host, pageURL, "hpp", completedChecks) {
							hppTestsDone++
							findings := hpp.Test(ctx, formClient, pageURL, body, func(msg string) {
								o.log(scanID, "hpp: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "hpp", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "hpp", completedChecks)
						}

						if o.runCheck(scanID, p.host, pageURL, "lfirce", completedChecks) {
							lfirceTestsDone++
							for _, f := range lfirce.Test(ctx, formClient, pageURL, matcher.Scope().EnableAggressiveExploit, func(msg string) {
								o.log(scanID, "lfirce: "+p.host+": "+msg)
							}) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "lfirce", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
								// Exploit chain: a confirmed Linux LFI that also
								// successfully read /proc/self/environ (see lfirce's own
								// doc comment on LeakedContent) -- run it through the
								// exact same secretscan/correlate pipeline every other
								// leaked-secret source in this scan already does. NUL
								// bytes (environ's real field separator) are converted
								// to newlines first: secretscan/ExtractReusableCredentials
								// match KEY=VALUE assignments anchored at a LINE START,
								// which a NUL-separated blob has none of past the first
								// entry.
								if f.LeakedContent != "" {
									o.log(scanID, "lfirce: "+p.host+": chaining into secretscan -- checking /proc/self/environ for reusable secrets")
									checkSecrets(strings.ReplaceAll(f.LeakedContent, "\x00", "\n"), f.URL, "lfirce:proc-self-environ", f.RawRequest, assetIDPtr)
								}
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "lfirce", completedChecks)
						}

						if o.runCheck(scanID, p.host, pageURL, "ssrf-family", completedChecks) {
							forms := htmlform.Parse(body)
							// XXE doesn't need a query string or a form to test
							// -- it POSTs a real XML body directly to pageURL
							// regardless, since many real APIs accept XML as an
							// alternate format even with no visible sign of it
							// on the page itself (see xxe's own package doc
							// comment).
							ssrfTestsDone++
							for _, f := range xxe.Test(ctx, formClient, pageURL, oobConfirmer, func(msg string) {
								o.log(scanID, "xxe: "+p.host+": "+msg)
							}) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "xxe", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}

							if strings.Contains(pageURL, "?") || len(forms) > 0 {
								// ssrf.TestReferer tests the Referer header only --
								// it doesn't take a specific form's fields, so it
								// runs once per page regardless of how many forms
								// it has (looping it per form below would just
								// re-run the identical page-level probe N times).
								for _, f := range ssrf.TestReferer(ctx, formClient, pageURL, oobConfirmer, func(msg string) {
									o.log(scanID, "ssrf: "+p.host+": "+msg)
								}) {
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "ssrf", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
								}
								for _, f := range openredirect.Test(ctx, formClient, pageURL, func(msg string) {
									o.log(scanID, "openredirect: "+p.host+": "+msg)
								}) {
									source := "openredirect"
									if strings.Contains(f.Title, "CRLF") {
										source = "openredirect:crlf"
									}
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, source, f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
								}
								// openredirect.TestForm covers the SAME redirect/CRLF
								// surface delivered through a form's own field
								// (e.g. a post-login "returnUrl" hidden field) rather
								// than pageURL's query string -- found live
								// (2026-09-28): this package had no form-field path
								// at all. Looped per form, same reasoning as the
								// ssrf/cmdinjection/log4shell loop just below.
								for _, form := range forms {
									if ctx.Err() != nil {
										break
									}
									for _, f := range openredirect.TestForm(ctx, formClient, pageURL, form, func(msg string) {
										o.log(scanID, "openredirect: "+p.host+": "+msg)
									}) {
										source := "openredirect"
										if strings.Contains(f.Title, "CRLF") {
											source = "openredirect:crlf"
										}
										o.persistFindingWithRequest(ctx, scanID, assetIDPtr, source, f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
									}
								}

								// ssrf.Test/cmdinjection.Test/log4shell.TestParams
								// each take ONE *htmlform.Form and test both the
								// page's query-string params AND that form's own
								// fields in a single call -- this used to always
								// pass forms[0], so a page with more than one
								// distinct form (e.g. a login form AND a separate
								// newsletter-signup form, the real case that
								// surfaced this) silently never had any form past
								// the first one tested. Every form on the page now
								// gets its own turn, same as storedxss's own
								// per-form loop above already does; a query-string-
								// only page (no forms at all) still gets exactly
								// one pass, with formArg=nil, same as before. The
								// query-string part of pageURL is retested once per
								// form as a result (it doesn't vary by form), a
								// small redundancy accepted in exchange for never
								// silently skipping a real form's fields again.
								formArgs := []*htmlform.Form{nil}
								if len(forms) > 0 {
									formArgs = make([]*htmlform.Form, len(forms))
									for i := range forms {
										formArgs[i] = &forms[i]
									}
								}
								for _, formArg := range formArgs {
									for _, f := range ssrf.Test(ctx, formClient, pageURL, formArg, oobConfirmer, func(msg string) {
										o.log(scanID, "ssrf: "+p.host+": "+msg)
									}) {
										o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "ssrf", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
										// Exploit chain: a confirmed AWS/GCP/Azure metadata
										// leak that went one step further and fetched a
										// live credential/token for the instance's own
										// cloud identity (see ssrf/metadata.go's own doc
										// comment) -- run that JSON through the exact same
										// secretscan/correlate pipeline every other leaked-
										// secret source in this scan already does, which
										// independently confirms it against that provider's
										// own identity API (AWS STS, Google tokeninfo, Azure
										// Resource Manager) and upgrades this into a proven
										// "grants real cloud access" finding.
										if f.LeakedContent != "" {
											o.log(scanID, "ssrf: "+p.host+": chaining into secretscan -- checking the leaked cloud credential/token for live access")
											checkSecrets(f.LeakedContent, f.URL, "ssrf:cloud-metadata-credential", f.RawRequest, assetIDPtr)
										}
									}
									// onFinding persists each confirmed injection the INSTANT
									// it's found, rather than waiting for cmdinjection.Test's
									// own return value (which only comes back once EVERY
									// candidate parameter/field name has finished its own full
									// battery) -- see Test's own doc comment for the live
									// incident (a confirmed finding invisible for minutes,
									// hidden behind several more guessed field names each
									// taking real per-attempt network delay to exhaust) this
									// fixes.
									cmdinjection.Test(ctx, formClient, pageURL, formArg, oobConfirmer, func(msg string) {
										o.log(scanID, "cmdinjection: "+p.host+": "+msg)
									}, func(f cmdinjection.Finding) {
										o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "cmdinjection", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
									})
									// lfirce's own page-level Test call above only ever
									// covers pageURL's query string -- a document/
									// template-selector field submitted purely via THIS
									// form (never appearing in any URL's own query
									// string) needs its own pass, same "existing +
									// guessed" strategy, mirroring cmdinjection/ssrf's
									// own per-form loop right here.
									if formArg != nil {
										for _, f := range lfirce.TestForm(ctx, formClient, pageURL, *formArg, matcher.Scope().EnableAggressiveExploit, func(msg string) {
											o.log(scanID, "lfirce: "+p.host+": "+msg)
										}) {
											o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "lfirce", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
											if f.LeakedContent != "" {
												o.log(scanID, "lfirce: "+p.host+": chaining into secretscan -- checking /proc/self/environ for reusable secrets")
												checkSecrets(strings.ReplaceAll(f.LeakedContent, "\x00", "\n"), f.URL, "lfirce:proc-self-environ", f.RawRequest, assetIDPtr)
											}
										}
									}
									for _, f := range log4shell.TestParams(ctx, pageURL, formArg, oobConfirmer, log4shellAgg, func(msg string) {
										o.log(scanID, "log4shell: "+p.host+": "+msg)
									}) {
										o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "log4shell", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
									}
									// Email/SMTP header injection (CWE-93) -- see
									// emailinject's own package doc comment. Needs a
									// real <form> (never the nil/page-level pass):
									// candidate selection and field substitution both
									// operate on its real Inputs.
									if formArg != nil {
										if f := emailinject.Test(ctx, formClient, pageURL, *formArg, oobConfirmer, func(msg string) {
											o.log(scanID, "emailinject: "+p.host+": "+msg)
										}); f != nil {
											o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "emailinject", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
										}
									}
								}
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "ssrf-family", completedChecks)
						}

						if strings.Contains(pageURL, "?") && o.runCheck(scanID, p.host, pageURL, "nextjsog", completedChecks) {
							nextjsogTestsDone++
							for _, f := range nextjsog.Test(ctx, formClient, pageURL, func(msg string) {
								o.log(scanID, "nextjsog: "+p.host+": "+msg)
							}) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "nextjsog", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "nextjsog", completedChecks)
						}

						// pagesroutercachepoison: CVE-2026-94543
						// (Next.js Pages Router cross-route cache
						// poisoning -- the sibling advisory to
						// nextcachepoison's own CVE-2026-94484, but
						// covering ordinary nested dynamic routes
						// instead of a root-level catch-all; see that
						// package's own doc comment for why both are
						// needed). No tech-fingerprint gate here, same
						// as nextjsog/rscdos above -- the check itself
						// only proceeds at all once it has extracted a
						// real __NEXT_DATA__.buildId from this exact
						// page, which a non-Pages-Router (or non-
						// Next.js) page can never produce, and only
						// ever reports a finding after the identical
						// twice-reproduced, differentially-controlled
						// persisted-500 proof nextcachepoison already
						// validated.
						if o.runCheck(scanID, p.host, pageURL, "pagesroutercachepoison", completedChecks) {
							// The aggressive cross-route substitution sweep is a
							// per-HOST probe (it collides route pairs), so only run
							// it once per host -- on the host's first page -- rather
							// than re-sweeping for every page. The default per-page
							// persisted-poison probe still runs on every page.
							aggrSub := matcher.Scope().EnableAggressiveExploit && len(pages) > 0 && pageURL == pages[0]
							for _, f := range pagesroutercachepoison.Check(ctx, pageURL, aggrSub, pages, func(msg string) {
								o.log(scanID, "pagesroutercachepoison: "+p.host+": "+msg)
							}) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "pagesroutercachepoison", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "pagesroutercachepoison", completedChecks)
						}

						if o.runCheck(scanID, p.host, pageURL, "log4shell-headers", completedChecks) {
							log4shellHeaderTestsDone++
							for _, f := range log4shell.TestHeaders(ctx, pageURL, oobConfirmer, log4shellAgg, func(msg string) {
								o.log(scanID, "log4shell: "+p.host+": "+msg)
							}) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "log4shell", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "log4shell-headers", completedChecks)
						}

						if o.runCheck(scanID, p.host, pageURL, "rscdos", completedChecks) {
							for _, f := range rscdos.TestURL(ctx, pageURL, http.MethodPost, func(msg string) {
								o.log(scanID, "rscdos: "+p.host+": "+msg)
							}) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "rscdos", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "rscdos", completedChecks)
						}

						// BOLA/IDOR via single-account ID enumeration -- unlike
						// bolacheck.TestCrossAccess above (which needs 2+
						// BOLACredential roles explicitly configured for this
						// host, something most scans never set up, meaning
						// BOLA/IDOR testing otherwise never runs at all), this
						// needs only the SAME single authenticated session
						// every other check on this page already uses. See
						// bolacheck.TestSingleAccountIDEnumeration's own doc
						// comment for why its confirmation (a DIFFERENT real
						// foreign email address appearing once the id changes)
						// is safe with just one account.
						if cred, hasCred := authScope.CredentialFor(p.host); hasCred && o.runCheck(scanID, p.host, pageURL, "bolacheck-single-account", completedChecks) {
							findings := bolacheck.TestSingleAccountIDEnumeration(ctx, formClient, cred.Username, []string{pageURL}, func(msg string) {
								o.log(scanID, "bolacheck: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "bolacheck", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "bolacheck-single-account", completedChecks)
						}

						// Shared by blindsqli's own second-order retry (a form
						// whose submission stores a value used in a SQL query on
						// a DIFFERENT page -- see blindsqli.testSecondOrderField's
						// own doc comment) and storedxss's identically-purposed
						// "submit here, check everywhere else" pattern right
						// below -- computed once, not duplicated per check.
						otherPages := make([]string, 0, len(pages))
						for _, other := range pages {
							if other != pageURL {
								otherPages = append(otherPages, other)
							}
						}

						// nextmetaimage (CVE-2026-94485, Next.js metadata
						// image dynamicParams bypass). Now wired in: its
						// confirmation is provably zero-false-positive (it
						// reports only after proving a per-parameter-rendered
						// image, a genuinely 404 excluded slug, AND that
						// slug's image route STILL serving unique content --
						// see the package doc comment), so running it on a
						// non-vulnerable build (incl. the Next.js 15.5.x it
						// never reproduced against) simply finds nothing and
						// costs only a few requests, while a vulnerable
						// >=16.x target is now actually covered. Needs the
						// per-page sibling set (otherPages, computed just
						// above) to find a second page sharing the same route
						// template, so it lives here rather than in the
						// per-host Next.js block. No tech gate: the
						// differential proof is the FP guard, exactly like
						// nextjsog above.
						if o.runCheck(scanID, p.host, pageURL, "nextmetaimage", completedChecks) {
							for _, f := range nextmetaimage.Test(ctx, formClient, pageURL, otherPages, func(msg string) {
								o.log(scanID, "nextmetaimage: "+p.host+": "+msg)
							}) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "nextmetaimage", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "nextmetaimage", completedChecks)
						}

						if shouldTestBlindSQLi(pageURL, body) && o.runCheck(scanID, p.host, pageURL, "blindsqli", completedChecks) {
							blindSQLiTestsDone++
							findings := blindsqli.Test(ctx, formClient, pageURL, body, otherPages, authScope.EnableBlindSQLiExtractionTest, func(msg string) {
								o.log(scanID, "blindsqli: "+p.host+": "+msg)
							})
							if len(findings) > 0 {
								cred, _ := authScope.CredentialFor(p.host)
								baseURL := p.res.Scheme + "://" + hostAuthority(p.host)
								for _, f := range findings {
									id := o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "blindsqli", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
									triggerAutoSqlmap(id, f, baseURL, cred)
								}
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "blindsqli", completedChecks)
						}

						// Out-of-band SQL injection: the fully-blind case the
						// always-on error/boolean/time techniques above cannot
						// reach (no visible result, no measurable delay). Only
						// runs when an OOB provider is configured (Burp
						// Collaborator or a delegated native domain) -- the DB's
						// real outbound callback is the sole, false-positive-proof
						// arbiter. Same precondition and read-only risk class as
						// blindsqli.Test.
						if oobConfirmer != nil && shouldTestBlindSQLi(pageURL, body) && o.runCheck(scanID, p.host, pageURL, "oobsqli", completedChecks) {
							for _, f := range blindsqli.TestOOB(ctx, formClient, pageURL, body, oobConfirmer, func(msg string) {
								o.log(scanID, "oobsqli: "+p.host+": "+msg)
							}) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "blindsqli", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "oobsqli", completedChecks)
						}

						// MongoDB $where (NoSQL) injection via a plain query
						// parameter or form field -- nosqli's own bracket-
						// notation technique (TestLoginBypass/TestAPIEndpoint,
						// below) only reaches a loosely-typed body PARSER;
						// this closes the separate, documented gap for a
						// backend that concatenates the VALUE itself into a
						// $where JS expression -- see nosqli/wherejs.go's own
						// doc comment. Reuses shouldTestBlindSQLi's identical
						// "does this page have a fuzzable query param/form at
						// all" precondition -- same detection-only, read-only
						// risk category as blindsqli.Test just above, no
						// separate opt-in.
						if shouldTestBlindSQLi(pageURL, body) && o.runCheck(scanID, p.host, pageURL, "nosqli-wherejs", completedChecks) {
							nosqliWhereJSTestsDone++
							findings := nosqli.TestWhereInjection(ctx, formClient, pageURL, body, authScope.EnableBlindSQLiExtractionTest, func(msg string) {
								o.log(scanID, "nosqli: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "nosqli", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "nosqli-wherejs", completedChecks)
						}

						// LDAP search-filter injection via a query parameter or
						// form text/search field. PortSwigger has no lab for this
						// class; detection is a gated boolean oracle (matched
						// TRUE/FALSE filter pair + an LDAP-escaped neutral control
						// that must collapse the differential + a determinism
						// round) -- false-positive-proof by design, same read-only
						// risk class as blindsqli/nosqli above, no separate opt-in.
						if shouldTestBlindSQLi(pageURL, body) && o.runCheck(scanID, p.host, pageURL, "ldapinjection", completedChecks) {
							findings := ldapinjection.Test(ctx, formClient, pageURL, body, func(msg string) {
								o.log(scanID, "ldapinjection: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "ldapinjection", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "ldapinjection", completedChecks)
						}

						// XPath (XQuery predicate) injection -- same shared gated
						// boolean oracle as LDAP (reflection-strip + TRUE/FALSE
						// split + quote-removed neutral control + determinism),
						// same read-only risk class, no separate opt-in. No
						// PortSwigger lab exists for this class.
						if shouldTestBlindSQLi(pageURL, body) && o.runCheck(scanID, p.host, pageURL, "xpathinjection", completedChecks) {
							findings := xpathinjection.Test(ctx, formClient, pageURL, body, func(msg string) {
								o.log(scanID, "xpathinjection: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "xpathinjection", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "xpathinjection", completedChecks)
						}

						addExtraTargets(formQueryURLs(pageURL, body)...)

						// CSV / spreadsheet formula injection: a query parameter
						// or form field reflected un-neutralised into a CSV/
						// spreadsheet export response. FP-safe by design -- needs
						// a real spreadsheet Content-Type AND the formula trigger
						// still intact (see csvinjection's own doc comment). Not
						// gated on a scope flag -- read-only, same risk class as
						// the always-on blindsqli/nosqli checks above.
						if o.runCheck(scanID, p.host, pageURL, "csvinjection", completedChecks) {
							csvLog := func(msg string) { o.log(scanID, "csvinjection: "+p.host+": "+msg) }
							for _, f := range csvinjection.TestURL(ctx, formClient, pageURL, csvLog) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "csvinjection", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
							for _, form := range htmlform.Parse(body) {
								for _, f := range csvinjection.TestForm(ctx, formClient, pageURL, form, csvLog) {
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "csvinjection", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
								}
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "csvinjection", completedChecks)
						}

						// Client-side prototype pollution: does the page's own JS
						// merge a crafted URL query/fragment into Object.prototype?
						// Confirmed in a real headless browser (see clientproto),
						// so it only runs when the verifier launched. Read-only.
						if xssVerify != nil && o.runCheck(scanID, p.host, pageURL, "clientproto", completedChecks) {
							for _, f := range clientproto.Test(ctx, xssVerify, pageURL, func(msg string) { o.log(scanID, "clientproto: "+p.host+": "+msg) }) {
								o.persistFindingWithScreenshot(ctx, scanID, assetIDPtr, "clientproto", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, "", f.Screenshot)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "clientproto", completedChecks)
						}

						if authScope.EnableStoredXSSTest && o.runCheck(scanID, p.host, pageURL, "storedxss", completedChecks) {
							for _, form := range htmlform.Parse(body) {
								if len(form.Inputs) == 0 {
									continue
								}
								storedXSSTestsDone++
								findings := storedxss.Test(ctx, formClient, pageURL, form, otherPages, xssVerify, func(msg string) {
									o.log(scanID, "storedxss: "+p.host+": "+msg)
								})
								for _, f := range findings {
									o.persistFindingWithScreenshot(ctx, scanID, assetIDPtr, "storedxss", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest, f.Screenshot)
								}
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "storedxss", completedChecks)
						}

						// Stored XSS via an arbitrary/custom HTTP request
						// header value -- same "submit here, check
						// everywhere else" shape as storedxss just above
						// (reuses the identical otherPages/xssVerify), but
						// the injection point is a HEADER, not a form
						// field, so it gets its own package. Gated behind
						// the same EnableStoredXSSTest opt-in as storedxss
						// -- attaching a header that gets stored server-
						// side is the same "real, possibly-permanent
						// change on the target" risk category. Found live
						// (2026-10-14, OWASP Juice Shop): a custom
						// True-Client-IP header value gets stored
						// unsanitized and later rendered via Angular's
						// bypassSecurityTrustHtml on an entirely
						// DIFFERENT page (/last-login-ip, decoded from the
						// user's own JWT) -- a real-world, generic bug
						// shape (any app logging/trusting a spoofable
						// "client IP" header), not Juice-Shop-specific.
						if authScope.EnableStoredXSSTest && o.runCheck(scanID, p.host, pageURL, "headerxss", completedChecks) {
							findings := headerxss.TestHeaderValue(ctx, formClient, pageURL, otherPages, xssVerify, func(msg string) {
								o.log(scanID, "headerxss: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithScreenshot(ctx, scanID, assetIDPtr, "headerxss", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest, f.Screenshot)
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "headerxss", completedChecks)
						}

						// CSP (Content-Security-Policy) header injection via
						// a form field -- same "submit here, check
						// everywhere else" shape as storedxss/headerxss just
						// above, but the proof is an ADDITIONAL directive
						// surviving in a LATER response's own security
						// header, not a marker in the page body (so no
						// xssVerify/headless-browser step is needed -- the
						// vulnerability IS the literal header text a plain
						// HTTP client already sees). Gated behind the same
						// EnableStoredXSSTest opt-in -- same "real, possibly-
						// permanent change on the target" risk category.
						// Found live (2026-10-22, OWASP Juice Shop): its own
						// per-user CSP header (routes/userProfile.ts) is
						// built by splicing the user's own profileImage
						// field directly into the header string with zero
						// validation -- a real, generic bug shape (any app
						// building a CSP from unvalidated user input), not
						// Juice-Shop-specific.
						if authScope.EnableStoredXSSTest && o.runCheck(scanID, p.host, pageURL, "cspinject", completedChecks) {
							for _, form := range htmlform.Parse(body) {
								if len(form.Inputs) == 0 {
									continue
								}
								findings := cspinject.Test(ctx, formClient, pageURL, form, otherPages, func(msg string) {
									o.log(scanID, "cspinject: "+p.host+": "+msg)
								})
								for _, f := range findings {
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "cspinject", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
								}
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "cspinject", completedChecks)
						}

						if authScope.EnableBusinessLogicTest && !bizLogicTested && !o.isPageSkipped(scanID, p.host, pageURL) {
							for _, form := range htmlform.Parse(body) {
								if len(bizlogic.FindNumericFields(form)) == 0 {
									continue
								}
								bizLogicTested = true
								if err := o.st.MarkPageProgress(ctx, scanID, PhaseVuln, p.host, bizLogicOncePerHostSentinel); err != nil {
									log.Printf("scan %s: persisting bizlogic once-per-host progress for %s: %v", scanID, p.host, err)
								}
								o.log(scanID, "bizlogic: "+p.host+": found a numeric field on "+pageURL+", testing tampering")
								findings := bizlogic.TestNumericTampering(ctx, pageURL, form, authScope.EnableAggressiveExploit, func(msg string) {
									o.log(scanID, "bizlogic: "+p.host+": "+msg)
								})
								for _, f := range findings {
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "bizlogic", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
								}
								break
							}
						}

						if authScope.EnableRaceConditionTest && !raceTested && !o.isPageSkipped(scanID, p.host, pageURL) {
							for _, form := range htmlform.Parse(body) {
								buttonText := ""
								for _, in := range form.InputsOfType("submit") {
									buttonText = in.Value
									break
								}
								if !racecheck.IsCandidateForm(form, buttonText) {
									continue
								}
								raceTested = true
								if err := o.st.MarkPageProgress(ctx, scanID, PhaseVuln, p.host, raceCheckOncePerHostSentinel); err != nil {
									log.Printf("scan %s: persisting racecheck once-per-host progress for %s: %v", scanID, p.host, err)
								}
								o.log(scanID, "racecheck: "+p.host+": found a candidate form on "+pageURL+", testing for a race condition")
								findings := racecheck.TestConcurrentDuplicate(ctx, pageURL, form, 10, func(msg string) {
									o.log(scanID, "racecheck: "+p.host+": "+msg)
								})
								for _, f := range findings {
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "racecheck", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
								}
								break
							}
						}

						if o.runCheck(scanID, p.host, pageURL, "nosqli", completedChecks) {
							if form, found := nosqli.DetectLoginForm(pageURL, body); found {
								o.log(scanID, "nosqli: "+p.host+": found a login form at "+pageURL+", testing operator-injection bypass")
								findings := nosqli.TestLoginBypass(ctx, form, func(msg string) {
									o.log(scanID, "nosqli: "+p.host+": "+msg)
								})
								for _, f := range findings {
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "nosqli", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
								}

								// Same detected form, the classic SQL-injection
								// auth-bypass payload family instead of NoSQL
								// bracket-notation operators -- see
								// sqliauthbypass's own doc comment for why this
								// is a separate package (different injection
								// point: a field's VALUE, not its NAME) sharing
								// the exact same login-form-disappeared oracle.
								sqliForm := sqliauthbypass.LoginForm{
									PageURL: form.PageURL, ActionURL: form.ActionURL, Method: form.Method,
									UsernameField: form.UsernameField, PasswordField: form.PasswordField, Hidden: form.Hidden,
								}
								o.log(scanID, "sqliauthbypass: "+p.host+": testing classic SQL injection login bypass at "+pageURL)
								sqliFindings := sqliauthbypass.TestLoginBypass(ctx, sqliForm, func(msg string) {
									o.log(scanID, "sqliauthbypass: "+p.host+": "+msg)
								})
								for _, f := range sqliFindings {
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "sqliauthbypass", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
								}
							}
							o.markCheckDone(ctx, scanID, p.host, pageURL, "nosqli", completedChecks)
						}

						// Persisted only now, after every check this loop
						// iteration runs against pageURL has actually
						// finished -- see page_progress's own migration
						// comment for why "done" has to mean "every check
						// ran", not merely "we started looking at this page".
						// Guarded on the live skip flag: a page skipped
						// mid-battery stopped running checks partway
						// through (every runCheck call above starts
						// returning false the instant isPageSkipped flips
						// true) -- marking page_progress done anyway would
						// misreport a page that was actually never fully
						// tested as fully covered. check_progress alone
						// (already persisted per check above) stays an
						// honest record of exactly which checks did run
						// before the skip took effect.
						if !o.isPageSkipped(scanID, p.host, pageURL) {
							if err := o.st.MarkPageProgress(ctx, scanID, PhaseVuln, p.host, pageURL); err != nil {
								log.Printf("scan %s: persisting formchecks page progress for %s: %v", scanID, p.host, err)
							}
						} else {
							o.log(scanID, fmt.Sprintf("formchecks: %s: %s skipped mid-battery by user -- partial progress saved, not marked fully complete", p.host, pageURL))
						}
					}

					o.log(scanID, fmt.Sprintf("formchecks: %s: coverage this pass -- hostheader=%d cachedeception=%d smuggling=%d ssti=%d reflectedxss=%d hpp=%d lfirce=%d ssrf/xxe/cmdinjection/log4shell=%d log4shell-headers=%d blindsqli=%d nosqli-wherejs=%d storedxss=%d nextjsog=%d (of %d discovered page(s))",
						p.host, hostHeaderTestsDone, cacheDeceptionTestsDone, smugglingTestsDone, sstiTestsDone, reflectedXSSTestsDone, hppTestsDone, lfirceTestsDone, ssrfTestsDone, log4shellHeaderTestsDone, blindSQLiTestsDone, nosqliWhereJSTestsDone, storedXSSTestsDone, nextjsogTestsDone, len(pages)))

					if authScope.EnableBusinessLogicTest {
						for _, stepURL := range bizlogic.DetectWorkflowSteps(pages) {
							if ctx.Err() != nil {
								return
							}
							o.log(scanID, "bizlogic: "+p.host+": found a multi-step workflow, testing step-skip at "+stepURL)
							for _, f := range bizlogic.TestStepSkip(ctx, stepURL) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "bizlogic:stepskip", f.Title, f.Severity, f.Description, f.Evidence, f.URL, false, f.RawRequest)
							}
						}
					}

					apiEndpoints.mu.Lock()
					eps := apischema.DedupeEndpoints(apiEndpoints.items)
					apiEndpoints.mu.Unlock()
					eps = inScopeEndpoints(matcher, apiBaseURL, eps) // never test a third-party/out-of-scope endpoint

					if authScope.EnableMassAssignmentTest {
						if len(eps) > 0 {
							o.log(scanID, fmt.Sprintf("massassign: %s: testing %d documented endpoint(s) for undocumented privilege-shaped fields", p.host, len(eps)))
							findings := massassign.Test(ctx, formClient, apiBaseURL, eps, func(msg string) {
								o.log(scanID, "massassign: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "massassign", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
					}

					// Coupon/promo/voucher-code reuse (same business-logic
					// shape as bizlogic/racecheck's own coupon-aware checks,
					// just reaching a JSON API endpoint neither of those
					// HTML-<form>-only packages can see -- see couponabuse's
					// own doc comment). Gated behind EnableBusinessLogicTest
					// like every other check in this package that actually
					// submits a real, potentially state-changing request.
					if authScope.EnableBusinessLogicTest && len(eps) > 0 {
						harvestedCodes.mu.Lock()
						knownCodes := make([]string, 0, len(harvestedCodes.codes))
						for c := range harvestedCodes.codes {
							knownCodes = append(knownCodes, c)
						}
						harvestedCodes.mu.Unlock()
						o.log(scanID, fmt.Sprintf("couponabuse: %s: testing %d documented endpoint(s) for coupon/promo/voucher code reuse (%d known code(s) so far)", p.host, len(eps), len(knownCodes)))
						findings := couponabuse.Test(ctx, formClient, apiBaseURL, eps, pages, knownCodes, func(msg string) {
							o.log(scanID, "couponabuse: "+p.host+": "+msg)
						})
						for _, f := range findings {
							o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "couponabuse", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
						}
					}

					// SQLi/XSS on a documented API endpoint's own PUT/PATCH/
					// JSON-POST body fields -- the same always-on default
					// blindsqli.Test/reflectedxss.Test already apply to every
					// crawled page's query params/HTML form fields, just
					// reaching a request shape neither can ever see: a native
					// HTML <form> element has no markup for "submit this as
					// PUT" or "submit this as a raw JSON body" at all. Found
					// live (2026-09-25, dssectrainer.24livehost.com's own
					// author): asked point-blank whether bbtool tests PUT/
					// PATCH bodies for SQLi/XSS at all -- it didn't. Not
					// gated behind EnableMassAssignmentTest (a different,
					// opt-out-only-implicitly check) since neither blindsqli
					// nor reflectedxss's own per-page checks are gated
					// behind a scope flag either.
					if len(eps) > 0 {
						// xxe.Test already POSTs a raw XML body directly to
						// whatever URL it's given, regardless of that
						// endpoint's own declared method/params -- found live
						// (2026-09-28): it was only ever pointed at crawled
						// page URLs, never at a documented API endpoint's own
						// resolved URL, even though the package's own doc
						// comment explicitly names "a documented REST/
						// GraphQL API" as a target scenario ("many real APIs
						// accept XML as an alternate format"). No new
						// per-field logic is needed here (unlike blindsqli/
						// reflectedxss/ssrf/ssti below) -- just pointing the
						// EXISTING, already-generic check at one more real
						// URL per endpoint.
						o.log(scanID, fmt.Sprintf("xxe: %s: testing %d documented endpoint(s) directly", p.host, len(eps)))
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							epURL, err := apischema.ResolveURL(apiBaseURL, ep)
							if err != nil {
								continue
							}
							for _, f := range xxe.Test(ctx, formClient, epURL, oobConfirmer, func(msg string) {
								o.log(scanID, "xxe: "+p.host+": "+msg)
							}) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "xxe", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}

						o.log(scanID, fmt.Sprintf("blindsqli: %s: testing %d documented endpoint(s)' PUT/PATCH/JSON-body parameters for SQL injection", p.host, len(eps)))
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							findings := blindsqli.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, authScope.EnableBlindSQLiExtractionTest, func(msg string) {
								o.log(scanID, "blindsqli: "+p.host+": "+msg)
							})
							if len(findings) > 0 {
								cred, _ := authScope.CredentialFor(p.host)
								baseURL := p.res.Scheme + "://" + hostAuthority(p.host)
								for _, f := range findings {
									id := o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "blindsqli", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
									triggerAutoSqlmap(id, f, baseURL, cred)
								}
							}
						}
						o.log(scanID, fmt.Sprintf("reflectedxss: %s: testing %d documented endpoint(s)' PUT/PATCH/JSON-body parameters for reflected XSS", p.host, len(eps)))
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							findings := reflectedxss.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, func(msg string) {
								o.log(scanID, "reflectedxss: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithScreenshot(ctx, scanID, assetIDPtr, "reflectedxss", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest, f.Screenshot)
							}
						}
						// SSRF on the same documented endpoints' PUT/PATCH/
						// JSON-POST body fields -- found live (2026-09-28):
						// this exact "native <form> can't submit JSON"
						// coverage gap that blindsqli/reflectedxss already
						// closed above was never closed for ssrf, arguably
						// the single most common real-world JSON-body
						// vulnerability class (a "webhookUrl"/"avatarUrl"/
						// "callbackUrl" field).
						o.log(scanID, fmt.Sprintf("ssrf: %s: testing %d documented endpoint(s)' PUT/PATCH/JSON-body parameters for SSRF", p.host, len(eps)))
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							findings := ssrf.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, oobConfirmer, func(msg string) {
								o.log(scanID, "ssrf: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "ssrf", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
						// SSTI on the same documented endpoints' JSON body
						// fields -- same 2026-09-28 gap as ssrf above (a
						// templated "reportName"/"subject" JSON field has no
						// <form> equivalent at all).
						o.log(scanID, fmt.Sprintf("ssti: %s: testing %d documented endpoint(s)' PUT/PATCH/JSON-body parameters for SSTI", p.host, len(eps)))
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							findings := ssti.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, matcher.Scope().EnableAggressiveExploit, func(msg string) {
								o.log(scanID, "ssti: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "ssti", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
						// NoSQL-operator-injection on the same documented
						// endpoints' JSON body fields -- nosqli.TestLoginBypass
						// only ever reaches a <form> with a password input, so a
						// "find by email"/"admin search" JSON endpoint with no
						// login form at all (the single most common real-world
						// NoSQL-injectable shape outside of login itself) was
						// never tested; see nosqli.TestAPIEndpoint's own doc
						// comment for the narrower, status-code-based
						// confirmation this uses instead of the login form's
						// "form disappeared" signal.
						o.log(scanID, fmt.Sprintf("nosqli: %s: testing %d documented endpoint(s)' PUT/PATCH/JSON-body parameters for NoSQL injection", p.host, len(eps)))
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							findings := nosqli.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, func(msg string) {
								o.log(scanID, "nosqli: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "nosqli", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
						// MongoDB $where (NoSQL) injection on the same
						// documented endpoints' JSON body fields -- the
						// identical plain-HTTP gap closed for a query
						// parameter/form field above, reached here for a
						// direct PUT/PATCH/POST JSON API body field instead.
						o.log(scanID, fmt.Sprintf("nosqli: %s: testing %d documented endpoint(s)' JSON body fields for MongoDB $where injection", p.host, len(eps)))
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							findings := nosqli.TestWhereInjectionAPIEndpoint(ctx, formClient, apiBaseURL, ep, authScope.EnableBlindSQLiExtractionTest, func(msg string) {
								o.log(scanID, "nosqli: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "nosqli", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
						// LDAP injection on the same documented endpoints'
						// JSON body fields and query parameters -- a real
						// LDAP directory is almost always queried from a
						// JSON login/search API, not an HTML form, so
						// without this the module missed its single most
						// common injection point. Same shared gated boolean
						// oracle (internal/boolinject) as the page path.
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							for _, f := range ldapinjection.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, func(msg string) {
								o.log(scanID, "ldapinjection: "+p.host+": "+msg)
							}) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "ldapinjection", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
						// XPath injection on the same documented endpoints'
						// JSON body fields and query parameters (an XML user
						// store fronted by a login/search API).
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							for _, f := range xpathinjection.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, func(msg string) {
								o.log(scanID, "xpathinjection: "+p.host+": "+msg)
							}) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "xpathinjection", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
						// Out-of-band SQL injection on the same documented
						// endpoints' JSON body fields -- a fully-blind API
						// (a POST returning only 200/204, no result or
						// error) is the exact case OOB is for. Only when an
						// OOB provider is configured.
						if oobConfirmer != nil {
							for _, ep := range eps {
								if ctx.Err() != nil {
									break
								}
								for _, f := range blindsqli.TestOOBAPIEndpoint(ctx, formClient, apiBaseURL, ep, oobConfirmer, func(msg string) {
									o.log(scanID, "oobsqli: "+p.host+": "+msg)
								}) {
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "blindsqli", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
								}
							}
						}
						// Server-side prototype pollution on the same
						// documented endpoints' JSON body fields -- deep
						// research (PortSwigger/Gareth Heyes' published
						// black-box methodology) confirmed before shipping,
						// see protopollution's own package doc comment.
						// Independent of the specific library/CVE this
						// request was for: a confirmed finding here
						// correlates with any cvematch finding describing
						// a prototype-pollution-reading gadget (axios's
						// CVE-2026-44495 is one instance, not the only one)
						// via attackchain's "protopollution-gadget-chain"
						// rule.
						o.log(scanID, fmt.Sprintf("protopollution: %s: testing %d documented endpoint(s)' JSON-body parameters for server-side prototype pollution", p.host, len(eps)))
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							findings := protopollution.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, func(msg string) {
								o.log(scanID, "protopollution: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "protopollution", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
						// Open redirect / CRLF injection on the same documented
						// endpoints' JSON body fields -- same 2026-10 gap as
						// nosqli above (an OAuth/SSO callback-completion
						// endpoint's "redirectUrl" JSON field has no <form>
						// equivalent at all). Same source-string split
						// ("openredirect" vs "openredirect:crlf") as the
						// query-string/form-field call sites above.
						o.log(scanID, fmt.Sprintf("openredirect: %s: testing %d documented endpoint(s)' PUT/PATCH/JSON-body parameters for open redirect/CRLF injection", p.host, len(eps)))
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							findings := openredirect.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, func(msg string) {
								o.log(scanID, "openredirect: "+p.host+": "+msg)
							})
							for _, f := range findings {
								source := "openredirect"
								if strings.Contains(f.Title, "CRLF") {
									source = "openredirect:crlf"
								}
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, source, f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
						// Excessive data exposure on the same documented
						// endpoints' JSON responses -- see dataexposure's own
						// package doc comment (CWE-213-style: a response
						// handing back a password hash/salt/secret, or a
						// DIFFERENT user's token sitting in a list response).
						o.log(scanID, fmt.Sprintf("dataexposure: %s: testing %d documented endpoint(s)' JSON responses for excessive data exposure", p.host, len(eps)))
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							findings := dataexposure.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, func(msg string) {
								o.log(scanID, "dataexposure: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "dataexposure", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
						// Verbose error/stack-trace disclosure on the same
						// documented endpoints -- see errordisclosure's own
						// package doc comment. Malformed-input probes only,
						// confirmed via a structurally specific stack-trace
						// shape, never a bare keyword match.
						o.log(scanID, fmt.Sprintf("errordisclosure: %s: testing %d documented endpoint(s) for verbose error/stack-trace disclosure", p.host, len(eps)))
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							findings := errordisclosure.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, func(msg string) {
								o.log(scanID, "errordisclosure: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "errordisclosure", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
						// Generic rate-limit/anti-automation absence on
						// sensitive state-changing endpoints (review/
						// feedback/coupon/order/contact-shaped, never login
						// itself -- that's the dedicated brute-force
						// module's job) -- see ratelimitcheck's own package
						// doc comment. Bounded, polite burst only.
						// Two documented endpoints that differ ONLY in their
						// declared param set resolve to the same method+URL, and
						// ratelimitcheck sends a fixed burst to that URL (it never
						// varies the request by param) -- so without deduping on
						// the resolved request here, each param-variant yields a
						// byte-identical "no rate limiting" finding AND its own
						// 10-request burst. Found live (edutech.zone, 2026-11-04):
						// 8 param-variants of one POST endpoint produced 8
						// identical findings and 80 requests instead of 10.
						// DedupeEndpoints deliberately keeps param-variants
						// distinct (the param-fuzzing checks above genuinely need
						// them), so this method+URL dedup is local to this check.
						rlSeen := map[string]bool{}
						o.log(scanID, fmt.Sprintf("ratelimitcheck: %s: testing %d documented endpoint(s) for rate-limit/anti-automation absence", p.host, len(eps)))
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							if rlURL, rerr := apischema.ResolveURL(apiBaseURL, ep); rerr == nil {
								rlKey := strings.ToUpper(strings.TrimSpace(ep.Method)) + " " + rlURL
								if rlSeen[rlKey] {
									continue
								}
								rlSeen[rlKey] = true
							}
							findings := ratelimitcheck.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, func(msg string) {
								o.log(scanID, "ratelimitcheck: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "ratelimitcheck", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
						// racecheck's own htmlform.Form-based entry point
						// above (EnableRaceConditionTest) never reaches a
						// "redeem coupon"/"claim"/"vote" action fired purely
						// via fetch()/XHR on a modern SPA, with no <form>
						// element behind it at all -- racecheck.TestAPIEndpoint
						// closes that gap the same way dataexposure/
						// errordisclosure/ratelimitcheck above were generalized
						// to the documented-endpoint list. Same once-per-host
						// (not once-per-endpoint) discipline as the form path,
						// for the identical reason (real side effects, stop at
						// the first candidate).
						if authScope.EnableRaceConditionTest && !raceAPITested {
							for _, ep := range eps {
								if ctx.Err() != nil {
									break
								}
								if !racecheck.IsCandidateEndpoint(ep.Path, ep.BodyFields) {
									continue
								}
								// Full gate, mirroring IsCandidateForm's own
								// combined keyword+credential check exactly
								// (see racecheck.HasCredentialShapedBodyField's
								// own doc comment for why this can't just be
								// folded into IsCandidateEndpoint above) --
								// keep looking rather than marking this host
								// "attempted" against an endpoint that will
								// never actually be fired.
								_, _, _, baselineBody := apischema.BaselineParams(ep)
								if racecheck.HasCredentialShapedBodyField(baselineBody) {
									continue
								}
								// Mark tested the instant a genuine candidate is
								// found and attempted -- regardless of whether
								// TestAPIEndpoint goes on to confirm a race --
								// the same "attempted, not found" vs. "never a
								// candidate at all" distinction the htmlform.Form
								// path above draws between IsCandidateForm and
								// TestConcurrentDuplicate's own result.
								raceAPITested = true
								if err := o.st.MarkPageProgress(ctx, scanID, PhaseVuln, p.host, raceCheckAPIOncePerHostSentinel); err != nil {
									log.Printf("scan %s: persisting racecheck-api once-per-host progress for %s: %v", scanID, p.host, err)
								}
								findings := racecheck.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, 10, func(msg string) {
									o.log(scanID, "racecheck: "+p.host+": "+msg)
								})
								for _, f := range findings {
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "racecheck", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
								}
								break
							}
						}
						// Email/SMTP header injection (CWE-93) on the same
						// documented endpoints -- see emailinject's own
						// package doc comment. Only ever fires when a real
						// OOB confirmer is configured (no Burp Collaborator
						// running is the common case and means zero behavior
						// change), and only against a contact/feedback/
						// notify-shaped candidate endpoint.
						o.log(scanID, fmt.Sprintf("emailinject: %s: testing %d documented endpoint(s) for email/SMTP header injection", p.host, len(eps)))
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							if f := emailinject.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, oobConfirmer, func(msg string) {
								o.log(scanID, "emailinject: "+p.host+": "+msg)
							}); f != nil {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "emailinject", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
						// LLM/chatbot prompt injection on the same documented
						// endpoints -- see promptinjection's own package doc
						// comment. Only proceeds past a conversational-shape
						// gate; only a literal echoed canary grades
						// Confirmed, every fuzzier signal stays Info-only.
						o.log(scanID, fmt.Sprintf("promptinjection: %s: testing %d documented endpoint(s) for LLM/chatbot prompt injection", p.host, len(eps)))
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							findings := promptinjection.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, func(msg string) {
								o.log(scanID, "promptinjection: "+p.host+": "+msg)
							})
							for _, f := range findings {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "promptinjection", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
						// Node.js "Node2Shell" (CVE-2026-111497) attack-surface
						// check on the same documented endpoints -- see
						// node2shell's own package doc comment. Only ever
						// confirms the endpoint decodes Brotli request bodies
						// (the reachable precondition), never attempts the
						// real memory-corruption exploit itself.
						o.log(scanID, fmt.Sprintf("node2shell: %s: testing %d documented endpoint(s) for Brotli request-body decoding (CVE-2026-111497 attack surface)", p.host, len(eps)))
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							if f := node2shell.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, func(msg string) {
								o.log(scanID, "node2shell: "+p.host+": "+msg)
							}); f != nil {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "node2shell", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
						// Stored XSS via a JSON API body field -- storedxss's
						// own TestAPIEndpoint (its "submit here, check
						// everywhere else" philosophy reused on a direct
						// PUT/PATCH/POST, not just an HTML <form>
						// submission). Gated behind EnableStoredXSSTest, same
						// risk category as storedxss.Test/headerxss above.
						// Found live (2026-10-14, OWASP Juice Shop): a
						// product's `description` field reached via
						// `PUT /api/Products/:id` (whose own authorization
						// check is literally commented out in its own
						// server.ts, reachable by any authenticated user, not
						// just admin) gets stored unsanitized and rendered
						// via Angular's bypassSecurityTrustHtml on the
						// search-results page -- "API-only" because the raw
						// API accepts what the UI's own product-edit form
						// (admin-only, client-validated) would never submit.
						if authScope.EnableStoredXSSTest {
							o.log(scanID, fmt.Sprintf("storedxss: %s: testing %d documented endpoint(s)' JSON body fields for stored XSS rendered elsewhere", p.host, len(eps)))
							for _, ep := range eps {
								if ctx.Err() != nil {
									break
								}
								findings := storedxss.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, pages, xssVerify, func(msg string) {
									o.log(scanID, "storedxss: "+p.host+": "+msg)
								})
								for _, f := range findings {
									o.persistFindingWithScreenshot(ctx, scanID, assetIDPtr, "storedxss", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest, f.Screenshot)
								}
							}
						}

						// Same documented endpoints, cspinject's own CSP-
						// header-injection engine instead of storedxss's
						// body-marker one -- see cspinject's own package doc
						// comment. Gated behind the same EnableStoredXSSTest
						// opt-in, same risk category.
						if authScope.EnableStoredXSSTest {
							o.log(scanID, fmt.Sprintf("cspinject: %s: testing %d documented endpoint(s)' JSON body fields for CSP header injection", p.host, len(eps)))
							for _, ep := range eps {
								if ctx.Err() != nil {
									break
								}
								findings := cspinject.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, pages, func(msg string) {
									o.log(scanID, "cspinject: "+p.host+": "+msg)
								})
								for _, f := range findings {
									o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "cspinject", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
								}
							}
						}

						// Same "submit here, check everywhere else" stored-
						// XSS engine, GraphQL's own surface instead of a
						// documented REST endpoint: a mutation argument
						// discovered via introspection gets a marker
						// payload, then every already-crawled page is
						// checked for it rendered unescaped -- see
						// graphqlscan.TestMutationStoredXSS's own doc
						// comment for exactly why this (not reflectedxss'
						// own fetcher) is the right engine for a GraphQL
						// argument: the real exploit shape there is almost
						// always a persisted mutation argument rendered
						// elsewhere, not the mutation's own JSON response.
						// Gated behind the same EnableStoredXSSTest opt-in,
						// same risk category.
						if authScope.EnableStoredXSSTest {
							graphqlEndpoints.mu.Lock()
							gqlURLsForStoredXSS := append([]string(nil), graphqlEndpoints.m[p.host]...)
							graphqlEndpoints.mu.Unlock()
							if len(gqlURLsForStoredXSS) > 0 {
								graphqlSchemas.mu.Lock()
								gqlSchemaForStoredXSS := graphqlSchemas.m[p.host]
								graphqlSchemas.mu.Unlock()
								o.log(scanID, "graphqlscan: "+p.host+": testing mutation arguments for stored XSS rendered elsewhere")
								findings := graphqlscan.TestMutationStoredXSS(ctx, formClient, gqlURLsForStoredXSS[0], gqlSchemaForStoredXSS, pages, xssVerify, func(msg string) {
									o.log(scanID, "graphqlscan: "+p.host+": "+msg)
								})
								for _, f := range findings {
									o.persistFindingWithScreenshot(ctx, scanID, assetIDPtr, "graphqlscan:mutation-stored-xss", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest, f.Screenshot)
								}
							}
						}
						// Token/coupon/reset-code predictability (CWE-330) --
						// see tokenpredict's own package doc comment. Only
						// candidate paths (reset/verify/invite/coupon-shaped)
						// are probed, resending the endpoint's own
						// synthesized baseline body 3x to collect same-
						// account samples (the duplicate-across-accounts
						// signal needs 2+ DISTINCT accounts, which a single-
						// credential scan doesn't have -- the sequential/
						// timestamp/entropy signals still work on repeated
						// same-account samples).
						o.log(scanID, fmt.Sprintf("tokenpredict: %s: testing %d documented endpoint(s) for token/code predictability", p.host, len(eps)))
						for _, ep := range eps {
							if ctx.Err() != nil {
								break
							}
							if ep.Method == "" || strings.EqualFold(ep.Method, http.MethodGet) || !tokenpredict.CandidatePath(ep.Path) {
								continue
							}
							kind := tokenpredict.KindForPath(ep.Path)
							fieldRe := tokenpredict.SecurityTokenFieldNameRe
							if kind == tokenpredict.KindPromoCode {
								fieldRe = tokenpredict.PromoCodeFieldNameRe
							}
							_, _, _, baseline := apischema.BaselineParams(ep)
							samples, rawReqs := tokenpredict.CollectSamples(ctx, formClient, apiBaseURL, ep, fieldRe, 3, func(i int) (map[string]string, string) {
								return baseline, p.host
							}, func(msg string) {
								o.log(scanID, "tokenpredict: "+p.host+": "+msg)
							})
							if f, ok := tokenpredict.AnalyzeTokenPredictability(samples, kind, kind.Label(), apiBaseURL+ep.Path); ok {
								if len(rawReqs) > 0 {
									f.RawRequest = rawReqs[0]
								}
								tokenpredict.PredictAndValidate(ctx, formClient, f, samples, kind, apiBaseURL, eps, authScope.EnableAggressiveExploit, func(msg string) {
									o.log(scanID, "tokenpredict: "+p.host+": "+msg)
								})
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "tokenpredict", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}

						// Forgot-password/security-question recovery flow --
						// account enumeration via differential response, and
						// (if a question's own answer field is found)
						// security-answer brute force. See secquestion's own
						// package doc comment for the generic, path/field-
						// shape-based detection this gates on rather than any
						// one app's specific route. Needs a REAL, already-
						// confirmed account to compare against (the same
						// credential the authenticated crawl itself logged in
						// with) -- without one, there's no known-good baseline
						// to diff a fake email's response against at all, so
						// this is skipped entirely for a host with no
						// configured credential, the same way BOLA/mass-
						// assignment checks already skip without one.
						if secQCred, ok := authScope.CredentialFor(p.host); ok && secQCred.Username != "" {
							for _, ep := range eps {
								if ctx.Err() != nil {
									break
								}
								if !secquestion.RecoveryPath(ep.Path) {
									continue
								}
								if (ep.Method == "" || strings.EqualFold(ep.Method, http.MethodGet)) && secquestion.HasEmailParam(ep) {
									for _, f := range secquestion.TestAPIEndpoint(ctx, formClient, apiBaseURL, ep, secQCred.Username, func(msg string) {
										o.log(scanID, "secquestion: "+p.host+": "+msg)
									}) {
										o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "secquestion", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
									}
								}
								if (strings.EqualFold(ep.Method, http.MethodPost) || strings.EqualFold(ep.Method, http.MethodPut)) && secquestion.HasAnswerField(ep) {
									for _, f := range secquestion.SubmitAnswer(ctx, formClient, apiBaseURL, ep, secQCred.Username, secQCred.Password, func(msg string) {
										o.log(scanID, "secquestion: "+p.host+": "+msg)
									}) {
										o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "secquestion", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
									}
								}
							}

							// Second-factor (2FA/OTP) verification --
							// CWE-307 missing rate-limiting, or an actual
							// bypass with a common/predictable code. Needs
							// the scan's own already-confirmed credential
							// (the same requirement as secquestion above) to
							// perform a REAL login and see whether a second
							// factor is even requested at all -- skipped
							// entirely otherwise, same as every other
							// credentialed-only check.
							var loginEp, verifyEp apischema.Endpoint
							var haveLoginEp, haveVerifyEp bool
							for _, ep := range eps {
								if !haveLoginEp && otpbrute.HasLoginShape(ep) {
									loginEp, haveLoginEp = ep, true
								}
								if !haveVerifyEp && otpbrute.HasVerifyShape(ep) {
									verifyEp, haveVerifyEp = ep, true
								}
							}
							if haveLoginEp && haveVerifyEp {
								otpClient := otpbrute.NewClient(ctx)
								tokenField, tokenValue, confirmed, rawReq := otpbrute.DetectPendingChallenge(ctx, otpClient, apiBaseURL, loginEp, secQCred.Username, secQCred.Password, func(msg string) {
									o.log(scanID, "otpbrute: "+p.host+": "+msg)
								})
								if confirmed {
									_ = rawReq
									o.log(scanID, fmt.Sprintf("otpbrute: %s: a second-factor step is required after login -- testing %s for rate-limiting/bypass", p.host, verifyEp.Path))
									for _, f := range otpbrute.BruteForceVerify(ctx, otpClient, apiBaseURL, verifyEp, tokenField, tokenValue, func(msg string) {
										o.log(scanID, "otpbrute: "+p.host+": "+msg)
									}) {
										o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "otpbrute", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
									}
								}
							}
						}
					}

					// A captured real file-upload submission (see
					// multipartUploadEndpoints' own doc comment) -- the
					// counterpart to xxe.Test above, but delivering the
					// SAME payload catalog as the uploaded FILE's
					// content, with every other real field from the
					// original submission resubmitted unchanged
					// (otherwise a required field -- a complaint's
					// "message", say -- gets the whole submission
					// rejected before ever reaching whatever parses the
					// file). Deliberately NOT nested inside "if len(eps)
					// > 0" above -- a captured multipart upload is a
					// completely separate accumulator from the JSON-body
					// apiEndpoints eps reads from, populated even on a
					// host with zero JSON endpoints at all. Gated behind
					// EnableStoredXSSTest -- there's no captured upload
					// to test at all without authcrawl's own
					// FillAndSubmitForms (gated the same way) having
					// actually performed the submission that produced
					// it.
					multipartUploadEndpoints.mu.Lock()
					uploads := append([]capturedMultipartUpload(nil), multipartUploadEndpoints.items...)
					multipartUploadEndpoints.mu.Unlock()
					if authScope.EnableStoredXSSTest && len(uploads) > 0 {
						o.log(scanID, fmt.Sprintf("xxe: %s: testing %d captured file-upload endpoint(s) with a malicious file in place of the original", p.host, len(uploads)))
						for _, mu := range uploads {
							if ctx.Err() != nil {
								break
							}
							for _, f := range xxe.TestMultipartUpload(ctx, formClient, mu.URL, mu.Method, mu.Upload, oobConfirmer, func(msg string) {
								o.log(scanID, "xxe: "+p.host+": "+msg)
							}) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "xxe", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
					}

					// GraphQL checks that only mean something with a real
					// session in hand (CSRF impact, operation-chaining past
					// auth logic, an authenticated WS handshake) -- run once
					// per host now that formClient/hasAuth exist, against
					// whatever endpoint(s) the webenum phase already confirmed.
					graphqlEndpoints.mu.Lock()
					gqlURLs := append([]string(nil), graphqlEndpoints.m[p.host]...)
					graphqlEndpoints.mu.Unlock()
					if len(gqlURLs) > 0 {
						graphqlSchemas.mu.Lock()
						schema := graphqlSchemas.m[p.host]
						graphqlSchemas.mu.Unlock()
						gqlURL := gqlURLs[0]
						o.log(scanID, "graphqlscan: "+p.host+": running authenticated-session checks (CSRF, operation chaining) at "+gqlURL)
						if hasAuth {
							// TestCSRF's own doc comment: "a CSRF finding
							// against a fully anonymous, unauthenticated
							// endpoint has no real impact" -- gated the same
							// way TestWebSocketCSWSH already is below, so a
							// host with no real login found never gets a
							// "CSRF-exploitable against an authenticated user"
							// finding it can't actually back up.
							for _, f := range graphqlscan.TestCSRF(ctx, formClient, gqlURL) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "graphqlscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
						if f := graphqlscan.TestOperationChaining(ctx, gqlURL, schema); f.Title != "" {
							o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "graphqlscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
						}
						// Read-only (no mutation, no state change): a generic
						// Relay-style node(id:) lookup disclosing a field that
						// should require authorization -- see HackerOne #978143
						// (HackerOne's own GraphQL API). Runs unauthenticated,
						// like TestIntrospection/TestBatching above, not gated
						// behind hasAuth.
						if f := graphqlscan.TestNodeQueryFieldDisclosure(ctx, gqlURL, schema); f.Title != "" {
							o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "graphqlscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
						}
						// Excessive data exposure through the schema's own
						// ordinary, zero-argument queries -- see
						// dataexposure's package doc comment for the
						// classification rule, reused here unchanged (see
						// graphqlscan/dataexposure.go's own doc comment).
						// Read-only like TestNodeQueryFieldDisclosure above,
						// not gated behind hasAuth.
						for _, f := range graphqlscan.TestDataExposure(ctx, gqlURL, schema, func(msg string) {
							o.log(scanID, "dataexposure: "+p.host+": "+msg)
						}) {
							o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "dataexposure", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
						}
						if hasAuth {
							cookieHeader := cookieHeaderForWS(formClient, gqlURL)
							for _, f := range graphqlscan.TestWebSocketCSWSH(ctx, gqlURL, "https://"+hostAuthority(p.host), cookieHeader, matcher.Scope().EnableAggressiveExploit) {
								o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "graphqlscan", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
							}
						}
					}

					// Recorded only now, at the true end of this host's work
					// (every check above has run) -- see PhaseWPScan/PhaseAuthCrawl's
					// own identical MarkHostPhaseDone calls for why the
					// ctx.Err() guard matters: a host cut off because the
					// whole scan was cancelled mid-way through its own
					// battery did NOT finish and must be redone on the next
					// resume, but one that finished this closure normally
					// (ctx not yet cancelled) genuinely did.
					if ctx.Err() == nil {
						if err := o.st.MarkHostPhaseDone(ctx, scanID, PhaseVuln, p.host); err != nil {
							log.Printf("scan %s: marking %s done for formchecks: %v", scanID, p.host, err)
						}
						// The page-level page_progress detail no longer
						// serves any purpose once the host is marked fully
						// done above -- scan_host_progress's own coarser
						// tracking skips this host wholesale on any future
						// resume, never re-running formchecks against it at
						// all.
						if err := o.st.ClearPageProgress(ctx, scanID, PhaseVuln, p.host); err != nil {
							log.Printf("scan %s: clearing formchecks page progress for %s: %v", scanID, p.host, err)
						}
					}
				})
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		// ---- File-upload exploitation testing (optional, opt-in) ----
		// Still under the authcrawl phase (no separate setPhase call): it's
		// a continuation of "did anything interesting turn up while we had
		// sessions/pages in hand", not a distinct step in the phase track.
		if !matcher.Scope().EnableFileUploadTest {
			o.log(scanID, "uploadtest: not enabled for this scan, skipping")
		} else if len(liveHosts.items) == 0 {
			o.log(scanID, "uploadtest: no live hosts to check, skipping")
		} else {
			completedUploadHosts, utErr := o.st.CompletedHostsForPhase(ctx, scanID, uploadTestTrackingPhase)
			if utErr != nil {
				log.Printf("scan %s: reading uploadtest host progress: %v", scanID, utErr)
				completedUploadHosts = nil
			}
			var uploadTargets []probeResult
			for _, p := range liveHosts.items {
				if completedUploadHosts[p.host] {
					continue
				}
				uploadTargets = append(uploadTargets, p)
			}
			if skipped := len(liveHosts.items) - len(uploadTargets); skipped > 0 {
				o.log(scanID, fmt.Sprintf("uploadtest: %d host(s) already fully checked in an earlier attempt of this scan, skipping them", skipped))
			}
			if len(uploadTargets) > maxUploadTestHosts {
				o.systemFinding(scanID, "File-upload test host list truncated",
					fmt.Sprintf("%d live host(s), which exceeds the file-upload-test cap of %d; only the first %d were "+
						"checked. This is a safety limit -- each attempt writes a real file to the target.",
						len(uploadTargets), maxUploadTestHosts, maxUploadTestHosts))
				uploadTargets = uploadTargets[:maxUploadTestHosts]
			}
			o.log(scanID, fmt.Sprintf("uploadtest: looking for upload forms on %d host(s)", len(uploadTargets)))

			o.forEachProbed(ctx, uploadTargets, authCrawlConcurrency, func(p probeResult) {
				assetIDs.mu.Lock()
				id, ok := assetIDs.m[p.host]
				assetIDs.mu.Unlock()
				var assetIDPtr *int64
				if ok {
					assetIDPtr = &id
				}
				// Marks this host done on EVERY exit path (no form found,
				// form found and tested, zip slip tested) via defer, not
				// just the happy path -- see uploadTestTrackingPhase's own
				// doc comment. Skipped if the scan itself was cancelled
				// mid-host (ctx.Err() != nil): that host's single lightweight
				// pass did NOT genuinely finish, so a resume must retry it,
				// same ctx.Err() guard every other MarkHostPhaseDone call
				// in this file already uses.
				defer func() {
					if ctx.Err() == nil {
						if err := o.st.MarkHostPhaseDone(context.Background(), scanID, uploadTestTrackingPhase, p.host); err != nil {
							log.Printf("scan %s: persisting uploadtest completion for %s: %v", scanID, p.host, err)
						}
					}
				}()

				hostAuthClient.mu.Lock()
				uploadClient, hasAuth := hostAuthClient.m[p.host]
				hostAuthClient.mu.Unlock()
				if !hasAuth {
					uploadClient = authcrawl.HTTPClient(ctx, nil, "", "")
				}

				hostPages.mu.Lock()
				pages := append([]string(nil), hostPages.m[p.host]...)
				hostPages.mu.Unlock()
				if len(pages) > maxUploadTestPagesPerHost {
					pages = pages[:maxUploadTestPagesPerHost]
				}

				hostTech.mu.Lock()
				tech := hostTech.m[p.host]
				hostTech.mu.Unlock()

				hostLoginURL.mu.Lock()
				loginURL := hostLoginURL.m[p.host]
				hostLoginURL.mu.Unlock()

				var forms []uploadtest.UploadForm
				for _, pageURL := range pages {
					if ctx.Err() != nil {
						return
					}
					if !inScopeURL(matcher, pageURL) {
						continue // never fetch/test an out-of-scope URL (e.g. a third-party OAuth host filed under an in-scope host) -- same scope backstop as the vuln loop
					}
					// See clientForPage's own doc comment for why.
					uploadClient := clientForPage(ctx, uploadClient, loginURL, pageURL)
					respBody, _, fetchErr := fetchPageBody(ctx, uploadClient, pageURL)
					if fetchErr != nil {
						continue
					}
					forms = append(forms, uploadtest.FindUploadForms(pageURL, respBody)...)
					if len(forms) > 0 {
						break // one host, one form to test is enough for this lightweight pass
					}
				}
				if len(forms) == 0 {
					o.log(scanID, "uploadtest: "+p.host+": no upload form found")
					return
				}

				form := forms[0]
				o.log(scanID, fmt.Sprintf("uploadtest: %s: found an upload form at %s, testing", p.host, form.PageURL))
				demo.Show(ctx, form.PageURL, uploadClient)
				hostUploadDir.mu.Lock()
				knownDir := hostUploadDir.m[p.host]
				hostUploadDir.mu.Unlock()
				findings, learnedDir := uploadtest.Test(ctx, uploadClient, form, tech, knownDir, func(msg string) {
					o.log(scanID, "uploadtest: "+p.host+": "+msg)
				})
				if learnedDir != "" {
					hostUploadDir.mu.Lock()
					hostUploadDir.m[p.host] = learnedDir
					hostUploadDir.mu.Unlock()
				}
				for _, f := range findings {
					o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "uploadtest", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
				}
				o.log(scanID, fmt.Sprintf("uploadtest: %s: finished (%d finding(s))", p.host, len(findings)))

				// Zip Slip (arbitrary file write via path traversal in a
				// ZIP entry name) -- a separate check from the exec-payload
				// battery above, since it needs its own archive-upload/
				// two-tier confirmation. seedDir prefers whatever directory
				// Test just learned/confirmed for this same form over the
				// pre-existing knownDir, since it's the freshest signal.
				zipSeedDir := learnedDir
				if zipSeedDir == "" {
					zipSeedDir = knownDir
				}
				zipFindings := uploadtest.TestZipSlip(ctx, uploadClient, form, zipSeedDir, func(msg string) {
					o.log(scanID, "zipslip: "+p.host+": "+msg)
				})
				for _, f := range zipFindings {
					o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "zipslip", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
				}
			})
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		// ---- Auto-registration testing (optional, opt-in) ----
		// Still under the authcrawl phase, same "continuation of the pages/
		// sessions already in hand" reasoning as file-upload testing right
		// above -- a registration form is just another kind of form the
		// crawl already found pages for.
		if !matcher.Scope().EnableAutoRegisterTest {
			o.log(scanID, "autoregister: not enabled for this scan, skipping")
		} else if len(liveHosts.items) == 0 {
			o.log(scanID, "autoregister: no live hosts to check, skipping")
		} else {
			// See autoRegisterTrackingPhase's own doc comment: without
			// this, a host already fully checked (an account already
			// successfully created, OR confirmed no registration form
			// exists) got another real registration attempt on every
			// resume that re-entered this still-"authcrawl"-phase section.
			completedRegisterHosts, arErr := o.st.CompletedHostsForPhase(ctx, scanID, autoRegisterTrackingPhase)
			if arErr != nil {
				log.Printf("scan %s: reading autoregister host progress: %v", scanID, arErr)
				completedRegisterHosts = nil
			}
			var registerTargets []probeResult
			for _, p := range liveHosts.items {
				if completedRegisterHosts[p.host] {
					continue
				}
				registerTargets = append(registerTargets, p)
			}
			if skipped := len(liveHosts.items) - len(registerTargets); skipped > 0 {
				o.log(scanID, fmt.Sprintf("autoregister: %d host(s) already fully checked in an earlier attempt of this scan, skipping them", skipped))
			}
			if len(registerTargets) > maxAutoRegisterHosts {
				o.systemFinding(scanID, "Auto-registration test host list truncated",
					fmt.Sprintf("%d live host(s), which exceeds the auto-registration-test cap of %d; only the first %d were "+
						"checked. This is a safety limit -- each successful attempt creates a real account on the target.",
						len(registerTargets), maxAutoRegisterHosts, maxAutoRegisterHosts))
				registerTargets = registerTargets[:maxAutoRegisterHosts]
			}
			o.log(scanID, fmt.Sprintf("autoregister: looking for registration forms on %d host(s)", len(registerTargets)))

			o.forEachProbed(ctx, registerTargets, authCrawlConcurrency, func(p probeResult) {
				assetIDs.mu.Lock()
				id, ok := assetIDs.m[p.host]
				assetIDs.mu.Unlock()
				var assetIDPtr *int64
				if ok {
					assetIDPtr = &id
				}
				// See uploadTestTrackingPhase's defer comment just above --
				// identical reasoning, for autoRegisterTrackingPhase instead.
				defer func() {
					if ctx.Err() == nil {
						if err := o.st.MarkHostPhaseDone(context.Background(), scanID, autoRegisterTrackingPhase, p.host); err != nil {
							log.Printf("scan %s: persisting autoregister completion for %s: %v", scanID, p.host, err)
						}
					}
				}()

				hostAuthClient.mu.Lock()
				regClient, hasAuth := hostAuthClient.m[p.host]
				hostAuthClient.mu.Unlock()
				if !hasAuth {
					regClient = authcrawl.HTTPClient(ctx, nil, "", "")
				}

				hostPages.mu.Lock()
				pages := append([]string(nil), hostPages.m[p.host]...)
				hostPages.mu.Unlock()
				if len(pages) > maxAutoRegisterPagesPerHost {
					pages = pages[:maxAutoRegisterPagesPerHost]
				}

				hostLoginURL.mu.Lock()
				loginURL := hostLoginURL.m[p.host]
				hostLoginURL.mu.Unlock()

				var regForm *htmlform.Form
				var regPageURL string
				for _, pageURL := range pages {
					if ctx.Err() != nil {
						return
					}
					if !inScopeURL(matcher, pageURL) {
						continue // never fetch/test an out-of-scope URL (e.g. a third-party OAuth host filed under an in-scope host) -- same scope backstop as the vuln loop
					}
					// See clientForPage's own doc comment for why.
					pageClient := clientForPage(ctx, regClient, loginURL, pageURL)
					respBody, _, fetchErr := fetchPageBody(ctx, pageClient, pageURL)
					if fetchErr != nil {
						continue
					}
					for _, f := range htmlform.Parse(respBody) {
						if autoregister.IsRegistrationForm(f, pageURL) {
							formCopy := f
							regForm = &formCopy
							regPageURL = pageURL
							break
						}
					}
					if regForm != nil {
						break // one host, one registration to attempt is enough for this lightweight pass
					}
				}
				if regForm == nil {
					o.log(scanID, "autoregister: "+p.host+": no registration form found")
					return
				}

				o.log(scanID, fmt.Sprintf("autoregister: %s: found a registration form at %s, attempting to register", p.host, regPageURL))
				demo.Show(ctx, regPageURL, regClient)
				finding := autoregister.Attempt(ctx, regClient, *regForm, regPageURL, func(msg string) {
					o.log(scanID, "autoregister: "+p.host+": "+msg)
				})
				if finding == nil {
					o.log(scanID, "autoregister: "+p.host+": couldn't attempt registration (form action could not be resolved)")
					return
				}
				o.persistFindingWithRequest(ctx, scanID, assetIDPtr, "autoregister", finding.Title, finding.Severity, finding.Description, finding.Evidence, finding.URL, finding.Exploited, finding.RawRequest)
				o.log(scanID, "autoregister: "+p.host+": finished")
			})
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}

	// ---- Phase: nuclei vulnerability scan ----
	if resumeIdx > phaseIndex(PhaseVuln) {
		o.log(scanID, "vuln: already completed before this scan was interrupted, skipping")
	} else {
		o.setPhase(ctx, scanID, PhaseVuln)
		if len(liveHosts.items) == 0 {
			o.log(scanID, "vuln: no live hosts to scan, skipping")
		} else if !nuclei.Available() {
			o.systemFinding(scanID, "Vulnerability scan skipped", "nuclei is not installed; template-based vulnerability scanning was not performed.")
			o.log(scanID, "vuln: nuclei not installed, skipping")
		} else if o.nucleiAlreadyDone(ctx, scanID) {
			// Resume: nuclei finished in a prior attempt of this scan -- do
			// NOT re-run the whole two-pass scan over every target again (that
			// dominates a resume and makes it look like the scan restarted).
			// See nucleiTrackingPhase's doc comment. The per-page formchecks
			// battery above already resumed page-by-page.
			o.log(scanID, "vuln: nuclei already completed in an earlier attempt of this scan -- skipping its full re-run on resume")
		} else {
			targets := make([]string, 0, len(liveHosts.items))
			for _, p := range liveHosts.items {
				targets = append(targets, p.res.FinalURL)
			}
			if len(extraTargets.items) > 0 {
				targets = append(targets, extraTargets.items...)
				o.log(scanID, fmt.Sprintf("vuln: adding %d authenticated page(s) discovered by the crawl to the target list", len(extraTargets.items)))
			}
			// A page skipped mid-crawl can still have made it into
			// extraTargets before the Skip click landed (its JS-rendered
			// forms get query-string-synthesized here during authcrawl,
			// same as any other page -- see onPageLoaded's own skip gate
			// above for why that no longer happens for pages loaded AFTER
			// the skip, but one loaded before it already added its
			// derived URLs). nuclei's own DAST/fuzzing pass is real
			// vulnerability testing against those exact query-string
			// variants, so "no further vulnerability testing" has to
			// exclude them here too -- matched by stripping the query
			// string, since isPageSkipped's keys are the bare page URL
			// the crawl navigated to, not each of its synthesized
			// variants.
			filteredTargets := make([]string, 0, len(targets))
			var excludedSkipped int
			for _, t := range targets {
				u, err := url.Parse(t)
				if err != nil {
					filteredTargets = append(filteredTargets, t)
					continue
				}
				basePage := *u
				basePage.RawQuery = ""
				basePage.Fragment = ""
				if o.isPageSkipped(scanID, u.Host, basePage.String()) || o.isPageSkipped(scanID, u.Host, t) {
					excludedSkipped++
					continue
				}
				filteredTargets = append(filteredTargets, t)
			}
			if excludedSkipped > 0 {
				o.log(scanID, fmt.Sprintf("vuln: excluding %d target(s) from nuclei -- skipped by user during the crawl", excludedSkipped))
			}
			targets = filteredTargets
			o.log(scanID, fmt.Sprintf("vuln: starting nuclei against %d target(s) -- two passes, default signature/CVE templates then DAST/fuzzing templates (dos/intrusive/fuzz tags excluded from both)", len(targets)))

			start := time.Now()
			var matchCount int32
			nucleiDone := make(chan error, 1)
			nucleiCtx, nucleiCancel := context.WithTimeout(ctx, nucleiPhaseCircuitBreaker)
			defer nucleiCancel()

			go func() {
				nucleiDone <- nuclei.Scan(nucleiCtx, targets, func(f nuclei.Finding) {
					atomic.AddInt32(&matchCount, 1)
					var assetID *int64
					assetIDs.mu.Lock()
					id, ok := assetIDs.m[f.Host]
					assetIDs.mu.Unlock()
					if ok {
						assetID = &id
					}

					if !matcher.Allowed(f.Host) {
						o.log(scanID, "vuln: dropped out-of-scope nuclei match for "+f.Host)
						return
					}
					if isSuppressedNucleiTemplate(f.TemplateID) {
						o.log(scanID, "vuln: suppressing pure-fingerprint nuclei match ("+f.TemplateID+") at "+f.MatchedAt+
							" -- no vulnerability signal on its own, and bbtool's own dedicated check already reports it when actually vulnerable")
						return
					}

					// Same listing rule as webenum's curated-path/cert/fuzz
					// checks: a nuclei match that LOOKS like a blocked/
					// access-controlled (403/401) resource is not real
					// evidence of anything reachable on its own -- withhold
					// the raw nuclei finding for THAT specific match and try
					// the real bypass catalog instead; only the bypass-
					// confirmed result (or nothing at all) gets listed for
					// it, never a bare "found a 403" entry. A template that
					// ALSO happens to match the middleware-bypass shape
					// below still gets that independent re-verification
					// either way -- this only ever withholds the raw,
					// unconfirmed nuclei finding itself, never skips a
					// check.
					blockedShaped := isBlockedShapedNucleiMatch(f) && f.MatchedAt != ""
					// A nuclei match whose payload is a time-delay SQL
					// injection idiom (SLEEP()/pg_sleep()/BENCHMARK()/
					// WAITFOR DELAY) is withheld the same way a blocked-
					// shaped match is, and independently re-verified
					// below, rather than trusted on nuclei's own
					// single-shot timing measurement -- found live as a
					// real, systemic false-positive class (see
					// nuclei.VerifyTimingMatch's doc comment: a CRITICAL
					// "MapSVG Unauthenticated SQLi" match that turned out
					// to be volatile baseline latency on a target with no
					// WordPress/MapSVG install reachable at all).
					timeBasedShaped := nuclei.LooksTimeBased(f.MatchedAt) && f.MatchedAt != ""
					if !blockedShaped && !timeBasedShaped {
						o.persistFindingWithRequest(ctx, scanID, assetID, "nuclei:"+f.TemplateID, f.Name, f.Severity, f.Description, "", f.MatchedAt, f.Exploited, f.RawRequest)
					}

					if timeBasedShaped {
						o.log(scanID, "nuclei: "+f.TemplateID+" at "+f.MatchedAt+" looks time-delay-based -- independently re-verifying before trusting it")
						verifyCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
						confirmed, note := nuclei.VerifyTimingMatch(verifyCtx, client, f)
						cancel()
						if confirmed {
							desc := f.Description + " Independently re-verified by bbtool (not just nuclei's own single measurement): " + note
							o.persistFindingWithRequest(ctx, scanID, assetID, "nuclei:"+f.TemplateID, f.Name, f.Severity, desc, "", f.MatchedAt, true, f.RawRequest)
							o.log(scanID, "nuclei: "+f.TemplateID+" at "+f.MatchedAt+" -- CONFIRMED: "+note)
						} else {
							o.log(scanID, "nuclei: "+f.TemplateID+" at "+f.MatchedAt+" -- NOT confirmed ("+note+"), suppressing the raw unverified match")
						}
					}

					if blockedShaped {
						o.log(scanID, "forbiddenbypass: nuclei flagged a possible blocked/access-controlled resource at "+f.MatchedAt+", trying known 403/401 bypass techniques")
						confirmCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
						bf := forbiddenbypass.Confirm(confirmCtx, f.MatchedAt)
						cancel()
						if bf.Title != "" {
							o.persistFindingWithRequest(ctx, scanID, assetID, "forbiddenbypass", bf.Title, bf.Severity, bf.Description, bf.Evidence, bf.URL, bf.Exploited, bf.RawRequest)
							o.log(scanID, fmt.Sprintf("forbiddenbypass: %s (exploited=%v)", bf.Title, bf.Exploited))
						}
					}

					if isMiddlewareBypassMatch(f) && f.MatchedAt != "" {
						o.log(scanID, "middlewarebypass: nuclei flagged a possible Next.js middleware bypass at "+f.MatchedAt+", re-verifying with the known bypass headers (both that URL and the domain root)")
						// 60s: Confirm now tries both the reported URL and the
						// domain root, each under two baselines, against a much
						// larger candidate header-value catalog -- a thorough
						// "not reproduced" run legitimately takes longer than the
						// old single-URL/short-list version did.
						confirmCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
						mf := middlewarebypass.Confirm(confirmCtx, f.MatchedAt)
						cancel()
						if mf.Title != "" {
							o.persistFindingWithRequest(ctx, scanID, assetID, "middlewarebypass", mf.Title, mf.Severity, mf.Description, mf.Evidence, mf.URL, mf.Exploited, mf.RawRequest)
							o.log(scanID, fmt.Sprintf("middlewarebypass: %s (exploited=%v)", mf.Title, mf.Exploited))
						}
					}
				})
			}()

			ticker := time.NewTicker(nucleiHeartbeatInterval)
		heartbeat:
			for {
				select {
				case err := <-nucleiDone:
					ticker.Stop()
					elapsed := time.Since(start).Round(time.Second)
					if err != nil && ctx.Err() == nil {
						o.systemFinding(scanID, "Vulnerability scan reported an error", err.Error())
						o.log(scanID, fmt.Sprintf("vuln: nuclei exited with an error after %s: %v", elapsed, err))
					} else {
						o.log(scanID, fmt.Sprintf("vuln: nuclei finished in %s, %d finding(s)", elapsed, atomic.LoadInt32(&matchCount)))
						if ctx.Err() == nil {
							// nuclei genuinely completed (not cancelled mid-run)
							// -- record it so a later resume skips its full
							// re-run. See nucleiTrackingPhase's doc comment.
							if merr := o.st.MarkHostPhaseDone(ctx, scanID, nucleiTrackingPhase, nucleiDoneSentinel); merr != nil {
								log.Printf("scan %s: marking nuclei phase done: %v", scanID, merr)
							}
						}
					}
					break heartbeat
				case <-ticker.C:
					elapsed := time.Since(start).Round(time.Second)
					o.log(scanID, fmt.Sprintf("vuln: still running (%s elapsed, %d finding(s) so far)", elapsed, atomic.LoadInt32(&matchCount)))
				case <-nucleiCtx.Done():
					ticker.Stop()
					if ctx.Err() == nil {
						o.log(scanID, fmt.Sprintf("vuln: nuclei hit the phase hang-safety timeout (%s) with no result -- killed", nucleiPhaseCircuitBreaker))
					}
					break heartbeat
				}
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}

	// Both steps below are gated on the SAME PhaseVuln resume check the
	// nuclei block above uses: a scan resumed past PhaseVuln already ran
	// both once, and re-running attackchain against a finding set that
	// now includes its OWN first run's persisted "attackchain" findings
	// would re-detect and re-persist duplicate Critical chains on every
	// resume. See attackchain.DetectChains' own Source=="attackchain"
	// exclusion for the second half of this same bug (a chain finding
	// getting treated as a fresh, chainable vulnerability).
	if resumeIdx > phaseIndex(PhaseVuln) {
		o.log(scanID, "correlate/attackchain: already completed before this scan was interrupted, skipping")
	} else {
		// Drain any correlation reactions still in flight (a secret/JWT
		// secret found late in PhaseVuln, or an asset it's still being tried
		// against) so those results land in THIS scan's report instead of
		// trickling in as orphaned finding-update events after the scan
		// already shows "done" -- see correlate.Bus.Wait's own doc comment.
		if corrBus != nil {
			o.log(scanID, "correlate: waiting for in-flight credential-reuse/JWT-replay attempts to finish...")
			corrBus.Wait()
		}

		// attackchain runs last, over the scan's now-final finding set: it
		// only synthesizes a narrative across findings that are ALREADY
		// Exploited==true (never re-tests or reinterprets anything), so it
		// must see everything correlate.Bus may have just upgraded above.
		o.log(scanID, "attackchain: checking confirmed findings for combined, higher-impact attack paths")
		if allFindings, err := o.st.ListFindings(ctx, scanID, ""); err != nil {
			log.Printf("scan %s: attackchain: list findings: %v", scanID, err)
		} else {
			for _, c := range attackchain.DetectChains(allFindings) {
				o.log(scanID, "attackchain: "+c.Title)
				o.persistFindingWithRequest(ctx, scanID, nil, "attackchain", c.Title, c.Severity, c.Description, c.Evidence, c.URL, c.Exploited, "")
			}
		}
	}

	// ---- Phase: report ----
	o.setPhase(ctx, scanID, PhaseReport)
	o.log(scanID, "report: aggregating findings")
	return nil
}

// isBlockedEvidence reports whether evidence is one of this project's
// "HTTP <status> ..." evidence strings for a 403/401-blocked path
// (curated sensitive paths, certificate/key checks, tech-aware
// fuzzing -- anywhere a webenum-shaped finding's Evidence is built this
// way). A path that's actually blocked is NOT "exposed"/"present" in
// any meaningful sense -- callers use this to withhold a misleading
// finding (or its downstream enrichment) until a real bypass is
// independently confirmed instead.
func isBlockedEvidence(evidence string) bool {
	return strings.HasPrefix(evidence, "HTTP 403") || strings.HasPrefix(evidence, "HTTP 401")
}

// wpscanUnexploitableReason gives an honest, specific explanation for
// why a wpscan-matched CVE finding has no auto-exploit result and no
// public PoC reference -- read from the finding's own title text
// (wpscan's own vulnerability names consistently state the required
// privilege level, e.g. "Contributor+", or flag a CSRF-class bug) so
// this never has to guess. Requested directly by the user: every
// wpscan-matched vulnerability should either be exploited, or say
// plainly why it wasn't, rather than sitting silent.
func wpscanUnexploitableReason(title string) string {
	lower := strings.ToLower(title)
	// wpscan's own title text prefixes the "authenticated" word with
	// "un" for a large share of real findings (e.g. "Unauthenticated
	// Stored XSS via Comments" or "Unauthenticated Full Path
	// Disclosure") -- every strings.Contains(lower, "...authenticated"
	// or "...auth+") check below would otherwise false-match on the
	// "authenticated" SUBSTRING inside "unauthenticated" and claim the
	// exact opposite of what the title says (found live: a real
	// "Unauthenticated" WP-core finding was reported as "requires an
	// authenticated session"). Strip every such prefixed occurrence
	// first so the role/auth-requirement checks below only ever match
	// a genuine "(role)+"/"authenticated" phrase.
	authCheck := strings.ReplaceAll(lower, "unauthenticated", "")
	authCheck = strings.ReplaceAll(authCheck, "un-authenticated", "")
	switch {
	case strings.Contains(lower, "csrf") || strings.Contains(lower, "cross-site request forgery") || strings.Contains(lower, "cross site request forgery"):
		return "this is a CSRF-class bug -- it only fires when a logged-in victim (often an administrator) is tricked into visiting an attacker-controlled link/page while authenticated; there is no request bbtool can send directly to \"exploit\" it against an unattended target. Manual exploitation needs a real victim to click a crafted link while logged in."
	case strings.Contains(authCheck, "administrator+") || strings.Contains(authCheck, "admin+"):
		return "this requires an authenticated Administrator-level WordPress session on this exact site; bbtool has no such credentials for this target and will never attempt to guess/brute-force admin credentials. Add an Administrator session cookie for this host (per-host credential feature) to enable real testing."
	case strings.Contains(authCheck, "editor+"):
		return "this requires an authenticated Editor-level WordPress session on this exact site; bbtool has no such credentials for this target. Add an Editor-level session cookie for this host to enable real testing."
	case strings.Contains(authCheck, "author+"):
		return "this requires an authenticated Author-level WordPress session on this exact site; bbtool has no such credentials for this target. Add an Author-level session cookie for this host to enable real testing."
	case strings.Contains(authCheck, "contributor+"):
		return "this requires an authenticated Contributor-level WordPress session on this exact site; bbtool has no such credentials for this target. Add a Contributor-level session cookie for this host to enable real testing."
	case strings.Contains(authCheck, "subscriber+"):
		return "this requires an authenticated Subscriber-level WordPress session (the lowest WordPress role) on this exact site; bbtool has no such credentials for this target. Add a Subscriber-level session cookie for this host to enable real testing."
	case strings.Contains(authCheck, "authenticated"):
		return "this requires some authenticated WordPress session on this exact site; bbtool has no credentials for this target. Add a session cookie for this host to enable real testing."
	default:
		return "no independently-verifiable public proof-of-concept exists for this exact CVE (checked trickest/cve's curated GitHub PoC list and ExploitDB's own index, both empty for it) -- it may be a version-match with no published exploit code, a logic/disclosure bug with no standalone remote-exploit form, or already mitigated by another control on this site. The reference link already in this finding's evidence is the best manual-verification starting point."
	}
}

// tryForbiddenBypass actively re-checks a 403/401 found elsewhere in
// the scan (curated sensitive paths, certificate/key checks, tech-
// aware fuzzing -- anywhere webenum-shaped findings carry an
// "HTTP <status> ..." evidence string) against the known catalog of
// path/header/method bypass techniques, persisting a separate
// confirmed-or-not finding rather than leaving a bare 403 unexamined.
func (o *Orchestrator) tryForbiddenBypass(ctx context.Context, scanID string, assetID *int64, evidence, targetURL string) {
	if targetURL == "" || !isBlockedEvidence(evidence) {
		return
	}
	o.log(scanID, "forbiddenbypass: found a blocked path at "+targetURL+", trying known 403/401 bypass techniques")
	bf := forbiddenbypass.Confirm(ctx, targetURL)
	if bf.Title == "" {
		return
	}
	o.persistFindingWithRequest(ctx, scanID, assetID, "forbiddenbypass", bf.Title, bf.Severity, bf.Description, bf.Evidence, bf.URL, bf.Exploited, bf.RawRequest)
	o.log(scanID, fmt.Sprintf("forbiddenbypass: %s (exploited=%v)", bf.Title, bf.Exploited))
}

// suppressedNucleiTemplates are nuclei templates that are pure
// fingerprinting/recon with no vulnerability signal at all -- reporting
// them as a finding would just be noise duplicating a dedicated,
// better check bbtool already runs. js-libraries-detect specifically
// only detects which JS library/version is present (info severity, no
// CVE matching whatsoever, fires on every site using any of ~28 common
// libraries regardless of version); actual vulnerable-library detection
// is jslibs's job (Retire.js's own CVE database, only fires on a
// genuinely vulnerable version, reports the affected URL as evidence).
var suppressedNucleiTemplates = map[string]bool{
	"js-libraries-detect": true,
}

func isSuppressedNucleiTemplate(templateID string) bool {
	return suppressedNucleiTemplates[templateID]
}

// isMiddlewareBypassMatch reports whether a nuclei finding is the
// Next.js Middleware Bypass template (CVE-2025-29927). Matched on the
// CVE ID appearing in the template ID (however a given nuclei
// templates version names the file) as well as on the finding's own
// name, so a rename either upstream or of the template ID itself still
// triggers the active re-verification below.
func isMiddlewareBypassMatch(f nuclei.Finding) bool {
	id := strings.ToLower(f.TemplateID)
	name := strings.ToLower(f.Name)
	if strings.Contains(id, "29927") {
		return true
	}
	return strings.Contains(name, "middleware") && strings.Contains(name, "bypass")
}

// isBlockedShapedNucleiMatch reports whether a nuclei match looks like
// it concerns an access-control-blocked resource (a 401/403 reported by
// the template itself, or a name/description naming forbidden/
// unauthorized/access-denied) -- the only shape "bypass" has a generic,
// non-guessed meaning for. Nuclei's default-corpus pass covers ~10,000
// templates spanning wildly different vulnerability classes (exposed
// panels, CVE fingerprints, subdomain takeovers, misconfigs); there's no
// single further "exploit" step that generalizes across all of them
// without writing per-CVE payload logic duplicating nuclei's own
// templates. This one category -- something blocked -- does generalize,
// via the same catalog of path/header/method bypass techniques already
// used elsewhere in this scan (forbiddenbypass.Confirm), which itself
// only ever reports a bypass when independently re-confirmed against a
// soft-404 baseline, and honestly reports "attempted, not reproduced"
// otherwise -- never silent, never guessed.
func isBlockedShapedNucleiMatch(f nuclei.Finding) bool {
	text := strings.ToLower(f.Name + " " + f.Description)
	for _, kw := range []string{"403", "401", "forbidden", "unauthorized", "unauthenticated access", "access denied", "access control", "restricted"} {
		if strings.Contains(text, kw) {
			return true
		}
	}
	return false
}

type probeResult struct {
	host string
	res  probe.Result
}

// dedupeSameWordPressSite collapses hosts that all land on the exact
// same site once redirects are followed (e.g. viezu.com and
// www.viezu.com, or demo.viezu.com and www.demo.viezu.com, both
// converging on the same final URL) down to one representative host
// each -- wpscan's own per-host budget (maxWPScanHosts) and multi-
// minute runtime shouldn't be spent re-scanning the identical
// WordPress install under a second hostname just because both happen
// to individually pass the sameSite check in probe.go. Confirmed live
// against viezu.com: without this, both viezu.com/www.viezu.com and
// demo.viezu.com/www.demo.viezu.com would each get a full wpscan run,
// twice the time for the same two actual results.
//
// Grouped by the final URL's hostname (www-normalized) rather than
// the probed host itself, since that's what's actually being tested
// once wpscan follows the same redirect every one of these hosts
// already follows. Ties prefer the shorter hostname (the apex/bare
// form over a www. variant) purely for a predictable, readable choice
// -- either one would produce identical wpscan results.
func dedupeSameWordPressSite(items []probeResult) []probeResult {
	indexByFinalHost := map[string]int{}
	var out []probeResult
	for _, item := range items {
		key := normalizedFinalHost(item.res.FinalURL)
		if key == "" {
			out = append(out, item)
			continue
		}
		if idx, ok := indexByFinalHost[key]; ok {
			if len(item.host) < len(out[idx].host) {
				out[idx] = item
			}
			continue
		}
		indexByFinalHost[key] = len(out)
		out = append(out, item)
	}
	return out
}

func normalizedFinalHost(finalURL string) string {
	u, err := url.Parse(finalURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
}

// maxJSLibAffectedPagesListed bounds how many referencing pages a
// jslibs finding's description spells out by name -- a shared site-
// wide script (a common header/layout include, an analytics bundle)
// can legitimately be referenced by hundreds of crawled pages, and
// listing all of them would make the finding unreadable; the total
// count is always stated regardless, so nothing is silently hidden.
const maxJSLibAffectedPagesListed = 15

// describeScriptAffectedPages renders the "where across the site is
// this actually loaded" sentence appended to a jslibs finding's
// Description -- requested directly by the user: knowing a vulnerable
// library was detected via ONE script URL doesn't say which of the
// site's pages actually load it, and a shared script (a site-wide
// header/layout include, a vendor/analytics bundle) is often loaded
// on many. Returns "" (no sentence at all) when pages is empty --
// e.g. the script was found some way other than this project's own
// crawl (a CDN reference discovered by a different mechanism), where
// there's honestly nothing to report here.
func describeScriptAffectedPages(pages []string) string {
	if len(pages) == 0 {
		return ""
	}
	sorted := append([]string(nil), pages...)
	sort.Strings(sorted)
	listed := sorted
	more := 0
	if len(listed) > maxJSLibAffectedPagesListed {
		more = len(listed) - maxJSLibAffectedPagesListed
		listed = listed[:maxJSLibAffectedPagesListed]
	}
	suffix := ""
	if more > 0 {
		suffix = fmt.Sprintf(" (+%d more)", more)
	}
	return fmt.Sprintf(" This script was seen loaded on %d page(s) across this site during the crawl: %s%s.",
		len(pages), strings.Join(listed, ", "), suffix)
}

// assetIndex is a concurrency-safe host -> asset ID lookup, shared across
// the probe, port-scan, and vuln-scan phases (all populated/consulted
// from concurrent workers).
type assetIndex struct {
	mu sync.Mutex
	m  map[string]int64
}

type ipGroup struct {
	ip    string
	hosts []string
}

type wwwSkip struct {
	www  string
	apex string
	// keptWWW: the apex was the one dropped (it has no DNS address
	// while www does) -- only ever set by dedupeWWWApex.
	keptWWW bool
}

// dedupeWWWForPortScan drops "www.X" from the port-scan host set when
// "X" (its apex domain) is also present in the scan, so a full -p- nmap
// scan -- already the most expensive phase -- doesn't run twice against
// what's effectively the same site just because both the bare domain and
// its www alias were discovered. This only affects port scanning: other
// phases (probe, web enum) still treat www and the apex as distinct
// URLs, since their served content can genuinely differ. Returns the
// filtered host->IP map plus the list of (www, apex) pairs that were
// collapsed, for logging.
func dedupeWWWForPortScan(hostIPs map[string]string) (map[string]string, []wwwSkip) {
	filtered := make(map[string]string, len(hostIPs))
	var skipped []wwwSkip
	for host, ip := range hostIPs {
		if apex, ok := strings.CutPrefix(host, "www."); ok {
			if _, hasApex := hostIPs[apex]; hasApex {
				skipped = append(skipped, wwwSkip{www: host, apex: apex})
				continue
			}
		}
		filtered[host] = ip
	}
	sort.Slice(skipped, func(i, j int) bool { return skipped[i].www < skipped[j].www })
	return filtered, skipped
}

// dedupeWWWApex is dedupeWWWForPortScan's general-purpose counterpart,
// applied to the recon phase's own in-scope host list -- see the
// comment at its call site for why this now covers the whole scan
// (every phase), not just port scanning. Preserves hosts' relative
// order (unlike dedupeWWWForPortScan, which works off an unordered
// map) so the rest of the recon phase's own logging/asset-creation
// order stays stable and predictable.
// nonPageDiscoveryExtensions are file extensions a webenum-phase
// discovery check (curated sensitive paths, cert-file checks, tech-
// aware fuzzing) can turn up that are never worth crawling INTO or
// running the per-page vulnerability battery against: a config/backup/
// credential dump, not an application route with its own links/forms.
// Deliberately a denylist, not an allowlist -- fuzz.go's own tech-aware
// candidate extensions (.php/.aspx/.asp/.jsp/.do/.py/.js) and a bare,
// extension-less path (the overwhelming majority of real routes: "/
// admin", "/dashboard", "/api") both need to pass through unfiltered,
// and hand-enumerating every real page-serving extension would be a
// losing, ever-incomplete game the denylist approach avoids.
var nonPageDiscoveryExtensions = map[string]bool{
	".sql": true, ".zip": true, ".tar": true, ".gz": true, ".tgz": true, ".rar": true, ".7z": true,
	".bak": true, ".db": true, ".sqlite": true, ".env": true, ".log": true, ".conf": true, ".cfg": true,
	".ini": true, ".pem": true, ".key": true, ".crt": true, ".csv": true, ".yml": true, ".yaml": true,
	".json": true, ".xml": true, ".txt": true, ".md": true, ".pdf": true, ".doc": true, ".docx": true,
	".xls": true, ".xlsx": true, ".class": true, ".jar": true, ".war": true, ".exe": true, ".dll": true,
	".so": true, ".dat": true, ".bin": true,
}

// isDirectoryShapedDiscovery reports whether rawURL (a hit from one of
// the webenum-phase discovery checks) is worth treating as an
// additional crawl seed -- see hostDiscoverySeeds' own doc comment for
// why this matters (a discovered directory getting only nuclei's
// generic coverage, never bbtool's own per-page battery, was a real,
// confirmed gap). Excludes:
//   - any path with a hidden dot-prefixed segment (".git", ".env",
//     ".svn", ...) -- a version-control/dotfile convention, never a
//     real crawlable application route with its own links or forms.
//   - a last path segment whose extension is in
//     nonPageDiscoveryExtensions -- a config/backup/credential dump
//     file, same reasoning.
//
// A bare, extension-less path ("/admin") or one with an HTML-serving
// extension the tech-aware fuzzer itself already only ever produces
// (".php", ".aspx", ...) passes through and gets crawled.
func isDirectoryShapedDiscovery(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Path == "" {
		return false
	}
	segments := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segments) == 0 {
		return false
	}
	for _, seg := range segments {
		if strings.HasPrefix(seg, ".") {
			return false
		}
	}
	ext := strings.ToLower(path.Ext(segments[len(segments)-1]))
	return !nonPageDiscoveryExtensions[ext]
}

// candidateFuzzDirectories extracts every distinct, worth-fuzzing
// directory prefix from pages (already-known/crawled URLs for a host).
// Requested directly by the user, who found
// shop.tmtfinance.com/usa/.htaccess and .../admin/error_log manually --
// bbtool's own CheckSensitivePaths/fuzz.Fuzz only ever tested the
// domain ROOT (baseURL+path), never within any directory the crawl
// itself discovered, so a sensitive file sitting one level deep (under
// a locale directory like "/usa/", or under a discovered "/admin/") was
// structurally unreachable no matter how complete the FILENAME wordlist
// was.
//
// No cap here -- the caller (the recursive worklist loop in the
// authcrawl phase) is what bounds total volume, via
// maxDiscoveredDirectories, and only as a pure safety valve, not a
// coverage limit. The user explicitly rejected an earlier per-call cap
// here: "recursion per jitne bhi path mile un sab per sab kuch fuzz
// hona chahiye" (whatever paths recursion finds, everything gets
// fuzzed, no caps).
//
// Two extraction rules per page, both applied (a page can contribute
// both):
//   - The page's own path, if it looks directory-shaped (no file
//     extension -- see isDirectoryShapedDiscovery's identical
//     reasoning) -- "/admin" itself is worth fuzzing INTO, covering
//     .../admin/error_log.
//   - The directory CONTAINING the page, regardless of the page's own
//     shape -- "/usa/products" -> "/usa", covering .../usa/.htaccess.
//
// Both webenum.CheckSensitivePaths and fuzz.Fuzz take a plain baseURL
// string and internally do baseURL+path -- passing scheme://host+dir
// as that baseURL (instead of scheme://host) is the entire mechanism;
// neither function needed any change to support this.
// apiTreeSegments are well-known path segments that mark a self-
// describing REST/RPC API tree -- a small, fixed set of real endpoint
// names discoverable on their own terms (a health-check response, an
// introspection query, an IANA-registered namespace) -- rather than a
// real filesystem directory a generic content-discovery wordlist has
// any real chance of guessing into. Recursing the recursive directory-
// fuzz worklist (see its own doc comment above) under one of these is
// almost pure waste: confirmed live against gdc-tech.com, a single
// Spring Boot Actuator health endpoint (.../.well-known/actuator/
// health) pulled over 67,000 fuzz requests in under its own actuator/
// directory alone -- one scan's entire multi-hour runtime for a tree
// with maybe 15-20 real endpoint names total, virtually every guess a
// miss. This never removes the actual hit that revealed the tree (that
// finding is already persisted by CheckSensitivePaths/fuzz.Fuzz before
// this check ever runs) -- only stops IT from being queued as a new
// seed for its own full recursive wordlist pass.
var apiTreeSegments = map[string]bool{
	"actuator":    true, // Spring Boot Actuator
	".well-known": true, // IANA-registered namespace (RFC 8615), not a browsable directory
	"graphql":     true,
	"graphiql":    true,
	"wp-json":     true, // WordPress REST API -- already covered by its own module (wpxmlrpc/wpscan)
}

// isAPITreePath reports whether urlOrPath has any path segment matching
// apiTreeSegments, case-insensitively.
func isAPITreePath(urlOrPath string) bool {
	for _, seg := range strings.Split(urlOrPath, "/") {
		if apiTreeSegments[strings.ToLower(seg)] {
			return true
		}
	}
	return false
}

// frameworkStaticSegments are the build-output / static-asset directories
// of common web frameworks and CDNs. They hold only machine-generated,
// content-hashed, immutable build artifacts (JS/CSS chunks, fonts, images)
// at generated paths -- never user-reachable application routes -- so
// recursively crawling and directory-FUZZING into them is pure waste:
// every wordlist guess under e.g. /_next/ is a guaranteed 404, and one such
// directory can burn a scan's entire runtime on tens of thousands of
// miss-only requests. Found live (arkenone.arken.legal, a Next.js app): the
// recursive directory-fuzz worklist seeded /_next/ and kept fuzzing it
// (/_next/CVS, /_next/ChangeLog, ... the whole content-discovery wordlist)
// for over an hour, so the scan never progressed past webenum to the
// authcrawl/bolacheck/vuln phases at all. The real assets under these dirs
// are still fetched/recorded during normal page crawling; this only stops
// the directory itself from being seeded as its own recursive fuzz target
// (same treatment, and same rationale, as apiTreeSegments above).
var frameworkStaticSegments = map[string]bool{
	"_next":   true, // Next.js build output
	"_nuxt":   true, // Nuxt.js
	"_astro":  true, // Astro
	"_svelte": true, // SvelteKit
	"cdn-cgi": true, // Cloudflare internal (all paths are CF-managed, never app routes)
}

// isFrameworkStaticPath reports whether urlOrPath has any path segment
// matching frameworkStaticSegments, case-insensitively.
func isFrameworkStaticPath(urlOrPath string) bool {
	for _, seg := range strings.Split(urlOrPath, "/") {
		if frameworkStaticSegments[strings.ToLower(seg)] {
			return true
		}
	}
	return false
}

// sessionCookieFingerprint returns a stable, order-independent fingerprint
// of a session's cookies (sorted "name=value" pairs joined by ";"). Two
// role sessions with the same fingerprint are the same authenticated
// session -- used by bolacheck to avoid cross-testing an account against
// itself, which would report every page it can see as a bogus BOLA/IDOR.
// Returns "" when there are no cookies at all, which callers must treat as
// "unknown identity", never as a match with another empty one.
func sessionCookieFingerprint(cookies []*http.Cookie) string {
	if len(cookies) == 0 {
		return ""
	}
	pairs := make([]string, 0, len(cookies))
	for _, c := range cookies {
		if c == nil || c.Name == "" {
			continue
		}
		pairs = append(pairs, c.Name+"="+c.Value)
	}
	if len(pairs) == 0 {
		return ""
	}
	sort.Strings(pairs)
	return strings.Join(pairs, ";")
}

func candidateFuzzDirectories(pages []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(dir string) {
		dir = strings.TrimSuffix(dir, "/")
		if dir == "" || seen[dir] {
			return
		}
		seen[dir] = true
		out = append(out, dir)
	}
	for _, raw := range pages {
		u, err := url.Parse(raw)
		if err != nil || u.Path == "" || u.Path == "/" {
			continue
		}
		if path.Ext(u.Path) == "" {
			add(u.Path)
		}
		if dir := path.Dir(u.Path); dir != "." && dir != "/" {
			add(dir)
		}
	}
	sort.Strings(out)
	return out
}

// staticFileContentTypePrefixes are Content-Type prefixes that only
// ever describe a single static file being served -- never a
// directory's own index/autoindex response (which is virtually always
// text/html, whether that's a real index.html/index.php or Apache's
// own default 403/404 error page). Used by looksLikeAlreadyAFile.
var staticFileContentTypePrefixes = []string{
	"text/css", "text/javascript", "application/javascript", "application/json",
	"image/", "audio/", "video/", "font/", "application/pdf",
	"application/font", "application/octet-stream", "application/zip",
}

// looksLikeAlreadyAFile reports whether seed -- a "directory-shaped"
// candidate per candidateFuzzDirectories' own path.Ext-based heuristic
// (no file extension in the URL) -- is actually a real, single static
// file rather than a real directory, so recursively fuzzing INTO it
// (hundreds of guessed sub-paths, every one necessarily a 404) can be
// skipped entirely. Found live (2026-09-24, 37.27.30.183):
// "/css/style" has no extension in its URL, but is Apache content
// negotiation (mod_negotiation) serving the real file style.css --
// confirmed directly (curl showed `Content-Location: style.css`,
// `Content-Type: text/css`) -- and candidateFuzzDirectories' own
// path.Ext check has no way to tell that apart from a genuine
// directory, so it got queued for a full recursive fuzz pass against
// what is, in reality, a single CSS file.
//
// Two signals, either sufficient alone: a Content-Location response
// header (Apache's own, unambiguous tell that this exact URL was
// content-negotiated to a specific file -- never present on a real
// directory response), or a declared Content-Type matching
// staticFileContentTypePrefixes (a directory's own response is
// virtually always text/html). Best-effort and deliberately
// conservative: a request error, a redirect, or an ambiguous/missing/
// text/html Content-Type never blocks fuzzing -- this only ever SKIPS
// a candidate it's genuinely confident about (an unusual real directory
// whose own index happens to declare a non-HTML Content-Type -- an
// index.json, say -- is the one accepted false-negative trade-off),
// never silently drops a genuine directory worth recursing into.
func looksLikeAlreadyAFile(ctx context.Context, client *http.Client, seed string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, seed, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "bbtool/0.1 (authorized-scan)")
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.Header.Get("Content-Location") != "" {
		return true
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	for _, prefix := range staticFileContentTypePrefixes {
		if strings.HasPrefix(ct, prefix) {
			return true
		}
	}
	return false
}

// autoSqlmapEligible decides whether a confirmed blindsqli finding
// qualifies for the automatic sqlmap hand-to-hand trigger -- pulled out
// of triggerAutoSqlmap's own closure as a pure function so this
// decision (as opposed to the goroutine/HTTP-call mechanics around it,
// already covered by sqlmap's own real-binary integration tests) has
// its own direct unit test coverage. Requires: the original insert
// actually succeeded (findingID != 0), the finding is already
// Exploited:true (bbtool's own detection already proved it -- sqlmap's
// job is to go further, not to re-decide this), a captured raw request
// to replay, an extractable named parameter (see
// blindsqli.ExtractParamName -- a URL-path-segment finding has no named
// parameter sqlmap's -p flag could target), and sqlmap actually being
// installed.
func autoSqlmapEligible(findingID int64, f blindsqli.Finding, sqlmapAvailable bool) (paramName string, ok bool) {
	if findingID == 0 || !f.Exploited || f.RawRequest == "" || !sqlmapAvailable {
		return "", false
	}
	return blindsqli.ExtractParamName(f.Title)
}

// combineAutoSqlmapDescription appends the automatic sqlmap hand-to-
// hand trigger's own result to a finding's ORIGINAL description rather
// than replacing it -- the original text (bbtool's own independent
// confirmation) must never be lost, only enriched further.
func combineAutoSqlmapDescription(originalDescription, sqlmapDescription string) string {
	return originalDescription + "\n\nsqlmap hand-to-hand exploitation: " + sqlmapDescription
}

// resolves (may be nil = assume everything resolves) decides WHICH half
// of a pair survives: the apex by default, but if the apex has no
// A/AAAA record at all while its www alias does, the www alias is kept
// and the apex dropped instead. Found live (citytechinnsg.com,
// 2026-11-03): the apex returned only an SOA (no address) while
// www.citytechinnsg.com CNAMEd to a live AWS ELB -- blindly keeping the
// apex dropped the ONLY live host and the whole scan ran against
// nothing. If neither half resolves (e.g. a proxy-only environment
// where local DNS is useless) the original apex-wins rule applies.
func dedupeWWWApex(hosts []string, resolves func(host string) bool) (out []string, skipped []wwwSkip) {
	present := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		present[strings.ToLower(h)] = true
	}
	// Decide per pair which side to drop (lowercased hostname -> drop).
	drop := map[string]bool{}
	for _, h := range hosts {
		lower := strings.ToLower(h)
		apex, ok := strings.CutPrefix(lower, "www.")
		if !ok || !present[apex] {
			continue
		}
		if resolves != nil && !resolves(apex) && resolves(lower) {
			drop[apex] = true
			skipped = append(skipped, wwwSkip{www: h, apex: apex, keptWWW: true})
		} else {
			drop[lower] = true
			skipped = append(skipped, wwwSkip{www: h, apex: apex})
		}
	}
	for _, h := range hosts {
		if drop[strings.ToLower(h)] {
			continue
		}
		out = append(out, h)
	}
	return out, skipped
}

// groupHostsByIP groups hostname->IP pairs by IP so hosts that share
// infrastructure (a load balancer, shared hosting, a CDN edge, etc.) are
// port-scanned once instead of once per hostname. Returned in a
// deterministic (IP-sorted) order.
func groupHostsByIP(hostIPs map[string]string) []ipGroup {
	byIP := map[string]*ipGroup{}
	for host, ip := range hostIPs {
		if ip == "" {
			continue
		}
		g, ok := byIP[ip]
		if !ok {
			g = &ipGroup{ip: ip}
			byIP[ip] = g
		}
		g.hosts = append(g.hosts, host)
	}

	groups := make([]ipGroup, 0, len(byIP))
	for _, g := range byIP {
		sort.Strings(g.hosts)
		groups = append(groups, *g)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].ip < groups[j].ip })
	return groups
}

// applyPortScanResult persists an nmap result against every hostname that
// shares g.ip: the open-port/service/version list as asset metadata, and
// each vuln-script hit as a finding.
func (o *Orchestrator) applyPortScanResult(ctx context.Context, scanID string, g ipGroup, result portscan.Result, assetIDs *assetIndex) {
	portsJSON, err := json.Marshal(result.Ports)
	if err != nil {
		log.Printf("scan %s: marshal ports for %s: %v", scanID, g.ip, err)
		return
	}

	for _, host := range g.hosts {
		if _, err := o.st.UpsertAsset(ctx, store.Asset{ScanID: scanID, Subdomain: host, PortsJSON: string(portsJSON)}); err != nil {
			log.Printf("scan %s: update asset ports %s: %v", scanID, host, err)
			continue
		}

		assetIDs.mu.Lock()
		assetID, ok := assetIDs.m[host]
		assetIDs.mu.Unlock()

		o.hub.Publish(scanID, sse.Event{Type: "asset", Data: map[string]any{
			"id": assetID, "host": host, "portsJson": string(portsJSON),
		}})

		var assetIDPtr *int64
		if ok {
			assetIDPtr = &assetID
		}
		for _, v := range result.Vulns {
			// Gate out nmap's non-findings: errored/negative script output
			// ("ERROR: Script execution failed", "Couldn't find any ..."),
			// purely-informational -sC default scripts (http-server-header,
			// fingerprint-strings, ...), and DoS assessments -- all of which
			// were previously filed as bogus "medium" findings (confirmed
			// live 2026-11-17 on a full amazon.fr scan). The open-port/
			// service data (result.Ports, persisted above) is unaffected.
			if !portscan.IsReportableFinding(v.ScriptID, v.Output) {
				continue
			}
			// portscan.Present turns the raw NSE block into a report-ready
			// finding: plain-English title naming port+service, verdict,
			// CVEs, check results, per-script remediation, references,
			// and nmap's raw output (with the reproducing command) as
			// evidence. Never Exploited:true -- nmap's own "State:
			// VULNERABLE" is its self-assessment (banner/version match or
			// its own probe), not bbtool re-verification; live manual
			// checks caught nmap "VULNERABLE" false positives before
			// (http-vuln-cve2011-3192 on nginx, ssl-dh-params on a port
			// that rejected anon-DH). The Verdict line says so.
			var port *portscan.Port
			for i := range result.Ports {
				if result.Ports[i].Port == v.Port {
					port = &result.Ports[i]
					break
				}
			}
			pr := portscan.Present(v, port, host, g.ip)
			o.persistFinding(ctx, scanID, assetIDPtr, "nmap:"+v.ScriptID,
				pr.Title, pr.Severity, pr.Description, pr.Evidence, pr.URL, false)
		}
	}
}

func (o *Orchestrator) persistFinding(ctx context.Context, scanID string, assetID *int64, source, title, severity, description, evidence, url string, exploited bool) {
	o.persistFindingWithRequest(ctx, scanID, assetID, source, title, severity, description, evidence, url, exploited, "")
}

// persistFindingWithRequest is persistFinding plus rawRequest -- the
// exact raw HTTP request (internal/rawreq.Capture) that produced this
// finding, when the calling module captured one. "" (the common case,
// for a module not yet wired up to capture one, or a finding that
// isn't tied to a single request) behaves identically to
// persistFinding. Returns the new finding's row id (0 if the insert
// itself failed) -- most callers ignore it, but a caller that needs to
// later enrich this SAME row (see updateFindingResult, used by the
// automatic sqlmap hand-to-hand trigger) needs it to know which row to
// update.
func (o *Orchestrator) persistFindingWithRequest(ctx context.Context, scanID string, assetID *int64, source, title, severity, description, evidence, url string, exploited bool, rawRequest string) int64 {
	id, err := o.st.InsertFinding(ctx, store.Finding{
		ScanID: scanID, AssetID: assetID, Source: source, Title: title,
		Severity: severity, Description: description, Evidence: evidence, URL: url, Exploited: exploited, RawRequest: rawRequest,
	})
	if err != nil {
		log.Printf("scan %s: insert finding: %v", scanID, err)
		return 0
	}
	var assetIDVal any
	if assetID != nil {
		assetIDVal = *assetID
	}
	o.hub.Publish(scanID, sse.Event{Type: "finding", Data: map[string]any{
		"id": id, "title": title, "severity": severity, "source": source, "url": url, "assetId": assetIDVal, "evidence": evidence, "exploited": exploited, "hasRawRequest": rawRequest != "", "rawRequest": rawRequest,
	}})
	suffix := ""
	if url != "" {
		suffix = " -> " + url
	}
	// Deliberately two different leading words ("EXPLOITED" vs.
	// "finding"), not just a flag buried in the sentence -- the
	// frontend styles a live log line entirely off this literal prefix
	// (see ScanDetail.tsx's classifyLogLine), so a confirmed exploit is
	// visually unmistakable in the live feed itself, not just in the
	// findings table further down the page.
	tag := "finding"
	if exploited {
		tag = "EXPLOITED"
	}
	o.logRaw(scanID, fmt.Sprintf("%s [%s] %s (%s)%s", tag, strings.ToUpper(severity), title, source, suffix))
	o.verifyCredentialFindingAsync(scanID, id, evidence, severity, description, exploited)
	o.queueEvidence(scanID, store.Finding{
		ID: id, ScanID: scanID, AssetID: assetID, Source: source, Title: title, Severity: severity,
		Description: description, Evidence: evidence, URL: url, Exploited: exploited, RawRequest: rawRequest,
	})
	return id
}

// verifyCredentialFindingAsync, when evidence looks like a live-
// verifiable vendor credential (Stripe/GitHub/Slack/SendGrid/npm --
// see httpcheck.HasVerifiableCredentialShape), makes exactly one safe,
// read-only call to that vendor's OWN API in the background -- never
// blocking the finding that was just persisted synchronously above,
// the same persist-first-then-background-enrich pattern autoSqlmap and
// the wpscan CVE-research goroutine already use elsewhere in this file
// -- then either upgrades the finding to a concretely vendor-confirmed
// live compromise, or downgrades it when the vendor positively confirms
// the credential is dead (an example/rotated/revoked value: a
// definitive false positive, not a lower-confidence guess, the same
// "always validate against something real" principle behind Burp
// Collaborator OOB confirmation and headless XSS execution
// verification elsewhere in this codebase). The cheap shape pre-check
// means every OTHER finding (the overwhelming majority) returns here
// immediately with no goroutine and no network call at all.
func (o *Orchestrator) verifyCredentialFindingAsync(scanID string, id int64, evidence, severity, description string, exploited bool) {
	if id == 0 || !httpcheck.HasVerifiableCredentialShape(evidence) {
		return
	}
	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		bgCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		result := httpcheck.VerifyEvidence(bgCtx, evidence)
		switch result.Status {
		case httpcheck.VerifyLive:
			newDesc := description + "\n\nLIVE-VERIFIED: " + result.Evidence + " This is a confirmed, currently-exploitable credential leak, not just a pattern match."
			o.updateFindingResult(bgCtx, scanID, id, "critical", newDesc, evidence, true)
		case httpcheck.VerifyDead:
			newDesc := description + "\n\nThis credential was live-verified directly against its own vendor API and confirmed INVALID (revoked/rotated/expired, or never a real value) -- not a real leak. Downgraded automatically; only worth a manual look if you have specific reason to doubt this result."
			o.updateFindingResult(bgCtx, scanID, id, "info", newDesc, evidence, false)
			// VerifyInconclusive/VerifyNotApplicable: leave the finding exactly as already persisted -- a network hiccup or
			// vendor-side error must never be treated as proof either way.
		}
	}()
}

// persistFindingWithScreenshot is persistFindingWithRequest plus an
// optional captured proof-of-execution screenshot (xssverify's real
// headless-browser confirmation) -- a separate sibling function rather
// than a new parameter on persistFindingWithRequest itself, since that
// one already has ~70 call sites and only reflectedxss/storedxss
// produce a screenshot. A screenshot-insert failure is logged but never
// undoes or downgrades the finding it's attached to -- proof capture is
// purely additive evidence, never load-bearing for Exploited/severity.
func (o *Orchestrator) persistFindingWithScreenshot(ctx context.Context, scanID string, assetID *int64, source, title, severity, description, evidence, url string, exploited bool, rawRequest string, screenshot []byte) int64 {
	id := o.persistFindingWithRequest(ctx, scanID, assetID, source, title, severity, description, evidence, url, exploited, rawRequest)
	if id == 0 || len(screenshot) == 0 {
		return id
	}
	if err := o.st.InsertFindingScreenshot(ctx, id, "image/png", screenshot); err != nil {
		log.Printf("scan %s: insert screenshot for finding %d: %v", scanID, id, err)
		return id
	}
	saveScreenshotToDisk(source, url, id, screenshot)
	o.hub.Publish(scanID, sse.Event{Type: "finding-update", Data: map[string]any{"id": id, "hasScreenshot": true}})
	return id
}

// snapshotsDir is where saveScreenshotToDisk keeps a human-browsable
// copy of every proof-of-exploitation screenshot, alongside the
// DB-backed copy the API serves (see persistFindingWithScreenshot) --
// the DB copy stays the source of truth for the UI/report, this one
// exists purely so the file itself can be opened, attached, or shared
// without going through bbtool at all, with a filename that names its
// target instead of an opaque finding ID.
const snapshotsDir = "snapshots"

// saveScreenshotToDisk best-effort writes data to snapshotsDir under a
// filename that encodes the host the finding was found on plus the
// module and finding ID that produced it (e.g.
// "37.27.30.183__reflectedxss__finding142.png"), so the directory can
// be browsed and matched back to a project/domain/subdomain without
// opening bbtool. A write failure is only ever logged, exactly like
// InsertFindingScreenshot's own failure handling just above -- this
// disk copy is additive, never load-bearing for the finding itself.
func saveScreenshotToDisk(source, pageURL string, findingID int64, data []byte) {
	if len(data) == 0 {
		return
	}
	host := "unknown-host"
	if u, err := url.Parse(pageURL); err == nil && u.Host != "" {
		host = u.Host
	}
	name := fmt.Sprintf("%s__%s__finding%d.png", sanitizeSnapshotComponent(host), sanitizeSnapshotComponent(source), findingID)
	if err := os.MkdirAll(snapshotsDir, 0o755); err != nil {
		log.Printf("snapshots dir: %v", err)
		return
	}
	if err := os.WriteFile(filepath.Join(snapshotsDir, name), data, 0o644); err != nil {
		log.Printf("save screenshot %s: %v", name, err)
	}
}

// sanitizeSnapshotComponent keeps a filename component filesystem-safe
// (no path separators or other characters Windows/Linux both reject)
// by replacing anything outside a small safe set with "_".
func sanitizeSnapshotComponent(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "_"
	}
	return b.String()
}

// updateFindingResult enriches an EXISTING finding row in place (see
// store.UpdateFindingResult's own doc comment) and publishes a
// "finding-update" SSE event so an already-rendered row in the
// dashboard's live view updates itself immediately, without requiring
// a page refresh -- distinct from the "finding" event persistFindingWithRequest
// publishes, which the frontend only ever uses to APPEND a new row.
func (o *Orchestrator) updateFindingResult(ctx context.Context, scanID string, id int64, severity, description, evidence string, exploited bool) {
	if id == 0 {
		return // the original insert itself failed -- nothing to update
	}
	if err := o.st.UpdateFindingResult(ctx, id, severity, description, evidence, exploited); err != nil {
		log.Printf("scan %s: update finding %d: %v", scanID, id, err)
		return
	}
	o.hub.Publish(scanID, sse.Event{Type: "finding-update", Data: map[string]any{
		"id": id, "severity": severity, "description": description, "evidence": evidence, "exploited": exploited,
	}})
	tag := "finding"
	if exploited {
		tag = "EXPLOITED"
	}
	o.logRaw(scanID, fmt.Sprintf("%s [%s] finding #%d updated: %s", tag, strings.ToUpper(severity), id, description))
	if !exploited {
		o.retractStaleChains(ctx, scanID, id)
	}
}

// retractStaleChains looks for any attackchain.DetectChains-synthesized
// finding in this scan whose own Evidence references findingID (every
// chain embeds "#<id>" per finding it was built from -- see
// attackchain.evidenceLine) and, since findingID was JUST downgraded to
// Exploited:false, retracts that chain too: a chain is a narrative
// SYNTHESIS over other findings' own Exploited status (see
// internal/attackchain's own package doc comment, "never upgrades a
// finding that isn't already Exploited==true"), so once one of the two
// facts a chain was built from is corrected, the chain's own conclusion
// no longer holds. Found in the 2026-10-19 codebase audit:
// attackchain.DetectChains runs exactly once, at the end of PhaseVuln,
// and is never re-run or invalidated -- without this, a since-corrected
// finding's own Critical "combined attack path" narrative would stay
// in the report indefinitely, unrelated to whether it was ever real.
// Retracts via updateFindingResult (Exploited:false, a retraction note
// prepended) rather than deleting -- store.DeleteFindingsSince's own
// test (TestDeleteFindingsSince_NeverDeletesExploitedFindings)
// establishes this project's standing "never delete a confirmed
// finding" discipline, and the retraction note left in place IS the
// audit trail of what was corrected and why, not just a silent
// disappearance. Safe against runaway recursion: this only ever
// updates OTHER findings (an attackchain finding's own id is never
// itself embedded in another attackchain finding's Evidence, since
// DetectChains already excludes Source=="attackchain" findings from
// being chained again), so the one additional updateFindingResult call
// per stale chain found here terminates immediately on its own
// recursive retractStaleChains call (nothing references a chain's own
// id, so it finds nothing to retract).
func (o *Orchestrator) retractStaleChains(ctx context.Context, scanID string, findingID int64) {
	findings, err := o.st.ListFindings(ctx, scanID, "")
	if err != nil {
		log.Printf("scan %s: retractStaleChains: list findings: %v", scanID, err)
		return
	}
	needle := fmt.Sprintf("#%d ", findingID)
	for _, f := range findings {
		if f.Source != "attackchain" || !f.Exploited || !strings.Contains(f.Evidence, needle) {
			continue
		}
		retracted := fmt.Sprintf("RETRACTED: one of the findings this chain was built from (#%d) was subsequently "+
			"corrected to Exploited:false -- this chain's own conclusion no longer holds. Original analysis, for "+
			"reference only: %s", findingID, f.Description)
		o.updateFindingResult(ctx, scanID, f.ID, f.Severity, retracted, f.Evidence, false)
	}
}

func (o *Orchestrator) systemFinding(scanID, title, description string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	o.persistFinding(ctx, scanID, nil, "system", title, webenum.SeverityInfo, description, "", "", false)
}

func (o *Orchestrator) setPhase(ctx context.Context, scanID, phase string) {
	if err := o.st.UpdateScanPhase(ctx, scanID, phase); err != nil {
		log.Printf("scan %s: set phase %s: %v", scanID, phase, err)
	}
	idx := 0
	for i, p := range Phases {
		if p == phase {
			idx = i
			break
		}
	}
	o.hub.Publish(scanID, sse.Event{Type: "phase", Data: map[string]any{
		"phase": phase, "index": idx, "total": len(Phases), "startedAt": time.Now().UnixMilli(),
	}})
}

func (o *Orchestrator) setStatus(ctx context.Context, scanID, status, errMsg string) {
	if err := o.st.UpdateScanStatus(ctx, scanID, status, errMsg); err != nil {
		log.Printf("scan %s: set status %s: %v", scanID, status, err)
	}
}

// log publishes every one of the ~128 progress-narration calls
// throughout this file ("probe: resolving X", "webenum: checking Y",
// "trying boolean-blind SQLi...", ...) to the Live Activity stream.
//
// This was a deliberate no-op for a while (2026-09-02 through
// 2026-09-05): the user asked at the time for the Live Activity log to
// show ONLY real findings, not this narration -- reversed 2026-09-05,
// same user, explicit ask for full step-by-step verbosity plus visibly
// distinct formatting for a plain step vs. an in-progress exploit
// attempt vs. a confirmed successful exploit. See persistFindingWithRequest's
// own logRaw call below for the finding-vs-exploited distinction; the
// frontend (ScanDetail.tsx) distinguishes an in-progress attempt by a
// "trying " prefix already present on nearly every onAttempt callback
// in this codebase, so no new call-site changes were needed there.
func (o *Orchestrator) log(scanID, msg string) {
	o.logRaw(scanID, msg)
}

// logRaw actually publishes to the SSE "log" stream -- see log's doc
// comment for why this exists as a separate method instead of just
// being log itself.
func (o *Orchestrator) logRaw(scanID, msg string) {
	now := time.Now()
	o.hub.Publish(scanID, sse.Event{Type: "log", Data: map[string]any{"message": msg, "at": now.UnixMilli()}})
	// Persisted so the Activity view survives a page reload/reopen and,
	// most importantly, a cancel/resume cycle -- before this, the whole
	// log history only ever lived in the SSE hub's live stream and the
	// frontend's own in-memory state, so it vanished completely the
	// instant the page was closed. Fire-and-forget in its own goroutine:
	// a scan can log many lines per second across a busy phase (every
	// step, not just findings), and blocking that on a DB round-trip
	// would slow the scan itself down for no real benefit -- losing an
	// occasional line to a transient DB error is an acceptable tradeoff
	// for never letting logging become the scan's bottleneck.
	go func() {
		if err := o.st.AddLog(context.Background(), scanID, msg, now); err != nil {
			log.Printf("scan %s: persisting log line: %v", scanID, err)
		}
	}()
}

// progress reports bounded, countable progress within a phase so the
// frontend can render a progress bar and estimate time remaining.
func (o *Orchestrator) progress(scanID, phase string, done, total int) {
	o.hub.Publish(scanID, sse.Event{Type: "progress", Data: map[string]any{"phase": phase, "done": done, "total": total}})
}

// forEach applies fn to each item with bounded concurrency, waiting for
// all to finish. fn is responsible for all persistence/publishing side
// effects itself so results are surfaced as soon as each item completes,
// rather than batched until the whole pool drains.
func (o *Orchestrator) forEach(ctx context.Context, items []string, concurrency int, fn func(string)) {
	runPool(ctx, items, concurrency, fn)
}

func (o *Orchestrator) forEachProbed(ctx context.Context, items []probeResult, concurrency int, fn func(probeResult)) {
	runPool(ctx, items, concurrency, fn)
}

func runPool[T any](ctx context.Context, items []T, concurrency int, fn func(T)) {
	if concurrency < 1 {
		concurrency = 1
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for _, item := range items {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(item T) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(item)
		}(item)
	}
	wg.Wait()
}

// fetchPageBody GETs a page for the upload-form-detection sweep.
func fetchPageBody(ctx context.Context, client *http.Client, pageURL string) (body string, rawReq string, err error) {
	return fetchBodyWithLimit(ctx, client, pageURL, 256*1024)
}

// maxSourcemapBodySize bounds fetchSourcemapBody's own read -- a real,
// ordinary HTML page or JS bundle is comfortably under
// fetchPageBody's own 256KB cap, but a SOURCEMAP is a structurally
// different kind of file: it embeds the FULL original, unminified
// source of every file in the bundle (sourcesContent) alongside its own
// mapping data, routinely growing to many MEGABYTES for a real,
// non-trivial production app -- often larger than the compiled bundle
// it maps, by a wide margin. Found live (2026-10-01, a real target):
// this exact app's own main entry bundle's sourcemap is ~6.7MB; reusing
// fetchPageBody's 256KB cap for it silently truncated the response
// mid-JSON, making sourcemap.Parse fail (by design, quietly -- see its
// own doc comment) on every single real sourcemap big enough to matter,
// while a SMALL, less interesting vendor-chunk sourcemap (42KB, well
// under the old cap) "worked" by sheer coincidence -- exactly backwards
// from which sourcemap is actually likely to hold a hardcoded secret
// (the small, third-party vendor bundle vs this app's own, much larger
// main entry point). 64MB is a pure memory-safety valve against a
// truly pathological/hostile response, not a realistic coverage limit.
const maxSourcemapBodySize = 64 * 1024 * 1024

// sourcemapFetchTimeout is deliberately far more generous than
// authcrawl.HTTPClient's own blanket 15-second request timeout (shared
// by every OTHER request this scan makes with that same client) --
// found live (2026-10-01, a real target): its own main entry bundle's
// sourcemap is ~6.7MB, and downloading it over a REAL network
// connection (not localhost) routinely took longer than 15 seconds,
// silently failing with a timeout error on every single attempt --
// exactly the same silent-failure shape as the 256KB byte-cap bug this
// package's own maxSourcemapBodySize already fixed, just a TIME-based
// ceiling instead of a size-based one, and just as easy to miss without
// deliberately watching for it (fetchSourcemapBody's own caller already
// treats any error here as "nothing to scan," matching sourcemap.Parse's
// own doc comment -- see its own caller in scan.go for the explicit
// failure logging added alongside this fix, so a timeout like this one
// is now at least OBSERVABLE instead of silently indistinguishable from
// "no sourcemap was ever exposed at all").
const sourcemapFetchTimeout = 90 * time.Second

func fetchSourcemapBody(ctx context.Context, client *http.Client, mapURL string) (body string, rawReq string, err error) {
	// A clone sharing the SAME Transport (so TLS config/connection
	// pooling/proxy settings stay identical) and Jar (so this fetch
	// still carries whatever session cookies the original authenticated
	// client has, in case the sourcemap itself is ever gated behind
	// auth) but with its OWN, far more generous Timeout -- changing the
	// ORIGINAL client's own Timeout field in place would have widened it
	// for every OTHER request this scan makes with that same client too,
	// not just this one potentially-large download.
	return fetchBodyWithLimit(ctx, patientClientFor(client, sourcemapFetchTimeout), mapURL, maxSourcemapBodySize)
}

// maxScriptBodySize bounds fetchScriptBody's own read -- a real
// production JS bundle (not a sourcemap, the compiled/minified code
// itself) commonly reaches well over fetchPageBody's own 256KB cap for
// any non-trivial SPA, and truncation here is especially damaging for
// THIS specific package's own sourcemap-discovery feature: every major
// build tool appends its `//# sourceMappingURL=...` comment as the very
// LAST line of the file, so a truncated body doesn't just lose some
// content, it specifically and reliably loses the ONE line this
// package's own sourcemap.ExtractURL depends on, every single time,
// for any bundle over the cap. Found live (2026-10-01, a real target):
// its own main entry bundle is ~1.08MB -- comfortably over the old
// 256KB cap -- so sourcemap.ExtractURL silently found nothing at all on
// the SAME fetch sourcemap.go's own fix already applies to the .map
// file ITSELF, re-introducing an identical silent failure one call
// earlier in the chain. 16MB is generous for a real bundle (larger than
// maxSourcemapBodySize's own 64MB since a compiled/minified bundle is
// typically much smaller than its own sourcemap) while still a genuine
// safety valve.
const maxScriptBodySize = 16 * 1024 * 1024

func fetchScriptBody(ctx context.Context, client *http.Client, scriptURL string) (body string, rawReq string, err error) {
	return fetchBodyWithLimit(ctx, patientClientFor(client, sourcemapFetchTimeout), scriptURL, maxScriptBodySize)
}

// patientClientFor returns a clone of client sharing the SAME Transport
// (so TLS config/connection pooling/proxy settings stay identical) and
// Jar (so the fetch still carries whatever session cookies the original
// authenticated client has) but with its own, more generous Timeout --
// changing the ORIGINAL client's own Timeout field in place would widen
// it for every OTHER request this scan makes with that same client too,
// not just the one potentially-large download that actually needs it.
func patientClientFor(client *http.Client, timeout time.Duration) *http.Client {
	return &http.Client{
		Transport:     client.Transport,
		Jar:           client.Jar,
		CheckRedirect: client.CheckRedirect,
		Timeout:       timeout,
	}
}

func fetchBodyWithLimit(ctx context.Context, client *http.Client, pageURL string, limit int64) (body string, rawReq string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "bbtool/0.1 (authorized-scan)")

	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return "", "", err
	}
	return string(raw), rawreq.Capture(req), nil
}

// originOf returns rawURL's scheme://host, for use as a legitimate
// Origin header value when testing a WebSocket endpoint referenced on
// that page.
func originOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// cookieHeaderForWS returns a "Cookie:" header value carrying whatever
// cookies client's jar holds for wsURL's host, so the WebSocket Origin
// check can exercise a cookie-authenticated endpoint the same way a
// real browser would. client's jar is keyed by http(s) URLs, not
// ws(s), so the scheme is translated before the lookup; returns "" if
// client is nil (no authenticated session for this host) or has
// nothing stored.
func cookieHeaderForWS(client *http.Client, wsURL string) string {
	if client == nil || client.Jar == nil {
		return ""
	}
	u, err := url.Parse(wsURL)
	if err != nil {
		return ""
	}
	scheme := "http"
	if strings.EqualFold(u.Scheme, "wss") {
		scheme = "https"
	}
	cookies := client.Jar.Cookies(&url.URL{Scheme: scheme, Host: u.Host, Path: "/"})
	if len(cookies) == 0 {
		return ""
	}
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

// formQueryURLs synthesizes a fuzzable query-string URL for every form
// found in body: nuclei's -dast engine only mutates parameters that
// are ALREADY present in a target URL's query string -- confirmed by
// direct testing, it does not crawl links or extract <form> fields on
// its own -- so a page that only exposes its inputs through a form
// (GET or POST) contributes nothing to the vulnerability scan unless
// something turns those fields into a query string first. Hidden
// fields keep their real value (often a CSRF token/ID the request
// needs to be accepted at all); every other field gets a placeholder
// so nuclei has an actual parameter to mutate. POST forms are included
// too, not just GET ones: many backends read the same field from
// either method (PHP's $_REQUEST and equivalents), so a GET replay of
// a POST form's fields is a legitimate, common recon technique, not a
// mistake.
func formQueryURLs(pageURL, body string) []string {
	return formsToQueryURLs(pageURL, htmlform.Parse(body))
}

// runAuthHardenTests runs authharden's session-fixation, brute-force/
// lockout, and logout-invalidation checks against host -- extracted out
// of the main authcrawl per-host closure so BOTH a fresh login there
// AND resumeReloginAlreadyCrawledHosts' own lightweight relogin-only
// pass (for a host whose authcrawl phase already fully completed in an
// earlier, interrupted run) can run the identical checks. Before this
// was factored out, a resumed scan silently never ran ANY of these
// checks for an already-crawled host, even with EnableAuthHardeningTest
// on: loginPreCookies/loginCookies/loginURLForHardening were plain
// local variables inside the main closure, which a skipped-as-done host
// never entered at all, so the gate this function's caller checks
// (loginURLForHardening != "") was never true for such a host -- found
// live (2026-09-22) as part of the same resume audit that found
// hostAuthClient itself was never reconstructed either.
func (o *Orchestrator) runAuthHardenTests(ctx context.Context, scanID string, assetID *int64, browser *authcrawl.Browser, hostCtx context.Context, host, baseURL string, cred scope.AuthCredential, loginPreCookies, loginCookies []*http.Cookie, loginURLForHardening string, pages []string) {
	// A page other than the login page itself, if the crawl reached one
	// -- replaying the flagged cookie against the login page again
	// wouldn't prove anything, since an anonymous visitor can already
	// load it.
	fixationTestURL := loginURLForHardening
	for _, pg := range pages {
		if pg != loginURLForHardening {
			fixationTestURL = pg
			break
		}
	}
	for _, f := range authharden.CheckSessionFixation(loginPreCookies, loginCookies, loginURLForHardening) {
		if name, val, ok := strings.Cut(f.Evidence, "="); ok {
			if verified, ev := authharden.VerifyFixationExploitable(hostCtx, fixationTestURL, name, val); verified {
				f.Exploited = true
				f.Evidence = f.Evidence + " -- replay-verified: " + ev
			}
		}
		o.persistFinding(ctx, scanID, assetID, "authharden", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited)
	}
	o.log(scanID, "authharden: "+host+": testing brute-force/lockout protection (5 wrong attempts, then the real password)")
	bf := browser.TestBruteForceProtection(hostCtx, baseURL, cred.Username, cred.Password)
	if bf.Attempted {
		f := authharden.BruteForceFinding(bf.AttemptsTried, bf.LockoutObserved, loginURLForHardening)
		o.persistFinding(ctx, scanID, assetID, "authharden", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited)
		if bf.LockoutObserved {
			o.log(scanID, "authharden: "+host+": lockout observed -- this test account may need to be unlocked/waited out before its next use")
		}
	}

	// A real site can have MORE THAN ONE login form (see
	// findOtherLoginFormURL's own doc comment for the real, live gap this
	// closes -- not DVWA-specific). Bounded to the first one found: each
	// is a real lockout-risking attempt against a real account, so this
	// stays a single additional test, not an unbounded one.
	if otherLoginURL, ok := findOtherLoginFormURL(hostCtx, pages, loginURLForHardening); ok {
		o.log(scanID, "authharden: "+host+": found a separate login form at "+otherLoginURL+" (distinct from the main login) -- testing its brute-force/lockout protection too")
		bf2 := browser.TestBruteForceProtectionAt(hostCtx, otherLoginURL, cred.Username, cred.Password)
		if bf2.Attempted {
			f := authharden.BruteForceFinding(bf2.AttemptsTried, bf2.LockoutObserved, otherLoginURL)
			o.persistFinding(ctx, scanID, assetID, "authharden", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited)
			if bf2.LockoutObserved {
				o.log(scanID, "authharden: "+host+": lockout observed on the separate login form -- this test account may need to be unlocked/waited out before its next use")
			}
		} else if bf2.Reason != "" {
			o.log(scanID, "authharden: "+host+": brute-force test against the separate login form: "+bf2.Reason)
		}
	}

	// Session-cookie predictability (CWE-330): repeat the SAME real login
	// sessionCookieSampleCount times, clearing cookies between each
	// attempt (see authcrawl.SampleSessionCookies' own doc comment), and
	// feed the resulting session cookie values through tokenpredict's
	// own generic, structural predictability signals (sequential/
	// timestamp-derived/low-entropy/duplicate) -- the exact same engine
	// already wired above for password-reset/verification/invite JSON-
	// body tokens, repointed at a session cookie instead, since a
	// session identifier is never present in a JSON response body for
	// tokenpredict.CollectSamples to find in the first place. Same
	// opt-in as the brute-force/logout tests here (real side effects:
	// several more real logins against the real account), and runs
	// BEFORE the logout test below, which ends the session for good.
	o.log(scanID, fmt.Sprintf("tokenpredict: %s: sampling %d real logins to check session-cookie predictability", host, sessionCookieSampleCount))
	cookieSamples := browser.SampleSessionCookies(hostCtx, baseURL, cred.Username, cred.Password, sessionCookieSampleCount)
	var tpSamples []tokenpredict.Sample
	var tpRawReq, sessionCookieName string
	for _, cs := range cookieSamples {
		for _, c := range cs.Cookies {
			if authharden.LooksSessionLike(c.Name) {
				sessionCookieName = c.Name
				tpSamples = append(tpSamples, tokenpredict.Sample{Value: c.Value, ObservedAt: cs.ObservedAt})
				if tpRawReq == "" {
					tpRawReq = cs.RawRequest
				}
				break
			}
		}
	}
	if sessionCookieName != "" {
		if f, ok := tokenpredict.AnalyzeTokenPredictability(tpSamples, tokenpredict.KindSecurityToken, "session cookie (\""+sessionCookieName+"\")", loginURLForHardening); ok {
			f.RawRequest = tpRawReq
			o.persistFindingWithRequest(ctx, scanID, assetID, "tokenpredict", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest)
		}
	}

	// Logout-invalidation testing -- deliberately LAST: this performs a
	// real logout, which ends the session for good, so nothing else
	// authenticated should run for this host afterward.
	o.log(scanID, "authharden: "+host+": testing whether the session is actually invalidated on logout")
	lr := browser.TestLogoutInvalidation(hostCtx, baseURL, cred.Username, cred.Password)
	if lr.Attempted && lr.LoggedOut {
		if verified, ev := authharden.VerifyFixationExploitable(hostCtx, lr.ProtectedURL, lr.SessionCookieName, lr.SessionCookieValue); verified {
			f := authharden.LogoutInvalidationFinding(ev, loginURLForHardening)
			o.persistFinding(ctx, scanID, assetID, "authharden", f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited)
			o.log(scanID, "authharden: "+host+": session still valid after logout -- confirmed via replay")
		}
	} else if lr.Reason != "" {
		o.log(scanID, "authharden: "+host+": logout-invalidation test: "+lr.Reason)
	}
}

// clientForPage returns client unchanged, UNLESS pageURL is this host's
// own login page (loginURL), in which case it returns a fresh,
// cookie-less client instead -- see the formchecks/uploadtest loops'
// own comments for the exact live incident (dssectrainer.24livehost.com)
// this prevents: the login page tested with the live authenticated
// session's cookie, repeatedly triggering that page's own server-side
// session-reset logic (common on login pages, especially training/demo
// apps) with no literal "/logout" link ever clicked, and separately
// tripping looksLikeDeadSession's password-field signal on a session
// that was never actually dead. A login page never needs authentication
// to reach in the first place, so this loses no real test coverage.
//
// Compares host+path only, deliberately ignoring the query string --
// found live (2026-09-22, dssectrainer.24livehost.com, right after the
// exact-match version of this function shipped): the discovered page
// was "login.php?redirect=<value>" (the login form's own link already
// carries a "redirect" query param), never byte-identical to the bare
// loginURL a credential's LoginURL field holds -- so the exact-match
// check never fired at all, and SSRF's own per-payload requests to
// "login.php?redirect=<ssrf-payload>" kept using the live authenticated
// client, killing and auto-relogging-in (a real browser launch every
// time) 113 times in a row on one host before this was caught. A
// query-string difference alone never changes WHICH page is being
// requested (still the same login.php), so ignoring it here is safe --
// unlike the path, which does distinguish genuinely different pages.
func clientForPage(ctx context.Context, client *http.Client, loginURL, pageURL string) *http.Client {
	if loginURL != "" && sameLoginPage(loginURL, pageURL) {
		return authcrawl.HTTPClient(ctx, nil, "", "")
	}
	return client
}

// sameLoginPage reports whether loginURL and pageURL refer to the same
// page -- same host and path, regardless of query string. Falls back to
// a plain string comparison if either fails to parse, so a malformed
// URL is never silently treated as a match it isn't.
//
// Hash-route aware: a single-page app's real server-side Path is just
// "/" (or empty) for EVERY client-side route -- the URL fragment never
// reaches the server (RFC 3986) -- so comparing bare u.Path alone would
// make every hash-routed page match the login page's. Found live
// (2026-10-08, OWASP Juice Shop): "https://host/#/contact" and
// "https://host/#/login" both have Path "/", so clientForPage handed
// EVERY hash-routed page (not just the real login page) a fresh,
// cookie-less client for this check and this page's entire rest of the
// formchecks battery (blindsqli, reflectedxss, ssrf, ssti, ...) --
// silently testing it unauthenticated. effectivePagePath below folds a
// route-shaped fragment into the comparison the same way
// pageTestSignature already does, so "#/contact" and "#/login" are
// correctly seen as different pages while "#/login" still matches
// "#/login?redirect=..." the way a real query-string variant should.
func sameLoginPage(loginURL, pageURL string) bool {
	lu, err1 := url.Parse(loginURL)
	pu, err2 := url.Parse(pageURL)
	if err1 != nil || err2 != nil {
		return loginURL == pageURL
	}
	return strings.EqualFold(lu.Host, pu.Host) && effectivePagePath(lu) == effectivePagePath(pu)
}

// effectivePagePath returns the real, server-meaningful path for u: its
// plain Path, with a route-shaped fragment (one starting with "/" --
// the hash-routing convention nearly every SPA framework uses) folded
// in so two different client-side routes under the same bare server
// path ("/") are never conflated. Shared with pageTestSignature's own
// identical fragment-folding logic (see its doc comment) -- kept as
// two separate small functions rather than one shared helper since
// pageTestSignature also needs the fragment's own query string, which
// no caller of this function does.
func effectivePagePath(u *url.URL) string {
	if strings.HasPrefix(u.Fragment, "/") {
		fragPath := u.Fragment
		if i := strings.IndexByte(fragPath, '?'); i >= 0 {
			fragPath = fragPath[:i]
		}
		return u.Path + "#" + fragPath
	}
	return u.Path
}

// maxOtherLoginFormPagesChecked bounds how many of a host's crawled
// pages findOtherLoginFormURL will actually fetch and inspect -- each is
// a real extra HTTP request, and a host with hundreds of crawled pages
// shouldn't turn one brute-force test into hundreds of fetches just to
// look for a second login form that, on the overwhelming majority of
// real sites, doesn't exist at all.
const maxOtherLoginFormPagesChecked = 40

// findOtherLoginFormURL looks through pages (bounded, see
// maxOtherLoginFormPagesChecked) for one whose static HTML has a form
// with a real password field AND a resolved action URL different from
// mainLoginURL -- a SEPARATE, independently-reachable login form the
// crawl happened to discover. Found live (2026-09-28, a real DVWA
// target): the crawl already reaches such a page (DVWA's own dedicated
// "Brute Force" lab, distinct from its main login.php) but nothing ever
// brute-force-tested it, since runAuthHardenTests' own
// TestBruteForceProtection call only ever targets the ONE login used for
// the main scripted login -- a real, structural gap on any site with
// more than one login entry point, not DVWA-specific. Fetched
// anonymously (no cookies) -- an authenticated session can legitimately
// redirect an already-logged-in visitor AWAY from a login page, which
// would otherwise hide the very form this is looking for.
func findOtherLoginFormURL(ctx context.Context, pages []string, mainLoginURL string) (string, bool) {
	client := authcrawl.HTTPClient(ctx, nil, "", "")
	checked := 0
	for _, pageURL := range pages {
		if checked >= maxOtherLoginFormPagesChecked {
			break
		}
		if mainLoginURL != "" && sameLoginPage(mainLoginURL, pageURL) {
			continue
		}
		checked++
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		resp.Body.Close()
		for _, form := range htmlform.Parse(string(body)) {
			if !form.HasInputType("password") {
				continue
			}
			actionURL, err := form.ResolveAction(pageURL)
			if err != nil {
				actionURL = pageURL
			}
			if mainLoginURL != "" && sameLoginPage(mainLoginURL, actionURL) {
				continue // same login form, just linked from a different page
			}
			return pageURL, true
		}
	}
	return "", false
}

// sameCookieValues reports whether a and b carry the exact same set of
// name=value pairs, order-independent -- used only to decide whether a
// post-crawl cookie refresh (see CrawlResult.Cookies' own doc comment)
// actually changed anything worth logging, never for anything security-
// sensitive.
func sameCookieValues(a, b []*http.Cookie) bool {
	if len(a) != len(b) {
		return false
	}
	av := make(map[string]string, len(a))
	for _, c := range a {
		av[c.Name] = c.Value
	}
	for _, c := range b {
		if av[c.Name] != c.Value {
			return false
		}
	}
	return true
}

// mergeTech deduplicates two tech-signal lists (webenum.fingerprint's
// header/cookie-derived one and webanalyze's real-database-backed one)
// into a single list, preserving a's own order first since it's cheap/
// always-available and existing log lines already read naturally with
// it first, then appending any additional names b contributed.
func mergeTech(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, t := range list {
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	return out
}

// hostIsWordPress decides whether a probed host should be queued for
// wpscan, checking BOTH available signals: res.WordPress (probe.go's
// wp-content/wp-includes/generator-tag regex, run against only the
// first 64KB of the homepage body) and tech (webenum's header/cookie
// fingerprint merged with webanalyze's real Wappalyzer-database scan,
// which reads headers/cookies/script paths a truncated body regex can
// miss entirely). Found live (mygreenlab.org, act.mygreenlab.org):
// webanalyze tagged both "WordPress" in tech while res.WordPress was
// false, so wpscan silently skipped two real WordPress hosts when only
// res.WordPress was checked. tech may be nil (a resumed scan's
// reconstructed probe.Result never has res.WordPress set, only the
// persisted tech list), so res.WordPress alone must still be enough.
func hostIsWordPress(res probe.Result, tech []string) bool {
	if res.WordPress {
		return true
	}
	for _, t := range tech {
		if t == "WordPress" {
			return true
		}
	}
	return false
}

// hostIsNextJS is a cheap pre-filter so nextcachepoison never spends a
// single request against a host webanalyze didn't already fingerprint
// as Next.js. This is only a filter, not the proof: nextcachepoison's
// own Check still independently re-confirms Next.js from the response
// itself (its own X-Powered-By/x-nextjs-cache/__NEXT_DATA__ signals)
// before trusting anything further -- a stale/incomplete tech match
// here can only cause a missed test, never a false positive.
func hostIsNextJS(tech []string) bool {
	for _, t := range tech {
		if t == "Next.js" {
			return true
		}
	}
	return false
}

// shouldTestBlindSQLi decides whether blindsqli.Test has any real
// candidate to try on this page at all -- a query string, a form, or
// (blindsqli's own path-segment candidates, added alongside its new
// time-based/error-based techniques) a URL path segment shaped like a
// REST resource identifier. Skipping the call entirely when none of
// these are present avoids the fixed per-page overhead of establishing
// a baseline for nothing. Extracted into its own function so this gate
// doesn't silently go stale again the way it did before path segments
// were added -- any future blindsqli candidate source should be added
// here too.
func shouldTestBlindSQLi(pageURL, body string) bool {
	return strings.Contains(pageURL, "?") || strings.Contains(body, "<form") || blindsqli.HasIDShapedPathSegment(pageURL)
}

// pageBelongsToHost reports whether pageURL is still in scope for a
// crawl that started at host -- the shared check mergeCrawlResult (for
// every Crawl()/FallbackLinkCrawl result) and the BOLA-role crawl (which
// manages its own page list outside hostPages/mergeCrawlResult
// entirely) both apply before ANY crawled page becomes a live
// vulnerability-scan target or gets fetched under an authenticated
// session. Deliberately more lenient than a bare host-equality check:
// authcrawl.Browser.Crawl's own effectiveHost is re-based, once, to
// wherever a host's first page actually redirected to (see crawl.go's
// own doc comment -- the ordinary apex<->www case, needed so a site
// that 301s bare-domain-to-www doesn't have every one of its own links
// rejected as "different host" forever), so an exact www-variant of
// host itself is still allowed here even when SingleHostOnly's strict
// matcher.Allowed alone would reject it. Anything else -- a genuinely
// different domain a redirect or a <form action> happened to point at
// -- is rejected, exactly matcher.Allowed's own scope rules (crawl.go
// itself has no scope awareness at all -- it doesn't import
// internal/scope -- which is exactly why this check has to live here,
// on the receiving end of everything it returns).
// hostOfURL returns rawURL's host (including any port), or "" if it
// can't be parsed.
func hostOfURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Host
}

// singlePageActuatorBase reports whether single-page mode's own target
// URL is itself a Spring Boot Actuator endpoint, and if so returns the
// URL PREFIX the actuator surface sits under -- the part before the
// "/actuator" segment, which is what internal/modules/actuator's own
// Test appends its candidate management base paths to. A URL of
// "https://h/actuator/health" yields "https://h"; one of
// "https://h/svc/actuator/env" yields "https://h/svc". Any other URL
// returns ok=false, so single-page mode's "touch nothing but this one
// page" rule is untouched everywhere else -- see the one call site's
// own comment for why this narrow exception exists at all.
func singlePageActuatorBase(singlePageURL string) (string, bool) {
	if strings.TrimSpace(singlePageURL) == "" {
		return "", false
	}
	u, err := url.Parse(singlePageURL)
	if err != nil || u.Host == "" || u.Scheme == "" {
		return "", false
	}
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	for i, s := range segs {
		if !strings.EqualFold(s, "actuator") {
			continue
		}
		base := u.Scheme + "://" + u.Host
		if i > 0 {
			base += "/" + strings.Join(segs[:i], "/")
		}
		return base, true
	}
	return "", false
}

// inScopeURL reports whether rawURL's own host is admitted by the scan's
// scope matcher. Used wherever a URL could point at a THIRD-PARTY host --
// a captured OAuth/SSO request the login flow made, a JS-referenced API
// endpoint on someone else's CDN -- that must never be fed into the
// per-page test battery (which would send injection payloads to an
// unauthorized domain) even though the in-scope host it was discovered
// under is itself allowed. Found live (salesflare.com): the login flow
// redirects to github.com/login/oauth/authorize, whose captured request
// and every hidden-param variant got filed under the in-scope originating
// host and then SSRF/SQLi-tested against github.com.
func inScopeURL(matcher *scope.Matcher, rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	return matcher.Allowed(strings.ToLower(u.Hostname()))
}

// inScopeEndpoints drops any documented API endpoint whose RESOLVED URL
// points at an out-of-scope host. The eps list can pick up absolute
// third-party URLs (a JS-referenced endpoint on a CDN, a captured OAuth
// call to an SSO provider), and the documented-endpoint battery
// (massassign/nosqli/apibola/ratelimit/errordisclosure/...) must never
// send test traffic there -- same backstop as inScopeURL, applied once to
// the shared eps list so every consumer inherits it. An endpoint whose URL
// can't be resolved at all is dropped too (it can't be tested anyway).
func inScopeEndpoints(matcher *scope.Matcher, apiBaseURL string, eps []apischema.Endpoint) []apischema.Endpoint {
	var out []apischema.Endpoint
	for _, ep := range eps {
		if u, err := apischema.ResolveURL(apiBaseURL, ep); err == nil && inScopeURL(matcher, u) {
			out = append(out, ep)
		}
	}
	return out
}

func pageBelongsToHost(matcher *scope.Matcher, pageURL, host string) bool {
	u, err := url.Parse(pageURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if matcher.Allowed(h) {
		return true
	}
	return strings.TrimPrefix(h, "www.") == strings.TrimPrefix(strings.ToLower(host), "www.")
}

// detectEndpointMethodTimeout bounds each of the (up to 6) live probes
// detectEndpointMethod makes -- generous for a bare liveness-shaped
// request with no large body, while keeping a genuinely hung/firewalled
// target from stalling JS-endpoint discovery for every bare-constant
// URL it found.
const detectEndpointMethodTimeout = 8 * time.Second

// detectEndpointMethod probes rawURL with every common HTTP method and
// returns whichever one(s) produced a response genuinely UNLIKE the
// rest -- the same httpcheck.GroupSimilarCounts clustering this
// project already trusts to separate one real, distinct hit from a
// shared wildcard/soft-404 page (see its own doc comment), applied
// here to one endpoint's responses across different METHODS instead of
// across different PATHS. A framework's generic "no route answers this
// verb" fallback (Express's own catch-all page, a generic 404/405, a
// WAF block page, ...) answers IDENTICALLY for every method that
// doesn't actually match a real route, so those cluster together as
// the majority; a method a real handler actually implements stands
// apart with its own distinct response. Returns nil when every method
// clustered into the exact same group (genuinely indistinguishable --
// callers should keep reporting "UNKNOWN" rather than claim a specific
// method this couldn't actually tell apart from the rest), never a
// guess dressed up as an observation.
//
// Deliberately does NOT trust an OPTIONS request's own
// Access-Control-Allow-Methods header for this: found live (2026-10-08,
// OWASP Juice Shop) -- a blanket CORS middleware answers every single
// path (including ones that don't even exist, like a stray
// "/rest/admin" string constant that was never a real route at all)
// with the exact same "GET,HEAD,PUT,PATCH,POST,DELETE" list, which
// would make every bare-constant endpoint look like it supports every
// method, strictly worse than the honest "UNKNOWN" it replaces.
func detectEndpointMethod(ctx context.Context, client *http.Client, rawURL string) []string {
	if client == nil {
		return nil
	}
	// HEAD is deliberately excluded: per HTTP spec a HEAD response NEVER
	// carries a body even when the same route happily answers GET with
	// one -- found live (2026-10-08, Juice Shop): that structural
	// emptiness alone made HEAD look "distinct" via body comparison for
	// EVERY url tried, including a bare string constant ("/rest/admin")
	// that was never a real route under any method, which would have
	// confidently (and wrongly) reported it as HEAD-only.
	methods := []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
	var tried []string
	var lengths []int
	var bodies []string
	for _, m := range methods {
		reqCtx, cancel := context.WithTimeout(ctx, detectEndpointMethodTimeout)
		var bodyReader io.Reader
		if m == "POST" || m == "PUT" || m == "PATCH" {
			bodyReader = strings.NewReader("{}")
		}
		req, err := http.NewRequestWithContext(reqCtx, m, rawURL, bodyReader)
		if err != nil {
			cancel()
			continue
		}
		if bodyReader != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		resp.Body.Close()
		cancel()
		tried = append(tried, m)
		bodies = append(bodies, string(body))
		lengths = append(lengths, len(body))
	}
	if len(tried) < 2 {
		return nil
	}
	counts := httpcheck.GroupSimilarCounts(lengths, bodies)
	minCount := len(tried) + 1
	for _, c := range counts {
		if c < minCount {
			minCount = c
		}
	}
	if minCount == len(tried) {
		// Every single method landed in one shared cluster -- no
		// distinguishing signal at all.
		return nil
	}
	var distinguishing []string
	for i, c := range counts {
		if c == minCount {
			distinguishing = append(distinguishing, tried[i])
		}
	}
	return distinguishing
}

// pageTestSignature collapses a crawler trap -- a search/filter/
// "related results" form whose own result pages link back to itself
// with a different query VALUE each time (e.g. /support/search?term=X
// for thousands of distinct X) -- down to one real battery per
// distinct injectable SURFACE: every check in the formchecks battery
// injects its OWN payload into a param/field by NAME regardless of
// whatever value the crawler originally saw there, so same path + same
// set of query parameter NAMES is always the same surface to test.
//
// A hash-routed SPA (Angular/Vue/React Router in hash mode -- the exact
// same distinction routeAwareKey draws at the crawl-discovery level,
// see authcrawl/crawl.go) encodes its OWN path and query string
// entirely inside the URL FRAGMENT: u.Path/u.Query() only ever see the
// real server-side half, which is "/" with no query for EVERY route on
// a site like this. Without accounting for that, every hash-routed
// page on the whole host collapsed to the identical signature ("/?"),
// so only the first one processed ever got the real battery
// (ssti/reflectedxss/hpp/blindsqli/storedxss/hostheader/...) -- every
// other route, no matter how different, was skipped as a "duplicate"
// of it. Found live (2026-10-07): a Juice Shop scan's entire
// formchecks battery ran on effectively ONE page for the whole site
// this way. A real (non-fragment) query string is unaffected --
// u.Query() already ignores the fragment on its own.
func pageTestSignature(pageURL string) string {
	u, err := url.Parse(pageURL)
	if err != nil {
		return pageURL
	}
	path := u.Path
	query := u.Query()
	if strings.HasPrefix(u.Fragment, "/") {
		fragPath := u.Fragment
		if i := strings.IndexByte(fragPath, '?'); i >= 0 {
			if fq, qerr := url.ParseQuery(fragPath[i+1:]); qerr == nil {
				query = fq
			}
			fragPath = fragPath[:i]
		} else {
			query = url.Values{}
		}
		path = path + "#" + fragPath
	}
	names := make([]string, 0, len(query))
	for name := range query {
		names = append(names, name)
	}
	sort.Strings(names)
	return path + "?" + strings.Join(names, ",")
}

// formFieldFingerprint summarizes which form fields a page actually has
// -- sorted, deduplicated input names across every form on the page,
// joined into one comparable string ("" when the page has no form
// field at all). Used alongside pageTestSignature (path+query-param-
// NAMES) to decide whether two pages sharing that signature are really
// the same testable surface: a query-parameter-only signature match is
// NOT enough when the page's own form can be present on one instance
// and absent (or different) on another sharing the identical parameter
// names -- found live, 2026-10-12, sipower.us: a product page's own
// "contact about this product" inquiry form (with a real reflected-XSS
// vulnerability) only renders for some product ids, not others, so
// whichever id the crawler happened to reach first for the shared
// "/?id" signature silently decided the fate of every other id sharing
// it.
func formFieldFingerprint(forms []htmlform.Form) string {
	seen := map[string]bool{}
	var names []string
	for _, f := range forms {
		for _, in := range f.Inputs {
			if in.Name == "" || seen[in.Name] {
				continue
			}
			seen[in.Name] = true
			names = append(names, in.Name)
		}
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

// formsToQueryURLs is formQueryURLs' shared core, taking already-parsed
// forms so a caller with forms from somewhere other than static HTML --
// authcrawl.RenderedForms, extracting from a live browser tab's
// rendered DOM -- can reuse the exact same query-string synthesis
// instead of duplicating it.
func formsToQueryURLs(pageURL string, forms []htmlform.Form) []string {
	var out []string
	for _, form := range forms {
		actionURL, err := form.ResolveAction(pageURL)
		if err != nil {
			continue
		}
		vals := url.Values{}
		var hasFuzzable bool
		for _, in := range form.Inputs {
			switch in.Type {
			case "submit", "button", "reset", "file", "image":
				continue
			case "hidden":
				if in.Value != "" {
					vals.Set(in.Name, in.Value)
				}
			default:
				vals.Set(in.Name, "1")
				hasFuzzable = true
			}
		}
		if !hasFuzzable {
			continue // nothing but hidden/button fields -- no point fuzzing this one
		}
		u, err := url.Parse(actionURL)
		if err != nil {
			continue
		}
		// A hash-routed SPA form has no real <form action> (Angular/
		// Vue/React Router apps almost never use native HTML form
		// submission), so ResolveAction above defaulted actionURL to
		// pageURL itself, fragment included. That router only ever
		// reads params from location.hash, never location.search --
		// setting u.RawQuery here (the real, pre-fragment query
		// component) builds a URL whose synthesized values the app
		// itself can never see: it just reloads the SAME route with
		// nothing to read, the params silently stripped before
		// Angular's own queryParams ever sees them. Found live
		// (2026-10-07, Juice Shop): exactly this happened for the
		// #/contact feedback form's synthesized URL, which came back
		// as "https://host/?field=1#/contact" instead of
		// "https://host/#/contact?field=1". When the fragment is
		// route-shaped, fold the synthesized query into IT instead
		// (replacing any query the fragment already had), matching
		// where a real browser navigation would actually put it.
		if strings.HasPrefix(u.Fragment, "/") {
			fragPath := u.Fragment
			if i := strings.IndexByte(fragPath, '?'); i >= 0 {
				fragPath = fragPath[:i]
			}
			u.Fragment = fragPath + "?" + vals.Encode()
			u.RawQuery = ""
		} else {
			u.RawQuery = vals.Encode()
		}
		out = append(out, u.String())
	}
	return out
}
