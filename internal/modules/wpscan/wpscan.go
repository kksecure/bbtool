// Package wpscan wraps the `wpscan` binary to run WPScan's own
// Vulnerability-Database-backed enumeration (users, config backups,
// database exports, vulnerable plugins/themes, timthumbs) against hosts
// already fingerprinted as running WordPress.
package wpscan

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"time"

	"bbtool/internal/httpcheck"
	"bbtool/internal/httpproxy"
	"bbtool/internal/procutil"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

// ErrNotInstalled is returned when the wpscan binary isn't on PATH.
var ErrNotInstalled = fmt.Errorf("wpscan: binary not found on PATH")

// Available reports whether the wpscan binary is installed.
func Available() bool {
	_, err := exec.LookPath("wpscan")
	return err == nil
}

var apiToken string

// Configure sets the WPScan Vulnerability Database API token used by
// every Scan call. Intended to be called once at startup (main.go) from
// the BBTOOL_WPSCAN_API_TOKEN env var, so the token never needs to be
// hardcoded into source. wpscan still runs without one -- it just won't
// return vulnerability data, only enumeration (users/backups/etc).
func Configure(token string) {
	apiToken = strings.TrimSpace(token)
}

// TokenConfigured reports whether an API token was set, for startup
// logging -- without one, Scan still enumerates every installed plugin/
// theme (via "ap"/"at", see Scan's args), but none of them get annotated
// with real CVE data, since that lookup is the WPScan Vulnerability
// Database API's job.
func TokenConfigured() bool { return apiToken != "" }

const (
	SeverityInfo     = "info"
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Finding titles that VerifyFindings may downgrade when a re-fetch proves
// the reported file is no longer actually exposed -- kept as constants so
// processLine (which produces them) and VerifyFindings (which recognizes
// them) can never drift out of sync.
const (
	titleConfigBackup = "Exposed WordPress configuration backup"
	titleDBExport     = "Exposed WordPress database export"
)

// Finding is a single wpscan result: either a known vulnerability
// matched against a detected WordPress core/plugin/theme/timthumb
// version, or an exposure/enumeration finding (username, config backup,
// database export, or other "interesting" detection).
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	// RawRequest and Exploited are never set by processLine itself --
	// wpscan is an external Ruby process with its own HTTP client
	// (curl/typhoeus-backed), so bbtool never sees the actual request
	// bytes wpscan sent. VerifyFindings fills these in afterward with a
	// real, independent fetch of the same URL wpscan already reported.
	RawRequest string
	Exploited  bool
}

// ---- wpscan `--format jsonl` line schema (subset actually consumed) ----
//
// wpscan's jsonl formatter streams one self-contained JSON object per
// section as the scan progresses (see app/formatters/jsonl.rb); each
// line carries only the top-level key(s) for whatever it just rendered
// (e.g. {"target_url": "..."} , {"plugins": {...}}, {"users": {...}}).
// The struct below is deliberately permissive -- every field is optional
// and most lines will only populate one of them.

type cvss struct {
	Severity string `json:"severity"`
}

type vulnerability struct {
	Title      string              `json:"title"`
	FixedIn    string              `json:"fixed_in"`
	Cvss       *cvss               `json:"cvss"`
	References map[string][]string `json:"references"`
}

type versionBlock struct {
	Number          string          `json:"number"`
	Vulnerabilities []vulnerability `json:"vulnerabilities"`
}

// item covers the fields shared by plugins, themes, and the main theme
// (all rendered via the `@wp_item` + `@finding` partials).
type item struct {
	Slug            string          `json:"slug"`
	Location        string          `json:"location"`
	Vulnerabilities []vulnerability `json:"vulnerabilities"`
	Version         *versionBlock   `json:"version"`
}

type timthumbEntry struct {
	Vulnerabilities []vulnerability `json:"vulnerabilities"`
	Version         *versionBlock   `json:"version"`
}

type interestingFinding struct {
	URL  string `json:"url"`
	ToS  string `json:"to_s"`
	Type string `json:"type"`
}

type wpLine struct {
	TargetURL string `json:"target_url"`

	// ScanAborted is set when wpscan bails out before/during the scan.
	// Scan's own args use "ap,at" specifically to avoid the most common
	// cause (the API-token-required check that only fires for "vp"/"vt" --
	// see the comment on Scan's args), so this should now be rare in
	// practice, but any other abort reason wpscan reports (e.g. an
	// invalid/expired --api-token rejected by the WPScan API) still lands
	// here. This is a real, actionable message from wpscan itself, so Scan
	// surfaces it verbatim instead of the generic wrapped exit-status
	// error.
	ScanAborted string `json:"scan_aborted"`

	Version   *versionBlock            `json:"version"`
	MainTheme *item                    `json:"main_theme"`
	Plugins   map[string]item          `json:"plugins"`
	Themes    map[string]item          `json:"themes"`
	Timthumbs map[string]timthumbEntry `json:"timthumbs"`

	// Plugin/Theme/User (singular) are wpscan's PER-ITEM streamed
	// events -- confirmed live (2026-09-14) and against wpscan 4.1.0's
	// own source (app/controllers/enumeration/enum_methods.rb's
	// enum_wp_items/enum_users, app/views/json/enumeration/plugin.erb
	// etc.): wpscan's `--stream` option (its OWN default, "Default:
	// true" per `--hh` -- no flag change needed here at all) makes it
	// emit one `{"plugin": {slug: {...}}}` / `{"theme": {...}}` /
	// `{"user": {...}}` line PER ITEM as each is confirmed found, then
	// a closing `{"notice": "N plugin(s) Identified."}` line once that
	// category finishes -- and, critically, this ENTIRELY REPLACES the
	// batched Plugins/Themes/Users (plural) line above for that
	// category; wpscan's own finalize_wp_items_output only ever renders
	// one or the other, never both. Before this fix, bbtool's parser
	// only recognized the plural batched keys, which simply never
	// arrive while streaming is active (the default) -- so every
	// plugin/theme/user finding, and every piece of enumeration
	// progress for those categories, was silently dropped in
	// production, not just missing verbose logging. This is additive:
	// the plural fields above are left in place unchanged, so a wpscan
	// version/config that DOES batch (an old binary predating --stream,
	// or a future --no-stream) still works exactly as before.
	Plugin map[string]item     `json:"plugin"`
	Theme  map[string]item     `json:"theme"`
	User   map[string]struct{} `json:"user"`

	// Notice carries wpscan's own per-category completion summary (e.g.
	// "23 plugin(s) Identified.", "No themes Found.") -- unlike its
	// "@info" progress banners ("Enumerating Users..."), which are
	// hard-gated to the human-facing cli format only (see runOnce's own
	// doc comment), @notice output is NOT format-gated and fires
	// whenever streaming is active, in jsonl exactly as in cli.
	Notice string `json:"notice"`

	// config_backups/db_exports carry no vulnerability data -- their
	// content doesn't matter, only that the URL (the map key) exists.
	ConfigBackups map[string]json.RawMessage `json:"config_backups"`
	DbExports     map[string]json.RawMessage `json:"db_exports"`

	Users map[string]struct{} `json:"users"`

	InterestingFindings []interestingFinding `json:"interesting_findings"`

	// StopTime/Elapsed/RequestsDone/CachedRequests are wpscan's own
	// final run-summary line (top-level keys, not nested) -- StopTime's
	// presence (a pointer, so absence is distinguishable from a
	// legitimate zero) marks this as that closing line.
	StopTime       *int64   `json:"stop_time"`
	Elapsed        *float64 `json:"elapsed"`
	RequestsDone   *int     `json:"requests_done"`
	CachedRequests *int     `json:"cached_requests"`
}

// Scan runs wpscan against targetURL and returns every finding it
// surfaces. onEvent, if non-nil, is called with a short human-readable
// line for progress logging as results stream in. Scan blocks until
// wpscan exits or ctx is cancelled.
//
// skipVulnerableOnly, if true, skips the vp/vt (vulnerable-only, API-
// token-backed) attempt entirely and goes straight to the ap/at full-
// wordlist mode -- set this once an EARLIER host in the same scan run
// already reported vulnerableOnlyFailed=true. Without it, a scan
// against several WordPress hosts repeats the exact same doomed vp/vt
// attempt (and its own multi-minute wait for wpscan's own API-call
// timeout) on every single host after the very first one exhausts the
// WPScan API's small daily quota (25 requests/day on the free tier) --
// found live: a real scan against two WordPress hosts where the first
// host's quota exhaustion meant the second was ALWAYS going to hit the
// identical abort, but tried anyway and wasted the time to fail again
// before falling back.
//
// vulnerableOnlyFailed reports whether THIS call attempted vp/vt mode
// and it aborted (for any reason -- quota exhausted, an invalid/
// expired token, ...) -- the caller should latch skipVulnerableOnly to
// true for every subsequent host once this comes back true, since
// nothing about the token or quota changes between hosts within one
// scan run. False whenever skipVulnerableOnly was already true (vp/vt
// was never attempted) or no token is configured at all.
//
// wpscan's own "the target has a vulnerability" exit code (5, see
// CMSScanner's exit_code.rb) is the expected outcome whenever findings
// exist and is not treated as an error here -- only a real CLI/scan
// error (exit 1/3/4) is.
// shouldUseVulnerableOnly is Scan's own decision of which mode to
// attempt, split out so it's directly testable without shelling out to
// the real binary: vp/vt is only ever worth trying when a token is
// actually configured AND no earlier host in this scan run already
// proved it's not going to work (skipVulnerableOnly).
func shouldUseVulnerableOnly(skipVulnerableOnly bool) bool {
	return apiToken != "" && !skipVulnerableOnly
}

func Scan(ctx context.Context, targetURL string, skipVulnerableOnly bool, onEvent func(string)) (findings []Finding, vulnerableOnlyFailed bool, err error) {
	if !Available() {
		return nil, false, ErrNotInstalled
	}

	usingVulnerableOnly := shouldUseVulnerableOnly(skipVulnerableOnly)
	args := buildArgsWithoutToken(ctx, targetURL)
	if usingVulnerableOnly {
		args = buildArgs(ctx, targetURL)
	}
	var abortReason string
	var waitErr error
	var seenTarget bool
	findings, abortReason, waitErr, seenTarget = runOnce(ctx, targetURL, args, onEvent)

	// A vp/vt run aborts if the configured token turns out to be
	// invalid/expired -- confirmed live, a bad token gets its own
	// distinct abort reason ("Unable to connect to the WPScan API...
	// 401"), not silent success. Falling back to the ap/at wordlist
	// (which needs no token at all) means an expired token degrades
	// this scan to "slower, no CVE annotations" instead of "nothing
	// enumerated at all".
	if abortReason != "" && usingVulnerableOnly {
		vulnerableOnlyFailed = true
		if onEvent != nil {
			onEvent("vulnerable-only enumeration aborted (" + abortReason + ") -- falling back to the full all-plugins/all-themes wordlist, which doesn't need a working token")
		}
		fallbackArgs := buildArgsWithoutToken(ctx, targetURL)
		findings, abortReason, waitErr, seenTarget = runOnce(ctx, targetURL, fallbackArgs, onEvent)
	}

	if ctx.Err() != nil {
		return findings, vulnerableOnlyFailed, ctx.Err()
	}
	if waitErr == nil {
		return findings, vulnerableOnlyFailed, nil
	}
	if abortReason != "" {
		return findings, vulnerableOnlyFailed, fmt.Errorf("wpscan: %s", abortReason)
	}
	if exitErr, ok := waitErr.(*exec.ExitError); ok && exitErr.ExitCode() == 5 {
		// CMSScanner::ExitCode::VULNERABLE -- the target has at least one
		// vulnerability. That's a successful scan, not a failure.
		return findings, vulnerableOnlyFailed, nil
	}
	if !seenTarget {
		return findings, vulnerableOnlyFailed, fmt.Errorf("wpscan: %w", waitErr)
	}
	// Streamed some real output before erroring out (e.g. a late network
	// blip) -- surface what was found rather than discarding it.
	return findings, vulnerableOnlyFailed, fmt.Errorf("wpscan: exited with an error after producing output: %w", waitErr)
}

// maxWPScanVerifyFetches bounds how many distinct URLs VerifyFindings
// independently re-fetches per host -- wpscan can report hundreds of
// plugin/theme vulnerability matches, but many share the same handful
// of location URLs (a plugin's own directory), so this is a safety
// backstop on distinct URLs actually fetched, not a per-finding limit.
const maxWPScanVerifyFetches = 60

func verifyClient(ctx context.Context) *http.Client {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(ctx, transport)
	return &http.Client{Timeout: 15 * time.Second, Transport: ratelimit.WrapTransport(ctx, transport)}
}

// VerifyFindings independently re-fetches every distinct URL among
// findings (bounded to maxWPScanVerifyFetches, deduped so a URL shared
// by many plugin/theme matches is only ever fetched once) using
// bbtool's own HTTP client, so every finding with a URL gets a real,
// replayable raw request for "Send to Repeater" -- wpscan's own
// internal request is never visible to bbtool, since it runs as a
// separate process with its own (curl/typhoeus-backed) HTTP client.
// Whenever the live content is confirmed genuinely sensitive (the same
// httpcheck.ClassifySensitiveContent check sensitive-file/fuzz findings
// elsewhere in this project already use -- a real config-backup/
// database-export/credential match, not a bare keyword), the finding is
// additionally upgraded to Exploited: true with real evidence. A plain
// CVE-version match or recon finding (username enumeration, xmlrpc/
// wp-cron reachability, ...) whose content doesn't match anything
// secret-shaped keeps whatever severity wpscan/processLine already gave
// it -- there's nothing further to safely confirm for those without
// guessing (wpscan's own version-matching is fingerprint-based, not an
// active exploit).
func VerifyFindings(ctx context.Context, findings []Finding) []Finding {
	client := verifyClient(ctx)
	type verified struct {
		rawReq    string
		exploited bool
		evidence  string
		// stale is set only when the live content was NOT secret-shaped
		// AND the re-fetch shows the reported file is no longer actually
		// there (a 404/soft-404, a redirect away, or a WAF/block page).
		// It is acted on only for config-backup/db-export findings (see
		// isDowngradableExposure) -- a confirmed secret is never stale.
		stale bool
	}
	cache := map[string]verified{}
	fetched := 0

	out := make([]Finding, len(findings))
	copy(out, findings)
	for i, f := range out {
		if f.URL == "" || ctx.Err() != nil {
			continue
		}
		v, have := cache[f.URL]
		if !have {
			if fetched >= maxWPScanVerifyFetches {
				continue
			}
			fetched++
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
			if err != nil {
				continue
			}
			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			resp.Body.Close()
			finalURL := f.URL
			if resp.Request != nil && resp.Request.URL != nil {
				finalURL = resp.Request.URL.String()
			}
			v = verified{rawReq: rawreq.Capture(req)}
			if match, ok := httpcheck.ClassifySensitiveContent(string(body)); ok {
				if match.Unconfirmed {
					// See SensitiveContentMatch.Unconfirmed's own doc
					// comment -- an ID-only fragment, not a confirmed
					// exploit; note it without marking Exploited.
					v.evidence = fmt.Sprintf("Possible %s in response body (unconfirmed, ID only -- not live-verifiable): %q", match.Kind, match.Snippet)
				} else {
					v.exploited = true
					v.evidence = fmt.Sprintf("Live-verified: confirmed %s in response body: %q", match.Kind, match.Snippet)
				}
			} else {
				// Nothing secret-shaped came back. If this is also a
				// vanished/soft-404/redirected/blocked response, the
				// originally-reported exposure is stale -- flag it so a
				// config-backup/db-export High isn't persisted on a file
				// that is no longer served.
				v.stale = looksStaleExposure(resp.StatusCode, f.URL, finalURL, string(body))
			}
			cache[f.URL] = v
		}
		out[i].RawRequest = v.rawReq
		if v.exploited {
			out[i].Exploited = true
		}
		if v.evidence != "" {
			if out[i].Evidence != "" {
				out[i].Evidence += "\n\n" + v.evidence
			} else {
				out[i].Evidence = v.evidence
			}
		}
		if v.stale && isDowngradableExposure(out[i]) {
			out[i] = downgradeStaleExposure(out[i])
		}
	}
	return out
}

// looksStaleExposure reports whether a re-fetch of a URL that wpscan
// reported as an exposed config-backup/db-export shows the file is no
// longer actually served there -- a hard 404/410, a 5xx, a redirect to a
// different path/host (RedirectedAway: the server is bouncing the request
// elsewhere, so the file itself isn't there), or a WAF/edge block or
// client-side-redirect interstitial standing in for real content. A 200
// with genuine content, or a 401/403 (the file exists but is now
// protected), is NOT treated as stale here. status == 0 (the fetch itself
// failed) is never treated as stale -- a transient network error must not
// silently drop a real finding. The same httpcheck guards every other
// content-discovery prober in this project already relies on.
func looksStaleExposure(status int, requestedURL, finalURL, body string) bool {
	if status == 0 {
		return false // couldn't fetch -- don't guess the file is gone
	}
	if status == 404 || status == 410 || status >= 500 {
		return true
	}
	if httpcheck.RedirectedAway(requestedURL, finalURL) && !httpcheck.PathIsLoginShaped(requestedURL) {
		return true
	}
	if httpcheck.LooksLikeBlockPage(body) || httpcheck.LooksLikeClientRedirect(body) {
		return true
	}
	return false
}

// isDowngradableExposure reports whether a finding is one of the
// re-verifiable exposure classes (config backup / database export) whose
// High severity should not survive a re-fetch proving the file is gone.
// CVE/version-fingerprint findings and recon findings are deliberately
// excluded -- there's nothing to re-verify for those by fetching a URL.
func isDowngradableExposure(f Finding) bool {
	return f.Title == titleConfigBackup || f.Title == titleDBExport
}

// downgradeStaleExposure rewrites a config-backup/db-export finding whose
// re-fetch proved it's no longer served: dropped to Info, retitled, and
// annotated, instead of persisting at High on a stale wpscan report.
func downgradeStaleExposure(f Finding) Finding {
	f.Severity = SeverityInfo
	f.Title = f.Title + " (stale -- no longer accessible)"
	note := "Re-verification by bbtool found this URL no longer serves the backup/export (404/soft-404, redirect away, or a block page), so it is downgraded from High: the file wpscan reported is not currently exposed."
	if f.Evidence != "" {
		f.Evidence += "\n\n" + note
	} else {
		f.Evidence = note
	}
	return f
}

// runOnce runs wpscan once with args and streams its jsonl output into
// findings, same as Scan used to do inline -- split out so Scan can
// retry once with a different arg set (the vp/vt-aborted-due-to-bad-
// token fallback above) without duplicating the streaming loop.
func runOnce(ctx context.Context, targetURL string, args []string, onEvent func(string)) (findings []Finding, abortReason string, waitErr error, seenTarget bool) {
	cmd := exec.CommandContext(ctx, "wpscan", args...)
	procutil.KillTree(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, "", fmt.Errorf("wpscan: stdout pipe: %w", err), false
	}
	cmd.Stderr = nil // wpscan writes progress bars/banner noise to stderr; ignore it

	if err := cmd.Start(); err != nil {
		return nil, "", fmt.Errorf("wpscan: start: %w", err), false
	}
	if onEvent != nil {
		// wpscan's own progress bar/status notices are only emitted in its
		// human-facing "cli" format (see CMSScanner::Formatter::Base#user_interaction?,
		// which is hard-gated on format == "cli") -- in --format jsonl mode
		// there is no per-item ("plugin 142/900") signal available at all,
		// so this upfront message is the only warning the caller gets
		// before a long silent stretch.
		onEvent("started -- enumerating plugins first (aggressive mode checks a large slug list against the target, usually the slowest step)")
	}

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 8*1024*1024) // a plugins/users line can be large on a big install
	for scanner.Scan() {
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" {
			continue
		}
		var ln wpLine
		if err := json.Unmarshal([]byte(raw), &ln); err != nil {
			continue // skip unparsable lines rather than aborting the whole scan
		}

		if ln.ScanAborted != "" {
			abortReason = ln.ScanAborted
			if onEvent != nil {
				onEvent("aborted: " + abortReason)
			}
		}

		lineFindings, sawTarget := processLine(ln, targetURL, onEvent)
		findings = append(findings, lineFindings...)
		if sawTarget {
			seenTarget = true
		}
	}

	waitErr = cmd.Wait()
	return findings, abortReason, waitErr, seenTarget
}

// buildArgs constructs wpscan's CLI arguments for targetURL. Split out
// from Scan so the exact flag set can be asserted directly in a test
// without needing the real wpscan binary.
func buildArgs(ctx context.Context, targetURL string) []string {
	// Which slug list to enumerate depends on whether an API token is
	// configured -- confirmed with three live runs against the real
	// wpscan binary, not just its source:
	//   - No token: "vp,vt" (vulnerable-only) makes
	//     Controller::Enumeration#before_scan unconditionally raise
	//     ApiTokenRequiredForVulnerableEnumeration and ABORT THE ENTIRE
	//     SCAN -- confirmed live, a bare `--enumerate u,cb,vp,vt,tt,dbe`
	//     run with no token produced a single scan_aborted line and
	//     nothing else. So without a token, "ap,at" (all plugins/themes,
	//     DB::Plugins.all_slugs / DB::Themes.all_slugs) is the only way
	//     to get any real enumeration at all -- slower (it's a much
	//     bigger wordlist), but at least something comes back.
	//   - A token IS configured (this tool's whole reason to want one):
	//     "vp,vt" walks ONLY DB::Plugins.vulnerable_slugs /
	//     DB::Themes.vulnerable_slugs -- every slug that has EVER had a
	//     published CVE -- instead of every known slug (900+, confirmed
	//     against the real WPScan Vulnerability Database's slug count).
	//     That's both dramatically faster (confirmed live: the full
	//     "ap" sweep took ~4 minutes / 130,000+ requests against a
	//     single idle LOCAL target with zero added latency -- a real
	//     remote target would take far longer, and this tool has no
	//     per-target timeout on the wpscan phase at all) and more
	//     directly what a configured token is FOR: annotating real
	//     matches with CVE data, which "ap,at" also does today but only
	//     after wading through hundreds of non-vulnerable slugs first.
	//     Confirmed live that an invalid token gets a DIFFERENT abort
	//     ("Unable to connect to the WPScan API... 401") rather than
	//     silently proceeding -- wpscan validates the token against the
	//     live API before an enumeration that needs it, it doesn't just
	//     check that some string was passed.
	return buildArgsFor(ctx, targetURL, apiToken != "")
}

// buildArgsWithoutToken forces the ap,at (all-slugs) wordlist and omits
// --api-token regardless of whether one is configured -- Scan's
// fallback path when a vp/vt attempt aborted because the configured
// token turned out to be invalid/expired.
func buildArgsWithoutToken(ctx context.Context, targetURL string) []string {
	return buildArgsFor(ctx, targetURL, false)
}

func buildArgsFor(ctx context.Context, targetURL string, useToken bool) []string {
	enumerate := "u,cb,ap,at,tt,dbe"
	if useToken {
		enumerate = "u,cb,vp,vt,tt,dbe"
	}
	args := []string{
		"--url", targetURL,
		"--random-user-agent",
		"--force",
		"--enumerate", enumerate,
		"--plugins-detection", "aggressive",
		// --plugins-version-detection MUST be "mixed" (wpscan's own
		// default), never "aggressive". cms_scanner's finder modes are
		// exclusive: "aggressive" runs ONLY the aggressive version
		// finders (readme.txt / changelog probes) and skips every
		// passive one, incl. the homepage "?ver=" Query Parameter
		// finder. Confirmed live 2026-12-16 on genesis-tec.com, whose
		// /wp-content/plugins/<any-slug>/readme.txt answers a blanket
		// 403 (even for a made-up slug): "aggressive" identified ZERO
		// plugin versions, "mixed" identified elementor 4.4.3 via Query
		// Parameter (Passive Detection). With no version, wpscan's
		// WpItem#vulnerable_to? returns true for EVERY vulnerability the
		// plugin ever had -- that run produced 425 bogus CVE findings.
		"--plugins-version-detection", "mixed",
		"--ignore-main-redirect",
		"--format", "jsonl",
		"--no-banner",
	}
	if useToken {
		args = append(args, "--api-token", apiToken)
	}
	if proxyURL := httpproxy.ToolProxyURL(ctx, "wpscan"); proxyURL != "" {
		// --disable-tls-checks avoids wpscan (curl/typhoeus-backed)
		// refusing an HTTPS target because it doesn't trust Burp's own
		// interception CA -- the same InsecureSkipVerify tradeoff every
		// other bbtool HTTP client already makes for recon/exploitation
		// traffic, see internal/httpproxy's doc comment.
		args = append(args, "--proxy", proxyURL, "--disable-tls-checks")
	}
	return args
}

// processLine converts one already-parsed jsonl line into findings, and
// reports whether the line carried the target_url field (used by Scan to
// tell "wpscan never even started" apart from "wpscan started, then
// errored out after producing real output"). Split out from Scan's
// stdout loop so it can be unit tested against fixture JSON without
// needing the wpscan binary itself.
func processLine(ln wpLine, targetURL string, onEvent func(string)) (findings []Finding, sawTarget bool) {
	// emit is a nil-safe onEvent wrapper so the category handlers below
	// don't each need their own "if onEvent != nil" guard.
	emit := func(msg string) {
		if onEvent != nil {
			onEvent(msg)
		}
	}

	if ln.TargetURL != "" {
		sawTarget = true
		emit("scanning " + ln.TargetURL)
	}

	// Each category below arrives as exactly one jsonl line, once wpscan
	// finishes that whole category -- there's no finer-grained per-item
	// progress available from wpscan itself in jsonl mode (its progress
	// bar/status notices are hardcoded to the human-facing "cli" format
	// only). Every arrival is therefore reported, including a zero-result
	// category, so silence in the log always means "still working",
	// never "forgot to report".
	if ln.Version != nil {
		emit(fmt.Sprintf("WordPress core version %s identified", ln.Version.Number))
		findings = append(findings, vulnFindings("WordPress core "+ln.Version.Number, ln.Version.Vulnerabilities, targetURL)...)
	}
	if ln.MainTheme != nil {
		emit("active theme identified: " + ln.MainTheme.Slug)
		findings = append(findings, itemFindings("theme", *ln.MainTheme, targetURL)...)
	}
	if ln.Plugins != nil {
		emit(fmt.Sprintf("plugin enumeration finished: %d found -- now checking themes", len(ln.Plugins)))
		for _, p := range ln.Plugins {
			findings = append(findings, itemFindings("plugin", p, targetURL)...)
		}
	}
	// Streamed per-item arrival (see wpLine.Plugin's doc comment) --
	// mutually exclusive with ln.Plugins above, never both on the same
	// run: this is what actually fires while wpscan's long plugin sweep
	// is still running, giving real-time "found" events instead of dead
	// silence until the whole category completes.
	for _, p := range ln.Plugin {
		emit("plugin found: " + p.Slug + versionSuffix(p.Version))
		findings = append(findings, itemFindings("plugin", p, targetURL)...)
	}
	if ln.Themes != nil {
		emit(fmt.Sprintf("theme enumeration finished: %d found -- now checking timthumb scripts", len(ln.Themes)))
		for _, th := range ln.Themes {
			findings = append(findings, itemFindings("theme", th, targetURL)...)
		}
	}
	for _, th := range ln.Theme {
		emit("theme found: " + th.Slug + versionSuffix(th.Version))
		findings = append(findings, itemFindings("theme", th, targetURL)...)
	}
	if ln.Timthumbs != nil {
		emit(fmt.Sprintf("timthumb check finished: %d found -- now checking config backups", len(ln.Timthumbs)))
		for url, tt := range ln.Timthumbs {
			f := vulnFindings("timthumb script", tt.Vulnerabilities, url)
			if tt.Version != nil {
				f = append(f, vulnFindings(fmt.Sprintf("timthumb script version %s", tt.Version.Number), tt.Version.Vulnerabilities, url)...)
			}
			if len(f) == 0 {
				// No specific matched CVE, but timthumb scripts have a
				// long history of critical, mass-exploited RCEs -- worth
				// flagging even without a version-specific confirmation.
				f = append(f, Finding{
					Title:    "Timthumb script detected",
					Severity: SeverityMedium,
					Description: "A timthumb.php (or similar image-resizing) script was detected. These scripts have a " +
						"long history of critical RCE vulnerabilities; confirm the installed version isn't one of them.",
					URL: url,
				})
			}
			findings = append(findings, f...)
			emit("timthumb script found: " + url)
		}
	}
	if ln.ConfigBackups != nil {
		emit(fmt.Sprintf("config backup check finished: %d found -- now checking database exports", len(ln.ConfigBackups)))
		for url := range ln.ConfigBackups {
			findings = append(findings, Finding{
				Title:    titleConfigBackup,
				Severity: SeverityHigh,
				Description: "wpscan found a publicly accessible backup of wp-config.php (or similar), which " +
					"typically contains database credentials and secret keys.",
				URL: url,
			})
			emit("config backup found: " + url)
		}
	}
	if ln.DbExports != nil {
		emit(fmt.Sprintf("database export check finished: %d found -- now enumerating users", len(ln.DbExports)))
		for url := range ln.DbExports {
			findings = append(findings, Finding{
				Title:       titleDBExport,
				Severity:    SeverityHigh,
				Description: "wpscan found a publicly accessible database export/dump file.",
				URL:         url,
			})
			emit("database export found: " + url)
		}
	}
	if ln.Users != nil {
		emit(fmt.Sprintf("user enumeration finished: %d found", len(ln.Users)))
		for username := range ln.Users {
			findings = append(findings, userFinding(username, targetURL))
			emit("username enumerated: " + username)
		}
	}
	for username := range ln.User {
		findings = append(findings, userFinding(username, targetURL))
		emit("username enumerated: " + username)
	}
	if ln.Notice != "" {
		// wpscan's own per-category completion tally ("23 plugin(s)
		// Identified.", "No themes Found.") -- see wpLine.Notice's doc
		// comment. Real signal from wpscan itself, not synthesized.
		emit(ln.Notice)
	}
	if ln.StopTime != nil {
		msg := "wpscan finished"
		if ln.RequestsDone != nil {
			msg += fmt.Sprintf(": %d requests", *ln.RequestsDone)
			if ln.CachedRequests != nil && *ln.CachedRequests > 0 {
				msg += fmt.Sprintf(" (%d cached)", *ln.CachedRequests)
			}
		}
		if ln.Elapsed != nil {
			msg += fmt.Sprintf(", %.0fs elapsed", *ln.Elapsed)
		}
		emit(msg)
	}
	for _, f := range ln.InterestingFindings {
		findings = append(findings, Finding{
			Title:       "WordPress recon finding: " + f.Type,
			Severity:    SeverityInfo,
			Description: f.ToS,
			URL:         f.URL,
		})
	}
	return findings, sawTarget
}

// userFinding builds the standard "username enumerated" Finding --
// shared by the batched (ln.Users) and streamed per-item (ln.User)
// paths above, which otherwise duplicated this construction verbatim.
func userFinding(username, targetURL string) Finding {
	return Finding{
		Title:    "WordPress username enumerated: " + username,
		Severity: SeverityInfo,
		Description: "wpscan enumerated a valid WordPress username. Usernames aren't secret, but this " +
			"narrows credential-stuffing/brute-force targets, especially combined with any missing login " +
			"rate-limiting.",
		URL: targetURL,
	}
}

// versionSuffix formats a detected item version for a live "found:"
// event, or "" when wpscan hasn't identified one (a low-confidence
// existence-only match).
func versionSuffix(v *versionBlock) string {
	if v == nil || v.Number == "" {
		return ""
	}
	return " (version " + v.Number + ")"
}

func itemFindings(kind string, it item, targetURL string) []Finding {
	location := it.Location
	if location == "" {
		location = targetURL
	}
	subject := fmt.Sprintf("%s %q", kind, it.Slug)

	if it.Version == nil || strings.TrimSpace(it.Version.Number) == "" {
		return unknownVersionFindings(kind, subject, it, location)
	}

	out := vulnFindings(subject, it.Vulnerabilities, location)
	out = append(out, vulnFindings(fmt.Sprintf("%s version %s", subject, it.Version.Number), it.Version.Vulnerabilities, location)...)
	return out
}

// unknownVersionFindings handles a plugin/theme whose version wpscan
// could NOT determine. wpscan's own WpItem#vulnerable_to? does
// `return true unless version`, so in that case it lists EVERY
// vulnerability the slug has ever had, regardless of what's installed --
// a fully patched plugin then shows its whole CVE history. None of those
// are version-matched, so none may become a vulnerability finding
// (FP-by-design). Instead: one Info finding saying the plugin exists,
// its version is unknown, and how many historical advisories were NOT
// checked against it -- so a human can verify the real version by hand.
// The description deliberately does NOT start with "wpscan matched a
// known vulnerability against", so scan.go's auto-exploit hook skips it.
func unknownVersionFindings(kind, subject string, it item, location string) []Finding {
	vulns := it.Vulnerabilities
	if it.Version != nil {
		vulns = append(append([]vulnerability(nil), vulns...), it.Version.Vulnerabilities...)
	}
	if len(vulns) == 0 {
		return nil
	}
	const maxListed = 15
	var titles []string
	for i, v := range vulns {
		if i == maxListed {
			titles = append(titles, fmt.Sprintf("... and %d more", len(vulns)-maxListed))
			break
		}
		t := v.Title
		if v.FixedIn != "" {
			t += " (fixed in " + v.FixedIn + ")"
		}
		titles = append(titles, "- "+t)
	}
	var ev []string
	for _, v := range vulns {
		if e := referenceEvidence(v.References); e != "" {
			ev = append(ev, e)
		}
	}
	return []Finding{{
		Title:    fmt.Sprintf("WordPress %s detected, version unknown: %s", kind, it.Slug),
		Severity: SeverityInfo,
		Description: fmt.Sprintf("wpscan detected %s but could not determine its installed version, so the %d "+
			"historical advisories below were NOT matched against the installed version -- they are not "+
			"confirmed vulnerabilities. Check the real version (page source ?ver= params, generator/HTML "+
			"comments, readme.txt) and compare against each 'fixed in' version.\n%s",
			subject, len(vulns), strings.Join(titles, "\n")),
		Evidence: strings.Join(ev, "\n"),
		URL:      location,
	}}
}

func vulnFindings(subject string, vulns []vulnerability, locationURL string) []Finding {
	var out []Finding
	for _, v := range vulns {
		out = append(out, Finding{
			Title:       v.Title,
			Severity:    vulnSeverity(v),
			Description: vulnDescription(subject, v),
			Evidence:    referenceEvidence(v.References),
			URL:         referenceURL(v.References, locationURL),
		})
	}
	return out
}

// vulnSeverity prefers the WPScan Vulnerability Database's own CVSS
// severity band when the API returned one (requires an API token with
// vulnerability-data access). Without it, wpscan has still confirmed
// this vulnerability's affected-version range matches what's installed,
// so default to high rather than understating a real match.
func vulnSeverity(v vulnerability) string {
	if v.Cvss != nil {
		switch strings.ToLower(strings.TrimSpace(v.Cvss.Severity)) {
		case "critical":
			return SeverityCritical
		case "high":
			return SeverityHigh
		case "medium", "moderate":
			return SeverityMedium
		case "low":
			return SeverityLow
		}
	}
	return SeverityHigh
}

func vulnDescription(subject string, v vulnerability) string {
	desc := fmt.Sprintf("wpscan matched a known vulnerability against %s: %s.", subject, v.Title)
	if v.FixedIn != "" {
		desc += " Fixed in version " + v.FixedIn + "."
	}
	return desc
}

func referenceEvidence(refs map[string][]string) string {
	var parts []string
	for _, id := range refs["cve"] {
		parts = append(parts, "CVE-"+id)
	}
	for _, id := range refs["wpvulndb"] {
		parts = append(parts, "wpvulndb:"+id)
	}
	for _, u := range refs["url"] {
		parts = append(parts, u)
	}
	return strings.Join(parts, "\n")
}

func referenceURL(refs map[string][]string, fallback string) string {
	if urls := refs["url"]; len(urls) > 0 {
		return urls[0]
	}
	if ids := refs["wpvulndb"]; len(ids) > 0 {
		return "https://wpscan.com/vulnerability/" + ids[0]
	}
	return fallback
}
