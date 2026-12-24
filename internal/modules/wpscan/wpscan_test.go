package wpscan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestBuildArgs_IncludesPluginsVersionDetection locks in a real bug
// fix: --plugins-detection only controls whether a plugin's mere
// EXISTENCE is aggressively probed, but plugin VERSION identification
// is a wholly separate --plugins-version-detection flag that defaults
// to "mixed" if not set explicitly (confirmed via `wpscan --help` on
// the real installed binary) -- without it, most real plugins get
// discovered but their version doesn't, so version-range vulnerability
// matching (itemFindings -> it.Version) silently never fires. This was
// very likely why real scans kept finding WordPress core/theme issues
// but not plugin vulnerabilities, even with a working API token.
func TestBuildArgs_IncludesPluginsVersionDetection(t *testing.T) {
	args := buildArgs(context.Background(), "http://example.com")
	joined := strings.Join(args, " ")
	// "mixed", never "aggressive": aggressive skips the passive ?ver=
	// finder -- confirmed live 2026-12-16 it then found zero versions on a
	// blanket-403 readme.txt site (see buildArgsFor's comment).
	if !strings.Contains(joined, "--plugins-version-detection mixed") {
		t.Errorf("expected --plugins-version-detection mixed in args, got: %v", args)
	}
	if !strings.Contains(joined, "--plugins-detection aggressive") {
		t.Errorf("expected --plugins-detection aggressive in args, got: %v", args)
	}
}

func TestBuildArgs_IncludesAPITokenWhenConfigured(t *testing.T) {
	Configure("test-token-123")
	defer Configure("")
	args := buildArgs(context.Background(), "http://example.com")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--api-token test-token-123") {
		t.Errorf("expected the configured API token in args, got: %v", args)
	}
}

// TestBuildArgs_UsesVulnerableOnlyWhenTokenConfigured locks in a real
// fix: without a token, "vp,vt" (vulnerable-only) makes wpscan abort
// the entire scan outright (confirmed live against the real binary),
// so "ap,at" (every known slug) is the only way to get any
// enumeration at all -- but with a token configured, "vp,vt" is both
// far faster (it walks a small curated vulnerable-slugs list instead
// of every slug wpscan knows about) and more directly what a token is
// for. Confirmed live: a real local test with proper 403-on-forbidden-
// directory behavior found the exact plugin+version via plain
// --plugins-detection aggressive, so the original "finds themes but
// not vulnerable plugins" complaint traces to "ap,at" simply being far
// slower against a real remote target (no per-target timeout exists
// on this phase), not to a missing detection flag.
func TestBuildArgs_UsesVulnerableOnlyWhenTokenConfigured(t *testing.T) {
	noToken := buildArgs(context.Background(), "http://example.com")
	if !strings.Contains(strings.Join(noToken, " "), "u,cb,ap,at,tt,dbe") {
		t.Errorf("expected the all-slugs wordlist with no token configured, got: %v", noToken)
	}

	Configure("test-token-123")
	defer Configure("")
	withToken := buildArgs(context.Background(), "http://example.com")
	if !strings.Contains(strings.Join(withToken, " "), "u,cb,vp,vt,tt,dbe") {
		t.Errorf("expected the vulnerable-only wordlist with a token configured, got: %v", withToken)
	}
}

// TestBuildArgsWithoutToken_AlwaysUsesAllSlugsAndOmitsToken locks in
// Scan's fallback path: even with a (presumably invalid/expired) token
// configured, this variant must use the all-slugs wordlist and never
// pass --api-token, since the whole point is enumerating without
// depending on that token being valid.
func TestBuildArgsWithoutToken_AlwaysUsesAllSlugsAndOmitsToken(t *testing.T) {
	Configure("test-token-123")
	defer Configure("")
	args := buildArgsWithoutToken(context.Background(), "http://example.com")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "u,cb,ap,at,tt,dbe") {
		t.Errorf("expected the all-slugs wordlist, got: %v", args)
	}
	if strings.Contains(joined, "--api-token") {
		t.Errorf("expected no --api-token in the fallback args, got: %v", args)
	}
}

// TestShouldUseVulnerableOnly_SkipsWhenAnEarlierHostAlreadyFailed locks
// in the fix for a real inefficiency: once one host in a scan run's
// vp/vt attempt aborts (WPScan API quota exhausted, or an invalid/
// expired token), every OTHER host used to try vp/vt anyway and hit
// the identical abort before falling back -- wasting the wait for each
// one's own doomed API call. skipVulnerableOnly=true (set by the
// caller once vulnerableOnlyFailed comes back true for any host) must
// short-circuit this regardless of whether a token is configured.
func TestShouldUseVulnerableOnly_SkipsWhenAnEarlierHostAlreadyFailed(t *testing.T) {
	Configure("test-token-123")
	defer Configure("")

	if !shouldUseVulnerableOnly(false) {
		t.Error("expected vp/vt to be attempted when a token is configured and no earlier host failed")
	}
	if shouldUseVulnerableOnly(true) {
		t.Error("expected vp/vt to be skipped once an earlier host's attempt already failed")
	}
}

func TestShouldUseVulnerableOnly_NeverAttemptedWithoutAToken(t *testing.T) {
	Configure("")
	if shouldUseVulnerableOnly(false) {
		t.Error("expected vp/vt to never be attempted with no API token configured")
	}
}

func parse(t *testing.T, raw string) wpLine {
	t.Helper()
	var ln wpLine
	if err := json.Unmarshal([]byte(raw), &ln); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	return ln
}

// TestProcessLine_CoreVulnerabilityWithCVSS locks in that a WordPress
// core vulnerability with CVSS data from the WPScan Vulnerability
// Database is mapped to the matching severity band, not the high-only
// fallback.
func TestProcessLine_CoreVulnerabilityWithCVSS(t *testing.T) {
	raw := `{"version":{"number":"6.4.1","vulnerabilities":[
		{"title":"WordPress <= 6.4.1 - SQL Injection","fixed_in":"6.4.2",
		 "cvss":{"severity":"critical"},
		 "references":{"cve":["2024-0001"],"url":["https://example.com/adv"]}}
	]}}`
	ln := parse(t, raw)

	findings, sawTarget := processLine(ln, "https://target.example/", nil)
	if sawTarget {
		t.Error("this line has no target_url field, sawTarget should be false")
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Severity != SeverityCritical {
		t.Errorf("severity = %q, want %q", f.Severity, SeverityCritical)
	}
	if f.URL != "https://example.com/adv" {
		t.Errorf("URL = %q, want the reference URL", f.URL)
	}
	if !containsAll(f.Evidence, "CVE-2024-0001", "https://example.com/adv") {
		t.Errorf("evidence = %q, want it to include the CVE id and URL", f.Evidence)
	}
}

// TestProcessLine_VulnerabilityWithoutCVSSDefaultsHigh ensures a matched
// vulnerability with no CVSS data (e.g. free API tier) still surfaces at
// high severity, since wpscan already confirmed it applies to the
// installed version -- it must not be silently downgraded to info.
func TestProcessLine_VulnerabilityWithoutCVSSDefaultsHigh(t *testing.T) {
	raw := `{"plugins":{"contact-form-7":{"slug":"contact-form-7","location":"https://target.example/wp-content/plugins/contact-form-7/",
		"vulnerabilities":[{"title":"Contact Form 7 - Unrestricted File Upload","fixed_in":"5.8.0","references":{"wpvulndb":["1234"]}}],
		"version":{"number":"5.7.0","vulnerabilities":[]}}}}`
	ln := parse(t, raw)

	findings, _ := processLine(ln, "https://target.example/", nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("severity = %q, want %q as the no-CVSS-data default", findings[0].Severity, SeverityHigh)
	}
	if findings[0].URL != "https://wpscan.com/vulnerability/1234" {
		t.Errorf("URL = %q, want the wpvulndb-derived URL", findings[0].URL)
	}
}

// TestProcessLine_PluginVersionVulnerability ensures a vulnerability
// nested under the plugin's version block (not the plugin item itself)
// is also picked up -- wpscan's data model attaches some vulnerabilities
// to the plugin generally and others to a specific version range.
func TestProcessLine_PluginVersionVulnerability(t *testing.T) {
	raw := `{"plugins":{"some-plugin":{"slug":"some-plugin","location":"https://target.example/wp-content/plugins/some-plugin/",
		"vulnerabilities":[],
		"version":{"number":"1.0.0","vulnerabilities":[{"title":"Some Plugin <= 1.0.0 - XSS","fixed_in":"1.0.1","references":{}}]}}}}`
	ln := parse(t, raw)

	findings, _ := processLine(ln, "https://target.example/", nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding from the version-scoped vulnerability, got %d: %+v", len(findings), findings)
	}
	if findings[0].URL != "https://target.example/wp-content/plugins/some-plugin/" {
		t.Errorf("URL = %q, want the plugin's location as fallback (no reference URL given)", findings[0].URL)
	}
}

// TestProcessLine_ConfigBackupAndDbExport locks in the high-severity
// exposure findings for config backups and database exports, keyed by
// URL (wpscan's JSON uses the URL as the map key with no inner content).
func TestProcessLine_ConfigBackupAndDbExport(t *testing.T) {
	raw := `{"config_backups":{"https://target.example/wp-config.php.bak":{}},
	         "db_exports":{"https://target.example/dump.sql":{}}}`
	ln := parse(t, raw)

	findings, _ := processLine(ln, "https://target.example/", nil)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Severity != SeverityHigh {
			t.Errorf("finding %q severity = %q, want %q", f.Title, f.Severity, SeverityHigh)
		}
	}
}

// TestProcessLine_UsersAreInfoSeverity ensures username enumeration is
// reported (it's real recon value) but at info, not a higher severity --
// usernames aren't secret by themselves.
func TestProcessLine_UsersAreInfoSeverity(t *testing.T) {
	raw := `{"users":{"admin":{"id":1}}}`
	ln := parse(t, raw)

	findings, _ := processLine(ln, "https://target.example/", nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != SeverityInfo {
		t.Errorf("severity = %q, want %q", findings[0].Severity, SeverityInfo)
	}
	if findings[0].Title != "WordPress username enumerated: admin" {
		t.Errorf("title = %q", findings[0].Title)
	}
}

// TestProcessLine_TimthumbWithNoVulnerabilityStillFlagged ensures a bare
// timthumb detection (no matched CVE, e.g. no API token) still produces
// a medium-severity finding rather than being silently dropped.
func TestProcessLine_TimthumbWithNoVulnerabilityStillFlagged(t *testing.T) {
	raw := `{"timthumbs":{"https://target.example/wp-content/themes/x/timthumb.php":{"vulnerabilities":[]}}}`
	ln := parse(t, raw)

	findings, _ := processLine(ln, "https://target.example/", nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want %q", findings[0].Severity, SeverityMedium)
	}
}

// TestProcessLine_TargetURLSetsSawTarget locks in the sawTarget signal
// Scan relies on to distinguish "wpscan never started" from "wpscan
// started, then errored after producing output".
func TestProcessLine_TargetURLSetsSawTarget(t *testing.T) {
	raw := `{"target_url":"https://target.example/"}`
	ln := parse(t, raw)

	findings, sawTarget := processLine(ln, "https://target.example/", nil)
	if !sawTarget {
		t.Error("expected sawTarget = true when target_url is present")
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings from a bare target_url line, got %+v", findings)
	}
}

// TestProcessLine_EmitsCategoryTransitionOnZeroResults locks in that a
// category is reported even when it found nothing (an empty "plugins":
// {} line still arrives). Without this, a quiet category would look
// identical to wpscan simply not having gotten there yet, and the live
// status feed would go silent for no distinguishable reason.
func TestProcessLine_EmitsCategoryTransitionOnZeroResults(t *testing.T) {
	raw := `{"plugins":{}}`
	ln := parse(t, raw)

	var events []string
	findings, _ := processLine(ln, "https://target.example/", func(msg string) {
		events = append(events, msg)
	})
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %+v", findings)
	}
	if len(events) != 1 {
		t.Fatalf("expected exactly 1 status event, got %d: %v", len(events), events)
	}
	if !strings.Contains(events[0], "0 found") || !strings.Contains(events[0], "themes") {
		t.Errorf("event = %q, want it to report zero plugins and point at the next category (themes)", events[0])
	}
}

// TestProcessLine_EmitsPerItemAndCategoryEvents ensures a category with
// real hits emits both the category-level summary and one event per hit
// -- both matter for live status: the summary confirms wpscan moved on,
// the per-item event surfaces the specific finding as it's discovered.
func TestProcessLine_EmitsPerItemAndCategoryEvents(t *testing.T) {
	raw := `{"users":{"admin":{"id":1},"editor":{"id":2}}}`
	ln := parse(t, raw)

	var events []string
	processLine(ln, "https://target.example/", func(msg string) {
		events = append(events, msg)
	})
	if len(events) != 3 { // 1 category summary + 2 per-user events
		t.Fatalf("expected 3 events (1 summary + 2 per-user), got %d: %v", len(events), events)
	}
	if !strings.Contains(events[0], "2 found") {
		t.Errorf("first event = %q, want the category summary reporting 2 found", events[0])
	}
}

// TestProcessLine_StreamedSinglePluginIsCaptured locks in a real bug
// found live (2026-09-14): wpscan's own --stream option (its DEFAULT --
// confirmed via `wpscan --hh`, no flag change needed) makes it emit one
// `{"plugin": {slug: {...}}}` line PER PLUGIN as found, replacing the
// batched `{"plugins": {...}}` line entirely for that run -- confirmed
// against the real installed wpscan 4.1.0 binary AND its own source
// (enum_methods.rb's finalize_wp_items_output only ever renders one or
// the other). Before this fix, wpLine had no field for the singular
// "plugin" key at all, so json.Unmarshal silently dropped it -- every
// plugin finding from a real streaming run (i.e. every normal run) was
// lost, not just missing progress logging. This is the EXACT line
// wpscan produced live against mydukaan.io/blog/.
func TestProcessLine_StreamedSinglePluginIsCaptured(t *testing.T) {
	raw := `{"plugin":{"advanced-custom-fields":{"slug":"advanced-custom-fields","location":"https://target.example/wp-content/plugins/advanced-custom-fields/","vulnerabilities":[],"version":{"number":"6.0.6","confidence":100}}}}`
	ln := parse(t, raw)

	var events []string
	findings, _ := processLine(ln, "https://target.example/", func(msg string) { events = append(events, msg) })
	if len(events) != 1 || !strings.Contains(events[0], "advanced-custom-fields") || !strings.Contains(events[0], "6.0.6") {
		t.Fatalf("expected a single live event naming the plugin and version, got %v", events)
	}
	// No vulnerabilities in this fixture, so no Finding -- itemFindings
	// only ever produces one per matched vulnerability (see
	// TestProcessLine_PluginVersionVulnerability for the matched case).
	if len(findings) != 0 {
		t.Errorf("expected no findings for a plugin with zero matched vulnerabilities, got %+v", findings)
	}
}

// TestProcessLine_StreamedSingleUserIsCaptured is the same fix, for the
// streamed "user" (singular) shape wpscan's real enum_users emits.
func TestProcessLine_StreamedSingleUserIsCaptured(t *testing.T) {
	raw := `{"user":{"jyotbir":{"id":null,"found_by":"Author Posts - Author Pattern (Passive Detection)"}}}`
	ln := parse(t, raw)

	var events []string
	findings, _ := processLine(ln, "https://target.example/", func(msg string) { events = append(events, msg) })
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Title != "WordPress username enumerated: jyotbir" {
		t.Errorf("title = %q", findings[0].Title)
	}
	if len(events) != 1 || !strings.Contains(events[0], "jyotbir") {
		t.Fatalf("expected a single live event naming the user, got %v", events)
	}
}

// TestProcessLine_NoticeIsSurfacedVerbatim locks in the other half of
// the live-verbosity fix: wpscan's own per-category completion tally
// (its "@notice" output, NOT gated to the human cli format the way its
// "@info" progress banners are -- confirmed against enum_methods.rb)
// is real signal from wpscan itself and should reach the live log
// as-is.
func TestProcessLine_NoticeIsSurfacedVerbatim(t *testing.T) {
	raw := `{"notice":"23 plugin(s) Identified."}`
	ln := parse(t, raw)

	var events []string
	processLine(ln, "https://target.example/", func(msg string) { events = append(events, msg) })
	if len(events) != 1 || events[0] != "23 plugin(s) Identified." {
		t.Fatalf("expected the notice text surfaced verbatim, got %v", events)
	}
}

// TestProcessLine_FinalStatsLineIsSurfaced locks in wpscan's own
// closing run-summary line (top-level stop_time/elapsed/requests_done
// fields, not nested) being turned into one final live-log event
// instead of being silently dropped by json.Unmarshal like the
// streamed shapes above were.
func TestProcessLine_FinalStatsLineIsSurfaced(t *testing.T) {
	raw := `{"stop_time":1789386059,"elapsed":49,"requests_done":32,"cached_requests":29}`
	ln := parse(t, raw)

	var events []string
	processLine(ln, "https://target.example/", func(msg string) { events = append(events, msg) })
	if len(events) != 1 {
		t.Fatalf("expected exactly 1 event, got %v", events)
	}
	if !strings.Contains(events[0], "32 requests") || !strings.Contains(events[0], "29 cached") || !strings.Contains(events[0], "49s elapsed") {
		t.Errorf("event = %q, want it to mention the request count, cached count, and elapsed time", events[0])
	}
}

// TestVerifyFindings_CapturesRawRequestAndConfirmsRealBackup proves
// VerifyFindings against a real local server (not a mock): every
// finding with a URL gets a genuine, replayable raw request bbtool
// itself never had before (wpscan is a separate process; its own
// internal request is never visible to bbtool), and a config-backup
// finding whose live content genuinely still contains real credentials
// is upgraded to Exploited: true with real evidence -- while a finding
// whose URL 404s (say, wpscan's own info was stale) is honestly left
// unexploited rather than guessed at.
func TestVerifyFindings_CapturesRawRequestAndConfirmsRealBackup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/wp-config.php.bak":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("define('DB_PASSWORD', 'Sup3rSecret!');\n"))
		case "/xmlrpc.php":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("XML-RPC server accepts POST requests only."))
		case "/gone-now.sql":
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	findings := []Finding{
		{Title: "Exposed WordPress configuration backup", Severity: SeverityHigh, URL: srv.URL + "/wp-config.php.bak"},
		{Title: "WordPress recon finding: xmlrpc", Severity: SeverityInfo, URL: srv.URL + "/xmlrpc.php"},
		{Title: "Exposed WordPress database export", Severity: SeverityHigh, URL: srv.URL + "/gone-now.sql"},
		{Title: "No URL at all", Severity: SeverityInfo, URL: ""},
	}

	out := VerifyFindings(context.Background(), findings)
	if len(out) != 4 {
		t.Fatalf("expected 4 findings back, got %d", len(out))
	}

	backup, recon, gone, noURL := out[0], out[1], out[2], out[3]

	if backup.RawRequest == "" {
		t.Error("expected a captured raw request for the config-backup finding")
	}
	if !backup.Exploited {
		t.Errorf("expected the config-backup finding to be confirmed Exploited, evidence: %q", backup.Evidence)
	}
	if !strings.Contains(backup.Evidence, "DB_PASSWORD") && !strings.Contains(strings.ToLower(backup.Evidence), "secret") {
		t.Errorf("expected evidence to reference the confirmed secret content, got %q", backup.Evidence)
	}

	if recon.RawRequest == "" {
		t.Error("expected a captured raw request for the recon finding even though it's not a secret-content match")
	}
	if recon.Exploited {
		t.Error("expected the plain xmlrpc recon finding to stay unexploited -- nothing secret-shaped in its body")
	}

	if gone.RawRequest == "" {
		t.Error("expected a captured raw request even for a 404 -- the request itself is still real and replayable")
	}
	if gone.Exploited {
		t.Error("expected the since-removed (404) db-export finding to NOT be marked exploited")
	}

	if noURL.RawRequest != "" {
		t.Error("expected no raw request for a finding with no URL at all")
	}
}

// TestVerifyFindings_StaleConfigBackupDowngraded locks in the FP fix: a
// config-backup/db-export finding wpscan reported whose re-fetch is now a
// 404 (or a redirect away, or a block page) must be downgraded from High
// to Info and retitled, instead of persisting at High on a file that is
// no longer served. A live secret-shaped backup still at its URL stays
// High+Exploited, and a non-exposure finding (CVE/recon) that 404s is left
// untouched -- there's nothing to re-verify for those by fetching a URL.
func TestVerifyFindings_StaleConfigBackupDowngraded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/wp-config.php.bak":
			// Still genuinely exposed -- real secret content.
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("define('DB_PASSWORD', 'Sup3rSecret!');\n"))
		case "/gone.sql":
			w.WriteHeader(http.StatusNotFound)
		case "/redirected-config.bak":
			http.Redirect(w, r, "/login", http.StatusFound)
		case "/login":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body>Please log in</body></html>"))
		case "/old-plugin/":
			// A CVE/recon-class finding whose location now 404s -- must NOT
			// be touched by the exposure-downgrade path.
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	findings := []Finding{
		{Title: titleConfigBackup, Severity: SeverityHigh, URL: srv.URL + "/wp-config.php.bak"},
		{Title: titleDBExport, Severity: SeverityHigh, URL: srv.URL + "/gone.sql"},
		{Title: titleConfigBackup, Severity: SeverityHigh, URL: srv.URL + "/redirected-config.bak"},
		{Title: "Some Plugin <= 1.0.0 - XSS", Severity: SeverityHigh, URL: srv.URL + "/old-plugin/"},
	}

	out := VerifyFindings(context.Background(), findings)
	live, goneDB, redirected, cve := out[0], out[1], out[2], out[3]

	if !live.Exploited || live.Severity != SeverityHigh {
		t.Errorf("live backup should stay High+Exploited, got severity=%q exploited=%v", live.Severity, live.Exploited)
	}
	if strings.Contains(live.Title, "stale") {
		t.Errorf("live backup should not be retitled stale, got %q", live.Title)
	}

	if goneDB.Severity != SeverityInfo {
		t.Errorf("404 db-export severity = %q, want downgraded to %q", goneDB.Severity, SeverityInfo)
	}
	if !strings.Contains(goneDB.Title, "stale") {
		t.Errorf("404 db-export title = %q, want it marked stale", goneDB.Title)
	}
	if goneDB.Exploited {
		t.Error("404 db-export must not be marked Exploited")
	}

	if redirected.Severity != SeverityInfo {
		t.Errorf("redirected-away config-backup severity = %q, want downgraded to %q", redirected.Severity, SeverityInfo)
	}
	if !strings.Contains(redirected.Title, "stale") {
		t.Errorf("redirected-away config-backup title = %q, want it marked stale", redirected.Title)
	}

	if cve.Severity != SeverityHigh {
		t.Errorf("a non-exposure (CVE) finding that 404s must be left untouched, got severity %q", cve.Severity)
	}
	if strings.Contains(cve.Title, "stale") {
		t.Errorf("CVE finding should not be retitled stale, got %q", cve.Title)
	}
}

// TestVerifyFindings_DedupesSharedURLs proves a URL shared by many
// findings (a plugin's own directory, matched by several different
// CVEs) is only ever fetched once, not once per finding.
func TestVerifyFindings_DedupesSharedURLs(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	findings := []Finding{
		{Title: "CVE-1 in plugin", URL: srv.URL + "/wp-content/plugins/foo/"},
		{Title: "CVE-2 in plugin", URL: srv.URL + "/wp-content/plugins/foo/"},
		{Title: "CVE-3 in plugin", URL: srv.URL + "/wp-content/plugins/foo/"},
	}
	out := VerifyFindings(context.Background(), findings)
	if hits != 1 {
		t.Errorf("expected the shared URL to be fetched exactly once, got %d hit(s)", hits)
	}
	for _, f := range out {
		if f.RawRequest == "" {
			t.Errorf("expected every finding sharing the URL to still get the cached raw request, got %+v", f)
		}
	}
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}

// TestProcessLine_UnknownVersionPluginIsNotAVulnFinding locks in the
// genesis-tec.com FP (2026-12-16): with no detected version wpscan lists a
// plugin's ENTIRE CVE history; that must become one Info finding, never
// per-CVE High findings, and must not trigger the auto-exploit hook.
func TestProcessLine_UnknownVersionPluginIsNotAVulnFinding(t *testing.T) {
	for _, raw := range []string{
		`{"plugin":{"elementor":{"slug":"elementor","location":"https://t.example/wp-content/plugins/elementor/","version":null,
			"vulnerabilities":[{"title":"Elementor < 3.1.4 - XSS","fixed_in":"3.1.4","references":{"cve":["2021-1"]}},
			{"title":"Elementor < 4.3.6 - RCE","fixed_in":"4.3.6","references":{}}]}}}`,
		`{"plugin":{"elementor":{"slug":"elementor","location":"https://t.example/wp-content/plugins/elementor/","version":{"number":""},
			"vulnerabilities":[{"title":"Elementor < 3.1.4 - XSS","fixed_in":"3.1.4","references":{"cve":["2021-1"]}},
			{"title":"Elementor < 4.3.6 - RCE","fixed_in":"4.3.6","references":{}}]}}}`,
	} {
		findings, _ := processLine(parse(t, raw), "https://t.example/", nil)
		if len(findings) != 1 {
			t.Fatalf("want exactly 1 summary finding, got %d: %+v", len(findings), findings)
		}
		f := findings[0]
		if f.Severity != SeverityInfo {
			t.Errorf("severity = %q, want info", f.Severity)
		}
		if strings.HasPrefix(f.Description, "wpscan matched a known vulnerability against") {
			t.Errorf("description must not use the matched-vuln prefix (auto-exploit hook keys on it): %q", f.Description)
		}
		if !strings.Contains(f.Description, "2 historical advisories") || !strings.Contains(f.Description, "fixed in 4.3.6") {
			t.Errorf("description missing count/fixed-in list: %q", f.Description)
		}
		if !strings.Contains(f.Evidence, "CVE-2021-1") {
			t.Errorf("evidence should keep the CVE refs: %q", f.Evidence)
		}
	}
}

// A detected version keeps wpscan's version-filtered vulns as real findings.
func TestProcessLine_KnownVersionPluginKeepsItemVulns(t *testing.T) {
	raw := `{"plugin":{"p":{"slug":"p","location":"https://t.example/wp-content/plugins/p/","version":{"number":"1.0"},
		"vulnerabilities":[{"title":"P < 1.1 - SQLi","fixed_in":"1.1","references":{}}]}}}`
	findings, _ := processLine(parse(t, raw), "https://t.example/", nil)
	if len(findings) != 1 || findings[0].Severity != SeverityHigh ||
		!strings.HasPrefix(findings[0].Description, "wpscan matched a known vulnerability against") {
		t.Fatalf("want 1 high matched-vuln finding, got %+v", findings)
	}
}

// Unknown version and no advisories at all: nothing to report.
func TestProcessLine_UnknownVersionNoVulnsEmitsNothing(t *testing.T) {
	findings, _ := processLine(parse(t, `{"plugin":{"p":{"slug":"p","vulnerabilities":[]}}}`), "https://t.example/", nil)
	if len(findings) != 0 {
		t.Fatalf("want 0 findings, got %+v", findings)
	}
}
