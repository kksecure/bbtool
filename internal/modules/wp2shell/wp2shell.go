// Package wp2shell natively implements detection (and, via exploit.go's
// CreateAdmin plus shell.go's AdminSession, the full pre-authentication
// administrator-takeover chain) for the "wp2shell" WordPress CORE
// vulnerability -- two chained
// CVEs, not a plugin/theme bug, so it does not belong in wpplugincve's
// version-match-triggered catalog (see that package's own doc comment
// for why that catalog is deliberately restricted to non-destructive,
// no-persistent-state checks): this one's full chain creates a real
// (auto-cleaned-up) administrator account, which that catalog's own
// stated bar explicitly excludes.
//
//   - CVE-2026-60137: the root SQL injection -- WordPress core's
//     REST posts collection interpolates the "author_exclude" request
//     param into WP_Query's author__not_in clause as a raw string,
//     without parameterizing it. Present in WordPress core since 6.8.0.
//   - CVE-2026-63030: an unauthenticated REACHABILITY bug in the REST
//     batch endpoint (/batch/v1, added in WordPress 6.9) that makes the
//     CVE-2026-60137 sink reachable WITHOUT authentication. Present
//     6.9.0-6.9.4 and 7.0.0-7.0.1 (fixed in 6.9.5 / 7.0.2).
//
// Root cause of CVE-2026-63030: serve_batch_request_v1() builds two
// parallel arrays while validating a batch's sub-requests -- $matches
// (the matched route handler per sub-request) and $validation (that
// sub-request's validation/permission result) -- then indexes both by
// the same offset when actually dispatching. A sub-request whose path
// fails wp_parse_url() (an obviously-malformed path, "///") gets
// appended to $validation but NOT to $matches, so the two arrays fall
// out of step by one element for every sub-request after it: a later
// sub-request's BODY is dispatched under the PRECEDING sub-request's
// matched handler. Nesting this twice (an outer /wp/v2/posts request,
// validated against the posts schema, carrying an inner batch as its
// own body) frees the inner sub-requests to use GET even though the
// REAL batch schema only allows a smaller method set, and nesting a
// GET to the single-post item route /wp/v2/posts/999999 (whose schema
// has no author_exclude/orderby/per_page fields at all) gets it
// dispatched under the POSTS COLLECTION's get_items() instead, which
// consumes those three params completely unvalidated -- reaching
// CVE-2026-60137's sink with no authentication at all.
//
// This package's own detection/confirmation logic (Detect, below) was
// independently cross-checked against three sources before being
// written, not trusted from any one alone:
//   - Searchlight Cyber's own advisory (the vulnerability's original
//     disclosure) -- version ranges, confirms no public technical
//     details were released by the discoverer.
//   - Elastic Security Labs' detection write-up -- confirms both CVE
//     IDs, the exact affected-version table (including that
//     CVE-2026-60137 alone, without CVE-2026-63030, only affects
//     6.8.x and is NOT reachable pre-auth there), the request shape
//     (POST /?rest_route=/batch/v1 or /wp-json/batch/v1, a nested
//     "requests" array), and the HTTP 207 Multi-Status response marker.
//   - Hackify's technical analysis -- confirms the route-confusion
//     mechanism description above and the CVE-to-bug mapping.
//   - Icex0/wp2shell-poc (an independent, non-vendor proof-of-concept;
//     see its own README for the exact marker-code/UNION-read technique
//     this package's detection logic is structurally modeled on,
//     reimplemented here natively rather than shelled out to, the same
//     policy wpplugincve/log4shell/wppagetemplate already apply to
//     every other CVE this project implements by hand).
//
// Detect (this file) proves only the SQL injection primitive, via TWO
// independent signals, neither trusted alone:
//  1. The route-confusion marker pattern (markerProbe/
//     hasRouteConfusionMarkers, client.go) -- a benign, read-only batch
//     whose three distinct WordPress REST error codes appear TOGETHER
//     only when the handler's arrays are genuinely desynced. This alone
//     proves CVE-2026-63030's reachability bug, not yet that SQL
//     injection itself executes.
//  2. A real SQL injection confirmation through that exact sink --
//     preferred: a read-only UNION read-back (forges a fake WP_Post row
//     and reads a fixed, otherwise-impossible marker value back from
//     it -- a single request, no ambiguity); fallback: a proportionally-
//     scaling, triple-round timing oracle (sqli.go) using the same
//     anti-false-positive discipline already battle-tested in this
//     project's blindsqli/timebased.go and cmdinjection/timing.go.
//
// Exploited=true is only ever returned once BOTH signals independently
// agree. The route-confusion marker alone (reachability proven, SQLi
// not yet proven -- a WAF may be filtering the injection specifically)
// is reported at a lower confidence, Exploited=false, exactly the same
// "flag it, don't fake it" discipline this project's other multi-stage
// confirmations (ssrf's protocol-scheme check, nuclei re-verification)
// already apply.
//
// The full administrator-takeover + remote-code-execution chain (the
// SQLi-to-customizer-poisoning bridge that creates a real, auto-
// removed administrator account, then a plugin-upload webshell) is
// deliberately NOT run here -- see exploit.go's own doc comment for why
// it is instead reserved for the hand-to-hand-exploit button
// (api.hohExploit), the same opt-in-only policy this project already
// applies to sqlmap.
package wp2shell

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

const (
	SeverityMedium   = "medium"
	SeverityCritical = "critical"
)

// Finding is one observation or confirmed result from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// isAffectedVersion reports whether version falls in either range the
// full pre-auth chain is confirmed to affect (see the package doc
// comment's cross-checked table) -- used only as corroborating context
// in a Finding's description, never to gate detection itself: a missing
// or generic-hidden version string must never suppress a real, directly-
// observed confirmation, and a matching version string alone (which a
// patched site could still report if its generator meta tag lags a
// point-release) must never manufacture one.
func isAffectedVersion(version string) bool {
	major, minor, patch, ok := parseVersion(version)
	if !ok {
		return false
	}
	if major == 6 && minor == 9 && patch <= 4 {
		return true
	}
	if major == 7 && minor == 0 && patch <= 1 {
		return true
	}
	return false
}

var versionRe = regexp.MustCompile(`\b(\d+)\.(\d+)(?:\.(\d+))?\b`)

func parseVersion(version string) (major, minor, patch int, ok bool) {
	m := versionRe.FindStringSubmatch(version)
	if m == nil {
		return 0, 0, 0, false
	}
	major, _ = strconv.Atoi(m[1])
	minor, _ = strconv.Atoi(m[2])
	if m[3] != "" {
		patch, _ = strconv.Atoi(m[3])
	}
	return major, minor, patch, true
}

// versionGeneratorRe matches a WordPress REST index's own "generator"
// field (e.g. "https://wordpress.org/?v=6.9.2") or an HTML <meta
// name="generator"> tag's content ("WordPress 6.9.2") -- either shape
// yields the same captured version string.
var versionGeneratorRe = regexp.MustCompile(`(?i)(?:[?&]v=|WordPress\s+)([0-9]+(?:\.[0-9]+){1,2})`)

func extractVersionHint(text string) (string, bool) {
	m := versionGeneratorRe.FindStringSubmatch(text)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// Detect probes root (scheme://host, no trailing slash expected either
// way) for the wp2shell chain's SQL injection primitive. onAttempt, if
// non-nil, is called with a human-readable line before each real HTTP
// request -- see the package doc comment for the full confirmation
// discipline. Every request this makes is read-only; ok is false
// whenever neither the route-confusion marker pattern nor a confirmed
// SQL injection was observed (nothing further to report).
func Detect(ctx context.Context, root string, onAttempt func(string)) (Finding, bool) {
	client := newHTTPClient(ctx)
	root = strings.TrimRight(root, "/")

	if onAttempt != nil {
		onAttempt("wp2shell: sending benign batch route-confusion marker probe")
	}
	probe, err := markerProbe(ctx, client, root)
	if err != nil {
		return Finding{}, false
	}
	if probe.status != 207 {
		return Finding{}, false
	}
	markers, routeConfused := hasRouteConfusionMarkers(probe)
	if !routeConfused {
		return Finding{}, false
	}
	if onAttempt != nil {
		onAttempt("wp2shell: route-confusion marker pattern detected (" + strings.Join(markers, ", ") + ") -- attempting read-only SQLi confirmation")
	}

	versionNote := ""
	if hint, ok := fetchVersionHint(ctx, client, root); ok {
		if isAffectedVersion(hint) {
			versionNote = " This target's own reported WordPress version (" + hint + ") falls in the affected range."
		} else {
			versionNote = " This target's own reported WordPress version (" + hint + ") does not fall in the known affected range -- this may be a backport/custom build, or the reported version may simply be wrong; the behavioral confirmation below is what actually matters."
		}
	}

	if onAttempt != nil {
		onAttempt("wp2shell: trying read-only UNION SQLi confirmation (forging a fake post row)")
	}
	if value, rawReq, ok := unionAvailable(ctx, client, root); ok {
		return Finding{
			Title:    "Unauthenticated SQL Injection via WordPress REST batch route confusion (wp2shell: CVE-2026-63030 + CVE-2026-60137)",
			Severity: SeverityCritical,
			Description: "A benign nested-batch probe against /?rest_route=/batch/v1 showed the exact three-error-code pattern " +
				"(" + strings.Join(markers, ", ") + ") that only appears when WordPress core's batch-request handler desyncs its " +
				"internal match/validation arrays (CVE-2026-63030) -- confirmed by independently re-deriving the technique from " +
				"Elastic Security Labs' and Hackify's published analyses, not a single unverified source. That desync was then " +
				"used to reach the REST posts collection's author_exclude parameter, which WordPress core interpolates directly " +
				"into a WP_Query author__not_in SQL clause (CVE-2026-60137) -- confirmed with a REAL, read-only UNION read: a " +
				"forged WP_Post row was rendered back by the REST API carrying the literal value '" + value + "' read directly " +
				"from the database, something no unmodified response could ever contain. This is reachable with ZERO " +
				"authentication. Published research chains this into full remote code execution (a poisoned customizer/nav-menu " +
				"object graph creates a real administrator account, which is then used to upload a plugin webshell) -- this " +
				"finding proves the SQL injection primitive only; see this finding's hand-to-hand exploitation option to run " +
				"that full chain (creates a real, auto-removed administrator account and a real, auto-removed webshell)." +
				versionNote + " Upgrade WordPress core to >=7.0.2, or >=6.9.5 if staying on the 6.9 branch, immediately. Until " +
				"patched, block both /wp-json/batch/v1 and the ?rest_route=/batch/v1 query parameter at the edge.",
			Evidence:   "Batch marker probe matched: " + strings.Join(markers, ", ") + ". UNION read-back of SELECT 0x4f4b returned: " + value,
			URL:        batchEndpoint(root),
			Exploited:  true,
			RawRequest: rawReq,
		}, true
	}

	if onAttempt != nil {
		onAttempt("wp2shell: UNION read unavailable (possibly WAF-filtered) -- falling back to proportional-scaling timing confirmation")
	}
	if gap1, gap2, gap3, rawReq, ok := confirmTiming(ctx, client, root); ok {
		return Finding{
			Title:    "Unauthenticated SQL Injection via WordPress REST batch route confusion (wp2shell: CVE-2026-63030 + CVE-2026-60137)",
			Severity: SeverityCritical,
			Description: "Same route-confusion marker pattern as above (" + strings.Join(markers, ", ") + "), with SQL injection " +
				"confirmed via timing instead of UNION read-back (the UNION technique was unavailable, likely WAF-filtered): " +
				"injecting a 5s SQL sleep condition through the author_exclude sink delayed the response by " + gap1.String() +
				" over baseline, doubling the requested sleep scaled the delay to " + gap2.String() + ", and a much larger " +
				"5x request scaled it again to " + gap3.String() + " -- ruling out network jitter (wouldn't reproduce), a " +
				"WAF/CDN's own fixed throttle delay on recognized attack payloads (wouldn't scale with the requested duration), " +
				"and a target with simply volatile baseline latency (a single doubling-round pass alone can't rule that out, a " +
				"much larger third confirmation practically can)." + versionNote + " Upgrade WordPress core to >=7.0.2, or " +
				">=6.9.5 if staying on the 6.9 branch, immediately.",
			Evidence: fmt.Sprintf("Batch marker probe matched: %s. Timing: baseline request vs. sleep(5)=+%s, sleep(10)=+%s, sleep(25)=+%s",
				strings.Join(markers, ", "), gap1.Round(timingRoundPrecision), gap2.Round(timingRoundPrecision), gap3.Round(timingRoundPrecision)),
			URL:        batchEndpoint(root),
			Exploited:  true,
			RawRequest: rawReq,
		}, true
	}

	return Finding{
		Title:    "WordPress REST batch route-confusion precondition detected (wp2shell: CVE-2026-63030)",
		Severity: SeverityMedium,
		Description: "A benign nested-batch probe against /?rest_route=/batch/v1 showed the route-confusion marker pattern (" +
			strings.Join(markers, ", ") + ") that WordPress core versions 6.9.0-6.9.4 and 7.0.0-7.0.1 exhibit (CVE-2026-63030) -- " +
			"but an active SQL injection confirmation attempt through the chained author_exclude sink (CVE-2026-60137) did not " +
			"succeed (neither a UNION read-back nor a proportionally-scaling timing delay was observed). This may mean a WAF or " +
			"edge rule is filtering the injection payload specifically while leaving the route-confusion bug itself reachable, " +
			"or that this exact chain genuinely isn't exploitable here for another reason -- manual verification recommended " +
			"before treating this as a confirmed vulnerability." + versionNote + " Regardless, upgrade WordPress core to " +
			">=7.0.2 (or >=6.9.5 on the 6.9 branch) to remove the underlying bug.",
		Evidence:   "Batch marker probe matched: " + strings.Join(markers, ", ") + ". SQLi confirmation attempts did not succeed.",
		URL:        batchEndpoint(root),
		Exploited:  false,
		RawRequest: probe.rawReq,
	}, true
}

// fetchVersionHint reads a passive, public WordPress version hint from
// the REST API's own index ("generator" field) -- purely corroborating
// context for a Finding's description, never a gate (see
// isAffectedVersion's own doc comment).
func fetchVersionHint(ctx context.Context, client *http.Client, root string) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, root+"/?rest_route=/", nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("User-Agent", "bbtool/0.1 (authorized-scan)")
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", false
	}
	return extractVersionHint(string(body))
}
