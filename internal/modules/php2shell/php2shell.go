// Package php2shell detects CVE-2026-109618 and CVE-2026-109619 (the
// publicly-nicknamed "PHP2Shell" pair) -- two critical, CVSS 9.2,
// UNAUTHENTICATED remote-code-execution bugs in the PHP runtime itself
// (not any one application's code), disclosed 2026-10-21:
//
//   - CVE-2026-109618: an out-of-memory condition during hash-table
//     insertion (_zend_hash_str_add_or_update_i) increments the table's
//     counters before allocating the new key; if that allocation fails
//     under memory_limit, request cleanup treats the uninitialized
//     bucket as a valid PHP value.
//   - CVE-2026-109619: a use-after-free. Stale global/worker-wide state
//     from one request (left behind when a fatal error interrupts PHP
//     mid-reset) is reused by a LATER, unrelated request handled by the
//     same long-lived worker. The confirmed, reachable path is through
//     session.upload_progress (ON by default, runs even if the
//     application never calls session_start()) when an upload stalls
//     past the configured update frequency.
//
// PHP's own advisory says every installation that serves web requests
// is at risk, and that application-level authentication does not block
// the attack -- PHP processes the malicious request before any
// application code runs at all.
//
// THIS PACKAGE NEVER ATTEMPTS EXPLOITATION, AND NEVER WILL: both bugs
// are memory-corruption conditions in the PHP runtime's own C internals
// (the Zend heap/hash-table implementation), not a web-application-
// level bug this project could safely confirm the way every other
// module here does (a reflected marker, a boolean-blind differential, a
// real OOB callback). The security community's own published research
// on this exact CVE pair is explicit that there is no reliable,
// non-exploitative remote test: any response-based signal strong enough
// to "confirm" it (a memory-exhaustion error, a corrupted session
// cookie, a crash) IS the attack already landing, not a safe probe. The
// real, published proof-of-concept exploits for this pair work by
// brute-forcing per-PHP-build heap pointer offsets (compiler/OS/libc-
// specific, recalibrated per target) directly against the live worker
// process -- there is no way to make that "generic" in the sense every
// other check in this project is: it is fundamentally a one-off,
// hand-calibrated exploit against a specific known build, and running
// it against an arbitrary, unknown live target risks crashing that
// target's PHP worker (a real availability/DoS impact), repeatedly,
// during offset calibration. This mirrors cvematch's own long-standing,
// deliberate design (fingerprint a vulnerable version, link the real
// public PoC, never auto-run it) -- applied here with a precise,
// hand-verified version-range check instead of cvematch's own NVD
// free-text keyword search (which deliberately caps itself at Medium
// severity for exactly this kind of imprecision, see cvematch.go).
//
// Version ranges below were cross-checked against PHP's own 8.2.35/
// 8.3.36/8.4.27/8.5.12 release changelogs (php.net/ChangeLog-8.php,
// two GitHub Security Advisories filed by the PHP project itself --
// GHSA-w8hw-w9fx-j79w and GHSA-6wmf-4rv5-p3rp, both described there as
// "Avoid state corruption via bailout", matching CVE-2026-109619's own
// "stale state after a fatal-error bailout" root cause) and multiple
// independent vendor writeups published the day of disclosure (Datadog
// Security Labs, Rapid7, Palo Alto Networks Unit 42).
package php2shell

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

const (
	SeverityInfo     = "info"
	SeverityLow      = "low"
	SeverityCritical = "critical"
)

// Finding is one observation from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// vulnRange is one PHP minor branch's affected build-number range --
// maxVulnPatch is the highest PATCH release still vulnerable
// (inclusive); fixedVersion is the first patch release that carries the
// fix.
type vulnRange struct {
	major, minor int
	maxVulnPatch int
	fixedVersion string
}

var vulnRanges = []vulnRange{
	{8, 2, 34, "8.2.35"},
	{8, 3, 35, "8.3.36"},
	{8, 4, 26, "8.4.27"},
	{8, 5, 11, "8.5.12"},
}

// eolNoFixBranches are PHP branches old enough to be fully end-of-life,
// with no official upstream fixed version at all for this CVE pair --
// vendors may ship their OWN unofficial backport without bumping the
// version string, so this can only be reported as "likely still
// vulnerable, verify your vendor's own backport," never asserted as a
// hard, version-number-based boundary the way the supported branches
// above can be.
var eolNoFixBranches = [][2]int{{7, 4}, {8, 0}, {8, 1}}

// parseVersion splits "x.y[.z[suffix]]" (e.g. "8.2.30", "8.2.30-dev",
// "8.2") into its numeric major/minor/patch components. A missing or
// non-numeric patch segment is treated as patch=0 (the most
// conservative assumption -- "no patch number visible" never silently
// clears a branch that's otherwise in the vulnerable range).
func parseVersion(v string) (major, minor, patch int, ok bool) {
	parts := strings.SplitN(strings.TrimSpace(v), ".", 3)
	if len(parts) < 2 {
		return 0, 0, 0, false
	}
	var err1, err2 error
	major, err1 = strconv.Atoi(parts[0])
	minor, err2 = strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return 0, 0, 0, false
	}
	if len(parts) >= 3 {
		digits := parts[2]
		end := 0
		for end < len(digits) && digits[end] >= '0' && digits[end] <= '9' {
			end++
		}
		if end > 0 {
			patch, _ = strconv.Atoi(digits[:end])
		}
	}
	return major, minor, patch, true
}

// Check reports whether version (as extracted from a Server/X-Powered-By:
// PHP/x.y.z header, e.g. by cvematch.ExtractFingerprints) falls in
// CVE-2026-109618/CVE-2026-109619's ("PHP2Shell") affected range, and if
// so returns a single Exploited:false Finding naming both CVEs -- see
// this package's own doc comment for why exploitation is never attempted.
// Returns nil for an unparseable version string or one clearly past the
// fixed release for its branch.
//
// SEVERITY GATE (FP fix): a bare Server/X-Powered-By version banner is
// not proof of a vulnerable runtime -- it can be a spoofed/CDN/reverse-
// proxy header with no real PHP behind it, and for an end-of-life branch
// a distro backport can patch the bug WITHOUT bumping the version string.
// So a version-only match is capped Low; it is only escalated to Critical
// for a still-supported branch once the SAFE, non-destructive
// CorroborateGenuinePHP probe actually observes a genuine live PHP
// interpreter at targetURL. EOL-branch matches stay Low regardless (a
// genuine PHP interpreter proves the engine, but not that this build is
// unpatched -- the backport leaves the version string unchanged). This
// mirrors cvematch's version-only Medium-cap discipline. Exploited is
// never set (this probe is deliberately incapable of confirming the bug).
// ctx/client are only used for the corroboration probe; a nil client is
// handled by CorroborateGenuinePHP.
func Check(ctx context.Context, client *http.Client, version, targetURL, rawReq string) *Finding {
	major, minor, patch, ok := parseVersion(version)
	if !ok {
		return nil
	}

	for _, br := range eolNoFixBranches {
		if major != br[0] || minor != br[1] {
			continue
		}
		f := &Finding{
			Title:    "PHP Core RCE (\"PHP2Shell\", CVE-2026-109618 / CVE-2026-109619) possible -- unsupported/EOL PHP branch",
			Severity: SeverityLow, Exploited: false,
			Description: fmt.Sprintf(phpShellDescTemplateEOL, version),
			Evidence:    fmt.Sprintf("X-Powered-By/Server reported PHP %s (branch %d.%d is end-of-life; PHP published no official fixed version number for it, and distro backports patch WITHOUT bumping the version string -- the version banner alone is not proof)", version, major, minor),
			URL:         targetURL, RawRequest: rawReq,
		}
		// EOL stays Low even when corroboration confirms genuine PHP: the
		// version string can't distinguish a backported-and-patched build
		// from an unpatched one. Corroboration still annotates the finding.
		corroborate(ctx, client, targetURL, f)
		return f
	}

	for _, r := range vulnRanges {
		if major != r.major || minor != r.minor {
			continue
		}
		if patch > r.maxVulnPatch {
			return nil // already on or past the fixed version for this branch
		}
		f := &Finding{
			Title:    "PHP Core RCE (\"PHP2Shell\", CVE-2026-109618 / CVE-2026-109619) suspected by version banner",
			Severity: SeverityLow, Exploited: false,
			Description: fmt.Sprintf(phpShellDescTemplate, version, r.fixedVersion),
			Evidence:    fmt.Sprintf("X-Powered-By/Server reported PHP %s (vulnerable range %d.%d.0-%d.%d.%d, fixed in %s)", version, major, minor, major, minor, r.maxVulnPatch, r.fixedVersion),
			URL:         targetURL, RawRequest: rawReq,
		}
		// SEVERITY GATE: only escalate to Critical once a genuine live PHP
		// interpreter is corroborated here; otherwise the version banner
		// alone keeps this Low.
		if c := corroborate(ctx, client, targetURL, f); c.GenuinePHP {
			f.Severity = SeverityCritical
			f.Title = "PHP Core critical RCE (\"PHP2Shell\", CVE-2026-109618 / CVE-2026-109619) -- vulnerable version corroborated on a live PHP interpreter"
		}
		return f
	}
	return nil
}

// corroborate runs the SAFE, non-destructive CorroborateGenuinePHP probe
// against targetURL and folds its result into f (annotation only, via
// EnrichFinding -- it never changes Exploited). The returned Corroboration
// lets Check use GenuinePHP as the severity gate.
func corroborate(ctx context.Context, client *http.Client, targetURL string, f *Finding) Corroboration {
	c := CorroborateGenuinePHP(ctx, client, targetURL)
	c.EnrichFinding(f)
	return c
}

const phpShellRootCause = "CVE-2026-109618 (an out-of-memory condition during hash-table insertion that leaves an uninitialized bucket " +
	"treated as valid during request cleanup) and CVE-2026-109619 (a use-after-free: stale global/worker state left behind by an " +
	"earlier request is reused by a later, unrelated request on the same long-lived worker -- the confirmed path is through " +
	"session.upload_progress, ON by default and reachable even if the application never calls session_start(), when an upload " +
	"stalls past the configured update frequency). Both are unauthenticated, CVSS 9.2, and PHP's own advisory says every " +
	"installation that serves web requests is at risk -- application-level authentication does not block the attack, since PHP " +
	"processes the malicious request before any application code runs."

const phpShellNotExploited = "Not auto-exploited, and this project never will: both bugs are memory-corruption conditions in the PHP " +
	"runtime's own internals, not a web-application bug this scanner can safely confirm the way every other finding here is -- " +
	"any signal strong enough to 'confirm' it further (a memory-exhaustion error, a corrupted session cookie, a crash) IS the " +
	"attack already landing, not a safe probe. The real, public PHP2Shell proof-of-concept exploits work by brute-forcing " +
	"per-PHP-build heap pointer offsets directly against the live worker process -- there is no way to do that safely/generically " +
	"against an arbitrary target; it risks repeatedly crashing the live PHP worker during offset calibration. Verify and exploit " +
	"this manually, in an authorized, controlled way, against a target whose exact PHP build you can calibrate offsets for."

const phpShellReferences = "Official PHP advisories: https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w and " +
	"https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp. Vendor writeups: Datadog Security Labs " +
	"(securitylabs.datadoghq.com/articles/php2shell-critical-vulnerabilities-in-php), Rapid7 (rapid7.com/blog -- search " +
	"\"CVE-2026-109618\"), Palo Alto Networks Unit 42 (unit42.paloaltonetworks.com/cve-2026-109618-cve-2026-109619). Public " +
	"PoC repositories (for manual, authorized testing against a build you control): github.com/syrex1013/php2shell and " +
	"github.com/eness/php2shell-CVE-2026-109618-CVE-2026-109619-PoC."

const phpShellDescTemplate = "This target reports PHP %s, inside the range PHP itself confirms vulnerable to " + phpShellRootCause +
	" Fixed in PHP %s -- upgrading requires restarting every PHP worker, since the fix doesn't take effect on an already-running " +
	"one. " + phpShellNotExploited + " " + phpShellReferences

const phpShellDescTemplateEOL = "This target reports PHP %s, a branch that reached end-of-life before PHP's 2026-10-21 fix for " +
	phpShellRootCause + " PHP published source backports for EOL branches like this one WITHOUT a version-number bump, so the bare " +
	"version string alone can't confirm whether this specific build already carries one -- verify against your OS vendor's own PHP " +
	"package changelog. " + phpShellNotExploited + " " + phpShellReferences
