// Package wpplugincve holds native, hand-built Go implementations of a
// small, curated set of well-known, mass-exploited WordPress plugin/
// theme CVEs -- NOT a generic "download a random exploit-db/GitHub
// script and run it" executor. Deliberately so: an unvetted script
// pulled from the internet and executed automatically would be a real
// risk to the machine RUNNING bbtool itself (a malicious or simply
// broken PoC), independent of whatever authorization exists for
// testing the target. Every entry here instead replicates a real,
// published vulnerability's exact HTTP request by hand, the same way
// bbtool's own middlewarebypass (CVE-2025-29927) and log4shell modules
// already implement one specific CVE natively rather than shelling out
// to someone else's tool.
//
// This is fired automatically once wpscan's own version-matching
// confirms a target plugin/theme falls in a vulnerable range AND that
// specific CVE has a catalog entry here (see scan.go's
// triggerAutoWPPluginExploit) -- for every OTHER WordPress CVE wpscan
// matches (the vast majority; there is no way to generically automate
// arbitrary third-party exploit code safely), the finding keeps
// wpscan's own version-match evidence and points at cvematch for a
// real PoC/reference link, exactly as before.
//
// Every exploiter function below follows the same no-false-positives
// rule as the rest of this project: Exploited=true is only ever
// returned against real, independently-observed evidence (a marker
// string read back from a file bbtool itself wrote and can prove is
// its own, a response signature that could only appear from the
// specific vulnerable code path, etc.) -- never a bare status code or
// guessed content match. And every entry here is required to be
// non-destructive and safely re-runnable against a live production
// site with no lasting side effects (no data deletion, no persistent
// admin account creation, no site-wipe/reinstall flows) -- a
// vulnerability whose only real proof would require a destructive
// action is deliberately left out of this catalog rather than
// automated.
package wpplugincve

import (
	"context"
	"regexp"
	"strings"
)

// Confirmability tiers -- every catalog entry that returns ok=true sets
// exactly one of these on its Finding, so a report reader (and
// scan.go's own consumption site) can tell "bbtool independently
// witnessed the actual impact" apart from "bbtool proved the
// vulnerable code path is real and reachable, but stopped short of
// confirming impact" at a glance, rather than needing to read each
// entry's own Description prose to know which kind of claim this is.
const (
	// TierExploited means Exploited=true: bbtool independently
	// observed the actual impact (a marker it wrote come back
	// executed, a timing oracle it controls scaling proportionally,
	// ...) -- the same bar Exploited=true already means everywhere
	// else in this project.
	TierExploited = "exploited"
	// TierExploitablePrimitive means the vulnerable code path was
	// proven real and reachable by an unauthenticated request (a
	// differential signature, a live endpoint that behaves
	// differently from "not installed"/"patched"), but the actual
	// impact (code execution, data exposure) was NOT independently
	// witnessed -- either because doing so safely would require a
	// destructive/irreversible action this project refuses to
	// automate (see this file's own doc comment), or because the
	// vulnerable operation itself happens on a LATER request/session
	// bbtool has no way to reach unauthenticated (the exact same
	// restraint internal/modules/deserialization's own
	// ProbeJBossInvoker already holds itself to). Exploited is always
	// false alongside this tier.
	TierExploitablePrimitive = "exploitable-primitive"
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
	// ConfirmabilityTier is one of the Tier* constants above -- set by
	// every exploiter that returns ok=true (an entry that returns
	// ok=false never reaches a caller that reads this field at all).
	ConfirmabilityTier string
}

// exploiter runs one catalog entry's native exploit attempt against
// siteRoot (the scheme://host wpscan was invoked against). ok is false
// when the attempt ran but found nothing (the site isn't actually
// vulnerable despite the version match, a WAF interfered, etc.) --
// callers must never treat that as a reason to downgrade or discard
// wpscan's own original finding, only as "nothing further to add".
type exploiter func(ctx context.Context, siteRoot string) (Finding, bool)

type catalogEntry struct {
	// slug is the wpscan plugin/theme slug this entry applies to, e.g.
	// "wp-file-manager" -- matched against the slug extracted from the
	// wpscan finding's own Description (see ExtractPluginSlug).
	slug string
	// cve is the CVE ID this entry targets, e.g. "CVE-2020-25213" --
	// matched against every CVE extracted from the finding's Evidence
	// (see ExtractCVEs). A finding naming a plugin this entry covers
	// but a DIFFERENT CVE never matches this entry -- wpscan's own
	// vulnerability-database matching is what decided which CVE
	// applies, this package only ever acts on that same identification.
	cve     string
	exploit exploiter
}

// catalog is deliberately small: only vulnerabilities with a verified,
// non-destructive, unambiguous confirmation technique belong here. See
// this file's own package doc comment for why the rest of wpscan's
// enormous CVE surface is intentionally NOT auto-exploited.
var catalog []catalogEntry

// pluginSlugRe / themeSlugRe match the exact subject phrasing
// wpscan.go's itemFindings builds via fmt.Sprintf("%s %q", kind,
// it.Slug) -- e.g. `plugin "wp-file-manager"` or `theme "twentyseventeen" version 1.2`.
var (
	pluginSlugRe = regexp.MustCompile(`plugin "([^"]+)"`)
	themeSlugRe  = regexp.MustCompile(`theme "([^"]+)"`)
	cveRe        = regexp.MustCompile(`CVE-\d{4}-\d+`)
)

// ExtractPluginSlug pulls the plugin or theme slug wpscan matched this
// finding against out of its own Description text (built by
// wpscan.vulnDescription/itemFindings) -- there is no separate
// structured slug field on wpscan.Finding itself, so this is the only
// place it survives to. isTheme distinguishes the two subject shapes;
// ok is false for a finding that isn't a plugin/theme match at all
// (WordPress core, a timthumb script, recon findings, ...).
func ExtractPluginSlug(description string) (slug string, isTheme bool, ok bool) {
	if m := pluginSlugRe.FindStringSubmatch(description); m != nil {
		return m[1], false, true
	}
	if m := themeSlugRe.FindStringSubmatch(description); m != nil {
		return m[1], true, true
	}
	return "", false, false
}

// ExtractCVEs pulls every CVE ID referenced in a wpscan finding's
// Evidence field (built by wpscan.referenceEvidence, one reference per
// line) -- a single wpscan vulnerability entry can carry more than one
// CVE ID in rare cases, so every match is returned rather than just
// the first.
func ExtractCVEs(evidence string) []string {
	return cveRe.FindAllString(evidence, -1)
}

// MatchAndRun looks up description's plugin/theme slug and evidence's
// CVE ID(s) against catalog and, on a match, runs that entry's native
// exploiter against siteRoot. ok is false whenever there's no catalog
// entry for this exact slug+CVE pair, OR the entry ran but found
// nothing -- the caller (scan.go's triggerAutoWPPluginExploit) treats
// both identically: nothing further to enrich the original finding
// with, never a reason to alter it.
func MatchAndRun(ctx context.Context, siteRoot, description, evidence string) (Finding, bool) {
	slug, isTheme, ok := ExtractPluginSlug(description)
	if !ok {
		return Finding{}, false
	}
	cves := ExtractCVEs(evidence)
	if len(cves) == 0 {
		return Finding{}, false
	}
	for _, entry := range catalog {
		if !strings.EqualFold(entry.slug, slug) {
			continue
		}
		_ = isTheme // slug alone disambiguates every current catalog entry; kept for future theme entries
		for _, cve := range cves {
			if strings.EqualFold(entry.cve, cve) {
				return entry.exploit(ctx, siteRoot)
			}
		}
	}
	return Finding{}, false
}
