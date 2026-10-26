// Package attackchain synthesizes independently-confirmed findings from
// the SAME scan into a single narrative, higher-impact finding whenever
// two specific confirmed vulnerability classes land on the same host --
// the thing no single scanner (Burp, Nuclei, a manual Wappalyzer-style
// check) ever does, since those only ever report isolated findings.
//
// This is deliberately narrower than internal/correlate: correlate
// actively RE-TESTS a leaked secret/JWT-secret against other assets to
// produce a NEW confirmation. DetectChains never re-tests anything and
// never upgrades a finding that isn't already Exploited==true -- it is
// pure narrative synthesis over findings this scan already independently
// proved, so it inherits the project's false-positive discipline for
// free: weaken or misclassify nothing, just describe the combined
// real-world impact when two proven vulnerabilities coexist on one host.
package attackchain

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"bbtool/internal/store"
)

// Chain is one synthesized multi-finding attack narrative, ready to be
// persisted as an ordinary Finding (Source "attackchain") by the caller.
type Chain struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	// Exploited mirrors this project's own rule everywhere else: true
	// only when the chain's conclusion is a deterministic, no-further-
	// precondition consequence of facts this scan already independently
	// confirmed (e.g. a confirmed XSS makes a CSRF bypass a certainty).
	// A chain that only makes a DIFFERENT attack meaningfully easier or
	// more likely (not a certainty on its own -- e.g. username
	// enumeration plus no login rate-limiting narrows and speeds up
	// credential stuffing, but doesn't complete it) is reported at
	// Exploited:false, the same restraint every individual module in
	// this project already holds itself to.
	Exploited bool
}

// isXSSSource reports whether source is any of the three confirmed-JS-
// execution XSS modules -- treated interchangeably by every rule below
// since what matters for a chain is "attacker script runs in the
// victim's browser on this host", not which crawl path found it.
func isXSSSource(source string) bool {
	return source == "reflectedxss" || source == "storedxss" || source == "domxss"
}

// isBOLASource reports whether source is any broken-object-level-
// authorization-shaped module -- vertical bolacheck, generic apibola,
// or any of apibola's own sub-check Source strings (apibola:function-
// level, apibola:function-level-write, apibola:body-field) and
// graphqlscan's own BOLA sub-check (graphqlscan:mutation-bola). Widened
// from a bare "== apibola" equality check (2026-09) after a live audit
// found those four sub-Source strings are real, independently-persisted
// findings (see scan.go's own persistFindingWithRequest calls for each)
// that the original equality check silently never matched -- meaning
// every rule using this helper (jwt-bola originally, several more
// added below) was already under-covering real apibola/graphqlscan
// findings before this fix, not just the new rules that prompted
// finding it.
func isBOLASource(source string) bool {
	return source == "bolacheck" || source == "apibola" || strings.HasPrefix(source, "apibola:") || source == "graphqlscan:mutation-bola"
}

// isSessionCompromiseAuthharden reports whether an authharden finding is
// the session-fixation or logout-non-invalidation kind -- the two
// authharden checks that mean "an attacker-known session identifier
// keeps working". The OTHER two authharden findings (lockout observed /
// not observed) are about brute-force resistance, an unrelated property,
// and must never feed rule 5 -- authharden has no separate Source string
// per sub-check, so the only way to tell them apart is the Title text
// each constructor hardcodes (see authharden.go's Finding constructors).
func isSessionCompromiseAuthharden(f store.Finding) bool {
	if f.Source != "authharden" {
		return false
	}
	return strings.HasPrefix(f.Title, "Session fixation") || strings.HasPrefix(f.Title, "Session not invalidated")
}

// csrfTokenPresentTitle mirrors webenum's own CSRFTokenPresentTitle
// constant (csrf.go) by exact literal string, the same convention every
// other exact-Title-match helper in this file already uses (e.g.
// isWPConfigOrDBLeak, isSessionCompromiseAuthharden) rather than
// importing that package just for one constant. Any wording change to
// webenum.CSRFTokenPresentTitle must be mirrored here too.
const csrfTokenPresentTitle = "CSRF-protected form present (token found)"

// isCSRFTokenPresentFinding reports whether f is webenum's own
// CheckCSRFTokenPresent finding -- a state-changing form that DOES carry
// a recognized anti-CSRF token (as opposed to CheckCSRFProtection's
// "missing token" finding, which shares the same Source string but a
// different Title). The xss-csrf rule below needs to tell these two
// apart since the correct chain description differs: a missing token is
// itself the gap; a present token is defeated ONLY via the confirmed
// XSS, and saying otherwise would wrongly claim a genuinely well-
// implemented token has its own flaw.
func isCSRFTokenPresentFinding(f store.Finding) bool {
	return f.Source == "webenum:csrf" && f.Title == csrfTokenPresentTitle
}

// isNoLockoutAuthharden reports whether an authharden finding is
// specifically "no lockout/rate-limiting observed" -- authharden's OWN
// doc comment (BruteForceFinding) already names this exact combination
// with username enumeration as the reason it matters; this is that
// same reasoning made into a chain. The OTHER brute-force finding
// ("Account lockout/rate-limiting observed", a healthy result) and the
// two session-related findings must never match this helper.
func isNoLockoutAuthharden(f store.Finding) bool {
	return f.Source == "authharden" && f.Title == "No account lockout/rate-limiting observed"
}

// isRCESource reports whether source is one of this project's
// hand-verified remote-code-execution-class modules -- deliberately
// narrower than "any Critical finding" (e.g. blindsqli/sqlmap can be
// Critical but is data access, not necessarily code execution on the
// host itself) so rule 9 below only fires for genuine RCE.
func isRCESource(source string) bool {
	switch source {
	case "cmdinjection", "ssti", "deserialization", "log4shell":
		return true
	default:
		return false
	}
}

// wpCVEMatchDescPrefix is the exact, literal prefix wpscan.go's own
// vulnDescription always builds a version-matched CVE finding's
// Description with (see wpscan.go: `desc := fmt.Sprintf("wpscan
// matched a known vulnerability against %s: %s.", subject, v.Title)`)
// -- scan.go's own triggerAutoWPPluginExploit already greps this exact
// same prefix to decide whether a wpscan finding is a real,
// version-matched CVE at all (as opposed to wpscan's OTHER finding
// shapes sharing the same "wpscan" Source: username enumeration,
// exposed config backup/database export, XML-RPC/timthumb recon) --
// reused here rather than reimplemented, same standard as everywhere
// else in this project.
const wpCVEMatchDescPrefix = "wpscan matched a known vulnerability against"

// isWPCVEMatch reports whether f is a real, version-matched WordPress
// plugin/theme CVE finding (as opposed to a recon/informational wpscan
// finding sharing the same Source string).
func isWPCVEMatch(f store.Finding) bool {
	return f.Source == "wpscan" && strings.HasPrefix(f.Description, wpCVEMatchDescPrefix)
}

// wpRCEKeywordRe matches a WPScan Vulnerability Database title's own
// wording for genuinely code-execution-capable CVE classes only --
// "file upload" (the classic webshell-drop path), "remote code
// execution", "code execution". Deliberately NARROWER than
// wpFileRCESQLiCVERe below (excludes "file download"/"arbitrary file
// read"/"SQL injection", which are real bugs but not RCE), matching
// isRCESource's own existing doc comment: "narrower than any Critical
// finding... so this rule only fires for genuine RCE". Feeds
// isWPRCECVE below, which additionally requires bbtool's OWN
// confirmation (Exploited==true, via wpplugincve's native exploit
// catalog or scan.go's nuclei-CVE-template auto-fire) -- never fires
// off wpscan's version-match alone.
var wpRCEKeywordRe = regexp.MustCompile(`(?i)file upload|remote code execution|\bcode execution\b`)

// isWPRCECVE reports whether f is a wpscan CVE-match finding that
// bbtool independently confirmed exploited (via wpplugincve's native
// exploit catalog, or scan.go's nuclei-CVE-template auto-fire -- see
// scan.go's triggerAutoWPPluginExploit, which is the ONLY code path
// that ever sets Exploited=true on a wpscan finding via
// updateFindingResult) AND whose title is RCE-shaped. This is
// deliberately broader than hardcoding wpplugincve's own tiny 4-plugin
// catalog by slug: any wpscan-matched CVE nuclei's own official
// template corpus independently confirms works exactly the same way,
// and a plugin slug isn't even available as a separate structured
// field on a persisted store.Finding to match on -- only Title/
// Description text is.
func isWPRCECVE(f store.Finding) bool {
	return isWPCVEMatch(f) && f.Exploited && wpRCEKeywordRe.MatchString(f.Title)
}

// wpFileRCESQLiCVERe is wpRCEKeywordRe's broader sibling, used only by
// the UNCONFIRMED wpcve-leaked-creds-unconfirmed rule below (which
// stays honestly Exploited:false regardless) -- WPScan's API returns
// real, human-written titles like "Duplicator < 1.3.28 - Unauthenticated
// Arbitrary File Download" or "WooCommerce <= 3.3.1 - Unauthenticated
// SQL Injection" (confirmed via wpscan.go: `Title: v.Title`, passed
// straight through from the API, never synthesized by bbtool) -- these
// titles reliably carry their own vulnerability-class wording, the
// same reasoning this project already applies to wpscan's username-
// enumeration title ("WordPress username enumerated:") in the existing
// enum-nolockout rule. Broader than wpRCEKeywordRe is fine here
// specifically because the resulting chain never claims more than
// "worth checking manually" -- see that rule's own doc comment.
var wpFileRCESQLiCVERe = regexp.MustCompile(`(?i)file upload|file download|arbitrary file|remote code execution|\bcode execution\b|sql injection`)

// wpAuthBypassCVERe is wpFileRCESQLiCVERe's counterpart for the
// auth-bypass/privilege-escalation CVE class -- kept as a separate,
// narrower regex (not folded into the one above) since it feeds a
// DIFFERENT chain (XML-RPC brute-force amplification below), not the
// leaked-credential one.
var wpAuthBypassCVERe = regexp.MustCompile(`(?i)authentication bypass|auth(?:entication)? bypass|privilege escalation|login bypass`)

// isWPConfigOrDBLeak reports whether f is wpscan's own confirmed
// (VerifyFindings live-re-fetched and matched real secret-shaped
// content -- see wpscan.go's VerifyFindings doc comment) exposed
// wp-config.php backup or database export finding -- the exact same
// "a real, live-verified credential leak" class gitsecrets already
// represents in the existing rce-leaked-creds rule, just sourced from
// wpscan's own backup/export discovery instead of exposed .git
// history. Real-world precedent this pairing is grounded in: CVE-2015-
// 10134/CVE-2016-20076 (WordPress Simple Backup, unauthenticated
// wp-config.php download) and CVE-2025-11705 (Anti-Malware Security,
// arbitrary file read reaching wp-config.php) are real CVEs that ARE
// this exact chain in one bug -- confirming a vulnerable-plugin CVE
// leading straight to wp-config.php/DB-credential exposure is a
// documented, common real-world pattern, not a speculative pairing.
func isWPConfigOrDBLeak(f store.Finding) bool {
	return f.Source == "wpscan" && f.Exploited && (f.Title == "Exposed WordPress configuration backup" || f.Title == "Exposed WordPress database export")
}

// isWPXMLRPCAmplification reports whether f is wpxmlrpc's own
// confirmed system.multicall brute-force-batching primitive (Exploited
// unconditionally true when this specific finding fires -- see
// wpxmlrpc.go: the bundled-call-execution proof stands on its own,
// independent of any actual credential guess). Real-world grounding:
// this is the documented "brute-force amplification via XML-RPC" attack
// (Sucuri's own writeup on WordPress XML-RPC pingback/multicall abuse)
// -- system.multicall lets an attacker bundle hundreds of login guesses
// into ONE HTTP request, bypassing any rate limit keyed on request
// count rather than attempt count.
func isWPXMLRPCAmplification(f store.Finding) bool {
	return f.Source == "wpxmlrpc" && f.Exploited && f.Title == "WordPress XML-RPC system.multicall accepts brute-force-amplifiable batching"
}

// jslibsVulnKeywordRe matches jslibs' own Title wording (built in
// jslibs.go's findingFor as "Vulnerable JS library: <component>
// <version> -- <retire.js summary text>") for the two vulnerability
// classes with a real, documented path to actual script execution --
// XSS and prototype pollution. Deep research (multiple real CVE
// analyses -- CVE-2019-11358 jQuery $.extend, CVE-2020-8203 lodash
// defaultsDeep, both Object.prototype pollution; Snyk/Doyensec writeups
// on prototype-pollution gadget chains reaching DOM sinks) confirms the
// mechanism is real, but ALSO confirms the specific overclaim this
// project must never make: "if the website imports the whole library
// but never calls the vulnerable function, the vulnerability cannot be
// triggered" (a direct finding from that research). jslibs never proves
// the specific vulnerable function is actually invoked -- it only
// proves the library's version is present -- so this helper feeds a
// chain that stays honestly Exploited:false, see jslibs-xss-colocation
// below.
var jslibsVulnKeywordRe = regexp.MustCompile(`(?i)cross-site scripting|\bxss\b|prototype pollution`)

// cvematchProtoPollutionGadgetRe matches a cvematch finding's own
// Description -- which is NVD's real, unedited English CVE description
// text (see cvematch.Lookup's own desc field) -- for the specific,
// well-documented bug shape this project's protopollution package
// exists to generically detect: a library that does not itself create
// a prototype-pollution vulnerability, but contains a GADGET that reads
// an attacker-controlled value back OFF Object.prototype once some
// OTHER vulnerability has already placed one there (confirmed via deep
// research against the real GHSA-3g43-6gmg-66jw/CVE-2026-44495 advisory
// for axios before writing this pattern -- that advisory's own words
// are "Axios does not itself create the prototype pollution" and
// "requires ... a separate prototype-pollution vulnerability").
// Deliberately keyword-based on the GENERIC bug class, not the word
// "axios" -- this is written to also catch any FUTURE CVE of the
// identical shape in a different library (lodash, express, any other
// npm package with its own documented prototype-pollution gadget),
// which is exactly this rule's point: protopollution's own generic,
// gadget-table detection is the other half of this same design.
var cvematchProtoPollutionGadgetRe = regexp.MustCompile(`(?i)prototype.pollution|object\.prototype`)

// hostOf normalizes a finding URL down to a bare, lowercased hostname
// with any "www." prefix stripped, mirroring scan.go's own
// normalizedFinalHost so "example.com" and "www.example.com" findings
// still chain together as the same host.
func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
}

// rule matches a pair of Exploited findings on the same host and
// describes the combined narrative when they both fire.
type rule struct {
	name  string // for the representative-pairing tie-break sort, stable output
	match func(a, b store.Finding) bool
	build func(host string, a, b store.Finding) Chain

	// crossHost, when true, makes DetectChains match this rule's a/b
	// pair across the WHOLE scan's finding set instead of grouping by
	// host first -- for the rare chain where the two sides genuinely
	// aren't expected to share a hostname. Two real cases need this:
	// (1) jslibs' own finding URL is the vulnerable SCRIPT's URL, which
	// is very commonly a third-party CDN host (jsdelivr/cdnjs/googleapis)
	// entirely different from the page host that actually loads and
	// executes it -- grouping by hostOf(a.URL) would silently never
	// match the real page's XSS finding at all. (2) a CORS
	// misconfiguration on one host is exploited FROM a different,
	// attacker-reachable origin (a same-scope subdomain with confirmed
	// XSS) -- the whole point of the CORS+XSS chain is that the two
	// sides are on different hosts. Safe to do without an extra
	// same-scope guard: DetectChains is always called with ONE scan's
	// own finding set (see scan.go's own call site), which by
	// construction already means every host present belongs to that
	// same scan's target scope -- there is no risk of pairing findings
	// from an unrelated engagement.
	crossHost bool
}

func evidenceLine(f store.Finding) string {
	ev := f.Evidence
	if len(ev) > 200 {
		ev = ev[:200] + "..."
	}
	return fmt.Sprintf("- #%d %q (%s): %s", f.ID, f.Title, f.Source, ev)
}

var rules = []rule{
	{
		name: "takeover",
		match: func(a, b store.Finding) bool {
			// Exploited required on both sides here (and in every other
			// rule below unless its own comment says otherwise) -- this
			// used to be enforced once, up front, by DetectChains' own
			// blanket filter; moved into each rule individually so a rule
			// with a genuinely different, more permissive requirement
			// (enum-nolockout, clickjack-csrf below) can say so explicitly
			// instead of being silently gated out before it ever runs.
			return a.Source == "takeover" && a.Exploited && b.Source != "takeover" && b.Exploited
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Full host compromise via subdomain takeover on " + host,
				Severity: "Critical", Exploited: true,
				Description: "This scan confirmed a subdomain takeover on " + host + " -- an attacker can claim the dangling DNS record " +
					"and serve arbitrary content as this host. The SAME host also has an independently confirmed \"" + b.Title + "\" finding. " +
					"Once an attacker controls DNS for this host, that finding's impact is no longer bounded by the original application at all: " +
					"the attacker can reproduce it (or anything else) from content they fully control, served with this host's own trusted origin, " +
					"TLS certificate, and cookie scope.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		name: "jwt-bola",
		match: func(a, b store.Finding) bool {
			return a.Source == "jwtscan" && a.Exploited && isBOLASource(b.Source) && b.Exploited
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Forged JWT + broken object-level authorization on " + host,
				Severity: "Critical", Exploited: true,
				Description: "This scan confirmed a forgeable/crackable JWT (\"" + a.Title + "\") is accepted by " + host + ", and separately confirmed " +
					"broken object-level authorization (\"" + b.Title + "\") on the same host. Chained together: an attacker who was never issued " +
					"a valid session at all can forge a token for ANY identity and use the object-level authorization gap to read or modify other " +
					"users' data -- horizontal or vertical account takeover without ever authenticating as a real user.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		name: "xss-csrf",
		match: func(a, b store.Finding) bool {
			// b (the CSRF finding) is deliberately NOT required to be
			// independently Exploited -- webenum's own CSRF checks
			// (csrf.go) are explicitly heuristic-only and never set
			// Exploited=true on their own by design (see that file's own
			// doc comment), so requiring it here (the ORIGINAL bug, from
			// before this rule's match logic was made explicit) meant
			// this rule could never fire against a real scan at all,
			// despite passing its own test with synthetic exploited=true
			// data that no real CSRF finding ever actually carries. The
			// confirmed XSS alone is what makes this chain deterministic:
			// script execution in the victim's authenticated tab doesn't
			// need the CSRF heuristic to be independently proven first.
			//
			// b.Source=="webenum:csrf" covers BOTH of that package's own
			// findings sharing this Source string: CheckCSRFProtection's
			// "no token at all" finding AND CheckCSRFTokenPresent's
			// "token found" one (see isCSRFTokenPresentFinding below) --
			// deliberately, since a confirmed XSS defeats a CSRF defense
			// EITHER way (see this rule's own build() doc comment for
			// why a present token is no exception).
			return isXSSSource(a.Source) && a.Exploited && b.Source == "webenum:csrf"
		},
		build: func(host string, a, b store.Finding) Chain {
			// Found live (2026-09-30, DVWA's own real "CSRF" lab at its
			// High level, via a published technique --
			// github.com/dev-angelist/Writeups-and-Walkthroughs,
			// dvwa/csrf.md): a genuinely session-bound, server-validated
			// token (DVWA's own user_token, checked with a strict !==
			// comparison) is still defeated end to end by a SAME-origin
			// XSS that reads the live token value straight out of the DOM
			// and submits the protected form with it. Before this branch
			// existed, fixing the token-name-recognition false positive in
			// CheckCSRFProtection (a separate, legitimate fix --
			// "user_token" wasn't recognized as a CSRF-token-shaped field
			// name at all) would have silently made THIS rule stop firing
			// too, since it only ever paired against the "missing token"
			// finding -- a properly-token-protected form would then chain
			// with nothing, wrongly implying no CSRF-via-XSS risk existed
			// just because the token itself happens to be well
			// implemented. PortSwigger's own CSRF documentation is
			// explicit this isn't DVWA-specific: "If the website is
			// vulnerable to XSS, this can be used to bypass CSRF defenses"
			// -- a same-origin XSS defeats ANY token, strong or weak,
			// because the attacker's script has the exact same DOM access
			// as the page's own legitimate code.
			if isCSRFTokenPresentFinding(b) {
				return Chain{
					Title:    "XSS bypasses CSRF token protection on " + host,
					Severity: "Critical", Exploited: true,
					Description: "This scan confirmed real script execution (\"" + a.Title + "\") on " + host + ", where a separately-observed " +
						"state-changing form DOES carry a recognized anti-CSRF token (\"" + b.Title + "\"). A token-based defense -- however well " +
						"implemented (session-bound, strictly compared server-side) -- does NOT protect against a same-origin XSS: per PortSwigger's " +
						"own CSRF documentation, an attacker's script has the same DOM access as the page's own legitimate code, so it can read the " +
						"CURRENT, valid token value directly out of the page and submit this form with it. The token only ever defended against a " +
						"BLIND, cross-site attacker who never obtains a valid token value -- it was never a defense against script already running " +
						"in the victim's own authenticated tab, which is exactly what the confirmed XSS provides.",
					Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
					URL:      a.URL,
				}
			}
			return Chain{
				Title:    "XSS + missing CSRF protection on " + host,
				Severity: "Critical", Exploited: true,
				Description: "This scan confirmed real script execution (\"" + a.Title + "\") and, separately, that state-changing requests on " + host +
					" aren't protected by a CSRF token bound to the victim's own session (\"" + b.Title + "\"). Chained together, the CSRF gap stops " +
					"mattering as a \"needs the victim to click a crafted link\" issue: the confirmed XSS lets an attacker's script silently fire those " +
					"same state-changing requests directly from the victim's already-open, authenticated tab -- a full, same-origin CSRF bypass that " +
					"needs no victim interaction beyond having the vulnerable page open.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		name: "openredirect-oauth",
		match: func(a, b store.Finding) bool {
			return a.Source == "openredirect" && a.Exploited && b.Source == "oauthscan" && b.Exploited
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Open redirect + OAuth redirect_uri gap on " + host,
				Severity: "Critical", Exploited: true,
				Description: "This scan confirmed an open redirect (\"" + a.Title + "\") and, separately, an OAuth redirect_uri/same-origin validation " +
					"gap (\"" + b.Title + "\") on " + host + ". Chained together, the open redirect gives an attacker a same-host URL that survives " +
					"the OAuth flow's own origin check but ultimately bounces the browser off-host with the authorization code/token still attached -- " +
					"OAuth code/token theft and account takeover, without the victim ever leaving what looks like a trusted login flow.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		name: "session-xss",
		match: func(a, b store.Finding) bool {
			return isSessionCompromiseAuthharden(a) && a.Exploited && isXSSSource(b.Source) && b.Exploited
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Session fixation/persistence + XSS on " + host,
				Severity: "Critical", Exploited: true,
				Description: "This scan confirmed \"" + a.Title + "\" (an attacker-known session identifier keeps working on " + host + ") and, " +
					"separately, real script execution (\"" + b.Title + "\") on the same host. Chained together: an attacker plants a known session " +
					"identifier on the victim ahead of time, then uses the confirmed XSS to force the victim's browser to authenticate under that " +
					"same identifier (or simply waits, since the identifier survives logout) -- full, end-to-end session hijack rather than two " +
					"separate, lower-impact findings.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		// Real-world precedent: Capital One, 2019 -- an SSRF vulnerability
		// reached the AWS EC2 instance metadata service, retrieved IAM
		// credentials, and used them against an S3 bucket to exfiltrate
		// over 100 million customer records. Both sides here are already
		// independently Exploited==true (a confirmed metadata leak, a
		// confirmed open/misconfigured cloud storage bucket) -- the chain
		// is that the very credentials the SSRF just leaked are a
		// plausible, direct route to the SAME cloud provider's storage
		// this scan separately proved is reachable.
		name: "ssrf-metadata-cloudstorage",
		match: func(a, b store.Finding) bool {
			return a.Source == "ssrf" && a.Exploited && strings.Contains(a.Title, "instance metadata leaked") &&
				b.Source == "cloudstorage" && b.Exploited
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "SSRF-to-cloud-metadata + exposed cloud storage on " + host,
				Severity: "Critical", Exploited: true,
				Description: "This scan confirmed SSRF reaching the cloud instance metadata service (\"" + a.Title + "\") on " + host +
					", and separately confirmed exposed/misconfigured cloud storage (\"" + b.Title + "\") likely belonging to the same cloud account. " +
					"This is the same real-world chain behind the 2019 Capital One breach: an SSRF vulnerability reached AWS's metadata service, " +
					"retrieved IAM credentials, and used them to exfiltrate data from an S3 bucket. The IAM credentials this scan's SSRF finding " +
					"already retrieved are a direct, plausible route to the same storage this scan independently proved is reachable -- verify " +
					"manually whether the leaked credentials' IAM permissions actually cover this specific bucket/container before treating this " +
					"as a complete, proven exfiltration path.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		// PortSwigger's own clickjacking guidance is explicit that a CSRF
		// token does NOT stop clickjacking: the victim's real, already-
		// authenticated browser submits the form, token and all, exactly
		// as it would for a real click -- the token defends against a
		// forged CROSS-ORIGIN submission, not a same-origin submission
		// the victim was tricked into making via an invisible iframe.
		// Neither side is individually Exploited (both are static/
		// heuristic checks -- missing header, missing hidden field -- by
		// design, see each check's own doc comment), but combined they
		// describe a well-established, deterministic bypass technique
		// with no further precondition beyond a victim visiting an
		// attacker page, so this chain itself is reported Exploited:true,
		// same as this project's other technique-combination chains.
		name: "clickjack-csrf",
		match: func(a, b store.Finding) bool {
			return a.Source == "webenum" && a.Title == "Missing clickjacking protection" && b.Source == "webenum:csrf"
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Clickjacking + missing CSRF protection on " + host,
				Severity: "High", Exploited: true,
				Description: "This scan confirmed " + host + " sends no X-Frame-Options/frame-ancestors protection (\"" + a.Title + "\") and, " +
					"separately, that a state-changing form has no visible anti-CSRF token (\"" + b.Title + "\"). Chained together: an attacker " +
					"frames the vulnerable page in an invisible iframe on their own site and tricks the victim into clicking through to it -- the " +
					"victim's own, already-authenticated browser submits the real form, CSRF token or not, because a CSRF token only defends " +
					"against a forged CROSS-origin submission, not a same-origin one the victim was visually tricked into making themselves.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		// authharden's own BruteForceFinding doc comment already names
		// this exact combination as the reason missing rate-limiting
		// matters more than it looks alone: username enumeration narrows
		// the credential-stuffing/brute-force target list, and no lockout
		// means every one of those narrowed guesses can be tried at full
		// speed. Neither finding is individually Exploited (enumerating a
		// username isn't itself unauthorized access, and "no lockout
		// observed" is a property, not a completed attack), and this
		// chain doesn't complete a credential-stuffing attack either --
		// it only makes one meaningfully more practical -- so this is
		// reported at Exploited:false, honestly describing an amplified
		// risk rather than a proven compromise.
		name: "enum-nolockout",
		match: func(a, b store.Finding) bool {
			return a.Source == "wpscan" && strings.HasPrefix(a.Title, "WordPress username enumerated:") && isNoLockoutAuthharden(b)
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Username enumeration + no login rate-limiting on " + host,
				Severity: "High", Exploited: false,
				Description: "This scan enumerated a real, valid username (\"" + a.Title + "\") and, separately, confirmed this host's login " +
					"has no lockout or rate-limiting (\"" + b.Title + "\"). Neither finding is a compromise on its own, but combined they make " +
					"credential-stuffing/brute-force meaningfully more practical: an attacker already knows a real account to target and can try " +
					"passwords against it at full, unthrottled speed instead of guessing usernames blind. Worth prioritizing a rate-limiting/" +
					"lockout fix on this login specifically, since the username side is already known.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		// A confirmed RCE-class bug already gives arbitrary code
		// execution on the host; a separately-confirmed real credential
		// extracted from this SAME host's own exposed .git history
		// (gitsecrets, which only ever reaches Exploited=true after
		// actually verifying the extracted credential -- see its own doc
		// comment) is a concrete, ready-to-use pivot target once that
		// code execution is used to reach wherever that credential
		// actually grants access (a database, an internal service, a
		// cloud API) -- the standard post-exploitation "loot the repo
		// for creds, then pivot" pattern.
		name: "rce-leaked-creds",
		match: func(a, b store.Finding) bool {
			// Widened (2026-09) to also recognize a wpscan-sourced,
			// bbtool-confirmed RCE-class CVE (isWPRCECVE) alongside the
			// original hand-picked module list, and a leaked credential
			// from wpscan's OWN confirmed config-backup/database-export
			// discovery (isWPConfigOrDBLeak) alongside gitsecrets --
			// same underlying "code execution + a real, verified
			// credential" story, just two more real sources for each
			// side. See isWPRCECVE/isWPConfigOrDBLeak's own doc
			// comments for why each is safe to fold into this already-
			// deterministic (both sides independently Exploited==true)
			// rule rather than needing its own separate rule.
			return (isRCESource(a.Source) || isWPRCECVE(a)) && a.Exploited &&
				((b.Source == "gitsecrets" && b.Exploited) || isWPConfigOrDBLeak(b))
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Remote code execution + leaked credentials on " + host,
				Severity: "Critical", Exploited: true,
				Description: "This scan confirmed remote code execution (\"" + a.Title + "\") and, separately, a real, verified credential leaked " +
					"on this same host (\"" + b.Title + "\"). Chained together: code execution on this host is a ready " +
					"platform to actually USE that leaked credential (reach an internal-only database/service the credential authenticates to, " +
					"pivot to another host on the same network, or use it as a foothold beyond what the RCE alone reaches) -- full compromise " +
					"and lateral-movement risk, not just an isolated host takeover.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		// Real-world precedent: CVE-2015-10134/CVE-2016-20076 (WordPress
		// Simple Backup plugin, unauthenticated path traversal straight
		// to wp-config.php download) and CVE-2025-11705 (Anti-Malware
		// Security plugin, arbitrary file read reaching wp-config.php)
		// are real CVEs that ARE literally this chain in one bug --
		// confirming this exact pairing is a documented, common
		// real-world pattern. This rule differs from rce-leaked-creds
		// above in one deliberate way: the "a" side here is NOT
		// independently confirmed by bbtool (wpscan only version-
		// matched it; bbtool's own auto-exploit attempt either didn't
		// apply or didn't succeed -- see wpscanUnexploitableReason's own
		// notes appended to the finding). Reported honestly at
		// Exploited:false -- a priority pointer ("here's a real, live-
		// verified credential, and a plugin CVE that, if it actually
		// works, gives you a platform to use it"), not a proven chain.
		// !a.Exploited excludes the case rce-leaked-creds above already
		// covers deterministically, so the same finding pair never
		// produces two overlapping/redundant chain findings.
		name: "wpcve-leaked-creds-unconfirmed",
		match: func(a, b store.Finding) bool {
			return isWPCVEMatch(a) && !a.Exploited && wpFileRCESQLiCVERe.MatchString(a.Title) &&
				((b.Source == "gitsecrets" && b.Exploited) || isWPConfigOrDBLeak(b))
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Unconfirmed high-risk plugin CVE + leaked credentials on " + host,
				Severity: "High", Exploited: false,
				Description: "This scan matched an installed plugin/theme version against a known, high-impact CVE (\"" + a.Title + "\") and, " +
					"separately, a real, live-verified credential leaked on this same host (\"" + b.Title + "\"). bbtool's own automatic exploit " +
					"attempt for this CVE did not confirm exploitation (see this finding's own notes on why), so this is NOT a proven chain -- " +
					"but if the CVE is genuinely still exploitable here (manual verification recommended, wpscan's version-match can be a false " +
					"positive), it would give a ready platform to actually use the leaked credential this scan already confirmed is real.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		// Real-world grounding: WordPress XML-RPC's system.multicall
		// primitive (Sucuri's own writeup on brute-force amplification
		// via XML-RPC) lets hundreds of login guesses ride in ONE HTTP
		// request, bypassing any rate limit keyed on request count --
		// wpxmlrpc's own finding already proves that exact primitive
		// works against this host (Exploited unconditionally true when
		// it fires, see isWPXMLRPCAmplification's own doc comment). A
		// wpscan-matched auth-bypass/privilege-escalation CVE on the
		// SAME host means an attacker doesn't even need a real password
		// guess to land -- either primitive alone gets more dangerous in
		// the other's presence. Exploited:false: as with
		// wpcve-leaked-creds-unconfirmed above, the CVE side is only
		// version-matched, not independently confirmed by bbtool.
		name: "wpcve-xmlrpc-amplification",
		match: func(a, b store.Finding) bool {
			return isWPCVEMatch(a) && !a.Exploited && wpAuthBypassCVERe.MatchString(a.Title) && isWPXMLRPCAmplification(b)
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Unconfirmed auth-bypass plugin CVE + XML-RPC brute-force amplification on " + host,
				Severity: "High", Exploited: false,
				Description: "This scan matched an installed plugin/theme version against a known authentication-bypass/privilege-escalation CVE " +
					"(\"" + a.Title + "\") and, separately, confirmed this host's XML-RPC endpoint accepts system.multicall batching (\"" + b.Title +
					"\") -- a real, proven primitive that bundles hundreds of login attempts into one HTTP request, bypassing any rate limit keyed " +
					"on request count. Neither is a proven compromise alone, but combined they describe a host where brute-forcing is unusually " +
					"cheap AND, if the CVE is genuinely still exploitable (manual verification recommended), a login might not even be needed.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		// Real-world grounding: PortSwigger's own CORS-misconfiguration
		// research ("Exploiting CORS misconfigurations for Bitcoins and
		// Bounties") -- a server reflecting an arbitrary Origin back
		// WITH Access-Control-Allow-Credentials:true lets any page read
		// authenticated API responses cross-origin. webenum's own
		// CheckCORS only ever sets Exploited=true for exactly that
		// credentialed case (see cors.go), proven with a real response
		// header, not inferred. crossHost: true because the whole point
		// is the two sides are on DIFFERENT hosts -- an attacker with
		// script execution on ANY in-scope origin (the confirmed XSS)
		// can fire the credentialed cross-origin request against the
		// CORS-misconfigured host and read the response. Both sides are
		// independently Exploited==true and this is a direct,
		// no-further-precondition consequence of both facts together,
		// same reasoning standard as the existing takeover rule.
		name:      "cors-credentialed-xss",
		crossHost: true,
		match: func(a, b store.Finding) bool {
			return a.Source == "webenum:cors" && a.Exploited && isXSSSource(b.Source) && b.Exploited && hostOf(a.URL) != hostOf(b.URL)
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Credentialed CORS misconfiguration + cross-origin XSS on " + hostOf(a.URL),
				Severity: "Critical", Exploited: true,
				Description: "This scan confirmed " + hostOf(a.URL) + " reflects an arbitrary Origin with credentials allowed (\"" + a.Title +
					"\"), and separately confirmed real script execution on " + hostOf(b.URL) + " (\"" + b.Title + "\"), an in-scope origin from " +
					"this same engagement. Chained together: an attacker who runs script in a victim's browser via the confirmed XSS can fire a " +
					"credentialed cross-origin request straight at " + hostOf(a.URL) + " and read the authenticated response -- cross-origin data " +
					"theft using the victim's own cookies, no separate vulnerability needed on " + hostOf(a.URL) + " itself beyond the CORS gap " +
					"already proven.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		// Deep research (multiple real CVE analyses of prototype-
		// pollution-to-XSS gadget chains, e.g. CVE-2019-11358/
		// CVE-2020-8203) confirms the mechanism is real but ALSO
		// confirms the exact overclaim this rule must never make:
		// "pollution alone is not a vulnerability -- you need a gadget",
		// and a scanner that only detects the library version present
		// (which is all jslibs ever does) cannot tell whether that
		// gadget is actually reachable. So this chain stays honestly
		// Exploited:false -- it reports a measured, factual co-
		// occurrence (a known-vulnerable script, by class matching the
		// SAME kind of bug -- XSS/prototype-pollution -- as an
		// independently PROVEN XSS elsewhere in this same engagement),
		// worth elevated priority, WITHOUT ever claiming the library
		// caused that XSS. crossHost: true because jslibs' own finding
		// URL is the vulnerable SCRIPT's URL, which is very commonly a
		// third-party CDN host (jsdelivr/cdnjs/googleapis) entirely
		// different from whatever page host actually loads it and
		// carries the confirmed XSS.
		name:      "jslibs-xss-colocation",
		crossHost: true,
		match: func(a, b store.Finding) bool {
			return a.Source == "jslibs" && jslibsVulnKeywordRe.MatchString(a.Title) && isXSSSource(b.Source) && b.Exploited
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Known-vulnerable JS library alongside confirmed XSS on " + hostOf(b.URL),
				Severity: "High", Exploited: false,
				Description: "This scan found a known-vulnerable JavaScript library whose own advisory describes an XSS/prototype-pollution-class " +
					"issue (\"" + a.Title + "\") loaded somewhere in this engagement's scope, and separately confirmed REAL script execution " +
					"elsewhere (\"" + b.Title + "\" on " + hostOf(b.URL) + "). This is NOT a claim that the library caused the confirmed XSS -- " +
					"bbtool has no way to prove the library's specific vulnerable function is actually invoked, only that its version is present " +
					"-- but a host that already has one proven script-execution issue and a separately-flagged vulnerable library of the same " +
					"general class is worth a closer manual look at whether the library is a contributing factor or a second, independent issue.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      b.URL,
			}
		},
	},
	{
		// protopollution independently PROVES (via a real, observable
		// HTTP side effect -- see its own package doc comment) that an
		// unsafe recursive merge somewhere in this application lets an
		// attacker write onto Object.prototype. cvematch separately
		// flagging a library (axios's CVE-2026-44495 is the one that
		// prompted this rule, but see cvematchProtoPollutionGadgetRe's
		// own doc comment for why this is written generically) whose
		// OWN advisory describes a gadget that reads a value back OFF
		// the prototype completes BOTH halves of that advisory's own
		// documented precondition ("a separate prototype-pollution
		// vulnerability" + "Axios ... treat[s] that inherited value as
		// request configuration"). Exploited: true is honest here --
		// unlike jslibs-xss-colocation above (which can only prove a
		// library VERSION is present, never that pollution genuinely
		// reaches it), this rule only fires once protopollution has
		// already independently confirmed the precondition for real.
		// What's NOT claimed: full exploitation (credential/response-
		// data exposure) needs the polluted gadget property to hold an
		// actual JavaScript FUNCTION value, which a generic JSON-body/
		// query-string pollution vector cannot inject (JSON has no
		// function literal) -- the Description says this explicitly
		// rather than implying RCE/data-theft was achieved.
		name: "protopollution-gadget-chain",
		match: func(a, b store.Finding) bool {
			return a.Source == "protopollution" && a.Exploited && b.Source == "cvematch" && cvematchProtoPollutionGadgetRe.MatchString(b.Description)
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Confirmed prototype pollution chains into a known library gadget on " + host,
				Severity: "Critical", Exploited: true,
				Description: "This scan independently CONFIRMED server-side prototype pollution on this host via a real, observable HTTP side " +
					"effect (\"" + a.Title + "\") -- proof that some unsafe recursive merge of request input reaches Object.prototype itself, not " +
					"just a theoretical risk. Separately, this scan detected a library version (\"" + b.Title + "\") whose own public advisory " +
					"describes exactly the other half of this bug: a gadget that reads an attacker-controlled value back OFF the polluted " +
					"prototype and treats it as trusted internal configuration. Both documented preconditions for that advisory are met on this " +
					"host. NOT claimed: this does not prove full exploitation (e.g. credential or response-data exposure) was achieved -- the " +
					"advisory's most severe impact requires the polluted property to hold an actual JavaScript function, which a generic JSON-" +
					"body/query-string pollution payload cannot inject (JSON has no function literal); demonstrating that specific escalation " +
					"needs a custom, target-specific follow-up. The underlying prototype-pollution vulnerability itself, independent of this " +
					"library, is a confirmed, real, exploitable bug in its own right and the priority to fix first.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		// Real-world grounding: PortSwigger's HTTP Desync Attacks
		// research -- a confirmed request-smuggling primitive
		// weaponized into cache poisoning serves a malicious response to
		// every subsequent visitor sharing that cache, not just the
		// attacker's own request.
		name: "smuggling-cachepoison",
		match: func(a, b store.Finding) bool {
			return a.Source == "smuggling" && a.Exploited && (b.Source == "cachepoison" || b.Source == "cachedeception") && b.Exploited
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Request smuggling weaponized into cache poisoning on " + host,
				Severity: "Critical", Exploited: true,
				Description: "This scan confirmed HTTP request smuggling (\"" + a.Title + "\") and, separately, that responses on this host are " +
					"cacheable in a way this scan already proved is poisonable (\"" + b.Title + "\"). Chained together: the smuggling primitive " +
					"lets an attacker plant a malicious response into the shared cache, served automatically to every subsequent visitor -- " +
					"turning a single crafted request into a site-wide, persistent compromise rather than an attack against one victim at a time.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		// Real-world grounding: PortSwigger's HTTP Desync Attacks
		// research -- a smuggled request can reach the back-end
		// application directly, bypassing whatever access-control layer
		// the front-end (reverse proxy/CDN/WAF) enforces, landing on
		// routes the front-end would normally block entirely.
		name: "smuggling-bola",
		match: func(a, b store.Finding) bool {
			return a.Source == "smuggling" && a.Exploited && isBOLASource(b.Source) && b.Exploited
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Request smuggling bypasses front-end access control on " + host,
				Severity: "Critical", Exploited: true,
				Description: "This scan confirmed HTTP request smuggling (\"" + a.Title + "\") and, separately, broken object-level authorization " +
					"reachable on this same host (\"" + b.Title + "\"). Chained together: the smuggling primitive lets a request reach the " +
					"back-end application directly, bypassing whatever access-control layer the front-end reverse proxy/CDN/WAF enforces -- " +
					"the object-level authorization gap this scan already proved becomes reachable even from a client the front-end alone would " +
					"otherwise have blocked.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		// Real-world grounding: multiple disclosed HackerOne reports
		// (Glassdoor #1621540, Expedia #1760213) document cache
		// poisoning turning a reflected-only XSS into a stored,
		// site-wide one served to every visitor who hits the cached
		// path, not just one crafted link's victim.
		name: "cachepoison-reflectedxss",
		match: func(a, b store.Finding) bool {
			return (a.Source == "cachepoison" || a.Source == "cachedeception") && a.Exploited && b.Source == "reflectedxss" && b.Exploited
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Cache poisoning turns reflected XSS into site-wide stored XSS on " + host,
				Severity: "Critical", Exploited: true,
				Description: "This scan confirmed cacheable, poisonable responses on this host (\"" + a.Title + "\") and, separately, confirmed " +
					"reflected script execution (\"" + b.Title + "\"). Chained together: a payload that would normally only hit whoever clicks a " +
					"single crafted link instead gets cached and served to EVERY visitor of the affected path -- a one-time reflected finding " +
					"becomes a persistent, site-wide stored XSS with no further victim interaction needed beyond a normal page visit.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		name: "massassign-bola",
		match: func(a, b store.Finding) bool {
			return a.Source == "massassign" && a.Exploited && isBOLASource(b.Source) && b.Exploited
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Mass assignment + broken object-level authorization on " + host,
				Severity: "Critical", Exploited: true,
				Description: "This scan confirmed a mass-assignment vulnerability (\"" + a.Title + "\") and, separately, that object-level " +
					"authorization on this host is broken (\"" + b.Title + "\") -- an attacker can already reach objects belonging to other " +
					"users/accounts. Chained together: mass assignment lets an attacker set fields an API response never intended to expose " +
					"(role, isAdmin, ownerId, ...) on an object this scan already proved is reachable cross-account -- privilege escalation on " +
					"someone else's data, not just their own.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		// forbiddenbypass/middlewarebypass both mean "a 403/auth-wall
		// that should have blocked this request didn't" -- the natural
		// next question once a wall is bypassed is what it was actually
		// protecting; an independently-confirmed BOLA gap on the same
		// host answers that directly.
		name: "accesscontrolbypass-bola",
		match: func(a, b store.Finding) bool {
			return (a.Source == "forbiddenbypass" || a.Source == "middlewarebypass") && a.Exploited && isBOLASource(b.Source) && b.Exploited
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Access-control bypass reaches broken object-level authorization on " + host,
				Severity: "Critical", Exploited: true,
				Description: "This scan confirmed a 403/access-control bypass (\"" + a.Title + "\") and, separately, broken object-level " +
					"authorization reachable on this same host (\"" + b.Title + "\"). Chained together: the wall that was supposed to gate " +
					"access to this functionality doesn't -- the object-level authorization gap this scan already proved is real is reachable " +
					"by a client the application intended to block entirely, not just an authenticated-but-wrong-role one.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		// Real-world precedent: CVE-2021-22911 (Rocket.Chat) -- a NoSQL
		// operator-injection auth bypass chained into a password-reset-
		// token oracle, then admin takeover, then RCE via webhook. This
		// rule covers the deterministic first link of that same chain
		// shape: an already-proven operator-injection auth bypass, on a
		// host where this scan separately proved object-level
		// authorization is ALSO broken.
		name: "nosqli-authbypass-bola",
		match: func(a, b store.Finding) bool {
			return (a.Source == "nosqli" || a.Source == "sqliauthbypass") && a.Exploited && isBOLASource(b.Source) && b.Exploited
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "Authentication bypass + broken object-level authorization on " + host,
				Severity: "Critical", Exploited: true,
				Description: "This scan confirmed an authentication bypass (\"" + a.Title + "\") and, separately, broken object-level " +
					"authorization reachable on this same host (\"" + b.Title + "\"). Chained together: an attacker who was never issued a " +
					"valid session at all can reach it the same way an authenticated user would -- the object-level authorization gap this scan " +
					"already proved is real needs no real credentials to reach at all.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		// Real-world grounding: multiple disclosed HackerOne GraphQL
		// reports (a fintech target's introspection-guided BOLA probing
		// across every object type, CVSS 9.1, $12,500 bounty) document
		// introspection turning object-level-authorization testing from
		// guesswork into an exhaustive, schema-guided list. Exploited:
		// false (amplification, not a new compromise) -- introspection
		// alone doesn't prove anything new was reached, it only proves
		// the SCHEMA an attacker would use to widen an already-proven
		// BOLA gap is fully available, the same restraint this project
		// already applies to enum-nolockout.
		name: "graphql-introspection-bola",
		match: func(a, b store.Finding) bool {
			return a.Source == "graphqlscan" && a.Title == "GraphQL introspection enabled" && isBOLASource(b.Source) && b.Exploited
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "GraphQL introspection + broken object-level authorization on " + host,
				Severity: "High", Exploited: false,
				Description: "This scan found GraphQL introspection enabled (\"" + a.Title + "\") and, separately, confirmed broken object-level " +
					"authorization on this same host (\"" + b.Title + "\"). Neither finding is new impact on its own -- introspection alone isn't " +
					"unauthorized access -- but combined, introspection hands an attacker the full schema (every type, field, and ID an object-" +
					"level authorization gap like this one could be probed against), turning what this scan tested as one confirmed instance " +
					"into a guided, exhaustive map of the rest of the API's attack surface.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
	{
		// Real-world grounding: SSRF reaching an internal endpoint that
		// deserializes attacker-controlled data is a documented RCE
		// path (Java/.NET ViewState-style deserialization gadgets
		// reached via SSRF). Both sides are independently confirmed by
		// this project's own existing discipline (ssrf.go only sets
		// Exploited=true on a real OOB callback or live-verified
		// metadata/content match; deserialization.go's own confirmation
		// is equally strict), so this is a direct, no-further-
		// precondition consequence of both proven facts, same standard
		// as ssrf-metadata-cloudstorage above.
		name: "ssrf-deserialization",
		match: func(a, b store.Finding) bool {
			return a.Source == "ssrf" && a.Exploited && b.Source == "deserialization" && b.Exploited
		},
		build: func(host string, a, b store.Finding) Chain {
			return Chain{
				Title:    "SSRF reaches an insecure deserialization endpoint on " + host,
				Severity: "Critical", Exploited: true,
				Description: "This scan confirmed SSRF (\"" + a.Title + "\") and, separately, confirmed an insecure deserialization endpoint " +
					"reachable on this same host (\"" + b.Title + "\"). Chained together: the SSRF primitive is a plausible route to reach that " +
					"deserialization endpoint from a context (an internal network position, a server-side request) the application never " +
					"intended external input to reach it from -- verify manually whether the SSRF's actual reachable target set includes this " +
					"specific endpoint before treating this as a complete, proven RCE path.",
				Evidence: evidenceLine(a) + "\n" + evidenceLine(b),
				URL:      a.URL,
			}
		},
	},
}

// DetectChains groups findings by host and applies every rule at most
// once per rule per host, returning one Chain per match. Every rule
// declares its OWN Exploited requirement on each side inline in its
// match function (most require Exploited==true on both sides; a few,
// like enum-nolockout and clickjack-csrf, deliberately don't -- see
// each rule's own doc comment for why), so findings of every
// confidence level are grouped here and it's each rule's job to filter.
func DetectChains(findings []store.Finding) []Chain {
	var allFindings []store.Finding
	byHost := map[string][]store.Finding{}
	for _, f := range findings {
		if f.Source == "attackchain" {
			// A chain is a narrative SYNTHESIS, never itself a fresh
			// vulnerability to chain again -- without this, the broad
			// "takeover" rule (b.Source != "takeover") would happily pair
			// a takeover finding with a PREVIOUS run's own chain output,
			// producing a nonsensical nested narrative.
			continue
		}
		allFindings = append(allFindings, f)
		h := hostOf(f.URL)
		if h == "" {
			continue
		}
		byHost[h] = append(byHost[h], f)
	}

	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	var chains []Chain
	for _, host := range hosts {
		hostFindings := byHost[host]
		// Stable order so "the clearest single representative pairing"
		// (lowest finding ID on each side) is deterministic across runs
		// instead of depending on map/slice iteration order.
		sort.Slice(hostFindings, func(i, j int) bool { return hostFindings[i].ID < hostFindings[j].ID })

		for _, r := range rules {
			if r.crossHost {
				continue // handled in the scan-wide pass below
			}
			matched := false
			for _, a := range hostFindings {
				if matched {
					break
				}
				for _, b := range hostFindings {
					if a.ID == b.ID {
						continue
					}
					if r.match(a, b) {
						chains = append(chains, r.build(host, a, b))
						matched = true // one representative pairing per rule per host -- see rule.name's doc comment
						break
					}
				}
			}
		}

		if c := detectWPPluginStackRisk(host, hostFindings); c != nil {
			chains = append(chains, *c)
		}
	}

	// crossHost rules (see rule.crossHost's own doc comment) match over
	// EVERY finding in this scan, not grouped by host first -- "one
	// representative pairing per rule", here scoped to the whole scan
	// rather than per host, since the two sides are expected to land on
	// different hosts.
	sort.Slice(allFindings, func(i, j int) bool { return allFindings[i].ID < allFindings[j].ID })
	for _, r := range rules {
		if !r.crossHost {
			continue
		}
		matched := false
		for _, a := range allFindings {
			if matched {
				break
			}
			for _, b := range allFindings {
				if a.ID == b.ID {
					continue
				}
				if r.match(a, b) {
					chains = append(chains, r.build(hostOf(a.URL), a, b))
					matched = true
					break
				}
			}
		}
	}
	return chains
}

// wpPluginStackThreshold is how many distinct, version-matched wpscan
// CVE findings on one host trigger the "stacked vulnerable plugins"
// risk-elevation note. Deep research found no source treating this as
// a deterministic technical chain -- every real source (eSecurityPlanet,
// WordPress plugin security surveys) frames it as a purely statistical/
// prioritization signal ("unmaintained plugins account for a large
// share of WP vulnerabilities"), never a provable attack path -- so
// this deliberately stays Exploited:false and reads as elevated
// priority context, not a proven compromise. 3 is a judgment call: one
// or two outdated plugins is common even on well-maintained sites; three
// or more independently-matched CVEs is a stronger signal the whole
// site's plugin hygiene is neglected.
const wpPluginStackThreshold = 3

// detectWPPluginStackRisk is NOT a pairwise rule (the standard `rule`
// engine only ever matches exactly two findings) -- it's a many-to-one
// aggregation over hostFindings, pre-summarized into a single synthetic
// Chain the same way jslibs.go's own affectedPages note is pre-
// aggregated into one finding's Description rather than requiring the
// rule engine itself to grow N-way matching. Returns nil when fewer
// than wpPluginStackThreshold distinct CVE-match findings are present.
func detectWPPluginStackRisk(host string, hostFindings []store.Finding) *Chain {
	var matches []store.Finding
	for _, f := range hostFindings {
		if isWPCVEMatch(f) {
			matches = append(matches, f)
		}
	}
	if len(matches) < wpPluginStackThreshold {
		return nil
	}
	var lines []string
	for _, f := range matches {
		lines = append(lines, evidenceLine(f))
	}
	return &Chain{
		Title:    fmt.Sprintf("%d stacked vulnerable-plugin CVEs on %s", len(matches), host),
		Severity: "Medium", Exploited: false,
		Description: fmt.Sprintf("This scan matched %d separate installed plugin/theme versions against known CVEs on %s. No single one of "+
			"these is a proven compromise by itself, but this many independently-vulnerable components on one site is a strong signal the "+
			"whole install is neglected/unmaintained -- worth prioritizing a full plugin/theme audit and update pass here over chasing any one "+
			"CVE individually, since an unmaintained site this far behind is likely to have others this scan's own wpscan database doesn't "+
			"even know about yet.", len(matches), host),
		Evidence: strings.Join(lines, "\n"),
		URL:      matches[0].URL,
	}
}
