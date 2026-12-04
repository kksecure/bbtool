// Package scope defines what hosts a scan is authorized to touch and
// gates every outbound request/subprocess invocation against it.
package scope

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Scope describes the authorized boundary for a single scan job.
type Scope struct {
	// RootDomain is the primary target, e.g. "example.com".
	RootDomain string `json:"rootDomain"`

	// AllowPatterns are additional host patterns considered in-scope,
	// beyond the root domain and its subdomains. Supports a leading
	// "*." wildcard, e.g. "*.example.org", or exact hosts.
	// The root domain and all its subdomains are always implicitly
	// allowed and do not need to be listed here.
	AllowPatterns []string `json:"allowPatterns,omitempty"`

	// DenyPatterns are host patterns explicitly excluded even if they
	// would otherwise match an allow rule (e.g. "staging.example.com").
	// Deny always wins over allow.
	DenyPatterns []string `json:"denyPatterns,omitempty"`

	// EnablePortScan controls whether the scan runs the nmap port-scan
	// phase at all. It's a scan option rather than a scope boundary, but
	// lives here so it round-trips through the same scope_json column the
	// scan record already persists, without a separate schema column.
	//
	// Defaults ON for backward compatibility: a stored scope_json created
	// before this option existed has no "enablePortScan" key at all, and
	// would otherwise unmarshal to false and silently stop port-scanning
	// on resume. Scope.UnmarshalJSON enforces the documented default --
	// absent key -> true, explicit true/false -> honored. Every scan
	// created through the API persists the key explicitly (the field has
	// no omitempty), so only genuinely pre-field scopes get the default.
	EnablePortScan bool `json:"enablePortScan"`

	// EnableWPScan controls whether the wpscan phase runs at all against
	// any WordPress-fingerprinted host. Like EnablePortScan, this is a
	// scan option rather than a scope boundary. Off by default (unlike
	// EnablePortScan, which defaults on for backward compatibility with
	// scans created before that option existed): wpscan's own
	// "aggressive" plugin/theme enumeration fires a large burst of
	// requests per WordPress host, and there was previously no way to
	// turn it off for a given scan at all.
	EnableWPScan bool `json:"enableWPScan"`

	// EnableDirectoryFuzzing controls whether the webenum "fuzz" phase
	// (internal/modules/fuzz.Fuzz -- brute-forcing a ~5,000-entry
	// content-discovery wordlist against each host, PLUS recursively
	// re-running that same wordlist against every directory it or the
	// crawl discovers, with no per-scan request cap beyond the
	// 20,000-directory maxDiscoveredDirectories safety valve) runs at
	// all. Off by default: found live (2026-09-21) to be, by a wide
	// margin, the single largest source of raw request volume in a
	// scan -- a shared-hosting target (remap101.co.uk) had its own
	// security layer (cPanel CSF/Imunify360-style auto-ban) block the
	// scanning machine's IP entirely mid-scan, most likely from this
	// phase's volume specifically. webenum.CheckSensitivePaths (a small
	// curated path list), the authcrawl browser crawl, and
	// fuzz.FuzzAPI (a separate, much smaller ~300-entry REST-endpoint
	// wordlist) are all UNAFFECTED by this setting and keep running
	// either way -- this only gates the large brute-force wordlist
	// specifically, per explicit user request ("only webenum fuzz ko
	// hi karna hai").
	EnableDirectoryFuzzing bool `json:"enableDirectoryFuzzing"`

	// EnableHiddenParamDiscovery controls whether bbtool probes for
	// GET parameters a page's server-side code actually consumes but
	// which are never linked/formed anywhere on the site (see
	// internal/modules/paramdiscover's own doc comment for the
	// detection method and why "the server didn't error" alone is
	// never treated as a signal). Off by default, for the same reason
	// EnableDirectoryFuzzing is: its wordlist is SecLists-scale
	// (~6,450 entries), tried once per live host -- real request
	// volume in the same category that got a shared-hosting target's
	// own auto-ban system to block the scanning machine's IP entirely
	// mid-scan when EnableDirectoryFuzzing's own large wordlist ran
	// unconditionally (see that field's own doc comment).
	EnableHiddenParamDiscovery bool `json:"enableHiddenParamDiscovery"`

	// AuthCredentials maps specific hosts to a login to try there. Unlike
	// EnablePortScan/AllowPatterns, this isn't a single scan-wide
	// setting: different subdomains commonly have entirely separate
	// login systems (a customer portal vs. an admin panel vs. a CMS), so
	// each entry is host-specific. A host with no matching entry has its
	// authenticated phase skipped entirely, but its publicly accessible
	// pages are still scanned like every other host. A host with an
	// entry whose credentials don't work is noted and skipped, not
	// treated as a scan failure. Stored in the same scope_json column,
	// in plaintext -- use dedicated test accounts, not real ones (see
	// README).
	AuthCredentials []AuthCredential `json:"authCredentials,omitempty"`

	// EnableFileUploadTest opts into active file-upload exploitation
	// testing (uploading a real, clearly-labeled, non-destructive PoC
	// file -- e.g. a PHP info-disclosure snippet or an SVG payload,
	// chosen by the host's detected tech -- and checking whether it
	// executes/renders when accessed). This is off by default because,
	// unlike every other check in this tool, it writes an artifact to
	// the target rather than only reading; uploaded files are tracked in
	// the report but not automatically cleaned up.
	EnableFileUploadTest bool `json:"enableFileUploadTest"`

	// CheckCDNScripts opts into fetching and version-checking
	// <script src> files hosted off-target (a public CDN like
	// code.jquery.com or cdnjs.cloudflare.com) for known-vulnerable JS
	// libraries. Off by default because it's a deliberate, narrow
	// exception to "hosts outside the configured scope are never
	// contacted": the request is a plain, read-only GET of a static,
	// publicly-cacheable file (not a scan of the CDN itself), done only
	// to identify a library version already being served to the
	// target's own pages -- but it does mean an out-of-scope host gets
	// contacted, so it's opt-in rather than default-on.
	CheckCDNScripts bool `json:"checkCDNScripts"`

	// BOLACredentials opts into Broken Object Level Authorization (IDOR)
	// cross-account testing: two or more entries sharing the same Host
	// but a different Role each get logged into separately, their
	// authenticated pages are crawled separately, and then each role's
	// session is used to try reaching pages that only turned up in
	// another role's crawl -- if a lower-privilege role can reach a
	// resource that only appeared for another role, that's a BOLA/IDOR
	// finding. A host needs at least two entries (two different roles)
	// for this to run at all; a single entry for a host does nothing
	// here (use AuthCredentials for a single-role authenticated crawl).
	// Off by default -- entirely optional, its own opt-in section in the
	// New Scan form ("BOLA Check").
	BOLACredentials []BOLACredential `json:"bolaCredentials,omitempty"`

	// CookieCredentials supplies a pre-authenticated session for a host
	// where an automated login can't work (OTP/2FA, SSO, CAPTCHA) --
	// see CookieCredential's own doc comment. Off by default: an empty
	// list here is identical to today's behavior of only trying
	// AuthCredentials.
	CookieCredentials []CookieCredential `json:"cookieCredentials,omitempty"`

	// EnableAuthHardeningTest opts into two additional checks against
	// each host that already has an AuthCredentials entry: session-
	// fixation (does the pre-login session cookie survive login
	// unchanged -- safe, read-only, derived from data the login already
	// captures) and brute-force/lockout testing (submits 5 deliberately
	// wrong passwords, then the real one, to see if the account gets
	// rate-limited/locked). The second one is real: repeated failures
	// against a real account can genuinely trigger its lockout, which
	// is why this whole option -- not just the risky half -- is off by
	// default and needs explicit opt-in.
	EnableAuthHardeningTest bool `json:"enableAuthHardeningTest"`

	// EnableBusinessLogicTest opts into two heuristic checks: numeric-
	// parameter tampering (submitting a negative/zero value into a
	// detected price/quantity/amount field) and multi-step-workflow
	// step-skip (fetching a later step of a detected step-N workflow
	// directly, with a fresh session, to see if it's reachable without
	// completing earlier steps). Off by default -- the numeric-
	// tampering half submits a real, potentially state-changing request
	// to the target (unlike the read-only step-skip half), so the whole
	// option needs explicit opt-in the same way EnableFileUploadTest does.
	EnableBusinessLogicTest bool `json:"enableBusinessLogicTest"`

	// EnableRaceConditionTest opts into firing a burst of concurrent,
	// identical requests at a narrowly-scoped set of discovered forms
	// (coupon/redeem/vote/claim-shaped actions only -- see
	// racecheck.IsCandidateForm) to check whether a single-use action
	// can be triggered more than once at the same time. Off by default:
	// this has real side effects on the target (it actually performs
	// the action N times), same reasoning as EnableFileUploadTest/
	// EnableAuthHardeningTest.
	EnableRaceConditionTest bool `json:"enableRaceConditionTest"`

	// APIDocsSource is an optional, explicit API description: a bare
	// API base URL, a Swagger/OpenAPI UI or JSON doc URL, a Postman
	// collection JSON URL, or raw pasted JSON (a Swagger/OpenAPI doc or
	// a whole Postman collection export). When given, it's parsed
	// directly (apischema.FetchAndParse)
	// instead of relying only on webenum's own guessed-path discovery
	// -- more reliable for an API host whose docs live somewhere
	// bbtool would never guess. Its endpoints (and any webenum also
	// auto-discovers) feed both the vulnerability scan's target list
	// and, whenever 2+ BOLACredentials are also configured for that
	// same host, apibola's object-level-authorization ("BOLA on APIs")
	// cross-role testing -- no separate opt-in needed for that beyond
	// the two conditions already being explicit opt-ins on their own.
	APIDocsSource string `json:"apiDocsSource,omitempty"`

	// MaxRPS caps the TOTAL outbound HTTP requests per second the whole
	// scan may emit across every target host, subdomain, and module
	// combined (a single global token budget -- see internal/ratelimit).
	// 0 means no limit (bbtool's historical behavior). Set from the new-
	// scan "requests per second" slider (1-100) so a scan can stay under a
	// bug-bounty program's stated rate cap (e.g. 10 req/s). Clamped to
	// [0,100] by Normalized. Note: it throttles bbtool's own Go HTTP
	// traffic and is passed to nuclei (-rate-limit); browser-driven crawl
	// (authcrawl via Chrome) and external tools are not token-bucketed by
	// it.
	MaxRPS int `json:"maxRps,omitempty"`

	// EnableMassAssignmentTest opts into submitting a real write
	// request per documented write endpoint (that has a companion GET
	// at the same path) with one extra, UNDOCUMENTED, privilege-shaped
	// field (isAdmin, role=admin, ...) added alongside the endpoint's
	// own fields (kept at their own current values). Off by default:
	// unlike apibola's write test (which only ever replays a role's own
	// current values, so nothing changes even when it succeeds), a
	// successful mass-assignment finding here means the tested field
	// really did get set on a real object -- e.g. it could genuinely
	// grant the test account admin/staff privileges if the target is
	// actually vulnerable.
	EnableMassAssignmentTest bool `json:"enableMassAssignmentTest"`

	// EnableStoredXSSTest opts into submitting a real write request per
	// discovered form: every visible field gets set to the same
	// distinctive, non-executing marker (a fake HTML tag name, not a
	// real script), then already-known pages get checked for that exact
	// marker showing up unescaped. Off by default -- unlike this
	// project's other injection checks (which only ever inspect the
	// immediate response to a request), this one actually stores real
	// data on the target via a genuine form submission, same reasoning
	// as EnableBusinessLogicTest/EnableMassAssignmentTest.
	EnableStoredXSSTest bool `json:"enableStoredXSSTest"`

	// EnableRequestSmugglingTest opts into CL.TE/TE.CL desync timing
	// probes (see internal/modules/smuggling) against crawled pages.
	// Off by default: even though each probe is read-only (never
	// attempts to actually smuggle a second request's content into
	// another user's response), sending a request whose Content-Length
	// and Transfer-Encoding headers deliberately disagree carries the
	// same recognized real-world risk documented in the smuggling
	// package -- it can transiently disrupt a genuinely vulnerable
	// proxy's request queue for other concurrent users, so this needs
	// the same explicit opt-in as EnableBusinessLogicTest/
	// EnableRaceConditionTest.
	EnableRequestSmugglingTest bool `json:"enableRequestSmugglingTest"`

	// EnableVerticalBOLAWriteTest opts into apibola's function-level
	// (vertical) authorization check ALSO trying admin-shaped WRITE
	// endpoints (POST/PUT/PATCH -- DELETE is never attempted, the same
	// rule every write test in this project follows) with a role whose
	// own label doesn't contain "admin", not just GET ones. This is
	// fundamentally different from every other write-test opt-in here:
	// TestCrossRole's own write follow-up only ever replays a role's
	// own current values back (so nothing actually changes even on
	// success), but a successful call here genuinely PERFORMS whatever
	// the admin action does -- there's no "safe replay" version of
	// "can a non-admin promote a user/disable an account/etc.", the
	// whole point is testing whether the action itself is reachable.
	// Off by default, explicit opt-in required, same real-risk
	// reasoning as EnableFileUploadTest but stronger: this can leave a
	// permanent, real change on the target if the target is genuinely
	// vulnerable. Endpoints whose path suggests an email/notification
	// or payment/crypto/financial action are always skipped regardless
	// of this setting (see apibola.sensitiveActionRe) -- those carry
	// consequences beyond the target system itself and were explicitly
	// excluded by the user who requested this feature.
	EnableVerticalBOLAWriteTest bool `json:"enableVerticalBOLAWriteTest"`

	// EnableAggressiveExploit opts into the most intrusive, real-impact
	// exploitation steps bbtool is capable of -- the ones deliberately
	// held behind an explicit switch because running them performs a real
	// destructive/irreversible action or an inherently guess-driven
	// attempt. OFF by default (so default behavior is unchanged), and
	// when off EVERY capability below is a complete no-op. It gates:
	//   - apibola: a real mutate-then-REVERT write on a non-sensitive
	//     field to positively prove a BOLA write took effect (a real,
	//     if reverted, change on the target).
	//   - bizlogic: completing a tampered checkout to prove the server
	//     accepted the tampered total. Only ever finalized when it does
	//     NOT result in a real paid order (zero/negative resulting total,
	//     or an order-record created before any payment step); a flow
	//     that would charge real money is NOT auto-completed even here.
	//   - log4shell/ssti/lfirce: escalation to a CONFIRMED remote code
	//     execution proof. The executed payload only performs a unique,
	//     benign out-of-band callback (proving arbitrary code ran) -- it
	//     never runs a destructive command or drops a persistent shell.
	//   - grpcscan/wsscan: actively invoking a reflected gRPC method /
	//     exchanging a WebSocket frame to demonstrate the auth bypass
	//     reaches real data (read-shaped methods only; create/delete-
	//     shaped names are still skipped).
	//   - tokenpredict: predicting the next security token and verifying
	//     it validates, against a TESTER-OWNED account only, without
	//     performing the destructive action the token would authorize.
	// Every one of these still reports Exploited:true ONLY on a real,
	// independently-confirmed result (benign RCE callback, read-back,
	// validated token, etc.) -- this switch widens what is ATTEMPTED, it
	// never loosens what counts as confirmed. Payment/crypto/financial
	// and email/notification actions remain excluded regardless (same
	// sensitiveActionRe rule as EnableVerticalBOLAWriteTest). Intended
	// only for targets whose program rules permit active exploitation.
	EnableAggressiveExploit bool `json:"enableAggressiveExploit"`

	// EnableBlindSQLiExtractionTest opts into the real-data-extraction
	// phase of internal/modules/blindsqli: once a parameter is
	// confirmed boolean-blind-SQL-injectable (that detection itself is
	// default-on and read-only, like the other boolean-oracle checks
	// in this project), binary-search out the database's own version
	// banner one character at a time. Off by default: this issues up
	// to ~220 additional requests per confirmed injection point and
	// pulls real content out of the target's database, a clearly
	// bigger deal than a plain positive/negative injectability result.
	EnableBlindSQLiExtractionTest bool `json:"enableBlindSQLiExtractionTest"`

	// EnableCVELookup opts into internal/modules/cvematch: for each
	// host's detected Server/X-Powered-By/X-Generator/X-Aspnet-Version
	// header, query the public NVD CVE API for known, high-severity
	// CVEs matching that exact product+version. Off by default for
	// the same reason CheckCDNScripts is -- it's a deliberate, narrow
	// exception to "hosts outside the configured scope are never
	// contacted": only a generic product-name-and-version string is
	// sent to NVD (nvd.nist.gov), never the target's own URL/domain,
	// but it is still an outbound request to a third party, so it
	// needs explicit opt-in rather than being default-on.
	EnableCVELookup bool `json:"enableCVELookup"`

	// EnableVisibleBrowserDemo opts into a real, visible (non-headless)
	// browser window that best-effort navigates to whatever page bbtool
	// is actively testing, purely so a person can watch a scan happen
	// live -- e.g. for teaching/demonstration. This is a per-scan
	// choice, unlike authcrawl's own process-wide BBTOOL_VISIBLE_BROWSER
	// env var (which only ever affects the login/crawl phase and needs
	// a server restart to change).
	//
	// Purely cosmetic: it never participates in confirming any finding.
	// Most of bbtool's injection-style checks (blindsqli, cmdinjection,
	// ssti, ssrf, nosqli, most of reflectedxss/storedxss) send plain
	// HTTP requests via net/http and were never browser-driven in the
	// first place -- turning this on does not change how any of them
	// actually test or confirm anything, it only adds a best-effort,
	// fire-and-forget navigation call so there's something to watch.
	EnableVisibleBrowserDemo bool `json:"enableVisibleBrowserDemo"`

	// EnableLiveBrowser routes every outbound request of this scan
	// through its own in-process Live Tap (internal/livetap) so the UI's
	// live pane can show each request every check sends and what the
	// target answered, labelled by module. Observe-only: the tap streams
	// responses through untouched and never synthesizes one, so no
	// check's confirmation logic sees anything different.
	EnableLiveBrowser bool `json:"enableLiveBrowser"`

	// SingleHostOnly restricts the whole scan to exactly RootDomain --
	// the subfinder subdomain-enumeration recon phase is skipped
	// entirely, and no other host (subdomain or AllowPatterns entry)
	// is probed or tested, even if one is discovered incidentally
	// (e.g. via a crawled link) later in the scan. For someone who
	// only has authorization for one specific domain, not its whole
	// subdomain estate, this is the correct default-safe choice --
	// AllowPatterns/DenyPatterns still exist for the opposite case
	// (broadening scope beyond the root domain's own subdomains), so
	// this option is mutually exclusive with them in practice, not
	// layered underneath them.
	SingleHostOnly bool `json:"singleHostOnly"`

	// SinglePageURL restricts the vulnerability-scan phase to exactly
	// one page: the crawl never follows a single link from it (see
	// scan.go, which forces the crawl's own page budget to 1 whenever
	// this is set) -- only this one URL is ever visited by the browser
	// crawl. Every per-page vulnerability check in this project (all
	// of them iterate whatever the crawl phase discovered, not their
	// own separately-driven list) ends up running against just this
	// one page as a direct consequence, with no code change needed in
	// any individual check -- today's or any future one added the
	// same way.
	//
	// Implies SingleHostOnly automatically (see Normalized) -- testing
	// exactly one page only ever makes sense scoped to exactly one
	// host, and requiring the user to also tick that box separately
	// would just be a way to forget it. Validate requires this, when
	// set, to be a full http(s) URL whose host exactly equals
	// RootDomain (e.g. RootDomain "shop.example.com", SinglePageURL
	// "https://shop.example.com/checkout?id=1") -- the same
	// host-must-equal-RootDomain rule SingleHostOnly's own Allowed()
	// check already enforces, made explicit here instead of silently
	// producing a scan with zero live hosts when the two disagree.
	//
	// Host-level checks that were never page-driven in the first place
	// (EnablePortScan, EnableWPScan, cvematch, webanalyze, TLS,
	// zonetransfer/takeover, nuclei's own host-wide templates) are
	// UNAFFECTED by this setting and still run against the whole host
	// -- this narrows which PAGES get the per-page vulnerability
	// battery, not which host-wide recon runs. Off (empty) by default.
	SinglePageURL string `json:"singlePageURL,omitempty"`

	// CrawlFromSinglePageURL repurposes SinglePageURL as a STARTING seed
	// instead of the only page ever visited: the crawl still begins
	// there (so a target on a non-standard port/scheme -- anything
	// RootDomain itself can't carry, since Validate rejects a bare
	// domain with a port -- is still reached correctly), but then
	// follows links and uses the normal full page budget exactly like
	// an ordinary crawl with no SinglePageURL set at all, rather than
	// stopping after that one page. SingleHostOnly (still implied
	// whenever SinglePageURL is set, see Normalized) is UNAFFECTED by
	// this flag and keeps working exactly as it always has -- subdomain
	// enumeration stays off and every other host-wide check stays
	// scoped to RootDomain alone; only the PAGE-budget/link-following
	// restriction SinglePageURL would otherwise impose is lifted.
	//
	// Ignored (false is the only meaningful default) when SinglePageURL
	// is empty -- there is no URL to seed from. Off by default: every
	// existing scan/caller that only ever set SinglePageURL keeps its
	// exact, unchanged single-page behavior; this is purely additive,
	// opt-in behavior for the specific case of a target reachable only
	// via a non-standard port/scheme that still needs a FULL crawl, not
	// a narrower one.
	CrawlFromSinglePageURL bool `json:"crawlFromSinglePageURL,omitempty"`

	// EnableCredentialCorrelation opts into internal/correlate: actively
	// reusing a secret/credential this scan itself already found (a
	// leaked AWS/Stripe/GitHub/Slack/SendGrid key from secretscan or
	// gitsecrets, a cracked JWT HMAC secret from jwtscan) against OTHER
	// assets discovered anywhere in the same scan -- a cloud-provider
	// "who am I" identity check for a leaked cloud key, a login-form or
	// API-endpoint replay for a leaked password/API key found alongside
	// it in the same file, or a forged-token replay against every known
	// endpoint scan-wide for a cracked JWT secret. This turns a passive
	// "secret found" (Low: information disclosure) into a confirmed
	// "secret grants real access" (Critical, Exploited=true) wherever
	// it's genuinely reproducible.
	//
	// Off by default, unlike the passive secretscan/gitsecrets/jwtscan
	// detection this builds on (which are always on): this issues real
	// login attempts and forged-auth replays against the target using
	// material this scan itself recovered -- meaningfully more invasive
	// than reading a file back, with real consequences (account
	// lockout, an alerted security team) if the reused credential turns
	// out to still be live on a production system. The same reasoning
	// as EnableBlindSQLiExtractionTest and EnableVerticalBOLAWriteTest:
	// a bigger deal than the passive finding it escalates, so it needs
	// its own explicit opt-in rather than riding along for free.
	EnableCredentialCorrelation bool `json:"enableCredentialCorrelation"`

	// EnableSubdomainBruteforce opts into the ACTIVE half of subdomain
	// discovery (internal/modules/subdomain's DNS brute force against a
	// large generic wordlist, plus permutation scanning derived from it
	// and every other source's results -- see that package's own doc
	// comment). Off by default: unlike the three PASSIVE sources
	// (subfinder, crt.sh, amass), this actively sends thousands of DNS
	// queries for guessed hostnames straight at the target's own
	// nameservers rather than only reading data already published by
	// third parties, so it needs its own explicit opt-in the same way
	// every other actively-invasive option in this scope does.
	EnableSubdomainBruteforce bool `json:"enableSubdomainBruteforce"`

	// EnableAutoRegisterTest opts into internal/modules/autoregister:
	// when a crawled page's form looks like a registration/signup form
	// (see autoregister.Classify), bbtool actually fills it in with a
	// real, throwaway disposable-email address (@mailinator.com, a
	// fully public inbox -- no account/API key needed, same provider
	// the user requested) and a strong random password, submits it, and
	// best-effort polls that inbox for a verification email to follow
	// its confirmation link. Off by default, same real-risk/real-side-
	// effect reasoning as EnableFileUploadTest/EnableStoredXSSTest: this
	// genuinely creates a new, real account on the target's own user
	// table via a real form submission, not a read-only probe -- the
	// generated email address and password are always reported back in
	// a Finding either way (so the account is usable afterward for
	// further authenticated testing), regardless of whether
	// verification succeeded.
	EnableAutoRegisterTest bool `json:"enableAutoRegisterTest"`

	// BurpMCPAddr is Burp Suite's MCP server address (Burp -> MCP tab,
	// default "127.0.0.1:9876" -- Normalized() below fills this exact
	// default in automatically whenever the field is left blank, since
	// that's this port's real, standard default and there's no reason
	// to make every scan spell it out) that the "Send to Repeater"
	// button on a finding uses to push that finding's exact raw request
	// into a new Burp Repeater tab via Burp's own create_repeater_tab
	// MCP tool -- see internal/mcpclient/burp.go. This is a separate,
	// explicit, per-finding action a person triggers from the UI -- it
	// never routes a scan's own traffic through Burp on its own (see
	// internal/httpproxy's BBTOOL_PROXY env var for that, process-wide
	// only, deliberately not exposed as a per-scan option: routing every
	// request through a proxy adds real per-request latency, and a large
	// scan's target list made that cost severe enough in practice that
	// it was removed as a scan-level option).
	BurpMCPAddr string `json:"burpMCPAddr,omitempty"`
}

// BOLACredential is one role's login for BOLA/IDOR cross-account
// testing at Host. Role is a free-text label ("admin", "regular user",
// "tenant-a", ...) distinguishing entries that share the same Host.
// bolacheck's own horizontal/object-level testing never uses it to
// guess which role is "more privileged" -- every role pair is tried
// both directions regardless of label. apibola's function-level
// (vertical) testing is the one exception: it treats any role whose
// label doesn't contain "admin" as one that shouldn't reach an
// admin-shaped endpoint, since there's no other way to know a role
// hierarchy without the user telling us via these labels.
type BOLACredential struct {
	Host     string `json:"host"`
	Role     string `json:"role"`
	Username string `json:"username"`
	Password string `json:"password"`
	// Cookie, when set, is a raw pasted session cookie for this role --
	// used in place of the scripted username/password login (same accepted
	// shapes as CookieCredential.Cookie / authcrawl.ParseCookieText). It
	// exists for the same reason CookieCredential does: a role whose login
	// bbtool cannot automate (OTP/2FA, SSO, a Cloudflare-Turnstile wall)
	// can still take part in cross-account BOLA/IDOR testing by handing its
	// already-authenticated session directly. Username/Password may still
	// be supplied alongside it (they feed relogin on session death), but
	// Cookie alone is enough.
	Cookie string `json:"cookie"`
}

// AuthCredential is one host's login to try during the authcrawl phase.
// LoginURL is optional: when set, authcrawl navigates DIRECTLY to it
// instead of guessing (baseURL's homepage, then a short curated list
// of common paths like /login, /wp-login.php, /admin -- see
// authcrawl.loginPathCandidates). Requested directly by the user after
// authcrawl failed to find the login page at all on some subdomains
// whose real login lives somewhere that guessed list doesn't cover
// (e.g. a custom path, or behind an SPA route the crawler's plain path
// probing never renders) -- giving the exact page removes the guess
// entirely.
type AuthCredential struct {
	Host     string `json:"host"`
	Username string `json:"username"`
	Password string `json:"password"`
	LoginURL string `json:"loginUrl,omitempty"`
}

// CookieCredential is a pre-authenticated session, supplied directly as
// a cookie, for a host where bbtool can't drive an automated login
// form -- most commonly a login gated behind an OTP/2FA step, a
// CAPTCHA, or SSO, none of which AuthCredential's scripted username/
// password flow can get through on its own. Host may be an exact host
// or a "*.example.com" wildcard (see CookieCredentialFor) -- the same
// session is commonly valid across an entire app's subdomains, and
// requiring one entry per subdomain would defeat the point for exactly
// the case this exists for. Cookie is the raw pasted cookie text (a
// browser devtools/Burp "Cookie:" header value, one name=value pair,
// or several separated by ";" or newlines -- see
// authcrawl.ParseCookieText for the exact accepted shapes).
//
// When both an AuthCredential and a CookieCredential match the same
// host, the cookie wins and the scripted login is skipped entirely --
// it exists specifically for the case where that scripted login
// cannot work.
type CookieCredential struct {
	Host   string `json:"host"`
	Cookie string `json:"cookie"`
}

// defaultBurpMCPAddr is Burp Suite's MCP tab's own standard default
// listen address -- used whenever a scan doesn't specify one, so
// "Send to Repeater" works out of the box for the common case of Burp
// running locally with its MCP server left on its default port.
const defaultBurpMCPAddr = "127.0.0.1:9876"

func burpMCPAddrOrDefault(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return defaultBurpMCPAddr
	}
	return addr
}

// Validate checks that the scope is well-formed enough to run a scan.
// UnmarshalJSON decodes a scope_json blob while honoring the documented
// backward-compatibility default for EnablePortScan: a blob missing the
// "enablePortScan" key (one persisted before the option existed) decodes
// to EnablePortScan=true rather than the zero value false, so resuming or
// rescanning such a scan keeps port-scanning as it did originally. A blob
// that DOES carry the key (every scan created since the option was added)
// has it honored exactly, true or false. The type alias breaks the method
// set so this does not recurse into itself.
func (s *Scope) UnmarshalJSON(data []byte) error {
	type rawScope Scope
	tmp := rawScope{EnablePortScan: true} // default-on unless the key says otherwise
	if err := json.Unmarshal(data, &tmp); err != nil {
		return err
	}
	*s = Scope(tmp)
	return nil
}

func (s Scope) Validate() error {
	root := strings.TrimSpace(strings.ToLower(s.RootDomain))
	if root == "" {
		return fmt.Errorf("scope: rootDomain is required")
	}
	if strings.ContainsAny(root, "/:@ \t") {
		return fmt.Errorf("scope: rootDomain must be a bare domain, not a URL")
	}
	if sp := strings.TrimSpace(s.SinglePageURL); sp != "" {
		u, err := url.Parse(sp)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("scope: singlePageURL must be a full URL, e.g. https://%s/some/page", root)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("scope: singlePageURL must use http or https")
		}
		if normalizeHost(u.Host) != root {
			return fmt.Errorf("scope: singlePageURL's host (%s) must exactly match rootDomain (%s)", u.Host, root)
		}
	}
	return nil
}

// Normalized returns a copy of the scope with lower-cased, trimmed patterns.
func (s Scope) Normalized() Scope {
	norm := func(list []string) []string {
		out := make([]string, 0, len(list))
		for _, p := range list {
			p = strings.TrimSpace(strings.ToLower(p))
			if p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	var creds []AuthCredential
	for _, c := range s.AuthCredentials {
		host := normalizeHost(c.Host)
		username := strings.TrimSpace(c.Username)
		// Password is passed through as-is -- it's case-sensitive.
		if host == "" || username == "" || c.Password == "" {
			continue // an incomplete entry can't be used to log in anywhere
		}
		creds = append(creds, AuthCredential{Host: host, Username: username, Password: c.Password, LoginURL: strings.TrimSpace(c.LoginURL)})
	}

	var bolaCreds []BOLACredential
	for _, c := range s.BOLACredentials {
		host := normalizeHost(c.Host)
		role := strings.TrimSpace(c.Role)
		username := strings.TrimSpace(c.Username)
		cookie := strings.TrimSpace(c.Cookie)
		if host == "" || role == "" {
			continue
		}
		// A role authenticates one of two ways: a scripted username/
		// password, or a pasted session cookie. Only require username+
		// password when no cookie was supplied -- otherwise a cookie-only
		// role was being dropped along with its Cookie.
		if cookie == "" && (username == "" || c.Password == "") {
			continue
		}
		bolaCreds = append(bolaCreds, BOLACredential{Host: host, Role: role, Username: username, Password: c.Password, Cookie: cookie})
	}

	var cookieCreds []CookieCredential
	for _, c := range s.CookieCredentials {
		host := normalizeHost(c.Host)
		cookie := strings.TrimSpace(c.Cookie)
		if host == "" || cookie == "" {
			continue // an incomplete entry can't be used as a session for anything
		}
		cookieCreds = append(cookieCreds, CookieCredential{Host: host, Cookie: cookie})
	}

	singlePageURL := strings.TrimSpace(s.SinglePageURL)

	// Clamp the request-rate cap to [0,100]: 0 = no limit, and the slider
	// that feeds it tops out at 100 req/s. A negative value (malformed
	// input) is treated as no limit rather than an error.
	maxRPS := s.MaxRPS
	if maxRPS < 0 {
		maxRPS = 0
	}
	if maxRPS > 100 {
		maxRPS = 100
	}

	return Scope{
		RootDomain:                    strings.TrimSpace(strings.ToLower(s.RootDomain)),
		AllowPatterns:                 norm(s.AllowPatterns),
		DenyPatterns:                  norm(s.DenyPatterns),
		EnablePortScan:                s.EnablePortScan,
		EnableWPScan:                  s.EnableWPScan,
		EnableDirectoryFuzzing:        s.EnableDirectoryFuzzing,
		EnableHiddenParamDiscovery:    s.EnableHiddenParamDiscovery,
		AuthCredentials:               creds,
		EnableFileUploadTest:          s.EnableFileUploadTest,
		CheckCDNScripts:               s.CheckCDNScripts,
		BOLACredentials:               bolaCreds,
		CookieCredentials:             cookieCreds,
		EnableAuthHardeningTest:       s.EnableAuthHardeningTest,
		EnableBusinessLogicTest:       s.EnableBusinessLogicTest,
		EnableAggressiveExploit:       s.EnableAggressiveExploit,
		EnableRaceConditionTest:       s.EnableRaceConditionTest,
		APIDocsSource:                 strings.TrimSpace(s.APIDocsSource),
		MaxRPS:                        maxRPS,
		EnableMassAssignmentTest:      s.EnableMassAssignmentTest,
		EnableStoredXSSTest:           s.EnableStoredXSSTest,
		EnableRequestSmugglingTest:    s.EnableRequestSmugglingTest,
		EnableVerticalBOLAWriteTest:   s.EnableVerticalBOLAWriteTest,
		EnableBlindSQLiExtractionTest: s.EnableBlindSQLiExtractionTest,
		EnableCVELookup:               s.EnableCVELookup,
		EnableVisibleBrowserDemo:      s.EnableVisibleBrowserDemo,
		EnableLiveBrowser:             s.EnableLiveBrowser,
		SingleHostOnly:                s.SingleHostOnly || singlePageURL != "",
		SinglePageURL:                 singlePageURL,
		// Meaningless without a SinglePageURL to seed from -- see this
		// field's own doc comment. Forcing it false here (rather than
		// trusting the caller never to set it alone) means every other
		// place that reads it can assume "true" only ever means
		// "SinglePageURL is also set", with no separate empty-string
		// check needed.
		CrawlFromSinglePageURL:      s.CrawlFromSinglePageURL && singlePageURL != "",
		EnableCredentialCorrelation: s.EnableCredentialCorrelation,
		EnableSubdomainBruteforce:   s.EnableSubdomainBruteforce,
		EnableAutoRegisterTest:      s.EnableAutoRegisterTest,
		BurpMCPAddr:                 burpMCPAddrOrDefault(s.BurpMCPAddr),
	}
}

// BOLACredentialsFor returns every BOLA role entry for host (normally
// 0 or 2+ -- a single entry does nothing, since there's no second
// role to cross-test against).
func (s Scope) BOLACredentialsFor(host string) []BOLACredential {
	h := normalizeHost(host)
	var out []BOLACredential
	for _, c := range s.BOLACredentials {
		if c.Host == h {
			out = append(out, c)
		}
	}
	return out
}

// CredentialFor returns the credential entry for host, if any.
func (s Scope) CredentialFor(host string) (AuthCredential, bool) {
	h := normalizeHost(host)
	for _, c := range s.AuthCredentials {
		if c.Host == h {
			return c, true
		}
	}
	return AuthCredential{}, false
}

// CookieCredentialFor returns the cookie credential that covers host,
// if any -- an exact-host entry, checked first, always wins over a
// "*.example.com" wildcard entry that also matches, so a specific
// override for one subdomain can coexist with a broader wildcard
// covering the rest.
func (s Scope) CookieCredentialFor(host string) (CookieCredential, bool) {
	h := normalizeHost(host)
	var wildcard *CookieCredential
	for i := range s.CookieCredentials {
		c := s.CookieCredentials[i]
		if c.Host == h {
			return c, true
		}
		if wildcard == nil && strings.HasPrefix(c.Host, "*.") && isSubdomainOf(h, strings.TrimPrefix(c.Host, "*.")) {
			wildcard = &c
		}
	}
	if wildcard != nil {
		return *wildcard, true
	}
	return CookieCredential{}, false
}

// Matcher is a compiled, immutable view of a Scope used to test hosts
// during a running scan. Build one with New and reuse it for every
// in-scope check in that scan's lifetime.
type Matcher struct {
	scope Scope
	// enumRoot is the registrable apex of RootDomain (e.g. RootDomain
	// "www.edutech.zone" -> "edutech.zone"), or == RootDomain when it is
	// already the apex. It is the host subtree the scan actually covers:
	// when a user targets a subdomain (most commonly "www.X"), the real
	// attack surface lives across the WHOLE apex (api.X, pre-prod.X,
	// ...), not just under the one label they happened to type. Found
	// live (www.edutech.zone): enumerating subdomains of the literal
	// "www.edutech.zone" found only www itself and missed the apex's
	// entire pre-prod API/chat/socket surface. Not applied under
	// SingleHostOnly (that option means exactly one host, by design).
	enumRoot string
}

// New compiles a Matcher from a Scope. Callers should call Validate
// first; New does not itself return an error.
func New(s Scope) *Matcher {
	ns := s.Normalized()
	return &Matcher{scope: ns, enumRoot: RegistrableApex(ns.RootDomain)}
}

// RegistrableApex returns host's registrable domain (eTLD+1), e.g.
// "www.edutech.zone" -> "edutech.zone", "a.b.co.uk" -> "b.co.uk". It
// returns host unchanged when host already IS the apex or when no apex
// can be derived (an unknown TLD, an IP, an empty string), so callers
// can always use the result as a root without a nil/empty check.
func RegistrableApex(host string) string {
	h := normalizeHost(host)
	if h == "" || net.ParseIP(h) != nil {
		return host
	}
	apex, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil || apex == "" {
		return host
	}
	return apex
}

// EnumerationRoot is the host subtree this scan covers -- the apex when
// the target is a subdomain, else RootDomain itself. Recon enumerates
// subdomains of THIS, so it discovers the whole apex surface. Under
// SingleHostOnly it is just RootDomain (that option is deliberately one
// host only).
func (m *Matcher) EnumerationRoot() string {
	if m.scope.SingleHostOnly || m.enumRoot == "" {
		return m.scope.RootDomain
	}
	return m.enumRoot
}

// Allowed reports whether host is authorized for this scan. Host may
// include a port (host:port) or not; ports are stripped before matching.
// Deny rules always take precedence over allow rules.
func (m *Matcher) Allowed(host string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}

	for _, deny := range m.scope.DenyPatterns {
		if matchPattern(deny, h) {
			return false
		}
	}

	if m.scope.SingleHostOnly {
		// Nothing else -- not a subdomain, not an AllowPatterns entry --
		// is in scope: the whole point of this option is "only this one
		// domain," even if a crawl later turns up a link to a subdomain
		// or another allowed host. The apex and its "www." form count as
		// that one site (see isWWWTwin).
		return matchPattern(m.scope.RootDomain, h) || isWWWTwin(h, m.scope.RootDomain)
	}

	if matchPattern(m.scope.RootDomain, h) || isSubdomainOf(h, m.scope.RootDomain) {
		return true
	}
	// The target's whole registrable apex is in scope (see enumRoot's own
	// doc comment): a user who targets www.X, or any single label of X,
	// means the site X -- whose real surface is spread across the apex's
	// other subdomains, not confined to the one label typed.
	if m.enumRoot != "" && m.enumRoot != m.scope.RootDomain && isSubdomainOf(h, m.enumRoot) {
		return true
	}

	for _, allow := range m.scope.AllowPatterns {
		if matchPattern(allow, h) {
			return true
		}
		if strings.HasPrefix(allow, "*.") && isSubdomainOf(h, strings.TrimPrefix(allow, "*.")) {
			return true
		}
	}

	return false
}

// Scope returns the normalized scope backing this matcher.
func (m *Matcher) Scope() Scope {
	return m.scope
}

func normalizeHost(host string) string {
	h := strings.TrimSpace(strings.ToLower(host))
	// Tolerate a full URL where a bare host was expected -- a user typing
	// a credential row's host, or an allow/deny pattern, will often
	// include the scheme out of habit (e.g. "https://admin.example.com"),
	// and a scheme-prefixed AuthCredential.Host that never gets stripped
	// here would never equal the bare hostnames CredentialFor is actually
	// called with, silently breaking every login for that host.
	if idx := strings.Index(h, "://"); idx != -1 {
		h = h[idx+3:]
	}
	if idx := strings.IndexAny(h, "/?#"); idx != -1 {
		h = h[:idx]
	}
	h = strings.TrimSuffix(h, ".")
	if idx := strings.LastIndex(h, ":"); idx != -1 && !strings.Contains(h[idx:], "]") {
		// strip a trailing :port, but avoid mangling IPv6 literals like [::1]:8080
		if _, err := parsePort(h[idx+1:]); err == nil {
			h = h[:idx]
		}
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return h
}

func parsePort(s string) (int, error) {
	var n int
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("not a port")
		}
		n = n*10 + int(c-'0')
	}
	return n, nil
}

func isSubdomainOf(host, root string) bool {
	if root == "" {
		return false
	}
	return host == root || strings.HasSuffix(host, "."+root)
}

// isWWWTwin reports whether host and root are the same site's apex and
// "www." forms (globe.gov <-> www.globe.gov). SingleHostOnly means "only
// this site", and a site that 301s its apex to www (or the reverse)
// lives entirely on the other form: rejecting it made the crawl treat
// every page as an off-site redirect and crawl 0 pages (found live
// 2026-12-04, globe.gov). Any other subdomain stays excluded.
func isWWWTwin(host, root string) bool {
	if host == "" || root == "" {
		return false
	}
	return host == "www."+root || root == "www."+host
}

func matchPattern(pattern, host string) bool {
	if pattern == "" {
		return false
	}
	if strings.HasPrefix(pattern, "*.") {
		return isSubdomainOf(host, strings.TrimPrefix(pattern, "*."))
	}
	return pattern == host
}
