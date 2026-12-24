package report

import (
	"fmt"
	"regexp"
	"strings"
)

// lookupFindingKB is the title-aware KB lookup the DOCX report uses for
// each finding. A single scanner Source frequently covers several
// unrelated vulnerability classes (Source "webenum" alone emits every
// missing-security-header finding, every exposed-file finding and every
// cookie-flag finding; "emailsec" covers SPF and DMARC; "nuclei:<id>"
// covers arbitrary templates), so keying the write-up on Source alone
// gives most of those findings the wrong CVSS vector, the wrong fix and
// the wrong references. This tries classRules first -- an ordered list
// of (source, title-pattern) matchers, each pointing at an entry written
// for that exact vulnerability class -- and only falls back to the
// Source-level lookupKB when no class rule matches.
//
// Sources starting with "nmap:" are deliberately not handled here: they
// always go straight to lookupKB.
func lookupFindingKB(source, title, severity string) kbEntry {
	s := strings.ToLower(strings.TrimSpace(source))
	if !strings.HasPrefix(s, "nmap:") {
		if r, ok := matchClassRule(s, title); ok {
			e := resolveKBKey(r.key)
			if r.overlay {
				// Keep the source's own narrative (Summary/PoC describe how
				// THAT engine found it) and swap in the class-specific
				// scoring, remediation, detection and references.
				base := lookupKB(source, severity)
				base.CVSSVector = e.CVSSVector
				base.Corrective = e.Corrective
				base.Detective = e.Detective
				base.References = e.References
				return base
			}
			return e
		}
	}
	return lookupKB(source, severity)
}

// classRule maps (source, title) to a KB key. sources lists Source values
// the rule applies to -- an entry matches the Source exactly or as a
// "<entry>:" prefix; an empty list means any (non-nmap) Source. pattern
// is matched against the finding title, or against "<source> <title>"
// when withSource is set (nuclei, where the template ID in the Source is
// the most reliable class signal). key names an entry in classKB or
// vulnKB. overlay keeps the base Source entry's Summary/PoC narrative and
// replaces only CVSS/Corrective/Detective/References.
type classRule struct {
	name       string
	sources    []string
	pattern    *regexp.Regexp
	withSource bool
	key        string
	overlay    bool
}

func (r classRule) sourceMatches(s string) bool {
	if len(r.sources) == 0 {
		return true
	}
	for _, p := range r.sources {
		if s == p || strings.HasPrefix(s, p+":") {
			return true
		}
	}
	return false
}

func matchClassRule(lowerSource, title string) (classRule, bool) {
	for _, r := range classRules {
		if !r.sourceMatches(lowerSource) {
			continue
		}
		subject := title
		if r.withSource {
			subject = lowerSource + " " + title
		}
		if r.pattern.MatchString(subject) {
			return r, true
		}
	}
	return classRule{}, false
}

func resolveKBKey(key string) kbEntry {
	if e, ok := classKB[key]; ok {
		return e
	}
	if e, ok := vulnKB[key]; ok {
		return e
	}
	// A rule pointing at a missing key is a programming error caught by
	// TestClassRulesResolve; never render an empty section for it.
	return genericKB("")
}

func rx(p string) *regexp.Regexp { return regexp.MustCompile("(?i)" + p) }

var (
	srcWebenum    = []string{"webenum"}
	srcExposure   = []string{"webenum", "dork", "wpscan", "dorking"}
	srcActuator   = []string{"actuator", "webenum"}
	srcUpload     = []string{"uploadtest", "zipslip"}
	srcGraphQL    = []string{"graphqlscan"}
	srcNuclei     = []string{"nuclei"}
	srcAttack     = []string{"attackchain"}
	srcEmail      = []string{"emailsec"}
	srcTLS        = []string{"tlscheck"}
	srcCloud      = []string{"cloudstorage"}
	srcFuzzSecret = []string{"webenum:fuzz", "webenum:apifuzz"}
)

// classRules is evaluated in order; the first match wins. Put narrow
// patterns before broad ones.
var classRules = []classRule{
	// ---- Test notes that are not vulnerabilities (any source) ----
	{name: "test-note", pattern: rx(`^(could not (test|verify)|couldn't test|tried |stopped testing|uploaded a test file|uploaded eicar|uploaded via browser, but no matching|file upload attempt failed|auto-registration attempt failed|antivirus/malware scanning appears to be in place|account lockout/rate-limiting observed|rate limiting/lockout observed)|forgery rejected$|appears to validate origin|did not redirect to an unregistered value|exists and is not publicly listable|attempt blocked`), key: "info:test-note"},
	{name: "gql-subscription-note", sources: srcGraphQL, pattern: rx(`^graphql subscription (could not verify|websocket endpoint appears to validate)`), key: "info:test-note"},

	// ---- webenum: security headers & cookies ----
	{name: "hsts", sources: srcWebenum, pattern: rx(`^missing hsts`), key: "hdr:hsts"},
	{name: "clickjacking", sources: srcWebenum, pattern: rx(`^missing clickjacking protection`), key: "hdr:clickjacking"},
	{name: "csp-missing", sources: srcWebenum, pattern: rx(`^missing content-security-policy`), key: "hdr:csp-missing"},
	{name: "csp-unsafe-inline", sources: srcWebenum, pattern: rx(`^content-security-policy allows 'unsafe-inline'`), key: "hdr:csp-unsafe-inline"},
	{name: "csp-base-uri", sources: srcWebenum, pattern: rx(`^content-security-policy has no base-uri`), key: "hdr:csp-base-uri"},
	{name: "nosniff", sources: srcWebenum, pattern: rx(`^missing x-content-type-options`), key: "hdr:nosniff"},
	{name: "referrer-policy", sources: srcWebenum, pattern: rx(`^missing referrer-policy`), key: "hdr:referrer-policy"},
	{name: "permissions-policy", sources: srcWebenum, pattern: rx(`^missing permissions-policy`), key: "hdr:permissions-policy"},
	{name: "cors-wildcard", sources: srcWebenum, pattern: rx(`^permissive cors policy \(access-control-allow-origin: \*\)`), key: "hdr:cors-wildcard"},
	{name: "cookie-flags", sources: srcWebenum, pattern: rx(`^cookie missing security attribute`), key: "hdr:cookie-flags"},
	{name: "csrf-token-present", sources: []string{"webenum:csrf"}, pattern: rx(`^csrf-protected form present`), key: "info:csrf-present"},

	// ---- Exposed files / paths (webenum, Google dorking, wpscan) ----
	{name: "env-example", sources: srcExposure, pattern: rx(`\.env\.example`), key: "exposure:info"},
	{name: "ignition", sources: srcExposure, pattern: rx(`ignition execute-solution`), key: "file:ignition"},
	{name: "git-dir", sources: srcExposure, pattern: rx(`exposed \.git directory`), key: "file:git"},
	{name: "secret-file", sources: srcExposure, pattern: rx(`(\.env file|aws credentials file|\.npmrc|terraform state|\.htpasswd|credentials in (json|text|yaml) file|api key or secret)`), key: "file:secret"},
	{name: "backup-file", sources: srcExposure, pattern: rx(`(backup|sql dump|database export)`), key: "file:backup"},
	{name: "log-file", sources: srcExposure, pattern: rx(`(error log|debug log|access log|log file)`), key: "file:log"},
	{name: "debug-page", sources: srcExposure, pattern: rx(`(phpinfo|server-status)`), key: "file:debug"},
	{name: "dependency-manifest", sources: srcExposure, pattern: rx(`dependency manifest`), key: "file:manifest"},
	{name: "ds-store", sources: srcExposure, pattern: rx(`\.ds_store`), key: "file:dsstore"},
	{name: "ci-config", sources: srcExposure, pattern: rx(`(gitlab ci|travis ci|jenkinsfile|circleci)`), key: "file:ci"},
	{name: "server-config", sources: srcExposure, pattern: rx(`(\.htaccess|web\.config|configuration file|docker compose|wordpress configuration$)`), key: "file:config"},
	{name: "cert-key", sources: srcExposure, pattern: rx(`(private key|keystore|certificate file)`), key: "webenum:cert"},
	{name: "dir-listing", sources: srcExposure, pattern: rx(`directory listing`), key: "file:dirlist"},
	{name: "admin-panel", sources: srcExposure, pattern: rx(`admin login panel`), key: "exposure:admin"},
	{name: "api-docs", sources: srcExposure, pattern: rx(`api documentation`), key: "apischema"},
	{name: "graphql-endpoint", sources: srcExposure, pattern: rx(`^exposed graphql endpoint`), key: "info:graphql-endpoint"},
	{name: "fuzz-secret", sources: srcFuzzSecret, pattern: rx(`(exposed secret at|credential fragment at)`), key: "file:secret"},

	// ---- Spring Boot Actuator ----
	{name: "actuator-heapdump", sources: srcActuator, pattern: rx(`heapdump`), key: "actuator:heapdump"},
	{name: "actuator-jolokia", sources: srcActuator, pattern: rx(`jolokia`), key: "actuator:jolokia"},
	{name: "actuator-shutdown", sources: srcActuator, pattern: rx(`/shutdown`), key: "actuator:shutdown"},
	{name: "actuator-env", sources: srcActuator, pattern: rx(`actuator (/?env|/configprops)`), key: "actuator:env"},
	{name: "actuator-health", sources: srcActuator, pattern: rx(`actuator health endpoint`), key: "exposure:info"},
	{name: "actuator-other", sources: srcWebenum, pattern: rx(`spring boot actuator`), key: "actuator"},

	// ---- Email authentication (SPF / DMARC) ----
	{name: "spf-multiple", sources: srcEmail, pattern: rx(`^multiple spf records`), key: "email:spf-multiple"},
	{name: "spf-missing", sources: srcEmail, pattern: rx(`^missing spf record`), key: "email:spf-missing"},
	{name: "spf-permissive", sources: srcEmail, pattern: rx(`^overly permissive spf`), key: "email:spf-permissive"},
	{name: "spf-no-all", sources: srcEmail, pattern: rx(`^spf record has no explicit "all"`), key: "email:spf-no-all"},
	{name: "dmarc-missing", sources: srcEmail, pattern: rx(`^missing dmarc record`), key: "email:dmarc-missing"},
	{name: "dmarc-none", sources: srcEmail, pattern: rx(`^dmarc policy is monitor-only`), key: "email:dmarc-none"},

	// ---- TLS ----
	{name: "tls-expired", sources: srcTLS, pattern: rx(`certificate has expired`), key: "tls:expired"},
	{name: "tls-expiring", sources: srcTLS, pattern: rx(`certificate expires within`), key: "tls:expiring"},
	{name: "tls-selfsigned", sources: srcTLS, pattern: rx(`self-signed`), key: "tls:selfsigned"},
	{name: "tls-no-pfs", sources: srcTLS, pattern: rx(`forward secrecy`), key: "tls:no-pfs"},

	// ---- Authentication / session ----
	{name: "authcrawl-info", sources: []string{"authcrawl"}, pattern: rx(`.`), key: "info:authcrawl"},
	{name: "no-lockout", sources: []string{"authharden"}, pattern: rx(`^no account lockout`), key: "auth:lockout"},
	{name: "session-fixation", sources: []string{"authharden"}, pattern: rx(`^session fixation`), key: "auth:fixation"},
	{name: "logout-invalidation", sources: []string{"authharden"}, pattern: rx(`not invalidated after logout`), key: "auth:logout"},
	{name: "user-enum", sources: []string{"wpscan", "secquestion"}, pattern: rx(`(username enumerated|leaks usernames|account enumeration)`), key: "auth:userenum"},
	{name: "otp-bypass", sources: []string{"otpbrute"}, pattern: rx(`bypassed with a common`), key: "otp:bypass"},
	{name: "jwt-no-exp", sources: []string{"jwtscan"}, pattern: rx(`no expiration claim`), key: "jwt:noexp"},
	{name: "oauth-implicit", sources: []string{"oauthscan"}, pattern: rx(`implicit flow`), key: "oauth:implicit"},
	{name: "oauth-pkce-plain", sources: []string{"oauthscan"}, pattern: rx(`pkce "plain"`), key: "oauth:pkce-plain"},

	// ---- WordPress ----
	{name: "wp-recon", sources: []string{"wpscan"}, pattern: rx(`^wordpress recon finding`), key: "exposure:info"},

	// ---- GraphQL (graphqlscan also forwards SQLi/SSTI/cmdi argument-fuzzing results) ----
	{name: "gql-sqli", sources: srcGraphQL, pattern: rx(`sql injection`), key: "blindsqli"},
	{name: "gql-ssti", sources: srcGraphQL, pattern: rx(`(template injection|via ssti)`), key: "ssti"},
	{name: "gql-cmdi", sources: srcGraphQL, pattern: rx(`command injection`), key: "cmdinjection"},
	{name: "gql-bfla", sources: srcGraphQL, pattern: rx(`mutation vertical-bola`), key: "authz:bfla"},
	{name: "gql-node-idor", sources: srcGraphQL, pattern: rx(`node\(id:\) query discloses`), key: "apibola"},
	{name: "gql-redos", sources: srcGraphQL, pattern: rx(`redos`), key: "graphqlscan:redos"},
	{name: "gql-dos", sources: srcGraphQL, pattern: rx(`(dos risk|circular-fragment)`), key: "graphqlscan:dos"},
	{name: "gql-batching", sources: srcGraphQL, pattern: rx(`query batching accepted`), key: "graphqlscan:chaining"},
	{name: "gql-csrf", sources: srcGraphQL, pattern: rx(`(plain get request|form-urlencoded post)`), key: "graphqlscan:csrf"},
	{name: "gql-ws-schema", sources: srcGraphQL, pattern: rx(`over the websocket subscription`), key: "graphqlscan:websocket"},
	{name: "gql-subscription", sources: srcGraphQL, pattern: rx(`^graphql subscription `), key: "wsscan"},
	{name: "gql-apq", sources: srcGraphQL, pattern: rx(`automatic persisted queries`), key: "graphqlscan:apq"},
	{name: "gql-chaining", sources: srcGraphQL, pattern: rx(`operation-chaining`), key: "graphqlscan:chaining"},
	{name: "gql-noscheme", sources: srcGraphQL, pattern: rx(`schema reconstructed without introspection`), key: "graphqlscan:noscheme"},
	{name: "gql-sourcescan", sources: srcGraphQL, pattern: rx(`exposed in client-side javascript`), key: "graphqlscan:sourcescan"},
	{name: "gql-fingerprint", sources: srcGraphQL, pattern: rx(`engine fingerprinted`), key: "graphqlscan:fingerprint"},

	// ---- File upload ----
	{name: "upload-imagetragick", sources: srcUpload, pattern: rx(`imagetragick`), key: "upload:imagetragick"},
	{name: "upload-zipslip", sources: srcUpload, pattern: rx(`zip slip`), key: "zipslip"},
	{name: "upload-xss", sources: srcUpload, pattern: rx(`reflected xss via form field`), key: "reflectedxss"},
	{name: "upload-cmdi", sources: srcUpload, pattern: rx(`command injection via filename`), key: "cmdinjection"},
	{name: "upload-filename", sources: srcUpload, pattern: rx(`(path-traversal filename|unusual filename|rtl-override)`), key: "upload:filename"},
	{name: "upload-nosniff", sources: srcUpload, pattern: rx(`served without x-content-type-options`), key: "upload:nosniff"},
	{name: "upload-noav", sources: srcUpload, pattern: rx(`no antivirus/malware scanning`), key: "upload:noav"},
	{name: "upload-dos", sources: srcUpload, pattern: rx(`(resource-exhaustion dos|10mb upload accepted)`), key: "upload:dos"},
	{name: "upload-path-disclosure", sources: srcUpload, pattern: rx(`internal file-system path`), key: "err:path"},

	// ---- Misc per-source class splits ----
	{name: "dataexposure-live-cred", sources: []string{"dataexposure"}, pattern: rx(`credential confirmed live`), key: "secret:live"},
	{name: "path-disclosure", sources: []string{"errordisclosure"}, pattern: rx(`path disclosure`), key: "err:path"},
	{name: "bucket-https", sources: srcCloud, pattern: rx(`does not enforce https`), key: "cloud:https"},
	{name: "bucket-dangling", sources: srcCloud, pattern: rx(`(does not exist|not found)`), key: "cloud:dangling"},
	{name: "cloud-key", sources: srcCloud, pattern: rx(`aws access key id`), key: "cloudstorage:keys"},
	{name: "h2-crlf", sources: []string{"h2smuggling"}, pattern: rx(`crlf`), key: "h2:crlf"},
	{name: "grpc-detected", sources: []string{"grpcscan"}, pattern: rx(`service detected`), key: "info:grpc"},
	{name: "csti", sources: []string{"reflectedxss"}, pattern: rx(`client-side template injection`), key: "xss:csti"},
	{name: "dangling-markup", sources: []string{"reflectedxss"}, pattern: rx(`dangling markup`), key: "xss:dangling"},
	{name: "header-stored-xss", sources: []string{"headerxss"}, pattern: rx(`^stored xss`), key: "storedxss"},

	// ---- Attack chains ----
	{name: "chain-cache", sources: srcAttack, pattern: rx(`(smuggling|cache poisoning)`), key: "chain:cache"},
	{name: "chain-authz", sources: srcAttack, pattern: rx(`(object-level authorization|mass assignment)`), key: "chain:authz"},
	{name: "chain-critical", sources: srcAttack, pattern: rx(`(remote code execution|host compromise|deserialization|ssrf|leaked credentials|stacked vulnerable-plugin)`), key: "chain:critical"},
	{name: "chain-client", sources: srcAttack, pattern: rx(`(xss|clickjacking|open redirect|session fixation|cors)`), key: "chain:client"},
	{name: "chain-credential", sources: srcAttack, pattern: rx(`(username enumeration|brute-force|xml-rpc)`), key: "chain:credential"},

	// ---- nuclei: classify by template ID (in the Source) and template name ----
	{name: "nuclei-cve", sources: srcNuclei, withSource: true, pattern: rx(`cve-\d{4}-\d{4,}`), key: "nuclei:cve", overlay: true},
	{name: "nuclei-log4j", sources: srcNuclei, withSource: true, pattern: rx(`log4(j|shell)`), key: "log4shell", overlay: true},
	{name: "nuclei-xss", sources: srcNuclei, withSource: true, pattern: rx(`(xss|cross-site scripting)`), key: "reflectedxss", overlay: true},
	{name: "nuclei-sqli", sources: srcNuclei, withSource: true, pattern: rx(`(sqli|sql injection|sql-injection)`), key: "blindsqli", overlay: true},
	{name: "nuclei-ssti", sources: srcNuclei, withSource: true, pattern: rx(`(ssti|template injection)`), key: "ssti", overlay: true},
	{name: "nuclei-xxe", sources: srcNuclei, withSource: true, pattern: rx(`xxe`), key: "xxe", overlay: true},
	{name: "nuclei-ssrf", sources: srcNuclei, withSource: true, pattern: rx(`ssrf`), key: "ssrf", overlay: true},
	{name: "nuclei-crlf", sources: srcNuclei, withSource: true, pattern: rx(`crlf`), key: "openredirect:crlf", overlay: true},
	{name: "nuclei-redirect", sources: srcNuclei, withSource: true, pattern: rx(`(open-redirect|open redirect)`), key: "openredirect", overlay: true},
	{name: "nuclei-lfi", sources: srcNuclei, withSource: true, pattern: rx(`(lfi|traversal|file-read|file read|file inclusion)`), key: "lfirce", overlay: true},
	{name: "nuclei-rce", sources: srcNuclei, withSource: true, pattern: rx(`(\brce\b|command injection|command-injection|code execution)`), key: "cmdinjection", overlay: true},
	{name: "nuclei-deser", sources: srcNuclei, withSource: true, pattern: rx(`deserializ`), key: "deserialization", overlay: true},
	{name: "nuclei-default-login", sources: srcNuclei, withSource: true, pattern: rx(`(default-login|default login|default credentials|default-credentials|weak-login)`), key: "nuclei:default-login", overlay: true},
	{name: "nuclei-takeover", sources: srcNuclei, withSource: true, pattern: rx(`takeover`), key: "subdomain", overlay: true},
	{name: "nuclei-cors", sources: srcNuclei, withSource: true, pattern: rx(`cors`), key: "webenum:cors", overlay: true},
	{name: "nuclei-cache", sources: srcNuclei, withSource: true, pattern: rx(`cache-poison|cache poison`), key: "cachepoison", overlay: true},
	{name: "nuclei-smuggling", sources: srcNuclei, withSource: true, pattern: rx(`smuggling`), key: "smuggling", overlay: true},
	{name: "nuclei-headers", sources: srcNuclei, withSource: true, pattern: rx(`(missing-security-headers|missing security headers|missing-.*-header)`), key: "hdr:generic", overlay: true},
	{name: "nuclei-tls", sources: srcNuclei, withSource: true, pattern: rx(`(\bssl\b|\btls\b|weak-cipher|expired-ssl|self-signed)`), key: "tlscheck", overlay: true},
	{name: "nuclei-exposure", sources: srcNuclei, withSource: true, pattern: rx(`(exposure|exposed|disclosure|backup|config|\.env|\.git|debug|phpinfo|listing)`), key: "exposure:info-disclosure", overlay: true},
	{name: "nuclei-info", sources: srcNuclei, withSource: true, pattern: rx(`(detect|panel|fingerprint|tech-|version|waf-|favicon|robots|sitemap|security-txt)`), key: "info:fingerprint", overlay: true},
}

// informational CVSS placeholders: cvssLabel shows any vector BaseScore
// can't parse as-is, so these render verbatim in the report.
const (
	naInformational = "N/A (informational -- records scan coverage/context, not a vulnerability)"
	naHardening     = "N/A (informational -- defense-in-depth hardening control; not exploitable on its own)"
)

func init() {
	for k, e := range sourceKB {
		if _, dup := vulnKB[k]; dup {
			panic(fmt.Sprintf("report: sourceKB key %q duplicates a vulnKB key", k))
		}
		vulnKB[k] = e
	}
	// Sources that are the same vulnerability class as an existing entry.
	aliases := map[string]string{
		"takeover":                        "subdomain",
		"dork":                            "dorking",
		"apibola:function-level":          "authz:bfla",
		"apibola:function-level-write":    "authz:bfla",
		"apibola:body-field":              "authz:bola-write",
		"correlate:secret-reuse":          "secret:live",
		"graphqlscan:mutation-bola":       "authz:bfla",
		"graphqlscan:mutation-stored-xss": "storedxss",
		"zipslip":                         "upload:zipslip",
		"attackchain":                     "chain:critical",
	}
	for k, target := range aliases {
		if _, dup := vulnKB[k]; dup {
			panic(fmt.Sprintf("report: alias %q duplicates a vulnKB key", k))
		}
		e, ok := classKB[target]
		if !ok {
			e, ok = vulnKB[target]
		}
		if !ok {
			panic(fmt.Sprintf("report: alias %q points at unknown key %q", k, target))
		}
		vulnKB[k] = e
	}
}

// classKB holds the per-vulnerability-class entries classRules point at.
// Keys are namespaced ("hdr:", "file:", "email:", ...) and are never
// looked up by Source directly.
var classKB = map[string]kbEntry{
	// ======================= Informational =======================
	"info:test-note": {
		CVSSVector:      naInformational,
		SummaryIntro:    "This entry records the outcome of a security test that did NOT demonstrate a vulnerability (the control held, the test was blocked, or the condition could not be verified). It is included for coverage transparency only.",
		SummaryFallback: "A security test was attempted against this asset; it did not demonstrate a vulnerability.",
		PoCSteps: []string{
			"The test described in the summary was run against {{url}}.",
			"The response showed the control held, blocked the attempt, or did not allow the outcome to be verified -- see the evidence for the exact observation.",
		},
		Corrective: []string{
			"No remediation is required for this entry. If the summary says the test could not be completed, re-run it manually (or with valid credentials/session) to close the coverage gap.",
		},
		Detective: []string{
			"Keep this test in the recurring scan profile so a future regression of the control is detected.",
		},
		References: []string{
			"OWASP Web Security Testing Guide v4.2: https://owasp.org/www-project-web-security-testing-guide/v42/",
		},
	},
	"info:authcrawl": {
		CVSSVector:      naInformational,
		SummaryIntro:    "This entry records the state of authenticated crawling for this asset (login outcome, session-cookie status or crawl coverage). It documents what parts of the application were tested while authenticated; it is not a vulnerability.",
		SummaryFallback: "Authenticated-crawl status for this asset.",
		PoCSteps: []string{
			"The scanner attempted to log in to / replay the supplied session against {{url}}.",
			"The outcome recorded in the summary (logged in, session expired, crawl coverage) was observed.",
		},
		Corrective: []string{
			"No remediation is required. If the login or session replay failed, supply fresh credentials or a freshly exported session cookie and re-run the scan so authenticated functionality is covered.",
		},
		Detective: []string{
			"Review this entry whenever authenticated coverage looks lower than expected -- an expired session silently reduces what the rest of the report could test.",
		},
		References: []string{
			"OWASP WSTG v4.2 -- Session Management Testing: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/06-Session_Management_Testing/",
		},
	},
	"info:csrf-present": {
		CVSSVector:      naInformational,
		SummaryIntro:    "A state-changing form on this page carries an anti-CSRF token. This is a positive observation recorded so later checks (token-binding, XSS-to-CSRF chains) can reference it; it is not a vulnerability.",
		SummaryFallback: "A CSRF-token-protected form was observed.",
		PoCSteps: []string{
			"The page at {{url}} was fetched and its forms inspected.",
			"A hidden anti-CSRF token field was present in the state-changing form.",
		},
		Corrective: []string{
			"No remediation is required. Ensure the token is validated server-side on every state-changing request and bound to the user's session (see any separate CSRF finding for this host).",
		},
		Detective: []string{
			"Log and alert on state-changing requests that fail CSRF-token validation.",
		},
		References: []string{
			"OWASP CSRF Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
		},
	},
	"info:graphql-endpoint": {
		CVSSVector:      naInformational,
		SummaryIntro:    "A GraphQL endpoint answered at this path. An endpoint on its own is not a vulnerability; it is recorded because GraphQL-specific checks (introspection, batching, depth limits, per-field authorization) apply to it -- see any separate graphqlscan findings for this host.",
		SummaryFallback: "A GraphQL endpoint was discovered.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"The response had the shape of a GraphQL server reply (e.g. a `data`/`errors` JSON body or a GraphiQL IDE).",
		},
		Corrective: []string{
			"Disable introspection and IDEs (GraphiQL/Playground) in production unless the API is intentionally public.",
			"Enforce authentication and per-field/per-object authorization in resolvers, and apply query depth/complexity limits.",
		},
		Detective: []string{
			"Monitor GraphQL request logs for `__schema`/`__type` introspection queries and unusually large or deep queries.",
		},
		References: []string{
			"OWASP GraphQL Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html",
		},
	},
	"info:grpc": {
		CVSSVector:      naInformational,
		SummaryIntro:    "A gRPC service (HTTP/2) was detected on this asset. Its presence is recorded as attack surface; it is not a vulnerability on its own.",
		SummaryFallback: "A gRPC service was detected.",
		PoCSteps: []string{
			"An HTTP/2 request with `content-type: application/grpc` was sent to {{url}}.",
			"The response carried gRPC framing/trailers (`grpc-status`), confirming a gRPC server.",
		},
		Corrective: []string{
			"Confirm the service is intended to be internet-facing; otherwise restrict it at the network layer.",
			"Require transport security and per-call authentication (e.g. TLS plus token-based call credentials) on every RPC.",
		},
		Detective: []string{
			"Include the gRPC port/service in the asset inventory and log RPC calls with caller identity.",
		},
		References: []string{
			"gRPC Authentication guide: https://grpc.io/docs/guides/auth/",
		},
	},
	"info:fingerprint": {
		CVSSVector:      naInformational,
		SummaryIntro:    "A detection/fingerprinting template identified a technology, product version, login panel or other surface element. This is reconnaissance information, not a vulnerability on its own.",
		SummaryFallback: "A technology/panel fingerprint was identified.",
		PoCSteps: []string{
			"The template request was sent to {{url}}.",
			"The response matched the template's fingerprint.",
		},
		Corrective: []string{
			"Confirm the identified panel/technology is meant to be reachable from the internet; restrict administrative panels to trusted networks or behind SSO/VPN.",
			"Suppress version banners where the product allows it, and keep the identified product patched.",
		},
		Detective: []string{
			"Track the fingerprint in the asset inventory and alert on newly exposed panels or version changes.",
		},
		References: []string{
			"OWASP WSTG v4.2 -- Fingerprint Web Server: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server",
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor: https://cwe.mitre.org/data/definitions/200.html",
		},
	},
	"exposure:info": {
		CVSSVector:      naInformational,
		SummaryIntro:    "A resource that discloses low-sensitivity information (a template file, a health/status endpoint, or a product recon detail) is publicly reachable. It is recorded for completeness; on its own it does not expose secrets or functionality.",
		SummaryFallback: "A low-sensitivity informational resource is publicly reachable.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"The resource was returned; its contents are summarised in the evidence.",
		},
		Corrective: []string{
			"Remove the resource from the public web root if it is not needed in production, or restrict it to internal networks.",
			"Verify the resource does not contain real credentials, internal hostnames or version details beyond what is intended.",
		},
		Detective: []string{
			"Include the path in recurring content-discovery scans so any change in its contents (e.g. real secrets appearing) is noticed.",
		},
		References: []string{
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor: https://cwe.mitre.org/data/definitions/200.html",
			"PortSwigger -- Information disclosure vulnerabilities: https://portswigger.net/web-security/information-disclosure",
		},
	},
	"exposure:info-disclosure": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "A publicly reachable resource discloses configuration, debug or internal information that should not be exposed to unauthenticated users.",
		SummaryFallback: "A publicly reachable resource discloses internal information.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"The response disclosed the information described in the summary.",
		},
		Corrective: []string{
			"Remove the exposed file/endpoint from the production web root or require authentication for it.",
			"Disable debug/diagnostic output and directory listing in production configuration.",
			"Rotate any credential or token that appears in the exposed content.",
		},
		Detective: []string{
			"Run recurring content-discovery scans and alert when a known-sensitive path starts returning content.",
			"Alert on external requests for configuration/backup/debug paths in web-server access logs.",
		},
		References: []string{
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor: https://cwe.mitre.org/data/definitions/200.html",
			"OWASP WSTG v4.2 -- Review Old Backup and Unreferenced Files: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
			"PortSwigger -- Information disclosure vulnerabilities: https://portswigger.net/web-security/information-disclosure",
		},
	},
	"exposure:admin": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "An administrative login panel is reachable from the internet (and indexed by search engines), exposing it to credential-stuffing, brute-force and exploitation of panel-specific vulnerabilities.",
		SummaryFallback: "An administrative login panel is publicly reachable.",
		PoCSteps: []string{
			"The admin login page at {{url}} was located and requested without authentication.",
			"The login form was served to an unauthenticated, external client.",
		},
		Corrective: []string{
			"Restrict administrative interfaces to trusted networks (IP allowlist, VPN or zero-trust proxy) rather than the public internet.",
			"Enforce MFA and login rate-limiting/lockout on the panel, and keep the panel software patched.",
			"Add `X-Robots-Tag: noindex` / remove the panel from public sitemaps so it is not indexed.",
		},
		Detective: []string{
			"Alert on failed-login bursts and on successful admin logins from new IPs/geographies.",
		},
		References: []string{
			"OWASP WSTG v4.2 -- Enumerate Infrastructure and Application Admin Interfaces: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/05-Enumerate_Infrastructure_and_Application_Admin_Interfaces",
			"OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
		},
	},

	// ======================= Security headers & cookies =======================
	"hdr:hsts": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
		SummaryIntro:    "The site is served over HTTPS but does not send a Strict-Transport-Security (HSTS) header, so browsers do not force HTTPS on subsequent visits. An attacker on the network path (public Wi-Fi, compromised router) can downgrade a user's first plain-HTTP request and strip TLS (SSL-stripping).",
		SummaryFallback: "The HTTPS site does not send a Strict-Transport-Security header.",
		PoCSteps: []string{
			"An HTTPS request was sent to {{url}}.",
			"The response headers were inspected; no `Strict-Transport-Security` header was present.",
		},
		Corrective: []string{
			"Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on every HTTPS response (including redirects and error pages).",
			"nginx: `add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;` -- Apache: `Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"` -- IIS: `<add name=\"Strict-Transport-Security\" value=\"max-age=31536000; includeSubDomains\" />` under `<customHeaders>`.",
			"Redirect all plain-HTTP requests to HTTPS with a 301 (HSTS sent over plain HTTP is ignored by browsers).",
			"Once every subdomain serves valid HTTPS, add `preload` and submit the domain at hstspreload.org so even the first visit is protected.",
		},
		Detective: []string{
			"Add a header-baseline check to CI/monitoring that alerts when HSTS is missing or `max-age` drops below 31536000 on any HTTPS host.",
		},
		References: []string{
			"RFC 6797 -- HTTP Strict Transport Security: https://www.rfc-editor.org/rfc/rfc6797",
			"MDN -- Strict-Transport-Security: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
			"OWASP HTTP Strict Transport Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html",
			"OWASP WSTG v4.2 -- Test HTTP Strict Transport Security: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/07-Test_HTTP_Strict_Transport_Security",
			"CWE-319: Cleartext Transmission of Sensitive Information: https://cwe.mitre.org/data/definitions/319.html",
		},
	},
	"hdr:clickjacking": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
		SummaryIntro:    "The page does not restrict being framed (no `X-Frame-Options` and no CSP `frame-ancestors`), so a malicious site can load it in an invisible iframe and trick a logged-in user into clicking its controls (clickjacking / UI redressing).",
		SummaryFallback: "The page can be framed by any origin, enabling clickjacking.",
		PoCSteps: []string{
			"The response headers for {{url}} were inspected; neither `X-Frame-Options` nor a `Content-Security-Policy` `frame-ancestors` directive was present.",
			"A test HTML page embedding {{url}} in an `<iframe>` from a different origin rendered the page, confirming it can be framed.",
		},
		Corrective: []string{
			"Send `Content-Security-Policy: frame-ancestors 'none'` (or `'self'` / an explicit list of trusted origins if the app must be framed).",
			"Also send `X-Frame-Options: DENY` (or `SAMEORIGIN`) for older browsers; do not use the obsolete `ALLOW-FROM` value.",
			"Apply the headers globally at the web server/framework so every HTML response, especially pages with state-changing actions, is covered.",
		},
		Detective: []string{
			"Collect CSP violation reports (`report-to`/`report-uri`) to see frame-ancestors violations from unexpected origins.",
			"Add a header-baseline check that alerts when HTML responses lack both protections.",
		},
		References: []string{
			"OWASP Clickjacking Defense Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
			"MDN -- CSP frame-ancestors: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors",
			"MDN -- X-Frame-Options: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
			"OWASP WSTG v4.2 -- Testing for Clickjacking: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/11-Client-side_Testing/09-Testing_for_Clickjacking",
			"CWE-1021: Improper Restriction of Rendered UI Layers or Frames: https://cwe.mitre.org/data/definitions/1021.html",
		},
	},
	"hdr:csp-missing": {
		CVSSVector:      naHardening,
		SummaryIntro:    "No Content-Security-Policy header is sent. CSP is a defense-in-depth control that limits which scripts, frames and resources a page may load; without it, any XSS or content-injection flaw elsewhere in the application is fully exploitable.",
		SummaryFallback: "No Content-Security-Policy header is sent.",
		PoCSteps: []string{
			"The response headers for {{url}} were inspected.",
			"No `Content-Security-Policy` header (or meta-tag equivalent) was present.",
		},
		Corrective: []string{
			"Deploy a restrictive policy, for example: `Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-<random>'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`.",
			"Roll it out first as `Content-Security-Policy-Report-Only` with a `report-to`/`report-uri` endpoint, fix violations, then enforce.",
			"Avoid `'unsafe-inline'` and `'unsafe-eval'` in `script-src`; use per-response nonces or hashes for required inline scripts.",
		},
		Detective: []string{
			"Collect and review CSP violation reports; spikes can indicate injection attempts.",
			"Add a header-baseline check that alerts when the CSP header disappears or is weakened.",
		},
		References: []string{
			"OWASP Content Security Policy Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
			"MDN -- Content-Security-Policy: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy",
			"CWE-693: Protection Mechanism Failure: https://cwe.mitre.org/data/definitions/693.html",
		},
	},
	"hdr:csp-unsafe-inline": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
		SummaryIntro:    "The Content-Security-Policy allows `'unsafe-inline'` scripts (without a nonce/hash that would cause browsers to ignore it), which removes CSP's protection against injected inline `<script>` blocks and event-handler attributes -- the policy provides no meaningful XSS mitigation.",
		SummaryFallback: "The Content-Security-Policy allows 'unsafe-inline' scripts.",
		PoCSteps: []string{
			"The `Content-Security-Policy` header returned by {{url}} was parsed.",
			"The effective `script-src` (or `default-src` fallback) contains `'unsafe-inline'` with no nonce or hash, so inline scripts are permitted.",
		},
		Corrective: []string{
			"Remove `'unsafe-inline'` from `script-src`/`default-src`; move inline scripts into external files, or authorise them with per-response nonces (`'nonce-<random>'`) or `'sha256-...'` hashes.",
			"Consider a strict policy: `script-src 'nonce-<random>' 'strict-dynamic'; object-src 'none'; base-uri 'none'`.",
			"Replace inline event-handler attributes (`onclick=`) with `addEventListener` so they do not need `'unsafe-inline'`.",
		},
		Detective: []string{
			"Use `Content-Security-Policy-Report-Only` with the strict policy in parallel to find remaining inline scripts before enforcing.",
			"Alert when a deployment re-introduces `'unsafe-inline'` into the policy.",
		},
		References: []string{
			"OWASP Content Security Policy Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
			"MDN -- CSP script-src: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/script-src",
			"PortSwigger -- Content security policy: https://portswigger.net/web-security/cross-site-scripting/content-security-policy",
			"CWE-693: Protection Mechanism Failure: https://cwe.mitre.org/data/definitions/693.html",
		},
	},
	"hdr:csp-base-uri": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
		SummaryIntro:    "The Content-Security-Policy has no `base-uri` directive (it is not inherited from `default-src`), so an HTML-injection flaw can insert a `<base href>` tag that re-points every relative script URL on the page to an attacker-controlled host, bypassing nonce-based script allowlisting.",
		SummaryFallback: "The Content-Security-Policy has no base-uri restriction.",
		PoCSteps: []string{
			"The `Content-Security-Policy` header returned by {{url}} was parsed.",
			"No `base-uri` directive was present; `default-src` does not cover `base-uri`, so `<base>` is unrestricted.",
		},
		Corrective: []string{
			"Add `base-uri 'none'` to the policy (or `base-uri 'self'` if the application legitimately uses a `<base>` element).",
			"Also set `object-src 'none'`, which is another directive commonly missed in nonce-based policies.",
		},
		Detective: []string{
			"Monitor CSP violation reports for `base-uri` violations once the directive is enforced.",
		},
		References: []string{
			"MDN -- CSP base-uri: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/base-uri",
			"OWASP Content Security Policy Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
			"CWE-693: Protection Mechanism Failure: https://cwe.mitre.org/data/definitions/693.html",
		},
	},
	"hdr:nosniff": {
		CVSSVector:      naHardening,
		SummaryIntro:    "The response does not send `X-Content-Type-Options: nosniff`, so browsers may MIME-sniff content and execute a response as script or stylesheet even when its declared Content-Type says otherwise (relevant mainly where user-controlled content is served).",
		SummaryFallback: "The X-Content-Type-Options: nosniff header is not sent.",
		PoCSteps: []string{
			"The response headers for {{url}} were inspected.",
			"No `X-Content-Type-Options` header was present.",
		},
		Corrective: []string{
			"Send `X-Content-Type-Options: nosniff` on all responses (nginx: `add_header X-Content-Type-Options \"nosniff\" always;`; Apache: `Header always set X-Content-Type-Options \"nosniff\"`).",
			"Serve every response with an accurate `Content-Type` including charset (e.g. `text/html; charset=utf-8`).",
		},
		Detective: []string{
			"Add a header-baseline check that alerts when the header is missing from any response.",
		},
		References: []string{
			"MDN -- X-Content-Type-Options: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
			"OWASP HTTP Headers Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
		},
	},
	"hdr:referrer-policy": {
		CVSSVector:      naHardening,
		SummaryIntro:    "No Referrer-Policy header is sent, so the page relies on the browser default for what URL information is leaked in the `Referer` header to other sites. If URLs ever carry sensitive values (reset tokens, session IDs, search terms), those can leak to third parties.",
		SummaryFallback: "No Referrer-Policy header is sent.",
		PoCSteps: []string{
			"The response headers for {{url}} were inspected.",
			"No `Referrer-Policy` header was present.",
		},
		Corrective: []string{
			"Send `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer` / `same-origin` for pages that handle sensitive data).",
			"Never place secrets (tokens, session IDs, personal data) in URL query strings.",
		},
		Detective: []string{
			"Add a header-baseline check that alerts when the header is missing.",
		},
		References: []string{
			"MDN -- Referrer-Policy: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
			"OWASP HTTP Headers Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
			"CWE-598: Use of HTTP Request With Sensitive Query String: https://cwe.mitre.org/data/definitions/598.html",
		},
	},
	"hdr:permissions-policy": {
		CVSSVector:      naHardening,
		SummaryIntro:    "No Permissions-Policy header is sent, so the page (and any script or iframe embedded in it) can request every powerful browser feature the browser allows by default -- camera, microphone, geolocation, payment, USB.",
		SummaryFallback: "No Permissions-Policy header is sent.",
		PoCSteps: []string{
			"The response headers for {{url}} were inspected.",
			"No `Permissions-Policy` header was present.",
		},
		Corrective: []string{
			"Send a Permissions-Policy that disables features the application does not use, e.g. `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`.",
			"Grant a feature only to the origins that need it (e.g. `geolocation=(self)`).",
		},
		Detective: []string{
			"Add a header-baseline check that alerts when the header is missing or newly grants a feature.",
		},
		References: []string{
			"MDN -- Permissions-Policy: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
			"OWASP HTTP Headers Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
		},
	},
	"hdr:cors-wildcard": {
		CVSSVector:      "N/A (informational -- `Access-Control-Allow-Origin: *` cannot be combined with credentials, so it is only a risk if this endpoint serves non-public data without cookies/auth)",
		SummaryIntro:    "The response sends `Access-Control-Allow-Origin: *`, letting any website read it cross-origin. Browsers refuse to send credentials with a wildcard, so this only matters if the endpoint returns non-public data based on something other than cookies (e.g. network location / internal-only access).",
		SummaryFallback: "The response allows cross-origin reads from any origin (Access-Control-Allow-Origin: *).",
		PoCSteps: []string{
			"A request was sent to {{url}} with an arbitrary `Origin` header.",
			"The response contained `Access-Control-Allow-Origin: *`.",
		},
		Corrective: []string{
			"Use the wildcard only on genuinely public resources (static assets, public APIs).",
			"For anything non-public, return an explicit allowlisted origin and `Vary: Origin` instead of `*`.",
		},
		Detective: []string{
			"Inventory endpoints returning `Access-Control-Allow-Origin: *` and review that each serves only public data.",
		},
		References: []string{
			"MDN -- Access-Control-Allow-Origin: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Origin",
			"MDN -- Cross-Origin Resource Sharing (CORS): https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
			"CWE-942: Permissive Cross-domain Security Policy with Untrusted Domains: https://cwe.mitre.org/data/definitions/942.html",
		},
	},
	"hdr:cookie-flags": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
		SummaryIntro:    "A cookie is set without one or more security attributes: without `Secure` it can be sent over plain HTTP, without `HttpOnly` it is readable by JavaScript (and thus stealable via XSS), and without `SameSite` it is attached to cross-site requests (CSRF). The impact depends on whether the cookie carries a session/auth value.",
		SummaryFallback: "A cookie is missing the Secure, HttpOnly and/or SameSite attribute.",
		PoCSteps: []string{
			"The `Set-Cookie` headers returned by {{url}} were inspected.",
			"The cookie named in the title was set without the attribute(s) listed in the summary.",
		},
		Corrective: []string{
			"Set session/auth cookies as `Set-Cookie: <name>=<value>; Secure; HttpOnly; SameSite=Lax; Path=/` (use `SameSite=Strict` where the app's flows allow it).",
			"Prefer the `__Host-` name prefix for session cookies (forces `Secure`, `Path=/` and no `Domain`).",
			"Framework examples: PHP `session.cookie_secure=1`, `session.cookie_httponly=1`, `session.cookie_samesite=Lax`; ASP.NET `<httpCookies requireSSL=\"true\" httpOnlyCookies=\"true\" />`; Express `cookie: { secure: true, httpOnly: true, sameSite: 'lax' }`.",
		},
		Detective: []string{
			"Add an automated check on `Set-Cookie` headers that alerts when a session cookie loses any of the three attributes.",
		},
		References: []string{
			"MDN -- Set-Cookie: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie",
			"OWASP Session Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
			"OWASP WSTG v4.2 -- Testing for Cookies Attributes: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes",
			"CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute: https://cwe.mitre.org/data/definitions/614.html",
			"CWE-1004: Sensitive Cookie Without 'HttpOnly' Flag: https://cwe.mitre.org/data/definitions/1004.html",
			"CWE-1275: Sensitive Cookie with Improper SameSite Attribute: https://cwe.mitre.org/data/definitions/1275.html",
		},
	},
	"hdr:generic": {
		CVSSVector:      naHardening,
		SummaryIntro:    "One or more recommended HTTP security response headers are absent. These headers are defense-in-depth controls; their absence is not exploitable on its own but removes browser-side protection against other flaws.",
		SummaryFallback: "Recommended HTTP security headers are missing.",
		PoCSteps: []string{
			"The response headers for {{url}} were inspected.",
			"The header(s) named in the finding were absent.",
		},
		Corrective: []string{
			"Add the missing headers at the web server/framework level: `Strict-Transport-Security: max-age=31536000; includeSubDomains`, `Content-Security-Policy` (with `frame-ancestors`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy` for unused features.",
		},
		Detective: []string{
			"Add a header-baseline check to CI/monitoring that alerts on any regression.",
		},
		References: []string{
			"OWASP HTTP Headers Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
			"OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/",
		},
	},

	// ======================= Exposed files =======================
	"file:git": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		SummaryIntro:    "The `.git` directory is publicly reachable. Tools such as git-dumper can reconstruct the full repository from it -- complete source code, commit history, and any credentials or keys ever committed.",
		SummaryFallback: "The .git directory is publicly reachable, allowing the source repository to be downloaded.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}} (e.g. `/.git/HEAD` or `/.git/config`).",
			"The response contained genuine git metadata (e.g. `ref: refs/heads/...` or a `[core]` section), confirming the repository is exposed.",
		},
		Corrective: []string{
			"Remove the `.git` directory from the deployed web root (deploy build artifacts, not a working copy).",
			"Block dot-directories at the web server: nginx `location ~ /\\.(?!well-known) { deny all; }`; Apache `RedirectMatch 404 /\\.git`.",
			"Treat every secret in the repository history as compromised and rotate it.",
		},
		Detective: []string{
			"Alert on requests for `/.git/` paths in web-server logs.",
			"Run a secret scanner (e.g. gitleaks) over the repository history to scope what was exposed.",
		},
		References: []string{
			"CWE-527: Exposure of Version-Control Repository to an Unauthorized Control Sphere: https://cwe.mitre.org/data/definitions/527.html",
			"OWASP WSTG v4.2 -- Review Old Backup and Unreferenced Files: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
			"gitleaks: https://github.com/gitleaks/gitleaks",
		},
	},
	"file:secret": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "A file containing credentials or secrets (e.g. `.env`, cloud credentials, an `.npmrc` auth token, Terraform state, `.htpasswd`, or a secret embedded in a reachable resource) is publicly downloadable. Anyone can use those secrets to access the systems they protect.",
		SummaryFallback: "A file containing credentials/secrets is publicly downloadable.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"The response contained credential material (see evidence; values are redacted in this report).",
		},
		Corrective: []string{
			"Remove the file from the web root immediately and block the path at the web server.",
			"Rotate/revoke every credential, key and token the file contained -- assume they have been harvested.",
			"Store secrets in a secrets manager or environment injected at runtime, never in files under the document root or in deployable artifacts.",
		},
		Detective: []string{
			"Review access logs for prior downloads of the path, and review the affected services' audit logs (cloud trail, DB logs, registry logs) for use of the exposed credentials.",
			"Alert on requests for well-known secret files (`.env`, `.aws/credentials`, `.npmrc`, `*.tfstate`).",
		},
		References: []string{
			"CWE-538: Insertion of Sensitive Information into Externally-Accessible File or Directory: https://cwe.mitre.org/data/definitions/538.html",
			"CWE-798: Use of Hard-coded Credentials: https://cwe.mitre.org/data/definitions/798.html",
			"OWASP Secrets Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
		},
	},
	"file:backup": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		SummaryIntro:    "A backup archive, database dump or configuration backup is publicly downloadable. Backups typically contain full source code, database contents (including user data and password hashes) and configuration secrets.",
		SummaryFallback: "A backup/database dump file is publicly downloadable.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"The response returned the backup/dump content (see evidence), confirming it is downloadable.",
		},
		Corrective: []string{
			"Delete backups from the web root and store them in a non-public location (separate storage with access control and encryption).",
			"Rotate any credentials and secrets the backup contained; assess whether personal data was exposed and follow breach-notification obligations if so.",
			"Configure the web server to deny backup extensions (`.bak`, `.old`, `.sql`, `.zip`, `.tar.gz`, `~`).",
		},
		Detective: []string{
			"Search access logs for prior downloads of the file.",
			"Run recurring content-discovery scans for backup file names/extensions.",
		},
		References: []string{
			"CWE-530: Exposure of Backup File to an Unauthorized Control Sphere: https://cwe.mitre.org/data/definitions/530.html",
			"OWASP WSTG v4.2 -- Review Old Backup and Unreferenced Files: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
		},
	},
	"file:log": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "A server/application log file is publicly readable. Logs commonly disclose internal paths, stack traces, client IPs, request URLs (sometimes including tokens) and other data useful to an attacker.",
		SummaryFallback: "A log file is publicly readable.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"The response returned log content (see evidence).",
		},
		Corrective: []string{
			"Write logs outside the document root and deny web access to `*.log`/`error_log` (e.g. nginx `location ~* \\.log$ { deny all; }`).",
			"For PHP, set `log_errors = On`, `display_errors = Off` and point `error_log` at a path outside the web root.",
			"Review the exposed log for tokens/credentials and rotate any found.",
		},
		Detective: []string{
			"Alert on external requests for log-file paths.",
		},
		References: []string{
			"CWE-532: Insertion of Sensitive Information into Log File: https://cwe.mitre.org/data/definitions/532.html",
			"OWASP Logging Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html",
		},
	},
	"file:debug": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "A diagnostic page (`phpinfo()` output or Apache `server-status`) is publicly reachable, disclosing exact software versions, configuration, environment variables, file paths and (for server-status) live client requests.",
		SummaryFallback: "A server diagnostic page is publicly reachable.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"The diagnostic page was returned (see evidence).",
		},
		Corrective: []string{
			"Delete `phpinfo()` scripts from production.",
			"Restrict Apache mod_status to localhost/admin networks: `<Location \"/server-status\"> SetHandler server-status\n Require ip 127.0.0.1 </Location>`, or disable the module.",
			"Rotate any secrets shown in exposed environment variables.",
		},
		Detective: []string{
			"Alert on external requests for `/phpinfo.php`, `/server-status` and similar diagnostic paths.",
		},
		References: []string{
			"CWE-497: Exposure of Sensitive System Information to an Unauthorized Control Sphere: https://cwe.mitre.org/data/definitions/497.html",
			"Apache mod_status: https://httpd.apache.org/docs/2.4/mod/mod_status.html",
		},
	},
	"file:manifest": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "A dependency manifest or lockfile (package.json, composer.lock, Gemfile.lock, requirements.txt, go.sum, ...) is publicly readable, disclosing the exact library versions in use -- which lets an attacker map the application directly to known CVEs, and may reveal private/internal package names usable for dependency-confusion attacks.",
		SummaryFallback: "A dependency manifest/lockfile is publicly readable.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"The manifest/lockfile content was returned (see evidence).",
		},
		Corrective: []string{
			"Exclude manifests and lockfiles from the deployed web root (they are build inputs, not runtime assets), or deny them at the web server.",
			"Audit every listed dependency against known vulnerabilities (`npm audit`, `composer audit`, `bundle audit`, `pip-audit`, `govulncheck`) and upgrade vulnerable ones.",
			"Claim or scope any private package names on the public registry to prevent dependency confusion.",
		},
		Detective: []string{
			"Run software-composition analysis in CI and alert on newly disclosed CVEs affecting the locked versions.",
		},
		References: []string{
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor: https://cwe.mitre.org/data/definitions/200.html",
			"CWE-1395: Dependency on Vulnerable Third-Party Component: https://cwe.mitre.org/data/definitions/1395.html",
			"OWASP Software Supply Chain Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html",
		},
	},
	"file:dsstore": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "A macOS `.DS_Store` file is publicly readable. It lists the names of files and folders in the directory, revealing unlinked files (backups, admin scripts) to an attacker.",
		SummaryFallback: "A .DS_Store directory-metadata file is publicly readable.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"A valid `.DS_Store` file (Bud1 header) was returned; parsing it lists directory entries.",
		},
		Corrective: []string{
			"Delete `.DS_Store` files from the web root and exclude them from deployments (`.gitignore`/build excludes).",
			"Deny dot-files at the web server (e.g. nginx `location ~ /\\.DS_Store { deny all; }`).",
			"Check the filenames it lists for sensitive files and remove those too.",
		},
		Detective: []string{
			"Add a CI/deploy check that fails when dot-files are present in the build output.",
		},
		References: []string{
			"CWE-538: Insertion of Sensitive Information into Externally-Accessible File or Directory: https://cwe.mitre.org/data/definitions/538.html",
		},
	},
	"file:ci": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "A CI/CD pipeline definition (.gitlab-ci.yml, .travis.yml, Jenkinsfile, CircleCI config) is publicly readable, disclosing build/deploy steps, internal hostnames, artifact locations and sometimes hard-coded credentials.",
		SummaryFallback: "A CI/CD pipeline configuration file is publicly readable.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"The pipeline configuration was returned (see evidence).",
		},
		Corrective: []string{
			"Remove CI configuration from the deployed web root (deploy build output only).",
			"Move any credentials in the pipeline file to the CI system's protected secret variables and rotate them.",
		},
		Detective: []string{
			"Add a deploy-time check that fails when repository metadata/CI files appear in the build output.",
		},
		References: []string{
			"CWE-538: Insertion of Sensitive Information into Externally-Accessible File or Directory: https://cwe.mitre.org/data/definitions/538.html",
			"OWASP Secrets Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
		},
	},
	"file:config": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		SummaryIntro:    "A server or application configuration file (.htaccess, web.config, docker-compose, wp-config or similar) is publicly readable, disclosing internal configuration, rewrite/access rules and frequently connection strings or keys.",
		SummaryFallback: "A configuration file is publicly readable.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"The configuration file content was returned (see evidence).",
		},
		Corrective: []string{
			"Block access to configuration files at the web server (Apache denies `.ht*` by default via `<Files \".ht*\"> Require all denied </Files>`; IIS request filtering denies `web.config` by default -- verify these defaults have not been overridden).",
			"Move configuration files outside the document root where the platform allows it.",
			"Rotate any credentials or keys present in the exposed file.",
		},
		Detective: []string{
			"Alert on external requests for configuration file names.",
		},
		References: []string{
			"CWE-538: Insertion of Sensitive Information into Externally-Accessible File or Directory: https://cwe.mitre.org/data/definitions/538.html",
			"OWASP WSTG v4.2 -- Test File Extensions Handling for Sensitive Information: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/03-Test_File_Extensions_Handling_for_Sensitive_Information",
			"IIS Request Filtering: https://learn.microsoft.com/en-us/iis/configuration/system.webserver/security/requestfiltering/",
		},
	},
	"file:dirlist": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "Directory listing (auto-index) is enabled, so the web server returns an index of every file in the directory -- exposing unlinked files such as backups, logs and uploads.",
		SummaryFallback: "Directory listing is enabled.",
		PoCSteps: []string{
			"An unauthenticated request was sent to the directory URL {{url}}.",
			"The server returned an auto-generated `Index of /...` listing.",
		},
		Corrective: []string{
			"Disable auto-indexing: Apache `Options -Indexes`; nginx `autoindex off;`; IIS `<directoryBrowse enabled=\"false\" />`.",
			"Review the files that were listed and remove anything sensitive.",
		},
		Detective: []string{
			"Run recurring scans for `Index of /` responses across all hosts.",
		},
		References: []string{
			"CWE-548: Exposure of Information Through Directory Listing: https://cwe.mitre.org/data/definitions/548.html",
			"Apache core Options directive: https://httpd.apache.org/docs/2.4/mod/core.html#options",
			"nginx autoindex module: https://nginx.org/en/docs/http/ngx_http_autoindex_module.html",
		},
	},
	"file:ignition": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		SummaryIntro:    "The Laravel Ignition `_ignition/execute-solution` route is reachable, meaning the application runs with debug mode enabled and an Ignition version that may be vulnerable to CVE-2021-3129 -- unauthenticated remote code execution via `file_put_contents` and PHAR deserialization.",
		SummaryFallback: "The Laravel Ignition execute-solution route is reachable (potential CVE-2021-3129).",
		PoCSteps: []string{
			"A request was sent to {{url}}.",
			"The route answered as Ignition's solution endpoint rather than a 404, confirming debug-mode Ignition is exposed.",
		},
		Corrective: []string{
			"Set `APP_DEBUG=false` (and `APP_ENV=production`) in production -- debug mode must never be enabled on an internet-facing host.",
			"Upgrade `facade/ignition` to 2.5.2 or later (or `spatie/laravel-ignition` on newer Laravel) and remove Ignition from production dependencies (`composer install --no-dev`).",
			"Assume compromise if the route was reachable for a long time: review the server for web shells and rotate `APP_KEY` and other secrets.",
		},
		Detective: []string{
			"Alert on any request to `/_ignition/` paths in production.",
		},
		References: []string{
			"Ambionics (Lexfo) -- Laravel <= v8.4.2 debug mode: Remote code execution (CVE-2021-3129): https://www.ambionics.io/blog/laravel-debug-rce",
			"Laravel Configuration -- Debug Mode: https://laravel.com/docs/11.x/configuration#debug-mode",
			"CWE-94: Improper Control of Generation of Code: https://cwe.mitre.org/data/definitions/94.html",
		},
	},

	// ======================= Spring Boot Actuator =======================
	"actuator:heapdump": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		SummaryIntro:    "The Spring Boot Actuator `/heapdump` endpoint is publicly downloadable. A JVM heap dump contains everything in memory -- database passwords, API keys, session tokens and user data -- which can be extracted offline.",
		SummaryFallback: "The Spring Boot Actuator /heapdump endpoint is publicly downloadable.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"A JVM heap dump (HPROF) was returned; strings extracted from it are summarised in the evidence.",
		},
		Corrective: []string{
			"Stop exposing the endpoint: `management.endpoints.web.exposure.include=health,info` (never `*`), or `management.endpoint.heapdump.access=none` (Spring Boot 3.4+; `management.endpoint.heapdump.enabled=false` on older versions).",
			"Serve Actuator on a separate internal port (`management.server.port`) and protect it with Spring Security.",
			"Rotate every credential/secret that was resident in the application's memory.",
		},
		Detective: []string{
			"Alert on any external request to `/actuator/*` (and the legacy unprefixed `/heapdump`).",
		},
		References: []string{
			"Spring Boot -- Actuator Endpoints: https://docs.spring.io/spring-boot/reference/actuator/endpoints.html",
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor: https://cwe.mitre.org/data/definitions/200.html",
		},
	},
	"actuator:env": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		SummaryIntro:    "The Spring Boot Actuator `/env` or `/configprops` endpoint is publicly reachable, exposing the application's configuration properties and environment -- frequently including datasource URLs, credentials and API keys (values are only masked if sanitisation is configured).",
		SummaryFallback: "The Spring Boot Actuator /env or /configprops endpoint is publicly reachable.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"The endpoint returned the application's property sources (see evidence).",
		},
		Corrective: []string{
			"Restrict exposure to `management.endpoints.web.exposure.include=health,info`.",
			"On Spring Boot 3.x keep `management.endpoint.env.show-values=NEVER` / `management.endpoint.configprops.show-values=NEVER` (or `WHEN_AUTHORIZED` with Spring Security).",
			"Move Actuator to an internal management port and rotate any secret that was shown.",
		},
		Detective: []string{
			"Alert on any external request to `/actuator/*`.",
		},
		References: []string{
			"Spring Boot -- Actuator Endpoints: https://docs.spring.io/spring-boot/reference/actuator/endpoints.html",
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor: https://cwe.mitre.org/data/definitions/200.html",
		},
	},
	"actuator:shutdown": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
		SummaryIntro:    "The Spring Boot Actuator `/shutdown` endpoint is exposed. A single unauthenticated POST to it gracefully stops the application (denial of service).",
		SummaryFallback: "The Spring Boot Actuator /shutdown endpoint is exposed.",
		PoCSteps: []string{
			"The endpoint at {{url}} was identified as exposed without sending the destructive POST (the scanner never shuts the application down).",
			"A `POST` to this URL would stop the application.",
		},
		Corrective: []string{
			"Disable it: `management.endpoint.shutdown.access=none` (Spring Boot 3.4+) or `management.endpoint.shutdown.enabled=false`, and remove it from `management.endpoints.web.exposure.include`.",
			"Serve Actuator on an internal port protected by Spring Security.",
		},
		Detective: []string{
			"Alert on any request to `/actuator/shutdown` and on unexpected application restarts.",
		},
		References: []string{
			"Spring Boot -- Actuator Endpoints: https://docs.spring.io/spring-boot/reference/actuator/endpoints.html",
			"CWE-306: Missing Authentication for Critical Function: https://cwe.mitre.org/data/definitions/306.html",
		},
	},
	"actuator:jolokia": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		SummaryIntro:    "The Jolokia JMX-over-HTTP agent is exposed through Actuator. Unauthenticated JMX access lets an attacker read and invoke MBean operations, which on common stacks (e.g. Logback `reloadByURL`, Tomcat/JNDI MBeans) leads to remote code execution.",
		SummaryFallback: "A Jolokia JMX agent is exposed without authentication.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"The Jolokia agent answered with its version/MBean listing, confirming unauthenticated JMX access.",
		},
		Corrective: []string{
			"Remove Jolokia from production, or remove `jolokia` from `management.endpoints.web.exposure.include`.",
			"If JMX-over-HTTP is required, bind it to an internal port, require authentication, and apply a Jolokia restrictor policy (`jolokia-access.xml`) allowing only read access to specific MBeans.",
		},
		Detective: []string{
			"Alert on any external request to `/jolokia` or `/actuator/jolokia`, especially `exec`/`write` operations.",
		},
		References: []string{
			"Jolokia -- Security: https://jolokia.org/reference/html/manual/security.html",
			"Spring Boot -- Actuator Endpoints: https://docs.spring.io/spring-boot/reference/actuator/endpoints.html",
			"CWE-749: Exposed Dangerous Method or Function: https://cwe.mitre.org/data/definitions/749.html",
		},
	},

	// ======================= Email authentication =======================
	"email:spf-missing": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
		SummaryIntro:    "The domain publishes no SPF record, so receiving mail servers cannot verify which hosts may send mail for it. Attackers can send email that appears to come from this domain (spoofing/phishing) with a better chance of reaching inboxes.",
		SummaryFallback: "The domain has no SPF record.",
		PoCSteps: []string{
			"A DNS TXT lookup was performed for the root domain of {{host}}.",
			"No TXT record beginning with `v=spf1` was returned.",
		},
		Corrective: []string{
			"Publish an SPF TXT record listing every legitimate sender and ending in a hard fail, e.g. `v=spf1 include:_spf.google.com include:<your-ESP> -all`.",
			"For domains/subdomains that never send mail, publish `v=spf1 -all`.",
			"Pair SPF with DKIM signing and a DMARC policy (`p=quarantine` or `p=reject`) -- SPF alone does not protect the visible From: address.",
		},
		Detective: []string{
			"Publish DMARC with an aggregate report address (`rua=mailto:...`) and review reports for unauthorised senders using the domain.",
			"Monitor DNS for changes to the SPF record.",
		},
		References: []string{
			"RFC 7208 -- Sender Policy Framework (SPF): https://www.rfc-editor.org/rfc/rfc7208",
			"CISA BOD 18-01 -- Enhance Email and Web Security: https://www.cisa.gov/news-events/directives/bod-18-01-enhance-email-and-web-security",
			"CWE-290: Authentication Bypass by Spoofing: https://cwe.mitre.org/data/definitions/290.html",
		},
	},
	"email:spf-multiple": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
		SummaryIntro:    "The domain publishes more than one SPF record. RFC 7208 requires exactly one; receivers return a `permerror` and SPF effectively fails for the domain, leaving it as spoofable as if no SPF existed (and legitimate mail may fail DMARC).",
		SummaryFallback: "The domain publishes multiple SPF records (SPF permerror).",
		PoCSteps: []string{
			"A DNS TXT lookup was performed for the root domain of {{host}}.",
			"More than one TXT record beginning with `v=spf1` was returned (see evidence).",
		},
		Corrective: []string{
			"Merge all authorised senders into a single record, e.g. `v=spf1 include:<provider-1> include:<provider-2> ip4:<ip> -all`, and delete the extra record(s).",
			"Keep the merged record within the 10-DNS-lookup limit (flatten includes if necessary).",
		},
		Detective: []string{
			"Monitor DMARC aggregate reports for SPF `permerror` results.",
		},
		References: []string{
			"RFC 7208 section 4.5 -- Selecting Records: https://www.rfc-editor.org/rfc/rfc7208",
		},
	},
	"email:spf-permissive": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:H/A:N",
		SummaryIntro:    "The SPF record ends in a permissive mechanism (`+all` or `?all`) that authorises -- or does not reject -- every host on the internet. With `+all`, spoofed mail from any server passes SPF and can then satisfy DMARC alignment, so it is delivered as authenticated mail from this domain.",
		SummaryFallback: "The SPF record authorises any sender (+all/?all).",
		PoCSteps: []string{
			"A DNS TXT lookup was performed for the root domain of {{host}}.",
			"The SPF record ends in `+all` or `?all` (see evidence).",
		},
		Corrective: []string{
			"Replace the terminal mechanism with `-all` (hard fail), e.g. `v=spf1 include:<your-providers> -all`; use `~all` only temporarily while validating.",
			"List every legitimate sender explicitly before switching to `-all`.",
		},
		Detective: []string{
			"Review DMARC aggregate reports for mail passing SPF from unexpected IPs.",
		},
		References: []string{
			"RFC 7208 -- Sender Policy Framework (SPF): https://www.rfc-editor.org/rfc/rfc7208",
			"CWE-290: Authentication Bypass by Spoofing: https://cwe.mitre.org/data/definitions/290.html",
		},
	},
	"email:spf-no-all": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
		SummaryIntro:    "The SPF record has no terminal `all` mechanism, so mail from unlisted hosts gets a `neutral` result rather than a fail -- receivers are not told to reject spoofed mail.",
		SummaryFallback: "The SPF record has no explicit 'all' mechanism.",
		PoCSteps: []string{
			"A DNS TXT lookup was performed for the root domain of {{host}}.",
			"The SPF record has no `all` mechanism (and no `redirect=` modifier).",
		},
		Corrective: []string{
			"Terminate the record with `-all` (or `~all` during rollout), e.g. `v=spf1 include:<your-providers> -all`.",
		},
		Detective: []string{
			"Review DMARC aggregate reports for SPF `neutral` results from unknown senders.",
		},
		References: []string{
			"RFC 7208 -- Sender Policy Framework (SPF): https://www.rfc-editor.org/rfc/rfc7208",
		},
	},
	"email:dmarc-missing": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
		SummaryIntro:    "The domain publishes no DMARC record (`_dmarc.<domain>`). Without DMARC, receivers have no instruction to reject mail whose visible From: address uses this domain but fails SPF/DKIM alignment, and the domain owner receives no reports of spoofing.",
		SummaryFallback: "The domain has no DMARC record.",
		PoCSteps: []string{
			"A DNS TXT lookup was performed for `_dmarc.` + the root domain of {{host}}.",
			"No record beginning with `v=DMARC1` was returned.",
		},
		Corrective: []string{
			"Publish a DMARC record, starting with monitoring: `_dmarc.<domain> TXT \"v=DMARC1; p=none; rua=mailto:dmarc-reports@<domain>\"`.",
			"Once all legitimate senders pass SPF/DKIM with alignment, move to `p=quarantine` and then `p=reject` (optionally with `pct=` staging); also set `sp=reject` for subdomains.",
			"Ensure SPF ends in `-all` and all outbound mail is DKIM-signed.",
		},
		Detective: []string{
			"Process DMARC aggregate (`rua`) reports to identify spoofing sources and misconfigured legitimate senders.",
		},
		References: []string{
			"RFC 7489 -- DMARC: https://www.rfc-editor.org/rfc/rfc7489",
			"Google Workspace -- Recommended DMARC rollout: https://support.google.com/a/answer/10032473",
			"CISA BOD 18-01 -- Enhance Email and Web Security: https://www.cisa.gov/news-events/directives/bod-18-01-enhance-email-and-web-security",
		},
	},
	"email:dmarc-none": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
		SummaryIntro:    "The DMARC policy is `p=none` (monitor only). Receivers report failures but still deliver mail that spoofs this domain, so DMARC provides visibility but no protection.",
		SummaryFallback: "The DMARC policy is monitor-only (p=none).",
		PoCSteps: []string{
			"A DNS TXT lookup was performed for `_dmarc.` + the root domain of {{host}}.",
			"The DMARC record specifies `p=none` (see evidence).",
		},
		Corrective: []string{
			"After confirming via aggregate reports that legitimate mail is aligned, change the policy to `p=quarantine` and then `p=reject`, e.g. `v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc-reports@<domain>`.",
			"Use `pct=` to stage enforcement gradually if needed.",
		},
		Detective: []string{
			"Keep processing aggregate reports after enforcement to catch newly added senders that fail alignment.",
		},
		References: []string{
			"RFC 7489 -- DMARC: https://www.rfc-editor.org/rfc/rfc7489",
			"Google Workspace -- Recommended DMARC rollout: https://support.google.com/a/answer/10032473",
			"dmarc.org -- Overview: https://dmarc.org/overview/",
		},
	},

	// ======================= TLS =======================
	"tls:expired": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:L",
		SummaryIntro:    "The TLS certificate presented by this host has expired. Browsers show a full-page security error and API clients refuse the connection; users who are trained to click through such warnings can no longer tell a man-in-the-middle certificate from the real one.",
		SummaryFallback: "The TLS certificate has expired.",
		PoCSteps: []string{
			"A TLS handshake was performed with {{host}}.",
			"The leaf certificate's `notAfter` date is in the past (see evidence).",
		},
		Corrective: []string{
			"Renew and deploy a new certificate immediately, including the full intermediate chain.",
			"Automate issuance and renewal (ACME, e.g. Let's Encrypt / certbot, or the cloud provider's managed certificates) so renewal happens well before expiry.",
		},
		Detective: []string{
			"Monitor certificate expiry for every public endpoint and alert at 30, 14 and 7 days before `notAfter`.",
		},
		References: []string{
			"CWE-298: Improper Validation of Certificate Expiration: https://cwe.mitre.org/data/definitions/298.html",
			"OWASP Transport Layer Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
			"Let's Encrypt documentation: https://letsencrypt.org/docs/",
		},
	},
	"tls:expiring": {
		CVSSVector:      "N/A (operational risk -- the certificate is currently valid; impact begins only if it is not renewed before expiry)",
		SummaryIntro:    "The TLS certificate expires within 14 days. If it is not renewed in time, browsers and API clients will reject connections to this host.",
		SummaryFallback: "The TLS certificate expires within 14 days.",
		PoCSteps: []string{
			"A TLS handshake was performed with {{host}}.",
			"The leaf certificate's `notAfter` date is less than 14 days away (see evidence).",
		},
		Corrective: []string{
			"Renew and deploy the certificate now, including the full intermediate chain.",
			"Automate renewal (ACME / managed certificates) to prevent recurrence.",
		},
		Detective: []string{
			"Monitor certificate expiry for every public endpoint and alert at 30, 14 and 7 days before `notAfter`.",
		},
		References: []string{
			"OWASP Transport Layer Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
			"Let's Encrypt documentation: https://letsencrypt.org/docs/",
		},
	},
	"tls:selfsigned": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
		SummaryIntro:    "The host presents a self-signed TLS certificate that no browser trusts. Users must click through a security warning to proceed, which makes an attacker's man-in-the-middle certificate indistinguishable from the legitimate one.",
		SummaryFallback: "The host presents a self-signed TLS certificate.",
		PoCSteps: []string{
			"A TLS handshake was performed with {{host}}.",
			"The leaf certificate's issuer equals its subject and it does not chain to a publicly trusted root (see evidence).",
		},
		Corrective: []string{
			"Replace it with a certificate from a publicly trusted CA (e.g. Let's Encrypt via ACME) covering every hostname served.",
			"For internal-only services, use an internal CA whose root is distributed to clients, and do not expose the service publicly.",
		},
		Detective: []string{
			"Scan all public endpoints for untrusted/self-signed certificates and alert on any.",
		},
		References: []string{
			"CWE-295: Improper Certificate Validation: https://cwe.mitre.org/data/definitions/295.html",
			"OWASP Transport Layer Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
		},
	},
	"tls:no-pfs": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "The server negotiates a TLS cipher suite without forward secrecy (static RSA key exchange). If the server's private key is ever compromised, previously recorded traffic can be decrypted.",
		SummaryFallback: "The negotiated TLS cipher suite lacks forward secrecy.",
		PoCSteps: []string{
			"A TLS handshake was performed with {{host}}.",
			"The negotiated cipher suite uses RSA key exchange rather than (EC)DHE (see evidence).",
		},
		Corrective: []string{
			"Allow only ECDHE/DHE key exchange for TLS 1.2 and enable TLS 1.3 (which is always forward-secret). Mozilla's \"Intermediate\" profile is a good baseline.",
			"nginx example: `ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;`.",
		},
		Detective: []string{
			"Run periodic TLS configuration scans (e.g. SSL Labs, testssl.sh) and alert on non-forward-secret suites.",
		},
		References: []string{
			"Mozilla SSL Configuration Generator: https://ssl-config.mozilla.org/",
			"RFC 9325 -- Recommendations for Secure Use of TLS and DTLS: https://www.rfc-editor.org/rfc/rfc9325",
			"CWE-327: Use of a Broken or Risky Cryptographic Algorithm: https://cwe.mitre.org/data/definitions/327.html",
		},
	},

	// ======================= Authentication / session =======================
	"auth:lockout": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
		SummaryIntro:    "The login endpoint accepted a series of failed login attempts without lockout, throttling or CAPTCHA, allowing unlimited password guessing and credential stuffing against user accounts.",
		SummaryFallback: "No account lockout or rate limiting was observed on the login endpoint.",
		PoCSteps: []string{
			"Repeated login requests with wrong passwords were sent to {{url}}.",
			"Every attempt was processed normally -- no lockout, delay, CAPTCHA or HTTP 429 was observed.",
		},
		Corrective: []string{
			"Throttle failed logins per account and per source IP (e.g. exponential back-off or temporary lockout after ~5-10 failures), returning HTTP 429 when throttled.",
			"Add MFA, and a CAPTCHA/bot challenge after repeated failures.",
			"Check new passwords against breached-password lists to blunt credential stuffing.",
		},
		Detective: []string{
			"Alert on high failed-login rates per account, per IP and globally (credential-stuffing patterns).",
		},
		References: []string{
			"OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
			"OWASP WSTG v4.2 -- Testing for Weak Lock Out Mechanism: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/04-Authentication_Testing/03-Testing_for_Weak_Lock_Out_Mechanism",
			"CWE-307: Improper Restriction of Excessive Authentication Attempts: https://cwe.mitre.org/data/definitions/307.html",
		},
	},
	"auth:fixation": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
		SummaryIntro:    "The session identifier is not regenerated at login: the cookie issued before authentication remains valid afterwards. An attacker who can plant a known session ID in a victim's browser can hijack the session once the victim logs in (session fixation).",
		SummaryFallback: "The session cookie is not regenerated after login (session fixation).",
		PoCSteps: []string{
			"A session cookie was obtained from {{url}} before logging in.",
			"After a successful login with that cookie, the same session identifier remained valid and authenticated.",
		},
		Corrective: []string{
			"Issue a brand-new session identifier on every privilege change, especially login (e.g. PHP `session_regenerate_id(true)`, Java Servlet `request.changeSessionId()`, Spring Security's default `sessionFixation().migrateSession()`, Express `req.session.regenerate()`).",
			"Invalidate the pre-login session server-side.",
		},
		Detective: []string{
			"Log session-ID changes at login; alert when a session ID is used both before and after authentication.",
		},
		References: []string{
			"OWASP Session Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
			"OWASP WSTG v4.2 -- Testing for Session Fixation: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/06-Session_Management_Testing/03-Testing_for_Session_Fixation",
			"CWE-384: Session Fixation: https://cwe.mitre.org/data/definitions/384.html",
		},
	},
	"auth:logout": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
		SummaryIntro:    "After logout the old session cookie is still accepted by the server. Anyone who captured the cookie (shared computer, XSS, logs, proxy) keeps access even though the user logged out.",
		SummaryFallback: "The session is not invalidated server-side after logout.",
		PoCSteps: []string{
			"A logged-in session cookie for {{url}} was recorded, then the logout action was performed.",
			"Replaying the recorded cookie still returned authenticated content.",
		},
		Corrective: []string{
			"Destroy the session server-side on logout (e.g. PHP `session_destroy()`, Java `session.invalidate()`, Express `req.session.destroy()`), not just clear the cookie client-side.",
			"For stateless tokens (JWT), keep access tokens short-lived and maintain a revocation/deny list or rotate refresh tokens on logout.",
			"Also enforce idle and absolute session timeouts.",
		},
		Detective: []string{
			"Log logout events and alert when a session ID is used after its logout event.",
		},
		References: []string{
			"OWASP Session Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
			"OWASP WSTG v4.2 -- Testing for Logout Functionality: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/06-Session_Management_Testing/06-Testing_for_Logout_Functionality",
		},
	},
	"auth:userenum": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "The application reveals whether a given username/account exists (different responses for valid and invalid accounts, or an API that lists usernames). Valid usernames make password guessing, credential stuffing and targeted phishing far more effective.",
		SummaryFallback: "Valid usernames/accounts can be enumerated.",
		PoCSteps: []string{
			"Requests for a known-valid and a known-invalid account were sent to {{url}}.",
			"The responses differed in a way that reveals account existence (or usernames were listed directly) -- see evidence.",
		},
		Corrective: []string{
			"Return identical responses (status, body and timing) for existing and non-existing accounts on login, registration and password-recovery flows, e.g. \"If an account exists, we've sent an email\".",
			"For WordPress: restrict `/wp-json/wp/v2/users` to authenticated users (a `rest_endpoints` filter or a security plugin) and block `?author=N` enumeration redirects.",
			"Apply rate limiting on these endpoints.",
		},
		Detective: []string{
			"Alert on many distinct usernames being tried from one source against login/recovery endpoints.",
		},
		References: []string{
			"OWASP WSTG v4.2 -- Testing for Account Enumeration and Guessable User Account: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/03-Identity_Management_Testing/04-Testing_for_Account_Enumeration_and_Guessable_User_Account",
			"OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
			"CWE-204: Observable Response Discrepancy: https://cwe.mitre.org/data/definitions/204.html",
		},
	},
	"otp:bypass": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "The second-factor (2FA/OTP) check accepted a common/predictable code, so an attacker who already has a user's password can pass MFA without access to the user's device.",
		SummaryFallback: "The second-factor code check was bypassed with a common/predictable value.",
		PoCSteps: []string{
			"After the first authentication factor, the OTP verification endpoint {{url}} was sent a common/predictable code.",
			"The code was accepted and the session was granted second-factor-authenticated access (see evidence).",
		},
		Corrective: []string{
			"Generate OTPs with a cryptographically secure RNG (or standard TOTP/HOTP per RFC 6238/4226), bind each code to the user and login attempt, and make it single-use and short-lived.",
			"Remove any test/default/master codes from production.",
			"Limit OTP attempts per login transaction (e.g. 5) and invalidate the transaction after that.",
		},
		Detective: []string{
			"Alert on OTP successes after many failures, and on identical OTP values accepted across accounts.",
		},
		References: []string{
			"OWASP Multifactor Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html",
			"PortSwigger -- Vulnerabilities in multi-factor authentication: https://portswigger.net/web-security/authentication/multi-factor",
			"CWE-1390: Weak Authentication: https://cwe.mitre.org/data/definitions/1390.html",
		},
	},
	"jwt:noexp": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
		SummaryIntro:    "The application issues JWTs without an `exp` (expiration) claim, so a token stays valid forever. Any leaked or stolen token grants permanent access until the signing key is rotated.",
		SummaryFallback: "Issued JWTs have no expiration claim.",
		PoCSteps: []string{
			"A JWT issued by {{url}} was decoded.",
			"Its payload contains no `exp` claim (see evidence).",
		},
		Corrective: []string{
			"Always set `exp` on access tokens with a short lifetime (minutes to an hour) and validate it server-side; use refresh tokens with rotation for longer sessions.",
			"Reject tokens without `exp` in the verification logic (most JWT libraries have an option to require it).",
			"Provide a revocation mechanism (deny-list by `jti`, or key rotation) for compromised tokens.",
		},
		Detective: []string{
			"Log token `iat`/`jti` on use and alert on tokens far older than the intended session lifetime.",
		},
		References: []string{
			"RFC 8725 -- JSON Web Token Best Current Practices: https://www.rfc-editor.org/rfc/rfc8725",
			"RFC 7519 section 4.1.4 -- \"exp\" (Expiration Time) Claim: https://www.rfc-editor.org/rfc/rfc7519",
			"PortSwigger -- JWT attacks: https://portswigger.net/web-security/jwt",
		},
	},
	"oauth:implicit": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
		SummaryIntro:    "The OAuth authorization request uses the implicit flow (`response_type=token`), which returns access tokens in the URL fragment where they can leak through browser history, Referer headers, open redirects and injected scripts. The OAuth 2.0 Security Best Current Practice (RFC 9700) says clients should not use it.",
		SummaryFallback: "The OAuth authorization request uses the deprecated implicit flow.",
		PoCSteps: []string{
			"The OAuth authorization request at {{url}} was inspected.",
			"It requests `response_type=token` (or `id_token token`), i.e. the implicit grant.",
		},
		Corrective: []string{
			"Migrate to the authorization code flow with PKCE (`response_type=code`, `code_challenge_method=S256`) for browser and mobile clients.",
			"Disable the implicit grant on the authorization server for this client.",
		},
		Detective: []string{
			"Monitor authorization-server logs for `response_type=token` requests after migration.",
		},
		References: []string{
			"RFC 9700 -- Best Current Practice for OAuth 2.0 Security: https://www.rfc-editor.org/rfc/rfc9700",
			"OWASP OAuth2 Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html",
			"PortSwigger -- OAuth 2.0 authentication vulnerabilities: https://portswigger.net/web-security/oauth",
		},
	},
	"oauth:pkce-plain": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
		SummaryIntro:    "The authorization server advertises the PKCE `plain` challenge method. With `plain`, the code_challenge equals the code_verifier, so an attacker who observes the authorization request learns the verifier and can redeem an intercepted authorization code -- defeating PKCE's purpose.",
		SummaryFallback: "The OAuth/OIDC server supports the insecure PKCE 'plain' method.",
		PoCSteps: []string{
			"The authorization server metadata at {{url}} was fetched.",
			"`code_challenge_methods_supported` includes `plain`.",
		},
		Corrective: []string{
			"Support only `S256` (`code_challenge_methods_supported: [\"S256\"]`) and reject authorization requests using `plain`.",
			"Ensure all clients send `code_challenge_method=S256`.",
		},
		Detective: []string{
			"Log the PKCE method on each authorization request and alert on any `plain` usage.",
		},
		References: []string{
			"RFC 7636 -- Proof Key for Code Exchange (PKCE): https://www.rfc-editor.org/rfc/rfc7636",
			"RFC 9700 -- Best Current Practice for OAuth 2.0 Security: https://www.rfc-editor.org/rfc/rfc9700",
		},
	},

	// ======================= Authorization =======================
	"authz:bfla": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "A lower-privileged role can call an administrative or higher-privileged function (endpoint, HTTP method or GraphQL mutation) -- Broken Function Level Authorization. The server checks that the caller is logged in but not that their role permits the action.",
		SummaryFallback: "A lower-privileged role can invoke a privileged function (broken function level authorization).",
		PoCSteps: []string{
			"The privileged operation at {{url}} was identified using a high-privileged session.",
			"The same request was replayed with a lower-privileged session and was accepted (see evidence).",
		},
		Corrective: []string{
			"Enforce role/permission checks server-side on every function, deny by default, and centralise them (middleware/policy layer) instead of per-handler ad-hoc checks.",
			"For GraphQL, enforce authorization in every mutation/field resolver, not only at the gateway.",
			"Do not rely on hiding admin endpoints or UI elements as access control.",
		},
		Detective: []string{
			"Log authorization decisions with the caller's role; alert on privileged operations performed by non-privileged roles.",
			"Add automated role-matrix tests (each role x each endpoint) to CI.",
		},
		References: []string{
			"OWASP API Security Top 10 2023 -- API5 Broken Function Level Authorization: https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/",
			"OWASP Authorization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
			"CWE-285: Improper Authorization: https://cwe.mitre.org/data/definitions/285.html",
		},
	},
	"authz:bola-write": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
		SummaryIntro:    "One account's session can create or modify data attributed to a different account by setting an owner/user identifier in the request body (Broken Object Level Authorization on write). The server trusts the client-supplied owner field instead of deriving it from the authenticated session.",
		SummaryFallback: "A session can write data attributed to another account via a body field (BOLA on write).",
		PoCSteps: []string{
			"A write request to {{url}} was sent with the owner/user field in the body set to a different account's identifier.",
			"The server accepted it and the record was attributed to the other account (see evidence).",
		},
		Corrective: []string{
			"Derive the owner/user of every created or modified object from the authenticated session server-side; ignore or reject client-supplied owner fields.",
			"Check object ownership on every write, and bind request bodies to explicit allowlisted DTOs (no mass binding of owner/role fields).",
		},
		Detective: []string{
			"Log writes where the body's owner field differs from the session user, and alert on them.",
		},
		References: []string{
			"OWASP API Security Top 10 2023 -- API1 Broken Object Level Authorization: https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
			"OWASP Mass Assignment Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html",
			"CWE-639: Authorization Bypass Through User-Controlled Key: https://cwe.mitre.org/data/definitions/639.html",
		},
	},

	// ======================= File upload =======================
	"upload:zipslip": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H",
		SummaryIntro:    "The server extracts uploaded ZIP archives without validating entry names, so an entry such as `../../webroot/shell.php` is written outside the extraction directory (Zip Slip). This allows overwriting arbitrary files and typically leads to code execution.",
		SummaryFallback: "Uploaded archives are extracted without path validation (Zip Slip).",
		PoCSteps: []string{
			"A ZIP archive containing an entry with a `../` path-traversal name was uploaded via {{url}}.",
			"The extracted file appeared outside the intended directory (or traversal processing was otherwise observed) -- see evidence.",
		},
		Corrective: []string{
			"For every archive entry, resolve the canonical destination path and reject the entry unless it stays inside the target directory (e.g. Java `destFile.getCanonicalPath().startsWith(destDir.getCanonicalPath() + File.separator)`; Python `os.path.commonpath([dest, target]) == dest`).",
			"Reject absolute paths, `..` segments and symlink entries; extract with a library that enforces this.",
			"Run extraction as a low-privileged user in a sandboxed directory that is not web-served.",
		},
		Detective: []string{
			"Log archive entry names during extraction and alert on any containing `..` or absolute paths.",
			"Use file-integrity monitoring on the web root.",
		},
		References: []string{
			"Snyk -- Zip Slip Vulnerability: https://security.snyk.io/research/zip-slip-vulnerability",
			"CWE-22: Improper Limitation of a Pathname to a Restricted Directory: https://cwe.mitre.org/data/definitions/22.html",
			"OWASP File Upload Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
		},
	},
	"upload:imagetragick": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		SummaryIntro:    "Uploaded images are processed by ImageMagick/Ghostscript without a restrictive policy, and a disguised PostScript payload executed on the server (ImageTragick-class remote code execution).",
		SummaryFallback: "Server-side image processing executed a disguised PostScript payload (ImageTragick).",
		PoCSteps: []string{
			"A file with an image extension but PostScript/EPS content was uploaded via {{url}}.",
			"The server-side conversion executed the embedded payload (confirmed by the timing/out-of-band signal in the evidence).",
		},
		Corrective: []string{
			"Upgrade ImageMagick and Ghostscript to current releases.",
			"Install a restrictive ImageMagick `policy.xml` that disables PS, EPS, PDF, XPS, MVG, MSL, URL and other non-required coders (e.g. `<policy domain=\"coder\" rights=\"none\" pattern=\"{PS,PS2,PS3,EPS,PDF,XPS,MVG,MSL,URL,HTTPS}\" />`).",
			"Verify image magic bytes before processing, pass only allowlisted formats to the converter, and run conversion in an isolated sandbox.",
		},
		Detective: []string{
			"Alert on unexpected child processes (e.g. `gs`, shells) spawned by the image-processing worker.",
		},
		References: []string{
			"ImageTragick (CVE-2016-3714 and related): https://imagetragick.com/",
			"CWE-94: Improper Control of Generation of Code: https://cwe.mitre.org/data/definitions/94.html",
			"OWASP File Upload Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
		},
	},
	"upload:filename": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
		SummaryIntro:    "The upload handler accepted a dangerous filename (path-traversal sequence, unusual characters, or a Unicode right-to-left override) without rejecting or normalising it. Depending on how the name is later used this enables file overwrite, extension spoofing or misrepresentation of the file type to users.",
		SummaryFallback: "The upload handler accepts dangerous filenames without sanitisation.",
		PoCSteps: []string{
			"A file was uploaded via {{url}} with the crafted filename named in the title.",
			"The upload was accepted without the name being rejected or sanitised (see evidence).",
		},
		Corrective: []string{
			"Never use the client-supplied filename for storage: generate a random server-side name (e.g. a UUID) and keep the original only as escaped metadata.",
			"If the original name must be kept, allowlist characters (e.g. `[A-Za-z0-9._-]`), strip path components, and reject control/bidirectional characters such as U+202E.",
		},
		Detective: []string{
			"Log uploaded filenames and alert on `../`, absolute paths or bidirectional-control characters.",
		},
		References: []string{
			"OWASP File Upload Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
			"CWE-22: Improper Limitation of a Pathname to a Restricted Directory: https://cwe.mitre.org/data/definitions/22.html",
			"CWE-451: User Interface (UI) Misrepresentation of Critical Information: https://cwe.mitre.org/data/definitions/451.html",
		},
	},
	"upload:nosniff": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
		SummaryIntro:    "An uploaded file containing HTML is served back from the application's origin without `X-Content-Type-Options: nosniff` (and/or with a sniffable Content-Type), so a browser can render it as HTML -- stored XSS via file upload.",
		SummaryFallback: "Uploaded HTML content is served from the application origin without nosniff.",
		PoCSteps: []string{
			"A file containing HTML/script content was uploaded and located at {{url}}.",
			"Fetching it returned the content without `X-Content-Type-Options: nosniff`, allowing the browser to render it as HTML.",
		},
		Corrective: []string{
			"Serve user uploads from a separate, cookie-less domain (e.g. a dedicated user-content domain) rather than the application origin.",
			"Send `X-Content-Type-Options: nosniff` and an explicit safe `Content-Type` for uploads, plus `Content-Disposition: attachment` for non-image files.",
			"Validate file content against an allowlist of types on upload.",
		},
		Detective: []string{
			"Scan stored uploads for HTML/script content and alert on matches.",
		},
		References: []string{
			"OWASP File Upload Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
			"MDN -- X-Content-Type-Options: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
			"CWE-79: Improper Neutralization of Input During Web Page Generation: https://cwe.mitre.org/data/definitions/79.html",
		},
	},
	"upload:noav": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N",
		SummaryIntro:    "The upload feature accepted and stored the industry-standard EICAR anti-malware test file, indicating uploads are not scanned for malware. The application can be used to host and distribute malicious files to other users or staff.",
		SummaryFallback: "Uploaded files are not scanned for malware.",
		PoCSteps: []string{
			"The EICAR anti-malware test file was uploaded via {{url}}.",
			"It was accepted and remained retrievable, with no quarantine or rejection.",
		},
		Corrective: []string{
			"Scan every upload with an anti-malware engine (e.g. ClamAV or a cloud scanning service) before it is stored or made available, and quarantine detections.",
			"Combine with file-type allowlisting and content validation.",
		},
		Detective: []string{
			"Log scanning verdicts and alert on detections; periodically re-scan stored files with updated signatures.",
		},
		References: []string{
			"OWASP File Upload Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
			"EICAR anti-malware test file: https://www.eicar.org/download-anti-malware-testfile/",
			"CWE-434: Unrestricted Upload of File with Dangerous Type: https://cwe.mitre.org/data/definitions/434.html",
		},
	},
	"upload:dos": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L",
		SummaryIntro:    "The upload feature accepts large or decompression-amplifying files without adequate limits, so an attacker can exhaust disk, memory or CPU (resource-exhaustion denial of service).",
		SummaryFallback: "The upload feature lacks size/resource limits (resource-exhaustion DoS risk).",
		PoCSteps: []string{
			"An oversized or decompression-amplifying file was uploaded via {{url}}.",
			"The server accepted it and/or showed a measurable processing delay (see evidence).",
		},
		Corrective: []string{
			"Enforce a maximum request/file size at the web server and application (e.g. nginx `client_max_body_size`, framework upload limits).",
			"Bound decompression and image-processing work: limit decompressed size, pixel dimensions and processing time; reject nested archives.",
			"Rate-limit uploads per user.",
		},
		Detective: []string{
			"Monitor upload volume, disk usage and processing latency; alert on spikes.",
		},
		References: []string{
			"OWASP File Upload Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
			"CWE-400: Uncontrolled Resource Consumption: https://cwe.mitre.org/data/definitions/400.html",
		},
	},

	// ======================= Errors / secrets / cloud / protocol =======================
	"err:path": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "A response discloses an internal filesystem path (e.g. `/var/www/app/...` or `C:\\inetpub\\...`), revealing the server's directory layout, usernames or technology -- information that makes path-traversal, LFI and other attacks easier to aim.",
		SummaryFallback: "A response discloses an internal filesystem path.",
		PoCSteps: []string{
			"A request was sent to {{url}}.",
			"The response contained an absolute server-side filesystem path (see evidence).",
		},
		Corrective: []string{
			"Return generic error messages to clients and log details server-side only (e.g. PHP `display_errors=Off`, ASP.NET `<customErrors mode=\"On\">`, framework production mode).",
			"Avoid echoing internal file locations in API responses.",
		},
		Detective: []string{
			"Scan responses (in testing, or via a WAF response rule) for absolute path patterns and alert on matches.",
		},
		References: []string{
			"CWE-209: Generation of Error Message Containing Sensitive Information: https://cwe.mitre.org/data/definitions/209.html",
			"OWASP Error Handling Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
		},
	},
	"secret:live": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "A credential exposed by the application was validated against its own provider's API and confirmed LIVE. Anyone who obtains it can act with that credential's permissions on the external service.",
		SummaryFallback: "An exposed credential was confirmed live against its provider.",
		PoCSteps: []string{
			"The credential was extracted from the response at {{url}}.",
			"A read-only identity call to the credential's own provider succeeded, confirming it is valid (see evidence).",
		},
		Corrective: []string{
			"Revoke/rotate the credential immediately at the provider, then remove it from the response/source.",
			"Review the provider's audit logs (e.g. AWS CloudTrail) for use of the credential since it was exposed.",
			"Keep credentials server-side in a secrets manager; never return them to clients.",
		},
		Detective: []string{
			"Enable provider-side alerting for anomalous credential use, and secret scanning on repositories and build output.",
		},
		References: []string{
			"CWE-798: Use of Hard-coded Credentials: https://cwe.mitre.org/data/definitions/798.html",
			"OWASP Secrets Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
			"AWS -- Manage access keys for IAM users: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
		},
	},
	"cloud:https": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
		SummaryIntro:    "A cloud storage bucket referenced by the application accepts plain-HTTP requests, so objects can be read or tampered with in transit by a network attacker.",
		SummaryFallback: "A cloud storage bucket does not enforce HTTPS.",
		PoCSteps: []string{
			"A plain-HTTP request was sent to the bucket endpoint {{url}}.",
			"The request was served instead of being refused/redirected.",
		},
		Corrective: []string{
			"AWS S3: add a bucket policy that denies requests where `aws:SecureTransport` is `false`.",
			"Azure: enable \"Secure transfer required\" on the storage account; GCS: reference objects only over HTTPS.",
			"Reference the bucket only via `https://` URLs in the application.",
		},
		Detective: []string{
			"Use cloud configuration monitoring (e.g. AWS Config rule `s3-bucket-ssl-requests-only`) to alert on buckets without TLS enforcement.",
		},
		References: []string{
			"Security best practices for Amazon S3: https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html",
			"CWE-319: Cleartext Transmission of Sensitive Information: https://cwe.mitre.org/data/definitions/319.html",
		},
	},
	"cloud:dangling": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:H/A:N",
		SummaryIntro:    "The application references a cloud storage bucket/container that does not exist. Bucket names are globally claimable, so an attacker can register it and serve their own content (scripts, files) to users wherever the application loads from it.",
		SummaryFallback: "The application references a non-existent (claimable) cloud storage bucket.",
		PoCSteps: []string{
			"The bucket/container name was extracted from content at {{url}}.",
			"The storage provider reported it does not exist (e.g. `NoSuchBucket`), meaning anyone could create it.",
		},
		Corrective: []string{
			"Remove the stale reference from the application, or re-create the bucket under the organisation's own cloud account immediately.",
			"Inventory all hard-coded bucket names and confirm each is owned by the organisation.",
		},
		Detective: []string{
			"Periodically resolve every bucket referenced by the application and alert on `NoSuchBucket`/not-found responses.",
		},
		References: []string{
			"OWASP WSTG v4.2 -- Test for Subdomain Takeover: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover",
			"can-i-take-over-xyz: https://github.com/EdOverflow/can-i-take-over-xyz",
			"CWE-668: Exposure of Resource to Wrong Sphere: https://cwe.mitre.org/data/definitions/668.html",
		},
	},
	"h2:crlf": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:H/A:N",
		SummaryIntro:    "The front end accepts CR/LF characters inside HTTP/2 header values and passes them through when downgrading to HTTP/1.1, letting an attacker inject headers or split requests on the back-end connection (HTTP/2 request splitting / smuggling).",
		SummaryFallback: "CRLF in HTTP/2 header values is passed to the back end (request splitting).",
		PoCSteps: []string{
			"An HTTP/2 request with `\\r\\n` embedded in a header value was sent to {{url}}.",
			"The back end processed the injected header/request, confirming the split (see evidence).",
		},
		Corrective: []string{
			"Upgrade the proxy/load balancer and configure it to reject HTTP/2 header values containing CR, LF or NUL (RFC 9113 section 8.2.1 requires these to be treated as malformed).",
			"Prefer HTTP/2 end-to-end instead of HTTP/2-to-HTTP/1.1 downgrading where possible.",
		},
		Detective: []string{
			"Alert on malformed-header rejections and on back-end requests carrying unexpected extra headers.",
		},
		References: []string{
			"PortSwigger -- Advanced request smuggling (HTTP/2 request splitting): https://portswigger.net/web-security/request-smuggling/advanced",
			"CWE-113: Improper Neutralization of CRLF Sequences in HTTP Headers: https://cwe.mitre.org/data/definitions/113.html",
			"CWE-444: Inconsistent Interpretation of HTTP Requests: https://cwe.mitre.org/data/definitions/444.html",
		},
	},
	"xss:csti": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		SummaryIntro:    "User input is rendered inside an AngularJS-compiled region of the page, so template expressions such as `{{7*7}}` are evaluated client-side. Using known AngularJS sandbox escapes this is equivalent to XSS (client-side template injection).",
		SummaryFallback: "User input is evaluated as an AngularJS template expression (CSTI).",
		PoCSteps: []string{
			"An AngularJS expression payload was injected via the input named in the title at {{url}}.",
			"The page evaluated the expression (and executed the confirmation payload) -- see evidence.",
		},
		Corrective: []string{
			"Never place user input inside AngularJS-compiled DOM: mark regions containing user data with `ng-non-bindable`, or bind user data via `ng-bind` instead of templating it server-side into the Angular template.",
			"Migrate off AngularJS (1.x), which is end-of-life.",
			"Deploy a strict CSP as defense in depth.",
		},
		Detective: []string{
			"Alert on request parameters containing `{{` / `}}` expression syntax.",
		},
		References: []string{
			"PortSwigger -- Client-side template injection: https://portswigger.net/web-security/cross-site-scripting/contexts/client-side-template-injection",
			"AngularJS Security Guide: https://docs.angularjs.org/guide/security",
			"CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine: https://cwe.mitre.org/data/definitions/1336.html",
		},
	},
	"xss:dangling": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
		SummaryIntro:    "User input is reflected into HTML without encoding; even where script execution is blocked, an unterminated attribute/tag (dangling markup) can exfiltrate the following page content -- such as CSRF tokens -- to an attacker-controlled server.",
		SummaryFallback: "Dangling markup injection allows page content to be exfiltrated.",
		PoCSteps: []string{
			"A payload opening an unterminated attribute pointing at an external host was injected into the parameter named in the title at {{url}}.",
			"The rendered page made an out-of-band request carrying subsequent page content (see evidence).",
		},
		Corrective: []string{
			"Context-encode all reflected input (HTML-encode `<`, `>`, `\"`, `'`) -- the same fix as reflected XSS.",
			"Add a CSP restricting `img-src`/`default-src` to trusted origins to limit exfiltration channels.",
		},
		Detective: []string{
			"Alert on parameters containing unbalanced quotes/tag openers combined with external URLs.",
		},
		References: []string{
			"PortSwigger -- Dangling markup injection: https://portswigger.net/web-security/cross-site-scripting/dangling-markup",
			"OWASP Cross Site Scripting Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
			"CWE-116: Improper Encoding or Escaping of Output: https://cwe.mitre.org/data/definitions/116.html",
		},
	},

	// ======================= Attack chains =======================
	"chain:critical": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
		SummaryIntro:    "Two or more independently confirmed findings on the same host combine into a path to server-side compromise (code execution, credential-backed takeover, or SSRF reaching cloud/internal services). The chain's impact exceeds that of any single link.",
		SummaryFallback: "Confirmed findings chain into a server-side compromise path.",
		PoCSteps: []string{
			"Each constituent finding listed in the evidence was independently confirmed on {{host}}.",
			"The chain's steps follow from those confirmations as described in the summary.",
		},
		Corrective: []string{
			"Fix every constituent finding referenced in the evidence; breaking any one link breaks the chain, so start with the cheapest/fastest link to remediate.",
			"Rotate any credentials that were part of the chain and review the host for signs of prior compromise.",
			"Apply defense in depth: least-privilege service accounts, egress filtering, and IMDSv2 / metadata-endpoint protection where cloud metadata is involved.",
		},
		Detective: []string{
			"Correlate alerts across the constituent finding classes for the same host (e.g. an SSRF hit followed by storage access) in the SIEM.",
		},
		References: []string{
			"OWASP Top 10: https://owasp.org/www-project-top-ten/",
			"CWE-657: Violation of Secure Design Principles: https://cwe.mitre.org/data/definitions/657.html",
		},
	},
	"chain:client": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
		SummaryIntro:    "Two or more confirmed client-side findings on the same host (XSS, missing CSRF protection, clickjacking, open redirect, session weaknesses, CORS) combine so that a victim who visits an attacker's page can have actions performed or data read under their account.",
		SummaryFallback: "Confirmed client-side findings chain into victim account compromise.",
		PoCSteps: []string{
			"Each constituent finding listed in the evidence was independently confirmed on {{host}}.",
			"The chain's steps follow from those confirmations as described in the summary.",
		},
		Corrective: []string{
			"Fix every constituent finding referenced in the evidence; XSS is usually the highest-leverage link because it defeats CSRF tokens and SameSite protections.",
			"Add defense in depth: strict CSP, `frame-ancestors 'none'`, SameSite cookies, and re-authentication for sensitive actions.",
		},
		Detective: []string{
			"Correlate CSP violation reports, CSRF-token failures and unusual cross-origin requests for the same user sessions.",
		},
		References: []string{
			"OWASP Cross Site Scripting Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
			"OWASP CSRF Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
		},
	},
	"chain:authz": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "Two or more confirmed findings on the same host combine into broader access to other users' objects -- for example an authentication/access-control bypass or token forgery feeding a broken object-level authorization flaw.",
		SummaryFallback: "Confirmed findings chain into cross-account data access/modification.",
		PoCSteps: []string{
			"Each constituent finding listed in the evidence was independently confirmed on {{host}}.",
			"The chain's steps follow from those confirmations as described in the summary.",
		},
		Corrective: []string{
			"Fix every constituent finding referenced in the evidence, prioritising the object-level authorization check (verify the caller owns/may access each object on every request).",
			"Centralise authorization in a policy layer and add per-role/per-object automated tests.",
		},
		Detective: []string{
			"Alert on a single session accessing many distinct object IDs or objects owned by other accounts.",
		},
		References: []string{
			"OWASP API Security Top 10 2023 -- API1 Broken Object Level Authorization: https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
			"OWASP Authorization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
		},
	},
	"chain:cache": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:H/A:L",
		SummaryIntro:    "Confirmed request-smuggling and/or cache-poisoning findings on the same host combine so that attacker-controlled content can be served to every user of a cached resource, or front-end access controls can be bypassed.",
		SummaryFallback: "Confirmed smuggling/cache-poisoning findings chain into site-wide impact.",
		PoCSteps: []string{
			"Each constituent finding listed in the evidence was independently confirmed on {{host}}.",
			"The chain's steps follow from those confirmations as described in the summary.",
		},
		Corrective: []string{
			"Fix every constituent finding: make front end and back end agree on request boundaries (reject ambiguous Content-Length/Transfer-Encoding, prefer HTTP/2 end-to-end) and include every response-affecting input in the cache key (or stop reflecting unkeyed headers).",
			"Purge the affected caches after the fix.",
		},
		Detective: []string{
			"Monitor for cached responses whose content differs from origin responses, and for back-end parse errors/desync indicators.",
		},
		References: []string{
			"PortSwigger -- Web cache poisoning: https://portswigger.net/web-security/web-cache-poisoning",
			"CWE-444: Inconsistent Interpretation of HTTP Requests: https://cwe.mitre.org/data/definitions/444.html",
		},
	},
	"chain:credential": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "Confirmed findings on the same host combine into a practical credential attack -- e.g. enumerable usernames plus no login throttling, or XML-RPC brute-force amplification -- making account takeover by password guessing realistic.",
		SummaryFallback: "Confirmed findings chain into a practical credential-guessing attack.",
		PoCSteps: []string{
			"Each constituent finding listed in the evidence was independently confirmed on {{host}}.",
			"The chain's steps follow from those confirmations as described in the summary.",
		},
		Corrective: []string{
			"Fix every constituent finding: make login/recovery responses uniform, throttle failed logins per account and IP, and disable unused amplifying interfaces (e.g. WordPress XML-RPC).",
			"Enforce MFA for all privileged accounts.",
		},
		Detective: []string{
			"Alert on credential-stuffing patterns: many usernames per IP, many IPs per username, high global failure rates.",
		},
		References: []string{
			"OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
			"CWE-307: Improper Restriction of Excessive Authentication Attempts: https://cwe.mitre.org/data/definitions/307.html",
		},
	},

	// ======================= nuclei overlays =======================
	"nuclei:cve": {
		CVSSVector:      "N/A (CVE-specific -- use the CVSS score published for the CVE ID named in this finding's template/source in the vendor advisory or NVD)",
		SummaryIntro:    "A nuclei template for a specific, publicly disclosed CVE matched this asset.",
		SummaryFallback: "A CVE-specific nuclei template matched this asset.",
		Corrective: []string{
			"Apply the vendor patch or upgrade to the fixed version listed in the advisory for the CVE named in this finding's source/template ID.",
			"If patching must wait, apply the vendor's documented mitigation (configuration change, feature disable) or a WAF virtual patch, and restrict network access to the affected component.",
			"If the CVE is in the CISA Known Exploited Vulnerabilities catalog, treat it as an emergency change and check the host for indicators of compromise.",
		},
		Detective: []string{
			"Add the CVE's published indicators/signatures to IDS/WAF and review logs for prior exploitation attempts.",
			"Re-run the same template after patching to confirm the fix.",
		},
		References: []string{
			"CISA Known Exploited Vulnerabilities Catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
			"nuclei-templates (template source): https://github.com/projectdiscovery/nuclei-templates",
			"CWE-1395: Dependency on Vulnerable Third-Party Component: https://cwe.mitre.org/data/definitions/1395.html",
		},
	},
	"nuclei:default-login": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		SummaryIntro:    "The application accepted a vendor-default or well-known weak username/password pair.",
		SummaryFallback: "Default/weak credentials were accepted.",
		Corrective: []string{
			"Change the default credentials immediately to a unique, strong password (and username where possible); disable or remove unused default accounts.",
			"Restrict the administrative interface to trusted networks and enforce MFA.",
			"Make credential change mandatory on first login for every deployment of this product.",
		},
		Detective: []string{
			"Alert on logins with default account names and on successful logins from unexpected networks.",
		},
		References: []string{
			"CWE-1392: Use of Default Credentials: https://cwe.mitre.org/data/definitions/1392.html",
			"OWASP WSTG v4.2 -- Testing for Default Credentials: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/04-Authentication_Testing/02-Testing_for_Default_Credentials",
		},
	},
}

// sourceKB adds Source-level entries for scanner Sources that had none
// (they previously fell through to genericKB, or to a parent-prefix
// entry describing a different class -- e.g. every "webenum:<x>"
// sub-source inherited the exposed-files "webenum" text). init() merges
// it into vulnKB so lookupKB resolves them too.
var sourceKB = map[string]kbEntry{
	// ---------------- Informational ----------------
	"system": {
		CVSSVector:      naInformational,
		SummaryIntro:    "Scanner status message recorded for transparency about how this assessment ran (e.g. a stage that was skipped, limited or failed). It is not a vulnerability in the target.",
		SummaryFallback: "Scanner status message.",
		PoCSteps:        []string{"Recorded by the scanner during the assessment; see the summary for details."},
		Corrective:      []string{"No remediation is required in the target. If the message reports a skipped or failed stage, re-run that stage to close the coverage gap."},
		Detective:       []string{"Review scanner status entries when judging how complete the assessment's coverage was."},
		References:      []string{"OWASP Web Security Testing Guide v4.2: https://owasp.org/www-project-web-security-testing-guide/v42/"},
	},
	"scope": {
		CVSSVector:      naInformational,
		SummaryIntro:    "This host was identified as third-party or provider-owned infrastructure and was deliberately excluded from active testing. It is listed so the scope decision is visible; it is not a vulnerability.",
		SummaryFallback: "Host excluded from active testing as out of scope.",
		PoCSteps:        []string{"The host {{host}} was probed and classified as out of scope for active testing; see the summary for the reason."},
		Corrective:      []string{"No remediation is required. If the host is in fact owned and in scope, add it to the authorised scope and re-run the assessment."},
		Detective:       []string{"Keep the asset inventory's ownership data current so scope decisions stay accurate."},
		References:      []string{"OWASP WSTG v4.2 -- Map Application Architecture: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/10-Map_Application_Architecture"},
	},
	"jsendpoints": {
		CVSSVector:      naInformational,
		SummaryIntro:    "API endpoints were extracted from the application's JavaScript bundles. The list is attack-surface inventory for manual review (undocumented routes, missing authorization checks); it is not a vulnerability on its own.",
		SummaryFallback: "API endpoints discovered via JavaScript bundle analysis.",
		PoCSteps:        []string{"The JavaScript bundles served by {{host}} were downloaded and parsed for fetch/XHR/axios calls and endpoint constants."},
		Corrective: []string{
			"Confirm every listed endpoint is intended to be reachable and enforces authentication/authorization server-side.",
			"Remove dead or internal-only endpoints from production builds, and avoid shipping source maps publicly.",
		},
		Detective: []string{"Keep an API inventory and alert on traffic to endpoints not in it."},
		References: []string{
			"OWASP API Security Top 10 2023 -- API9 Improper Inventory Management: https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/",
		},
	},
	"autoregister": {
		CVSSVector:      naInformational,
		SummaryIntro:    "The scanner registered (or attempted to register) a test account through a self-registration form so authenticated functionality could be tested. This records the action taken; it is not a vulnerability by itself.",
		SummaryFallback: "The scanner registered or attempted to register a test account.",
		PoCSteps:        []string{"The registration form at {{url}} was submitted with scanner-generated test details; see the summary for the outcome."},
		Corrective: []string{
			"Delete the scanner-created test account after the assessment.",
			"If self-registration is not intended to be open to the public, restrict it (invitation, domain allowlist, admin approval) and require email verification and bot protection.",
		},
		Detective:  []string{"Monitor sign-up volume and alert on bursts of registrations from one source."},
		References: []string{"OWASP WSTG v4.2 -- Test User Registration Process: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/03-Identity_Management_Testing/02-Test_User_Registration_Process"},
	},

	// ---------------- Configuration / exposure ----------------
	"actuator": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "Spring Boot Actuator management endpoints are reachable without authentication, disclosing internal application details (beans, mappings, metrics, loggers, sessions, SBOM, traces) and in some cases allowing runtime changes.",
		SummaryFallback: "Spring Boot Actuator endpoints are exposed without authentication.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"The Actuator endpoint returned management data (see evidence).",
		},
		Corrective: []string{
			"Expose only what is needed: `management.endpoints.web.exposure.include=health,info` (never `*`).",
			"Serve Actuator on a separate internal port (`management.server.port`) and require authentication via Spring Security for every management endpoint.",
			"On Spring Boot 3.x keep `show-values` for `env`/`configprops` at `NEVER` (or `WHEN_AUTHORIZED`).",
		},
		Detective: []string{"Alert on any external request to `/actuator/*` paths."},
		References: []string{
			"Spring Boot -- Actuator Endpoints: https://docs.spring.io/spring-boot/reference/actuator/endpoints.html",
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor: https://cwe.mitre.org/data/definitions/200.html",
		},
	},
	"errordisclosure": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "The application returns verbose error output (stack traces, framework debug pages, SQL/driver errors) to clients, disclosing internal code paths, library versions, queries and configuration that help an attacker craft further attacks.",
		SummaryFallback: "The application returns verbose errors/stack traces to clients.",
		PoCSteps: []string{
			"A malformed or unexpected request was sent to {{url}}.",
			"The response contained a stack trace or detailed error message (see evidence).",
		},
		Corrective: []string{
			"Run the framework in production mode and return a generic error page/JSON with a correlation ID (e.g. `APP_DEBUG=false`, `DEBUG = False`, ASP.NET `<customErrors mode=\"On\">`, Express `NODE_ENV=production`, Spring `server.error.include-stacktrace=never`).",
			"Log full error details server-side only.",
		},
		Detective: []string{"Alert on HTTP 500 spikes and on responses containing stack-trace signatures."},
		References: []string{
			"OWASP Error Handling Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
			"OWASP WSTG v4.2 -- Testing for Improper Error Handling: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling",
			"CWE-209: Generation of Error Message Containing Sensitive Information: https://cwe.mitre.org/data/definitions/209.html",
		},
	},
	"tildeenum": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "The IIS server reveals the existence of files and folders through Windows 8.3 short filenames (the \"tilde\" `~1` enumeration technique), letting an attacker discover the first characters of hidden files such as backups, configuration and admin pages.",
		SummaryFallback: "IIS 8.3 short-filename (tilde) disclosure.",
		PoCSteps: []string{
			"Requests containing `~1` wildcard short-name patterns were sent to {{url}}.",
			"The server responded differently for existing vs non-existing short-name prefixes, confirming enumeration (see evidence).",
		},
		Corrective: []string{
			"Disable 8.3 name creation on the web volume (`fsutil 8dot3name set <volume> 1`) and strip existing short names (`fsutil 8dot3name strip /s /v <web-root>`), then restart IIS.",
			"In IIS request filtering, deny URLs containing `~` (`<denyUrlSequences><add sequence=\"~\" /></denyUrlSequences>`) as an additional layer.",
			"Remove the sensitive files the enumeration revealed.",
		},
		Detective: []string{"Alert on bursts of requests containing `~1` patterns."},
		References: []string{
			"Microsoft -- fsutil 8dot3name: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-8dot3name",
			"IIS Request Filtering: https://learn.microsoft.com/en-us/iis/configuration/system.webserver/security/requestfiltering/",
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor: https://cwe.mitre.org/data/definitions/200.html",
		},
	},
	"zonetransfer": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "A nameserver for this domain allows DNS zone transfers (AXFR) to arbitrary clients, handing out the complete zone -- every hostname, internal-looking record and mail/service entry -- in one request.",
		SummaryFallback: "A nameserver permits DNS zone transfers (AXFR) to arbitrary clients.",
		PoCSteps: []string{
			"An AXFR query for the zone was sent to the authoritative nameserver for {{host}}.",
			"The server returned the full zone contents (see evidence).",
		},
		Corrective: []string{
			"Restrict zone transfers to your secondary nameservers only -- BIND: `allow-transfer { <secondary-IP>; };` (or `allow-transfer { none; };`); Windows DNS: Zone Transfers > \"Only to servers listed on the Name Servers tab\"/\"Only to the following servers\".",
			"Authenticate transfers between primaries and secondaries with TSIG keys.",
			"Review the exposed zone for internal hosts that should not be in public DNS.",
		},
		Detective: []string{"Log and alert on AXFR/IXFR requests from non-secondary addresses."},
		References: []string{
			"RFC 5936 -- DNS Zone Transfer Protocol (AXFR): https://www.rfc-editor.org/rfc/rfc5936",
			"CISA -- DNS Zone Transfer AXFR Requests May Leak Domain Information: https://www.cisa.gov/news-events/alerts/2015/04/13/dns-zone-transfer-axfr-requests-may-leak-domain-information",
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor: https://cwe.mitre.org/data/definitions/200.html",
		},
	},
	"grpcscan": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "The gRPC Server Reflection service is enabled, so any client can list every service, method and message type the server exposes -- the gRPC equivalent of publishing the full API schema.",
		SummaryFallback: "gRPC Server Reflection is enabled.",
		PoCSteps: []string{
			"A `ServerReflectionInfo` list-services request was sent to {{url}}.",
			"The server returned its full service list (see evidence).",
		},
		Corrective: []string{
			"Do not register the reflection service in production builds (e.g. remove `reflection.Register(s)` in Go / `ProtoReflectionService` in Java), or expose it only on an internal listener.",
			"Require authentication on every RPC regardless of reflection.",
		},
		Detective: []string{"Log and alert on calls to `grpc.reflection.v1(alpha).ServerReflection` from external clients."},
		References: []string{
			"gRPC -- Reflection: https://grpc.io/docs/guides/reflection/",
			"OWASP API Security Top 10 2023 -- API9 Improper Inventory Management: https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/",
		},
	},
	"webenum:apifuzz": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "API-path fuzzing found an undocumented API endpoint that answers unauthenticated requests with real content. Undocumented/forgotten endpoints often lack the authorization checks and monitoring applied to the documented API.",
		SummaryFallback: "An undocumented API endpoint answers unauthenticated requests.",
		PoCSteps: []string{
			"An unauthenticated request was sent to the fuzzed path {{url}}.",
			"The endpoint returned a genuine (non-soft-404) response (see evidence).",
		},
		Corrective: []string{
			"Inventory every API route; remove deprecated/debug endpoints and require authentication and authorization on the rest.",
			"Route all APIs through a gateway that denies anything not in the published inventory.",
		},
		Detective: []string{"Alert on traffic to API paths that are not in the API inventory/OpenAPI spec."},
		References: []string{
			"OWASP API Security Top 10 2023 -- API9 Improper Inventory Management: https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/",
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor: https://cwe.mitre.org/data/definitions/200.html",
		},
	},
	"webenum:logs": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		SummaryIntro:    "A directory containing server log/support files has auto-indexing enabled, so anyone can browse and download the logs -- which commonly contain IP addresses, request URLs with tokens, error traces and sometimes credentials or personal data.",
		SummaryFallback: "A directory listing exposes server log/support files.",
		PoCSteps: []string{
			"An unauthenticated request was sent to the directory {{url}}.",
			"The server returned an index listing log/support files, which were downloadable (see evidence).",
		},
		Corrective: []string{
			"Disable directory listing (Apache `Options -Indexes`; nginx `autoindex off;`; IIS `<directoryBrowse enabled=\"false\" />`).",
			"Move logs outside the document root and deny web access to them.",
			"Review the exposed logs for tokens, credentials and personal data; rotate secrets and assess notification obligations.",
		},
		Detective: []string{"Alert on external requests to log directories and on `Index of /` responses."},
		References: []string{
			"CWE-548: Exposure of Information Through Directory Listing: https://cwe.mitre.org/data/definitions/548.html",
			"CWE-532: Insertion of Sensitive Information into Log File: https://cwe.mitre.org/data/definitions/532.html",
			"nginx autoindex module: https://nginx.org/en/docs/http/ngx_http_autoindex_module.html",
		},
	},
	"webenum:saml": {
		CVSSVector:      naInformational,
		SummaryIntro:    "SAML / WS-Federation single sign-on is in use on this host (or its metadata document is published). SAML metadata is normally public by design; this is recorded because SAML service providers are a high-value target for signature-wrapping and assertion-validation flaws that need dedicated manual testing.",
		SummaryFallback: "SAML single sign-on surface identified.",
		PoCSteps: []string{
			"The SAML endpoint/metadata at {{url}} was identified.",
			"Its contents (entity IDs, endpoints, certificates) are summarised in the evidence.",
		},
		Corrective: []string{
			"Use a maintained SAML library and ensure it validates the signature over the exact assertion that is consumed (protects against XML Signature Wrapping), checks `Audience`, `Recipient`, `NotOnOrAfter` and `InResponseTo`, and rejects unsigned assertions.",
			"Disable XML external entity/DTD processing in the SAML parser.",
		},
		Detective: []string{"Log SAML assertion validation failures and alert on spikes or on assertions with unexpected issuers."},
		References: []string{
			"OWASP SAML Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html",
			"CWE-347: Improper Verification of Cryptographic Signature: https://cwe.mitre.org/data/definitions/347.html",
		},
	},
	"webenum:socketio": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "A Socket.IO endpoint completes its handshake for an unauthenticated client (and/or any Origin), so anyone can connect and listen to or emit events unless every event handler performs its own authorization.",
		SummaryFallback: "A Socket.IO endpoint accepts unauthenticated connections.",
		PoCSteps: []string{
			"An unauthenticated Engine.IO handshake (`/socket.io/?EIO=4&transport=polling`) was sent to {{url}}.",
			"The server returned a session ID and accepted the connection (see evidence).",
		},
		Corrective: []string{
			"Authenticate connections in a Socket.IO middleware (`io.use((socket, next) => { /* verify socket.handshake.auth token */ })`) and reject unauthenticated sockets.",
			"Restrict cross-origin connections with the server `cors: { origin: [\"https://app.example\"] }` option (or `allowRequest`) -- WebSocket handshakes are not protected by browser CORS.",
			"Authorize each event/room join server-side.",
		},
		Detective: []string{"Log Socket.IO connections with the authenticated identity and Origin; alert on unauthenticated or foreign-Origin connections."},
		References: []string{
			"Socket.IO -- Middlewares: https://socket.io/docs/v4/middlewares/",
			"Socket.IO -- Handling CORS: https://socket.io/docs/v4/handling-cors/",
			"CWE-1385: Missing Origin Validation in WebSockets: https://cwe.mitre.org/data/definitions/1385.html",
		},
	},
	"webenum:webdav": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
		SummaryIntro:    "WebDAV is enabled, exposing methods such as PROPFIND (directory enumeration) and, where allowed, PUT/DELETE/MOVE that can be used to upload, overwrite or remove files on the server.",
		SummaryFallback: "WebDAV is enabled on this host.",
		PoCSteps: []string{
			"An `OPTIONS`/`PROPFIND` request was sent to {{url}}.",
			"The response advertised DAV support and the methods listed in the evidence.",
		},
		Corrective: []string{
			"Disable WebDAV if not required -- Apache: remove `Dav On` and unload `mod_dav`/`mod_dav_fs`; IIS: remove the \"WebDAV Publishing\" role service.",
			"If WebDAV is required, require authentication for all DAV methods and deny PUT/DELETE/MOVE/COPY outside the intended share.",
		},
		Detective: []string{"Alert on PROPFIND/PUT/DELETE/MOVE requests in web-server logs."},
		References: []string{
			"Apache mod_dav: https://httpd.apache.org/docs/2.4/mod/mod_dav.html",
			"OWASP WSTG v4.2 -- Test HTTP Methods: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods",
			"CWE-650: Trusting HTTP Permission Methods on the Server Side: https://cwe.mitre.org/data/definitions/650.html",
		},
	},
	"webenum:xfftrust": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
		SummaryIntro:    "The application trusts a client-supplied `X-Forwarded-For`-style header as the client IP. An attacker can spoof their IP address to bypass IP-based rate limiting, lockout, allowlists or geo-restrictions, and to poison audit logs.",
		SummaryFallback: "The server trusts a client-supplied X-Forwarded-For-style header (IP spoofing).",
		PoCSteps: []string{
			"Requests to {{url}} were sent with different spoofed values in the header named in the title.",
			"The application's behaviour (e.g. a rate-limit counter or reflected client IP) followed the spoofed value (see evidence).",
		},
		Corrective: []string{
			"Only honour forwarding headers set by your own proxies: nginx `set_real_ip_from <proxy-CIDR>; real_ip_header X-Forwarded-For; real_ip_recursive on;`; Express `app.set('trust proxy', '<proxy-CIDR or hop count>')` (never `true` when directly exposed).",
			"Have the edge proxy overwrite (not append to) the header on incoming requests.",
			"Never base authorization decisions solely on client IP.",
		},
		Detective: []string{"Log both the socket peer address and the forwarded header; alert when they disagree for direct (non-proxy) connections."},
		References: []string{
			"MDN -- X-Forwarded-For: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Forwarded-For",
			"nginx realip module: https://nginx.org/en/docs/http/ngx_http_realip_module.html",
			"Express behind proxies: https://expressjs.com/en/guide/behind-proxies.html",
			"CWE-348: Use of Less Trusted Source: https://cwe.mitre.org/data/definitions/348.html",
		},
	},
	"emailsec": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
		SummaryIntro:    "The domain's email-authentication DNS records (SPF/DMARC) are missing or too permissive to stop others from sending mail that appears to come from it.",
		SummaryFallback: "Email authentication (SPF/DMARC) for the domain is missing or weak.",
		PoCSteps: []string{
			"DNS TXT lookups for the SPF and `_dmarc` records of the root domain of {{host}} were performed.",
			"The records were missing or weak as described in the summary.",
		},
		Corrective: []string{
			"Publish exactly one SPF record ending in `-all`, e.g. `v=spf1 include:<your-providers> -all`.",
			"DKIM-sign all outbound mail and publish a DMARC record moving to enforcement: `v=DMARC1; p=reject; rua=mailto:dmarc-reports@<domain>`.",
		},
		Detective: []string{"Process DMARC aggregate reports to spot spoofing and misconfigured senders."},
		References: []string{
			"RFC 7208 -- SPF: https://www.rfc-editor.org/rfc/rfc7208",
			"RFC 7489 -- DMARC: https://www.rfc-editor.org/rfc/rfc7489",
		},
	},
	"tlscheck": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
		SummaryIntro:    "The host's TLS configuration or certificate has a weakness that reduces the protection TLS gives users against interception.",
		SummaryFallback: "A TLS certificate/configuration weakness was found.",
		PoCSteps: []string{
			"A TLS handshake was performed with {{host}}.",
			"The certificate/cipher details shown in the evidence confirmed the weakness.",
		},
		Corrective: []string{
			"Use a valid certificate from a publicly trusted CA with automated renewal, enable TLS 1.2/1.3 only, and use forward-secret AEAD cipher suites (Mozilla \"Intermediate\" profile).",
		},
		Detective: []string{"Run periodic TLS scans (SSL Labs / testssl.sh) and certificate-expiry monitoring for all public endpoints."},
		References: []string{
			"OWASP Transport Layer Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
			"Mozilla SSL Configuration Generator: https://ssl-config.mozilla.org/",
		},
	},

	// ---------------- Secrets ----------------
	"secretscan": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		SummaryIntro:    "A credential, API key or token is embedded in content the application serves to every visitor (JavaScript bundle, source map, HTML or API response). Anyone can extract it and use it with that credential's permissions.",
		SummaryFallback: "A hard-coded secret is exposed in client-served content.",
		PoCSteps: []string{
			"The resource {{url}} was downloaded without authentication.",
			"A secret matching a known credential format was found in it (value redacted in the evidence).",
		},
		Corrective: []string{
			"Revoke/rotate the exposed secret at its provider, then remove it from the client-side code and rebuild.",
			"Keep secrets server-side; have the browser call your backend, which calls the third-party API. Where a key must be public (e.g. a browser maps key), restrict it by HTTP referrer/API scope at the provider.",
			"Add secret scanning to CI to block builds containing credentials.",
		},
		Detective: []string{
			"Enable secret scanning on repositories and build artifacts, and provider-side alerts for anomalous key usage.",
		},
		References: []string{
			"CWE-798: Use of Hard-coded Credentials: https://cwe.mitre.org/data/definitions/798.html",
			"OWASP Secrets Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
			"GitHub -- About secret scanning: https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning",
		},
	},
	"gitsecrets": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		SummaryIntro:    "A credential was recovered from the git history of a publicly reachable repository. Removing a secret in a later commit does not remove it from history -- it stays retrievable by anyone with the repository.",
		SummaryFallback: "A secret was recovered from git history.",
		PoCSteps: []string{
			"The exposed repository at {{url}} was retrieved and its commit history scanned.",
			"A secret matching a known credential format was found in a historical commit (value redacted in the evidence).",
		},
		Corrective: []string{
			"Revoke/rotate the credential first -- rewriting history does not un-leak it.",
			"Purge the secret from history with git-filter-repo (or BFG), force-push, and have all clones re-cloned; also close the repository exposure itself.",
			"Add pre-commit and CI secret scanning (e.g. gitleaks) to prevent recurrence.",
		},
		Detective: []string{"Run secret scanning over full history on every push, and monitor the provider for use of the leaked credential."},
		References: []string{
			"GitHub -- Removing sensitive data from a repository: https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository",
			"git-filter-repo: https://github.com/newren/git-filter-repo",
			"CWE-540: Inclusion of Sensitive Information in Source Code: https://cwe.mitre.org/data/definitions/540.html",
		},
	},
	"cloudstorage:keys": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "An AWS access key ID is exposed in content served by the application. The key ID alone cannot sign requests, but it identifies the AWS account and IAM user, and its presence strongly suggests the matching secret key may be exposed nearby.",
		SummaryFallback: "An AWS access key ID is exposed in client-served content.",
		PoCSteps: []string{
			"The resource {{url}} was downloaded without authentication.",
			"A string matching the AWS access key ID format (`AKIA...`/`ASIA...`) was found (see evidence).",
		},
		Corrective: []string{
			"Deactivate and delete the access key in IAM and issue a new one if still needed; search the same codebase for the corresponding secret access key.",
			"Replace long-lived IAM user keys with IAM roles / temporary credentials; never ship AWS credentials to clients (use pre-signed URLs or a backend instead).",
		},
		Detective: []string{"Review CloudTrail for activity by the exposed key ID and enable alerts for its use."},
		References: []string{
			"AWS -- Manage access keys for IAM users: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
			"AWS -- Security best practices in IAM: https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
			"CWE-798: Use of Hard-coded Credentials: https://cwe.mitre.org/data/definitions/798.html",
		},
	},
	"correlate:jwt-replay": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "A JWT signing secret cracked on one host is also accepted by a different host/endpoint, so tokens forged with it grant access there too -- the same weak secret is shared across services.",
		SummaryFallback: "A cracked JWT secret is accepted on another host/endpoint.",
		PoCSteps: []string{
			"A token was forged with the secret cracked from the origin host (see evidence) and sent to {{url}}.",
			"The endpoint accepted the forged token as authenticated.",
		},
		Corrective: []string{
			"Rotate the signing key on every service that accepted it, using a long random secret (>= 256 bits) or asymmetric keys (RS256/ES256).",
			"Use a distinct key (and `aud`/`iss` validation) per service so one compromise does not cascade.",
		},
		Detective: []string{"Alert on tokens whose `iss`/`aud` do not match the receiving service, and on authentication from unexpected token issuers."},
		References: []string{
			"RFC 8725 -- JSON Web Token Best Current Practices: https://www.rfc-editor.org/rfc/rfc8725",
			"PortSwigger -- JWT attacks: https://portswigger.net/web-security/jwt",
			"CWE-347: Improper Verification of Cryptographic Signature: https://cwe.mitre.org/data/definitions/347.html",
		},
	},
	"depconfusion": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
		SummaryIntro:    "A package name used by the application is not registered on the public registry. If the build can resolve packages from the public registry, an attacker who registers that name (with a higher version) gets their code installed and executed in builds and production (dependency confusion).",
		SummaryFallback: "A private/internal package name is unclaimed on the public registry (dependency confusion).",
		PoCSteps: []string{
			"Package names were extracted from the manifest at {{url}}.",
			"The public registry reported the package named in the title does not exist, so it can be claimed by anyone.",
		},
		Corrective: []string{
			"Publish a placeholder package under that name on the public registry (or use an organisation scope such as `@yourorg/pkg`) so it cannot be claimed.",
			"Pin each scope to the private registry (npm: `@yourorg:registry=https://<private>` in `.npmrc`); for pip use `--index-url` to the private index rather than `--extra-index-url`.",
			"Commit lockfiles with integrity hashes and install with `npm ci` / hash-checking mode.",
		},
		Detective: []string{"Monitor public registries for new packages matching internal names, and alert when a build resolves a package from an unexpected registry."},
		References: []string{
			"npm -- scope: https://docs.npmjs.com/cli/v10/using-npm/scope",
			"OWASP Software Supply Chain Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html",
			"CWE-427: Uncontrolled Search Path Element: https://cwe.mitre.org/data/definitions/427.html",
		},
	},

	// ---------------- Injection / client-side ----------------
	"cachepoison": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
		SummaryIntro:    "A response varies on a request header that the cache does not include in its cache key (an unkeyed input). An attacker can send one request with a malicious header value and have the poisoned response cached and served to every subsequent visitor.",
		SummaryFallback: "Web cache poisoning via an unkeyed header.",
		PoCSteps: []string{
			"A request to {{url}} with a unique cache-buster and the unkeyed header set to a marker value was sent.",
			"A second request without the header received the cached response containing the marker (see evidence).",
		},
		Corrective: []string{
			"Stop using the unkeyed header to build response content (URLs, redirects, script sources), or add it to the cache key / `Vary` header.",
			"Strip untrusted forwarding headers (`X-Forwarded-Host`, `X-Original-URL`, etc.) at the edge before they reach the application.",
			"Purge the cache after the fix.",
		},
		Detective: []string{"Alert on cached responses containing hostnames/URLs that differ from the site's own, and on unusual forwarding headers from clients."},
		References: []string{
			"PortSwigger -- Web cache poisoning: https://portswigger.net/web-security/web-cache-poisoning",
			"PortSwigger Research -- Practical Web Cache Poisoning: https://portswigger.net/research/practical-web-cache-poisoning",
			"RFC 9111 -- HTTP Caching: https://www.rfc-editor.org/rfc/rfc9111",
		},
	},
	"clientproto": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		SummaryIntro:    "Attacker-controlled URL input (query string or fragment) is merged into a JavaScript object without filtering `__proto__`/`constructor.prototype`, polluting `Object.prototype` in the victim's browser. Combined with a script gadget this leads to DOM XSS.",
		SummaryFallback: "Client-side prototype pollution via URL input.",
		PoCSteps: []string{
			"{{url}} was loaded with a `__proto__[<marker>]=<value>`-style payload in the location named in the title.",
			"In a headless browser, `Object.prototype.<marker>` was set to the injected value (see evidence).",
		},
		Corrective: []string{
			"Fix the vulnerable merge/parse code: reject `__proto__`, `constructor` and `prototype` keys, or build objects with `Object.create(null)` / use `Map`.",
			"Upgrade the library responsible (query-string parsers, deep-merge utilities, jQuery `$.extend(true, ...)` users) to a patched version.",
			"As hardening, `Object.freeze(Object.prototype)` early in page load where compatible, and deploy a strict CSP.",
		},
		Detective: []string{"Alert on URLs containing `__proto__` or `constructor[prototype]` in web logs."},
		References: []string{
			"PortSwigger -- Client-side prototype pollution: https://portswigger.net/web-security/prototype-pollution/client-side",
			"OWASP Prototype Pollution Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html",
			"CWE-1321: Improperly Controlled Modification of Object Prototype Attributes: https://cwe.mitre.org/data/definitions/1321.html",
		},
	},
	"protopollution": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
		SummaryIntro:    "A JSON request body containing `__proto__` was merged into a server-side JavaScript object, polluting `Object.prototype` for the whole Node.js process. This was confirmed through a harmless gadget that changed server behaviour; other gadgets can lead to privilege escalation, denial of service or remote code execution.",
		SummaryFallback: "Server-side prototype pollution confirmed.",
		PoCSteps: []string{
			"A JSON body containing a `__proto__` property targeting a known gadget was sent to {{url}}.",
			"Subsequent responses showed the gadget's behaviour change (see evidence), confirming process-wide pollution.",
		},
		Corrective: []string{
			"Fix the unsafe merge/assign: reject `__proto__`/`constructor`/`prototype` keys, validate bodies against a strict schema, and use `Object.create(null)` or `Map` for dictionary data.",
			"Upgrade vulnerable merge/clone libraries; consider running Node with `--disable-proto=delete` (or `throw`).",
			"Restart the affected processes after deploying the fix -- pollution persists for the process lifetime.",
		},
		Detective: []string{"Alert on request bodies containing `__proto__` or `constructor.prototype`."},
		References: []string{
			"PortSwigger -- Server-side prototype pollution: https://portswigger.net/web-security/prototype-pollution/server-side",
			"OWASP Prototype Pollution Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html",
			"CWE-1321: Improperly Controlled Modification of Object Prototype Attributes: https://cwe.mitre.org/data/definitions/1321.html",
		},
	},
	"cspinject": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		SummaryIntro:    "User input is reflected into the `Content-Security-Policy` response header, so an attacker can append their own directives (e.g. `;script-src-elem 'unsafe-inline'`) and neutralise the policy for a victim -- turning an otherwise CSP-blocked injection into working XSS.",
		SummaryFallback: "User input is reflected into the Content-Security-Policy header (policy injection).",
		PoCSteps: []string{
			"A value containing `;` and a CSP directive was sent in the input named in the title to {{url}}.",
			"The returned `Content-Security-Policy` header contained the injected directive (see evidence).",
		},
		Corrective: []string{
			"Never build the CSP header from request input; if a dynamic value (e.g. a report URI) is required, validate it against a strict allowlist and strip `;`, `,` and whitespace.",
			"Generate nonces server-side only.",
		},
		Detective: []string{"Alert on request parameters containing CSP directive names (`script-src`, `report-uri`) or semicolons destined for header-reflected inputs."},
		References: []string{
			"PortSwigger -- Content security policy (policy injection): https://portswigger.net/web-security/cross-site-scripting/content-security-policy",
			"CWE-74: Improper Neutralization of Special Elements in Output Used by a Downstream Component: https://cwe.mitre.org/data/definitions/74.html",
		},
	},
	"csvinjection": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
		SummaryIntro:    "User-supplied values are written into a CSV/spreadsheet export without neutralising leading formula characters (`=`, `+`, `-`, `@`, tab, CR). When a staff member opens the export, the injected formula runs in their spreadsheet application (data exfiltration via external links or, in older configurations, command execution via DDE).",
		SummaryFallback: "CSV/spreadsheet formula injection in an export.",
		PoCSteps: []string{
			"A value beginning with a formula character was stored via the input named in the title.",
			"The CSV export at {{url}} contained the value unescaped, so a spreadsheet application would evaluate it (see evidence).",
		},
		Corrective: []string{
			"When generating CSV, prefix any cell starting with `=`, `+`, `-`, `@`, tab (0x09) or carriage return (0x0D) with a single quote `'` and quote the field, escaping embedded double quotes.",
			"Prefer generating native XLSX with cells typed as text for exports opened in spreadsheet tools.",
		},
		Detective: []string{"Alert on stored values beginning with formula characters in fields that feed exports."},
		References: []string{
			"OWASP -- CSV Injection: https://owasp.org/www-community/attacks/CSV_Injection",
			"CWE-1236: Improper Neutralization of Formula Elements in a CSV File: https://cwe.mitre.org/data/definitions/1236.html",
		},
	},
	"emailinject": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
		SummaryIntro:    "User input is placed into email headers without stripping CR/LF, so an attacker can inject extra headers (`Bcc:`, `To:`) or body content and use the application's mail function to send arbitrary email (spam/phishing relay) from the organisation's domain.",
		SummaryFallback: "Email/SMTP header injection confirmed.",
		PoCSteps: []string{
			"A value containing `\\r\\n` followed by an extra recipient header pointing at an out-of-band address was submitted to {{url}}.",
			"The out-of-band address received the email, confirming header injection (see evidence).",
		},
		Corrective: []string{
			"Reject or strip CR (`\\r`) and LF (`\\n`) from every value used in mail headers, and validate addresses with a strict parser.",
			"Use a mail library API that sets recipients/subject as structured fields instead of concatenating raw headers; never let users set recipients directly.",
		},
		Detective: []string{"Monitor outbound mail volume and recipients from the application's mailer; alert on spikes or unexpected domains."},
		References: []string{
			"OWASP WSTG v4.2 -- Testing for IMAP SMTP Injection: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/10-Testing_for_IMAP_SMTP_Injection",
			"CWE-93: Improper Neutralization of CRLF Sequences: https://cwe.mitre.org/data/definitions/93.html",
		},
	},
	"headerxss": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
		SummaryIntro:    "A client-supplied HTTP request header value is reflected unescaped in the response. Exploiting a header reflection against a victim normally requires an additional primitive (cache poisoning, a header-setting gadget), but it indicates missing output encoding.",
		SummaryFallback: "A request header value is reflected without encoding.",
		PoCSteps: []string{
			"A request to {{url}} was sent with a marker containing HTML metacharacters in the header named in the title.",
			"The marker was returned unescaped in the response body (see evidence).",
		},
		Corrective: []string{
			"Context-encode every reflected value, including request headers (User-Agent, Referer, X-Forwarded-*), before writing it into a response.",
			"Serve non-HTML responses with an accurate `Content-Type` and `X-Content-Type-Options: nosniff`.",
		},
		Detective: []string{"Alert on request headers containing HTML/script metacharacters."},
		References: []string{
			"OWASP Cross Site Scripting Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
			"CWE-79: Improper Neutralization of Input During Web Page Generation: https://cwe.mitre.org/data/definitions/79.html",
		},
	},
	"promptinjection": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
		SummaryIntro:    "The application's chatbot/LLM endpoint follows instructions embedded in user input that override its own system instructions (prompt injection), e.g. revealing its system prompt or abandoning its restrictions. Impact grows with whatever data and tools the model can access.",
		SummaryFallback: "The LLM endpoint is susceptible to prompt injection.",
		PoCSteps: []string{
			"A message containing an instruction-override payload with a unique canary was sent to {{url}}.",
			"The model's reply followed the injected instruction (see evidence).",
		},
		Corrective: []string{
			"Treat all model output as untrusted: never let it directly trigger privileged actions; require server-side authorization for every tool/function call, scoped to the end user's own permissions.",
			"Keep secrets and other users' data out of the system prompt and context; apply least privilege to connected tools/data.",
			"Add input/output filtering and structured separation of instructions and user content, and require human confirmation for sensitive actions.",
		},
		Detective: []string{"Log prompts and completions; alert on outputs containing system-prompt fragments or canaries, and on known injection phrasing."},
		References: []string{
			"OWASP Top 10 for LLM Applications -- LLM01:2025 Prompt Injection: https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
			"OWASP LLM Prompt Injection Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html",
			"CWE-1427: Improper Neutralization of Input Used for LLM Prompting: https://cwe.mitre.org/data/definitions/1427.html",
		},
	},

	// ---------------- Auth / business logic ----------------
	"otpbrute": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "The second-factor (2FA/OTP) verification step does not limit attempts, so an attacker who has a user's password can brute-force the short numeric code and bypass MFA.",
		SummaryFallback: "No rate limiting/lockout on second-factor code verification.",
		PoCSteps: []string{
			"Multiple wrong OTP codes were submitted to {{url}} within one login transaction.",
			"No lockout, throttling or transaction invalidation occurred (see evidence).",
		},
		Corrective: []string{
			"Limit OTP attempts per login transaction (e.g. 5) and per account per time window; invalidate the pending login after the limit.",
			"Keep codes short-lived (e.g. 30s TOTP window / a few minutes for SMS/email) and single-use.",
		},
		Detective: []string{"Alert on repeated OTP failures for one account or transaction."},
		References: []string{
			"OWASP Multifactor Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html",
			"PortSwigger -- Vulnerabilities in multi-factor authentication: https://portswigger.net/web-security/authentication/multi-factor",
			"CWE-307: Improper Restriction of Excessive Authentication Attempts: https://cwe.mitre.org/data/definitions/307.html",
		},
	},
	"secquestion": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "Account recovery relies on a security question whose answer is guessable or brute-forceable (or whose question text is disclosed for any account), allowing an attacker to reset another user's password.",
		SummaryFallback: "Security-question account recovery is weak.",
		PoCSteps: []string{
			"The password-recovery flow at {{url}} was exercised for a known account.",
			"The behaviour described in the summary (question disclosed / common answer accepted / strong accept-vs-reject differential) was observed.",
		},
		Corrective: []string{
			"Replace security questions with a time-limited, single-use reset link/token sent to the verified email address or phone, ideally combined with MFA.",
			"If questions must remain, rate-limit answer attempts, never reveal the question before the user proves control of the account, and do not accept common answers.",
		},
		Detective: []string{"Alert on repeated recovery attempts per account or per source."},
		References: []string{
			"OWASP Forgot Password Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html",
			"OWASP Choosing and Using Security Questions Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Choosing_and_Using_Security_Questions_Cheat_Sheet.html",
			"CWE-640: Weak Password Recovery Mechanism for Forgotten Password: https://cwe.mitre.org/data/definitions/640.html",
		},
	},
	"tokenpredict": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "A security token or code (password-reset token, session ID, verification code, coupon) is predictable -- sequential, timestamp-derived, low-entropy, or reused across accounts -- so an attacker can guess valid tokens for other users.",
		SummaryFallback: "A security token is predictable/low-entropy.",
		PoCSteps: []string{
			"Multiple tokens were collected from {{url}}.",
			"Statistical analysis showed the weakness described in the title (see evidence).",
		},
		Corrective: []string{
			"Generate tokens with a cryptographically secure RNG (e.g. `crypto/rand`, `secrets.token_urlsafe(32)`, `SecureRandom`) with at least 128 bits of entropy.",
			"Bind tokens to a single user and purpose, make them single-use and short-lived, and store only their hash server-side.",
		},
		Detective: []string{"Alert on many invalid-token attempts against reset/verification endpoints."},
		References: []string{
			"CWE-330: Use of Insufficiently Random Values: https://cwe.mitre.org/data/definitions/330.html",
			"CWE-340: Generation of Predictable Numbers or Identifiers: https://cwe.mitre.org/data/definitions/340.html",
			"OWASP Forgot Password Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html",
		},
	},
	"ratelimitcheck": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L",
		SummaryIntro:    "A sensitive endpoint (login, registration, password reset, OTP, messaging or another costly operation) accepted a rapid burst of requests with no rate limiting or anti-automation control, enabling brute force, enumeration, spam or resource abuse.",
		SummaryFallback: "No rate limiting on a sensitive endpoint.",
		PoCSteps: []string{
			"A burst of requests was sent to {{url}} in a short period.",
			"All were processed normally -- no HTTP 429, CAPTCHA, delay or block was observed (see evidence).",
		},
		Corrective: []string{
			"Apply rate limits per user, per IP and per target identifier at the gateway or application, returning HTTP 429 with `Retry-After`.",
			"Add bot protection (CAPTCHA/proof-of-work) on high-abuse flows, and cap per-account costly actions (messages, OTP sends).",
		},
		Detective: []string{"Monitor request rates per endpoint/identity and alert on bursts."},
		References: []string{
			"OWASP API Security Top 10 2023 -- API4 Unrestricted Resource Consumption: https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
			"OWASP API Security Top 10 2023 -- API6 Unrestricted Access to Sensitive Business Flows: https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/",
			"CWE-770: Allocation of Resources Without Limits or Throttling: https://cwe.mitre.org/data/definitions/770.html",
		},
	},
	"couponabuse": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
		SummaryIntro:    "A coupon/promo/voucher code can be applied more times than intended (re-applied or stacked by alternating codes), letting a customer accumulate unlimited discounts -- direct financial loss.",
		SummaryFallback: "Coupon codes can be reapplied/stacked beyond their intended limit.",
		PoCSteps: []string{
			"A valid coupon was applied to a cart via {{url}}.",
			"Re-applying it (or alternating with another code) increased the discount beyond the single-use limit (see evidence).",
		},
		Corrective: []string{
			"Enforce coupon rules server-side at order-total calculation: one use per code per order/customer, an explicit stacking policy, and recompute totals from scratch on every change.",
			"Record redemptions atomically (database unique constraint / transaction) to prevent races.",
		},
		Detective: []string{"Alert on orders whose discount exceeds the maximum any single coupon allows, or with repeated coupon applications."},
		References: []string{
			"PortSwigger -- Business logic vulnerabilities: https://portswigger.net/web-security/logic-flaws",
			"CWE-837: Improper Enforcement of a Single, Unique Action: https://cwe.mitre.org/data/definitions/837.html",
		},
	},
	"bizlogic:stepskip": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
		SummaryIntro:    "A later step of a multi-step workflow (e.g. checkout, verification, approval) can be requested directly without completing the earlier steps, so the server does not enforce the intended order of the business process.",
		SummaryFallback: "A workflow step can be reached without completing the preceding steps.",
		PoCSteps: []string{
			"The later workflow step at {{url}} was requested directly, without performing the preceding steps.",
			"The server processed it as if the earlier steps had been completed (see evidence).",
		},
		Corrective: []string{
			"Track workflow state server-side (bound to the session/transaction) and verify the required previous step completed before processing each step.",
			"Re-validate all critical values (price, quantity, verification status) at the final step instead of trusting earlier client-submitted data.",
		},
		Detective: []string{"Log workflow transitions and alert on out-of-order step sequences."},
		References: []string{
			"OWASP WSTG v4.2 -- Testing for the Circumvention of Work Flows: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows",
			"CWE-841: Improper Enforcement of Behavioral Workflow: https://cwe.mitre.org/data/definitions/841.html",
		},
	},
	"dataexposure": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		SummaryIntro:    "An API response returns sensitive internal fields (password hashes, tokens, internal flags, other users' personal data) that the client does not need, relying on the front end to hide them (excessive data exposure).",
		SummaryFallback: "An API response exposes sensitive fields the client does not need.",
		PoCSteps: []string{
			"A request was sent to {{url}}.",
			"The raw JSON response contained the sensitive field(s) listed in the evidence.",
		},
		Corrective: []string{
			"Return explicit response DTOs/serializers with an allowlist of fields per role -- never serialize whole database models.",
			"Remove secrets/hashes/tokens from API responses entirely and rotate any that were exposed.",
		},
		Detective: []string{"Add response-schema validation in tests/gateway to flag unexpected sensitive fields."},
		References: []string{
			"OWASP API Security Top 10 2023 -- API3 Broken Object Property Level Authorization: https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
			"CWE-213: Exposure of Sensitive Information Due to Incompatible Policies: https://cwe.mitre.org/data/definitions/213.html",
		},
	},

	// ---------------- Protocol ----------------
	"h2smuggling": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:L/A:N",
		SummaryIntro:    "The front-end proxy forwards an HTTP/1.1 `Upgrade: h2c` request to a back end that accepts cleartext HTTP/2, establishing a tunnel the proxy no longer inspects. Requests sent through it bypass the proxy's access controls, routing rules and WAF (h2c smuggling).",
		SummaryFallback: "h2c upgrade is passed through the front end (request smuggling vector).",
		PoCSteps: []string{
			"An HTTP/1.1 request with `Upgrade: h2c` and `HTTP2-Settings` headers was sent to {{url}}.",
			"The back end answered `101 Switching Protocols` through the proxy (see evidence).",
		},
		Corrective: []string{
			"Configure the front-end proxy to strip/refuse `Upgrade: h2c` (only forward `Upgrade` for WebSocket where needed), e.g. in nginx do not pass `$http_upgrade` through generically.",
			"Disable cleartext HTTP/2 (h2c) on the back end if it is not required.",
		},
		Detective: []string{"Alert on `Upgrade: h2c` requests and 101 responses at the edge."},
		References: []string{
			"Bishop Fox -- h2c Smuggling: Request Smuggling Via HTTP/2 Cleartext: https://bishopfox.com/blog/h2c-smuggling-request",
			"PortSwigger -- Advanced request smuggling: https://portswigger.net/web-security/request-smuggling/advanced",
			"CWE-444: Inconsistent Interpretation of HTTP Requests: https://cwe.mitre.org/data/definitions/444.html",
		},
	},

	// ---------------- Framework CVEs ----------------
	"imagessrf": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
		SummaryIntro:    "The Next.js Image Optimization route (`/_next/image`) can be made to fetch attacker-chosen internal addresses via an allow-listed remote pattern (CVE-2026-94483 / GHSA-cjq9-62q9-8jv4), i.e. server-side request forgery from the Next.js server.",
		SummaryFallback: "Next.js Image Optimization SSRF (CVE-2026-94483 class).",
		PoCSteps: []string{
			"A crafted `url` parameter was sent to the image optimization endpoint {{url}}.",
			"The server fetched the attacker-directed target (see evidence).",
		},
		Corrective: []string{
			"Upgrade Next.js to a fixed release (15.5.27 / 16.3.8 or later, per the advisory).",
			"Tighten `images.remotePatterns` to exact hostnames and path prefixes (no broad wildcards), and block egress from the Next.js server to private/link-local ranges (e.g. 169.254.169.254).",
		},
		Detective: []string{"Monitor outbound connections from the Next.js server to internal ranges and log `/_next/image` `url` parameters."},
		References: []string{
			"GitHub Advisory GHSA-cjq9-62q9-8jv4 (CVE-2026-94483): https://github.com/vercel/next.js/security/advisories/GHSA-cjq9-62q9-8jv4",
			"Next.js -- images configuration: https://nextjs.org/docs/app/api-reference/config/next-config-js/images",
			"OWASP Server Side Request Forgery Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
			"CWE-918: Server-Side Request Forgery: https://cwe.mitre.org/data/definitions/918.html",
		},
	},
	"nextcachepoison": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H",
		SummaryIntro:    "The Next.js SSG/ISR response cache is keyed on pathname only, so with a root catch-all route an attacker can make one route's cached response be served for another (cross-route content substitution) or cache a persistent error page (CVE-2026-94484 / GHSA-mcj8-r9mp-w47p).",
		SummaryFallback: "Next.js SSG/ISR cache poisoning (CVE-2026-94484).",
		PoCSteps: []string{
			"A crafted request for {{url}} was sent to populate the cache.",
			"A subsequent normal request received the substituted/poisoned cached response (see evidence).",
		},
		Corrective: []string{
			"Upgrade Next.js to a fixed release (15.5.27 / 16.3.8 or later, per the advisory), then purge the ISR/CDN caches.",
		},
		Detective: []string{"Monitor cached pages for content that does not match their route and for persistent 5xx responses on static routes."},
		References: []string{
			"GitHub Advisory GHSA-mcj8-r9mp-w47p (CVE-2026-94484): https://github.com/vercel/next.js/security/advisories/GHSA-mcj8-r9mp-w47p",
			"PortSwigger -- Web cache poisoning: https://portswigger.net/web-security/web-cache-poisoning",
		},
	},
	"pagesroutercachepoison": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L",
		SummaryIntro:    "Self-hosted Next.js Pages Router SSG/ISR cache entries are not bound to their source route, so an attacker can replace one page's cached content with another route's (CVE-2026-94543 / GHSA-4jqv-mc3x-m676).",
		SummaryFallback: "Next.js Pages Router cross-route cache poisoning (CVE-2026-94543).",
		PoCSteps: []string{
			"A crafted request for {{url}} was sent to populate the cache.",
			"A subsequent normal request received another route's cached content (see evidence).",
		},
		Corrective: []string{
			"Upgrade Next.js to a fixed release (15.5.27 / 16.3.8 or later, per the advisory), then purge the ISR/CDN caches.",
		},
		Detective: []string{"Monitor cached pages for content that does not match their route."},
		References: []string{
			"GitHub Advisory GHSA-4jqv-mc3x-m676 (CVE-2026-94543): https://github.com/vercel/next.js/security/advisories/GHSA-4jqv-mc3x-m676",
			"PortSwigger -- Web cache poisoning: https://portswigger.net/web-security/web-cache-poisoning",
		},
	},
	"nextmetaimage": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "Next.js App Router metadata image routes (opengraph-image / twitter-image) ignore `dynamicParams = false` in webpack builds, so images can be generated for dynamic segments that were deliberately excluded -- disclosing data for those segments (CVE-2026-94485 / GHSA-f87g-xv8r-7p7x).",
		SummaryFallback: "Next.js metadata image route dynamicParams bypass (CVE-2026-94485).",
		PoCSteps: []string{
			"A metadata image URL for a segment excluded from `generateStaticParams()` was requested at {{url}}.",
			"An image was generated instead of a 404 (see evidence).",
		},
		Corrective: []string{
			"Upgrade Next.js to a fixed release (15.5.27 / 16.3.8 or later, per the advisory).",
			"Until upgraded, enforce access checks/`notFound()` inside the metadata image route handler itself.",
		},
		Detective: []string{"Log requests to `opengraph-image`/`twitter-image` routes for unexpected segment values."},
		References: []string{
			"GitHub Advisory GHSA-f87g-xv8r-7p7x (CVE-2026-94485): https://github.com/vercel/next.js/security/advisories/GHSA-f87g-xv8r-7p7x",
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor: https://cwe.mitre.org/data/definitions/200.html",
		},
	},
	"rscdos": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
		SummaryIntro:    "A React Server Components Server Function endpoint was detected on a stack in the version range affected by CVE-2025-55184 (unauthenticated denial of service via a self-referential Server Function payload) and its sibling CVE-2025-55183 (source-code exposure). This is a version/surface fingerprint; the DoS was not triggered.",
		SummaryFallback: "React Server Components endpoint in the CVE-2025-55184/55183 affected range.",
		PoCSteps: []string{
			"A benign Server Function request was sent to {{url}}.",
			"The response identified a React Server Components Server Function handler in the affected range (see evidence). No denial-of-service payload was sent.",
		},
		Corrective: []string{
			"Upgrade `react-server-dom-webpack` / `-parcel` / `-turbopack` (and the framework bundling them, e.g. Next.js) to the latest patched release listed in the React advisory -- the initial fixes were incomplete, so do not stop at the first patched version.",
		},
		Detective: []string{"Monitor Node.js event-loop lag/CPU on RSC servers and alert on sustained saturation following Server Function requests."},
		References: []string{
			"React -- Denial of Service and Source Code Exposure in React Server Components: https://react.dev/blog/2025/12/11/denial-of-service-and-source-code-exposure-in-react-server-components",
			"GitHub Advisory GHSA-7gmr-mq3h-m5h9 (CVE-2025-55184): https://github.com/facebook/react/security/advisories/GHSA-7gmr-mq3h-m5h9",
			"CWE-400: Uncontrolled Resource Consumption: https://cwe.mitre.org/data/definitions/400.html",
		},
	},
	"php2shell": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
		SummaryIntro:    "The host runs a PHP version in the range affected by the \"PHP2Shell\" pair (CVE-2026-109618, out-of-memory hash-table corruption; CVE-2026-109619, use-after-free via stale worker state) -- unauthenticated remote code execution in the PHP runtime itself, reachable before any application code runs. This finding is version-based; exploitation was not attempted.",
		SummaryFallback: "PHP version affected by PHP2Shell (CVE-2026-109618 / CVE-2026-109619).",
		PoCSteps: []string{
			"The PHP version of {{url}} was identified from response headers and corroborated with a benign probe.",
			"The version falls in the affected range named in the advisories. No exploit was sent.",
		},
		Corrective: []string{
			"Upgrade PHP to the patched release for your branch as listed in the php-src security advisories, and restart all PHP-FPM workers.",
			"Hide the PHP version banner (`expose_php = Off`).",
		},
		Detective: []string{"Alert on PHP-FPM worker crashes/segfaults and on stalled multipart uploads hitting `session.upload_progress`."},
		References: []string{
			"php-src advisory GHSA-w8hw-w9fx-j79w (RCE via OOM corruption): https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w",
			"php-src advisory GHSA-6wmf-4rv5-p3rp (RCE via stale global state): https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp",
			"PHP -- Supported Versions: https://www.php.net/supported-versions.php",
			"CWE-416: Use After Free: https://cwe.mitre.org/data/definitions/416.html",
		},
	},
	"node2shell": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
		SummaryIntro:    "The server decodes Brotli-compressed request bodies (`Content-Encoding: br`), the attack surface for CVE-2026-111497 (\"Node2Shell\") -- an out-of-bounds write in the Brotli decoder bundled with Node.js, reachable through Express 5 / body-parser 2 body decoding. This finding records the reachable surface; exploitation was not attempted.",
		SummaryFallback: "Node.js Brotli request-body decoding observed (CVE-2026-111497 attack surface).",
		PoCSteps: []string{
			"A small, valid Brotli-compressed request body was sent to {{url}}.",
			"The server decoded it (behaviour differed from an undecodable body), confirming Brotli body decoding is reachable. No malformed stream was sent.",
		},
		Corrective: []string{
			"Upgrade Node.js to a release that includes the patched Brotli decoder (see the Node.js security release for CVE-2026-111497) and redeploy.",
			"Until patched, reject compressed request bodies: body-parser `json({ inflate: false })` / `urlencoded({ inflate: false })` etc., or strip/deny `Content-Encoding: br` requests at the proxy.",
		},
		Detective: []string{"Alert on requests with `Content-Encoding: br` to API endpoints and on Node.js process crashes."},
		References: []string{
			"Node.js -- Vulnerability / security release announcements: https://nodejs.org/en/blog/vulnerability",
			"expressjs/body-parser (inflate option): https://github.com/expressjs/body-parser",
			"CWE-787: Out-of-bounds Write: https://cwe.mitre.org/data/definitions/787.html",
		},
	},
	"wp2shell": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		SummaryIntro:    "WordPress core is vulnerable to the \"wp2shell\" chain: a REST batch-route confusion (CVE-2026-63030) dispatches a sub-request to the wrong handler, reaching an unauthenticated SQL injection in the posts collection's `author_exclude` handling (CVE-2026-60137). The chain allows unauthenticated database access and administrator takeover.",
		SummaryFallback: "WordPress core wp2shell chain (CVE-2026-63030 + CVE-2026-60137).",
		PoCSteps: []string{
			"A crafted `/wp-json/batch/v1` request was sent to {{url}}.",
			"The response showed the route confusion and/or the SQL injection described in the summary (see evidence).",
		},
		Corrective: []string{
			"Update WordPress core to the security release that fixes CVE-2026-63030 and CVE-2026-60137 (enable automatic minor/security updates).",
			"Until updated, block `/wp-json/batch/v1` (and `?rest_route=/batch/v1`) at the WAF/web server for unauthenticated users.",
			"If exposure predates patching, review for unknown administrator accounts and web shells, and rotate secrets.",
		},
		Detective: []string{"Alert on requests to the REST batch endpoint and on new administrator account creation."},
		References: []string{
			"WordPress News -- Security releases: https://wordpress.org/news/category/security/",
			"Hardening WordPress: https://wordpress.org/documentation/article/hardening-wordpress/",
			"CWE-89: Improper Neutralization of Special Elements used in an SQL Command: https://cwe.mitre.org/data/definitions/89.html",
		},
	},
}
