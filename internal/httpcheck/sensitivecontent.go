package httpcheck

import (
	"regexp"
	"strings"
)

// SensitiveContentMatch is what ClassifySensitiveContent found in a
// response body, if anything -- a real, confirmed secret shape (not just
// "this path returned 200"), suitable for marking a finding as actively
// exploited rather than merely reachable. Unconfirmed is the one
// exception -- see sensitiveContentCheck.unconfirmed's own doc comment.
type SensitiveContentMatch struct {
	Kind        string // human-readable label for the kind of secret found
	Snippet     string // the exact matched line/substring, for evidence
	Unconfirmed bool   // true: shape matched, but callers must NOT report this as Exploited/High on its own
}

// sensitiveContentCheck is one content-shape check: a real, credential-
// or-secret-shaped pattern, not a bare keyword -- deliberately
// conservative so an ordinary page that happens to mention "password" or
// "key" in prose is never misreported as a confirmed secret leak.
// valueGroup, when > 0, names a capture group holding just the assigned
// VALUE (not the whole match) -- passed to validate so a match whose
// value is a known placeholder token (or otherwise not real-looking)
// can be rejected rather than trusted on shape alone. Checks that don't
// have this concept (a private-key block, a SQL dump, etc.) leave
// valueGroup at 0 and are trusted on shape alone.
type sensitiveContentCheck struct {
	kind       string
	re         *regexp.Regexp
	valueGroup int
	validate   func(value string) bool
	// unconfirmed marks a check whose match is genuinely weaker evidence
	// than every other entry in this list: either a required structural
	// context (a credentials-file section, a define() call, a BEGIN/END
	// pair, ...) OR a backstop (credentialverify.go live-checks the
	// Stripe/GitHub/Slack/SendGrid/npm token shapes below against their
	// own vendor API and downgrades a dead one automatically). A bare
	// AWS access key ID floating anywhere in a page has neither: an
	// access key ID alone authenticates nothing (AWS requires the
	// paired SECRET key, which this shape can never prove was also
	// exposed) and there is no vendor "who am I" call that accepts an
	// ID with no secret, so a false positive here (a webpack chunk
	// hash, an analytics SDK's internal id, a fixture/test value that
	// coincidentally fits the format) can never be caught downstream
	// the way every other entry's false positives are. Found live
	// (2026-10-02, slice.bank.in): the exact same bare key-ID string
	// embedded in this app's shared authenticated SPA shell was
	// reported as two separate Exploited:true/High findings (one per
	// fuzz wordlist that happened to hit a different route rendering
	// that same shell) with no way for either to ever be corrected.
	unconfirmed bool
}

// placeholderValueRe matches well-known "no real value set" placeholder
// tokens that popular .env.example/config-template conventions use --
// found live: dts.dotsquares.com's stock, unmodified Laravel
// .env.example ships literal "null" for every optional secret it
// includes by default (MAIL_PASSWORD=null, REDIS_PASSWORD=null,
// MAIL_USERNAME=null), which the old "any non-whitespace after the ="
// check treated exactly like a real secret. None of these are ever a
// real credential.
var placeholderValueRe = regexp.MustCompile(`(?i)^(?:null|none|nil|undefined|false|changeme|change_me|change-me|your[-_]?\w*|xxx+|todo|redacted|n/a|example|replace[-_]?me|secret|password|test|placeholder|insert[-_]?\w*|enter[-_]?\w*|my[-_]?\w*[-_]?(?:key|secret|password)|abc123|foobar|foo|bar)$`)

// envAssignmentValid rejects a .env-style assignment match whose
// captured value is a known placeholder token (see placeholderValueRe)
// or is empty/quotes-only -- a template file's own documented "you
// must set this yourself" convention, not a leaked secret.
func envAssignmentValid(value string) bool {
	v := strings.Trim(strings.TrimSpace(value), `'"`)
	if v == "" {
		return false
	}
	if v == awsExampleKeyPlaceholder {
		return false
	}
	return !placeholderValueRe.MatchString(v)
}

// realAWSKeyIDRe is the one hard, AWS-enforced format a real access
// key ID always has -- a placeholder like "YOUR_ACCESS_KEY_ID" or
// "xxxxxxxxxxxxxxxxxxxx" (a template config file's own documented
// "fill this in yourself" convention) can never accidentally match it,
// unlike the old "any text near the field name" shape check.
var realAWSKeyIDRe = regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`)

// wpConfigPlaceholderRe matches wp-config-sample.php's own stock
// literal values, shipped verbatim in WordPress's own default
// distribution and copied unmodified by countless tutorials and real
// (misconfigured) installs that never got around to running the actual
// setup wizard: 'password_here'/'username_here'/'database_name_here'
// for the DB_* constants, and the identical 'put your unique phrase
// here' for every one of the eight AUTH_KEY/SECURE_AUTH_KEY/
// LOGGED_IN_KEY/NONCE_KEY/*_SALT constants (WordPress ships that exact
// same placeholder string for all eight, not a different one per key).
var wpConfigPlaceholderRe = regexp.MustCompile(`(?i)^(?:password_here|username_here|database_name_here|put your unique phrase here)$`)

func wpConfigValueValid(value string) bool {
	return !wpConfigPlaceholderRe.MatchString(strings.TrimSpace(value))
}

// base64KeyContentRe is what real PEM key material between a BEGIN/END
// pair always is -- base64 alphabet plus whitespace/line-breaks, never
// ordinary prose (which always contains punctuation/spaces around real
// words, neither of which this excludes, but English prose is also
// essentially never a long unbroken run of base64-alphabet characters
// by coincidence).
var base64KeyContentRe = regexp.MustCompile(`^[A-Za-z0-9+/=\s]+$`)

// privateKeyContentValid rejects a BEGIN/END private-key match whose
// own captured content isn't actually base64-shaped key material --
// see this check's own doc comment for the live false-positive class
// (a tutorial's prose between two real marker lines) this closes.
// minPrivateKeyContentLen is deliberately low relative to a REAL key
// (which is always many hundreds of base64 characters at minimum) --
// just high enough to separate "real key material" from a short
// placeholder sentence like "it will look something like this", not an
// attempt to validate actual key-size-appropriate length.
const minPrivateKeyContentLen = 50

func privateKeyContentValid(content string) bool {
	trimmed := strings.TrimSpace(content)
	if len(trimmed) < minPrivateKeyContentLen {
		return false
	}
	return base64KeyContentRe.MatchString(trimmed)
}

// htpasswdPlaceholderRe matches common tutorial/documentation
// placeholder wording that shows up in exactly the hash position of an
// htpasswd-format line -- found live (2026-10-23, a project self-audit
// fork review): the htpasswd check had NO placeholder protection at
// all (unlike every other entry in this list), so any Apache/htpasswd
// tutorial page showing an example line in this exact format
// (username:$apr1$salt$hash) would be reported as a fully confirmed
// secret exposure. A real crypt/bcrypt or {SHA} hash is pseudorandom
// base64-alphabet noise; the odds of one coincidentally spelling out
// one of these English placeholder words are astronomically low.
var htpasswdPlaceholderRe = regexp.MustCompile(`(?i)hash|salt|password|example|placeholder|secret|changeme|yourhash`)

func htpasswdHashValid(value string) bool {
	v := strings.TrimSpace(value)
	if v == "" {
		return false
	}
	return !htpasswdPlaceholderRe.MatchString(v)
}

// isAllSameChar reports whether s is one character repeated -- exactly
// the shape of Slack's own official documentation placeholder for a
// webhook token (a run of "X"s). A real token is never a single
// repeated character. Plain Go, not a regex: RE2 (Go's regexp engine)
// doesn't support backreferences (`\1`), the natural way to express
// this as a pattern.
func isAllSameChar(s string) bool {
	if s == "" {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			return false
		}
	}
	return true
}

func slackWebhookTokenValid(value string) bool {
	v := strings.TrimSpace(value)
	if v == "" {
		return false
	}
	return !isAllSameChar(v)
}

// awsExampleKeyPlaceholder is AWS's own canonical documentation
// placeholder access key ID, used across countless official SDK
// tutorials/sample code that legitimately ends up bundled into real
// JS/docs -- matches realAWSKeyIDRe's shape exactly but grants access
// to nothing. internal/modules/cloudstorage already excludes this
// exact same constant (found live there: misreported as a real exposed
// key, Exploited:true, with no actual credential behind it) -- this is
// httpcheck's own copy so every consumer of the shared classifier below
// (secretscan, dorking, fuzz, sensitivefiles, wpscan) gets the same
// protection, not just cloudstorage's own check.
const awsExampleKeyPlaceholder = "AKIAIOSFODNN7EXAMPLE"

var sensitiveContentChecks = []sensitiveContentCheck{
	// Checked before the generic .env-style pattern below since it's a
	// strictly more specific/informative label whenever both match.
	// Requires the VALUE to match AWS's own real key-ID format (see
	// realAWSKeyIDRe) -- found live alongside the .env.example bug:
	// several real hosts serve a template `.aws/credentials` file with
	// placeholder text (e.g. "YOUR_ACCESS_KEY_ID") in the same
	// [default]/aws_access_key_id shape, which the old shape-only check
	// couldn't distinguish from a real leaked key.
	{"AWS credentials file", regexp.MustCompile(`(?is)\[default\].{0,200}?aws_access_key_id\s*=\s*(\S+)`), 1, func(v string) bool {
		return v != awsExampleKeyPlaceholder && realAWSKeyIDRe.MatchString(v)
	}, false},
	{"database/application secret (.env-style assignment)", regexp.MustCompile(`(?im)^[ \t]*(?:export[ \t]+)?(?:DB_PASSWORD|DATABASE_URL|DATABASE_PASSWORD|API_KEY|API_SECRET|SECRET_KEY|APP_KEY|APP_SECRET|AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|JWT_SECRET|STRIPE_SECRET_KEY|MAIL_PASSWORD|SMTP_PASSWORD|PRIVATE_KEY|ENCRYPTION_KEY|SESSION_SECRET|REDIS_PASSWORD)[ \t]*=[ \t]*(\S+)`), 1, envAssignmentValid, false},
	// Capture-grouped (unlike a bare valueGroup=0 shape match) so the
	// AWS example-key placeholder exclusion can actually run --
	// ClassifySensitiveContent never calls validate at all when
	// valueGroup is 0 (see its own doc comment/implementation).
	{"AWS access key ID", regexp.MustCompile(`\b((?:AKIA|ASIA)[0-9A-Z]{16})\b`), 1, func(v string) bool {
		return v != awsExampleKeyPlaceholder
	}, true},
	// WordPress's own wp-config.php format -- a PHP define() call, not
	// a .env-style assignment. Real, common case: this is exactly what
	// a "config backup" finding (wp-config.php.bak, ~old, etc.) is
	// almost always a backup OF. The value is now its own capture group
	// (valueGroup=1) so wpConfigPlaceholderRe can reject
	// wp-config-sample.php's own stock literal values -- that sample
	// file (shipped unmodified by countless WP installs and tutorials)
	// is the single most common thing this regex's SHAPE would
	// otherwise confidently misreport as a real leaked credential.
	{"WordPress wp-config.php secret", regexp.MustCompile(`(?i)define\s*\(\s*['"](?:DB_PASSWORD|DB_USER|DB_NAME|AUTH_KEY|SECURE_AUTH_KEY|LOGGED_IN_KEY|NONCE_KEY|AUTH_SALT|SECURE_AUTH_SALT|LOGGED_IN_SALT|NONCE_SALT)['"]\s*,\s*['"]([^'"]+)['"]`), 1, wpConfigValueValid, false},
	{"exposed .git repository metadata", regexp.MustCompile(`(?im)^ref:\s*refs/|^\[core\]|repositoryformatversion\s*=`), 0, nil, false},
	// Requires an identifier directly followed by the statement's own
	// opening paren after both keywords (CREATE TABLE <name> ( ... ,
	// INSERT INTO <name> ... VALUES ( ...), not just the two phrases
	// appearing near each other -- found live (rain.xyz, 2026-10-19):
	// the old bare-proximity version fired on highlight.js's own bundled
	// SQL grammar, a plain JS array of reserved-word STRINGS for syntax
	// highlighting (`["create table","insert into","primary key",...]`)
	// present in two completely unrelated JS bundles (a public npm
	// package on a public CDN, and a separate site's support portal) --
	// there every keyword is immediately followed by a closing quote/
	// comma, never whitespace then a table name then "(", so requiring
	// that shape rejects both while still matching the existing
	// true-positive test below (and any real dump, which always has a
	// column list in parens right after the table name, and a VALUES
	// list right after the insert target). The 1000-char gap (RE2's own
	// max repeat count) between the two clauses is the same bound the
	// old bare-proximity version already used.
	{"SQL database dump", regexp.MustCompile(`(?is)CREATE TABLE\b(?:\s+IF NOT EXISTS)?\s+[\x60"\[]?[\w.]+[\x60"\]]?\s*\(.{0,1000}?INSERT INTO\b\s+[\x60"\[]?[\w.]+[\x60"\]]?.{0,300}?VALUES\s*\(`), 0, nil, false},
	{"htpasswd password hash", regexp.MustCompile(`(?m)^[^:\s]+:((?:\$(?:apr1|2a|2b|2y)\$|\{SHA\})\S*)`), 1, htpasswdHashValid, false},
	// Requires the matching END footer too, not just the BEGIN header --
	// found live (2026-09-23 audit): a header-only match fires on ANY page
	// that merely quotes "-----BEGIN RSA PRIVATE KEY-----" as example/
	// documentation text (a tutorial, a "how to generate a key" blog post),
	// misreporting a confirmed exposed private key with zero real key
	// material present. The lazy `.*?` between them is safe against an
	// unrelated, much-later END marker on a long page without needing an
	// explicit distance bound: Go's RE2 engine runs in linear time (no
	// backtracking blowup risk the way this pattern would have on a
	// backtracking regex engine), and `.*?` still only ever matches up to
	// the FIRST END marker found, not the last.
	// The content between the markers is now its own capture group
	// (valueGroup=1, validated by privateKeyContentValid) -- found in
	// the 2026-10-19 codebase audit: the lazy `.*?` above accepts
	// ANYTHING between BEGIN/END, including a tutorial's own prose
	// ("...paste your key here, it will look something like this...")
	// between two real marker lines, which the END-footer requirement
	// alone (2026-09-23) doesn't rule out -- requiring the content
	// itself to actually be base64-shaped (what real PEM key material
	// always is, and prose never coincidentally is) closes that gap.
	{"private key material", regexp.MustCompile(`(?s)-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----(.*?)-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`), 1, privateKeyContentValid, false},
	// Every prefix below is a vendor-enforced, fixed-format token shape
	// that is NEVER legitimately client-visible or public (unlike, say,
	// a Google Maps API key, which is routinely embedded in public JS by
	// design -- see secretscan's own doc comment for why that one is
	// deliberately handled separately, at an honest lower confidence,
	// instead of here). Each one found live/well-documented as a real
	// leaked-secret shape in bug bounty reports, not guessed at.
	{"live API token/secret", regexp.MustCompile(`\b(?:sk_live_[0-9a-zA-Z]{10,}|rk_live_[0-9a-zA-Z]{10,}|ghp_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{60,}|xox[baprs]-[0-9A-Za-z-]{10,}|SG\.[0-9A-Za-z_\-]{16,}\.[0-9A-Za-z_\-]{16,}|npm_[0-9A-Za-z]{30,})\b`), 0, nil, false},
	// A Slack incoming webhook URL is itself the full credential -- no
	// separate "key" to leak, anyone who has this URL can post into the
	// channel it's bound to (spam/spoofing/phishing risk), so the URL
	// shape alone is the finding.
	{"Slack incoming webhook URL", regexp.MustCompile(`https://hooks\.slack\.com/services/T[0-9A-Za-z]{6,}/B[0-9A-Za-z]{6,}/([0-9A-Za-z]{16,})`), 1, slackWebhookTokenValid, false},
}

// ClassifySensitiveContent inspects a fetched response body for content
// that is genuinely secret-shaped, so a "this path is reachable" finding
// can honestly be upgraded to a confirmed, actively-verified exploit --
// real credential/config material read back, not a guess based on status
// code or path name alone. Returns ok=false (never guessed) if nothing
// matched.
func ClassifySensitiveContent(body string) (m SensitiveContentMatch, ok bool) {
	for _, c := range sensitiveContentChecks {
		if c.valueGroup == 0 {
			if loc := c.re.FindStringIndex(body); loc != nil {
				return SensitiveContentMatch{Kind: c.kind, Snippet: truncateSnippet(body[loc[0]:loc[1]]), Unconfirmed: c.unconfirmed}, true
			}
			continue
		}
		// This check validates its captured value -- scan every
		// occurrence (not just the first) for one whose actual value
		// passes validate, so one placeholder/template line
		// (MAIL_PASSWORD=null, aws_access_key_id=YOUR_KEY_HERE)
		// doesn't hide a real secret elsewhere in the same file.
		for _, loc := range c.re.FindAllStringSubmatchIndex(body, -1) {
			value := body[loc[2*c.valueGroup]:loc[2*c.valueGroup+1]]
			if !c.validate(value) {
				continue
			}
			// Unconfirmed was never propagated here -- harmless while
			// this was the valueGroup==0 branch's own field alone (every
			// check combining valueGroup>0 with unconfirmed==true would
			// have silently been reported as fully confirmed instead),
			// found while wiring a validate function onto the one check
			// that needs both (AWS access key ID, 2026-10-19).
			return SensitiveContentMatch{Kind: c.kind, Snippet: truncateSnippet(body[loc[0]:loc[1]]), Unconfirmed: c.unconfirmed}, true
		}
	}
	return SensitiveContentMatch{}, false
}

func truncateSnippet(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}
