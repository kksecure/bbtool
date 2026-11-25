// Package sqlmap wraps the real `sqlmap` binary to actually exploit an
// already-confirmed SQL injection point -- not detect one (that's
// blindsqli's job, entirely in Go, no external binary needed) but go
// further: independently re-prove the injection and extract the real
// backend DBMS name/version banner plus the current database name and
// current database user. This is the "hand-to-hand exploitation"
// button's first concrete instance: bbtool's own checks prove a
// parameter is injectable, sqlmap (the real, industry-standard tool
// this project deliberately doesn't try to reimplement) proves what
// that injection can actually reach.
//
// Deliberately never dumps application data: --current-db/--current-
// user/--banner are real, unambiguous proof a working injection reaches
// the live database (there is no stronger or weaker way to fake
// "current_user() returned the database's own real name"), without
// ever touching a single row of the target's actual data. This is a
// permanent, critical rule for this package, not a tunable default --
// see Run's own doc comment for why.
package sqlmap

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
	"bbtool/internal/procutil"
)

// ErrNotInstalled is returned when the sqlmap binary isn't on PATH.
var ErrNotInstalled = fmt.Errorf("sqlmap: binary not found on PATH")

// Available reports whether the sqlmap binary is installed.
func Available() bool {
	_, err := exec.LookPath("sqlmap")
	return err == nil
}

// runTimeout bounds one sqlmap invocation -- a real remote target with
// network latency can legitimately take a couple of minutes across up
// to 5 injection techniques; this is generous but not unbounded, the
// same reasoning every other external-binary wrapper in this project
// (wpscan, nuclei) already applies via its own timeout/context handling.
// Deliberately shorter than before now that a real data --dump (which
// could take much longer against a large table) is never attempted.
// Confirmed live: a normal --level=2 --risk=1 run (UNION column probing
// included) against a real target took ~1.5-2 minutes end to end, which
// left too little headroom on a slower/more loaded run -- widened from
// 3 to 5 minutes so a run that's simply a bit slower (target latency,
// bbtool itself busy running other scan modules concurrently) doesn't
// get killed by this budget alone. Run calls this TWICE in sequence in
// the worst case (plain attempt, then the WAF-tamper retry), each with
// its own independent 5-minute budget.
const runTimeout = 5 * time.Minute

// Result is what one sqlmap run against a single, already-confirmed
// injection point found.
type Result struct {
	// Injectable is true when sqlmap itself confirmed the injection
	// point (independently of whatever originally flagged it to
	// bbtool) -- sqlmap's own, much deeper technique/payload catalog
	// re-proves it rather than just trusting the caller's claim.
	Injectable bool
	DBMS       string
	Banner     string
	// CurrentDB/CurrentUser are the real, live values sqlmap's
	// --current-db/--current-user retrieved through the confirmed
	// injection -- concrete proof the injection reaches the actual
	// database, without ever reading a row of real application data.
	CurrentDB   string
	CurrentUser string
	// Transcript is sqlmap's own relevant output (the injection-point
	// summary, DBMS/banner/current-db/current-user), captured close to
	// verbatim starting from the point sqlmap confirms the injection --
	// shown as-is so a person can see exactly how the exploit worked,
	// not a lossy paraphrase of it.
	Transcript string
}

var (
	dbmsRe        = regexp.MustCompile(`(?m)^back-end DBMS:\s*(.+)$`)
	bannerRe      = regexp.MustCompile(`(?m)^banner:\s*'([^']*)'`)
	currentDBRe   = regexp.MustCompile(`(?m)^current database:\s*'([^']*)'`)
	currentUserRe = regexp.MustCompile(`(?m)^current user:\s*'([^']*)'`)
	// criticalOrErrorLineRe matches sqlmap's own fatal-condition log
	// convention -- almost everything sqlmap ever reports, including
	// the real reason for a fatal failure, goes to STDOUT under one of
	// these tags, never to stderr (confirmed live: a real failed run
	// against produccionvegetalunrc.org came back with a completely
	// empty stderr and a useless bare "exit status 1"). See
	// extractFailureReason's own doc comment.
	criticalOrErrorLineRe = regexp.MustCompile(`\[(?:CRITICAL|ERROR)\]`)
)

// maxFailureTailLines bounds the fallback "last output" excerpt
// extractFailureReason falls back to when sqlmap's output contains no
// recognizable CRITICAL/ERROR line and stderr is also empty -- still
// far more actionable than a bare exit code, without dumping an entire
// multi-hundred-line run transcript into one finding's description.
const maxFailureTailLines = 8

// extractFailureReason picks the most useful explanation available for
// why a sqlmap run failed (non-zero exit, injection never confirmed),
// given its FULL stdout (every line, regardless of whether the
// injection was ever confirmed) and stderr. Pure and independently
// testable on purpose -- this is exactly the logic that was previously
// missing, which let a real failure surface as nothing but
// "exit status 1 [stderr: ]" with sqlmap's own actual explanation
// (always printed to stdout, per sqlmap's own logging convention)
// silently discarded because the caller only ever captured output
// AFTER an injection point was confirmed -- a failure that happens
// before that point is reached had nothing captured at all.
//
// Preference order: every CRITICAL/ERROR-tagged stdout line (sqlmap's
// own convention for a fatal condition -- e.g. "unable to connect to
// the target URL", "target URL content is not stable") is the most
// direct answer when present; stderr next (a real, if rare, case where
// the failure is bbtool's own process-launch/Python-runtime problem
// rather than sqlmap's own logic); finally the tail of whatever sqlmap
// did print, when neither of those exists, which is still far more
// actionable than nothing.
func extractFailureReason(fullStdout, stderr string) string {
	var flagged []string
	for _, line := range strings.Split(fullStdout, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && criticalOrErrorLineRe.MatchString(line) {
			flagged = append(flagged, line)
		}
	}
	if len(flagged) > 0 {
		return strings.Join(flagged, " | ")
	}
	if s := strings.TrimSpace(stderr); s != "" {
		return "stderr: " + s
	}
	lines := strings.Split(strings.TrimSpace(fullStdout), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return "sqlmap produced no output at all before failing"
	}
	if len(lines) > maxFailureTailLines {
		lines = lines[len(lines)-maxFailureTailLines:]
	}
	return "last output: " + strings.Join(lines, " | ")
}

// sanitizedProbeValue replaces an already-tainted parameter value
// before handing a request to sqlmap (see stripTaintedValue) -- plain
// alphanumeric, none of the characters (quotes, comments, boolean/SQL
// keywords) sqlmap's own tainted-parameter heuristic looks for, so
// sqlmap sees an ordinary baseline value it can safely build its own
// payloads on top of, the same shape a real browsing session's value
// would have.
const sanitizedProbeValue = "1"

var contentLengthHeaderRe = regexp.MustCompile(`(?i)^(Content-Length:\s*)\d+$`)

// stripTaintedValue resets paramName's value inside rawRequest (in the
// request line's query string and/or a form-urlencoded body) to
// sanitizedProbeValue before rawRequest is ever handed to sqlmap.
//
// blindsqli's own captured RawRequest is, by definition, the exact
// request that PROVED the injection -- meaning paramName's value in it
// already IS the confirming payload (e.g. a bare "'"). Feeding that
// as-is to sqlmap via -r trips sqlmap's own tainted-parameter safety
// check ("it appears that you have provided tainted parameter
// values... are you really sure that you want to continue?"), and
// --batch answers that specific prompt's own bracketed default, which
// is "N" -- sqlmap aborts immediately without ever trying a single
// payload of its own, reporting nothing more than a bare non-zero exit.
// Confirmed live against a real injectable target: the unmodified
// request hit this exact prompt and aborted every time; resetting the
// value first let sqlmap run its full technique catalog normally and
// reach real, independently-confirmed database access.
//
// Content-Length is recomputed when the body's byte length changes --
// required, not optional: a stale Content-Length would make sqlmap (or
// the target server) misparse where the body ends.
func stripTaintedValue(rawRequest, paramName string) string {
	sep := "\r\n\r\n"
	head, body, hasBody := strings.Cut(rawRequest, sep)
	if !hasBody {
		sep = "\n\n"
		head, body, hasBody = strings.Cut(rawRequest, sep)
	}
	if !hasBody {
		return replaceParamValue(rawRequest, paramName)
	}

	newHead := replaceParamValue(head, paramName)
	newBody := replaceParamValue(body, paramName)
	if newBody != body {
		newHead = rewriteContentLength(newHead, len(newBody))
	}
	return newHead + sep + newBody
}

// rewriteContentLength rewrites the Content-Length header
// line (if present) to newLen -- line-oriented rather than a single
// whole-string regex so it never accidentally matches anything outside
// that one header line.
func rewriteContentLength(head string, newLen int) string {
	lines := strings.Split(head, "\r\n")
	splitOnCRLF := strings.Contains(head, "\r\n")
	if !splitOnCRLF {
		lines = strings.Split(head, "\n")
	}
	for i, line := range lines {
		if contentLengthHeaderRe.MatchString(line) {
			lines[i] = contentLengthHeaderRe.ReplaceAllString(line, "${1}"+strconv.Itoa(newLen))
		}
	}
	if splitOnCRLF {
		return strings.Join(lines, "\r\n")
	}
	return strings.Join(lines, "\n")
}

// replaceParamValue replaces paramName's value (the text after
// "paramName=" up to the next "&", whitespace, or end of line) with
// sanitizedProbeValue, wherever it appears at the start of s or right
// after a "?"/"&" -- covers both a GET request line's query string and
// a form-urlencoded body's first-or-later field. Stops at whitespace,
// not just "&"/CR/LF: a request-line match ("GET /?id=1 HTTP/1.1")
// must never swallow the trailing " HTTP/1.1" as part of the value --
// a real query-string value never contains a literal, unencoded space.
func replaceParamValue(s, paramName string) string {
	re := regexp.MustCompile(`(^|[?&])(` + regexp.QuoteMeta(paramName) + `)=[^&\s]*`)
	return re.ReplaceAllString(s, "${1}${2}="+sanitizedProbeValue)
}

// authFailureRe matches sqlmap's own wording for a request that got
// rejected as unauthenticated/unauthorized (a plain HTTP 401, or the
// "not authorized" phrasing sqlmap itself logs for one) -- as opposed
// to every OTHER reason a run can fail (connection refused, WAF block,
// genuinely not injectable), which should never trigger a relogin
// retry.
var authFailureRe = regexp.MustCompile(`(?i)not authorized|\(401\)|unauthorized`)

// LooksLikeAuthFailure reports whether err (as returned by Run) looks
// like the captured request's own session had gone stale by the time
// sqlmap actually replayed it, rather than any other failure reason.
// Found live (2026-10-07, OWASP Juice Shop): authharden's own
// logout-invalidation test (runAuthHardenTests, deliberately the LAST
// authenticated check for a host) real-logs-out the session that a
// blindsqli finding's own RawRequest had captured minutes earlier --
// by the time this package's own Run call actually replays that frozen
// request, the session it carries is already dead, and sqlmap (quite
// reasonably) reports the resulting 401 as a failure rather than ever
// reaching its own injection tests. The caller is expected to log back
// in and retry once with ReplaceCookies when this returns true -- the
// underlying injection is very likely still real, nothing here says
// otherwise.
func LooksLikeAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	return authFailureRe.MatchString(err.Error())
}

// cookieHeaderRe matches a request's own "Cookie:" header NAME+VALUE
// only, stopping before the line's own \r\n or \n terminator (never
// consuming it) -- found live while testing ReplaceCookies: an earlier
// `.*$` version matched through to right before the \n but still
// consumed the line's own trailing \r as part of "anything", so
// replacing it with a \r-less replacement string silently turned every
// "\r\n" in the request into a bare "\n". Matching only non-CR/LF
// characters sidesteps the whole CRLF-vs-LF question entirely: the
// terminator is never part of the match, so it's never at risk of
// being dropped or duplicated by the replacement.
var cookieHeaderRe = regexp.MustCompile(`(?im)^Cookie:[ \t]*[^\r\n]*`)

// ReplaceCookies rewrites rawRequest's own "Cookie:" header to carry
// cookies instead of whatever session it was originally captured
// with -- see LooksLikeAuthFailure's own doc comment for why a captured
// request's session can go stale between the moment it was captured
// and the moment this package actually replays it. A request with no
// Cookie header at all gets one inserted right after its request line,
// rather than silently doing nothing (a captured request that proved
// injectable unauthenticated wouldn't have had one to begin with, but
// still cleanly supports being pointed at a fresh authenticated session
// if the caller has one). ok is false only when rawRequest has no
// request line at all to insert after (never expected in practice --
// Run itself already rejects an empty rawRequest before this could ever
// be reached).
func ReplaceCookies(rawRequest string, cookies []*http.Cookie) (string, bool) {
	if len(cookies) == 0 {
		return rawRequest, true
	}
	pairs := make([]string, 0, len(cookies))
	for _, c := range cookies {
		pairs = append(pairs, c.Name+"="+c.Value)
	}
	cookieLine := "Cookie: " + strings.Join(pairs, "; ")

	if cookieHeaderRe.MatchString(rawRequest) {
		return cookieHeaderRe.ReplaceAllString(rawRequest, cookieLine), true
	}

	// No existing Cookie header -- insert one right after the request
	// line (the first line), matching whichever line ending the
	// request already uses.
	nl := "\n"
	if strings.Contains(rawRequest, "\r\n") {
		nl = "\r\n"
	}
	firstLine, rest, found := strings.Cut(rawRequest, nl)
	if !found {
		return rawRequest, false
	}
	return firstLine + nl + cookieLine + nl + rest, true
}

// DescribeResult turns a Run outcome into the standard title/severity/
// description/evidence/exploited tuple bbtool always reports for a
// hand-to-hand sqlmap exploitation attempt -- shared by every caller
// (the manual HtoH-E button and the automatic per-finding trigger fired
// the moment blindsqli confirms an injection) so the wording and
// severity logic live in exactly one place and never drift apart.
func DescribeResult(res Result, err error) (title, severity, description, evidence string, exploited bool) {
	if err != nil {
		return "Hand-to-hand exploitation attempted, sqlmap reported an error",
			"info", "sqlmap: " + err.Error(), "", false
	}
	if !res.Injectable {
		return "Hand-to-hand exploitation attempted: sqlmap could not independently confirm this injection",
			"info",
			"sqlmap ran its own full technique/payload catalog against this parameter but did not confirm it as injectable. " +
				"This doesn't necessarily mean the original finding was wrong -- verify manually.",
			"", false
	}

	desc := fmt.Sprintf("sqlmap independently confirmed this SQL injection point. Back-end DBMS: %s.", nonEmptyOr(res.DBMS, "unknown"))
	// A real current-db/current-user value is the strongest evidence
	// tier this package ever produces -- proof the injection reaches
	// live database state, without ever reading a row of real
	// application data (see the package's own doc comment for why a
	// full --dump is never attempted). Rated the same way a real data
	// extraction used to be: unambiguous, independently-confirmed
	// database access.
	if res.CurrentDB != "" || res.CurrentUser != "" {
		if res.CurrentDB != "" {
			desc += fmt.Sprintf(" Current database: %s.", res.CurrentDB)
		}
		if res.CurrentUser != "" {
			desc += fmt.Sprintf(" Current database user: %s.", res.CurrentUser)
		}
		return "Hand-to-hand exploit: sqlmap confirmed SQL injection with real database access",
			"critical", desc, res.Transcript, true
	}
	return "Hand-to-hand exploit: sqlmap confirmed SQL injection", "high", desc, res.Transcript, true
}

func nonEmptyOr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

// Run invokes the real sqlmap binary against rawRequest -- the exact
// captured request that already proved paramName is injectable (see
// blindsqli), written to a temp file for sqlmap's own -r flag, which
// loads a complete request (method, headers, cookies, body) rather
// than a bare URL bbtool would have to reconstruct itself, and is
// therefore more faithful to what actually proved injectable in the
// first place (an authenticated page's session cookie, a POST body
// field, etc.).
//
// useHTTPS MUST be set correctly (from the original finding's own
// URL scheme) -- confirmed directly against sqlmap's own source
// (lib/core/common.py's parseRequestFile): a plain -r request file
// with no scheme markers and a Host header with no explicit port (the
// normal case for a standard-port target either way) is parsed as
// plain http://host:80 by default, regardless of what the target
// actually used. --force-ssl is the flag that fixes this -- omitting
// it would silently send every HTTPS finding's exploitation attempt to
// the wrong scheme/port entirely. A non-default port already present
// in the captured Host header (e.g. "target.com:8443") is preserved
// correctly either way -- only the scheme needs this explicit push.
//
// Flags are deliberately bounded and conservative, confirmed by real
// runs against a genuinely vulnerable local test server before this
// was written (not guessed at): --level=2 --risk=1 (never risk=3 --
// that unlocks heavier, more dangerous payloads this project doesn't
// use anywhere else either). CRITICAL, permanent rule: this package
// NEVER passes --dump or any other data-extraction flag -- only
// --banner --current-db --current-user, which prove the injection
// reaches the live database (real DBMS/current database name/current
// user) without ever reading a row of the target's actual application
// data. This is deliberate and must never be "improved" back into a
// data dump: proof of reach is enough, and dumping real data is a real
// line this project doesn't cross automatically, on every scan, for
// every confirmed injection. --batch --non-interactive make the run
// fully unattended (confirmed: --batch alone answers every "[Y/n]"
// prompt sqlmap raises during a real run; --non-interactive
// additionally suppresses a Windows-only "Press Enter to continue"
// prompt sqlmap raises on any exit path).
//
// If the first attempt doesn't confirm the injection, Run automatically
// retries ONCE with a curated set of sqlmap's own WAF-evasion tamper
// scripts (see wafTamperScripts below) -- a real, non-guessed
// implementation of the generic "WAF bypass" techniques (space/comment
// obfuscation, keyword case randomization, operator rewriting): rather
// than reimplementing those tricks by hand, this uses sqlmap's own
// vetted scripts for exactly that purpose. Only tried as a fallback
// (never on the first, already-usually-sufficient attempt) to keep the
// common case fast and the request shape as close to blindsqli's
// already-confirmed one as possible.
// trueStatusCode is the HTTP status code the caller's OWN oracle
// already proved means "true" (0 when not known/applicable) -- see
// blindsqli.Finding.TrueStatusCode's own doc comment for why this
// matters: sqlmap's default page-comparison is a fuzzy diff over the
// full response BODY, which a login endpoint whose response embeds a
// fresh per-request token (a JWT's "iat" claim, a CSRF nonce, ...)
// defeats outright -- sqlmap sees "heavily dynamic content" and falls
// back to a weaker text-only comparison that can miss an injection
// this project's own module already confirmed by status code alone.
// Passing --code hands sqlmap the exact same, already-proven signal
// instead of making it rediscover one from scratch.
//
// booleanBlindOnly restricts sqlmap to ONLY its boolean-based blind
// technique (--technique=B) -- true whenever the caller's own oracle
// (blindsqli's entire confirmation path: every Finding this project's
// blindsqli package produces is, structurally, a status/length-based
// true-vs-false split, never anything else) already proved the
// injection this way. Once ANY technique is confirmed, sqlmap uses
// THAT SAME technique for --banner/--current-db/--current-user
// extraction regardless -- restricting away from auto-discovering
// OTHER techniques costs nothing there, but saves sqlmap from also
// trying its own heavier discovery probes (error-based, UNION column-
// count, time-based, stacked queries) that bbtool never asked for and
// doesn't need. Found live (2026-10-09, OWASP Juice Shop): sqlmap's
// own "SQLite > 2.0 AND time-based blind (heavy query)" probe --
// tried automatically AFTER already confirming boolean-based blind
// injectable moments earlier, purely as further discovery -- sends a
// deliberately expensive RANDOMBLOB-based query that OOM-crashed the
// target mid-run, losing the banner/db/user extraction this specific
// run would otherwise have completed.
func Run(ctx context.Context, rawRequest, paramName string, useHTTPS bool, trueStatusCode int, booleanBlindOnly bool, onEvent func(string)) (Result, error) {
	if !Available() {
		return Result{}, ErrNotInstalled
	}
	if strings.TrimSpace(rawRequest) == "" {
		return Result{}, fmt.Errorf("sqlmap: no raw request to test against")
	}
	if strings.TrimSpace(paramName) == "" {
		return Result{}, fmt.Errorf("sqlmap: no parameter name to target")
	}
	rawRequest = stripTaintedValue(rawRequest, paramName)

	var baseExtraArgs []string
	if booleanBlindOnly {
		baseExtraArgs = append(baseExtraArgs, "--technique=B")
	}
	if trueStatusCode > 0 {
		// --skip-waf alongside --code: sqlmap's own WAF/IPS heuristic
		// (checkWaf in its controller/checks.py) is a SEPARATE ratio-
		// based comparison --code does nothing to stabilize -- the same
		// volatile-body target that needs --code to begin with can just
		// as easily trip a false "protected by some kind of WAF/IPS"
		// verdict from that unrelated check, for the identical root
		// cause (confirmed live: reproducing the real Juice Shop
		// failure against a synthetic volatile-body server tripped
		// exactly this heuristic). Safe to skip unconditionally in this
		// branch specifically: bbtool is calling sqlmap to re-confirm/
		// extract from an injection its OWN blindsqli module already
		// independently proved by status code, not asking sqlmap to
		// discover anything from scratch -- there is nothing for the
		// WAF heuristic to usefully protect this particular run from.
		baseExtraArgs = append(baseExtraArgs, fmt.Sprintf("--code=%d", trueStatusCode), "--skip-waf")
	}

	res, err := runOnce(ctx, rawRequest, paramName, useHTTPS, baseExtraArgs, onEvent)
	if err != nil {
		return res, err
	}
	if res.Injectable {
		return res, nil
	}

	if onEvent != nil {
		onEvent("plain attempt did not confirm the injection -- retrying once with WAF-evasion tamper scripts (" + strings.Join(wafTamperScripts, ",") + ")")
	}
	tamperArgs := append(append([]string(nil), baseExtraArgs...), "--tamper="+strings.Join(wafTamperScripts, ","))
	tamperRes, tamperErr := runOnce(ctx, rawRequest, paramName, useHTTPS, tamperArgs, onEvent)
	if tamperErr != nil || !tamperRes.Injectable {
		// The plain attempt's result (even if also not injectable) is
		// the more informative one to return -- its Transcript, if any,
		// reflects the unmodified request; never silently prefer an
		// error over a real (if negative) result.
		if tamperErr == nil {
			return tamperRes, nil
		}
		return res, err
	}
	return tamperRes, nil
}

// wafTamperScripts are sqlmap's own official tamper scripts (confirmed
// present in the installed sqlmap's tamper/ directory, and confirmed by
// a real run to still detect a genuine injection with them enabled)
// used as a WAF-evasion fallback -- deliberately only obfuscation-style
// scripts that change HOW a payload is encoded, never ones that change
// WHAT it does: space2comment (spaces -> inline comments, defeats
// naive whitespace filtering), charencode (URL-encodes characters),
// between (rewrites > comparisons as NOT BETWEEN, defeats keyword
// blacklists), randomcase (randomizes SQL keyword casing, defeats
// case-sensitive blacklists).
var wafTamperScripts = []string{"space2comment", "charencode", "between", "randomcase"}

func runOnce(ctx context.Context, rawRequest, paramName string, useHTTPS bool, extraArgs []string, onEvent func(string)) (Result, error) {
	tmp, err := os.CreateTemp("", "bbtool-sqlmap-req-*.txt")
	if err != nil {
		return Result{}, fmt.Errorf("sqlmap: writing request file: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(rawRequest); err != nil {
		tmp.Close()
		return Result{}, fmt.Errorf("sqlmap: writing request file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return Result{}, fmt.Errorf("sqlmap: writing request file: %w", err)
	}

	// sqlmap caches injection-point results per target under its own
	// session directory -- confirmed keyed by HOSTNAME ONLY, not
	// host+port (two different local test servers both on 127.0.0.1, at
	// different ports, shared one cached session -- discovered live
	// while validating this package's own tests: a second run resumed
	// and reported the FIRST server's stale extracted data as if it
	// came from the second). Worse, this isn't just a stale-past-run
	// risk: two hand-to-hand exploit attempts against the same real
	// host running concurrently would share -- and could corrupt -- the
	// same session directory. --output-dir gives every single Run call
	// its own throwaway directory, making that impossible regardless of
	// hostname collision or concurrency; --flush-session is kept too as
	// a second, defense-in-depth guard.
	outDir, err := os.MkdirTemp("", "bbtool-sqlmap-out-*")
	if err != nil {
		return Result{}, fmt.Errorf("sqlmap: creating output directory: %w", err)
	}
	defer os.RemoveAll(outDir)

	runCtx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	args := []string{
		"-r", tmp.Name(),
		"-p", paramName,
		"--batch", "--non-interactive",
		"--banner", "--current-db", "--current-user",
		"--level=2", "--risk=1",
		"--flush-session",
		"--output-dir", outDir,
		// Found live (2026-10-08, OWASP Juice Shop): a real,
		// independently-confirmed boolean-blind SQLi in the login
		// endpoint's own email field, where the FALSE half of the
		// oracle is a genuine HTTP 401 (not 200-with-different-body)
		// -- confirmed directly (bypassing bbtool entirely): the
		// exact same request alternates 200/401 in lockstep with the
		// injected condition's own truth value, with NO cookie/session
		// involved at all (a fresh, anonymous curl request shows the
		// identical pattern). sqlmap's own engine treats ANY 401 it
		// receives as a fatal "not authorized" transport error and
		// aborts the entire run instead of using it as the
		// comparison data point it actually is here -- its own log
		// output names the fix directly ("try to rerun by providing
		// a valid value for option '--ignore-code'"). This is NOT a
		// substitute for the auth-failure relogin-retry in scan.go's
		// triggerAutoSqlmap (a genuinely dead/expired session is a
		// different root cause this doesn't address, and that retry
		// stays in place for it) -- it fixes the OTHER, now
		// confirmed-common shape where the 401 IS the oracle signal.
		// Safe unconditionally: a target that 401s EVERY request
		// regardless of payload (a real, hard auth wall) still gives
		// sqlmap's own true/false comparison nothing to tell apart
		// -- ignoring 401 as a fatal abort reason never fabricates a
		// difference that isn't really there.
		"--ignore-code=401",
	}
	if useHTTPS {
		args = append(args, "--force-ssl")
	}
	if proxyURL := httpproxy.ToolProxyURL(runCtx, "sqlmap"); proxyURL != "" {
		args = append(args, "--proxy", proxyURL)
	}
	// Honor the scan-wide request-rate cap (scope MaxRPS): sqlmap runs in
	// its own process outside Go's http stack, so the Transport limiter
	// can't throttle it -- pin it to a single thread and a per-request
	// delay of 1/rps seconds so its request rate stays at or under the cap.
	// 0 (no cap) leaves sqlmap at its own defaults. Added before extraArgs
	// so an explicit caller override still wins.
	if rps := ratelimit.RPS(runCtx); rps > 0 {
		args = append(args, "--threads=1", fmt.Sprintf("--delay=%.3f", 1.0/float64(rps)))
	}
	args = append(args, extraArgs...)

	commandLine := "sqlmap " + strings.Join(args, " ")
	if onEvent != nil {
		onEvent("starting sqlmap against the confirmed injection point (parameter " + paramName + ")")
		onEvent("sqlmap command: " + commandLine)
	}
	cmd := exec.CommandContext(runCtx, "sqlmap", args...)
	procutil.KillTree(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return Result{}, fmt.Errorf("sqlmap: stdout pipe: %w", err)
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return Result{}, fmt.Errorf("sqlmap: start: %w", err)
	}

	var transcript strings.Builder
	var fullOutput strings.Builder
	capturing := false
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		// Captured unconditionally, regardless of whether an injection
		// point was ever confirmed -- see extractFailureReason's own
		// doc comment for why this exists: a failure that happens
		// before confirmation used to have NOTHING captured at all,
		// discarding sqlmap's own real explanation for the failure.
		fullOutput.WriteString(line)
		fullOutput.WriteString("\n")

		// Real-time progress for the caller -- sqlmap's own [INFO]/
		// [WARNING]/[CRITICAL]/[ERROR] lines, the same heartbeat-style
		// visibility wpscan/nuclei's own onEvent callbacks already give
		// this project.
		if onEvent != nil && (strings.Contains(trimmed, "[INFO]") || strings.Contains(trimmed, "[WARNING]") ||
			strings.Contains(trimmed, "[CRITICAL]") || strings.Contains(trimmed, "[ERROR]")) {
			onEvent(trimmed)
		}

		// Capture everything from the injection-point confirmation
		// onward -- this is the real "how it worked" transcript, not
		// sqlmap's own startup banner/legal-disclaimer noise before it.
		if !capturing && (strings.Contains(trimmed, "identified the following injection point") ||
			strings.Contains(trimmed, "the following injection point(s) from stored session")) {
			capturing = true
		}
		if capturing {
			transcript.WriteString(line)
			transcript.WriteString("\n")
		}
	}
	scanErr := scanner.Err()

	waitErr := cmd.Wait()
	if runCtx.Err() != nil {
		return Result{}, runCtx.Err()
	}

	out := strings.TrimSpace(transcript.String())
	res := Result{Injectable: capturing, Transcript: out}
	if m := dbmsRe.FindStringSubmatch(out); m != nil {
		res.DBMS = strings.TrimSpace(m[1])
	}
	if m := bannerRe.FindStringSubmatch(out); m != nil {
		res.Banner = m[1]
	}
	if m := currentDBRe.FindStringSubmatch(out); m != nil {
		res.CurrentDB = m[1]
	}
	if m := currentUserRe.FindStringSubmatch(out); m != nil {
		res.CurrentUser = m[1]
	}

	if waitErr != nil && !res.Injectable {
		reason := extractFailureReason(fullOutput.String(), stderrBuf.String())
		if scanErr != nil {
			reason = fmt.Sprintf("%s (also failed reading sqlmap's output: %v)", reason, scanErr)
		}
		return res, fmt.Errorf("sqlmap: %w -- %s", waitErr, reason)
	}
	// sqlmap running in --batch mode exits 0 (a normal, clean finish --
	// no waitErr at all) even after hitting a hard "not authorized
	// (401)" mid-run: it just logs the CRITICAL line, marks this
	// technique/parameter as not confirmed, and moves on to exhaust the
	// rest of its catalog before finishing. Found live (2026-10-07,
	// OWASP Juice Shop): a real, independently-confirmed boolean-blind
	// SQLi against the login endpoint's email field -- both the plain
	// AND the WAF-tamper-retry attempt hit this exact 401 (the captured
	// session really had gone stale), yet neither ever produced a Go
	// error, because waitErr stayed nil both times. Run's own caller-
	// facing auth-failure-triggered relogin+retry (see scan.go's
	// triggerAutoSqlmap) can only ever fire off a non-nil error here --
	// without this, that relogin logic was unreachable dead code for
	// exactly the failure shape it was built to handle. Checked
	// independently of waitErr/res.Injectable's own outcome: this is a
	// correctness signal about what actually happened during the run,
	// not a substitute for the exit-code-based failure path above.
	if !res.Injectable && authFailureRe.MatchString(fullOutput.String()) {
		reason := extractFailureReason(fullOutput.String(), stderrBuf.String())
		return res, fmt.Errorf("sqlmap: %s", reason)
	}
	return res, nil
}
