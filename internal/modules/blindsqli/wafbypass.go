package blindsqli

import (
	"context"
	"fmt"
)

// This file is blindsqli's counterpart to sqlmap.go's own WAF-evasion
// tamper-script fallback (see that file's doc comment, ~line 113-130):
// if the plain error-based, boolean-blind, and time-based techniques
// all fail to confirm an injection point, one more round is tried with
// obfuscated/WAF-bypass-style variants of the error-based and time-
// based payloads, using the SAME confirmation functions (unmodified --
// see testErrorBasedSQLi/timingBlindSQLiProbe's own doc comments) so
// obfuscation only ever changes WHICH payload text is sent, never what
// counts as a confirmed finding. Only attempted as a last resort, after
// every plain technique already failed -- never instead of them, and
// never loosening any of their existing anti-false-positive discipline
// (reproduction-on-a-second-request, the error-based control-payload
// check, the timing technique's baseline-variance/proportional-scaling
// rounds all still apply exactly as before).
//
// Deliberately does NOT add an obfuscated variant of the boolean-blind
// TRUE/FALSE/baseline technique (blindsqli.go's own `contexts` loop):
// that technique's payloads are just "AND (1=1)"/"AND (1=2)"-shaped
// boolean conditions with no SQL keyword or fixed literal a naive
// signature-based WAF would obviously pattern-match on the way it
// would "SLEEP("/a raw quote character -- there's no well-documented,
// non-speculative obfuscation gap to close here the way there
// genuinely is for the other two techniques.
//
// Two real, well-documented technique families are used, matching
// exactly what a genuine WAF-bypass cheatsheet (PortSwigger's SQL
// injection WAF-bypass documentation, OWASP, and this project's own
// sqlmap.go wafTamperScripts, which cite the identical technique
// families for the same reason) recommends:
//
//  1. Double-URL-encoding (obfuscatedErrorProbes): the error-based
//     technique fundamentally needs a raw quote CHARACTER to reach the
//     database to break SQL syntax -- there's no keyword or whitespace
//     to obfuscate around, so comment-insertion doesn't apply here.
//     Instead, this package's own fetcher applies its normal single
//     url.Values.Encode() pass on top of the LITERAL TEXT "%27"/"%22"
//     below, producing "%2527"/"%2522" on the wire. A WAF/validator
//     that decodes a request's percent-encoding exactly ONCE before
//     inspecting it sees only the literal text "%27" -- not a real
//     quote -- and never matches its own quote-blocking rule; if the
//     application (or a reverse-proxy layer in front of it) decodes
//     AGAIN before building the SQL query, the real quote character
//     reaches the database after all. This is honestly a conditional
//     technique (it only works on a double-decoding stack), which is
//     exactly why it's a last-resort fallback, not a first attempt --
//     but because testErrorBasedSQLi's own confirmation function is
//     reused completely unmodified (same required real SQL error
//     signature, same reproduction-on-a-second-request check, same
//     "control payload must not also error" check), a stack where this
//     technique doesn't apply simply confirms nothing here either,
//     never a false positive.
//
//  2. Inline-comment-as-whitespace (obfuscatedTimingConditions /
//     obfuscatedMssqlStackedTimingSuffix): every literal space in the
//     time-based payload is replaced with MySQL/MSSQL's own inline
//     comment syntax (/**/), the exact same space2comment technique
//     sqlmap's own tamper script (see sqlmap.go's wafTamperScripts)
//     uses -- reimplemented by hand here since this package's time-
//     based technique is a raw HTTP check, not a sqlmap invocation. A
//     naive WAF/filter matching a keyword-adjacent-to-whitespace
//     pattern (e.g. "SLEEP(" or "WAITFOR" preceded by a literal space)
//     never sees one; the database's own parser treats /**/ as
//     whitespace either way, so a genuinely vulnerable target's query
//     still executes identically and the timing technique's full
//     proportional-scaling confirmation discipline still applies
//     unchanged.
var obfuscatedErrorProbes = []errorProbe{
	{"double-URL-encoded single-quote", "%27", "%27%27"},
	{"double-URL-encoded double-quote", "%22", "%22%22"},
}

var obfuscatedTimingConditions = []timingCondition{
	{"MySQL/MariaDB (comment-obfuscated)", func(s int) string { return fmt.Sprintf("/**/SLEEP(%d)/**/=/**/0", s) }},
	{"PostgreSQL (comment-obfuscated)", func(s int) string { return fmt.Sprintf("(SELECT/**/1/**/FROM/**/PG_SLEEP(%d))=1", s) }},
}

// obfuscatedMssqlStackedTimingSuffix mirrors mssqlStackedTimingSuffix
// with every space replaced by /**/ -- see this file's own doc comment.
func obfuscatedMssqlStackedTimingSuffix(seconds int) string {
	return fmt.Sprintf(";/**/WAITFOR/**/DELAY/**/'0:0:%d'--", seconds)
}

// testObfuscatedFallback tries the obfuscated error-based technique,
// then the obfuscated time-based technique, against original -- only
// ever called once every plain technique has already failed to confirm
// anything for this injection point (see testInjectionPoint). A
// confirmed finding here has its Description annotated to say so
// explicitly, so a report reader understands this required bypassing
// an apparent filter, not that the target was trivially vulnerable.
func testObfuscatedFallback(ctx context.Context, f fetcher, original, label, findingURL string, onAttempt func(string)) (Finding, bool) {
	if onAttempt != nil {
		onAttempt("no plain payload confirmed anything in " + label + " -- retrying with WAF-bypass-style obfuscated payloads (double-URL-encoding, comment-obfuscated whitespace) before giving up")
	}

	if finding, ok := testErrorBasedSQLi(ctx, f, original, label, findingURL, obfuscatedErrorProbes, onAttempt); ok {
		return annotateObfuscatedFinding(finding), true
	}

	if finding, ok := timingBlindSQLiProbe(ctx, f, original, label, findingURL, sqlSleepSeconds, sqlMinTimingGap, sqlBaselineVarianceFloor, obfuscatedTimingConditions, obfuscatedMssqlStackedTimingSuffix, onAttempt); ok {
		return annotateObfuscatedFinding(finding), true
	}

	return Finding{}, false
}

func annotateObfuscatedFinding(finding Finding) Finding {
	finding.Description += " Every plain (unobfuscated) payload was tried first and confirmed nothing -- this finding " +
		"only confirmed once a WAF-bypass-style obfuscated payload (double-URL-encoding and/or comment-obfuscated " +
		"whitespace, defeating a naive signature-based filter) was tried instead, which strongly suggests a WAF or " +
		"input filter sits in front of this application."
	return finding
}
