package blindsqli

import (
	"context"
	"fmt"
	"regexp"
)

// sqlErrorSignature is one database engine's own, unambiguous error
// message wire format -- unlike a generic "an error occurred" page,
// these phrasings only ever come from a genuine SQL parser/driver,
// which is what makes matching one trustworthy evidence on its own
// (see testErrorBasedSQLi's own controls for the one residual risk this
// alone can't rule out: a WAF/input validator that blocks ANY quote
// character outright, regardless of whether it actually breaks SQL
// syntax).
type sqlErrorSignature struct {
	engine  string
	pattern *regexp.Regexp
}

var sqlErrorSignatures = []sqlErrorSignature{
	{"MySQL/MariaDB", regexp.MustCompile(`(?i)you have an error in your sql syntax|warning:\s*mysql_|mysqlsyntaxerrorexception|check the manual that corresponds to your mysql server version|valid mysql result|mysqli_sql_exception`)},
	{"PostgreSQL", regexp.MustCompile(`(?i)pg_query\(\)\s*:|postgresql query failed|syntax error at or near|unterminated quoted string|org\.postgresql\.util\.psqlexception`)},
	{"Microsoft SQL Server", regexp.MustCompile(`(?i)unclosed quotation mark after the character string|incorrect syntax near|microsoft (sql native client|odbc sql server driver)|\[sql server\]|system\.data\.sqlclient\.sqlexception`)},
	{"Oracle", regexp.MustCompile(`(?i)ora-\d{5}|quoted string not properly terminated|oracle\.jdbc`)},
	{"SQLite", regexp.MustCompile(`(?i)sqlite3?::(query|exec)|sqlite_error|near "[^"]*":\s*syntax error|unrecognized token:`)},
}

// matchSQLError reports the first database engine whose own,
// unmistakable error-message wire format appears in body.
func matchSQLError(body string) (engine string, ok bool) {
	for _, sig := range sqlErrorSignatures {
		if sig.pattern.MatchString(body) {
			return sig.engine, true
		}
	}
	return "", false
}

// errorProbe is one syntax-breaking payload, paired with a "closed"
// control that restores valid SQL syntax using the SAME special
// character(s) -- if the control ALSO triggers the identical error,
// that error isn't proof of real SQL-context breakage, just evidence
// that a WAF/input validator rejects the character itself regardless
// of syntactic validity.
type errorProbe struct {
	name       string
	breakVal   string // appended to original -- deliberately breaks SQL syntax if reached unescaped
	controlVal string // appended to original -- restores valid syntax using the same character(s)
}

var errorProbes = []errorProbe{
	{"single-quote", "'", "''"},
	{"double-quote", "\"", "\"\""},
}

// testErrorBasedSQLi tries each probes entry against original: a
// finding requires (a) the untouched baseline did NOT already show this
// error (rules out a pre-existing error page), (b) the break payload's
// error reproduces on a second, independent request (rules out a
// one-off transient app error), and (c) the syntactically-VALID control
// payload (same character(s), but balanced) does NOT trigger the same
// error (rules out a generic WAF/validator blocking the character
// itself rather than genuine SQL-context breakage). All three
// conditions must hold before this is treated as confirmed. probes is
// parameterized (rather than always using the package-level
// errorProbes) purely so wafbypass.go's obfuscated fallback can reuse
// this exact same confirmation logic unmodified with a different
// payload set -- see its own doc comment.
func testErrorBasedSQLi(ctx context.Context, f fetcher, original, label, findingURL string, probes []errorProbe, onAttempt func(string)) (Finding, bool) {
	_, baseBody, _, err := f(ctx, original)
	if err != nil {
		return Finding{}, false
	}
	if _, already := matchSQLError(baseBody); already {
		return Finding{}, false // this error text appears even for the untouched original -- not caused by us
	}

	for _, ep := range probes {
		if ctx.Err() != nil {
			return Finding{}, false
		}
		if onAttempt != nil {
			onAttempt(fmt.Sprintf("trying error-based SQLi (%s break) in %s", ep.name, label))
		}
		breakPayload := original + ep.breakVal
		_, breakBody, breakRaw, err := f(ctx, breakPayload)
		if err != nil {
			continue
		}
		engine, ok := matchSQLError(breakBody)
		if !ok {
			continue
		}

		// Reproduce on a second, independent request before trusting this.
		_, breakBody2, _, err := f(ctx, breakPayload)
		if err != nil {
			continue
		}
		if engine2, ok2 := matchSQLError(breakBody2); !ok2 || engine2 != engine {
			continue // didn't reproduce identically -- treat as a fluke
		}

		// Negative control: the same character(s), but forming valid SQL
		// syntax again, must NOT trigger the identical error.
		controlPayload := original + ep.controlVal
		if _, controlBody, _, err := f(ctx, controlPayload); err == nil {
			if controlEngine, controlOK := matchSQLError(controlBody); controlOK && controlEngine == engine {
				continue // the syntactically-valid control also errored -- a blanket character filter, not real SQL-context breakage
			}
		}

		return Finding{
			Title: "Error-based SQL injection confirmed via " + label, Severity: SeverityHigh, Exploited: true,
			Description: fmt.Sprintf("Appending an unbalanced %s to %s's value produced a genuine %s error message, "+
				"reproduced on a second independent request, while the untouched original request and a syntactically-"+
				"valid control payload using the same character(s) did NOT produce this error -- ruling out both a "+
				"pre-existing error page and a generic character-blocking WAF/validator. The backend passes this value "+
				"into a SQL query without safely escaping it.",
				ep.name, label, engine),
			Evidence: fmt.Sprintf("payload: %q -> %s error; control: %q -> no error", breakPayload, engine, controlPayload),
			URL:      findingURL, RawRequest: breakRaw,
		}, true
	}
	return Finding{}, false
}
