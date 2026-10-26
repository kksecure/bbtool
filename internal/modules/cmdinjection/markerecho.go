package cmdinjection

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
)

// randomOperands picks two random 4-digit integers for the arithmetic
// marker technique below. 4 digits each keeps the resulting product
// (7-8 decimal digits, ~1M-100M) astronomically unlikely to appear by
// coincidence anywhere in an ordinary HTTP response, the same
// collision-safety margin this project's other random-marker
// techniques rely on, while staying comfortably inside every shell's
// (and cmd.exe's SET /A) native integer range.
func randomOperands() (a, b int) {
	pick := func() int {
		n, err := rand.Int(rand.Reader, big.NewInt(9000))
		if err != nil {
			return 1234 // crypto/rand failure is effectively unreachable; a fixed fallback just keeps the check running
		}
		return 1000 + int(n.Int64())
	}
	return pick(), pick()
}

// arithmeticMarker builds the Unix shell-arithmetic expression to
// inject ("$((a*b))") and the decimal string of its product -- the
// value that appears in the response ONLY if a real shell actually
// evaluates the expression. Replaces the old approach of injecting a
// literal random string and then trying to strip every possible way a
// non-vulnerable app might reflect that same literal text back
// (raw, URL-encoded, HTML-escaped two different ways, alphanumeric-
// stripped, JS-unicode-escaped, JSON-control-escaped,
// encodeURIComponent-escaped -- each one found live against a
// different real target, always one step behind the next new
// encoding). No text-encoding of "a*b" -- however the app happens to
// reflect it -- ever produces the digits of their PRODUCT; only real
// command execution does. That closes the whole bug class at once
// instead of patching it one encoding at a time.
func arithmeticMarker() (expr, expected string) {
	a, b := randomOperands()
	return fmt.Sprintf("$((%d*%d))", a, b), strconv.Itoa(a * b)
}

// windowsArithmeticSnippet builds a self-contained cmd.exe SET /A +
// ECHO sequence and the decimal string of its product, for the two
// Windows-specific templates below (cmd.exe has no $(( )) syntax of
// its own). caretObfuscate additionally splits the "set"/"echo"
// keywords with no-op caret escapes, for the WAF-bypass variant.
func windowsArithmeticSnippet(caretObfuscate bool) (snippet, expected string) {
	a, b := randomOperands()
	expected = strconv.Itoa(a * b)
	varName := fmt.Sprintf("r%d", 10+(a%80))
	setWord, echoWord := "set", "echo"
	if caretObfuscate {
		setWord, echoWord = "s^e^t", "e^c^h^o"
	}
	snippet = fmt.Sprintf("%s /a %s=%d*%d&%s %%%s%%", setWord, varName, a, b, echoWord, varName)
	return snippet, expected
}

// exprArithmetic builds a POSIX `expr` arithmetic invocation ("expr A
// \* B") and its expected product, exactly like arithmeticMarker's
// "$((A*B))" -- except expr needs none of $, (, ), or ` at all, only
// digits/spaces/a backslash-escaped *. See minimalSeparatorPayloads in
// wafbypass.go for why that specific character set matters: a filter
// that strips $/(/)/` (a real, documented shape -- not invented for
// this check) silently mangles arithmeticMarker's own "$((A*B))" into
// nonsense, while this survives untouched.
func exprArithmetic() (expr, expected string) {
	a, b := randomOperands()
	return fmt.Sprintf(`expr %d \* %d`, a, b), strconv.Itoa(a * b)
}

// windowsBareArithmetic builds a standalone "set /a A*B" invocation --
// cmd.exe's SET /A, given a bare expression with no "VAR=" assignment,
// evaluates AND PRINTS the result directly to stdout on its own, with
// no second ECHO command (and so no internal &/; separator between two
// commands) needed at all -- unlike windowsArithmeticSnippet, whose
// "VAR=A*B&echo %VAR%" shape depends on that internal &, which the same
// filter minimalSeparatorPayloads exists for also strips.
func windowsBareArithmetic() (snippet, expected string) {
	a, b := randomOperands()
	return fmt.Sprintf("set /a %d*%d", a, b), strconv.Itoa(a * b)
}

// arithmeticConfirmed reports whether expected (the decimal product a
// real shell would print) shows up verbatim in body. Unlike the old
// string-marker technique, this needs no reflection-stripping at all:
// payload only ever contains the two OPERANDS as separate digit
// groups (split apart by "*", "$", "((", "))", or, for the Windows
// snippet, "=", "&", "%"), so no raw/encoded/stripped copy of payload
// can ever contain the PRODUCT's own digit sequence -- only genuine
// command execution produces that. The payload-substring guard below
// is a defensive belt-and-braces check, not the load-bearing part of
// this fix.
//
// baselineBody additionally excludes a match already present in the
// UNTOUCHED page -- the random 7-8 digit product makes pure-chance
// collision astronomically unlikely, but ambient/cached page content
// (a tracking ID, an order/invoice number, anything numeric a CDN or
// output cache serves identically across requests) could still
// coincidentally already contain it, the same ambient-content risk
// ssti/wafbypass.go's own tryPayloadFamilies guards against for its
// own marker (found live there, 2026-10-04, help.slice.bank.in) --
// ported here (2026-10-19 codebase audit) for the identical reason,
// not because a live incident was found in THIS package specifically.
func arithmeticConfirmed(body, expected, payload, baselineBody string) bool {
	if expected == "" || strings.Contains(payload, expected) {
		return false
	}
	if baselineBody != "" && strings.Contains(baselineBody, expected) {
		return false
	}
	return strings.Contains(body, expected)
}

func readBody(resp *http.Response) string {
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return ""
	}
	return string(body)
}

// markerEchoPayloads are shell-metacharacter injection attempts that,
// if the server passes the parameter into a shell command unsanitized,
// make that command ALSO run `echo` with the injected arithmetic
// expression -- covering the common separator/substitution syntaxes
// across Linux shells (sh/bash). `%s` is replaced with a fresh
// "$((a*b))" expression each attempt.
var markerEchoPayloads = []string{
	"; echo %s ;",
	"| echo %s",
	"`echo %s`",
	"$(echo %s)",
	"&& echo %s",
	"|| echo %s",
	"\n echo %s",
}

// windowsMarkerEchoPayloads are cmd.exe's own separator syntaxes; %s
// is replaced with a full "set /a VAR=a*b&echo %VAR%" snippet (built
// by windowsArithmeticSnippet) rather than a bare expression, since
// cmd.exe has no inline arithmetic-expansion syntax of its own.
var windowsMarkerEchoPayloads = []string{
	"& %s &",
	"| %s &",
}

// testMarkerEcho tries every markerEchoPayloads/windowsMarkerEchoPayloads
// entry (with a fresh random operand pair each time, appended to the
// SAME baseline-looking value so a normal value is still present
// alongside the injection -- many real injection points parse/
// validate the field before passing it to the shell, and a pure-
// payload value with no legitimate-looking prefix is more likely to be
// rejected outright), checking whether the expected product appears in
// the response body.
func testMarkerEcho(ctx context.Context, paramName, pageURL string, get fetchFunc, baselineBody string) *Finding {
	for _, tmpl := range markerEchoPayloads {
		if ctx.Err() != nil {
			return nil
		}
		expr, expected := arithmeticMarker()
		payload := "test" + fmt.Sprintf(tmpl, expr)
		if f := tryMarkerEchoPayload(get, paramName, pageURL, payload, expected, "", baselineBody); f != nil {
			return f
		}
	}
	for _, tmpl := range windowsMarkerEchoPayloads {
		if ctx.Err() != nil {
			return nil
		}
		snippet, expected := windowsArithmeticSnippet(false)
		payload := "test" + fmt.Sprintf(tmpl, snippet)
		if f := tryMarkerEchoPayload(get, paramName, pageURL, payload, expected, "", baselineBody); f != nil {
			return f
		}
	}
	return nil
}

func tryMarkerEchoPayload(get fetchFunc, paramName, pageURL, payload, expected, titleSuffix, baselineBody string) *Finding {
	body, _, rawReq, err := get(payload)
	if err != nil {
		return nil
	}
	if !arithmeticConfirmed(body, expected, payload, baselineBody) {
		return nil
	}
	return &Finding{
		Title:    "OS command injection confirmed in parameter " + paramName + titleSuffix,
		Severity: SeverityCritical, Exploited: true,
		Description: fmt.Sprintf("Setting parameter %q to a value containing %q made the server run a real shell "+
			"arithmetic expression, and the response contained %q -- the exact product of the two injected operands, "+
			"a value that only appears in the response if a real shell actually evaluated it (no reflection or "+
			"re-encoding of the injected text could ever produce it by coincidence). The server passes this "+
			"parameter into a shell command unsanitized, and injected shell metacharacters let an attacker run "+
			"arbitrary commands with the same privileges as the server process.",
			paramName, payload, expected),
		Evidence: fmt.Sprintf("%s=%s -> response contained %q (computed product, not a literal marker)", paramName, payload, expected),
		URL:      pageURL, RawRequest: rawReq,
	}
}
