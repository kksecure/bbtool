// Package deserialization passively looks for byte-signatures of the
// three serialization formats most commonly abused for insecure-
// deserialization RCE (Java's native serialization, PHP's serialize()
// format, and .NET's BinaryFormatter/ViewState) inside page content,
// cookie values, and hidden-form-field values already fetched for
// other checks.
//
// This is deliberately signature detection only, not exploitation:
// actually proving an insecure-deserialization RCE needs a gadget
// chain specific to whatever library versions are on the target's
// classpath (ysoserial and friends), which is both destructive to
// attempt blindly and far outside what static content-matching can
// ever establish safely. A signature match here means "this looks
// like serialized data was sent to or received from the client, worth
// a manual look with the right gadget-chain tooling for this stack" --
// never a confirmed finding.
package deserialization

import (
	"fmt"
	"regexp"
)

const (
	SeverityInfo = "info"
	SeverityLow  = "low"
)

// Finding is one observation from this package. Exploited is always
// false from DetectSignatures (passive signature matching only proves
// serialized-shaped bytes were seen, never that deserialization
// actually occurs) -- only ProbeJBossInvoker's active check ever sets
// it true.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

var (
	// javaBase64Re matches the base64 encoding of Java's native
	// serialization magic bytes (0xAC 0xED 0x00 0x05), which always
	// starts "rO0AB" in base64 regardless of what follows -- a highly
	// distinctive prefix with essentially no false-positive rate.
	javaBase64Re = regexp.MustCompile(`\brO0AB[A-Za-z0-9+/_\-]{10,}={0,2}`)

	// phpSerializedRe matches PHP's serialize() output shape: a type
	// tag (O=object, a=array, s=string, i=int, b=bool, d=double)
	// followed by a colon-delimited length/value, e.g. O:8:"stdClass"
	// or a:2:{i:0;s:3:"foo". Requires the object/array forms (the ones
	// that actually matter for a gadget chain) rather than the bare
	// scalar forms, which are too generic (a lone "i:5;" is common
	// noise) to flag on their own.
	phpSerializedRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(O:\d+:"[^"]+";?|a:\d+:\{)`)

	// dotnetBinFormatterB64Re matches the base64 encoding of .NET's
	// BinaryFormatter header magic bytes (00 01 00 00 00), which
	// starts "AAEAAAD" in base64 -- the classic ysoserial.net/
	// ViewState-deserialization signature.
	dotnetBinFormatterB64Re = regexp.MustCompile(`\bAAEAAAD[A-Za-z0-9+/_\-]{10,}={0,2}`)

	// viewStateRe matches a raw ASP.NET __VIEWSTATE hidden-field value
	// (also base64, but distinguishable by the field name it's always
	// carried in rather than its own byte content, since a MAC'd/
	// encrypted ViewState's plaintext bytes don't otherwise stand out).
	viewStateRe = regexp.MustCompile(`(?i)name=["']__VIEWSTATE["'][^>]*value=["']([^"']{20,})["']`)
)

// DetectSignatures scans content (a page body, script body, or cookie
// value) for the signatures above and returns one Finding per distinct
// match. kind describes where content came from (e.g. "page body",
// "cookie", "response") for the finding's description.
func DetectSignatures(content, sourceURL, kind, rawReq string) []Finding {
	var out []Finding
	seen := map[string]bool{}
	add := func(format, evidence string) {
		key := format + ":" + evidence
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, Finding{
			Title:    "Possible " + format + " serialized data in " + kind,
			Severity: SeverityLow,
			Description: fmt.Sprintf(
				"Content matching the byte-signature of %s serialized data was found in this %s. This is a passive "+
					"signature match, not a confirmed vulnerability -- exploiting insecure deserialization requires a "+
					"gadget chain specific to the libraries on the target's classpath/runtime, which isn't something "+
					"static content-matching can prove. Worth a manual look with stack-appropriate tooling (e.g. "+
					"ysoserial for Java/.NET) to see whether this value is ever deserialized untrusted.",
				format, kind),
			Evidence: truncate(evidence, 200),
			URL:      sourceURL, RawRequest: rawReq,
		})
	}

	for _, m := range javaBase64Re.FindAllString(content, -1) {
		add("Java", m)
	}
	for _, m := range phpSerializedRe.FindAllStringSubmatch(content, -1) {
		add("PHP", m[1])
	}
	for _, m := range dotnetBinFormatterB64Re.FindAllString(content, -1) {
		add(".NET BinaryFormatter", m)
	}
	for _, m := range viewStateRe.FindAllStringSubmatch(content, -1) {
		// __VIEWSTATE is only worth flagging if MAC validation looks
		// disabled/absent -- but that's not visible from the value
		// alone, so this is reported at info (not low, unlike the
		// others) purely as an FYI that ViewState is in use at all.
		out = append(out, Finding{
			Title:    "ASP.NET __VIEWSTATE field present",
			Severity: SeverityInfo,
			Description: "This page carries a __VIEWSTATE hidden field. If ViewState MAC validation (or encryption) is " +
				"disabled or its key is otherwise recoverable, this can be a deserialization RCE vector (the classic " +
				"ysoserial.net ViewState attack) -- worth checking manually whether MAC validation is actually enforced " +
				"(e.g. via a tampered-value request returning a MAC-failure error rather than being silently accepted).",
			Evidence: truncate(m[1], 200),
			URL:      sourceURL, RawRequest: rawReq,
		})
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
