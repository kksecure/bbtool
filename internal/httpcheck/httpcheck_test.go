package httpcheck

import (
	"strings"
	"testing"
)

// TestGroupSimilarCounts_CatchesNearDuplicateWildcardPage locks in the
// fix for a real live false negative (2026-09-19, gdc-tech.com's root
// domain): a wildcard SPA-shell route returned the same large page for
// almost every fuzzed path, each truncated to the exact same 16384-byte
// read limit but differing by a short echoed-path snippet near the top
// -- an exact-byte-hash comparison hashed every one of them to a
// DIFFERENT signature and let them all through as distinct hits.
func TestGroupSimilarCounts_CatchesNearDuplicateWildcardPage(t *testing.T) {
	tail := strings.Repeat("x", 16000)
	bodies := []string{
		"<html><head><link rel=canonical href=/admin></head>" + tail,
		"<html><head><link rel=canonical href=/login></head>" + tail,
		"<html><head><link rel=canonical href=/settings></head>" + tail,
	}
	lengths := make([]int, len(bodies))
	for i, b := range bodies {
		lengths[i] = len(b)
	}
	counts := GroupSimilarCounts(lengths, bodies)
	for i, c := range counts {
		if c < 2 {
			t.Errorf("body %d: expected it grouped with the others (count >= 2), got %d", i, c)
		}
	}
}

// TestGroupSimilarCounts_KeepsDistinctShortPagesSeparate locks in the
// fix for the regression the first version of this function introduced:
// a pure length-tolerance comparison wrongly merged several short,
// completely unrelated curated-sensitive-path responses (a phpinfo()
// page, an Apache server-status page, a Spring actuator/env JSON blob)
// that happen to land within a few bytes of each other by coincidence.
// TestSharesTemplateWith_DistinctMiddleContentInLargeSharedChromeNotMerged
// locks in the fix for a heavily templated CMS site: two genuinely
// distinct, real pages share a large common header+footer (enough on
// its own to clear sharedTemplateCoverage, the old, only, rule), but
// their actual per-page content in the middle is completely different,
// non-trivial, real data -- these must NOT be merged as "just a shared
// template" the way the old pure-coverage rule would have.
func TestSharesTemplateWith_DistinctMiddleContentInLargeSharedChromeNotMerged(t *testing.T) {
	header := "<html><head><title>Shop</title></head><body><nav>" + strings.Repeat("Home|Products|Cart|Account|", 15) + "</nav><div class=\"content\">"
	footer := "</div><footer>" + strings.Repeat("Copyright 2026 Example Shop. ", 15) + "</footer></body></html>"

	mid1 := "Order #A1002: iPhone 15 Pro Max, Qty 1, Total $1299.00, Status: Shipped via FedEx, ETA Sept 30th"
	mid2 := "Support Ticket #T5521: customer reports a login failure on the mobile app, Priority High, Assigned to Dana"

	b1 := header + mid1 + footer
	b2 := header + mid2 + footer

	shorter := len(b1)
	if len(b2) < shorter {
		shorter = len(b2)
	}
	covered := commonPrefixLen(b1, b2) + commonSuffixLen(b1, b2)
	if float64(covered) < sharedTemplateCoverage*float64(shorter) {
		t.Fatalf("test fixture doesn't clear the old coverage threshold (covered=%d shorter=%d) -- adjust the fixture", covered, shorter)
	}

	if sharesTemplateWith(len(b1), b1, len(b2), b2) {
		t.Error("expected genuinely distinct middle content to NOT be merged as a shared template, even with a large shared header/footer that alone clears the old 70% coverage threshold")
	}
}

// TestSharesTemplateWith_ShortEmbeddedTokenDiffStillMerged proves the
// fix above didn't regress the original, narrower case it was built
// for: the same page template with only a SHORT embedded value (a path,
// a token) changed in the middle must still be treated as shared.
func TestSharesTemplateWith_ShortEmbeddedTokenDiffStillMerged(t *testing.T) {
	tail := strings.Repeat("x", 16000)
	b1 := "<html><head><link rel=canonical href=/admin></head>" + tail
	b2 := "<html><head><link rel=canonical href=/login></head>" + tail
	if !sharesTemplateWith(len(b1), b1, len(b2), b2) {
		t.Error("expected a short embedded-value difference in an otherwise identical page to still be treated as a shared template")
	}
}

func TestGroupSimilarCounts_KeepsDistinctShortPagesSeparate(t *testing.T) {
	bodies := []string{
		"<html><head><title>phpinfo()</title></head><body>PHP Version 8.2.1</body></html>",
		"Apache Server Status for cpanel.example.com\nCurrent Time: Tuesday, 08-Sep-2026 00:00:00 UTC",
		`{"activeProfiles":[],"propertySources":[{"name":"systemProperties","properties":{}}]}`,
	}
	lengths := make([]int, len(bodies))
	for i, b := range bodies {
		lengths[i] = len(b)
	}
	counts := GroupSimilarCounts(lengths, bodies)
	for i, c := range counts {
		if c != 1 {
			t.Errorf("body %d: expected it to stay ungrouped (count 1), got %d", i, c)
		}
	}
}

// TestLooksLikeBlockPage_RecognizesPythonHTTPServerDesyncErrorPage locks
// in a real live false positive (2026-10-19, the real Intigriti
// "Halloween Store" challenge): under bbtool's own concurrent request
// load, a connection-reuse desync on the target's Python http.server-
// family backend let one request's own body bleed into the next
// request's own line on the same kept-alive connection, producing this
// EXACT raw error page (captured verbatim). blindsqli's boolean-oracle
// read this 501 (appearing only for some concurrent requests) as a
// genuine TRUE-vs-FALSE content split and "extracted" a garbage
// database-version string from pure connection noise -- not a real SQL
// injection. This is not a WAF denial, but the same practical
// consequence: not real application content, must never be trusted as
// a genuine differential-oracle signal.
func TestLooksLikeBlockPage_RecognizesPythonHTTPServerDesyncErrorPage(t *testing.T) {
	body := `<!DOCTYPE HTML>
<html lang="en">
    <head>
        <meta charset="utf-8">
        <title>Error response</title>
    </head>
    <body>
        <h1>Error response</h1>
        <p>Error code: 501</p>
        <p>Message: Unsupported method ('{"email":"test1@test.com"}GET').</p>
        <p>Error code explanation: 501 - Server does not support this operation.</p>
    </body>
</html>`
	if !LooksLikeBlockPage(body) {
		t.Error("expected the Python http.server connection-desync error page to be recognized as not-real-application-content")
	}
}
