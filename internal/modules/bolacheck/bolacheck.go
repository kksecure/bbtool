// Package bolacheck tests for Broken Object Level Authorization (BOLA,
// commonly called IDOR): whether a session authenticated as one role
// can reach a resource that only turned up in a different role's
// authenticated crawl. This needs two or more real logins at
// different privilege levels on the same host -- there's no way to
// find this class of bug with a single account, since "is this
// specific resource mine or someone else's" isn't something a scanner
// can know without actually holding two identities to compare.
//
// The check deliberately doesn't try to guess or swap object IDs in a
// URL (fragile across differing URL shapes, and easy to get wrong).
// Instead: each role's own authenticated crawl already produced a
// page list; any URL that showed up for role A but never for role B
// is treated as "looks private to A", and role B's own session is
// used to fetch it directly. Whether that counts as a bypass is
// judged against two baselines captured from role B's own session --
// a definitely-nonexistent URL (what "not found/denied" looks like for
// B) and a page B's own crawl already reached (what "legitimate
// access" looks like for B) -- the same baseline-comparison approach
// used elsewhere in this project (jwtscan, uploadtest), so a result is
// never guessed at.
package bolacheck

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"bbtool/internal/rawreq"
)

const (
	SeverityInfo   = "info"
	SeverityLow    = "low"
	SeverityMedium = "medium"
	SeverityHigh   = "high"
)

// Finding is one observation or confirmed result from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// OwnerOnlyPages returns the URLs present in ownerPages but not in
// testerPages -- the candidate set of "looks private to the owner
// role" resources worth cross-testing with the tester role's session.
// Comparison is exact-URL, deliberately including the query string:
// two URLs differing only by a resource-ID query param (exactly the
// case this check exists to catch) must NOT be treated as "the same
// page both roles already reach".
func OwnerOnlyPages(ownerPages, testerPages []string) []string {
	seen := make(map[string]bool, len(testerPages))
	for _, p := range testerPages {
		seen[p] = true
	}
	var out []string
	dedupe := map[string]bool{}
	for _, p := range ownerPages {
		if seen[p] || dedupe[p] {
			continue
		}
		dedupe[p] = true
		out = append(out, p)
	}
	return out
}

func newClient() *http.Client {
	return &http.Client{Timeout: 15 * time.Second}
}

func randomMarker() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func fetch(ctx context.Context, client *http.Client, targetURL string) (status int, bodyLen int, rawReq string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, 0, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, len(body), rawreq.Capture(req), nil
}

func closeEnough(a, b int) bool {
	if b == 0 {
		return a == 0
	}
	diff := a - b
	if diff < 0 {
		diff = -diff
	}
	return float64(diff) <= 0.1*float64(b)
}

// TestCrossAccess tries every URL in ownerOnlyPages (a set already
// computed by OwnerOnlyPages) using testerClient, judging each against
// two baselines captured from testerClient itself: a definitely-
// nonexistent URL under baseHost, and testerOwnPage (a page tester's
// own crawl already reached). ownerRole/testerRole are free-text
// labels used only in the finding text.
func TestCrossAccess(ctx context.Context, testerClient *http.Client, baseHost, testerOwnPage, ownerRole, testerRole string, ownerOnlyPages []string, onAttempt func(string)) []Finding {
	notFoundStatus, notFoundLen, _, err := fetch(ctx, testerClient, strings.TrimRight(baseHost, "/")+"/bbtool-bola-notfound-"+randomMarker())
	if err != nil {
		return []Finding{{Title: "Could not test BOLA cross-access", Severity: SeverityInfo,
			Description: "Capturing a not-found baseline for role \"" + testerRole + "\" at " + baseHost + " failed: " + err.Error(), URL: baseHost}}
	}
	var legitStatus, legitLen int
	var haveLegitBaseline bool
	// testerBaseBody is the tester's own authenticated page content --
	// captured here (not just its length) so the content-ownership proof
	// below can exclude any PII that's the tester's own or a sitewide
	// constant (a support@ footer, the logged-in user's own email on
	// their own dashboard) from being mistaken for leaked foreign data.
	var testerBaseBody string
	if testerOwnPage != "" {
		if s, b, _, err := fetchBody(ctx, testerClient, testerOwnPage); err == nil {
			legitStatus, legitLen = s, len(b)
			testerBaseBody = b
			haveLegitBaseline = true
		}
	}

	var out []Finding
	for _, target := range ownerOnlyPages {
		if onAttempt != nil {
			onAttempt("trying " + testerRole + "'s session against a page only found under " + ownerRole + ": " + target)
		}
		status, body, raw, err := fetchBody(ctx, testerClient, target)
		if err != nil {
			continue
		}
		bodyLen := len(body)

		matchesNotFound := status == notFoundStatus && closeEnough(bodyLen, notFoundLen)
		if matchesNotFound {
			continue // rejected the same way a nonexistent resource is -- not a bypass, and not worth a "tried, nothing found" finding per URL (would be noisy across every private page correctly protected)
		}

		looksLegit := status >= 200 && status < 300
		if haveLegitBaseline && legitStatus == notFoundStatus && closeEnough(legitLen, notFoundLen) {
			// tester's own "legit" baseline is itself indistinguishable
			// from not-found at this host -- can't use it to strengthen
			// the signal, fall back to the plain 2xx check above.
		} else if haveLegitBaseline {
			looksLegit = looksLegit && !matchesNotFound
		}

		if !looksLegit {
			continue
		}

		// Content-ownership proof. The checks above only establish that
		// the tester's session wasn't denied the page the way a
		// nonexistent one would be -- not that the returned content
		// actually belongs to the OTHER user. Reuse this package's proven
		// foreign-PII pattern (singleaccountidor.leakedForeignEmail): look
		// in the tester-session body for an email address that is NOT
		// present in the tester's own baseline page. The tester-own-page
		// exclusion is what rules out a same-account echo (the tester's
		// own identity, shown on their own dashboard) and any sitewide
		// constant (a support@ footer that appears on both pages) -- so a
		// surviving match is genuinely foreign, owner-identifying data the
		// tester should never have been able to read. Only attempted when
		// a real tester baseline body exists; without one there's nothing
		// to exclude against and any email would be an unsafe guess, so no
		// finding is emitted (the coverage-only Medium fallback was removed
		// as a false positive).
		//
		// ownIdentity is passed empty: TestCrossAccess's caller (scan.go)
		// doesn't thread the tester's own identity string through to here,
		// so the tester-baseline-body exclusion is the sole same-account
		// guard -- sound in practice because an authenticated dashboard
		// shows its own logged-in user's identity, which is therefore in
		// testerBaseBody and excluded.
		var leaked string
		if haveLegitBaseline && testerBaseBody != "" {
			leaked = leakedForeignEmail(body, testerBaseBody, "")
		}
		if leaked != "" {
			out = append(out, Finding{
				Title:    "BOLA/IDOR: " + testerRole + " can read " + ownerRole + "'s data (foreign identity leaked)",
				Severity: SeverityHigh,
				// Exploited:true is earned here: the returned content was
				// parsed and shown to contain another user's email address
				// that is absent from the tester's own page -- real,
				// differing, owner-owned data, not merely a page the
				// tester's crawl didn't reach. The old coverage-only Medium
				// fallback (a page present only in the owner's crawl, fetched
				// 2xx) was dropped as a false positive; only this confirmed
				// foreign-PII leak is reported.
				Exploited: true,
				Description: "This page only turned up while crawling as \"" + ownerRole + "\", never while crawling as \"" + testerRole +
					"\". Fetching it directly with \"" + testerRole + "\"'s own authenticated session returned status " + strconv.Itoa(status) +
					" AND the body contains an email address (" + leaked + ") that does NOT appear anywhere on \"" + testerRole +
					"\"'s own authenticated page -- i.e. foreign, owner-identifying data. The server returned another user's data to \"" + testerRole +
					"\" without verifying the object belongs to the requesting account. This is independent confirmation of cross-account access, not just a coverage difference.",
				Evidence: "leaked foreign identity " + leaked + " at " + target,
				URL:      target, RawRequest: raw,
			})
			continue
		}

		// No finding beyond the leaked-foreign-PII High above, deliberately.
		// The old Medium branch here fired purely on a coverage difference:
		// a URL that appeared in the owner's crawl but not the tester's, that
		// the tester could then fetch with a non-not-found 2xx. That signal
		// is crawl-nondeterminism, not proof of cross-account access -- two
		// separate authenticated crawls are not guaranteed to reach the same
		// pages, and the page may simply be public/shared content the
		// tester's crawl never happened to hit. Without the parsed foreign
		// identity the High branch confirms, there is no ground truth of an
		// IDOR, so nothing is reported here.
	}
	return out
}
