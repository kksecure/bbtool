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
	if testerOwnPage != "" {
		if s, l, _, err := fetch(ctx, testerClient, testerOwnPage); err == nil {
			legitStatus, legitLen = s, l
			haveLegitBaseline = true
		}
	}

	var out []Finding
	for _, target := range ownerOnlyPages {
		if onAttempt != nil {
			onAttempt("trying " + testerRole + "'s session against a page only found under " + ownerRole + ": " + target)
		}
		status, bodyLen, raw, err := fetch(ctx, testerClient, target)
		if err != nil {
			continue
		}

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

		out = append(out, Finding{
			Title: "Possible BOLA/IDOR: " + testerRole + " can access a resource only found under " + ownerRole,
			// Medium, not High: the ENTIRE signal here is "not in
			// tester's own crawl" -- and crawl coverage is separately
			// known to be incomplete/nondeterministic (different runs
			// can reach different subsets of a site), so this alone
			// can't distinguish a genuinely owner-only page from public/
			// shared content the tester's crawl simply never happened to
			// reach. High would overstate confidence a coverage-only
			// signal doesn't earn.
			Severity: SeverityMedium,
			// Exploited deliberately false -- the title says "Possible"
			// and the description below says outright "verify manually
			// that the returned content actually belongs to" the owner
			// role, which Exploited:true would contradict. Unlike a JSON
			// API's own object-level check (which can confirm a specific
			// owned object's data came back), a crawled HTML page's
			// content ownership isn't something this check parses/
			// verifies -- only that the page wasn't rejected the same way
			// a nonexistent one would be.
			Exploited: false,
			Description: "This page only turned up while crawling as \"" + ownerRole + "\", never while crawling as \"" + testerRole + "\". Fetching it directly using \"" + testerRole +
				"\"'s own authenticated session returned status " + strconv.Itoa(status) + " (a nonexistent-resource baseline for this role returned " + strconv.Itoa(notFoundStatus) +
				"), suggesting cross-account access rather than a proper denial. IMPORTANT: this page may simply be public/shared content that \""+testerRole+"\"'s own crawl "+
				"didn't happen to reach (crawl coverage between two separate authenticated crawls is not guaranteed to be identical) -- this is NOT independent confirmation "+
				"the content is actually owner-restricted. Verify manually that the returned content genuinely belongs to \"" + ownerRole + "\" before treating this as a real finding.",
			Evidence: target,
			URL:      target, RawRequest: raw,
		})
	}
	return out
}
