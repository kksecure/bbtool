package bolacheck

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"bbtool/internal/rawreq"
)

// TestSingleAccountIDEnumeration is TestCrossAccess's single-account
// fallback: TestCrossAccess (and the rest of this package) only ever
// runs when the user has manually configured two or more BOLACredential
// roles for a host -- a real coverage gap, since most scans never set
// that up, meaning BOLA/IDOR testing silently never happens at all
// without it. This check needs no extra configuration: it reuses
// whatever single session the normal authenticated crawl already
// established.
//
// This package's own doc comment explains why a single account was
// originally considered unusable for this class of bug: swapping a
// numeric ID in a URL and getting a different 200 response proves
// nothing on its own -- that's the normal, expected behavior of
// countless resources with no access control at all (a public product
// catalog, a blog post), and guessing "different content means private
// resource" would be exactly the fuzzy, false-positive-prone signal
// this project's standing "no false positives by design" rule (11 past
// incidents of violating it and having to walk it back) forbids.
//
// What a single account CAN prove, concretely: bbtool's own scan
// already knows the logged-in account's own identity (ownIdentity,
// typically its login email). If substituting a nearby ID into a
// candidate URL makes a DIFFERENT, real-looking email address appear in
// the response -- one that is neither bbtool's own account NOR already
// present in the ORIGINAL id's own response (ruling out a sitewide
// support-email footer or similar constant) -- that is concrete,
// independently-verifiable evidence of real cross-account data
// exposure, not a guess. This is exactly how a real single-account
// bug-bounty IDOR report proves itself: "I'm logged in as A, I changed
// the ID, the response shows B's email." If ownIdentity isn't
// email-shaped (a username-only login, say), there is no comparable PII
// signal to check against, so this returns no findings at all rather
// than inventing a weaker heuristic -- reduced coverage over a guess,
// the same tradeoff this project's other TestAPIEndpoint-style checks
// already make explicit (see e.g. nosqli.TestAPIEndpoint's own doc
// comment).
func TestSingleAccountIDEnumeration(ctx context.Context, client *http.Client, ownIdentity string, candidateURLs []string, onAttempt func(string)) []Finding {
	ownIdentity = strings.TrimSpace(ownIdentity)
	if !emailShapedRe.MatchString(ownIdentity) {
		return nil
	}

	var out []Finding
	for _, candidate := range candidateURLs {
		if ctx.Err() != nil {
			return out
		}
		origID, rebuild, ok := extractNumericID(candidate)
		if !ok {
			continue
		}
		baseStatus, baseBody, _, err := fetchBody(ctx, client, candidate)
		if err != nil || baseStatus < 200 || baseStatus >= 300 {
			// No real baseline response to compare a substituted ID
			// against for this candidate.
			continue
		}

		if onAttempt != nil {
			onAttempt("trying nearby ID substitution (single-account IDOR probe) against " + candidate)
		}

		if f := tryNearbyIDs(ctx, client, candidate, origID, rebuild, baseBody, ownIdentity); f != nil {
			out = append(out, *f)
		}
	}
	return out
}

// nearbyIDOffsets bounds the substitute-ID probe to a small, cheap set
// -- this is a lightweight generic signal, not an enumeration sweep.
var nearbyIDOffsets = []int{-1, 1, -2, 2}

func tryNearbyIDs(ctx context.Context, client *http.Client, candidate string, origID int, rebuild func(int) string, baseBody, ownIdentity string) *Finding {
	for _, offset := range nearbyIDOffsets {
		if ctx.Err() != nil {
			return nil
		}
		newID := origID + offset
		if newID < 0 {
			continue
		}
		testURL := rebuild(newID)
		status, body, raw, err := fetchBody(ctx, client, testURL)
		if err != nil || status < 200 || status >= 300 {
			continue
		}
		if body == baseBody {
			continue // nothing new learned -- same content regardless of id
		}

		leaked := leakedForeignEmail(body, baseBody, ownIdentity)
		if leaked == "" {
			continue
		}

		return &Finding{
			Title:     "BOLA/IDOR: cross-account data exposure via ID enumeration",
			Severity:  SeverityHigh,
			Exploited: true,
			Description: fmt.Sprintf("Substituting id %d for %d in %s, using the same already-authenticated session logged in as %q (no second test account "+
				"configured), returned a different, real-looking record containing another user's email address (%s) that was absent from the original id's own "+
				"response -- the server did not verify that this object actually belongs to the logged-in account before returning it.",
				newID, origID, candidate, ownIdentity, leaked),
			Evidence: fmt.Sprintf("id %d -> %d leaked %s", origID, newID, leaked),
			URL:      testURL, RawRequest: raw,
		}
	}
	return nil
}

// emailShapedRe matches an email-address-shaped string -- used both to
// decide whether ownIdentity itself is a comparable PII shape at all,
// and to find a foreign identity leaked by a substituted-id response.
var emailShapedRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)

// leakedForeignEmail returns the first email address in body that is
// neither ownIdentity NOR already present in baseBody (the ORIGINAL
// id's own response) -- the baseBody exclusion is what rules out a
// sitewide "contact support@site.com" footer or similar constant from
// being mistaken for a leaked foreign identity; it must be something
// that only showed up once the id was changed.
func leakedForeignEmail(body, baseBody, ownIdentity string) string {
	for _, m := range emailShapedRe.FindAllString(body, -1) {
		if strings.EqualFold(m, ownIdentity) {
			continue
		}
		if strings.Contains(baseBody, m) {
			continue
		}
		return m
	}
	return ""
}

// fetchBody is bolacheck's own fetch, but returning the response body
// text (not just its length) -- this check needs to regex-search
// content, unlike TestCrossAccess's byte-length baseline comparison.
func fetchBody(ctx context.Context, client *http.Client, targetURL string) (status int, body string, rawReq string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, "", "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, string(b), rawreq.Capture(req), nil
}

// extractNumericID finds a purely-numeric id worth substituting in
// rawURL -- preferring the last purely-numeric path segment (scanning
// from the end, since an object id is most often the final/deepest path
// segment, e.g. /api/orders/42 or /api/orders/42/invoice), falling back
// to a purely-numeric query parameter value if no path segment
// qualifies. Returns ok=false if neither shape is found -- a URL with
// no numeric id at all (a UUID, a slug, no identifier) has nothing this
// check can substitute.
func extractNumericID(rawURL string) (origID int, rebuild func(newID int) string, ok bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0, nil, false
	}

	segments := strings.Split(u.Path, "/")
	for i := len(segments) - 1; i >= 0; i-- {
		seg := segments[i]
		if seg == "" {
			continue
		}
		n, err := strconv.Atoi(seg)
		if err != nil {
			continue
		}
		idx := i
		return n, func(newID int) string {
			u2 := *u
			segs2 := append([]string(nil), segments...)
			segs2[idx] = strconv.Itoa(newID)
			u2.Path = strings.Join(segs2, "/")
			return u2.String()
		}, true
	}

	q := u.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		vals := q[k]
		if len(vals) != 1 {
			continue
		}
		n, err := strconv.Atoi(vals[0])
		if err != nil {
			continue
		}
		key := k
		return n, func(newID int) string {
			u2 := *u
			q2 := u.Query()
			q2.Set(key, strconv.Itoa(newID))
			u2.RawQuery = q2.Encode()
			return u2.String()
		}, true
	}

	return 0, nil, false
}
