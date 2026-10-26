package blindsqli

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// candidateSegmentRe matches a URL path segment that looks like a
// resource identifier worth testing for SQL injection -- a purely
// numeric ID, or a UUID -- the classic REST-style
// "/api/resource/<id>/..." shape. Deliberately conservative: a literal
// path keyword ("users", "api", "orders") is never itself the
// vulnerable value, only the identifier slotted into it is, and testing
// every literal segment as if it were a parameter would multiply
// requests for no realistic benefit.
var candidateSegmentRe = regexp.MustCompile(`^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$`)

const maxPathSegmentsPerURL = 4

// HasIDShapedPathSegment reports whether pageURL contains at least one
// path segment testPathSegments would actually try -- exported so a
// caller deciding whether it's worth invoking Test at all (e.g. to skip
// the work entirely on a page with neither a query string nor a form)
// doesn't silently ignore this candidate source, the same way it
// already checks for a query string or a form.
func HasIDShapedPathSegment(pageURL string) bool {
	u, err := url.Parse(pageURL)
	if err != nil || u.Path == "" {
		return false
	}
	for _, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
		if candidateSegmentRe.MatchString(seg) {
			return true
		}
	}
	return false
}

// testPathSegments tries every URL PATH segment (not just query-string
// parameters or form fields) that looks like a resource identifier --
// a real, repeatedly-disclosed HackerOne bug shape ("SQL injection in
// URI path", e.g. a REST-style route like /api/orders/123/items where
// 123 itself is unsafely concatenated into a query) that query-
// parameter-only testing entirely misses, since there's no "name=value"
// pair to find at all -- the vulnerable value IS the path segment.
func testPathSegments(ctx context.Context, client *http.Client, pageURL string, extract bool, onAttempt func(string)) []Finding {
	u, err := url.Parse(pageURL)
	if err != nil || u.Path == "" {
		return nil
	}
	rawSegments := strings.Split(strings.Trim(u.Path, "/"), "/")

	var candidates []int
	for i, seg := range rawSegments {
		if candidateSegmentRe.MatchString(seg) {
			candidates = append(candidates, i)
		}
	}
	if len(candidates) > maxPathSegmentsPerURL {
		candidates = candidates[:maxPathSegmentsPerURL]
	}

	var out []Finding
	for _, idx := range candidates {
		if ctx.Err() != nil {
			break
		}
		idx := idx
		original := rawSegments[idx]
		label := fmt.Sprintf("URL path segment %d (%q)", idx, original)

		f := func(ctx context.Context, payload string) (int, string, string, error) {
			testSegments := make([]string, len(rawSegments))
			copy(testSegments, rawSegments)
			testSegments[idx] = payload
			testURL := *u
			testURL.Path = "/" + strings.Join(testSegments, "/")
			testURL.RawPath = "" // force re-derivation of proper percent-encoding from Path, since payload may contain characters needing it
			return fetch(ctx, client, http.MethodGet, testURL.String(), nil, "")
		}
		if finding, ok := testInjectionPoint(ctx, f, original, label, u.String(), extract, onAttempt); ok {
			out = append(out, finding)
		}
	}
	return out
}
