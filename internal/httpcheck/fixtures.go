package httpcheck

import (
	"net/http"
	"strings"
)

// SoftCatchAllHandler returns an http.Handler that serves the EXACT
// same page, of exactly pageSize bytes, for every path it receives --
// a minimal, deliberately adversarial reproduction of a real SPA/
// catch-all app's soft-404 behavior, used to regression-test any
// checker that compares one fetched response against another (a
// baseline, a "does this look like the homepage" check, a cross-path
// content-signature check, ...).
//
// Any module that fetches its OWN comparison-side response with a
// hand-rolled cap instead of going through this package's own
// FetchPath/FetchPathDetailed/FetchBaseline MUST have a test that
// points that module at httptest.NewServer(httpcheck.SoftCatchAllHandler(n))
// for an n comfortably larger than CompareCap (32KB) -- e.g.
// SoftCatchAllHandlerSize -- and asserts it reports NOTHING. This is
// exactly the live bug class found 2026-10-05 across forbiddenbypass,
// jbossinvoker, and wpplugincve/catalog (see CompareCap's own doc
// comment for the full story): a checker whose own capture cap
// differs from whatever it compares against silently stops
// recognizing a real target's oversized soft-404 page as a soft-404
// once that page crosses the smaller of the two caps, and starts
// treating every path as "real, distinct content" instead.
//
// SoftCatchAllHandlerSize (40KB) is the size new tests should pass:
// comfortably past CompareCap (32KB) so a checker using the WRONG,
// smaller cap on either side of its comparison provably fails against
// this fixture, while still small enough to keep tests fast.
const SoftCatchAllHandlerSize = 40 * 1024

func SoftCatchAllHandler(pageSize int) http.Handler {
	page := "<html><body>" + strings.Repeat("x", pageSize) + "</body></html>"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(page))
	})
}
