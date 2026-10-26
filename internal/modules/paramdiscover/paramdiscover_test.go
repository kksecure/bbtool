package paramdiscover

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testClient() *http.Client {
	return &http.Client{}
}

// withSmallWordlist swaps candidateParamNames for a small, fast test
// list for the duration of one test, then restores it -- the real
// embedded list is ~6,450 entries, which at paramDiscoverConcurrency
// workers and politeDelay per request would make every test using the
// real list take well over a minute.
func withSmallWordlist(t *testing.T, names ...string) {
	t.Helper()
	orig := candidateParamNames
	candidateParamNames = names
	t.Cleanup(func() { candidateParamNames = orig })
}

// TestDiscover_ReflectionHitIsFound locks in the primary, near-zero-FP
// detection signal: a server that echoes a candidate parameter's value
// back into the page body must be reported, even though it never errors
// and its overall length barely moves.
func TestDiscover_ReflectionHitIsFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		debug := r.URL.Query().Get("debug")
		fmt.Fprintf(w, "<html><body>Welcome. %s</body></html>", debug)
	}))
	defer srv.Close()
	withSmallWordlist(t, "debug", "verbose", "theme", "lang", "format", "deactivate")

	hits := Discover(context.Background(), testClient(), srv.URL+"/", nil)
	found := false
	for _, h := range hits {
		if strings.Contains(h, "debug=") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected \"debug\" to be discovered via reflection, got hits: %v", hits)
	}
}

// TestDiscover_OrdinaryUnconsumedParamsProduceNoHits is the negative
// control: a server that silently ignores every unrecognized query
// parameter (the overwhelming majority of real servers, for the
// overwhelming majority of the ~6,450-entry wordlist) must produce
// zero hits -- "the server didn't error" alone must never be treated
// as a signal.
func TestDiscover_OrdinaryUnconsumedParamsProduceNoHits(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>Static homepage, always exactly the same.</body></html>"))
	}))
	defer srv.Close()
	withSmallWordlist(t, "debug", "verbose", "theme", "lang", "format", "view", "callback")

	hits := Discover(context.Background(), testClient(), srv.URL+"/", nil)
	if len(hits) != 0 {
		t.Errorf("expected zero hits against a server that ignores every parameter, got: %v", hits)
	}
}

// TestDiscover_PaginationWidgetLinkEchoIsNotAFalsePositive reproduces
// the exact live false positive hpp.go already had to fix: a widget
// that mechanically echoes the ENTIRE current query string into its own
// same-page <a href> links, regardless of whether the server does
// anything with a given parameter server-side. Since every candidate
// name would "reflect" into such a link, this must produce zero hits,
// not thousands.
func TestDiscover_PaginationWidgetLinkEchoIsNotAFalsePositive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><body><a href="/page2?%s">Next page</a></body></html>`, r.URL.RawQuery)
	}))
	defer srv.Close()
	withSmallWordlist(t, "debug", "verbose", "theme", "lang", "format", "view", "callback")

	hits := Discover(context.Background(), testClient(), srv.URL+"/", nil)
	if len(hits) != 0 {
		t.Errorf("expected zero hits when the only reflection is inside a pagination link's own href, got: %v", hits)
	}
}

// TestDiscover_VolatilePageDisablesLengthDiffButNotReflection: a page
// whose unmodified content already varies between two baseline samples
// (a rotating ad/quote/timestamp widget) must not trip the length-diff
// signal purely from that natural variance, but a genuine reflection
// hit on the SAME volatile page must still be found -- reflection needs
// no stable baseline at all.
func TestDiscover_VolatilePageDisablesLengthDiffButNotReflection(t *testing.T) {
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		// Each response body length varies noticeably (simulating a
		// rotating widget), regardless of query parameters, EXCEPT that
		// "special" is genuinely echoed back.
		padding := strings.Repeat("x", (n%5)*80)
		special := r.URL.Query().Get("special")
		fmt.Fprintf(w, "<html><body>%s%s</body></html>", padding, special)
	}))
	defer srv.Close()
	withSmallWordlist(t, "special", "debug", "verbose", "theme", "lang", "format")

	hits := Discover(context.Background(), testClient(), srv.URL+"/", nil)
	found := false
	for _, h := range hits {
		if strings.Contains(h, "special=") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected \"special\" to still be discovered via reflection on a volatile page, got hits: %v", hits)
	}
	// Every hit must be a genuine reflection -- on a volatile baseline,
	// length-diff-only hits (no reflection) would be pure noise.
	for _, h := range hits {
		if !strings.Contains(h, "special=") {
			t.Errorf("unexpected non-reflection hit on a volatile page (length-diff signal should have been disabled): %s", h)
		}
	}
}

// TestDiscover_WAFBlockPageReflectionIsNotAFalsePositive reproduces a
// common real WAF behavior (ModSecurity/Cloudflare-style debug pages):
// the block page itself echoes the offending parameter's value back
// into its body, and its length differs from the real baseline --
// tripping both of paramdiscover's own signals even though no hidden
// parameter was actually consumed by the application at all.
func TestDiscover_WAFBlockPageReflectionIsNotAFalsePositive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, values := range r.URL.Query() {
			fmt.Fprintf(w, "<html><body>Request Rejected. The requested URL was rejected. "+
				"Please consult with your administrator. Your support ID is: 12345. Offending value: %s</body></html>", values[0])
			return
		}
		w.Write([]byte("<html><body>Homepage, always exactly the same.</body></html>"))
	}))
	defer srv.Close()
	withSmallWordlist(t, "debug", "verbose", "theme")

	hits := Discover(context.Background(), testClient(), srv.URL+"/", nil)
	if len(hits) != 0 {
		t.Errorf("expected zero hits when the only \"reflection\"/length-diff signal comes from a WAF block page, got: %v", hits)
	}
}

func TestDiscover_NeverTriesDangerousParamNames(t *testing.T) {
	var triedNames []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k := range r.URL.Query() {
			triedNames = append(triedNames, k)
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	withSmallWordlist(t, "debug", "deleteaccount", "purge_cache", "reset_password", "view")

	Discover(context.Background(), testClient(), srv.URL+"/", nil)
	if len(triedNames) == 0 {
		t.Fatal("expected at least the safe candidate names to be tried")
	}
	for _, name := range triedNames {
		if dangerousParamNameRe.MatchString(name) {
			t.Errorf("Discover tried a destructive-shaped parameter name: %q", name)
		}
	}
}

func TestDiscover_NeverOverwritesAnExistingQueryParam(t *testing.T) {
	var sawIDValues []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawIDValues = append(sawIDValues, r.URL.Query().Get("id"))
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	withSmallWordlist(t, "id", "debug", "verbose", "theme")

	Discover(context.Background(), testClient(), srv.URL+"/?id=42", nil)
	for _, v := range sawIDValues {
		if v != "42" {
			t.Errorf("expected the existing id=42 to be preserved on every request, saw id=%q", v)
		}
	}
}

func TestReflectedOutsideLinks(t *testing.T) {
	if reflectedOutsideLinks(`<a href="/x?y=MARKER">next</a>`, "MARKER") {
		t.Error("expected reflection inside an href attribute to NOT count")
	}
	if !reflectedOutsideLinks(`<p>Your input was: MARKER</p>`, "MARKER") {
		t.Error("expected reflection in plain page text to count")
	}
	if !reflectedOutsideLinks(`<a href="/x?y=1">next</a> MARKER`, "MARKER") {
		t.Error("expected reflection outside the link, even alongside an unrelated link, to count")
	}
}

func TestDiffExceedsAndBaselinesVolatile(t *testing.T) {
	if diffExceeds(1000, 1000, 15, 200) {
		t.Error("identical lengths must never exceed any threshold")
	}
	if !diffExceeds(1000, 1400, 15, 200) {
		t.Error("expected a 40%% delta to exceed a 15%%/200-byte threshold")
	}
	if diffExceeds(1000, 1050, 15, 200) {
		t.Error("expected a 5%% delta (well under both the percent and absolute floor) to NOT exceed the threshold")
	}
	if baselinesVolatile(200, 1000, 200, 1020) {
		t.Error("a 2%% baseline-to-baseline delta should not be flagged volatile")
	}
	if !baselinesVolatile(200, 1000, 200, 1500) {
		t.Error("a 50%% baseline-to-baseline delta should be flagged volatile")
	}
	if !baselinesVolatile(200, 1000, 500, 1000) {
		t.Error("a differing status code between the two baseline samples should be flagged volatile")
	}
}
