package domxss

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bbtool/internal/browserlaunch"
	"github.com/go-rod/rod"
)

func newTestBrowser(t *testing.T) *rod.Browser {
	t.Helper()
	bl := browserlaunch.New().Headless(true).Leakless(false)
	t.Cleanup(func() { browserlaunch.Release(bl) }) // deletes the temp profile after the test has closed the browser
	launchURL, err := browserlaunch.Launch(bl)
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	browser := rod.New().ControlURL(launchURL)
	if err := browser.Connect(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = browser.Close() })
	return browser
}

// vulnerablePageHTML has a "message" listener that inserts the raw
// message data straight into the DOM with no origin check and no
// sanitization -- a real DOM XSS via postMessage.
const vulnerablePageHTML = `<html><body>
<div id="out"></div>
<script>
window.addEventListener('message', function (e) {
	document.getElementById('out').innerHTML = e.data;
});
</script>
</body></html>`

// safePageHTML's listener only accepts messages from an explicit,
// different origin, and never touches innerHTML for anything else --
// not vulnerable to this technique (correctly).
const safePageHTML = `<html><body>
<div id="out"></div>
<script>
window.addEventListener('message', function (e) {
	if (e.origin !== 'https://trusted.example') return;
	document.getElementById('out').innerHTML = e.data;
});
</script>
</body></html>`

// noListenerPageHTML has no "message" listener at all.
const noListenerPageHTML = `<html><body><div id="out"></div></body></html>`

func TestTest_ConfirmsDOMXSSViaUnsafePostMessageHandler(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(vulnerablePageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	f := Test(page, srv.URL)
	if f == nil {
		t.Fatal("expected a DOM XSS finding, got none")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true for a confirmed DOM XSS")
	}
	if !strings.Contains(f.Title, "postMessage") {
		t.Errorf("expected title to mention postMessage, got: %s", f.Title)
	}
	if len(f.Screenshot) == 0 {
		t.Error("expected a non-empty screenshot to be captured for a confirmed DOM XSS finding")
	}
}

func TestTest_NoFindingWhenListenerChecksOrigin(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(safePageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	if f := Test(page, srv.URL); f != nil {
		t.Errorf("expected no finding against a listener with a proper origin check, got: %+v", f)
	}
}

func TestTest_NoFindingWhenNoMessageListener(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(noListenerPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	if f := Test(page, srv.URL); f != nil {
		t.Errorf("expected no finding for a page with no message listener at all, got: %+v", f)
	}
}

// vulnerableHashPageHTML reads location.hash directly into innerHTML on
// load -- a real DOM XSS via URL fragment.
const vulnerableHashPageHTML = `<html><body>
<div id="out"></div>
<script>
document.getElementById('out').innerHTML = decodeURIComponent(location.hash.substring(1));
</script>
</body></html>`

// safeHashPageHTML reads location.hash but only ever treats it as plain
// text (textContent, never innerHTML) -- not vulnerable to this
// technique (correctly).
const safeHashPageHTML = `<html><body>
<div id="out"></div>
<script>
document.getElementById('out').textContent = decodeURIComponent(location.hash.substring(1));
</script>
</body></html>`

func TestTestLocationHash_ConfirmsDOMXSSViaUnsafeHashHandling(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(vulnerableHashPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	f := TestLocationHash(page, srv.URL)
	if f == nil {
		t.Fatal("expected a DOM XSS finding via location.hash, got none")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true for a confirmed DOM XSS")
	}
	if !strings.Contains(f.Title, "location.hash") {
		t.Errorf("expected title to mention location.hash, got: %s", f.Title)
	}
	// Every confirmed Finding this package returns must carry a
	// screenshot -- a silent window-flag assignment alone has no visual
	// effect, so without captureVisibleProof's own banner injection this
	// would be worthless as human-facing proof (found live: a user
	// manually pasted a finding's raw Evidence payload into their own
	// browser and saw nothing happen at all).
	if len(f.Screenshot) == 0 {
		t.Error("expected a non-empty screenshot to be captured for a confirmed DOM XSS finding")
	}
	// The PoC URL's query-string encoding percent-encodes "(" / ")"
	// (application/x-www-form-urlencoded convention), so check for the
	// two substrings that survive that encoding rather than the exact
	// unencoded "alert(document.domain)" text.
	if !strings.Contains(f.Description, "alert") || !strings.Contains(f.Description, "document.domain") {
		t.Errorf("expected a human-pasteable alert()-based manual PoC in the description, got: %s", f.Description)
	}
}

func TestTestLocationHash_NoFindingWhenHashTreatedAsPlainText(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(safeHashPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	if f := TestLocationHash(page, srv.URL); f != nil {
		t.Errorf("expected no finding when the hash is only ever used as plain text, got: %+v", f)
	}
}

// TestTestLocationHash_RestoresPageAfterwards locks in the same real
// bug class as TestTestRedirectParamScheme_RestoresPageAfterwards
// (2026-09-21, computerchaupati.in): this function navigates the
// shared crawl tab to "about:blank" and then to pageURL#<payload>, and
// previously never navigated back to the plain pageURL -- leaving the
// tab sitting on a URL still carrying the test's own injected fragment
// (or, on a slow/failed second navigation, stuck on "about:blank"
// entirely) by the time authcrawl.Crawl's own extraction reads it.
func TestTestLocationHash_RestoresPageAfterwards(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(safeHashPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	TestLocationHash(page, srv.URL)

	res, err := page.Eval(`() => location.href`)
	if err != nil {
		t.Fatalf("eval location.href: %v", err)
	}
	// A real browser normalizes a bare-root URL with a trailing "/" --
	// compare against both forms rather than the exact input string.
	if got := res.Value.Str(); got != srv.URL && got != srv.URL+"/" {
		t.Errorf("expected the page to be restored to the original URL %q with no leftover fragment, got %q", srv.URL, got)
	}
}

// vulnerableSearchPageHTML reads the raw query string directly (no
// key=value parsing at all -- PortSwigger's own lab shape) and inserts
// it into innerHTML unsanitized.
const vulnerableSearchPageHTML = `<html><body>
<div id="out"></div>
<script>
document.getElementById('out').innerHTML = decodeURIComponent(location.search.substring(1));
</script>
</body></html>`

// safeSearchPageHTML reads location.search but only ever treats it as
// plain text -- not vulnerable to this technique (correctly).
const safeSearchPageHTML = `<html><body>
<div id="out"></div>
<script>
document.getElementById('out').textContent = decodeURIComponent(location.search.substring(1));
</script>
</body></html>`

func TestTestLocationSearch_ConfirmsDOMXSSViaUnsafeSearchHandling(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(vulnerableSearchPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	f := TestLocationSearch(page, srv.URL)
	if f == nil {
		t.Fatal("expected a DOM XSS finding via location.search, got none")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true for a confirmed DOM XSS")
	}
	if !strings.Contains(f.Title, "location.search") {
		t.Errorf("expected title to mention location.search, got: %s", f.Title)
	}
	if len(f.Screenshot) == 0 {
		t.Error("expected a non-empty screenshot to be captured for a confirmed DOM XSS finding")
	}
	// The PoC URL's query-string encoding percent-encodes "(" / ")"
	// (application/x-www-form-urlencoded convention), so check for the
	// two substrings that survive that encoding rather than the exact
	// unencoded "alert(document.domain)" text.
	if !strings.Contains(f.Description, "alert") || !strings.Contains(f.Description, "document.domain") {
		t.Errorf("expected a human-pasteable alert()-based manual PoC in the description, got: %s", f.Description)
	}
}

// vulnerableSelectPageHTML matches PortSwigger Web Security Academy's
// "DOM XSS in document.write sink using source location.search inside
// a select element" lab shape: document.write is used to build an
// <option> from location.search, but the write happens WHILE THE
// PARSER IS STILL INSIDE THE <select> -- per HTML5 parsing rules, a
// <select>'s content model only accepts <option>/<optgroup> children,
// so an <img>/<svg> tag written there is silently dropped and never
// parsed as a real element unless the payload first closes the
// <select> to escape back into the surrounding body context.
const vulnerableSelectPageHTML = `<html><body>
<select name="storeId">
<script>
document.write('<option selected>' + decodeURIComponent(location.search.substring(1)) + '</option>');
</script>
<option>London</option>
<option>Paris</option>
</select>
</body></html>`

// vulnerableSelectStoreIdPageHTML matches the REAL PortSwigger lab
// mechanism exactly (vulnerableSelectPageHTML above uses a plain
// location.search.substring(1) simplification instead): the actual lab
// reads a NAMED parameter ("storeId") via URLSearchParams, not the raw
// query string -- found live (2026-09-27) against the real lab instance
// that this named-parameter shape was never even attempted, since
// "storeId" wasn't in TestLocationSearch's own candidate slots list at
// all, even though the bare-substring shape above already worked fine.
const vulnerableSelectStoreIdPageHTML = `<html><body>
<script>
var store = (new URLSearchParams(window.location.search)).get('storeId');
document.write('<select name="storeId">');
if (store) {
    document.write('<option selected>'+store+'</option>');
}
document.write('<option>London</option>');
document.write('</select>');
</script>
</body></html>`

// vulnerableSelectArbitraryParamPageHTML is vulnerableSelectStoreIdPageHTML's
// sibling using a parameter name ("warehouseId") that is NOT anywhere in
// TestLocationSearch's own static fallback candidate list -- this is the
// real regression test for discoverSearchParamKeys' own instrumentation-
// based discovery itself (URLSearchParams.prototype.get is hooked before
// the page's scripts run, so the REAL key name gets learned directly,
// rather than this test only passing because it happens to match a
// name someone already added to the static list by hand). Any target
// using ANY parameter name at all must be caught this way, not just the
// specific handful of names this project has been burned by so far.
const vulnerableSelectArbitraryParamPageHTML = `<html><body>
<script>
var store = (new URLSearchParams(window.location.search)).get('warehouseId');
document.write('<select name="warehouseId">');
if (store) {
    document.write('<option selected>'+store+'</option>');
}
document.write('<option>London</option>');
document.write('</select>');
</script>
</body></html>`

func TestTestLocationSearch_ConfirmsDOMXSSViaInstrumentationDiscoveredParam(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(vulnerableSelectArbitraryParamPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	f := TestLocationSearch(page, srv.URL)
	if f == nil {
		t.Fatal("expected discoverSearchParamKeys to find 'warehouseId' via URLSearchParams instrumentation and confirm DOM XSS, got none")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true for a confirmed DOM XSS")
	}
}

// vulnerableRawIndexOfPageHTML mirrors a real, documented, live target
// exactly: DVWA's own DOM-XSS challenge
// (github.com/digininja/DVWA/blob/master/vulnerabilities/xss_d/index.php)
// reads its "default" parameter via raw string parsing --
// `document.location.href.indexOf("default=")` + substring -- never the
// URLSearchParams API at all. discoverSearchParamKeys' OLD
// (URLSearchParams-only) instrumentation could never see "default" as a
// candidate key this way, and "default" isn't a guessable "common" name
// the way "search"/"q"/"storeId" already in the static fallback list
// are -- a genuinely real, confirmed-live target this project would
// have silently missed entirely without the indexOf/split
// instrumentation added alongside it.
const vulnerableRawIndexOfPageHTML = `<html><body>
<script>
if (document.location.href.indexOf("default=") >= 0) {
    var lang = document.location.href.substring(document.location.href.indexOf("default=") + 8);
    document.write("<option value='" + lang + "'>" + decodeURI(lang) + "</option>");
}
document.write("<option value='English'>English</option>");
</script>
</body></html>`

// TestTestLocationSearch_ConfirmsDOMXSSViaRawIndexOfKeyDiscovery locks
// in the indexOf/split instrumentation added to
// urlSearchParamsKeyLoggerJS (see its own doc comment for the live
// incident) -- proves TestLocationSearch finds and confirms this real,
// hand-rolled-parsing DOM-XSS shape end to end, the same way
// TestTestLocationSearch_ConfirmsDOMXSSViaInstrumentationDiscoveredParam
// already locks in the URLSearchParams-based discovery path.
func TestTestLocationSearch_ConfirmsDOMXSSViaRawIndexOfKeyDiscovery(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(vulnerableRawIndexOfPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	f := TestLocationSearch(page, srv.URL)
	if f == nil {
		t.Fatal("expected discoverSearchParamKeys to find 'default' via the raw indexOf(\"key=\") instrumentation and confirm DOM XSS, got none")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true for a confirmed DOM XSS")
	}
}

// vulnerableSelectHashWhitelistPageHTML mirrors DVWA's own DOM-XSS
// challenge at its HIGH security level exactly (github.com/digininja/
// DVWA/blob/master/vulnerabilities/xss_d/source/high.php + index.php,
// confirmed live 2026-09-30): server-side PHP whitelists $_GET['default']
// to a fixed set of language names and redirects away from anything
// else -- but the SAME shared client-side script reads
// document.location.href.indexOf("default="), searching the FULL href
// (query string AND fragment together), then document.write()s
// whatever follows. A URL fragment is never sent to the server at all,
// so a pure #default=<payload> never touches $_GET and the server-side
// whitelist never runs, yet the client script still reads it back from
// document.location.href. The write also lands inside a <select>
// element's content model, where only <option>/<optgroup> survive
// un-dropped, requiring the "</select>" breakout variant specifically
// -- a plain <img>/<svg> tag alone is silently dropped by the parser
// here.
func vulnerableSelectHashWhitelistServer() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := r.URL.Query().Get("default"); v != "" {
			switch v {
			case "French", "English", "German", "Spanish":
				// ok
			default:
				http.Redirect(w, r, "?default=English", http.StatusFound)
				return
			}
		}
		w.Write([]byte(`<html><body>
<form name="XSS" method="GET">
<select name="default">
<script>
if (document.location.href.indexOf("default=") >= 0) {
    var lang = document.location.href.substring(document.location.href.indexOf("default=") + 8);
    document.write("<option value='" + lang + "'>" + decodeURI(lang) + "</option>");
    document.write("<option value='' disabled='disabled'>----</option>");
}
document.write("<option value='English'>English</option>");
document.write("<option value='French'>French</option>");
document.write("<option value='Spanish'>Spanish</option>");
document.write("<option value='German'>German</option>");
</script>
</select>
<input type="submit" value="Select" />
</form>
</body></html>`))
	})
}

// TestTestLocationHash_ConfirmsDOMXSSViaFragmentBypassingServerWhitelist
// locks in the fix to TestLocationHash that added candidate-slot
// (bare + discovered "key=" + fallback) delivery, the same mechanism
// TestLocationSearch already had -- proves TestLocationHash finds and
// confirms this real DVWA-High DOM-XSS shape end to end, including
// discovering "default" as the relevant key purely from the page's own
// client-side indexOf("default=") call (never hardcoded).
func TestTestLocationHash_ConfirmsDOMXSSViaFragmentBypassingServerWhitelist(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(vulnerableSelectHashWhitelistServer())
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	f := TestLocationHash(page, srv.URL)
	if f == nil {
		t.Fatal("expected TestLocationHash to bypass the server-side whitelist via a pure #default= fragment and confirm DOM XSS, got none")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true for a confirmed DOM XSS")
	}
	if !strings.Contains(f.Evidence, "hash-select-breakout") {
		t.Errorf("expected the </select> breakout variant to be the one that fired (plain <img>/<svg> tags are dropped inside a <select>), evidence: %s", f.Evidence)
	}
}

func TestTestLocationSearch_ConfirmsDOMXSSViaNamedStoreIdParam(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(vulnerableSelectStoreIdPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	f := TestLocationSearch(page, srv.URL)
	if f == nil {
		t.Fatal("expected a DOM XSS finding via the storeId named-parameter select breakout, got none")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true for a confirmed DOM XSS")
	}
}

func TestTestLocationSearch_ConfirmsDOMXSSInsideSelectElement(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(vulnerableSelectPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	f := TestLocationSearch(page, srv.URL)
	if f == nil {
		t.Fatal("expected a DOM XSS finding via the select-context breakout, got none")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true for a confirmed DOM XSS")
	}
}

// newFakeEvalReflectedDOMXSSServer mirrors PortSwigger Web Security
// Academy's real "Reflected DOM XSS" lab mechanism EXACTLY: the
// homepage's own inline script forwards window.location.search
// unmodified to a same-origin "/search-results" endpoint via XHR, then
// eval()s that endpoint's own JSON-ish response text directly. The
// endpoint backslash-escapes a literal double-quote in the reflected
// "search" value but never escapes a literal backslash itself -- the
// real, live-confirmed (2026-09-27) escaping bug this lab is built
// around, not a simplification of it.
func newFakeEvalReflectedDOMXSSServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body>
<div class="blog-header"></div>
<div class="blog-list"></div>
<script>
(function () {
	var xhr = new XMLHttpRequest();
	xhr.onreadystatechange = function () {
		if (this.readyState == 4 && this.status == 200) {
			eval('var searchResultsObj = ' + this.responseText);
		}
	};
	xhr.open("GET", "/search-results" + window.location.search);
	xhr.send();
})();
</script>
</body></html>`)
	})
	mux.HandleFunc("/search-results", func(w http.ResponseWriter, r *http.Request) {
		term := r.URL.Query().Get("search")
		escaped := strings.ReplaceAll(term, `"`, `\"`)
		fmt.Fprintf(w, `{"results":[],"searchTerm":"%s"}`, escaped)
	})
	return httptest.NewServer(mux)
}

func TestTestLocationSearchJSEval_ConfirmsDOMXSSViaEvalOfXHRResponse(t *testing.T) {
	browser := newTestBrowser(t)
	srv := newFakeEvalReflectedDOMXSSServer(t)
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	f := TestLocationSearchJSEval(page, srv.URL)
	if f == nil {
		t.Fatal("expected a Reflected DOM XSS finding via eval() of the XHR response, got none")
	}
	if !f.Exploited {
		t.Errorf("expected Exploited=true for a confirmed DOM XSS, got: %+v", f)
	}
}

// TestTestLocationSearchJSEval_NoFindingWhenServerEscapesBackslashToo is
// the false-positive control: a server that ALSO backslash-escapes a
// literal backslash (the actual, correct fix for this bug class) must
// never be reported -- the "escape the escaper" bypass every variant
// here relies on genuinely can't work against it.
func TestTestLocationSearchJSEval_NoFindingWhenServerEscapesBackslashToo(t *testing.T) {
	browser := newTestBrowser(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body>
<script>
(function () {
	var xhr = new XMLHttpRequest();
	xhr.onreadystatechange = function () {
		if (this.readyState == 4 && this.status == 200) {
			eval('var searchResultsObj = ' + this.responseText);
		}
	};
	xhr.open("GET", "/search-results" + window.location.search);
	xhr.send();
})();
</script>
</body></html>`)
	})
	mux.HandleFunc("/search-results", func(w http.ResponseWriter, r *http.Request) {
		term := r.URL.Query().Get("search")
		escaped := strings.ReplaceAll(term, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		fmt.Fprintf(w, `{"results":[],"searchTerm":"%s"}`, escaped)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	if f := TestLocationSearchJSEval(page, srv.URL); f != nil {
		t.Errorf("expected no finding against a server that properly escapes both quote and backslash, got: %+v", f)
	}
}

// vulnerableAttrBreakoutSearchPageHTML matches PortSwigger Web Security
// Academy's own "DOM XSS in document.write sink using source
// location.search" lab EXACTLY (the plain one, not the "...inside a
// select element" variant): query is concatenated into an ALREADY-OPEN
// src="..." attribute value, not written as a page's whole content --
// a real, live gap found when bbtool stopped solving this exact lab
// (see the attr-breakout variants' own doc comment on
// hashPayloadVariants for why the plain hash-img/hash-svg variants
// alone can never fire against this specific sink shape).
const vulnerableAttrBreakoutSearchPageHTML = `<html><body>
<script>
function trackSearch(query) {
    document.write('<img src="/resources/images/tracker.gif?searchTerms='+query+'">');
}
var query = (new URLSearchParams(window.location.search)).get('search');
if (query) { trackSearch(query); }
</script>
</body></html>`

func TestTestLocationSearch_ConfirmsDOMXSSViaAttributeBreakout(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(vulnerableAttrBreakoutSearchPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	f := TestLocationSearch(page, srv.URL)
	if f == nil {
		t.Fatal("expected a DOM XSS finding via the attribute-value breakout, got none")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true for a confirmed DOM XSS")
	}
	if len(f.Screenshot) == 0 {
		t.Error("expected a non-empty screenshot to be captured for a confirmed DOM XSS finding")
	}
}

// hashRoutedSearchPageHTML mimics a single-page app using hash-based
// routing (Angular/Vue/React with useHash-style routing, all common)
// whose search feature reads its query param from INSIDE the URL
// fragment (via its own router, never window.location.search) and
// renders it unsafely -- the "DOM XSS via product search" vulnerability
// class found live (2026-10-09, OWASP Juice Shop): a real, server-
// confirmed endpoint behind hash routing (".../#/search?q=...").
const hashRoutedSearchPageHTML = `<html><body><div id="results"></div>
<script>
function renderSearch() {
    var hash = window.location.hash || '';
    var qIdx = hash.indexOf('?');
    if (qIdx >= 0) {
        var query = new URLSearchParams(hash.substring(qIdx + 1)).get('q');
        if (query) {
            document.getElementById('results').innerHTML = 'No results for ' + query;
        }
    }
}
// A fragment-only URL change is a same-document navigation in every
// real browser (no reload, scripts don't re-run) -- a real SPA router
// (Angular/Vue/React, however it's actually wired) reacts to exactly
// this via a hashchange/popstate listener, which is the whole point of
// client-side routing; this mirrors that instead of only running once
// on initial load, so the test models a REAL SPA's behavior rather
// than a plain static page's.
window.addEventListener('hashchange', renderSearch);
renderSearch();
</script>
</body></html>`

// TestTestLocationSearch_ConfirmsDOMXSSOnHashRoutedPage is a real,
// live-caught bug (2026-10-09, OWASP Juice Shop): this check built its
// test URL with testURL.RawQuery = ..., which lands the payload BEFORE
// the "#" -- a hash-routed single-page app's own client-side router
// never reads window.location.search at all, only the query embedded
// INSIDE its own fragment, so the payload never reached the vulnerable
// render and this real vulnerability class was silently missed on
// every hash-routed target. See queryTarget's own doc comment.
func TestTestLocationSearch_ConfirmsDOMXSSOnHashRoutedPage(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(hashRoutedSearchPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL + "/#/search")
	defer page.Close()
	page.MustWaitStable()

	f := TestLocationSearch(page, srv.URL+"/#/search")
	if f == nil {
		t.Fatal("expected a DOM XSS finding via the hash-embedded query string, got none")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true for a confirmed DOM XSS")
	}
}

func TestTestLocationSearch_NoFindingWhenSearchTreatedAsPlainText(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(safeSearchPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	if f := TestLocationSearch(page, srv.URL); f != nil {
		t.Errorf("expected no finding when the query string is only ever used as plain text, got: %+v", f)
	}
}

func TestTestLocationSearch_RestoresPageAfterwards(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(safeSearchPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	TestLocationSearch(page, srv.URL)

	res, err := page.Eval(`() => location.href`)
	if err != nil {
		t.Fatalf("eval location.href: %v", err)
	}
	if got := res.Value.Str(); got != srv.URL && got != srv.URL+"/" {
		t.Errorf("expected the page to be restored to the original URL %q with no leftover query string, got %q", srv.URL, got)
	}
}

// vulnerableHashChangeListenerPageHTML does NOT read location.hash on
// initial load at all -- only a real "hashchange" event listener reads
// the NEW hash value and inserts it into innerHTML unsanitized, the
// jQuery-$(location.hash)-selector real-world pattern this test targets.
// TestLocationHash's own forced fresh navigation would find NOTHING
// here (nothing reads the hash on load), proving this needs its own,
// separate same-document-hash-change technique.
const vulnerableHashChangeListenerPageHTML = `<html><body>
<div id="out"></div>
<script>
window.addEventListener('hashchange', function () {
	document.getElementById('out').innerHTML = decodeURIComponent(location.hash.substring(1));
});
</script>
</body></html>`

// safeHashChangeListenerPageHTML has a real hashchange listener, but
// only ever treats the new hash as plain text -- not vulnerable to this
// technique (correctly).
const safeHashChangeListenerPageHTML = `<html><body>
<div id="out"></div>
<script>
window.addEventListener('hashchange', function () {
	document.getElementById('out').textContent = decodeURIComponent(location.hash.substring(1));
});
</script>
</body></html>`

func TestTestHashChangeEvent_ConfirmsDOMXSSViaUnsafeHashChangeListener(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(vulnerableHashChangeListenerPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	f := TestHashChangeEvent(page, srv.URL)
	if f == nil {
		t.Fatal("expected a DOM XSS finding via a hashchange listener, got none")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true for a confirmed DOM XSS")
	}
	if !strings.Contains(f.Title, "hashchange") {
		t.Errorf("expected title to mention hashchange, got: %s", f.Title)
	}
	if len(f.Screenshot) == 0 {
		t.Error("expected a non-empty screenshot to be captured for a confirmed DOM XSS finding")
	}
	// The PoC URL's query-string encoding percent-encodes "(" / ")"
	// (application/x-www-form-urlencoded convention), so check for the
	// two substrings that survive that encoding rather than the exact
	// unencoded "alert(document.domain)" text.
	if !strings.Contains(f.Description, "alert") || !strings.Contains(f.Description, "document.domain") {
		t.Errorf("expected a human-pasteable alert()-based manual PoC in the description, got: %s", f.Description)
	}
}

func TestTestHashChangeEvent_NoFindingWhenHashChangeTreatedAsPlainText(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(safeHashChangeListenerPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	if f := TestHashChangeEvent(page, srv.URL); f != nil {
		t.Errorf("expected no finding when the hashchange listener only ever uses plain text, got: %+v", f)
	}
}

// TestTestHashChangeEvent_NoFindingOnInitialLoadOnlyHandler is the key
// differentiator test: a page that reads location.hash ONLY on initial
// load (TestLocationHash's own target, vulnerableHashPageHTML) has NO
// hashchange listener at all, so this same-document, no-reload
// technique must correctly find nothing here -- confirming the two
// techniques genuinely cover different, non-overlapping code paths
// rather than one being a redundant re-implementation of the other.
func TestTestHashChangeEvent_NoFindingOnInitialLoadOnlyHandler(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(vulnerableHashPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	if f := TestHashChangeEvent(page, srv.URL); f != nil {
		t.Errorf("expected no finding for an initial-load-only hash reader (no hashchange listener at all), got: %+v", f)
	}
}

// vulnerableRedirectParamPageHTML assigns a "dest" query parameter
// straight to location.href with no scheme validation -- a real DOM
// XSS via javascript: URI.
const vulnerableRedirectParamPageHTML = `<html><body>
<script>
(function () {
	var params = new URLSearchParams(window.location.search);
	var dest = params.get('dest');
	if (dest) { window.location.href = dest; }
})();
</script>
</body></html>`

// safeRedirectParamPageHTML reads the same "dest" parameter but only
// ever accepts it if it's a real http(s) URL -- not vulnerable to this
// technique (correctly).
const safeRedirectParamPageHTML = `<html><body>
<script>
(function () {
	var params = new URLSearchParams(window.location.search);
	var dest = params.get('dest');
	if (dest && /^https?:\/\//i.test(dest)) { window.location.href = dest; }
})();
</script>
</body></html>`

func TestTestRedirectParamScheme_ConfirmsDOMXSSViaJavascriptURI(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(vulnerableRedirectParamPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	f := TestRedirectParamScheme(page, srv.URL)
	if f == nil {
		t.Fatal("expected a DOM XSS finding via a javascript: redirect parameter, got none")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true for a confirmed DOM XSS")
	}
	if !strings.Contains(f.Title, "javascript:") {
		t.Errorf("expected title to mention javascript:, got: %s", f.Title)
	}
	if len(f.Screenshot) == 0 {
		t.Error("expected a non-empty screenshot to be captured for a confirmed DOM XSS finding")
	}
	// The PoC URL's query-string encoding percent-encodes "(" / ")"
	// (application/x-www-form-urlencoded convention), so check for the
	// two substrings that survive that encoding rather than the exact
	// unencoded "alert(document.domain)" text.
	if !strings.Contains(f.Description, "alert") || !strings.Contains(f.Description, "document.domain") {
		t.Errorf("expected a human-pasteable alert()-based manual PoC in the description, got: %s", f.Description)
	}
}

func TestTestRedirectParamScheme_NoFindingWhenSchemeValidated(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(safeRedirectParamPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	if f := TestRedirectParamScheme(page, srv.URL); f != nil {
		t.Errorf("expected no finding when the redirect target's scheme is validated, got: %+v", f)
	}
}

// TestTestRedirectParamScheme_RestoresPageAfterwards locks in a real
// bug found live (2026-09-21, computerchaupati.in): this function
// navigates the shared crawl tab to a URL with every candidate
// redirect-param name set to a javascript: URI, and previously never
// navigated back -- authcrawl.Crawl's own link/script extraction runs
// on this SAME tab immediately after scan.go's onPageLoaded hook
// returns, and would silently read whatever this test's own probe
// navigation left behind. Reproduces the real failure shape: the
// target server answers the probe URL (any request carrying those
// query params) with a DIFFERENT, near-empty page (standing in for a
// WAF's block page) instead of real content -- proving the page is
// restored means checking it's back on the ORIGINAL content, not the
// probe response.
// schemeFilteredRedirectParamPageHTML blocks the literal (case-
// insensitive) substring "javascript:" before assigning "dest" to
// location.href -- but doesn't strip/normalize embedded control
// characters first, the exact naive-filter shape
// redirectSchemeVariants' tab/newline/case variants are built to
// bypass: a real browser strips a tab out of the URL before parsing
// its scheme, so "java<TAB>script:..." never contains the literal
// blocked substring at all while still being read as a real
// javascript: URI once assigned to location.href.
const schemeFilteredRedirectParamPageHTML = `<html><body>
<script>
(function () {
	var params = new URLSearchParams(window.location.search);
	var dest = params.get('dest');
	if (dest && !/javascript:/i.test(dest)) { window.location.href = dest; }
})();
</script>
</body></html>`

// TestTestRedirectParamScheme_BypassesLiteralSchemeFilterViaControlCharacter
// locks in PortSwigger's "JavaScript URL with some characters blocked"
// lab's own generalizable lesson (see redirectSchemeVariants' own doc
// comment for why this project implements the general technique rather
// than that one lab's own application-specific exact payload): the
// plain "javascript:" variant must be BLOCKED by this fixture's filter
// (proving the filter genuinely works against the naive case), while
// one of the control-character/case-variation variants still gets
// through.
func TestTestRedirectParamScheme_BypassesLiteralSchemeFilterViaControlCharacter(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(schemeFilteredRedirectParamPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	f := TestRedirectParamScheme(page, srv.URL)
	if f == nil {
		t.Fatal("expected a DOM XSS finding via a control-character/case-obfuscated javascript: URI, got none")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true for a confirmed DOM XSS")
	}
	if strings.Contains(f.Description, "variant: javascript:)") {
		t.Error("expected the PLAIN javascript: variant to be blocked by this fixture's own filter -- got the plain variant instead of an obfuscated one")
	}
}

func TestTestRedirectParamScheme_RestoresPageAfterwards(t *testing.T) {
	browser := newTestBrowser(t)
	var probeSeen bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			probeSeen = true
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "Forbidden")
			return
		}
		fmt.Fprint(w, `<html><body><a href="/real-link">real link</a></body></html>`)
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	TestRedirectParamScheme(page, srv.URL)
	if !probeSeen {
		t.Fatal("expected the probe request (with query params) to actually be sent")
	}

	html, err := page.HTML()
	if err != nil {
		t.Fatalf("page.HTML(): %v", err)
	}
	if !strings.Contains(html, "real-link") {
		t.Errorf("expected the page to be restored to its original content after the probe, got: %s", html)
	}
	if strings.Contains(html, "Forbidden") {
		t.Errorf("expected the page to no longer show the probe's own response, got: %s", html)
	}
}

// TestTestRedirectParamScheme_RestoresPageWhenProbeNavigateTimesOut covers
// the case TestTestRedirectParamScheme_RestoresPageAfterwards doesn't: a
// probe navigation that doesn't just return a bad PAGE (a 403 block page,
// still a completed navigation), but where Navigate itself never completes
// at all within its own timeout (a target that hangs rather than
// responding -- exactly the kind of WAF/rate-limiter this whole restore
// exists to defend against, per this file's own doc comment). An earlier
// version of this function deferred restorePage only AFTER Navigate's own
// error check, so a timed-out Navigate returned early with the deferred
// restore never even registered, leaving the shared crawl tab permanently
// stuck wherever it was mid-navigation.
func TestTestRedirectParamScheme_RestoresPageWhenProbeNavigateTimesOut(t *testing.T) {
	browser := newTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			// Longer than testRedirectParamSchemeVariant's own 5s
			// Navigate timeout -- never responds, forcing a real
			// Navigate error rather than a completed-but-bad response.
			time.Sleep(7 * time.Second)
			return
		}
		fmt.Fprint(w, `<html><body><a href="/real-link">real link</a></body></html>`)
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	TestRedirectParamScheme(page, srv.URL)

	html, err := page.HTML()
	if err != nil {
		t.Fatalf("page.HTML(): %v", err)
	}
	if !strings.Contains(html, "real-link") {
		t.Errorf("expected the page to be restored to its original content even after a probe Navigate that itself timed out, got: %s", html)
	}
}
