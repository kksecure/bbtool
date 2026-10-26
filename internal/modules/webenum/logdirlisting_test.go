package webenum

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const realListingHTML = `<!DOCTYPE html>
<html>
<head><title>Index of /support/logs/</title></head>
<body>
<h1>Index of /support/logs/</h1>
<table>
<tr><td><a href="../">../</a></td></tr>
<tr><td><a href="access.log.2026-10-13">access.log.2026-10-13</a></td><td>4.2K</td></tr>
<tr><td><a href="access.log.2026-10-12">access.log.2026-10-12</a></td><td>8.1K</td></tr>
<tr><td><a href="audit.json">audit.json</a></td><td>512</td></tr>
</table>
</body>
</html>`

const emptyListingHTML = `<!DOCTYPE html>
<html><head><title>Index of /logs/</title></head>
<body><h1>Index of /logs/</h1><table><tr><td><a href="../">../</a></td></tr></table></body></html>`

const brandedNotFoundHTML = `<!DOCTYPE html>
<html><head><title>404 - Page Not Found | Acme Corp</title></head>
<body>
<h1>Oops! We couldn't find that page.</h1>
<p>The logs you're looking for may have been moved. Try our <a href="/">homepage</a> or <a href="/contact">contact support</a>.</p>
</body></html>`

const normalSupportPageHTML = `<!DOCTYPE html>
<html><head><title>Support Center</title></head>
<body>
<h1>Support Center</h1>
<nav>
<a href="/support">Home</a>
<a href="/support/tickets">My Tickets</a>
<a href="/support/contact">Contact Us</a>
</nav>
<p>Need help? Browse our logs of past announcements <a href="/support/announcements">here</a>.</p>
</body></html>`

func newListingServer(t *testing.T, pathBodies map[string]string, defaultStatus int) *httptest.Server {
	t.Helper()
	var requested []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = append(requested, r.URL.Path)
		if body, ok := pathBodies[r.URL.Path]; ok {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, body)
			return
		}
		w.WriteHeader(defaultStatus)
		fmt.Fprint(w, "not found here")
	}))
	t.Cleanup(func() { srv.Close() })
	return srv
}

func TestTestLogDirectoryListing_RealListingConfirmsHighWithFileEvidence(t *testing.T) {
	srv := newListingServer(t, map[string]string{
		"/support/logs/":                      realListingHTML,
		"/support/logs/access.log.2026-10-13": "127.0.0.1 - - [13/Oct/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 512",
	}, 404)

	findings := TestLogDirectoryListing(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Severity != SeverityHigh || !f.Exploited {
		t.Errorf("expected High/Exploited:true, got severity=%q exploited=%v", f.Severity, f.Exploited)
	}
	if f.URL != srv.URL+"/support/logs/" {
		t.Errorf("unexpected URL: %q", f.URL)
	}
	wantSubstr := "confirmed: fetching the listed file"
	if !strings.Contains(f.Evidence, wantSubstr) {
		t.Errorf("expected evidence to include follow-up file-fetch confirmation (%q), got: %q", wantSubstr, f.Evidence)
	}
}

func TestTestLogDirectoryListing_EmptyListingWithoutFileLinksProducesNoFinding(t *testing.T) {
	// Only a "../" parent-directory link -- below minDirListingFileLinks,
	// so per this package's own "never trust the heading alone" rule this
	// must NOT produce a finding. (Documented expectation: an empty
	// directory's own listing is still a real exposure in the real world,
	// but without a plausible shared false-positive signal to rule out a
	// coincidental title match, requiring file-link corroboration is the
	// conservative, no-false-positives-by-design choice.)
	srv := newListingServer(t, map[string]string{"/logs/": emptyListingHTML}, 404)
	findings := TestLogDirectoryListing(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding for a listing with zero real file links, got %+v", findings)
	}
}

func TestTestLogDirectoryListing_BrandedNotFoundPageProducesNoFinding(t *testing.T) {
	pathBodies := map[string]string{}
	for _, p := range logDirListingCandidates {
		pathBodies[p] = brandedNotFoundHTML
	}
	srv := newListingServer(t, pathBodies, 404)
	findings := TestLogDirectoryListing(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding against a generic branded 404 page that merely mentions \"logs\", got %+v", findings)
	}
}

func TestTestLogDirectoryListing_NormalSupportPageProducesNoFinding(t *testing.T) {
	srv := newListingServer(t, map[string]string{"/support/logs": normalSupportPageHTML, "/support/logs/": normalSupportPageHTML}, 404)
	findings := TestLogDirectoryListing(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding against an ordinary support page with normal nav links, got %+v", findings)
	}
}

// realServeIndexListingHTML is byte-for-byte modeled on the real,
// popular `serve-index` npm package's own shipped title template
// (confirmed directly against node_modules/serve-index/public/*.html,
// 2026-10-14: `<title>listing directory {directory}</title>`) -- word
// order reversed from "directory listing", which the original
// dirListingHeadingRe regex missed entirely.
const realServeIndexListingHTML = `<!DOCTYPE html>
<html>
<head><title>listing directory /support/logs/</title></head>
<body>
<h1>listing directory /support/logs/</h1>
<table>
<tr><td><a href="../">../</a></td></tr>
<tr><td><a href="access.log.2026-10-13">access.log.2026-10-13</a></td><td>4.2K</td></tr>
<tr><td><a href="access.log.2026-10-14">access.log.2026-10-14</a></td><td>3.9K</td></tr>
<tr><td><a href="audit.json">audit.json</a></td><td>512</td></tr>
</table>
</body>
</html>`

func TestTestLogDirectoryListing_RealServeIndexWordOrderConfirmsHigh(t *testing.T) {
	srv := newListingServer(t, map[string]string{
		"/support/logs/": realServeIndexListingHTML,
	}, 404)

	findings := TestLogDirectoryListing(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding against a real serve-index-shaped listing (\"listing directory\" wording), got %d: %+v", len(findings), findings)
	}
	if f := findings[0]; f.Severity != SeverityHigh || !f.Exploited {
		t.Errorf("expected High/Exploited:true, got severity=%q exploited=%v", f.Severity, f.Exploited)
	}
}

// realServeIndexWithBreadcrumbHTML is byte-for-byte modeled on a real,
// Windows-hosted serve-index instance's actual response (OWASP Juice
// Shop, curled live 2026-10-14): a breadcrumb row ABOVE the real
// file-listing table, whose own "go to parent directory" link renders
// using the OS-native path separator -- ".\.." -- rather than the
// "../" every other fixture in this file uses.
const realServeIndexWithBreadcrumbHTML = `<!DOCTYPE html>
<html>
<head><title>listing directory /support/logs/</title></head>
<body>
<h1><a href=".\..">~</a> / <a href=".">support</a> / <a href="">logs</a> / </h1>
<ul id="files">
<li><a href="access.log.2026-10-13">access.log.2026-10-13</a></li>
<li><a href="access.log.2026-10-14">access.log.2026-10-14</a></li>
<li><a href="audit.json">audit.json</a></li>
</ul>
</body>
</html>`

// TestTestLogDirectoryListing_WindowsBackslashBreadcrumbLinkExcluded
// locks in a real bug found live (2026-10-14) during an actual full
// scan against OWASP Juice Shop: the breadcrumb's OS-native-separator
// ".\.." parent-directory link was being counted as a real file link
// (inflating the count) AND -- being first in document order, before
// the real file-table rows -- chosen as the one link this package
// follows to corroborate real content being served, wasting that
// fetch on a nonsensical URL instead of a real file. Both must be
// fixed: exactly the 3 real files counted, and the FIRST corroborated
// file must be a real one.
func TestTestLogDirectoryListing_WindowsBackslashBreadcrumbLinkExcluded(t *testing.T) {
	srv := newListingServer(t, map[string]string{
		"/support/logs/":                      realServeIndexWithBreadcrumbHTML,
		"/support/logs/access.log.2026-10-13": "127.0.0.1 - - [13/Oct/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 512",
	}, 404)

	findings := TestLogDirectoryListing(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !strings.Contains(f.Evidence, "3 file-link(s) found") {
		t.Errorf("expected exactly 3 real file links counted (the breadcrumb's \".\\..\" link must be excluded), got evidence: %q", f.Evidence)
	}
	if !strings.Contains(f.Evidence, "confirmed: fetching the listed file") {
		t.Errorf("expected the follow-up corroborating fetch to succeed against a REAL file link (not the breadcrumb's nonsensical \".\\..\"), got evidence: %q", f.Evidence)
	}
}

// realServeIndexNoTrailingSlashBreadcrumbHTML reproduces a SECOND real
// shape of the identical breadcrumb-inflation bug (curled live,
// 2026-10-14, against the exact same OWASP Juice Shop instance):
// requesting the directory WITHOUT a trailing slash renders the
// current directory's own breadcrumb segment with a real, non-empty,
// self-referential href ("logs", linking back to itself) instead of
// the empty href the trailing-slash variant above uses -- not dots-
// shaped at all, so looksLikeFileLinkHref's structural dots-only check
// alone could never catch it. Only stripping the whole heading block
// (h1BlockRe) catches both variants at once.
const realServeIndexNoTrailingSlashBreadcrumbHTML = `<!DOCTYPE html>
<html>
<head><title>listing directory /support/logs</title></head>
<body>
<h1><a href=".\..">~</a> / <a href=".">support</a> / <a href="logs">logs</a> / </h1>
<ul id="files">
<li><a href="logs/access.log.2026-10-13">access.log.2026-10-13</a></li>
<li><a href="logs/access.log.2026-10-14">access.log.2026-10-14</a></li>
<li><a href="logs/audit.json">audit.json</a></li>
</ul>
</body>
</html>`

func TestTestLogDirectoryListing_SelfReferentialBreadcrumbLinkExcluded(t *testing.T) {
	srv := newListingServer(t, map[string]string{
		"/support/logs":                       realServeIndexNoTrailingSlashBreadcrumbHTML,
		"/support/logs/access.log.2026-10-13": "127.0.0.1 - - [13/Oct/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 512",
	}, 404)

	findings := TestLogDirectoryListing(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !strings.Contains(f.Evidence, "3 file-link(s) found") {
		t.Errorf("expected exactly 3 real file links counted (the breadcrumb's self-referential \"logs\" link must be excluded), got evidence: %q", f.Evidence)
	}
	if !strings.Contains(f.Evidence, "confirmed: fetching the listed file") {
		t.Errorf("expected the follow-up corroborating fetch to succeed against a REAL file link, got evidence: %q", f.Evidence)
	}
}

// spaShellPrefix/spaShellSuffix stand in for a single-page app's own
// catch-all response -- served, with HTTP 200, for literally any
// unmatched route, including the random nonexistent path
// httpcheck.FetchBaseline probes. spaShellHTML (built in the test
// itself, padded to EXACTLY match realServeIndexListingHTML's own
// length) reproduces the precise coincidental-length-similarity shape
// that caused the real live bug below -- byte-identical length is the
// most extreme case of "resembles the baseline", well inside its
// 10%+16-byte tolerance band.
const spaShellPrefix = `<!DOCTYPE html><html><head><title>OWASP Juice Shop</title></head><body><app-root></app-root><script>`
const spaShellSuffix = `</script></body></html>`

// TestTestLogDirectoryListing_NotSuppressedByUnrelatedSPACatchAllSameLength
// locks in a real bug found live (2026-10-14) during an actual full
// scan against OWASP Juice Shop: the real /support/logs/ listing page
// (a genuine, independently-confirmed serve-index listing with real
// file links) was being silently filtered out because its byte length
// happened to fall within httpcheck.LooksPresentAgainstBaselines' own
// generic 10%+16-byte "resembles the baseline" tolerance band of a
// COMPLETELY UNRELATED page -- the SPA's own catch-all index.html,
// served (status 200, not 404) for the random nonexistent path
// httpcheck.FetchBaseline probes. None of this file's other fixtures
// ever exercised this because they all default to a 404 for unmatched
// paths, so the baseline comparison was never actually being invoked
// against a same-status (200/200) pair until this test.
func TestTestLogDirectoryListing_NotSuppressedByUnrelatedSPACatchAllSameLength(t *testing.T) {
	padding := len(realServeIndexListingHTML) - len(spaShellPrefix) - len(spaShellSuffix)
	if padding < 0 {
		t.Fatalf("realServeIndexListingHTML is shorter than the fixed SPA shell prefix+suffix alone (%d bytes) -- adjust the fixture", len(spaShellPrefix)+len(spaShellSuffix))
	}
	spaShellHTML := spaShellPrefix + strings.Repeat("x", padding) + spaShellSuffix
	if len(spaShellHTML) != len(realServeIndexListingHTML) {
		t.Fatalf("fixture construction bug: spaShellHTML is %d bytes, wanted exactly %d", len(spaShellHTML), len(realServeIndexListingHTML))
	}

	// newListingServer's own default-status path always serves the
	// SAME body ("not found here") for every unmatched path, which
	// can't reproduce the real shape this test needs (an UNRELATED but
	// identical-length 200 page) -- a dedicated mux instead.
	mux := http.NewServeMux()
	mux.HandleFunc("/support/logs/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, realServeIndexListingHTML)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, spaShellHTML)
	})
	realSrv := httptest.NewServer(mux)
	defer realSrv.Close()

	findings := TestLogDirectoryListing(context.Background(), realSrv.Client(), realSrv.URL, nil)
	if len(findings) == 0 {
		t.Fatal("expected the real listing to still be found even though its length coincidentally resembles an unrelated 200 catch-all page, got none")
	}
	// net/http.ServeMux's own trailing-slash subtree redirect means
	// BOTH "/support/logs/" and "/support/logs" (one of this package's
	// own logDirListingCandidates) legitimately land on the real
	// listing here -- this test cares about "not suppressed", not
	// "exactly one candidate path happened to match".
	for _, f := range findings {
		if f.Severity != SeverityHigh || !f.Exploited {
			t.Errorf("expected High/Exploited:true for %q, got severity=%q exploited=%v", f.URL, f.Severity, f.Exploited)
		}
	}
}

func TestTestLogDirectoryListing_OnlyTriesCandidatePaths(t *testing.T) {
	var requested []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = append(requested, r.URL.Path)
		w.WriteHeader(404)
		fmt.Fprint(w, "not found")
	}))
	defer srv.Close()

	TestLogDirectoryListing(context.Background(), srv.Client(), srv.URL, nil)

	allowed := map[string]bool{}
	for _, p := range logDirListingCandidates {
		allowed[p] = true
	}
	for _, p := range requested {
		// FetchBaseline's own soft-404 probe (a random "/bbtool-
		// nonexistent-<hex>" path) is expected and not one of the
		// candidates under test here.
		if strings.HasPrefix(p, "/bbtool-nonexistent-") {
			continue
		}
		if !allowed[p] {
			t.Errorf("requested a path outside the candidate list: %q", p)
		}
	}
	if len(requested) == 0 {
		t.Fatal("expected at least one request (the soft-404 baseline probe)")
	}
}
