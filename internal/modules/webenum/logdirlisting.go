package webenum

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"bbtool/internal/httpcheck"
)

// logDirListingCandidates are common real-world conventions for an
// accidentally-exposed operational support/log directory -- found and
// root-caused live (2026-10-14) by reading OWASP Juice Shop's own real
// source: `app.use('/support/logs', serveIndexMiddleware,
// serveIndex('logs', {...}))` mounts the popular `serve-index` npm
// package's directory-listing HTML at "/support/logs", with
// "/support/logs/:file" serving each listed file's content directly.
// Neither the path shape nor the listing-generator shape is unique to
// Juice Shop -- "/logs", "/support/logs", "/admin/logs", "/debug/logs"
// are all realistic real-world conventions, and `serve-index`'s own
// default HTML output (and classic Apache/nginx "Index of /" autoindex
// pages) are common across the real world wherever a directory listing
// is accidentally left exposed, not a Juice-Shop-specific shape.
var logDirListingCandidates = []string{
	"/support/logs/",
	"/support/logs",
	"/logs/",
	"/logs",
	"/admin/logs/",
	"/debug/logs/",
	"/internal/logs/",
	"/_logs/",
	"/server-logs/",
}

// dirListingHeadingRe matches a real directory-listing generator's own
// title/heading text -- classic Apache/nginx autoindex pages literally
// say "Index of /..."; some listing generators instead say "Directory
// listing for/of ...". Found live (2026-10-14, OWASP Juice Shop): the
// real, popular `serve-index` npm package (confirmed directly against
// its own shipped template, node_modules/serve-index/public/*.html --
// `<title>listing directory {directory}</title>`, not assumed) uses
// YET a third wording, "listing directory", word order reversed from
// "directory listing" -- the original two-alternative regex missed
// this entirely, so a real serve-index-served listing (with real file
// links present) produced NO finding at all. serve-index is widely
// used across the real world for exactly this purpose, so this isn't
// a narrow Juice-Shop-specific fix. An ordinary page that happens to
// mention the word "logs" somewhere never has any of these three
// phrasings in a title/heading position.
var dirListingHeadingRe = regexp.MustCompile(`(?i)<(?:title|h1)[^>]*>\s*(?:index of\b|directory listing|listing directory)`)

// dirListingFileLinkRe matches an <a href="..."> whose target looks
// like a plain relative filename/path -- what every row of a real
// directory listing actually renders -- rather than an absolute URL
// elsewhere on (or off) the site, which is what an ordinary page's nav
// links look like. Deliberately excludes "../" (every listing's own
// "parent directory" link, present even for an otherwise-empty
// directory, so counting it would inflate the count without proving
// anything) and a bare "#"/empty href.
var dirListingFileLinkRe = regexp.MustCompile(`(?i)<a\s+[^>]*href\s*=\s*["']([^"'>]+)["']`)

// h1BlockRe matches a page's own <h1>...</h1> element (non-greedy, so
// it never spans past the first closing tag into real listing
// content). Found live (2026-10-14, a real Windows-hosted serve-index
// instance, OWASP Juice Shop): its own breadcrumb navigation row
// (always rendered inside <h1>, ABOVE the real file-listing rows) can
// contain a link whose href is neither a scheme/protocol-relative URL
// nor a pure "."/".." path segment -- requesting the directory WITHOUT
// a trailing slash renders the current directory's own breadcrumb
// segment as a real, non-empty, self-referential relative href (e.g.
// "logs", linking back to the same directory) -- which
// looksLikeFileLinkHref's own structural dots-only check cannot catch,
// since it isn't dots-shaped at all. Stripping the ENTIRE heading
// block before counting file links sidesteps enumerating every
// possible breadcrumb-link shape one at a time: every common listing
// generator (serve-index, Apache/nginx autoindex) renders its real
// file rows AFTER its own heading, never inside it.
var h1BlockRe = regexp.MustCompile(`(?is)<h1[^>]*>.*?</h1>`)

// minDirListingFileLinks is how many plausible file-link rows (see
// dirListingFileLinkRe) must be present alongside the heading/title
// signal before this is trusted as a real listing -- requiring the
// COMBINATION (never the heading alone, never link-count alone) is
// what keeps this from false-positiving on, say, a normal page that
// happens to render "Index of refraction" in a title plus a couple of
// ordinary nav links.
const minDirListingFileLinks = 2

// looksLikeFileLinkHref reports whether href plausibly names a file a
// directory-listing row would link to: not absolute (no scheme or
// protocol-relative "//"), not a bare fragment/empty, and not a pure
// "parent directory"/"self" navigation link -- every listing (even an
// otherwise-empty one) renders at least one of these, most commonly in
// its own breadcrumb row ABOVE the real file list, not just as the
// first file-table row. Checked structurally (every "/"-or-"\"-
// separated segment is "." or "..") rather than against a fixed set of
// literal strings: found live (2026-10-14, a Windows-hosted real
// serve-index instance, OWASP Juice Shop) that its breadcrumb's own
// "go to parent" link renders as ".\.." -- the OS-native path
// separator, not "../" -- which the original literal-string exclusion
// list missed entirely, both inflating the file-link count with a
// non-file link AND (being first in document order, before the real
// file-table rows) getting chosen as the "follow one listed link to
// corroborate" candidate, wasting that corroborating fetch on a
// nonsensical URL instead of a real file.
func looksLikeFileLinkHref(href string) bool {
	href = strings.TrimSpace(href)
	if href == "" || href == "#" {
		return false
	}
	lower := strings.ToLower(href)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "//") || strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "mailto:") {
		return false
	}
	normalized := strings.Trim(strings.NewReplacer("\\", "/").Replace(href), "/")
	if normalized == "" {
		return false
	}
	for _, seg := range strings.Split(normalized, "/") {
		if seg != "." && seg != ".." {
			return true
		}
	}
	return false
}

// looksLikeDirectoryListing reports whether body is a real, rendered
// directory-listing page: BOTH a listing-generator-shaped title/
// heading AND at least minDirListingFileLinks plausible file-link
// rows. Returns the matched file-link hrefs too (in document order),
// so a caller can follow one up for extra corroborating evidence.
func looksLikeDirectoryListing(body string) (ok bool, fileLinks []string) {
	if !dirListingHeadingRe.MatchString(body) {
		return false, nil
	}
	searchArea := h1BlockRe.ReplaceAllString(body, "")
	for _, m := range dirListingFileLinkRe.FindAllStringSubmatch(searchArea, -1) {
		if looksLikeFileLinkHref(m[1]) {
			fileLinks = append(fileLinks, m[1])
		}
	}
	if len(fileLinks) < minDirListingFileLinks {
		return false, nil
	}
	return true, fileLinks
}

// resolveListingLink joins a directory-listing's own relative href
// against the directory URL it was found on, using real RFC 3986
// reference resolution (net/url's own ResolveReference) -- the exact
// same algorithm a real browser applies. A plain string join was tried
// first and found live (2026-10-14) to be wrong for a real, common
// case: requesting a listing URL WITHOUT a trailing slash (one of this
// package's own logDirListingCandidates, e.g. "/support/logs") means
// relative hrefs resolve against that URL's PARENT directory
// ("/support/"), not against the URL itself -- confirmed directly
// against a real serve-index instance (OWASP Juice Shop), whose own
// hrefs in exactly this case already include the directory name
// itself (e.g. "logs/access.log..."), so a naive "dirURL + '/' + href"
// join doubled the directory segment ("/support/logs/logs/access.log
// ...", a real 404) instead of resolving to the real file. Proper
// reference resolution gets both the trailing-slash and non-trailing-
// slash cases right without hand-rolled special-casing.
func resolveListingLink(dirURL, href string) string {
	base, err := url.Parse(dirURL)
	if err != nil {
		if strings.HasSuffix(dirURL, "/") {
			return dirURL + href
		}
		return dirURL + "/" + href
	}
	ref, err := url.Parse(href)
	if err != nil {
		return dirURL + "/" + href
	}
	return base.ResolveReference(ref).String()
}

// TestLogDirectoryListing probes logDirListingCandidates under baseURL
// (scheme://host, no trailing slash) for an exposed directory listing
// of server log/support files. A genuine match is immediately
// High/Exploited:true -- the listing itself (a real directory-listing-
// generator's own HTML, matched structurally, never a bare keyword) IS
// the disclosure, the same reasoning this package's own
// content-validated sensitive-file checks already use for e.g.
// phpinfo.php or server-status (see sensitivefiles.go). As
// corroborating (not required) evidence, the first listed file link is
// fetched once -- if that succeeds too, its name and size are folded
// into the finding to prove real files are being served, not just
// named.
func TestLogDirectoryListing(ctx context.Context, client *http.Client, baseURL string, onAttempt func(string)) []Finding {
	var out []Finding
	for _, p := range logDirListingCandidates {
		select {
		case <-ctx.Done():
			return out
		default:
		}

		requestedURL := baseURL + p
		if onAttempt != nil {
			onAttempt("checking for an exposed log/support directory listing at " + requestedURL)
		}
		res := httpcheck.FetchPathDetailed(ctx, client, requestedURL)
		time.Sleep(150 * time.Millisecond) // be a polite scanner, same stagger CheckSensitivePaths already uses

		if res.Status != 200 {
			continue
		}
		if httpcheck.RedirectedAway(requestedURL, res.FinalURL) && !httpcheck.PathIsLoginShaped(requestedURL) {
			continue // bounced to a different host/path -- not served here (see httpcheck.RedirectedAway)
		}
		ok, fileLinks := looksLikeDirectoryListing(res.Body)
		if !ok {
			continue
		}
		// Deliberately NOT gated behind httpcheck.LooksPresentAgainstBaselines
		// (every other check in this package's own soft-404 guard) --
		// found live (2026-10-14, OWASP Juice Shop): a real serve-index
		// listing page's byte length can coincidentally fall within
		// that generic baseline comparison's 10%+16-byte tolerance band
		// of a COMPLETELY UNRELATED page (here, the SPA's own catch-all
		// index.html, served for any unmatched route including the
		// random nonexistent path FetchBaseline probes), causing a
		// textbook soft-404 guard to wrongly suppress a genuine,
		// already independently CONFIRMED finding. That guard exists to
		// catch a weak positive signal (merely "200 with some content")
		// masquerading as real; looksLikeDirectoryListing above is a
		// far stronger, structural, two-part signal (a listing-
		// generator's own title/heading AND 2+ plausible file-link
		// rows) no generic catch-all page coincidentally satisfies --
		// applying the weaker generic guard on top of it only ever
		// subtracts true positives, never adds safety.

		evidence := fmt.Sprintf("HTTP 200 directory-listing page at %s (title/heading matches \"Index of\"/\"Directory listing\", %d file-link(s) found)", requestedURL, len(fileLinks))
		if len(fileLinks) > 0 {
			fileURL := resolveListingLink(requestedURL, fileLinks[0])
			if onAttempt != nil {
				onAttempt("following a listed file link to confirm real content is served: " + fileURL)
			}
			fileRes := httpcheck.FetchPathDetailed(ctx, client, fileURL)
			time.Sleep(150 * time.Millisecond)
			if fileRes.Status == 200 && fileRes.Length > 0 {
				evidence += fmt.Sprintf(" -- confirmed: fetching the listed file %q also succeeded (HTTP 200, %d bytes)", fileLinks[0], fileRes.Length)
			}
		}

		out = append(out, Finding{
			Title:    "Exposed directory listing of server log/support files",
			Severity: SeverityHigh,
			Description: "A directory listing of what appears to be a server log/support-files folder is publicly accessible. This discloses filenames (and, by following a listed link, " +
				"file content) an attacker would otherwise have to guess blindly -- access/error logs commonly leak visitor IPs, requested URLs (including any secrets accidentally placed in a " +
				"query string), stack traces, and internal file-system paths.",
			Evidence:   evidence,
			URL:        requestedURL,
			RawRequest: res.RawReq,
			Exploited:  true,
		})
	}
	return out
}
