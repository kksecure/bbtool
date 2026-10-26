// locate.go answers the question classifyStored/eicarFinding/
// mimeSniffProbe used to give up on far too quickly: "the upload
// response gave no obvious link -- where did the file actually end up?"
//
// A real upload endpoint reveals its stored file's location in more
// shapes than a plain HTML href/src ever covers:
//   - a JSON API response (`{"avatar_url": "/media/ab12.png"}`) has no
//     href/src attributes at all, but the same quoted-string shape;
//   - the page can redirect somewhere that names the file only in ITS
//     OWN body, not the immediate upload response (already handled for
//     free on the HTTP path, since the shared *http.Client follows
//     redirects, so submitResult.body IS the landed-on page's body --
//     see authcrawl.HTTPClient's CheckRedirect);
//   - the file can simply not be named anywhere obvious, but still show
//     up as a brand-new link on the same page that didn't exist before
//     the upload (e.g. a "current avatar" field that changes value);
//   - or, as a last resort, the server may have stored it at one of a
//     handful of extremely common upload-directory conventions, keyed
//     by the exact (highly unique, marker-bearing) filename bbtool
//     itself chose.
//
// Every method below only ever LOCATES a candidate URL and fetches it --
// deciding whether that candidate's content actually proves exploitation
// stays entirely payload.classify's job, unchanged. A wrong guess here
// can at worst produce an honest "checked <URL>, not exploitable"
// finding; it can never fabricate a false Exploited:true, since that
// still requires the fetched content to contain payload.classify's own
// real marker/execution signal.
package uploadtest

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"bbtool/internal/htmlform"
	"bbtool/internal/httpcheck"
)

// containsAsBoundedToken reports whether target appears in s at a
// position where the characters immediately before and after (if any)
// are NOT alphanumeric -- i.e. target appears as a whole path segment/
// filename, not embedded inside a larger word. Every filename/marker-
// matching helper in this package uses this instead of a bare
// strings.Contains: a long, random marker (bbtool's own convention) is
// for all practical purposes immune to a false match either way, so
// this costs nothing for the common case -- but a short, generic
// payload filename ("con", "prn", "aux", ".", "..") used as a bare
// substring search can match completely unrelated page content purely
// by coincidence. Found live (2026-09-24, a real 37.27.30.183 scan):
// searching for the filename "con" matched the unrelated link
// "mailto:contact@company.com" ("contact" contains "con"), misreporting
// an ordinary contact-page mailto link as the upload's own location.
func containsAsBoundedToken(s, target string) bool {
	if target == "" {
		return false
	}
	isBoundary := func(r rune) bool { return !(unicode.IsLetter(r) || unicode.IsDigit(r)) }
	for start := 0; start < len(s); {
		idx := strings.Index(s[start:], target)
		if idx < 0 {
			return false
		}
		absIdx := start + idx
		beforeOK := absIdx == 0 || isBoundary(rune(s[absIdx-1]))
		afterIdx := absIdx + len(target)
		afterOK := afterIdx >= len(s) || isBoundary(rune(s[afterIdx]))
		if beforeOK && afterOK {
			return true
		}
		start = absIdx + 1
	}
	return false
}

// pageSnapshot is a page's extracted set of candidate file-location
// strings, captured once before any upload happens against a given
// form. Comparing a fresh snapshot taken AFTER an upload against this
// one is what lets resolveUploadedFile notice a file whose name the
// server generated itself (a hash, an incrementing ID) and which
// therefore never appears anywhere a plain filename search would catch.
//
// learnedDir is a pointer (not a plain string) so that, even though
// pageSnapshot itself is passed AROUND by value everywhere (classifyStored/
// eicarFinding/mimeSniffProbe/resolveUploadedFile all take a `before
// pageSnapshot` argument, copied at each call), every one of those
// copies still shares the SAME underlying string -- a write through any
// one of them is visible to all the others. Test()/TestViaBrowser()
// each build exactly ONE pageSnapshot per form (via snapshotPage) and
// reuse it across that form's ENTIRE payload battery, so this is what
// lets resolveUploadedFile remember, across payload attempts within the
// SAME form, a real upload directory it already confirmed once --
// see resolveUploadedFile's own doc comment for why this matters. nil
// in a bare `pageSnapshot{}` test literal (no directory learned, no
// directory reused) -- resolveUploadedFile checks for nil before ever
// dereferencing it, so this is a purely additive, backward-compatible
// field.
//
// learnedDirConfirmed distinguishes learnedDir's two genuinely different
// sources: discoverCommonAssetDirectory's own pre-upload GUESS (a
// directory that merely shares 2+ existing asset links on the page --
// plausible, never actually proven to be where uploads go) versus a
// directory resolveUploadedFile has ACTUALLY confirmed by fetching a
// real uploaded file back from it. Found live (2026-09-28,
// ems.dotsquares.com): discoverCommonAssetDirectory guessed
// "/bugreport" from the page's own static-asset links (an MVC app whose
// shared bundling path has nothing to do with where uploaded files
// actually get served from -- confirmed directly: a plain GET to
// "/bugreport" 302-redirects to "/Login", and every one of 27 retried
// payloads STILL failed to locate anything under it), yet
// retryUnresolvedLocations' own log line unconditionally said "a REAL
// upload directory... has been learned from a LATER ATTEMPT in this
// same battery" -- a flatly false claim for a directory that was never
// an attempt's result at all, still exactly what it was pre-seeded with
// before the first payload even ran. Nil in a bare `pageSnapshot{}` test
// literal (treated as "not confirmed", same as false) -- purely
// additive, same backward-compatibility reasoning as learnedDir itself.
type pageSnapshot struct {
	fetched             bool
	links               map[string]bool
	learnedDir          *string
	learnedDirConfirmed *bool
}

// learnedDirIsConfirmed reports whether before.learnedDir (if any) was
// actually proven by a real resolveUploadedFile hit, as opposed to still
// being discoverCommonAssetDirectory's own unconfirmed pre-upload guess.
// nil (a bare pageSnapshot{} test literal, or a caller that never wired
// the new field through) is treated as "not confirmed" -- the safe
// default, since claiming confirmation is the actual harm this exists to
// prevent, not failing to claim it.
func learnedDirIsConfirmed(s pageSnapshot) bool {
	return s.learnedDirConfirmed != nil && *s.learnedDirConfirmed
}

// confirmedLearnedDir returns before.learnedDir's value ONLY when it's
// actually confirmed (see learnedDirIsConfirmed) -- what Test()/
// TestViaBrowser() hand back to a caller (their own returned learnedDir,
// and every seedDir chained into a sibling battery) so an unconfirmed
// discoverCommonAssetDirectory guess for THIS form never leaks out to
// poison another page's/host's priority-directory cache with something
// that was never actually proven. Still fine, and still tried, as a
// LOCAL priorityDir guess for this one form's own retry pass -- this
// only gates what gets propagated OUTWARD.
func confirmedLearnedDir(s pageSnapshot) string {
	if !learnedDirIsConfirmed(s) || s.learnedDir == nil {
		return ""
	}
	return *s.learnedDir
}

// snapshotPage fetches pageURL and extracts every URL/path-shaped
// candidate string from its body. Best-effort: a fetch failure just
// means an empty, unfetched snapshot -- diffing against it later is
// simply skipped, never treated as an error the caller has to handle.
//
// learnedDir starts seeded with discoverCommonAssetDirectory's own
// best-effort guess (see its doc comment) rather than empty -- a real,
// adaptive head start for resolveUploadedFile's fuzz tier that works
// even when every payload in the whole battery fails to reveal a
// location any other way (a real live gap: a TWiki target's own
// attachment convention, "/pub/<Web>/<PageName>/", is nowhere in
// fuzzDirNames' generic list and the page offered no upload response
// clue at all, so NOTHING in the battery ever got located). Any LATER
// genuinely confirmed directory (resolveUploadedFile's own wrapper,
// once a real upload is actually found) still overwrites this initial
// guess -- see that wrapper's own doc comment.
func snapshotPage(ctx context.Context, client *http.Client, pageURL string) pageSnapshot {
	if pageURL == "" {
		return pageSnapshot{learnedDir: new(string), learnedDirConfirmed: new(bool)}
	}
	body, _, err := fetch(ctx, client, pageURL)
	if err != nil {
		// Found live (2026-09-28 re-audit): this used to return a bare
		// pageSnapshot{} here -- a nil learnedDir -- on a plain
		// transient fetch failure of the page being tested RIGHT NOW.
		// Test()/TestViaBrowser()'s own seedDir application
		// (`if seedDir != "" && before.learnedDir != nil { ... }`)
		// silently no-ops when learnedDir is nil, which meant a
		// network hiccup on THIS ONE page fetch discarded scan.go's
		// entire cross-call hostUploadDir cache -- a real, already-
		// confirmed directory from testing a DIFFERENT page on the
		// SAME host -- for this whole battery, with no log/warning at
		// all. A network hiccup is exactly the case that cache should
		// still help with, not the case it silently stops working for.
		return pageSnapshot{learnedDir: new(string), learnedDirConfirmed: new(bool)}
	}
	links := extractCandidateLinks(pageURL, body)
	learnedDir := discoverCommonAssetDirectory(links)
	// learnedDirConfirmed starts false even when learnedDir is non-empty
	// here -- discoverCommonAssetDirectory's own result is a plausible
	// GUESS, not a proven upload location (see pageSnapshot's own doc
	// comment for the live, confirmed case this distinction exists for).
	return pageSnapshot{fetched: true, links: links, learnedDir: &learnedDir, learnedDirConfirmed: new(bool)}
}

// discoverCommonAssetDirectory looks for a directory that TWO OR MORE
// distinct, real-extension files already referenced on the page (before
// any upload ever happens) share -- purely adaptive, with no assumption
// at all about what the directory is actually NAMED, unlike
// fuzzDirNames' fixed list (which can only ever cover names common
// enough across the whole web to bother hardcoding, and is structurally
// blind to a specific project's own unusual convention -- e.g. TWiki's
// real "/pub/<Web>/<PageName>/" attachment path, found live 2026-09-28
// against a real target where this was the ONLY viable signal: the page
// had no existing attachments shown at all on the SPECIFIC page tested,
// but its sibling pages elsewhere in the same crawl did, so this still
// needs at least one still-live example somewhere in `links` to work
// from -- an honest limitation, not a guess, same as every other tier
// in this file). Two or more files sharing a directory is meaningfully
// different from "the page happens to link to exactly one CSS file
// somewhere" -- a single match is too weak a signal (that's just any
// ordinary static-asset reference) to bother prioritizing over the
// generic fuzzDirNames list. Deterministic (sorted) tie-breaking: map
// iteration order is randomized, and two DIFFERENT directories tying on
// the same file count must still pick the same one on every call for
// this to be worth caching into pageSnapshot.learnedDir at all.
// Returns "" when no directory is shared by 2+ distinct files.
func discoverCommonAssetDirectory(links map[string]bool) string {
	counts := map[string]int{}
	for link := range links {
		u, err := url.Parse(link)
		if err != nil || u.Path == "" || path.Ext(u.Path) == "" {
			continue // not a file-shaped link at all (path.Ext is the same "looks like a real file" signal looksLikePathOrURL already uses)
		}
		dir := path.Dir(u.Path)
		if dir == "" || dir == "." || dir == "/" {
			continue // too shallow (the host root itself) to be a meaningful signal
		}
		counts[u.Scheme+"://"+u.Host+dir]++
	}
	var dirs []string
	for dir := range counts {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	best, bestCount := "", 1 // require at least 2 distinct files sharing a directory
	for _, dir := range dirs {
		if counts[dir] > bestCount {
			best, bestCount = dir, counts[dir]
		}
	}
	return best
}

// candidateStringRe pulls every quoted string out of a response body.
// An HTML attribute value (href="...", src="...") and a JSON string
// value (e.g. "avatar_url": "...") are syntactically identical from a
// plain-text regex's point of view, so this one pattern covers both
// response shapes instead of needing a separate JSON-specific parser --
// deliberately so: a real API response's exact structure (nested how
// many levels deep, under which key) varies far more than "the value is
// a quoted string" does.
var candidateStringRe = regexp.MustCompile(`["']([^"'<>\s]{1,300})["']`)

// looksLikePathOrURL filters candidateStringRe's matches down to ones
// actually shaped like a file location: an absolute URL, a root-relative
// path, or a relative path/bare filename ending in a real file
// extension. Without this, an unrelated quoted token (a CSS class name,
// an "isActive" flag) would just as easily satisfy candidateStringRe.
func looksLikePathOrURL(s string) bool {
	if s == "" || strings.ContainsAny(s, " \t\n\r") {
		return false
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "/") {
		return true
	}
	return path.Ext(s) != ""
}

// extractCandidateLinks resolves every plausible location string found
// in body into an absolute URL against pageURL, deduplicated into a set.
func extractCandidateLinks(pageURL, body string) map[string]bool {
	out := map[string]bool{}
	for _, m := range candidateStringRe.FindAllStringSubmatch(body, -1) {
		val := m[1]
		if !looksLikePathOrURL(val) {
			continue
		}
		resolved, err := (htmlform.Form{Action: val}).ResolveAction(pageURL)
		if err != nil {
			continue
		}
		out[resolved] = true
	}
	return out
}

// findAnyStringContaining scans body (and, via looksLikePathOrURL, any
// other quoted-string-shaped source) for a candidate location string
// containing target, resolving the first match against baseURL. This
// generalizes the older href/src-only findLinkTo to ANY quoted string --
// the only way a JSON API's own "path"/"url"/"file" field can ever be
// recognized, since it has no href/src attribute syntax at all.
func findAnyStringContaining(baseURL, body, target string) string {
	if target == "" {
		return ""
	}
	for _, m := range candidateStringRe.FindAllStringSubmatch(body, -1) {
		val := m[1]
		if !containsAsBoundedToken(val, target) || !looksLikePathOrURL(val) {
			continue
		}
		if resolved, err := (htmlform.Form{Action: val}).ResolveAction(baseURL); err == nil {
			return resolved
		}
	}
	return findBareFilePathContaining(baseURL, body, target)
}

// isBarePathChar reports whether r can appear in a bare (unquoted)
// relative/absolute path mention -- the character class
// findBareFilePathContaining walks backward over.
func isBarePathChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("./_-~", r)
}

// findBareFilePathContaining is findAnyStringContaining's unquoted
// counterpart: candidateStringRe (and therefore findAnyStringContaining)
// only ever recognizes a location string delimited by real quote
// characters (an href/src attribute, a JSON string value) -- structurally
// blind to a server that simply prints the stored path as plain response
// TEXT, no quotes at all. Found live (2026-09-28, server.vulnapp.id -- a
// DVWA target, the single most common training/CTF app this project's own
// users are taught against): its real upload.php success message is
// exactly `<pre>../../hackable/uploads/shell.php succesfully
// uploaded!</pre>` -- the real, correct, server-confirmed path sitting
// right there in the response body, plain and unquoted, which every prior
// tier of this file's own location-finding could never see. Confirmed
// directly by uploading a real payload to the live target and reading the
// raw response, not guessed from documentation.
//
// Finds target (the uploaded filename or its marker) as a bounded token
// anywhere in body, then walks backward from that occurrence collecting
// contiguous path-shaped characters to recover whatever relative/absolute
// prefix precedes it in the surrounding text (e.g. "../../hackable/uploads/"
// in front of "shell.php"). Requires at least one "/" in the recovered
// candidate -- a bare filename with no directory context at all is
// indistinguishable from an unrelated mention of the same name by this
// method alone, and the quoted-string tier above already covers that case
// safely (real quote delimiters, not just word-boundary logic, bound it).
// Tries every occurrence of target in body, not just the first, so an
// unrelated earlier mention with no "/" nearby doesn't shadow a real one
// later in the same page.
func findBareFilePathContaining(baseURL, body, target string) string {
	if target == "" {
		return ""
	}
	searchFrom := 0
	for {
		idx := strings.Index(body[searchFrom:], target)
		if idx < 0 {
			return ""
		}
		idx += searchFrom
		searchFrom = idx + 1

		start := idx
		for start > 0 && isBarePathChar(rune(body[start-1])) {
			start--
		}
		end := idx + len(target)
		candidate := body[start:end]
		if !strings.Contains(candidate, "/") {
			continue
		}
		if resolved, err := (htmlform.Form{Action: candidate}).ResolveAction(baseURL); err == nil {
			return resolved
		}
	}
}

// pageLooksStable takes a SECOND independent snapshot of pageURL (first
// is whatever was already captured before any upload happened) and
// reports whether the two agree exactly -- zero links differ either
// way. Called once per form, before any payload runs, so
// resolveUploadedFile's renamed-with-no-trace fallback knows whether a
// bare new link found later can be trusted on its own (a page proven to
// have zero natural churn) or needs independent corroboration (a page
// that's shown itself to change on its own even without any upload).
func pageLooksStable(ctx context.Context, client *http.Client, pageURL string, first pageSnapshot) bool {
	if !first.fetched {
		return false
	}
	second := snapshotPage(ctx, client, pageURL)
	if !second.fetched {
		return false
	}
	return len(newLinksSince(first, second)) == 0 && len(newLinksSince(second, first)) == 0
}

// newLinksSince returns links present in after but absent from before --
// this specific upload's most likely effect on the page.
func newLinksSince(before, after pageSnapshot) []string {
	if !before.fetched || !after.fetched {
		return nil
	}
	var out []string
	for link := range after.links {
		if before.links[link] {
			continue
		}
		out = append(out, link)
	}
	return out
}

// maxFuzzCandidates bounds how many directory guesses resolveUploadedFile
// will actually request when every smarter method comes up empty -- a
// real extra HTTP request each, so this stays small enough that one
// upload form's whole payload battery doesn't multiply into hundreds of
// requests purely on a target that never reveals a file's location any
// other way.
const maxFuzzCandidates = 16

// fuzzDirNames are common upload-storage directory names worth trying
// with the exact uploaded filename as a last resort -- generalized from
// HackTricks' own upload-testing guidance and common real-world
// framework conventions (Laravel/Django-style "storage", WordPress-style
// "wp-content/uploads", a bare "uploads"/"files"/"media", etc.).
// Deliberately does NOT attempt a date-based subdirectory (WordPress's
// real wp-content/uploads/YYYY/MM/ layout) -- that's an unbounded search
// space this stays honest about not covering; the flat guess is still
// tried since some configurations disable the date-based split.
var fuzzDirNames = []string{
	"uploads", "upload", "files", "file", "media", "assets/uploads",
	"public/uploads", "storage", "storage/uploads", "images", "img",
	"static/uploads", "content/uploads", "userfiles", "attachments",
	"wp-content/uploads",
}

// fuzzCandidatePaths builds the bounded set of directory-guess URLs to
// try when nothing else reveals a location: priorityDir (if set --
// see pageSnapshot.learnedDir's own doc comment) tried FIRST, then
// fuzzDirNames under the host root, plus the exact filename dropped
// directly next to the page and next to the form's own action URL (the
// simplest possible layout: no subdirectory at all).
func fuzzCandidatePaths(pageURL, actionURL, filename, priorityDir string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(u string) {
		if u == "" || seen[u] {
			return
		}
		seen[u] = true
		out = append(out, u)
	}

	// A directory resolveUploadedFile already confirmed ONCE this run
	// (via real evidence -- a redirect, an embedded link, ...) for THIS
	// same form is a far stronger signal than any generic name in
	// fuzzDirNames below could ever be -- a real app's own upload
	// directory (found live, 2026-09-28: "/up/" on a real target, which
	// isn't -- and can't exhaustively be -- in the generic list at all)
	// is worth trying before falling back to guessing from scratch again
	// for every subsequent payload in the same battery.
	if priorityDir != "" {
		add(priorityDir + "/" + filename)
	}
	if root, err := hostRootURL(pageURL); err == nil {
		for _, dir := range fuzzDirNames {
			add(root + "/" + dir + "/" + filename)
		}
	}
	if dir, err := dirOfURL(pageURL); err == nil {
		add(dir + "/" + filename)
	}
	if dir, err := dirOfURL(actionURL); err == nil {
		add(dir + "/" + filename)
	}
	return out
}

func hostRootURL(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	u.Path, u.RawQuery, u.Fragment = "", "", ""
	return strings.TrimSuffix(u.String(), "/"), nil
}

func dirOfURL(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	u.Path = path.Dir(u.Path)
	u.RawQuery, u.Fragment = "", ""
	return strings.TrimSuffix(u.String(), "/"), nil
}

// locatedFile is one candidate location resolveUploadedFile has already
// fetched. note records how it was found, purely for the eventual
// finding's own wording -- it never changes the exploitation verdict,
// which always stays payload.classify's own content-based decision.
type locatedFile struct {
	url          string
	body         string
	contentType  string
	nosniff      bool      // only meaningful to mimeSniffProbe -- the X-Content-Type-Options response header
	lastModified time.Time // zero if absent/unparseable -- see looksRecentlyModified
	note         string
}

// fetchCandidate fetches u directly so it can capture Last-Modified
// alongside Content-Type/nosniff in one request -- every caller gets
// all three for free; one that doesn't care simply ignores the fields
// it doesn't use.
func fetchCandidate(ctx context.Context, client *http.Client, u, note string) (locatedFile, bool) {
	time.Sleep(200 * time.Millisecond) // give the server a moment before fetching back
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return locatedFile{}, false
	}
	req.Header.Set("User-Agent", "bbtool/0.1 (authorized-scan)")
	resp, err := client.Do(req)
	if err != nil {
		return locatedFile{}, false
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))

	var lastModified time.Time
	if lm := resp.Header.Get("Last-Modified"); lm != "" {
		if t, err := http.ParseTime(lm); err == nil {
			lastModified = t
		}
	}
	nosniff := strings.EqualFold(strings.TrimSpace(resp.Header.Get("X-Content-Type-Options")), "nosniff")
	return locatedFile{
		url: u, body: string(raw), contentType: resp.Header.Get("Content-Type"),
		nosniff: nosniff, lastModified: lastModified, note: note,
	}, true
}

// recentUploadWindow bounds how long ago a candidate's Last-Modified
// timestamp may be and still count as "just created by this upload" --
// generous enough to absorb clock skew and a slow server, small enough
// that a file that's been sitting there for hours/days can't coincidentally
// qualify. clockSkewTolerance allows a candidate's Last-Modified to be
// reported a few seconds ahead of bbtool's own clock (an ordinary NTP
// drift, not a red flag) without being rejected as "not recent".
const (
	recentUploadWindow = 2 * time.Minute
	clockSkewTolerance = 10 * time.Second
)

// looksRecentlyModified reports whether lf's Last-Modified header (if
// any) is consistent with having been created by an upload that just
// happened -- a real, content-independent signal that works even for a
// payload whose fetched-back body would otherwise give no hint at all
// (a binary file, or one whose content the server transformed).
func looksRecentlyModified(lf locatedFile) bool {
	if lf.lastModified.IsZero() {
		return false
	}
	age := time.Since(lf.lastModified)
	return age >= -clockSkewTolerance && age <= recentUploadWindow
}

// contentMatchesExactly reports whether lf's fetched-back body is
// byte-for-byte identical to what was actually uploaded -- the same
// "upload a known payload, download it back, compare" verification
// real-world file-upload testing guidance (e.g. Aptive's own upload
// test checklist) recommends, generalized from a manual checksum
// comparison into an automatic one. Only meaningful when the file was
// stored as-is (not executed/transformed) -- an executed PHP payload's
// served output is its script's STDOUT, not its source, so this
// naturally returns false for that case; looksRecentlyModified and the
// marker/filename-based methods above are what cover execution instead.
func contentMatchesExactly(lf locatedFile, p payload) bool {
	return len(p.content) > 0 && lf.body == string(p.content)
}

// searchTargets is the priority order of substrings to look for in a
// candidate string: the exact uploaded filename first (names exactly
// THIS attempt, not a sibling payload from the same battery), then the
// per-form marker as a fallback -- payloadsFor generates ONE marker
// shared by the whole payload battery for a given form, so a marker-only
// match can't distinguish which of several closely-related bypass
// variants it belongs to, but is still far more likely to survive
// server-side filename sanitization than the full filename is.
func searchTargets(p payload) []string {
	var out []string
	if p.filename != "" {
		out = append(out, p.filename)
	}
	if p.marker != "" && p.marker != p.filename {
		out = append(out, p.marker)
	}
	return out
}

// resolveUploadedFile tries, in escalating order, every method this
// file's own doc comment describes, and actually fetches the first
// candidate that matches: the location submit()/submitViaBrowser already
// found from direct redirect/href evidence (res.url); any quoted string
// -- a JSON field or an HTML link alike -- anywhere in the immediate
// response body (or, for the browser-driven path, the live page's
// current HTML after whatever navigation the upload triggered, passed as
// extraBody) naming the uploaded filename or its marker; a brand-new
// link that appeared on the form's own page after upload but wasn't
// there before AND names the filename or marker (catches a server that
// renames the file, as long as the rename still contains one of them --
// e.g. a date-prefixed name); a bounded directory-guess fuzz using the
// exact uploaded filename; a brand-new link that names NEITHER at all
// (catches a server that generates a completely unrelated name -- a
// hash, a sequential ID -- for the file), trusted only when independently
// corroborated (see resolveRenamedWithNoTrace's own doc comment); and,
// finally, a directory-listing (autoindex) probe of the same common
// upload directories, again requiring independent corroboration.
// pageIsStable records whether two independent page loads taken before
// any upload happened produced the IDENTICAL set of links -- see
// Test()/TestViaBrowser()'s own computation of it -- which lets the
// "brand-new link, no trace" tier trust a single new link on a PROVEN
// static page without needing content/timing corroboration at all.
// Returns nil only when every method comes up empty.
//
// Thin wrapper around resolveUploadedFileCore: reads before.learnedDir
// (if any -- see pageSnapshot's own doc comment) as this call's
// priority directory-guess, and -- whenever a location IS resolved --
// records that result's own directory back into before.learnedDir, so
// the NEXT payload attempt against this same form (Test()/
// TestViaBrowser() share one pageSnapshot across a form's whole
// battery) tries this real, confirmed directory FIRST instead of
// re-guessing from the generic fuzzDirNames list every single time.
// Found live (2026-09-28, a real 37.27.30.183 scan): a real upload
// directory ("/up/") got discovered exactly this way for ONE payload
// (whose response happened to reveal it) but was never reused for the
// other ~15 payloads in the same battery, each of which then had to
// (and did) come up with an honest "couldn't locate it to verify"
// instead of a real confirmed-or-denied execution result.
func resolveUploadedFile(ctx context.Context, client *http.Client, form UploadForm, p payload, res submitResult, before pageSnapshot, hostBaseline httpcheck.Baseline, extraBody string, pageIsStable bool) *locatedFile {
	priorityDir := ""
	if before.learnedDir != nil {
		priorityDir = *before.learnedDir
	}
	lf := resolveUploadedFileCore(ctx, client, form, p, res, before, hostBaseline, extraBody, pageIsStable, priorityDir)
	if lf != nil && before.learnedDir != nil {
		if dir, err := dirOfURL(lf.url); err == nil && dir != "" {
			*before.learnedDir = dir
			// This directory just came from an ACTUAL located file, not
			// discoverCommonAssetDirectory's pre-upload guess -- see
			// pageSnapshot.learnedDirConfirmed's own doc comment for why
			// that distinction matters.
			if before.learnedDirConfirmed != nil {
				*before.learnedDirConfirmed = true
			}
		}
	}
	return lf
}

// resolveUploadedFileCore is resolveUploadedFile's actual implementation
// -- split out so the directory-learning wrapper above has exactly one
// place to intercept every return path uniformly, instead of needing to
// duplicate that bookkeeping at each of this function's several early
// returns.
func resolveUploadedFileCore(ctx context.Context, client *http.Client, form UploadForm, p payload, res submitResult, before pageSnapshot, hostBaseline httpcheck.Baseline, extraBody string, pageIsStable bool, priorityDir string) *locatedFile {
	if res.url != "" {
		if lf, ok := fetchCandidate(ctx, client, res.url, "the upload response's own redirect/link pointed directly at it"); ok {
			return &lf
		}
	}

	targets := searchTargets(p)
	for _, body := range []string{res.body, extraBody} {
		if body == "" {
			continue
		}
		for _, target := range targets {
			if u := findAnyStringContaining(form.ActionURL, body, target); u != "" {
				if lf, ok := fetchCandidate(ctx, client, u, "found in the upload response (a JSON field or an embedded link)"); ok {
					return &lf
				}
			}
		}
	}

	after := snapshotPage(ctx, client, form.PageURL)
	newLinks := newLinksSince(before, after)
	for _, target := range targets {
		for _, link := range newLinks {
			if containsAsBoundedToken(link, target) {
				if lf, ok := fetchCandidate(ctx, client, link, "a new link naming it appeared on the form's own page after upload"); ok {
					return &lf
				}
			}
		}
	}

	for i, candidate := range fuzzCandidatePaths(form.PageURL, form.ActionURL, p.filename, priorityDir) {
		if i >= maxFuzzCandidates {
			break
		}
		status, length, body, _ := httpcheck.FetchPath(ctx, client, candidate)
		if !httpcheck.LooksPresentAgainstBaselines(status, length, body, hostBaseline) {
			continue
		}
		// The candidate URL itself already embeds the exact,
		// marker-bearing uploaded filename -- that uniqueness IS the
		// identity check, so no further content match is required here
		// (and can't be, uniformly: an EICAR/binary payload's own body
		// never echoes its filename back). Re-fetched via fetchCandidate
		// (not the FetchPath result above) so mimeSniffProbe still gets
		// a real X-Content-Type-Options header reading, not a false
		// "missing" default.
		if lf, ok := fetchCandidate(ctx, client, candidate, "found by trying common upload-directory locations with the uploaded filename"); ok {
			return &lf
		}
	}

	if lf := resolveRenamedWithNoTrace(ctx, client, p, newLinks, pageIsStable); lf != nil {
		return lf
	}

	if lf := resolveOverwrittenExisting(ctx, client, p, before, after); lf != nil {
		return lf
	}

	return resolveViaDirectoryListing(ctx, client, form, p, hostBaseline)
}

// maxExistingLinkChecks bounds how many of the page's EXISTING (not new)
// links resolveOverwrittenExisting will re-fetch and check -- each is a
// real extra request.
const maxExistingLinkChecks = 10

// prioritizeMediaLinks sorts links deterministically (alphabetically),
// then stably partitions them so ones with a real file extension --
// more likely to be an image/media/upload reference than a bare
// navigational path -- are checked first. See
// resolveOverwrittenExisting's own doc comment for why relying on raw
// map iteration order here was a real bug, not just a style nit.
func prioritizeMediaLinks(links []string) []string {
	sort.Strings(links)
	sort.SliceStable(links, func(i, j int) bool {
		return path.Ext(links[i]) != "" && path.Ext(links[j]) == ""
	})
	return links
}

// resolveOverwrittenExisting handles a case none of the tiers above can:
// an upload that overwrites a FIXED, already-visible reference IN PLACE
// -- a profile picture always shown at the same "storage/<id>.png"-
// shaped URL, say -- rather than creating any new link at all.
// newLinksSince (and therefore resolveRenamedWithNoTrace) can never
// catch this: the URL was already present in BOTH the before and after
// snapshot, unchanged, so it never shows up as "new". Found live
// (2026-09-24, dssectrainer.24livehost.com): a real photo-upload widget
// whose page always references the exact same image path regardless of
// what's actually been uploaded -- every "new link" based method
// correctly found nothing, because there genuinely was nothing new to
// find.
//
// Checks a bounded number of the page's EXISTING links (present both
// before and after) and requires the SAME independent corroboration
// resolveRenamedWithNoTrace's own tier does before trusting one: an
// exact byte-for-byte content match, or a suspiciously recent
// Last-Modified. Never trusted on stability alone the way a genuinely
// NEW link can be -- an existing link being merely PRESENT proves
// nothing about whether ITS content just changed, so pageIsStable
// (which only speaks to whether the page's LINK SET churns) isn't a
// valid signal here.
func resolveOverwrittenExisting(ctx context.Context, client *http.Client, p payload, before, after pageSnapshot) *locatedFile {
	if !before.fetched || !after.fetched {
		return nil
	}
	var existing []string
	for link := range after.links {
		if before.links[link] {
			existing = append(existing, link)
		}
	}
	// Deterministic, prioritized order -- NOT a bare range over
	// after.links. Found via a dedicated audit (2026-09-24, before this
	// project's first live bug-bounty use): Go map iteration order is
	// randomized per call, so checking "the first maxExistingLinkChecks
	// entries" directly off the map meant whether the genuinely-
	// overwritten reference (e.g. a profile picture) got checked at all
	// was pure luck on any real page with more existing links than that
	// bound (nav menus, footers, image galleries are all common on real
	// targets) -- this tier could silently miss the exact case it was
	// built for, non-deterministically, scan to scan.
	existing = prioritizeMediaLinks(existing)
	if len(existing) > maxExistingLinkChecks {
		existing = existing[:maxExistingLinkChecks]
	}
	for _, link := range existing {
		lf, ok := fetchCandidate(ctx, client, link, "an existing reference on the form's own page (e.g. a profile picture) was re-checked and its content now corroborates the upload")
		if !ok {
			continue
		}
		if contentMatchesExactly(lf, p) {
			return &lf
		}
		// See payload.weakLocationCorroborationUnsafe's own doc comment:
		// recency alone is only trusted for a payload whose classify
		// step independently requires a random per-attempt marker --
		// svgXXEPayload/eicarPayload don't, so an unrelated recently-
		// touched file could otherwise fabricate a false positive with
		// zero real relation to this upload.
		if !p.weakLocationCorroborationUnsafe && looksRecentlyModified(lf) {
			return &lf
		}
	}
	return nil
}

// maxUnconfirmedDiffCandidates bounds how many of newLinksSince's
// results resolveRenamedWithNoTrace will actually fetch and check --
// each is a real extra request, and a page with a lot of unrelated
// churn (ads, "latest comment" widgets) could otherwise return dozens.
const maxUnconfirmedDiffCandidates = 8

// resolveRenamedWithNoTrace is the fallback for a server that renames
// an upload to something with ZERO textual relation to the original
// filename or marker (a content hash, a sequential ID, a random UUID) --
// the one real gap the filename/marker-based methods above structurally
// cannot cover, since there's nothing left to search FOR. A brand-new
// link appearing on the page right after upload is still a real signal,
// but on its own it's exactly the failure mode this package used to
// avoid entirely: an ad slot or a "latest comment" widget refreshing its
// own unrelated link between two ordinary page loads looks identical.
// So a bare new link is trusted only when independently corroborated,
// never on its own:
//   - pageIsStable: two independent page loads taken before ANY upload
//     happened produced the exact identical link set (the same
//     "two-sample agreement" bar bombProbe/imageTragickProbe already
//     require before trusting a timing signal, applied here to page
//     content instead) -- a page proven to have zero natural churn makes
//     a new link's ONLY plausible cause this upload; or
//   - contentMatchesExactly: the candidate's fetched-back bytes are
//     byte-for-byte identical to what was actually uploaded -- the
//     "upload a known payload, download it back, compare" verification
//     real-world upload-testing guidance recommends; or
//   - looksRecentlyModified: the candidate's own Last-Modified header
//     places its creation within the last couple of minutes -- an
//     unrelated widget's own content is not coincidentally timestamped
//     to the exact window of this specific request.
//
// An ad/widget link satisfying NONE of these on a genuinely dynamic,
// unstable page is correctly left unresolved -- an honest "couldn't
// locate" beats a confidently wrong URL.
func resolveRenamedWithNoTrace(ctx context.Context, client *http.Client, p payload, newLinks []string, pageIsStable bool) *locatedFile {
	limit := len(newLinks)
	if limit > maxUnconfirmedDiffCandidates {
		limit = maxUnconfirmedDiffCandidates
	}
	for _, link := range newLinks[:limit] {
		lf, ok := fetchCandidate(ctx, client, link, "a new link appeared on the form's own page after upload (server likely renamed the file on storage)")
		if !ok {
			continue
		}
		if contentMatchesExactly(lf, p) {
			lf.note = "a new link appeared on the form's own page after upload, and its content is byte-for-byte identical to what was uploaded"
			return &lf
		}
		// See payload.weakLocationCorroborationUnsafe's own doc comment:
		// neither pageIsStable nor recency alone involves checking the
		// candidate's actual CONTENT at all, which is only safe when
		// classify() itself will independently require a random
		// per-attempt marker before trusting it -- svgXXEPayload/
		// eicarPayload don't, so these two are skipped for them.
		if p.weakLocationCorroborationUnsafe {
			continue
		}
		if pageIsStable {
			return &lf
		}
		if looksRecentlyModified(lf) {
			lf.note = "a new link appeared on the form's own page after upload, and its Last-Modified timestamp shows it was just created"
			return &lf
		}
	}
	return nil
}

// maxListingDirs/maxListingFileChecks bound resolveViaDirectoryListing's
// cost: a handful of the most common directory names (not the full
// fuzzDirNames list -- this tier is already the second-to-last resort,
// running once per payload that reaches it), and a handful of the
// listing's own linked files actually fetched and checked.
const (
	maxListingDirs       = 4
	maxListingFileChecks = 5
)

// resolveViaDirectoryListing is the last resort: if one of the common
// upload directories has directory listing (autoindex) enabled, its
// listing page is itself just an HTML page with href links -- the exact
// shape extractCandidateLinks already knows how to parse. Real-world
// upload-testing guidance specifically calls this out: when directory
// listing is enabled, comparing the listed files' Last-Modified
// timestamps (or, here, an exact content match) is how a tester
// identifies which entry is their own upload among files they never
// named or linked anywhere. Every candidate still goes through the same
// contentMatchesExactly/looksRecentlyModified corroboration
// resolveRenamedWithNoTrace uses -- a directory listing full of OTHER
// users' files is exactly the situation where trusting an unconfirmed
// entry would be irresponsible.
func resolveViaDirectoryListing(ctx context.Context, client *http.Client, form UploadForm, p payload, hostBaseline httpcheck.Baseline) *locatedFile {
	root, err := hostRootURL(form.PageURL)
	if err != nil {
		return nil
	}
	dirs := fuzzDirNames
	if len(dirs) > maxListingDirs {
		dirs = dirs[:maxListingDirs]
	}
	for _, dir := range dirs {
		dirURL := root + "/" + dir + "/"
		status, length, body, _ := httpcheck.FetchPath(ctx, client, dirURL)
		if !httpcheck.LooksPresentAgainstBaselines(status, length, body, hostBaseline) {
			continue
		}
		links := extractCandidateLinks(dirURL, body)
		checked := 0
		for link := range links {
			if checked >= maxListingFileChecks {
				break
			}
			checked++
			lf, ok := fetchCandidate(ctx, client, link, "found via a directory listing at "+dirURL)
			if !ok {
				continue
			}
			if contentMatchesExactly(lf, p) {
				lf.note = "found via a directory listing at " + dirURL + " (content byte-for-byte matches what was uploaded)"
				return &lf
			}
			// See payload.weakLocationCorroborationUnsafe's own doc
			// comment -- a directory listing full of OTHER users' files
			// is exactly the situation where trusting recency alone,
			// with no content check, is least safe.
			if !p.weakLocationCorroborationUnsafe && looksRecentlyModified(lf) {
				lf.note = "found via a directory listing at " + dirURL + " (Last-Modified shows it was just created)"
				return &lf
			}
		}
	}
	return nil
}
