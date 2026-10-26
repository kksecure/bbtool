// Package gitsecrets reconstructs as much of a publicly-exposed
// ".git" directory's history as it reasonably can over plain HTTP, and
// scans every blob it recovers for secret-shaped content -- catching
// credentials/keys that were committed and LATER deleted from the
// live working tree, which a plain "fetch the current files" check
// (or Google dorking's own exposed-.git-directory dork) can never see:
// deleting a file from the tip of a branch does nothing to the commit
// objects that still reference its old blob.
//
// This ONLY ever runs when bbtool has already independently confirmed
// an exposed .git directory exists (see webenum.CheckSensitivePaths'
// "Exposed .git directory" finding) -- it is never attempted against a
// normal host. That rarity is exactly why the request/byte/time caps
// below can afford to be generous rather than paranoid: this is a
// hang-prevention and runaway-cost valve, not a coverage promise, the
// same framing internal/scan/scan.go's hostHangCircuitBreaker already
// uses -- it exists so a repo with years of loose-object-only history
// can't turn one already-rare check into thousands of requests against
// one host, not to cap how much a normal-sized repo gets checked.
package gitsecrets

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/go-git/go-billy/v5/osfs"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/cache"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/filesystem"

	"bbtool/internal/httpcheck"
)

const (
	SeverityInfo   = "info"
	SeverityLow    = "low"
	SeverityMedium = "medium"
	SeverityHigh   = "high"
)

// Finding is one secret recovered from git history. Exploited is
// always true when present: this is real, decompressed blob content
// bbtool itself reconstructed and pattern-matched, not an inference.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

const (
	// scanTimeout bounds the ENTIRE reconstruction+scan, regardless of
	// how far through the object/byte caps below it got.
	scanTimeout = 5 * time.Minute
	// maxObjects/maxBytes are pure safety valves against a repo whose
	// full history (loose objects only, no packfile) would otherwise
	// mean thousands of individual requests to one host -- see the
	// package doc comment. Not a coverage promise: a normal small/
	// medium repo's real history fits comfortably under both.
	maxObjects  = 500
	maxBytes    = 50 << 20 // 50MB
	maxBlobSize = 2 << 20  // 2MB -- skip regex-scanning anything bigger; not source-shaped at that size
)

// shaHexRe validates a git object id before it's ever interpolated
// into a fetch URL or a local filesystem path -- every SHA this
// package uses is parsed out of fetched object content (a commit's
// tree/parent lines, a tree entry's hash), which must never be trusted
// as free-form input. Only classic 40-hex-char (SHA-1) object ids are
// handled; a sha256-format repo's object ids won't match and are
// skipped rather than guessed at.
var shaHexRe = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Scan attempts to reconstruct baseURL's exposed .git history (bounded
// by scanTimeout/maxObjects/maxBytes) and reports every secret-shaped
// blob it finds via httpcheck.ClassifySensitiveContent -- the same
// vetted matcher dorking's own live-verification step already uses,
// not a hand-rolled pattern set. onProgress is called with human-
// readable status at each meaningful step.
func Scan(ctx context.Context, client *http.Client, baseURL string, onProgress func(msg string)) []Finding {
	if onProgress == nil {
		onProgress = func(string) {}
	}
	ctx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()

	tmpDir, err := os.MkdirTemp("", "bbtool-gitdump-*")
	if err != nil {
		return nil
	}
	defer os.RemoveAll(tmpDir)

	gitURL := strings.TrimRight(baseURL, "/") + "/.git"
	d := &dumper{ctx: ctx, client: client, gitURL: gitURL, tmpDir: tmpDir, onProgress: onProgress}

	// git.PlainOpen below requires a HEAD file to exist at the repo
	// root to recognize tmpDir as a (bare) repository at all -- without
	// it, PlainOpen fails with ErrRepositoryNotExists even if every
	// object was fetched successfully. This also resolves the starting
	// commit SHA the loose-object BFS walks from.
	startSHA := d.fetchAndWriteHead()

	packed, err := d.tryPackfiles()
	if err != nil {
		onProgress(fmt.Sprintf("gitsecrets: packfile fetch failed (%v), falling back to loose-object walk", err))
	}
	objectCount := 0
	if !packed {
		objectCount = d.walkLooseObjects(startSHA)
	}

	repo, err := git.PlainOpen(tmpDir)
	if err != nil {
		onProgress(fmt.Sprintf("gitsecrets: could not open reconstructed repository (%v) -- nothing recoverable", err))
		return nil
	}

	iter, err := repo.BlobObjects()
	if err != nil {
		onProgress(fmt.Sprintf("gitsecrets: could not enumerate blobs (%v)", err))
		return nil
	}
	defer iter.Close()

	var findings []Finding
	blobCount := 0
	scope := "packed history"
	if !packed {
		scope = fmt.Sprintf("%d object(s) recovered via a bounded loose-object walk", objectCount)
	}
	boundNote := fmt.Sprintf("Reconstructed from this host's exposed .git directory (%s, capped at %d objects / %dMB / %s -- a "+
		"bounded best-effort recovery, not necessarily this repository's full history).", scope, maxObjects, maxBytes>>20, scanTimeout)

	_ = iter.ForEach(func(b *object.Blob) error {
		if ctx.Err() != nil {
			return storerErrStop
		}
		if b.Size > maxBlobSize {
			return nil
		}
		blobCount++
		r, err := b.Reader()
		if err != nil {
			return nil
		}
		content, err := io.ReadAll(io.LimitReader(r, maxBlobSize))
		r.Close()
		if err != nil {
			return nil
		}
		m, matched := httpcheck.ClassifySensitiveContent(string(content))
		if !matched {
			return nil
		}
		severity, exploited, title := SeverityHigh, true, "Secret recovered from git history: "+m.Kind
		desc := fmt.Sprintf("A blob in this host's exposed git history (object %s) contains %s -- possibly "+
			"deleted from the live working tree already, since this was found by walking commit history, not the "+
			"current file listing. %s", b.Hash.String(), m.Kind, boundNote)
		if m.Unconfirmed {
			// See SensitiveContentMatch.Unconfirmed's own doc comment --
			// an ID-only fragment, not a confirmed exploit, even when
			// recovered from history rather than the live tree.
			severity, exploited, title = SeverityMedium, false, "Possible credential fragment recovered from git history: "+m.Kind
			desc += " This is an ID-only fragment with no paired secret and no way to live-verify it -- manual review needed before treating it as a real leak."
		}
		findings = append(findings, Finding{
			Title:       title,
			Severity:    severity,
			Exploited:   exploited,
			Description: desc,
			Evidence:    m.Snippet,
			URL:         baseURL,
		})
		return nil
	})

	onProgress(fmt.Sprintf("gitsecrets: scanned %d blob(s) for secrets, %d finding(s)", blobCount, len(findings)))
	return findings
}

// storerErrStop is returned from BlobObjects' ForEach callback to stop
// iteration early (ctx cancelled/timed out) without treating it as a
// real error -- go-git's iterator machinery just propagates whatever
// the callback returns, so any sentinel works; this one is never
// inspected by a caller, only used to unwind the loop.
var storerErrStop = fmt.Errorf("gitsecrets: stopping blob iteration (context done)")

// dumper holds the shared state for one Scan call's HTTP-based object
// recovery -- factored out of Scan itself purely so the packfile and
// loose-object paths can share fetch/write/cap-tracking helpers.
type dumper struct {
	ctx        context.Context
	client     *http.Client
	gitURL     string // e.g. "https://host/.git"
	tmpDir     string
	onProgress func(string)

	bytesFetched   int
	objectsFetched int
}

// fetch GETs gitURL+"/"+relPath and returns the raw body bytes, or
// (nil, false) on any failure (404, network error, cap already hit).
// Every successful fetch counts against the shared byte cap.
func (d *dumper) fetch(relPath string) ([]byte, bool) {
	if d.bytesFetched >= maxBytes {
		return nil, false
	}
	req, err := http.NewRequestWithContext(d.ctx, http.MethodGet, d.gitURL+"/"+relPath, nil)
	if err != nil {
		return nil, false
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes-d.bytesFetched)))
	if err != nil {
		return nil, false
	}
	d.bytesFetched += len(body)
	return body, true
}

// writeFile writes data to relPath under tmpDir, creating parent
// directories as needed.
func (d *dumper) writeFile(relPath string, data []byte) error {
	full := filepath.Join(d.tmpDir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return err
	}
	return os.WriteFile(full, data, 0o644)
}

// tryPackfiles is the fast path: if the exposed directory lists any
// packfiles (a repo that was ever `git gc`'d has one), fetching those
// is a handful of requests instead of potentially hundreds of
// individual loose objects. Returns packed=true only if at least one
// complete .pack+.idx pair was fetched successfully.
func (d *dumper) tryPackfiles() (packed bool, err error) {
	listing, ok := d.fetch("objects/info/packs")
	if !ok {
		return false, nil // no packs info at all -- not an error, just nothing to do here
	}
	var names []string
	sc := bufio.NewScanner(strings.NewReader(string(listing)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		// Standard dumb-http format: "P pack-<40-hex>.pack"
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "P" && strings.HasSuffix(fields[1], ".pack") {
			names = append(names, strings.TrimSuffix(fields[1], ".pack"))
		}
	}
	if len(names) == 0 {
		return false, nil
	}

	d.onProgress(fmt.Sprintf("gitsecrets: found %d packfile(s) listed, fetching...", len(names)))
	for _, name := range names {
		packBytes, ok := d.fetch("objects/pack/" + name + ".pack")
		if !ok {
			continue
		}
		idxBytes, ok := d.fetch("objects/pack/" + name + ".idx")
		if !ok {
			continue
		}
		if err := d.writeFile("objects/pack/"+name+".pack", packBytes); err != nil {
			continue
		}
		if err := d.writeFile("objects/pack/"+name+".idx", idxBytes); err != nil {
			continue
		}
		packed = true
	}
	return packed, nil
}

// fetchAndWriteHead fetches HEAD and, transitively, whatever it points
// to (a ref file, falling back to a packed-refs lookup), writing each
// fetched piece verbatim into tmpDir so the reconstructed directory is
// structurally recognizable as a repo (see the comment at Scan's call
// site) and so a real `git` inspecting it later could resolve HEAD too
// -- not just this package's own BlobObjects() call, which doesn't
// actually need any of this to enumerate objects. Returns the resolved
// starting commit SHA for the loose-object walk, or "" if HEAD couldn't
// be fetched or resolved at all.
func (d *dumper) fetchAndWriteHead() string {
	head, ok := d.fetch("HEAD")
	if !ok {
		d.onProgress("gitsecrets: could not fetch HEAD")
		return ""
	}
	_ = d.writeFile("HEAD", head)
	headStr := strings.TrimSpace(string(head))

	var startSHA string
	if strings.HasPrefix(headStr, "ref:") {
		refPath := strings.TrimSpace(strings.TrimPrefix(headStr, "ref:"))
		if refBytes, ok := d.fetch(refPath); ok {
			startSHA = strings.TrimSpace(string(refBytes))
			_ = d.writeFile(refPath, []byte(startSHA+"\n"))
		} else if packedRefs, ok := d.fetch("packed-refs"); ok {
			_ = d.writeFile("packed-refs", packedRefs)
			startSHA = findPackedRef(string(packedRefs), refPath)
		}
	} else if shaHexRe.MatchString(headStr) {
		startSHA = headStr // detached HEAD, already a raw commit SHA
	}
	if !shaHexRe.MatchString(startSHA) {
		d.onProgress("gitsecrets: could not resolve HEAD to a commit SHA")
		return ""
	}
	return startSHA
}

// walkLooseObjects reconstructs as much history as the caps below
// allow by BFS-ing from startSHA (HEAD's resolved commit), NEWEST-
// FIRST -- if a cap is hit partway through, the most recent history is
// what's captured, not an arbitrary subset. Returns how many objects
// were actually recovered.
func (d *dumper) walkLooseObjects(startSHA string) int {
	if !shaHexRe.MatchString(startSHA) {
		return 0
	}

	store := filesystem.NewStorage(osfs.New(d.tmpDir), cache.NewObjectLRUDefault())

	queue := []string{startSHA}
	seen := map[string]bool{}
	fetched := 0

	for len(queue) > 0 {
		if d.ctx.Err() != nil || fetched >= maxObjects || d.bytesFetched >= maxBytes {
			break
		}
		sha := queue[0]
		queue = queue[1:]
		if seen[sha] || !shaHexRe.MatchString(sha) {
			continue
		}
		seen[sha] = true

		raw, ok := d.fetch("objects/" + sha[:2] + "/" + sha[2:])
		if !ok {
			continue
		}
		if err := d.writeFile("objects/"+sha[:2]+"/"+sha[2:], raw); err != nil {
			continue
		}
		fetched++
		if fetched%25 == 0 {
			d.onProgress(fmt.Sprintf("gitsecrets: walking loose objects, %d fetched so far", fetched))
		}

		obj, err := store.EncodedObject(plumbing.AnyObject, plumbing.NewHash(sha))
		if err != nil {
			continue
		}
		switch obj.Type() {
		case plumbing.CommitObject:
			commit, err := object.DecodeCommit(store, obj)
			if err != nil {
				continue
			}
			queue = append(queue, commit.TreeHash.String())
			for _, p := range commit.ParentHashes {
				queue = append(queue, p.String()) // parents appended after this commit's own tree -- newest-first BFS
			}
		case plumbing.TreeObject:
			tree, err := object.DecodeTree(store, obj)
			if err != nil {
				continue
			}
			for _, entry := range tree.Entries {
				queue = append(queue, entry.Hash.String())
			}
		}
		// Blob objects need no further traversal.
	}

	d.objectsFetched = fetched
	return fetched
}

// findPackedRef looks up refPath (e.g. "refs/heads/main") in the
// contents of a fetched packed-refs file.
func findPackedRef(packedRefs, refPath string) string {
	sc := bufio.NewScanner(strings.NewReader(packedRefs))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "^") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == refPath {
			return fields[0]
		}
	}
	return ""
}
