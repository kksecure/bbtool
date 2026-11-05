package scan

import (
	"context"
	"fmt"
	"log"
	"net/url"
	"strings"

	"bbtool/internal/sse"
)

// isDirectoryURL reports whether pageURL names a directory rather than
// one specific file/page -- exactly the same "ends in a trailing slash"
// convention webenum/fuzz's own directory discovery already relies on
// (a fuzz hit confirmed to be a directory is reported and re-crawled at
// its trailing-slash form; a bare extensionless hit like /manuallogin
// or /test is still just an individual page/candidate, never treated as
// a directory). Skipping a directory URL skips everything discovered
// under it too (see isPageSkipped below); skipping anything else --
// with or without a file extension -- only ever skips that one exact
// URL. Falls back to a plain suffix check if pageURL doesn't parse as a
// URL at all, which still gets the right answer for the only thing that
// matters here (does it end in "/").
func isDirectoryURL(pageURL string) bool {
	if u, err := url.Parse(pageURL); err == nil {
		return strings.HasSuffix(u.Path, "/")
	}
	return strings.HasSuffix(pageURL, "/")
}

// isPageSkipped is the hot-path read every individual check in the
// formchecks per-page battery (and every domxss/upload sub-test in the
// authcrawl per-page callback) consults, live, before it runs -- backed
// by the in-memory skippedPages cache (see Orchestrator's own field doc
// comment) so it never costs a DB round trip. Returns false for a host
// this scan hasn't hydrated yet (loadSkippedPages not called), which is
// always safe: "not yet known to be skipped" is the correct default.
//
// A pageURL is skipped if either:
//  1. It was skipped directly (exact match), or
//  2. It falls under a directory that was skipped -- any skipped entry
//     that is itself a directory URL (isDirectoryURL) acts as a path
//     prefix, so skipping e.g. https://x/twiki/ also skips
//     https://x/twiki/readme.txt, https://x/twiki/sub/page.php, and so
//     on, discovered later in the same crawl. pageURL's own bare form
//     (no trailing slash, same path) also counts as covered by that
//     same directory skip.
//
// There is no "Start Again" / unskip anymore -- Skip is a one-way,
// permanent decision for the rest of this scan, per explicit user
// instruction (an earlier toggle version of this control shipped, then
// was removed: a Skip clicked on a page mid-battery was routinely
// followed by an accidental or exploratory re-click, and there was no
// real use case for resuming vulnerability testing on a page a person
// had just decided wasn't worth scanning).
func (o *Orchestrator) isPageSkipped(scanID, host, pageURL string) bool {
	key := scanID + "|" + host
	o.skippedPagesMu.Lock()
	defer o.skippedPagesMu.Unlock()
	skipped := o.skippedPages[key]
	if len(skipped) == 0 {
		return false
	}
	if skipped[pageURL] {
		return true
	}
	for skippedURL := range skipped {
		if !isDirectoryURL(skippedURL) {
			continue
		}
		if strings.HasPrefix(pageURL, skippedURL) || pageURL+"/" == skippedURL {
			return true
		}
	}
	return false
}

// loadSkippedPages hydrates the in-memory skip cache for scanID+host
// from the durable page_skip table -- called once, right before a
// host's authcrawl crawl AND its formchecks battery each begin (both
// call this; it's a cheap, idempotent re-read), so a page someone
// skipped in an EARLIER attempt of this scan (server restart, resume,
// or simply clicked minutes before this host's turn came up) is honored
// from this host's very first page, not just skips that happen to land
// while this exact host is already mid-crawl/mid-battery.
func (o *Orchestrator) loadSkippedPages(ctx context.Context, scanID, host string) {
	skipped, err := o.st.SkippedPagesForHost(ctx, scanID, host)
	if err != nil {
		log.Printf("scan %s: loading page-skip state for %s: %v", scanID, host, err)
		return
	}
	key := scanID + "|" + host
	o.skippedPagesMu.Lock()
	o.skippedPages[key] = skipped
	o.skippedPagesMu.Unlock()
}

// SkipPage records that a person clicked "Skip" on pageURL in the Live
// Activity view: no further vulnerability check will run against it,
// or (if pageURL is itself a directory -- see isDirectoryURL) against
// anything discovered under it, for the rest of this scan. Effective
// immediately (the very next isPageSkipped call any in-flight check
// makes) -- not just on the next page-loop iteration or the next
// resume. Whatever checks had already completed for pageURL (or its
// children) stay recorded and are never redone, and this is permanent
// for the rest of the scan -- there is no "Start Again".
func (o *Orchestrator) SkipPage(ctx context.Context, scanID, host, pageURL string) error {
	if err := o.st.MarkPageSkipped(ctx, scanID, host, pageURL); err != nil {
		return err
	}
	key := scanID + "|" + host
	o.skippedPagesMu.Lock()
	if o.skippedPages[key] == nil {
		o.skippedPages[key] = map[string]bool{}
	}
	o.skippedPages[key][pageURL] = true
	o.skippedPagesMu.Unlock()
	if isDirectoryURL(pageURL) {
		o.log(scanID, fmt.Sprintf("formchecks: %s: %s skipped by user -- no further vulnerability testing will run against it or anything found under this directory for the rest of this scan", host, pageURL))
	} else {
		o.log(scanID, fmt.Sprintf("formchecks: %s: %s skipped by user -- no further vulnerability testing will run against it this scan", host, pageURL))
	}
	o.hub.Publish(scanID, sse.Event{Type: "page-skip", Data: map[string]any{"host": host, "url": pageURL}})
	return nil
}

// runCheck is the per-check gate every individual test in the
// formchecks battery calls before it runs: false means "don't run
// this one" -- either checkName is already in completed (an earlier
// attempt of this exact page finished it, see page_progress's own
// migration comment on why per-check granularity exists at all) or
// pageURL is currently skipped (checked live, not just once at the
// top of the page-loop iteration, so a Skip clicked mid-page halts
// every check still to come in that same iteration).
func (o *Orchestrator) runCheck(scanID, host, pageURL, checkName string, completed map[string]bool) bool {
	if completed[checkName] {
		return false
	}
	return !o.isPageSkipped(scanID, host, pageURL)
}

// markCheckDone records checkName as finished for pageURL, both in the
// caller's own local completed map (so this same page-loop iteration
// never reruns it) and durably in check_progress (so a later resume
// does the same).
func (o *Orchestrator) markCheckDone(ctx context.Context, scanID, host, pageURL, checkName string, completed map[string]bool) {
	completed[checkName] = true
	if err := o.st.MarkCheckProgress(ctx, scanID, PhaseVuln, host, pageURL, checkName); err != nil {
		log.Printf("scan %s: persisting check progress %s/%s for %s: %v", scanID, checkName, pageURL, host, err)
	}
}

// nucleiAlreadyDone reports whether the vuln phase's nuclei scan already
// completed in an earlier attempt of this scan (recorded via the
// nucleiDoneSentinel in the nucleiTrackingPhase namespace) -- so a resume
// can skip its full, expensive two-pass re-run over every target. See
// nucleiTrackingPhase's own doc comment for the live case this fixes.
func (o *Orchestrator) nucleiAlreadyDone(ctx context.Context, scanID string) bool {
	done, err := o.st.CompletedHostsForPhase(ctx, scanID, nucleiTrackingPhase)
	return err == nil && done[nucleiDoneSentinel]
}
