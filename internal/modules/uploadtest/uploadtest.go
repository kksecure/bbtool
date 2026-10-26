// Package uploadtest actively tests file-upload forms for unrestricted
// file upload and related bugs, using the generic (not product/CVE-
// specific) techniques from HackTricks' file-upload page: extension-
// bypass tricks (case variation, double extensions, trailing dot/space,
// null-byte/CRLF/junk suffixes, NTFS ADS), Content-Type/magic-byte
// spoofing, path traversal and special/reserved filenames, a filename-
// based reflected-XSS check, a filename-based blind command-injection
// timing check, an ImageTragick-class (CVE-2016-3714 and its later
// incomplete-patch variants) active RCE probe via a disguised
// PostScript upload, an EICAR antivirus-detection check, and an upload
// size-limit check. It deliberately does not implement the page's
// product/CVE-specific pre-auth RCE chains (Gibbon LMS, Axis2 SOAP,
// UniSharp Laravel Filemanager, etc.) -- those target named, already-
// fingerprinted software via hardcoded endpoints, which is what
// nuclei's own CVE templates (already run elsewhere in this tool's
// pipeline) are for, not generic "found an upload form" testing. It
// also skips ZIP/tar extraction symlink attacks (would need the form to
// specifically be an archive-upload feature).
//
// NOTE: an earlier version of this comment claimed ImageTragick was
// deliberately skipped because "nuclei already covers CVE-2016-3714 via
// its own OOB infrastructure" -- that claim was never actually verified
// (nobody checked whether nuclei's template corpus covers the specific
// incomplete-patch %pipe%/putdeviceprops variant HackerOne #422944/
// #403417 describe, as opposed to just the original, long-patched
// CVE), and generic "found an upload form" testing is exactly this
// package's own stated mandate -- so it's covered here now instead.
//
// It's opt-in and, unlike every other check in this tool, writes to the
// target rather than only reading: every payload is a real, clearly-
// labeled, non-destructive proof-of-concept. Every attempt -- exploited
// or not -- is reported, and every uploaded file's URL is tracked so it
// can be manually reviewed/removed; this package makes no attempt to
// delete what it uploads.
package uploadtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"regexp"
	"strings"
	"time"

	"bbtool/internal/htmlform"
	"bbtool/internal/httpcheck"
	"bbtool/internal/rawreq"
)

const (
	SeverityInfo     = "info"
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// titleCouldntLocate/titleEicarCouldntLocate are classifyStored/
// eicarFinding's own exact "couldn't locate it to verify" Finding
// titles, named here so retryUnresolvedLocations (below) can recognize
// one without any string-matching duplicated/drifting between where
// it's produced and where it's checked.
const (
	titleCouldntLocate      = "Uploaded a test file, but couldn't locate it to verify"
	titleEicarCouldntLocate = "Uploaded EICAR antivirus test file, but couldn't locate it to verify"
)

// locationFindingIsUnresolved reports whether f is one of the above
// "couldn't locate" outcomes -- the signal retryUnresolvedLocations
// uses both to decide what's worth retrying and to decide whether a
// retry actually improved on the original result.
func locationFindingIsUnresolved(f Finding) bool {
	return f.Title == titleCouldntLocate || f.Title == titleEicarCouldntLocate
}

// relocationKind selects which of the three resolveUploadedFile-calling
// classifiers retryUnresolvedLocations re-applies for one pending entry
// -- classifyStored/eicarFinding/classifyMimeSniff each apply DIFFERENT
// verdict logic to the exact same "cand" a successful resolution
// produces (real code-execution proof vs. EICAR-survived-unmodified vs.
// missing-nosniff-header), so a retry must call back into the SAME one
// the original attempt used, never a different one by mistake.
type relocationKind int

const (
	relocationDefault relocationKind = iota
	relocationEicar
	relocationMimeSniff
)

// pendingRelocation remembers one payload attempt that resolveUploadedFile
// couldn't locate AT THE TIME it ran, so retryUnresolvedLocations can
// give it one more chance once the whole battery has finished -- see
// that function's own doc comment for why a single end-of-battery retry
// pass, not smarter payload ordering, is what actually closes this gap.
type pendingRelocation struct {
	idx  int        // index into the caller's `out` slice to replace if the retry succeeds
	form UploadForm // captured at the time this attempt ran -- TestViaBrowser's own ActionURL can vary per payload (set from that attempt's own observed request), so each entry carries its own rather than assuming one shared form for the whole battery
	p    payload
	res  submitResult
	kind relocationKind
}

// retryUnresolvedLocations is the fix for a real, live-confirmed
// ordering gap (2026-09-28, a real 37.27.30.183 scan): resolveUploadedFile's
// own learned-directory reuse (see pageSnapshot.learnedDir's doc
// comment) only helps a payload that runs AFTER some earlier payload
// (or the pre-upload page itself, via discoverCommonAssetDirectory)
// already revealed the real upload directory -- but the payload
// battery's own ORDER runs the most important checks (every plain
// extension-bypass variant) FIRST, before anything has had a chance to
// teach bbtool anything. A directory that only gets confirmed by
// payload #20 (a later, less critical bypass trick that happens to
// still look like a valid image) is USELESS to payloads #1-18, which
// already ran and reported "couldn't locate it to verify" by the time
// #20 taught bbtool anything -- confirmed exactly this shape live: 9
// plain PHP-family extensions all reported "couldn't locate", while 3
// LATER double-extension/null-byte/CRLF variants (which happened to
// still end in ".jpg") resolved fine.
//
// Rather than trying to guess a better payload ORDER (fragile, and
// there's no way to know in advance which payload will be the one that
// reveals the directory), this instead does one bounded retry pass
// AFTER the whole battery finishes: by then, before.learnedDir holds
// whatever directory ANY payload -- run at ANY point in the battery --
// ever revealed. Every payload that resulted in an honest "couldn't
// locate" the first time gets ONE more resolution attempt with that
// now-complete knowledge -- cheap (resolveUploadedFile's own fuzz tier
// is the only part that costs real extra requests, and only for
// payloads that already failed once), and never risks a false
// Exploited:true either (classify() still requires the exact same real
// content/execution proof it always has -- a retry can only turn an
// honest "couldn't locate" into an honest "located, exploited" or
// "located, not exploitable", never fabricate anything).
func retryUnresolvedLocations(ctx context.Context, client *http.Client, before pageSnapshot, hostBaseline httpcheck.Baseline, pageIsStable bool, out []Finding, pending []pendingRelocation, onAttempt func(string)) {
	if before.learnedDir == nil || *before.learnedDir == "" || len(pending) == 0 {
		return
	}
	if onAttempt != nil {
		// Wording depends on WHY before.learnedDir is non-empty -- see
		// pageSnapshot.learnedDirConfirmed's own doc comment for the live,
		// confirmed case (ems.dotsquares.com, 2026-09-28) this distinction
		// exists to stop overclaiming on: discoverCommonAssetDirectory's
		// own pre-upload guess is still just a plausible directory name
		// shared by the page's OWN static-asset links, never proven to be
		// where uploads actually go, and saying "a real upload directory
		// has been learned from a later attempt" for one that was NEVER
		// an attempt's result at all (every retry below can still fail to
		// confirm it) is exactly the kind of unearned confidence this
		// project's own false-positives-by-design discipline exists to
		// catch -- in this exact log line, not just in a Finding.
		if learnedDirIsConfirmed(before) {
			onAttempt(fmt.Sprintf("re-checking %d earlier upload(s) whose location couldn't be confirmed yet, now that a real "+
				"upload directory (%s) has been confirmed by a later attempt in this same battery", len(pending), *before.learnedDir))
		} else {
			onAttempt(fmt.Sprintf("re-checking %d earlier upload(s) whose location couldn't be confirmed yet, using a plausible "+
				"(but NOT yet confirmed) directory guess (%s) taken from this page's own existing asset links -- may still fail to "+
				"resolve any of them", len(pending), *before.learnedDir))
		}
	}
	for _, pr := range pending {
		if ctx.Err() != nil {
			return
		}
		var retried Finding
		switch pr.kind {
		case relocationEicar:
			retried = eicarFinding(ctx, client, pr.p, pr.form, pr.res, before, hostBaseline, "", pageIsStable)
		case relocationMimeSniff:
			retried = classifyMimeSniff(ctx, client, pr.form, pr.p, pr.res, before, hostBaseline, pageIsStable)
		default:
			retried = classifyStored(ctx, client, pr.p, pr.form, pr.res, before, hostBaseline, "", pageIsStable)
		}
		if !locationFindingIsUnresolved(retried) {
			out[pr.idx] = retried
		}
	}
}

// Finding is one upload attempt's outcome.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string // the uploaded file's own location, if known
	Exploited   bool   // true only for a *confirmed* vulnerability, never a probabilistic/observational signal
	RawRequest  string // the upload request that produced this finding
}

// UploadForm is a page's form that accepts a file, ready to submit.
type UploadForm struct {
	PageURL   string
	ActionURL string
	Method    string
	FieldName string
	Hidden    map[string]string
}

// FindUploadForms scans pageBody (fetched from pageURL) for forms with
// a file input and returns each one, ready to submit.
func FindUploadForms(pageURL, pageBody string) []UploadForm {
	var out []UploadForm
	for _, form := range htmlform.Parse(pageBody) {
		files := form.InputsOfType("file")
		if len(files) == 0 {
			continue
		}
		actionURL, err := form.ResolveAction(pageURL)
		if err != nil {
			continue
		}
		hidden := map[string]string{}
		for _, in := range form.InputsOfType("hidden") {
			hidden[in.Name] = in.Value
		}
		method := strings.ToUpper(form.Method)
		if method == "" {
			method = http.MethodPost
		}
		out = append(out, UploadForm{
			PageURL: pageURL, ActionURL: actionURL, Method: method,
			FieldName: files[0].Name, Hidden: hidden,
		})
	}
	return out
}

// payload is one proof-of-concept upload attempt. Most fields are only
// meaningful for certain kinds of check -- see payloads.go for the
// builders that set them appropriately.
type payload struct {
	category    string // human-readable technique name, used in finding titles/logs
	filename    string
	contentType string
	content     []byte
	severity    string

	// marker, when set, is this payload's own copy of the per-form
	// random token payloadsFor generates (see that function's doc
	// comment: ALL payloads built for one form-testing run share the
	// SAME marker) -- used by resolveUploadedFile as a fallback search
	// target when the exact filename itself doesn't survive server-side
	// (stripped, renamed, or mangled), since the marker is far more
	// likely to still appear verbatim somewhere in a response/page than
	// a filename the server may have deliberately sanitized.
	marker string

	// weakLocationCorroborationUnsafe marks a payload whose classify
	// closure does NOT itself check for a random, per-attempt marker --
	// svgXXEPayload (trusts real /etc/passwd content alone) and
	// eicarPayload (trusts the bare word "EICAR" alone) are the only two.
	// For every OTHER payload, resolveUploadedFile's weaker location
	// tiers (resolveRenamedWithNoTrace/resolveOverwrittenExisting/
	// resolveViaDirectoryListing accepting a candidate on Last-Modified
	// recency or page-stability ALONE, with no content check at all) are
	// safe even when the located URL turns out to be wrong: classify's
	// own marker check would simply fail on an unrelated file. For these
	// two, a wrong-but-recently-touched unrelated file (a CDN/proxy that
	// stamps Last-Modified with response-generation time, or a page
	// proven stable that happens to get an unrelated new link at the
	// worst possible moment) could coincidentally satisfy classify with
	// NO relation to the actual upload at all -- the one place in this
	// package a wrong location guess could fabricate a false
	// Exploited:true instead of just an honest wrong "not exploitable".
	// Found via a dedicated false-positive audit (2026-09-24, before this
	// project's first live bug-bounty use) -- never triggered live, but
	// severe enough (a false Critical XXE claim) to close pre-emptively.
	// When true, those three tiers require actual byte-for-byte content
	// corroboration (contentMatchesExactly) instead.
	weakLocationCorroborationUnsafe bool

	// classify inspects a response body/content-type and decides
	// whether the payload executed/was reflected. By default it's
	// checked against the *fetched-back stored file*; if
	// checkImmediateResponse is true, it's checked against the upload
	// request's own response instead (for reflection-based checks that
	// don't need the file to be fetched back at all).
	classify               func(respBody, respContentType string) (exploited bool, evidence string)
	checkImmediateResponse bool

	// observationalTitle/observationalDesc mark a payload whose signal
	// is simply "did the server accept this without rejecting it" --
	// path traversal and special/reserved filenames, where the eventual
	// file location usually can't be confirmed by URL at all. When set,
	// Test reports this finding directly on any non-error submission,
	// skipping the fetch-back step entirely.
	observationalTitle string
	observationalDesc  string

	// timingBased/expectedDelaySec mark a blind, timing-based
	// injection probe: Test measures elapsed time against a baseline
	// upload instead of inspecting response content.
	timingBased      bool
	expectedDelaySec int

	// bombBased/controlPayload mark a media decompression-bomb DoS-
	// precondition probe -- see bombProbe's doc comment for the full
	// confirmation discipline. controlPayload builds the benign control
	// image uploaded (TWICE, independently) to establish this target's
	// own baseline timing stability before the bomb itself is ever
	// uploaded.
	bombBased      bool
	controlPayload func(marker string) payload

	// imageTragickBased marks the ImageTragick-class active RCE probe --
	// see imageTragickProbe's doc comment for the full three-round
	// confirmation discipline (mirrors cmdinjection/timing.go's
	// baseline-variance-then-doubling-then-5x-confirmation shape
	// exactly). controlPayload (above) is reused for this too.
	imageTragickBased bool

	// mimeSniffBased marks the browser-MIME-sniffing precondition check
	// -- see mimeSniffProbe's doc comment.
	mimeSniffBased bool

	isEicar bool
}

func randomMarker() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Test submits every payload appropriate for tech to form and reports
// one Finding per attempt -- a confirmed-vulnerability finding, an
// observational/probabilistic one, or an info-level "not exploitable"
// or "couldn't verify" note. onAttempt, if non-nil, is called before
// each upload with a short progress message.
//
// seedDir, when non-empty, overrides the fresh pageSnapshot's own
// learnedDir before the battery even starts -- pass "" when the caller
// has no prior knowledge. Found live: a caller that tests MULTIPLE
// forms/pages against the SAME host in separate Test()/TestViaBrowser()
// calls (scan.go's own authenticated-crawl loop calls TestViaBrowser
// once per page that has a live file input, deduplicated only by exact
// URL -- a host with several such pages gets several independent
// calls) used to start every single one of those calls from zero
// directory knowledge, even when an EARLIER call against the SAME host
// already confirmed a real upload directory with real evidence. The
// caller is expected to track its own per-host cache (scan.go does, see
// its own hostUploadDir) and pass the last-known value in here, and
// keep the returned learnedDir for next time.
//
// Returns the final learned directory ("" if none) alongside the
// findings, so a caller CAN chain it into a later call -- e.g.
// TestViaBrowser's own "client-side-validation bypass" fallback
// (jsupload.go) passes its own battery's already-learned directory into
// its inner call to Test, instead of starting that second battery from
// nothing but its own generic pre-seed guess again (found live in the
// SAME re-audit that produced retryUnresolvedLocations: that fallback
// only triggers once MOST -- not necessarily ALL -- browser attempts
// fail, so a minority can already have confirmed a real directory).
func Test(ctx context.Context, client *http.Client, form UploadForm, tech []string, seedDir string, onAttempt func(string)) (findings []Finding, learnedDir string) {
	var out []Finding

	// Captured ONCE per form, not per payload (up to ~27 of them): a
	// real GET each, and neither answer can meaningfully change between
	// one payload attempt and the next. before lets resolveUploadedFile
	// notice a brand-new link appearing on the page after upload (see
	// its own doc comment); hostRootBaseline lets its directory-guess
	// fuzz fallback tell a genuine hit apart from a soft-404/catch-all
	// page the same way every other "does this path exist" checker in
	// this codebase already does (see httpcheck's own doc comment).
	before := snapshotPage(ctx, client, form.PageURL)
	// A real, already-CONFIRMED directory (seedDir) always wins over
	// discoverCommonAssetDirectory's own generic pre-upload guess --
	// unconditional overwrite, not a "keep whichever" merge, since
	// seedDir (when passed at all) is strictly stronger evidence.
	if seedDir != "" && before.learnedDir != nil {
		*before.learnedDir = seedDir
		// seedDir only ever reaches here as a PREVIOUSLY CONFIRMED
		// directory -- see this function's own return statement, which
		// never hands an unconfirmed discoverCommonAssetDirectory guess
		// back to a caller for exactly this reason.
		if before.learnedDirConfirmed != nil {
			*before.learnedDirConfirmed = true
		}
	}
	var hostRootBaseline httpcheck.Baseline
	if root, err := hostRootURL(form.PageURL); err == nil {
		hostRootBaseline = httpcheck.FetchBaseline(ctx, client, root)
	}
	// A second, independent snapshot of the SAME page, taken before any
	// upload happens -- proves whether this page's own extracted link
	// set is genuinely static or naturally churns on its own (an ad
	// slot, a "latest comment" widget). resolveUploadedFile's own
	// renamed-with-no-trace fallback only trusts a bare new link
	// (naming neither the filename nor the marker at all) outright when
	// this comes back true -- the same "two independent samples must
	// agree" discipline bombProbe/imageTragickProbe already use before
	// trusting a timing signal, applied here to page content instead.
	pageIsStable := pageLooksStable(ctx, client, form.PageURL, before)

	// The HTTP-only submitFunc: bombProbe/imageTragickProbe/
	// mimeSniffProbe each need to submit one or more payload variants
	// themselves (not just the single, already-submitted res this loop
	// hands every other payload kind) -- see submitFunc's own doc
	// comment for why this needs to be an abstraction at all rather than
	// those three calling submit() directly.
	httpSubmit := func(pp payload) (submitResult, error) { return submit(ctx, client, form, pp) }

	// See retryUnresolvedLocations' own doc comment for why this exists:
	// a payload's own location can only ever be resolved using whatever
	// this run has ALREADY learned at the moment it's tried, so the
	// payloads that ran before anything taught bbtool the real upload
	// directory need a second chance once the whole battery is done.
	var pending []pendingRelocation

	for _, p := range payloadsFor(tech, form.PageURL, form.ActionURL) {
		if ctx.Err() != nil {
			return out, confirmedLearnedDir(before)
		}
		if onAttempt != nil {
			onAttempt(fmt.Sprintf("trying %s: uploading %s to %s", p.category, p.filename, form.ActionURL))
		}

		if p.bombBased {
			out = append(out, bombProbe(ctx, form, p, httpSubmit))
			continue
		}

		if p.imageTragickBased {
			out = append(out, imageTragickProbe(ctx, form, p, httpSubmit))
			continue
		}

		if p.mimeSniffBased {
			f, msRes := mimeSniffProbe(ctx, client, form, p, before, hostRootBaseline, pageIsStable, httpSubmit)
			out = append(out, f)
			if locationFindingIsUnresolved(f) {
				pending = append(pending, pendingRelocation{idx: len(out) - 1, form: form, p: p, res: msRes, kind: relocationMimeSniff})
			}
			continue
		}

		if p.timingBased {
			out = append(out, filenameTimingProbe(ctx, form, p, httpSubmit))
			continue
		}

		res, submitErr := submit(ctx, client, form, p)
		if submitErr != nil {
			out = append(out, failedFinding(p, form, submitErr, res.rawReq))
			continue
		}

		switch {
		case p.checkImmediateResponse:
			out = append(out, classifyImmediate(p, form, res))
		case p.isEicar:
			f := eicarFinding(ctx, client, p, form, res, before, hostRootBaseline, "", pageIsStable)
			out = append(out, f)
			if locationFindingIsUnresolved(f) {
				pending = append(pending, pendingRelocation{idx: len(out) - 1, form: form, p: p, res: res, kind: relocationEicar})
			}
		case p.observationalTitle != "":
			out = append(out, Finding{
				Title:       p.observationalTitle,
				Severity:    p.severity,
				Description: p.observationalDesc + fmt.Sprintf(" (upload request returned HTTP %d)", res.status),
				URL:         orFallback(res.url, form.PageURL), RawRequest: res.rawReq,
			})
		default:
			f := classifyStored(ctx, client, p, form, res, before, hostRootBaseline, "", pageIsStable)
			out = append(out, f)
			if locationFindingIsUnresolved(f) {
				pending = append(pending, pendingRelocation{idx: len(out) - 1, form: form, p: p, res: res})
			}
		}

		// Applied to every upload attempt above, regardless of which
		// payload triggered it -- see pathDisclosureFinding's doc
		// comment. Deliberately NOT wired into bombProbe/imageTragickProbe
		// (their own separate submit() calls below): those are tightly-
		// controlled timing probes: adding an extra check there would
		// complicate their own confirmation discipline for a signal
		// that's already well covered by the ~15 payloads that DO go
		// through this loop (path traversal, special/reserved filenames,
		// every extension/magic-byte-bypass variant, etc.).
		if f := pathDisclosureFinding(p, form, res); f != nil {
			out = append(out, *f)
		}
	}

	retryUnresolvedLocations(ctx, client, before, hostRootBaseline, pageIsStable, out, pending, onAttempt)
	return out, confirmedLearnedDir(before)
}

// pathDisclosurePatterns matches a real absolute filesystem path shape
// appearing in a response body -- Unix-style (/var/..., /home/...,
// /usr/..., /opt/..., /etc/..., /srv/..., /app/..., /data/...) or
// Windows-style (C:\..., D:\...), or a slash-rooted path ending in a
// server-side script extension (.php/.rb/.py/.jsp/.asp/.aspx) -- the
// shape a stack trace names the failing source file with.
var pathDisclosurePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(?:^|[\s"'\(\[])(/(?:var|home|usr|opt|etc|srv|app|data)/[\w./-]+)`),
	regexp.MustCompile(`(?i)(?:^|[\s"'\(\[])([A-Za-z]:\\[\w\\. -]+)`),
	regexp.MustCompile(`(?i)(?:^|[\s"'\(\[])(/[\w./-]+\.(?:php|rb|py|jsp|asp|aspx)\b)`),
}

// errorPageMarkers are stack-trace/error-page-shaped substrings that
// are unambiguous on their own -- no ordinary, non-error page has a
// real reason to contain "traceback" or "nomethoderror". Requiring one
// of these ALONGSIDE a path pattern -- never a path pattern by itself,
// which could just be ordinary page content (a URL, a breadcrumb, a
// documented code sample) -- is what keeps this check false-positive-
// resistant.
var errorPageMarkers = []string{
	"traceback", "stack trace", "fatal error:", "exception in thread",
	"at java.", "at org.", "at com.", "on line <b>",
	"internal server error", "unhandled exception", "nomethoderror",
	"undefined method", "syntax error", "parse error", "uncaught exception",
}

// genericErrorPageMarkers are the same idea but, unlike errorPageMarkers,
// NOT unambiguous alone -- "warning:" and " on line " both plausibly
// appear in ordinary non-error content (a documentation page, a code
// tutorial) that also happens to mention a path-shaped string. Trusted
// only in proximityWindow of the disclosed path itself (see
// hasPathDisclosure), not anywhere in the body the way the strong
// markers above are.
var genericErrorPageMarkers = []string{"warning:", " on line "}

// proximityWindow bounds how far a genericErrorPageMarkers hit may sit
// from the disclosed path match and still count -- large enough to
// cover a real stack-trace line ("Warning: include(): failed to open
// stream ... in /var/www/html/index.php on line 42"), small enough that
// an unrelated mention elsewhere on an ordinary page doesn't coincide
// with an unrelated path-shaped string purely by chance.
const proximityWindow = 200

// hasPathDisclosure reports whether body looks like a server error page
// (a 5xx status, or a recognizable stack-trace/error marker in the
// body -- a target that returns 200 for everything, including its own
// errors, still needs a real error-page SIGNAL, not just any 200 body)
// AND contains a real absolute filesystem path. Both conditions are
// required: a path pattern alone is common, harmless, ordinary page
// content; an error page alone (with no path) discloses nothing new.
func hasPathDisclosure(status int, body string) (bool, string) {
	lowerBody := strings.ToLower(body)
	hasStrongMarker := status >= 500
	if !hasStrongMarker {
		for _, marker := range errorPageMarkers {
			if strings.Contains(lowerBody, marker) {
				hasStrongMarker = true
				break
			}
		}
	}
	for _, re := range pathDisclosurePatterns {
		loc := re.FindStringSubmatchIndex(body)
		if loc == nil {
			continue
		}
		path := strings.TrimSpace(body[loc[2]:loc[3]])
		if hasStrongMarker {
			return true, path
		}
		// No strong marker anywhere -- only a generic one, and only if
		// it sits close enough to THIS path match to plausibly be the
		// same error line rather than an unrelated coincidence.
		start := loc[0] - proximityWindow
		if start < 0 {
			start = 0
		}
		end := loc[1] + proximityWindow
		if end > len(body) {
			end = len(body)
		}
		window := strings.ToLower(body[start:end])
		for _, marker := range genericErrorPageMarkers {
			if strings.Contains(window, marker) {
				return true, path
			}
		}
	}
	return false, ""
}

// pathDisclosureFinding checks res (any upload attempt's response,
// whatever payload produced it) for a real internal file-system path
// disclosed inside what looks like a genuine server error page --
// generalized from HackerOne report #979110 (CS.Money): a crafted,
// path-traversal-shaped upload filename combined with a mismatched
// Content-Type triggered a 500 error whose body disclosed internal
// server file paths, real reconnaissance value (directory structure,
// framework hints, potential further targets) regardless of which
// payload happened to trigger the error. Deliberately checked against
// EVERY payload's response, not bolted onto the path-traversal payload
// alone -- a malformed extension, an oversized file, or any other
// payload can just as easily trigger the same kind of verbose error.
// Exploited:true: the path appearing in the response IS the disclosure,
// nothing further needs confirming, the same reasoning webenum's own
// content-validated sensitive-file findings (phpinfo.php, server-status)
// already use.
func pathDisclosureFinding(p payload, form UploadForm, res submitResult) *Finding {
	found, path := hasPathDisclosure(res.status, res.body)
	if !found {
		return nil
	}
	return &Finding{
		Title:    "Upload error response discloses an internal file-system path",
		Severity: SeverityMedium,
		Description: fmt.Sprintf("Uploading %s (%s) via the form at %s produced an error response (HTTP %d) whose "+
			"body discloses a real internal file-system path (%s) -- useful reconnaissance for an attacker "+
			"(directory structure, framework/language hints, potential further targets). See HackerOne report "+
			"#979110 (CS.Money) for a real-world instance of this exact bug shape.",
			p.filename, p.category, form.PageURL, res.status, path),
		Evidence:   path,
		URL:        orFallback(res.url, form.PageURL),
		Exploited:  true,
		RawRequest: res.rawReq,
	}
}

func orFallback(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func failedFinding(p payload, form UploadForm, err error, rawReq string) Finding {
	return Finding{
		Title:       "File upload attempt failed",
		Severity:    SeverityInfo,
		Description: fmt.Sprintf("Tried %s (uploading %s) to the form at %s, but the request failed: %v.", p.category, p.filename, form.PageURL, err),
		URL:         form.PageURL, RawRequest: rawReq,
	}
}

// classifyImmediate handles reflection-based checks (filename XSS):
// the signal is in the upload response itself, no fetch-back needed.
func classifyImmediate(p payload, form UploadForm, res submitResult) Finding {
	exploited, evidence := p.classify(res.body, res.contentType)
	if exploited {
		return Finding{
			Title:       fmt.Sprintf("Confirmed vulnerability: %s", p.category),
			Severity:    p.severity,
			Description: fmt.Sprintf("Uploading via the form at %s triggered a confirmed issue: %s.", form.PageURL, evidence),
			Evidence:    evidence,
			URL:         orFallback(res.url, form.PageURL),
			Exploited:   true,
			RawRequest:  res.rawReq,
		}
	}
	return Finding{
		Title:       fmt.Sprintf("Tried %s; not exploitable", p.category),
		Severity:    SeverityInfo,
		Description: fmt.Sprintf("Uploaded a %s test payload via the form at %s; the immediate response did not show the expected signal.", p.category, form.PageURL),
		URL:         orFallback(res.url, form.PageURL), RawRequest: res.rawReq,
	}
}

// classifyStored handles the default case: locate the uploaded file
// (see resolveUploadedFile) and check whether it executed/rendered as
// code. extraBody is the browser-driven path's own live page HTML after
// whatever navigation the upload triggered, which resolveUploadedFile
// also scans for the filename/marker (see TestViaBrowser, the only
// caller that has a real page to read this from); the HTTP-only path
// passes "".
func classifyStored(ctx context.Context, client *http.Client, p payload, form UploadForm, res submitResult, before pageSnapshot, hostBaseline httpcheck.Baseline, extraBody string, pageIsStable bool) Finding {
	cand := resolveUploadedFile(ctx, client, form, p, res, before, hostBaseline, extraBody, pageIsStable)
	if cand == nil {
		return Finding{
			Title:    titleCouldntLocate,
			Severity: SeverityInfo,
			Description: fmt.Sprintf("Uploaded %s (%s) via the form at %s; checked the upload response itself (including any JSON "+
				"field), the form's own page for a new link before vs. after, and a bounded set of common upload-directory "+
				"locations, but found no trace of the file anywhere -- exploitability couldn't be confirmed either way. Please "+
				"check manually and remove the file if you find it.", p.filename, p.category, form.PageURL),
			URL: form.PageURL, RawRequest: res.rawReq,
		}
	}

	if p.classify == nil {
		return Finding{
			Title:       "Uploaded a test file",
			Severity:    SeverityInfo,
			Description: fmt.Sprintf("Uploaded %s (%s) via the form at %s. Located it at %s (%s). This file is still present -- please verify and remove it.", p.filename, p.category, form.PageURL, cand.url, cand.note),
			URL:         cand.url, RawRequest: res.rawReq,
		}
	}
	exploited, evidence := p.classify(cand.body, cand.contentType)
	if exploited {
		return Finding{
			Title:    fmt.Sprintf("Unrestricted file upload leads to code execution (%s)", p.category),
			Severity: p.severity,
			Description: fmt.Sprintf("Uploaded %s (%s) via the form at %s and it executed/rendered as code: %s. Located at %s "+
				"(%s). This file is still present on the target -- please verify and remove it.", p.filename, p.category, form.PageURL, evidence, cand.url, cand.note),
			Evidence:   evidence,
			URL:        cand.url,
			Exploited:  true,
			RawRequest: res.rawReq,
		}
	}
	return Finding{
		Title:    fmt.Sprintf("Tried %s; not exploitable", p.category),
		Severity: SeverityInfo,
		Description: fmt.Sprintf("Uploaded %s (%s) via the form at %s and fetched it back (located at %s, %s); it did not "+
			"execute or render as code. This file is still present on the target -- please verify and remove it.",
			p.filename, p.category, form.PageURL, cand.url, cand.note),
		URL: cand.url, RawRequest: res.rawReq,
	}
}

// eicarFinding reports whether the standard EICAR antivirus test file
// (industry-standard, not real malware) was accepted and remained
// retrievable unmodified -- absence of that is the "AV is present"
// signal, since a scanner would typically quarantine/reject/alter it.
func eicarFinding(ctx context.Context, client *http.Client, p payload, form UploadForm, res submitResult, before pageSnapshot, hostBaseline httpcheck.Baseline, extraBody string, pageIsStable bool) Finding {
	cand := resolveUploadedFile(ctx, client, form, p, res, before, hostBaseline, extraBody, pageIsStable)
	if cand == nil {
		return Finding{
			Title:    titleEicarCouldntLocate,
			Severity: SeverityInfo,
			Description: fmt.Sprintf("Uploaded the standard EICAR AV test file via the form at %s; checked the upload response, "+
				"the page's own before/after links, and common upload directories, but found no trace of it -- malware-scanning "+
				"presence couldn't be confirmed.", form.PageURL),
			URL: form.PageURL, RawRequest: res.rawReq,
		}
	}
	if !strings.Contains(cand.body, "EICAR") {
		return Finding{
			Title:    "Antivirus/malware scanning appears to be in place",
			Severity: SeverityInfo,
			Description: fmt.Sprintf("Uploading the industry-standard EICAR AV test file did not result in a retrievable, unmodified "+
				"copy at %s -- consistent with malware scanning on the upload pipeline.", cand.url),
			URL: form.PageURL, RawRequest: res.rawReq,
		}
	}
	return Finding{
		Title:    "No antivirus/malware scanning detected on file upload",
		Severity: SeverityInfo,
		Description: fmt.Sprintf("The EICAR AV test file was accepted, stored, and remained retrievable unmodified at %s (%s). "+
			"This upload pipeline does not appear to scan uploads for malware.", cand.url, cand.note),
		URL: cand.url, RawRequest: res.rawReq,
	}
}

// filenameTimingProbe implements the confirmation discipline for
// filenameTimingInjectionPayload -- the SAME three-round proportional-
// scaling discipline imageTragickProbeWithParams already uses just
// below, for the identical reason: asking a shell to sleep via
// $(sleep N) in the filename costs nothing extra whether or not the
// target is actually vulnerable, so doubling (then 5x-ing) the
// requested delay and requiring it to scale up proportionally each
// time is cheap, safe, and rules out the EXACT false-positive class
// the single-shot version of this check (one baseline sample, one
// candidate sample, cached and reused across every timing-based
// payload in the whole upload loop) shipped with originally.
//
// Found live (2026-10-06, www.dotsquares.com/contact): that single-
// shot version reported baseline=2.609s vs candidate=11.522s (an 8.9s
// gap against a requested 6s sleep -- not even a clean 1:1 match) as
// "possible blind command injection", with ZERO cross-check that the
// SAME ~9s gap would also show up if the requested sleep were doubled
// to 12s, or that two independent baseline uploads even agree with
// each other in the first place -- exactly the "volatile single-
// sample timing" bug class this project has already fixed, more than
// once, everywhere else timing is used as a signal (cmdinjection/
// timing.go, blindsqli/timebased.go, this same file's own bombProbe/
// imageTragickProbe). An upload's own timing is, if anything, MORE
// volatile than a plain GET (upload bandwidth, server-side virus-
// scan/processing queueing, ...), which makes this exact check LESS
// safe to run single-shot than the ones already fixed, not more.
func filenameTimingProbe(ctx context.Context, form UploadForm, p payload, doSubmit submitFunc) Finding {
	return filenameTimingProbeWithParams(ctx, form, p,
		p.expectedDelaySec, imageTragickGapFloor, imageTragickBaselineVarianceFloor,
		imageTragickScalingRatioMin, imageTragickThirdConfirmMultiplier, imageTragickThirdConfirmRatioMin, doSubmit)
}

// filenameTimingProbeWithParams is the parameterized implementation
// behind filenameTimingProbe -- split out so tests can use short sleep
// durations and small gap/variance floors, the same reason
// imageTragickProbeWithParams/bombProbeWithFloors exist separately
// from their own real-defaults wrappers. Deliberately NOT extracted
// into one shared helper with imageTragickProbeWithParams despite the
// near-identical structure: this project's own existing convention
// (bombProbeWithFloors and imageTragickProbeWithParams are already two
// separate, independently-tested functions rather than one shared
// abstraction) is followed here rather than introduced fresh, keeping
// each check's own well-tested logic independently verifiable.
func filenameTimingProbeWithParams(ctx context.Context, form UploadForm, p payload,
	sleepSecs int, gapFloor, varianceFloor time.Duration, scalingRatioMin float64, thirdMultiplier int, thirdRatioMin float64, doSubmit submitFunc) Finding {
	marker := randomMarker()

	start1 := time.Now()
	_, err := doSubmit(benignTimingBaseline(marker))
	baseElapsed1 := time.Since(start1)
	if err != nil {
		return failedFinding(p, form, err, "")
	}
	start2 := time.Now()
	_, err = doSubmit(benignTimingBaseline(marker))
	baseElapsed2 := time.Since(start2)
	if err != nil {
		return failedFinding(p, form, err, "")
	}
	if variance := absDuration(baseElapsed2 - baseElapsed1); variance >= varianceFloor {
		return Finding{
			Title:    "Tried " + p.category + "; target latency too volatile to test reliably",
			Severity: SeverityInfo,
			Description: fmt.Sprintf("Two independent baseline uploads to %s disagreed by %s, which is too volatile "+
				"to trust a timing-based signal against reliably -- skipped rather than risk a false positive.",
				form.PageURL, variance.Round(time.Millisecond)),
			URL: form.PageURL,
		}
	}
	baseElapsed := baseElapsed1
	if baseElapsed2 > baseElapsed {
		baseElapsed = baseElapsed2
	}

	round := func(delaySeconds int) (elapsed time.Duration, res submitResult, err error) {
		start := time.Now()
		res, err = doSubmit(filenameTimingInjectionPayload(marker, delaySeconds))
		elapsed = time.Since(start)
		return
	}
	inconclusive := func(desc, rawReq string) Finding {
		return Finding{
			Title:       "Tried filename-based blind command injection (timing); not exploitable",
			Severity:    SeverityInfo,
			Description: desc,
			URL:         form.PageURL,
			RawRequest:  rawReq,
		}
	}

	secondSleep := sleepSecs * 2
	thirdSleep := sleepSecs * thirdMultiplier

	elapsed1, res1, err := round(sleepSecs)
	if err != nil {
		return failedFinding(p, form, err, res1.rawReq)
	}
	gap1 := elapsed1 - baseElapsed
	if gap1 < gapFloor {
		return inconclusive(fmt.Sprintf("Uploaded a filename containing a shell delay trigger (sleep %ds); response "+
			"time (%s) was not meaningfully slower than a proven-stable baseline (%s), so no injection was detected.",
			sleepSecs, elapsed1.Round(time.Millisecond), baseElapsed.Round(time.Millisecond)), res1.rawReq)
	}

	elapsed2, _, err := round(secondSleep)
	gap2 := elapsed2 - baseElapsed
	if err != nil || gap2 < gapFloor || !scalesProportionally(gap1, gap2, scalingRatioMin) {
		return inconclusive(fmt.Sprintf("Uploaded a filename requesting a %ds shell sleep and got a %s delay over "+
			"baseline, but doubling the requested sleep to %ds did not reproduce a proportionally larger delay -- "+
			"consistent with a one-off fluke or upload-timing jitter, not a real injected sleep.",
			sleepSecs, gap1.Round(time.Millisecond), secondSleep), res1.rawReq)
	}

	elapsed3, res3, err := round(thirdSleep)
	gap3 := elapsed3 - baseElapsed
	if err != nil || gap3 < gapFloor || !scalesProportionally(gap1, gap3, thirdRatioMin) {
		return inconclusive(fmt.Sprintf("Uploaded a filename and saw the delay scale up when doubling the requested "+
			"sleep, but a third, much larger request (%ds) did not scale up proportionally again -- exactly the "+
			"pattern a target with volatile upload-timing latency (not a real injected sleep) can produce; not "+
			"confirmed.", thirdSleep), res1.rawReq)
	}

	return Finding{
		Title:     "Blind command injection via filename confirmed (timing-based)",
		Severity:  p.severity,
		Exploited: true,
		Description: fmt.Sprintf("Uploading a filename containing a shell delay trigger made the response take ~%s "+
			"longer than a proven-stable baseline (%s) when requesting a %ds sleep; doubling the requested sleep to "+
			"%ds scaled the delay up proportionally to ~%s over baseline; and a third, much larger request (%ds) "+
			"scaled up proportionally again to ~%s over baseline -- ruling out one-off jitter, a fixed processing "+
			"penalty, and a target with volatile baseline latency alike. This confirms the filename is passed "+
			"unsanitized into a shell command server-side (common when a server shells out to an external tool -- "+
			"ImageMagick, ffmpeg, antivirus scanners -- naming the argument after the uploaded filename).",
			gap1.Round(time.Millisecond), baseElapsed.Round(time.Millisecond), sleepSecs,
			secondSleep, gap2.Round(time.Millisecond), thirdSleep, gap3.Round(time.Millisecond)),
		Evidence: fmt.Sprintf("baseline=%s (variance between two samples: %s), injected(sleep %d)=%s (+%s over baseline), "+
			"injected(sleep %d)=%s (+%s over baseline), injected(sleep %d)=%s (+%s over baseline)",
			baseElapsed.Round(time.Millisecond), absDuration(baseElapsed2-baseElapsed1).Round(time.Millisecond),
			sleepSecs, elapsed1.Round(time.Millisecond), gap1.Round(time.Millisecond),
			secondSleep, elapsed2.Round(time.Millisecond), gap2.Round(time.Millisecond),
			thirdSleep, elapsed3.Round(time.Millisecond), gap3.Round(time.Millisecond)),
		URL:        orFallback(res3.url, form.PageURL),
		RawRequest: res1.rawReq,
	}
}

// bombBaselineVarianceFloor/bombDelayFloor gate the media decompression-
// bomb DoS-precondition check (see bombProbe). This project already
// found and fixed a real live false positive TWICE this session
// (cmdinjection/timing.go and blindsqli/timebased.go -- see either
// file's extensive doc comments) where a target with volatile baseline
// latency coincidentally passed a proportional-scaling timing check
// with zero real delay ever occurring. bombProbe sidesteps that exact
// failure mode differently: rather than trusting a RATIO (which a
// volatile-but-not-actually-vulnerable target can clear by chance), it
// requires TWO independent baseline samples to first prove this
// target's own timing is STABLE (low variance) before trusting
// anything, then requires the bomb upload to clear a large ABSOLUTE
// floor above that proven-stable baseline -- never a ratio at all.
// Deliberately does NOT escalate to a second, larger bomb for a
// proportional-scaling round the way the timing-based fixes do: a
// bigger decompression bomb means genuinely more memory pressure on a
// real target if it IS vulnerable (unlike a longer requested `sleep N`,
// which costs nothing extra either way), so this stays at one
// conservative bomb size and leans on the two-sample stability check
// alone.
const (
	bombBaselineVarianceFloor = 2 * time.Second
	bombDelayFloor            = 3 * time.Second
)

// bombProbe implements the confirmation discipline for a bombBased
// payload: two independent baseline samples (uploading p.controlPayload,
// NOT the bomb) must agree within bombBaselineVarianceFloor before this
// target's own timing is trusted at all -- if they don't, this reports
// an honest "too volatile to test" result rather than risking a false
// positive. Otherwise, the bomb itself is uploaded once, and must
// exceed the higher of the two baseline samples by bombDelayFloor
// before being reported -- and even then, NEVER as Exploited:true: this
// is a DoS PRECONDITION only (the same honest framing this project
// already uses for other DoS-shaped findings, e.g. graphqlscan's own
// missing-limit checks), since confirming an actual caused DoS would
// mean deliberately degrading a real target's service.
// submitFunc performs one upload attempt for a given payload and
// returns its result -- an abstraction over submit() (the HTTP-only
// path) and the browser-driven path's own submission (a real click
// through a live page's file input, see jsupload.go), so
// bombProbe/imageTragickProbe/mimeSniffProbe's own multi-round
// confirmation discipline works identically regardless of which one
// actually puts the upload's bytes on the wire. Found live
// (2026-09-24): TestViaBrowser used to have NO equivalent of this at
// all -- bomb/imageTragick/mimeSniff-based payloads silently fell
// through its switch into the generic classifyStored default branch
// (which only ever submits ONCE and expects a p.classify closure,
// neither of which these payload kinds set), so a browser-driven form's
// ImageTragick RCE probe -- the one CRITICAL-severity check in this
// whole package -- never actually ran its real 3-round timing
// confirmation via that path at all.
type submitFunc func(p payload) (submitResult, error)

func bombProbe(ctx context.Context, form UploadForm, p payload, doSubmit submitFunc) Finding {
	return bombProbeWithFloors(ctx, form, p, bombBaselineVarianceFloor, bombDelayFloor, doSubmit)
}

// bombProbeWithFloors is the parameterized implementation behind
// bombProbe -- split out so tests can use small variance/delay floors
// instead of the real 2s/3s defaults, the same reason
// cmdinjection/timing.go's timingBlindProbe and
// blindsqli/timebased.go's timingBlindSQLiProbe exist separately from
// their own real-defaults wrappers.
func bombProbeWithFloors(ctx context.Context, form UploadForm, p payload, varianceFloor, delayFloor time.Duration, doSubmit submitFunc) Finding {
	marker := randomMarker()
	control := p.controlPayload(marker)

	start1 := time.Now()
	_, err := doSubmit(control)
	baseElapsed1 := time.Since(start1)
	if err != nil {
		return failedFinding(p, form, err, "")
	}
	start2 := time.Now()
	_, err = doSubmit(control)
	baseElapsed2 := time.Since(start2)
	if err != nil {
		return failedFinding(p, form, err, "")
	}
	variance := baseElapsed2 - baseElapsed1
	if variance < 0 {
		variance = -variance
	}
	if variance >= varianceFloor {
		return Finding{
			Title:    "Tried " + p.category + "; target latency too volatile to test reliably",
			Severity: SeverityInfo,
			Description: fmt.Sprintf("Two independent baseline control uploads to %s disagreed by %s, which is too "+
				"volatile to trust a timing-based signal against reliably -- skipped rather than risk a false positive.",
				form.PageURL, variance.Round(time.Millisecond)),
			URL: form.PageURL,
		}
	}
	baseElapsed := baseElapsed1
	if baseElapsed2 > baseElapsed {
		baseElapsed = baseElapsed2 // the higher of the two, so a lucky-fast baseline sample doesn't understate what "normal" looks like
	}

	start3 := time.Now()
	res, err := doSubmit(p)
	elapsed := time.Since(start3)
	if err != nil {
		return failedFinding(p, form, err, res.rawReq)
	}
	gap := elapsed - baseElapsed
	if gap < delayFloor {
		return Finding{
			Title:    "Tried " + p.category + "; no meaningful processing delay observed",
			Severity: SeverityInfo,
			Description: fmt.Sprintf("Uploaded %s via the form at %s; processing time (%s) was not meaningfully "+
				"slower than a proven-stable baseline (%s), so no DoS precondition was detected.",
				p.category, form.PageURL, elapsed.Round(time.Millisecond), baseElapsed.Round(time.Millisecond)),
			URL: orFallback(res.url, form.PageURL), RawRequest: res.rawReq,
		}
	}
	return Finding{
		Title: "Possible resource-exhaustion DoS via " + p.category, Severity: p.severity, Exploited: false,
		Description: fmt.Sprintf("Uploading a %s (a small file that decompresses/expands into a much larger amount "+
			"of data when processed) to %s took %s longer than two independently-verified, stable baseline uploads "+
			"of a comparable benign image (%s vs %s baseline) -- consistent with, but not proof of, the server's "+
			"image-processing pipeline spending disproportionate memory/CPU decoding this file. This confirms a "+
			"PRECONDITION worth investigating, not a caused DoS: this check deliberately uses a conservative bomb "+
			"size specifically to avoid actually exhausting a real target's resources -- verify manually with real "+
			"resource monitoring (memory/CPU) on the target before treating this as more than a lead, and do not "+
			"escalate to a larger payload without the target owner's explicit awareness.",
			p.category, form.PageURL, gap.Round(time.Millisecond), elapsed.Round(time.Millisecond), baseElapsed.Round(time.Millisecond)),
		URL: orFallback(res.url, form.PageURL), RawRequest: res.rawReq,
	}
}

// imageTragickSleepSeconds/imageTragickGapFloor/
// imageTragickBaselineVarianceFloor/imageTragickScalingRatioMin/
// imageTragickThirdConfirmMultiplier/imageTragickThirdConfirmRatioMin
// mirror cmdinjection/timing.go's identical constants and rationale
// exactly -- see that file's doc comments for the live false-positive
// class (a target with volatile baseline latency coincidentally
// passing a doubling-round proportional-scaling check with zero real
// injected delay, found live 2026-09-09 on partners.glia.com) this
// three-round discipline exists to rule out. This is the same "did a
// shell command really sleep" oracle, just reached via Ghostscript's
// %pipe% device on an uploaded file instead of a URL parameter --
// unlike bombProbe's media-decompression-bomb DoS-precondition check
// above (which never reports Exploited:true, since a bigger bomb means
// genuinely more resource pressure on a real target), a confirmed sleep
// here IS real, exploitable command execution: asking a shell to sleep
// costs nothing extra whether or not the target is vulnerable, so this
// is allowed to escalate to Exploited:true once it clears the same
// three-round bar cmdinjection/blindsqli now require live.
const (
	imageTragickSleepSeconds           = 6
	imageTragickGapFloor               = 4 * time.Second
	imageTragickBaselineVarianceFloor  = 2 * time.Second
	imageTragickScalingRatioMin        = 1.4
	imageTragickThirdConfirmMultiplier = 5
	imageTragickThirdConfirmRatioMin   = 2.5
)

// imageTragickProbe implements the confirmation discipline for an
// imageTragickBased payload (see imageTragickPayload's doc comment for
// the payload itself). Two independent baseline uploads (p.controlPayload
// -- a byte-size-matched file with no %pipe% device invocation) must
// agree within imageTragickBaselineVarianceFloor before this target's
// own timing is trusted at all -- same bailout bombProbeWithFloors
// already uses, for the same reason. Then a real payload requesting an
// imageTragickSleepSeconds-second sleep must clear
// imageTragickGapFloor over that baseline; a second round doubling the
// requested sleep must reproduce AND scale proportionally
// (imageTragickScalingRatioMin); a third, decisive round requesting
// imageTragickThirdConfirmMultiplier times the original sleep must
// scale proportionally again (imageTragickThirdConfirmRatioMin) -- only
// then is this reported as Exploited:true. Any earlier failure reports
// an honest, non-exploited "not confirmed" finding instead.
func imageTragickProbe(ctx context.Context, form UploadForm, p payload, doSubmit submitFunc) Finding {
	return imageTragickProbeWithParams(ctx, form, p,
		imageTragickSleepSeconds, imageTragickGapFloor, imageTragickBaselineVarianceFloor,
		imageTragickScalingRatioMin, imageTragickThirdConfirmMultiplier, imageTragickThirdConfirmRatioMin, doSubmit)
}

// imageTragickProbeWithParams is the parameterized implementation
// behind imageTragickProbe -- split out so tests can use a short sleep
// duration and small gap/variance floors instead of the real defaults
// above, the same reason bombProbeWithFloors and cmdinjection/
// timing.go's timingBlindProbe exist separately from their own
// real-defaults wrappers.
func imageTragickProbeWithParams(ctx context.Context, form UploadForm, p payload,
	sleepSecs int, gapFloor, varianceFloor time.Duration, scalingRatioMin float64, thirdMultiplier int, thirdRatioMin float64, doSubmit submitFunc) Finding {
	marker := randomMarker()
	control := p.controlPayload(marker)

	start1 := time.Now()
	_, err := doSubmit(control)
	baseElapsed1 := time.Since(start1)
	if err != nil {
		return failedFinding(p, form, err, "")
	}
	start2 := time.Now()
	_, err = doSubmit(control)
	baseElapsed2 := time.Since(start2)
	if err != nil {
		return failedFinding(p, form, err, "")
	}
	if variance := absDuration(baseElapsed2 - baseElapsed1); variance >= varianceFloor {
		return Finding{
			Title:    "Tried " + p.category + "; target latency too volatile to test reliably",
			Severity: SeverityInfo,
			Description: fmt.Sprintf("Two independent baseline control uploads to %s disagreed by %s, which is too "+
				"volatile to trust a timing-based signal against reliably -- skipped rather than risk a false positive.",
				form.PageURL, variance.Round(time.Millisecond)),
			URL: form.PageURL,
		}
	}
	baseElapsed := baseElapsed1
	if baseElapsed2 > baseElapsed {
		baseElapsed = baseElapsed2 // the higher of the two, so a lucky-fast baseline sample doesn't understate what "normal" looks like
	}

	round := func(delaySeconds int) (elapsed time.Duration, res submitResult, err error) {
		start := time.Now()
		res, err = doSubmit(imageTragickPayload(marker, delaySeconds))
		elapsed = time.Since(start)
		return
	}
	inconclusive := func(desc, rawReq string) Finding {
		return Finding{
			Title:       "Tried ImageTragick (ImageMagick/Ghostscript) RCE via disguised PostScript upload; not exploitable",
			Severity:    SeverityInfo,
			Description: desc,
			URL:         form.PageURL,
			RawRequest:  rawReq,
		}
	}

	secondSleep := sleepSecs * 2
	thirdSleep := sleepSecs * thirdMultiplier

	elapsed1, res1, err := round(sleepSecs)
	if err != nil {
		return failedFinding(p, form, err, res1.rawReq)
	}
	gap1 := elapsed1 - baseElapsed
	if gap1 < gapFloor {
		return inconclusive(fmt.Sprintf("Uploaded a disguised PostScript file requesting a %ds shell sleep; processing "+
			"time (%s) was not meaningfully slower than a proven-stable baseline (%s), so no injection was detected.",
			sleepSecs, elapsed1.Round(time.Millisecond), baseElapsed.Round(time.Millisecond)), res1.rawReq)
	}

	elapsed2, _, err := round(secondSleep)
	gap2 := elapsed2 - baseElapsed
	if err != nil || gap2 < gapFloor || !scalesProportionally(gap1, gap2, scalingRatioMin) {
		return inconclusive(fmt.Sprintf("Uploaded a disguised PostScript file requesting a %ds shell sleep and got a "+
			"%s delay over baseline, but doubling the requested sleep to %ds did not reproduce a proportionally "+
			"larger delay -- consistent with a one-off fluke or a fixed processing penalty, not a real injected sleep.",
			sleepSecs, gap1.Round(time.Millisecond), secondSleep), res1.rawReq)
	}

	elapsed3, res3, err := round(thirdSleep)
	gap3 := elapsed3 - baseElapsed
	if err != nil || gap3 < gapFloor || !scalesProportionally(gap1, gap3, thirdRatioMin) {
		return inconclusive(fmt.Sprintf("Uploaded a disguised PostScript file and saw the delay scale up when doubling "+
			"the requested sleep, but a third, much larger request (%ds) did not scale up proportionally again -- "+
			"exactly the pattern a target with volatile baseline latency (not a real injected sleep) can produce; "+
			"not confirmed.", thirdSleep), res1.rawReq)
	}

	return Finding{
		Title:     "ImageTragick (ImageMagick/Ghostscript) RCE confirmed via disguised PostScript upload",
		Severity:  SeverityCritical,
		Exploited: true,
		Description: fmt.Sprintf("Uploading a file disguised as a JPEG (Content-Type image/jpeg) but containing a "+
			"real PostScript program that uses Ghostscript's %%pipe%% output device to run a shell command made the "+
			"response take ~%s longer than a proven-stable baseline (%s) when requesting a %ds sleep; doubling the "+
			"requested sleep to %ds scaled the delay up proportionally to ~%s over baseline; and a third, much "+
			"larger request (%ds) scaled up proportionally again to ~%s over baseline -- ruling out one-off "+
			"jitter, a fixed processing penalty, and a target with volatile baseline latency alike. The server's "+
			"image-processing pipeline (ImageMagick with the Ghostscript delegate not disabled for PS/EPS/PDF/XPS) "+
			"executes shell commands from the uploaded file's actual CONTENT, not its declared extension/Content-Type "+
			"-- the ImageTragick class of bug (CVE-2016-3714 and its later incomplete-patch variants). See HackerOne "+
			"reports #422944 (Kit CRM) and #403417 (SEMrush) for real-world instances of this exact bug shape.",
			gap1.Round(time.Millisecond), baseElapsed.Round(time.Millisecond), sleepSecs,
			secondSleep, gap2.Round(time.Millisecond), thirdSleep, gap3.Round(time.Millisecond)),
		Evidence: fmt.Sprintf("baseline=%s (variance between two samples: %s), injected(sleep %d)=%s (+%s over baseline), "+
			"injected(sleep %d)=%s (+%s over baseline), injected(sleep %d)=%s (+%s over baseline)",
			baseElapsed.Round(time.Millisecond), absDuration(baseElapsed2-baseElapsed1).Round(time.Millisecond),
			sleepSecs, elapsed1.Round(time.Millisecond), gap1.Round(time.Millisecond),
			secondSleep, elapsed2.Round(time.Millisecond), gap2.Round(time.Millisecond),
			thirdSleep, elapsed3.Round(time.Millisecond), gap3.Round(time.Millisecond)),
		URL:        orFallback(res3.url, form.PageURL),
		RawRequest: res1.rawReq,
	}
}

// absDuration/scalesProportionally are duplicated from
// cmdinjection/timing.go rather than imported: a few-line helper isn't
// worth a cross-package dependency for.
func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func scalesProportionally(gap1, gap2 time.Duration, ratioMin float64) bool {
	if gap1 <= 0 {
		return false
	}
	return float64(gap2)/float64(gap1) >= ratioMin
}

// submitResult is what submit observed: the best-guess uploaded file
// location (from real evidence -- see submit's docs), the immediate
// response's own body/content-type, and its HTTP status.
type submitResult struct {
	url         string
	status      int
	body        string
	contentType string
	rawReq      string // the upload request itself, captured regardless of outcome
}

// submit uploads payload via form and tries to determine the uploaded
// file's resulting URL from real evidence in the response: a redirect
// whose destination path contains the uploaded filename, or a link in
// the response body pointing at it. It never guesses a conventional
// path (like "/uploads/<filename>") that the response gave no evidence
// for -- an unconfirmed guess would misreport a real vulnerability as
// "not exploitable" just as easily as it might stumble onto the right
// path. url is "" -- not an error -- when nothing in the response
// points at the file's location.
func submit(ctx context.Context, client *http.Client, form UploadForm, p payload) (submitResult, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for k, v := range form.Hidden {
		_ = w.WriteField(k, v)
	}
	// CreatePart (not the CreateFormFile shortcut) so the part's
	// Content-Type is the one the payload actually declares, matching
	// what a real upload of that file type would send, instead of Go
	// guessing one from the extension.
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, form.FieldName, p.filename))
	h.Set("Content-Type", p.contentType)
	part, err := w.CreatePart(h)
	if err != nil {
		return submitResult{}, err
	}
	if _, err := part.Write(p.content); err != nil {
		return submitResult{}, err
	}
	if err := w.Close(); err != nil {
		return submitResult{}, err
	}

	req, err := http.NewRequestWithContext(ctx, form.Method, form.ActionURL, &buf)
	if err != nil {
		return submitResult{}, err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("User-Agent", "bbtool/0.1 (authorized-scan)")

	rawReq := rawreq.Capture(req)
	resp, err := client.Do(req)
	if err != nil {
		return submitResult{rawReq: rawReq}, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))

	result := submitResult{status: resp.StatusCode, body: string(respBody), contentType: resp.Header.Get("Content-Type"), rawReq: rawReq}

	if resp.Request != nil && resp.Request.URL != nil {
		if final := resp.Request.URL.String(); containsAsBoundedToken(final, p.filename) {
			result.url = final // redirected straight to a URL naming the uploaded file
			return result, nil
		}
	}
	if link := findLinkTo(form.ActionURL, result.body, p.filename); link != "" {
		result.url = link
	}
	return result, nil
}

var hrefOrSrcRe = regexp.MustCompile(`(?is)(?:href|src)\s*=\s*["']([^"']+)["']`)

// findLinkTo scans body for an href/src attribute whose value contains
// filename, and resolves it against pageURL. Uses containsAsBoundedToken
// (not a bare strings.Contains) so a short/generic filename ("con",
// "prn", "aux") can't false-match an unrelated substring embedded inside
// a longer, unrelated word elsewhere on the page (see that function's
// own doc comment for a real, live-confirmed instance of exactly that).
func findLinkTo(pageURL, body, filename string) string {
	for _, m := range hrefOrSrcRe.FindAllStringSubmatch(body, -1) {
		if !containsAsBoundedToken(m[1], filename) {
			continue
		}
		if resolved, err := (htmlform.Form{Action: m[1]}).ResolveAction(pageURL); err == nil {
			return resolved
		}
	}
	return ""
}

func fetch(ctx context.Context, client *http.Client, target string) (body, contentType string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "bbtool/0.1 (authorized-scan)")

	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return string(raw), resp.Header.Get("Content-Type"), nil
}

// mimeSniffProbe implements the confirmation discipline for a
// mimeSniffBased payload (see mimeSniffPayload's doc comment). This is
// deliberately reported as an observational precondition, never
// Exploited:true: bbtool doesn't drive a real browser to top-level-
// navigate to (or embed) the fetched-back file, which is what would be
// needed to prove a browser actually DOES sniff and render it as HTML
// in practice (sniffing behavior also varies by browser and by
// declared Content-Type) -- the mechanically provable fact here is
// only the precondition: the file's real content is HTML, it was
// stored and is retrievable, its declared Content-Type is not already
// HTML/XML/SVG (ruling out the already-covered svgPayload/
// filenameXSSPayload shape), and the response lacks the one header
// that would unconditionally rule browser MIME-sniffing out.
//
// Also returns the submitResult it actually used (`doSubmit` runs
// exactly once, internally, so the caller has no other way to get it)
// -- found in the SAME re-audit that produced retryUnresolvedLocations
// (uploadtest.go): this function calls resolveUploadedFile exactly like
// classifyStored/eicarFinding do, and can hit the identical "couldn't
// locate it to verify" outcome for the identical reason (this specific
// payload ran before the battery had learned the real directory yet) --
// but unlike those two, its caller (Test()/TestViaBrowser()) had no way
// to queue it for a retry, since the submitResult mimeSniffProbe used
// lives only inside its own call to doSubmit and was never handed back.
// Thin wrapper around classifyMimeSniff (below) -- split out so
// retryUnresolvedLocations can re-run the classification against the
// SAME already-submitted res without submitting a second, redundant
// upload.
func mimeSniffProbe(ctx context.Context, client *http.Client, form UploadForm, p payload, before pageSnapshot, hostBaseline httpcheck.Baseline, pageIsStable bool, doSubmit submitFunc) (Finding, submitResult) {
	res, submitErr := doSubmit(p)
	if submitErr != nil {
		return failedFinding(p, form, submitErr, res.rawReq), res
	}
	return classifyMimeSniff(ctx, client, form, p, res, before, hostBaseline, pageIsStable), res
}

// classifyMimeSniff is mimeSniffProbe's actual resolve-and-classify
// logic, taking an already-submitted res instead of calling doSubmit
// itself -- the same shape classifyStored/eicarFinding already use,
// which is what lets retryUnresolvedLocations call this directly for a
// retry.
func classifyMimeSniff(ctx context.Context, client *http.Client, form UploadForm, p payload, res submitResult, before pageSnapshot, hostBaseline httpcheck.Baseline, pageIsStable bool) Finding {
	cand := resolveUploadedFile(ctx, client, form, p, res, before, hostBaseline, "", pageIsStable)
	if cand == nil {
		return Finding{
			Title:    titleCouldntLocate,
			Severity: SeverityInfo,
			Description: fmt.Sprintf("Uploaded %s (%s) via the form at %s; checked the upload response itself (including any JSON "+
				"field), the form's own page for a new link before vs. after, and a bounded set of common upload-directory "+
				"locations, but found no trace of the file anywhere -- exploitability couldn't be confirmed either way. Please "+
				"check manually and remove the file if you find it.", p.filename, p.category, form.PageURL),
			URL: form.PageURL, RawRequest: res.rawReq,
		}
	}

	lowerCT := strings.ToLower(cand.contentType)
	alreadyRenderable := strings.Contains(lowerCT, "html") || strings.Contains(lowerCT, "xml") || strings.Contains(lowerCT, "svg")
	// The full per-attempt marker, not just the bare "BBTOOL_UPLOAD_TEST_"
	// prefix every payload in every scan ever run shares -- found in this
	// same false-positive audit (2026-09-24): since this package never
	// deletes what it uploads, a real target scanned more than once can
	// accumulate old artifacts from PAST scans (a different marker each
	// time); the bare-prefix check couldn't tell today's upload apart
	// from one left over from last week if resolveUploadedFile's weaker
	// tiers ever handed back the wrong URL.
	contentSurvived := strings.Contains(cand.body, "BBTOOL_UPLOAD_TEST_"+p.marker)

	if contentSurvived && !alreadyRenderable && !cand.nosniff {
		return Finding{
			Title:    "Uploaded file with HTML content is served without X-Content-Type-Options: nosniff",
			Severity: p.severity,
			Description: fmt.Sprintf("Uploaded %s (real content: HTML with an embedded <script>) via the form at %s under a "+
				"declared Content-Type of %q. The stored file is served back at %s (%s) with that same non-HTML declared "+
				"Content-Type, but WITHOUT the X-Content-Type-Options: nosniff response header -- some browsers, "+
				"in some contexts (a direct top-level navigation, or certain embeddings), will still sniff the ACTUAL "+
				"byte content rather than trust the declared Content-Type, and render/execute this file as HTML. This "+
				"is a DoS/XSS precondition, not a confirmed browser-side execution (bbtool doesn't drive a real browser "+
				"to navigate to the file directly) -- verify manually by opening %s in a browser.",
				p.filename, form.PageURL, p.contentType, cand.url, cand.note, cand.url),
			URL:        cand.url,
			RawRequest: res.rawReq,
		}
	}
	return Finding{
		Title:       "Tried MIME-sniffing precondition; not exploitable",
		Severity:    SeverityInfo,
		Description: fmt.Sprintf("Uploaded an HTML-content file with a safe extension/Content-Type via the form at %s and fetched it back at %s; either the content didn't survive unmodified, the server already declares a renderable Content-Type (already covered by the SVG/filename-XSS checks), or the response correctly sets X-Content-Type-Options: nosniff.", form.PageURL, cand.url),
		URL:         cand.url, RawRequest: res.rawReq,
	}
}
