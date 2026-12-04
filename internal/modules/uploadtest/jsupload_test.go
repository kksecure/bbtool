package uploadtest

import (
	"context"
	"html"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bbtool/internal/browserlaunch"
	"github.com/go-rod/rod"

	"bbtool/internal/modules/authcrawl"
)

// TestTestViaBrowser_RefreshesStaleHTTPClientCookieFromBrowserBeforeVerifying
// locks in a real, live-confirmed gap (2026-09-28, a real
// dssectrainer.24livehost.com scan): the upload ITSELF goes through the
// real browser's own live session, but the httpClient passed in is a
// SEPARATE plain net/http client -- if ITS cookie jar is stale/empty
// (exactly what happens in production when it was only ever populated
// once, back at login time), the follow-up verification GET is
// effectively unauthenticated even though the upload that just
// succeeded proves the browser's OWN session is perfectly valid right
// now. The fixture's /view/ handler requires the exact session cookie
// the page itself set via a real Set-Cookie response header -- the
// httpClient argument here starts with a completely EMPTY jar (no
// cookies at all, the worst case), so a passing "Exploited=true" result
// is only possible if TestViaBrowser actually pulled the cookie from
// the LIVE browser page before the verification fetch, not from
// httpClient's own (empty) jar.
func TestTestViaBrowser_RefreshesStaleHTTPClientCookieFromBrowserBeforeVerifying(t *testing.T) {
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
	defer browser.Close()

	const realSessionCookie = "live-session-abc123"
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: realSessionCookie, Path: "/"})
		w.Write([]byte(jsUploadPageHTML))
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(10 << 20); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		file.Close()
		w.Write([]byte(`Uploaded! <a href="/view/` + header.Filename + `">view</a>`))
	})
	mux.HandleFunc("/view/", func(w http.ResponseWriter, r *http.Request) {
		c, cerr := r.Cookie("session")
		if cerr != nil || c.Value != realSessionCookie {
			// The exact live-confirmed shape: 200 OK, but no proof of
			// execution -- an app that session-gates file access rather
			// than returning a clear 401/403.
			w.Write([]byte("access denied"))
			return
		}
		if strings.HasSuffix(r.URL.Path, ".php") {
			w.Write([]byte("PHP Version 8.2.1\nSystem Linux ..."))
			return
		}
		w.Write([]byte("stored inertly"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	jar, _ := cookiejar.New(nil)
	staleHTTPClient := &http.Client{Jar: jar} // deliberately starts with ZERO cookies -- the worst case

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	findings, _ := TestViaBrowser(ctx, staleHTTPClient, page, srv.URL, []string{"PHP"}, "", authcrawl.ReloginCredentials{}, nil)

	var sawExploited bool
	for _, f := range findings {
		if f.Exploited && strings.HasSuffix(f.URL, ".php") {
			sawExploited = true
		}
	}
	if !sawExploited {
		t.Error("expected a confirmed PHP execution finding once the verification fetch picked up the browser's real session cookie -- " +
			"if this fails, the verification GET is still using httpClient's own stale/empty cookie jar instead of the live browser's session")
	}
}

const jsUploadPageHTML = `<html><body>
<input type="file" id="f">
<button onclick="doUpload()">Upload</button>
<script>
function doUpload() {
	const f = document.getElementById('f').files[0];
	const fd = new FormData();
	fd.append('file', f);
	fetch('/upload', {method: 'POST', body: fd})
		.then(r => r.text())
		.then(t => { document.body.innerHTML = t; });
}
</script>
</body></html>`

// jsUploadFormNoMultipartHTML mirrors a real, live-confirmed page shape
// (2026-09-28, TWiki's own file-attachment EXAMPLE form on
// server.vulnapp.id): a plain <form> with a real <input type="file">
// and a real submit button, but no enctype="multipart/form-data"
// attribute (and no method attribute at all, defaulting to GET per the
// HTML spec) -- so submitting it never produces a multipart/form-data
// request at all, the one shape submitViaBrowser's own EachEvent wait
// is looking for. This is an ordinary, valid HTML shape, not specific
// to any one target.
const jsUploadFormNoMultipartHTML = `<html><body>
<form>
  <input type="file" name="filepath">
  <input type="submit" value="Upload file">
</form>
</body></html>`

// TestSubmitViaBrowser_FormWithNoMultipartRequestDoesNotHangForever locks
// in a real, live-confirmed hang (2026-09-28, a real TWiki page on
// server.vulnapp.id, discovered mid-scan and reproduced here from first
// principles): submitViaBrowser's own EachEvent wait only ever resolves
// on a request whose Content-Type contains "multipart/form-data" -- a
// real, ordinary form with a file input but no enctype attribute never
// produces one, so the wait callback keeps returning false forever with
// nothing left to match. Before this fix, `page.Timeout(10 *
// time.Second).Context(ctx)` silently discarded that 10-second bound
// entirely -- see boundedContext's own doc comment for why (go-rod's own
// Page.Context(ctx) unconditionally overwrites whatever Page.Timeout(d)
// had just set up one line earlier in the exact same chain) -- so this
// call would have blocked for as long as ctx itself allowed.
// context.Background() is used deliberately here (no test-level timeout
// doing the real job instead) so a regression genuinely hangs this test
// rather than merely failing it.
func TestSubmitViaBrowser_FormWithNoMultipartRequestDoesNotHangForever(t *testing.T) {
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
	defer browser.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(jsUploadFormNoMultipartHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	tmpDir := t.TempDir()
	localPath := filepath.Join(tmpDir, "shell.php")
	if err := os.WriteFile(localPath, []byte("<?php ?>"), 0o600); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = submitViaBrowser(context.Background(), page, srv.URL, "shell.php", localPath, authcrawl.ReloginCredentials{})
	}()

	select {
	case <-done:
		// Either outcome (an error, or a found=false/true result) is
		// acceptable -- the ONLY thing this test cares about is that it
		// returns at all, promptly, rather than hanging past its own
		// stated 10-second EachEvent timeout.
	case <-time.After(20 * time.Second):
		t.Fatal("submitViaBrowser hung well past its own stated 10-second EachEvent timeout -- context.Background() must never be able to extend it")
	}
}

func TestFindJSFileInput_DetectsFormlessInput(t *testing.T) {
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
	defer browser.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(jsUploadPageHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	if !FindJSFileInput(page) {
		t.Error("expected a form-less file input to be detected")
	}
}

// TestFindJSFileInput_FormBasedInputAlsoDetected locks in a deliberate
// design change: a file input with a real <form> ancestor now still
// gets flagged here too, not excluded. Confirmed directly against a
// real site: a file input can have a genuine <form> wrapper in the
// live DOM while still being completely invisible to FindUploadForms,
// which only ever sees whatever a plain HTTP GET returns -- the
// initial server-sent shell on a real JS-framework site, never
// anything rendered client-side, form wrapper or not. A simple
// server-rendered page (like this test's fixture) ends up tested by
// both paths, which is redundant but harmless -- far safer than
// guessing which case applies.
func TestFindJSFileInput_FormBasedInputAlsoDetected(t *testing.T) {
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
	defer browser.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><form action="/upload" method="post" enctype="multipart/form-data">
			<input type="file" name="avatar"><input type="submit">
		</form></body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	if !FindJSFileInput(page) {
		t.Error("expected a form-based file input to also be detected -- static-HTML-invisible forms can have a <form> wrapper too")
	}
}

// TestHasFormAncestor_TrueForRealFormFalseForFormless is
// hasFormAncestor's own direct proof: it must tell a genuine <form>-
// wrapped file input apart from a form-less one, since TestViaBrowser's
// per-attempt log line now depends on this being accurate.
func TestHasFormAncestor_TrueForRealFormFalseForFormless(t *testing.T) {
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
	defer browser.Close()

	formSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><form action="/upload" method="post" enctype="multipart/form-data">
			<input type="file" name="avatar"><input type="submit">
		</form></body></html>`))
	}))
	defer formSrv.Close()
	formPage := browser.MustPage(formSrv.URL)
	defer formPage.Close()
	formPage.MustWaitStable()
	if !hasFormAncestor(formPage) {
		t.Error("expected hasFormAncestor to be true for a file input genuinely wrapped in a <form>")
	}

	formlessSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(jsUploadPageHTML))
	}))
	defer formlessSrv.Close()
	formlessPage := browser.MustPage(formlessSrv.URL)
	defer formlessPage.Close()
	formlessPage.MustWaitStable()
	if hasFormAncestor(formlessPage) {
		t.Error("expected hasFormAncestor to be false for a file input with no <form> ancestor at all")
	}
}

// TestTestViaBrowser_LogLineIsHonestAboutFormPresence reproduces a
// real, live-caught bug (2026-09-22): every per-attempt log line
// unconditionally said "(no <form> to POST to directly)", even against
// a page with a completely standard, server-rendered <form> wrapping
// the file input -- worded as if bbtool had checked and found no form,
// when the code never checked at all. Confirmed misleading against a
// live target (the user's own deliberately-vulnerable test site),
// whose file input genuinely does have a real <form> ancestor.
func TestTestViaBrowser_LogLineIsHonestAboutFormPresence(t *testing.T) {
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
	defer browser.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><form action="/upload" method="post" enctype="multipart/form-data">
			<input type="file" name="avatar"><input type="submit">
		</form></body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	var messages []string
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	TestViaBrowser(ctx, http.DefaultClient, page, srv.URL, nil, "", authcrawl.ReloginCredentials{}, func(msg string) {
		messages = append(messages, msg)
	})

	var attemptLines int
	for _, m := range messages {
		if !strings.HasPrefix(m, "trying ") {
			continue // other narration (e.g. the reflected-XSS field check) shares the same callback
		}
		attemptLines++
		if strings.Contains(m, "no <form> to POST to directly") {
			t.Errorf("expected no attempt to claim there's no <form>, since a real one wraps this input, got: %q", m)
		}
		if !strings.Contains(m, "submitting through the page's own <form>") {
			t.Errorf("expected the attempt to say it's submitting through the page's own <form>, got: %q", m)
		}
	}
	if attemptLines == 0 {
		t.Fatal("expected at least one \"trying ...\" attempt log line")
	}
}

// TestFindJSFileInput_RevealsInputHiddenBehindAttachButton locks in
// the fix for a real gap found live against staging.expertwitness-
// gateway.co.uk's case-conversation page: some upload widgets have NO
// <input type="file"> in the DOM at all until an "Attach"/"Upload"-
// worded trigger (a button, a paperclip icon) is clicked -- the exact
// same "doesn't exist until you click something" pattern already
// fixed for dropdown menus and the login button, just for a file
// input instead of a link.
func TestFindJSFileInput_RevealsInputHiddenBehindAttachButton(t *testing.T) {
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
	defer browser.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<button id="attach-btn">Attach file</button>
			<script>
				document.getElementById('attach-btn').addEventListener('click', function () {
					const input = document.createElement('input');
					input.type = 'file';
					input.name = 'attachment';
					document.body.appendChild(input);
				});
			</script>
		</body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	hasBefore, _ := page.Elements(`input[type="file"]`)
	if len(hasBefore) != 0 {
		t.Fatal("test fixture is wrong: the file input should NOT exist before clicking Attach")
	}

	if !FindJSFileInput(page) {
		t.Fatal("expected the file input to be found after clicking the Attach trigger")
	}
	hasAfter, _ := page.Elements(`input[type="file"]`)
	if len(hasAfter) != 1 {
		t.Errorf("expected exactly 1 file input to now exist, got %d", len(hasAfter))
	}
}

// TestFindJSFileInput_NeverClicksAChromeOnlyTrigger locks in the fix
// for a real, live-caught false positive (stagingadmin.expertwitness-
// gateway.co.uk, 2026-10-19): the ONLY trigger-word match on this
// fixture lives inside the page's shared <header> chrome (an "Edit
// profile" icon, the kind every page on a real site renders via a
// shared layout) -- the real target was a genuine 404 "page not
// found" page with nothing of its own to test, but the header trigger
// still got clicked and a full file-upload battery still ran against
// it, which is exactly what this test must now refuse to do.
func TestFindJSFileInput_NeverClicksAChromeOnlyTrigger(t *testing.T) {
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
	defer browser.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<header>
				<button id="edit-avatar-btn">Edit profile picture</button>
			</header>
			<main>
				<h1>404</h1>
				<p>Oops! The page you're looking for doesn't exist.</p>
			</main>
			<script>
				document.getElementById('edit-avatar-btn').addEventListener('click', function () {
					const input = document.createElement('input');
					input.type = 'file';
					input.name = 'avatar';
					document.body.appendChild(input);
				});
			</script>
		</body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	if FindJSFileInput(page) {
		t.Error("expected a trigger living only inside <header> chrome to NOT be clicked -- it has nothing to do with this page's own content")
	}
	has, _ := page.Elements(`input[type="file"]`)
	if len(has) != 0 {
		t.Errorf("expected no file input to have been revealed, got %d", len(has))
	}
}

// TestFindJSFileInput_StillRevealsContentAreaTriggerOnPageWithHeader
// proves the chrome-exclusion fix is narrowly scoped: a genuine
// trigger living in the page's own main content area must still be
// found and clicked normally, even on a page that ALSO has an
// unrelated header with its own (correctly ignored) trigger-shaped
// button.
func TestFindJSFileInput_StillRevealsContentAreaTriggerOnPageWithHeader(t *testing.T) {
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
	defer browser.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<header>
				<button id="edit-avatar-btn">Edit profile picture</button>
			</header>
			<main>
				<button id="attach-btn">Attach file</button>
			</main>
			<script>
				document.getElementById('attach-btn').addEventListener('click', function () {
					const input = document.createElement('input');
					input.type = 'file';
					input.name = 'attachment';
					document.body.appendChild(input);
				});
			</script>
		</body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	if !FindJSFileInput(page) {
		t.Fatal("expected the main-content-area Attach trigger to still be found and clicked, even though an unrelated header trigger is also present")
	}
	has, _ := page.Elements(`input[type="file"]`)
	if len(has) != 1 {
		t.Errorf("expected exactly 1 file input to now exist, got %d", len(has))
	}
}

// TestFindJSFileInput_NeverClicksAnOrdinaryNavigationalLink locks in a
// real, live-caught bug: a plain <a href="/somewhere-real"> whose text
// happens to contain a trigger word ("Upload", "Attach", ...) used to
// get clicked by the reveal-trigger heuristic just like a real button
// would, navigating the browser away from the page entirely -- on a
// demo target whose homepage had nothing but an ordinary
// "<a href=/upload>SVG upload</a>" nav link, this silently corrupted
// the crawl (the homepage's OTHER links were never extracted, since
// by the time link-extraction ran the page had already navigated to
// /upload) and every downstream check that ran on "this page" for the
// rest of that visit.
func TestFindJSFileInput_NeverClicksAnOrdinaryNavigationalLink(t *testing.T) {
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
	defer browser.Close()

	var hitUploadPage bool
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<a href="/other">Other page</a>
			<a href="/upload">SVG upload</a>
		</body></html>`))
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		hitUploadPage = true
		w.Write([]byte(`<html><body>upload page</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	page := browser.MustPage(srv.URL + "/")
	defer page.Close()
	page.MustWaitStable()

	if FindJSFileInput(page) {
		t.Error("expected no file input to be found (there is none, and none should be revealed)")
	}
	if hitUploadPage {
		t.Fatal("the reveal-trigger heuristic navigated to /upload by clicking an ordinary <a href> link -- it must never do that")
	}
	info, err := page.Info()
	if err != nil || !strings.HasSuffix(info.URL, "/") {
		t.Errorf("expected the page to still be on the homepage, got URL info: %+v (err=%v)", info, err)
	}
}

// TestFindJSFileInput_StillRevealsViaJSOnlyAnchorTrigger is the
// regression-guard companion to the test above: a genuine JS-only
// trigger styled as an anchor (href="#", or none at all) must still
// get clicked exactly as before -- the fix only excludes anchors with
// a real navigational destination.
func TestFindJSFileInput_StillRevealsViaJSOnlyAnchorTrigger(t *testing.T) {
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
	defer browser.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<a href="#" id="attach-link">Attach a file</a>
			<script>
				document.getElementById('attach-link').addEventListener('click', function (e) {
					e.preventDefault();
					const input = document.createElement('input');
					input.type = 'file';
					input.name = 'attachment';
					document.body.appendChild(input);
				});
			</script>
		</body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	if !FindJSFileInput(page) {
		t.Fatal("expected the file input to be found after clicking the JS-only anchor trigger")
	}
}

// TestFindJSFileInput_RevealsIconOnlyButtonWithNoText locks in the fix
// for a real, live-caught bug (2026-10-01,
// aaa-commetgastemp.24livehost.com): a profile-picture "edit" trigger
// that is ENTIRELY icon-only -- a <button> whose only content is a
// child <img alt="edit">, no innerText, no aria-label, no title --
// used to be completely invisible to the reveal-trigger heuristic
// (which only ever looked at those three text sources), so the file
// input it reveals was never found and the whole upload-test battery
// silently never ran against that page. The fixture mirrors the real
// DOM almost verbatim: a wrapper div (class "userProfile") holding the
// icon-only edit button plus an unrelated avatar <img>, exactly the
// shape a styled profile-picture-upload widget actually has.
func TestFindJSFileInput_RevealsIconOnlyButtonWithNoText(t *testing.T) {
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
	defer browser.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<div class="userProfile">
				<button type="button" class="btn-edit btn btn-primary"><img alt="edit" src="/edit-icon.svg"></button>
				<div class="userProfileImg"><img alt="user-img" src="/avatar.jpg"></div>
			</div>
			<script>
				document.querySelector('.btn-edit').addEventListener('click', function () {
					const input = document.createElement('input');
					input.type = 'file';
					input.name = 'avatar';
					document.body.appendChild(input);
				});
			</script>
		</body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	hasBefore, _ := page.Elements(`input[type="file"]`)
	if len(hasBefore) != 0 {
		t.Fatal("test fixture is wrong: the file input should NOT exist before clicking the icon-only edit button")
	}

	if !FindJSFileInput(page) {
		t.Fatal("expected the file input to be found after clicking the icon-only (img-alt + className only, no text) edit trigger")
	}
}

// TestFillOtherFormFields_UnblocksRequiredFieldValidation locks in a
// real gap: a form gating a file upload behind OTHER required fields
// (a caption, a category dropdown, an "I agree" checkbox) never
// actually submits at all if those are left empty -- native HTML5
// required-field validation blocks it client-side, before any request
// is even sent. Without filling them in first, every payload attempt
// would silently report "no matching upload request was observed",
// indistinguishable from the upload itself being rejected.
func TestFillOtherFormFields_UnblocksRequiredFieldValidation(t *testing.T) {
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
	defer browser.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<form id="f" method="POST" action="/upload" enctype="multipart/form-data">
				<input type="file" name="avatarFile">
				<input type="text" name="caption" required>
				<select name="category" required><option value="">-- select --</option><option value="general">General</option></select>
				<input type="checkbox" name="agree" required>
				<textarea name="description"></textarea>
				<button type="submit">Upload</button>
			</form>
		</body></html>`))
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		r.ParseMultipartForm(10 << 20)
		w.Write([]byte("<html><body>Uploaded! caption=" + r.FormValue("caption") + " category=" + r.FormValue("category") + " agree=" + r.FormValue("agree") + "</body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	tmpDir := t.TempDir()
	localPath := filepath.Join(tmpDir, "avatar.png")
	if err := os.WriteFile(localPath, []byte("fake-png"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := submitViaBrowser(context.Background(), page, srv.URL, "avatar.png", localPath, authcrawl.ReloginCredentials{})
	if err != nil {
		t.Fatalf("submitViaBrowser error: %v", err)
	}
	if !res.found {
		t.Fatal("expected the upload to actually submit once required fields are auto-filled, but no matching request was observed")
	}
	if !strings.Contains(res.body, "category=general") || !strings.Contains(res.body, "agree=on") {
		t.Errorf("expected the required select/checkbox to be auto-filled and submitted, got body: %s", res.body)
	}
}

// TestFormFieldXSS_DetectsReflectedFieldAndReportsSafeFieldHonestly
// covers TestFormFieldXSS end to end against a real (deliberately
// vulnerable, to represent the real bug) server that echoes back
// whatever it's given, unescaped -- and confirms a properly-escaping
// server produces no exploited findings.
func TestFormFieldXSS_DetectsReflectedFieldAndReportsSafeFieldHonestly(t *testing.T) {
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
	defer browser.Close()

	const formHTML = `<html><body>
		<form id="f" method="POST" action="/upload" enctype="multipart/form-data">
			<input type="file" name="avatarFile">
			<input type="text" name="caption">
			<button type="submit">Upload</button>
		</form>
	</body></html>`

	t.Run("vulnerable server flags exploited", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(formHTML)) })
		mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
			r.ParseMultipartForm(10 << 20)
			w.Write([]byte("<html><body>Caption: " + r.FormValue("caption") + "</body></html>")) // deliberately unescaped
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()

		page := browser.MustPage(srv.URL)
		defer page.Close()
		page.MustWaitStable()

		findings := TestFormFieldXSS(context.Background(), page, srv.URL)
		var sawExploited bool
		for _, f := range findings {
			if f.Exploited {
				sawExploited = true
			}
		}
		if !sawExploited {
			t.Fatalf("expected an exploited finding against a server that reflects unescaped, got: %+v", findings)
		}
	})

	t.Run("escaping server reports no exploited findings", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(formHTML)) })
		mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
			r.ParseMultipartForm(10 << 20)
			w.Write([]byte("<html><body>Caption: " + html.EscapeString(r.FormValue("caption")) + "</body></html>"))
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()

		page := browser.MustPage(srv.URL)
		defer page.Close()
		page.MustWaitStable()

		findings := TestFormFieldXSS(context.Background(), page, srv.URL)
		for _, f := range findings {
			if f.Exploited {
				t.Errorf("expected no exploited findings against a properly escaping server, got: %+v", f)
			}
		}
	})
}

// TestTestViaBrowser_WorksThroughAttachButtonAcrossMultiplePayloads
// proves the reveal-click survives repeated fresh navigations:
// submitViaBrowser re-navigates to pageURL before every single
// payload attempt, so the file input disappears again each time (a
// freshly-loaded page never had it clicked into existence) -- the
// reveal step has to run on every attempt, not just once, for the
// whole payload sweep to work at all on a page shaped like this.
func TestTestViaBrowser_WorksThroughAttachButtonAcrossMultiplePayloads(t *testing.T) {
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
	defer browser.Close()

	const attachPageHTML = `<html><body>
		<button id="attach-btn">Attach file</button>
		<script>
			document.getElementById('attach-btn').addEventListener('click', function () {
				if (document.querySelector('input[type="file"]')) return;
				const input = document.createElement('input');
				input.type = 'file';
				input.name = 'attachment';
				document.body.appendChild(input);
				const upload = document.createElement('button');
				upload.id = 'upload-btn';
				upload.innerText = 'Upload';
				upload.addEventListener('click', function () {
					const fd = new FormData();
					fd.append('attachment', input.files[0]);
					fetch('/upload', {method: 'POST', body: fd})
						.then(r => r.text())
						.then(t => { document.body.innerHTML = t; });
				});
				document.body.appendChild(upload);
			});
		</script>
	</body></html>`

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(attachPageHTML)) })
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(10 << 20); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, header, err := r.FormFile("attachment")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if strings.HasSuffix(header.Filename, ".php") {
			w.Write([]byte("Uploaded! <a href=\"/uploads/" + header.Filename + "\">view</a>"))
			return
		}
		w.Write([]byte("Uploaded! <a href=\"/uploads/" + header.Filename + "\">view</a>"))
	})
	mux.HandleFunc("/uploads/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".php") {
			w.Write([]byte("PHP Version 8.2.1\nSystem Linux ..."))
			return
		}
		w.Write([]byte("stored inertly"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	findings, _ := TestViaBrowser(context.Background(), srv.Client(), page, srv.URL, []string{"PHP"}, "", authcrawl.ReloginCredentials{}, nil)

	var sawExploited bool
	for _, f := range findings {
		if f.Exploited {
			sawExploited = true
		}
	}
	if !sawExploited {
		t.Fatalf("expected at least one exploited finding across the payload sweep, got %d finding(s): %+v", len(findings), findings)
	}
}

// TestTestViaBrowser_CatchesRealExecutionViaJSUpload is a real,
// end-to-end regression test (not mocked) for a form-less file-upload
// widget -- exactly the pattern FindUploadForms can never see, since
// there's no <form> to read an action URL from at all. The fixture's
// /upload handler "executes" any uploaded file whose stored filename
// ends in exactly ".php" (mirroring uploadtest_test.go's HTTP-based
// fixture), and its response links to the file it accepted -- the
// same body-link evidence classifyStored already knows how to follow.
func TestTestViaBrowser_CatchesRealExecutionViaJSUpload(t *testing.T) {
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
	defer browser.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(jsUploadPageHTML))
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(10 << 20); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		file.Close()
		w.Write([]byte(`Uploaded! <a href="/uploads/` + header.Filename + `">view</a>`))
	})
	mux.HandleFunc("/uploads/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".php") {
			w.Write([]byte("PHP Version 8.2.1\nSystem Linux ..."))
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write([]byte("stored inertly"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	var attempts []string
	findings, _ := TestViaBrowser(ctx, srv.Client(), page, srv.URL, []string{"PHP"}, "", authcrawl.ReloginCredentials{}, func(msg string) {
		attempts = append(attempts, msg)
	})

	if len(attempts) == 0 {
		t.Fatal("expected at least one upload attempt to be logged")
	}

	var sawExploited bool
	for _, f := range findings {
		if f.Exploited {
			sawExploited = true
			if !strings.HasSuffix(f.URL, ".php") {
				t.Errorf("exploited finding URL = %q, want it to end in .php", f.URL)
			}
		}
	}
	if !sawExploited {
		t.Fatalf("expected at least one exploited finding from the JS-driven upload path, got %d finding(s): %+v", len(findings), findings)
	}
}

// reactSelectBlockedUploadPageHTML reproduces a real bug found against
// a live CRM's "Add Lead" form: the file input's form also has a
// react-select-shaped required dropdown. This fixture reproduces
// react-select's actual, easy-to-miss behavior, not just its keyboard
// interaction: opening the menu (ArrowDown) only renders a real
// option element (id "react-select-2-option-0", the library's own
// naming convention) when the input's current value doesn't filter it
// out -- typing a generic placeholder string into the input first (as
// a naive field-filler would) leaves zero options to select, so
// pressing Enter afterward selects nothing. Only ArrowDown+Enter with
// the input's search text left untouched (react-select's own normal
// "leave it blank, arrow to the first option" flow) can ever select
// the option here -- exactly the real gap this fixture exists to
// catch: a fix that types into the input before pressing keys would
// fail this test even though it "does something".
const reactSelectBlockedUploadPageHTML = `<html><body>
<form id="f">
  <input type="file" name="file">
  <input type="text" id="react-select-2-input" autocomplete="off">
  <div id="err" style="display:none">Please fill all required details</div>
  <button type="submit" id="submit-btn">Add Lead</button>
</form>
<script>
const rs = document.getElementById('react-select-2-input');
let selected = false, menuOpen = false;
function renderMenu() {
	const existing = document.getElementById('react-select-2-listbox');
	if (existing) existing.remove();
	if (!menuOpen || rs.value) return; // any typed text "filters out" the only option
	const box = document.createElement('div');
	box.id = 'react-select-2-listbox';
	const opt = document.createElement('div');
	opt.id = 'react-select-2-option-0';
	opt.innerText = 'Only Option';
	box.appendChild(opt);
	document.body.appendChild(box);
}
rs.addEventListener('input', renderMenu);
rs.addEventListener('keydown', function (e) {
	if (e.key === 'ArrowDown') { menuOpen = true; renderMenu(); }
	else if (e.key === 'Enter' && document.getElementById('react-select-2-option-0')) {
		// Real react-select always preventDefault()s Enter-to-select --
		// specifically to stop the browser's own native "Enter in a
		// text input submits its enclosing form" behavior from firing
		// a full native page navigation before react-select's own
		// onChange/selection logic (and, here, this fixture's later
		// button-click-driven submit) ever runs. Omitting this call
		// would make the fixture behave like an incomplete, unrealistic
		// react-select rather than the real thing.
		e.preventDefault();
		selected = true; menuOpen = false; rs.value = ''; renderMenu();
	}
});
document.getElementById('submit-btn').addEventListener('click', function (e) {
	e.preventDefault();
	if (!selected) {
		document.getElementById('err').style.display = 'block';
		return;
	}
	const input = document.querySelector('input[type="file"]');
	const fd = new FormData();
	fd.append('file', input.files[0]);
	fetch('/upload', {method: 'POST', body: fd}).then(r => r.text()).then(t => { document.body.innerHTML = t; });
});
</script>
</body></html>`

// TestTestViaBrowser_FillsRequiredReactSelectBeforeSubmitting locks in
// the fix for that exact bug: selectReactSelectDropdowns must actually
// pick an option (via a real ArrowDown+Enter keypress) so the form's
// own required-field check doesn't silently block every payload
// attempt.
func TestTestViaBrowser_FillsRequiredReactSelectBeforeSubmitting(t *testing.T) {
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
	defer browser.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(reactSelectBlockedUploadPageHTML)) })
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(10 << 20); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, header, err := r.FormFile("file")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Write([]byte("Uploaded: " + html.EscapeString(header.Filename)))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	findings, _ := TestViaBrowser(ctx, srv.Client(), page, srv.URL, nil, "", authcrawl.ReloginCredentials{}, nil)

	var blocked int
	for _, f := range findings {
		if strings.Contains(f.Title, "no matching upload request was observed") {
			blocked++
		}
	}
	if blocked == len(findings) {
		t.Fatalf("expected the required react-select dropdown to be filled so at least some payloads actually submit, but ALL %d finding(s) reported no matching request: %+v", len(findings), findings)
	}
}

// TestTestViaBrowser_DispatchesBombAndImageTragickToTheirRealProbes
// locks in a real, live-confirmed bug (2026-09-24, found on a real
// 37.27.30.183 scan): bombBased and imageTragickBased payloads used to
// silently fall through TestViaBrowser's own generic default branch (a
// single submit + classifyStored, which expects a p.classify closure
// neither of these payload kinds ever sets) instead of running their
// real, dedicated multi-round confirmation probe (bombProbe/
// imageTragickProbe) -- meaning the ImageTragick RCE check (this
// package's only CRITICAL-severity confirmed-exploit signal) never
// actually ran its real timing discipline via the browser-driven path
// at all, silently reporting a meaningless "Uploaded a test file"
// instead on every scan that reached an upload widget this way.
// Against a fixture that never sleeps (so no real vulnerability is
// confirmed, keeping this test fast), the dedicated probes' own honest
// "not exploitable"/"no meaningful processing delay" titles proves they
// actually ran, rather than the generic classifyStored default's
// "Uploaded a test file" (which is what p.classify == nil -- true for
// both these payload kinds -- always produces).
func TestTestViaBrowser_DispatchesBombAndImageTragickToTheirRealProbes(t *testing.T) {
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
	defer browser.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(jsUploadPageHTML))
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok")) // never sleeps -- nothing here is genuinely vulnerable
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	findings, _ := TestViaBrowser(ctx, srv.Client(), page, srv.URL, nil, "", authcrawl.ReloginCredentials{}, nil)

	for _, f := range findings {
		if f.Title == "Uploaded a test file" {
			t.Fatalf("a bomb/imageTragick-based payload fell through to the generic classifyStored default branch instead of its real probe: %+v", f)
		}
	}

	var sawBomb, sawImageTragick bool
	for _, f := range findings {
		if strings.Contains(f.Title, "image decompression bomb") {
			sawBomb = true
			if f.Exploited {
				t.Errorf("expected Exploited=false against a fixture that never sleeps, got: %+v", f)
			}
		}
		if strings.Contains(f.Title, "ImageTragick") {
			sawImageTragick = true
			if f.Exploited {
				t.Errorf("expected Exploited=false against a fixture that never sleeps, got: %+v", f)
			}
		}
	}
	if !sawBomb {
		t.Error("expected a finding from the dedicated bombProbe (titled after the bomb category)")
	}
	if !sawImageTragick {
		t.Error("expected a finding titled after ImageTragick from the dedicated imageTragickProbe")
	}
}

// TestTmpDirEntryNamed_DetectsWhenOSAlteredTheFilename locks in the
// real, live-confirmed gap (2026-09-24): os.WriteFile can succeed with
// no error at all while the OS silently stores the file under a
// DIFFERENT name than requested (confirmed directly on Windows: a
// trailing dot, a trailing space, and "::$data" NTFS alternate-data-
// stream syntax are all silently stripped) -- so a real browser file
// picker, which reads the file's ACTUAL on-disk name, would silently
// upload a different (weaker) filename-bypass payload than TestViaBrowser
// intended, with nothing to signal it went wrong. tmpDirEntryNamed reads
// the directory back rather than trusting os.WriteFile's own success.
func TestTmpDirEntryNamed_DetectsWhenOSAlteredTheFilename(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "shell.php"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tmpDirEntryNamed(dir, "shell.php.") {
		t.Error(`expected false: the directory actually has "shell.php", not "shell.php."`)
	}
	if tmpDirEntryNamed(dir, "shell.php::$data") {
		t.Error(`expected false: the directory actually has "shell.php", not the NTFS-ADS-suffixed name`)
	}
	if !tmpDirEntryNamed(dir, "shell.php") {
		t.Error(`expected true: the directory genuinely has this exact name`)
	}
}

// TestExtractLiveForm_ReadsRealFormMetadataFromTheDOM covers the
// client-side-validation-bypass fallback's own building block (see
// TestViaBrowser's own doc comment on mechanismSuccesses/
// mechanismFailures for why it exists): recovering a live form's real
// action/method/field-name/hidden-fields directly from the rendered
// DOM, the only way to get that metadata for a form JS renders (or
// otherwise controls) rather than one visible to a plain HTTP GET.
func TestExtractLiveForm_ReadsRealFormMetadataFromTheDOM(t *testing.T) {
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
	defer browser.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
<form action="/do-upload" method="post" enctype="multipart/form-data">
	<input type="hidden" name="csrf" value="tok-123">
	<input type="file" name="attachment">
	<button type="button">Upload</button>
</form>
</body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	form, ok := extractLiveForm(page, srv.URL)
	if !ok {
		t.Fatal("expected extractLiveForm to succeed against a page with a real form")
	}
	if form.ActionURL != srv.URL+"/do-upload" {
		t.Errorf("ActionURL = %q, want %q", form.ActionURL, srv.URL+"/do-upload")
	}
	if form.Method != http.MethodPost {
		t.Errorf("Method = %q, want POST", form.Method)
	}
	if form.FieldName != "attachment" {
		t.Errorf("FieldName = %q, want attachment", form.FieldName)
	}
	if form.Hidden["csrf"] != "tok-123" {
		t.Errorf("Hidden[csrf] = %q, want tok-123", form.Hidden["csrf"])
	}
}

// TestExtractLiveForm_NoFileInputReportsFalse is the negative control.
func TestExtractLiveForm_NoFileInputReportsFalse(t *testing.T) {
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
	defer browser.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><p>nothing to see here</p></body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	if _, ok := extractLiveForm(page, srv.URL); ok {
		t.Error("expected extractLiveForm to fail against a page with no file input at all")
	}
}
