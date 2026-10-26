package uploadtest

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"bbtool/internal/httpcheck"
)

// executedPHPClassify is the classify closure every test below uses:
// "executed" means the fetched-back body contains real phpinfo-style
// output, mirroring what the real execPayloadSet entries check for.
func executedPHPClassify(body, _ string) (bool, string) {
	if strings.Contains(body, "PHP Version") {
		return true, "the uploaded file executed"
	}
	return false, ""
}

// TestClassifyStored_LearnedDirectoryReusedForNextPayload locks in a
// real, live-confirmed gap (2026-09-28, a real 37.27.30.183 scan): "/up/"
// is a real target's own upload directory but isn't (and can't
// exhaustively be) in fuzzDirNames' generic list. The FIRST payload's
// response happens to reveal it (a JSON "path" field, same as
// TestClassifyStored_FindsLocationInJSONResponse above) -- but a SECOND
// payload, uploaded to the exact same form/directory but whose own
// response gives NO clue at all, must still be locatable by reusing the
// directory bbtool ITSELF already confirmed for payload #1, not by
// re-guessing from scratch and giving up. Both calls share one
// pageSnapshot (built via snapshotPage, same as Test()/TestViaBrowser()
// do for a form's whole battery), since that's what carries the learned
// directory from one payload attempt to the next.
func TestClassifyStored_LearnedDirectoryReusedForNextPayload(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/up/shell1.php", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("PHP Version 8.2.1 (payload 1)"))
	})
	mux.HandleFunc("/up/shell2.php3", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("PHP Version 8.2.1 (payload 2)"))
	})
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>profile page</html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	baseline := httpcheck.FetchBaseline(context.Background(), srv.Client(), srv.URL)
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	before := snapshotPage(context.Background(), srv.Client(), form.PageURL)
	if before.learnedDir == nil {
		t.Fatal("expected snapshotPage to initialize a non-nil learnedDir")
	}

	// Payload 1: its own upload response reveals the real directory via
	// a JSON field -- classifyStored resolves it normally, and
	// resolveUploadedFile should record "/up" into before.learnedDir as
	// a side effect.
	p1 := payload{category: "extension-bypass: plain", filename: "shell1.php", classify: executedPHPClassify}
	res1 := submitResult{url: "", body: `{"status":"ok","path":"/up/shell1.php"}`}
	f1 := classifyStored(context.Background(), srv.Client(), p1, form, res1, before, baseline, "", false)
	if !f1.Exploited {
		t.Fatalf("expected payload 1 to resolve and confirm execution, got: %+v", f1)
	}
	if before.learnedDir == nil || *before.learnedDir != srv.URL+"/up" {
		t.Fatalf("expected before.learnedDir to be set to %q after payload 1, got %v",
			srv.URL+"/up", before.learnedDir)
	}

	// Payload 2: its own response gives NO location clue at all (no
	// res.url, no JSON field, nothing) -- "up" is not in fuzzDirNames, so
	// without reusing the learned directory this would have no way to
	// ever find it.
	p2 := payload{category: "extension-bypass: plain", filename: "shell2.php3", classify: executedPHPClassify}
	res2 := submitResult{url: "", body: `{"status":"ok"}`}
	f2 := classifyStored(context.Background(), srv.Client(), p2, form, res2, before, baseline, "", false)
	if !f2.Exploited {
		t.Fatalf("expected payload 2 to be located via the LEARNED directory from payload 1 and confirm execution, got: %+v", f2)
	}
	if f2.URL != srv.URL+"/up/shell2.php3" {
		t.Errorf("URL = %q, want %q", f2.URL, srv.URL+"/up/shell2.php3")
	}
}

// TestDiscoverCommonAssetDirectory_TwoFilesShareDirectory locks in a
// real, live-confirmed gap (2026-09-28, a real TWiki target): when NOT
// EVEN ONE payload in a whole upload battery ever reveals a location
// clue (no JSON field, no redirect, no new link -- a real target can
// simply behave this way), the learned-directory reuse from
// resolveUploadedFile's own wrapper never gets seeded at all, and
// fuzzDirNames' generic list has no way to guess a project-specific
// convention like TWiki's real "/pub/<Web>/<PageName>/" attachment
// path. discoverCommonAssetDirectory instead mines the page's own
// PRE-EXISTING links for a directory shared by 2+ real files -- no
// assumption at all about what that directory is actually named.
func TestDiscoverCommonAssetDirectory_TwoFilesShareDirectory(t *testing.T) {
	links := map[string]bool{
		"https://wiki.example.com/pub/Main/ExamplePage/readme.txt":  true,
		"https://wiki.example.com/pub/Main/ExamplePage/diagram.png": true,
		"https://wiki.example.com/skin/logo.png":                    true, // a single unrelated static asset -- must NOT win
		"https://wiki.example.com/Main/WebHome":                     true, // no extension at all -- not a file link
	}
	got := discoverCommonAssetDirectory(links)
	want := "https://wiki.example.com/pub/Main/ExamplePage"
	if got != want {
		t.Errorf("discoverCommonAssetDirectory() = %q, want %q", got, want)
	}
}

func TestDiscoverCommonAssetDirectory_NoSharedDirectoryReturnsEmpty(t *testing.T) {
	links := map[string]bool{
		"https://example.com/skin/logo.png": true,
		"https://example.com/js/app.js":     true,
		"https://example.com/about":         true,
	}
	if got := discoverCommonAssetDirectory(links); got != "" {
		t.Errorf("expected no directory (every file has a different directory, none shared by 2+), got %q", got)
	}
}

// TestClassifyStored_FindsLocationViaDiscoveredAssetDirectory is the
// end-to-end version: a form-testing battery where the upload response
// itself gives NO clue at all, but the pre-upload PAGE already links to
// two other files sharing a directory bbtool has never heard of before
// ("/pub/Main/ExamplePage/") -- not in fuzzDirNames, never confirmed by
// any prior payload. classifyStored must still locate the upload there.
func TestClassifyStored_FindsLocationViaDiscoveredAssetDirectory(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body>
			<a href="/pub/Main/ExamplePage/readme.txt">readme.txt</a>
			<img src="/pub/Main/ExamplePage/diagram.png">
		</body></html>`)
	})
	mux.HandleFunc("/pub/Main/ExamplePage/shell.php", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("PHP Version 8.2.1\nSystem Linux ..."))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	baseline := httpcheck.FetchBaseline(context.Background(), srv.Client(), srv.URL)
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	before := snapshotPage(context.Background(), srv.Client(), form.PageURL)
	if before.learnedDir == nil || *before.learnedDir != srv.URL+"/pub/Main/ExamplePage" {
		t.Fatalf("expected snapshotPage to pre-seed learnedDir from the page's own existing links, got %v", before.learnedDir)
	}

	p := payload{category: "extension-bypass: plain", filename: "shell.php", classify: executedPHPClassify}
	res := submitResult{url: "", body: "Thanks! Your file was received."} // no clue at all in the upload response itself

	finding := classifyStored(context.Background(), srv.Client(), p, form, res, before, baseline, "", false)
	if !finding.Exploited {
		t.Fatalf("expected Exploited=true via the pre-discovered asset directory, got: %+v", finding)
	}
	if finding.URL != srv.URL+"/pub/Main/ExamplePage/shell.php" {
		t.Errorf("URL = %q, want %q", finding.URL, srv.URL+"/pub/Main/ExamplePage/shell.php")
	}
}

// TestTest_SeedDirectoryOverridesGuessAndResolvesFirstPayload
// locks in a real gap found in the SAME re-audit as
// retryUnresolvedLocations: TestViaBrowser's own "client-side-validation
// bypass" fallback re-runs the WHOLE battery via Test() when most (but
// not necessarily all) of its own browser-driven attempts failed --
// meaning a MINORITY of them can already have confirmed a real upload
// directory before the fallback ever triggers. Calling the plain,
// unseeded Test() there would throw that already-confirmed evidence
// away. Test's own seedDir parameter closes this: the very FIRST
// payload of a fresh battery, whose own response gives no clue at all,
// must still resolve correctly when a seed directory is passed in.
func TestTest_SeedDirectoryOverridesGuessAndResolvesFirstPayload(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/profile" {
			fmt.Fprint(w, "<html><body>upload form here</body></html>")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/confirmed/bbtool-test-") {
			w.Write([]byte("PHP Version 8.2.1\nSystem Linux ...")) // real phpinfo()-shaped output -- PHP's weakExecutionCheck matches this alone, no marker needed
			return
		}
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload", Method: http.MethodPost, FieldName: "file"}
	findings, _ := Test(context.Background(), srv.Client(), form, []string{"PHP"}, srv.URL+"/confirmed", nil)

	var sawConfirmedExec bool
	for _, f := range findings {
		if f.Exploited && strings.Contains(f.URL, "/confirmed/") {
			sawConfirmedExec = true
			break
		}
	}
	if !sawConfirmedExec {
		t.Error("expected at least one plain PHP payload to resolve via the seeded directory and confirm execution, got none -- the seed was not honored")
	}
}

// TestRetryUnresolvedLocations_UpgradesEarlierPayloadOnceDirectoryIsLearned
// locks in a real, live-confirmed ordering gap (2026-09-28, a real
// 37.27.30.183 scan): payload #1 in a battery (e.g. a plain ".php"
// upload -- the single most important check in the whole battery) ran
// BEFORE anything taught bbtool the real upload directory, so it
// honestly reported "couldn't locate it to verify" at the time. Only a
// LATER payload (#2 here, standing in for the real scan's "double
// extension .jpg trick") happened to reveal the real directory
// afterward. Without a retry pass, payload #1's finding stays wrong
// forever even though the SAME server, SAME directory, and SAME file
// (bbtool never deletes what it uploads) genuinely IS sitting there,
// executable, the whole time.
func TestRetryUnresolvedLocations_UpgradesEarlierPayloadOnceDirectoryIsLearned(t *testing.T) {
	mux := http.NewServeMux()
	// "shell1.php" is genuinely present on disk, but its OWN upload
	// response never says so -- exactly the real TWiki/vulnapp-shaped
	// case where a plain extension gets no clue back at all.
	mux.HandleFunc("/up/shell1.php", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("PHP Version 8.2.1 (payload 1, learned about too late the first time)"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	baseline := httpcheck.FetchBaseline(context.Background(), srv.Client(), srv.URL)
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	learnedDir := srv.URL + "/up" // stands in for whatever a LATER payload in the real battery taught bbtool
	before := pageSnapshot{fetched: true, links: map[string]bool{}, learnedDir: &learnedDir}

	p1 := payload{category: "extension-bypass: plain", filename: "shell1.php", classify: executedPHPClassify}
	res1 := submitResult{url: "", body: "Thanks! Your file was received."} // no clue at all, same as the real live case

	// Simulate what actually happened live: payload 1 ran FIRST (while
	// learnedDir was still empty) and reported "couldn't locate". This
	// mirrors classifyStored's own real return shape for that case.
	original := Finding{Title: titleCouldntLocate, Severity: SeverityInfo, URL: form.PageURL, RawRequest: res1.rawReq}
	if !locationFindingIsUnresolved(original) {
		t.Fatal("test setup bug: the simulated original finding must itself read as unresolved")
	}
	out := []Finding{original}
	pending := []pendingRelocation{{idx: 0, form: form, p: p1, res: res1}}

	// By the time this runs, before.learnedDir is ALREADY populated
	// (simulating that a later payload in the same battery taught it)
	// -- retryUnresolvedLocations should now successfully locate and
	// confirm execution for payload 1's own upload.
	retryUnresolvedLocations(context.Background(), srv.Client(), before, baseline, false, out, pending, nil)

	if !out[0].Exploited {
		t.Fatalf("expected payload 1's finding to be upgraded to a confirmed exploit once the directory was learned, got: %+v", out[0])
	}
	if out[0].URL != srv.URL+"/up/shell1.php" {
		t.Errorf("URL = %q, want %q", out[0].URL, srv.URL+"/up/shell1.php")
	}
}

// TestRetryUnresolvedLocations_NoLearnedDirectoryLeavesFindingsUnchanged
// covers the honest failure case: if NOTHING was ever learned (empty
// learnedDir), the retry pass must be a no-op -- it should never
// silently drop or alter a finding when it truly has nothing new to try.
func TestRetryUnresolvedLocations_NoLearnedDirectoryLeavesFindingsUnchanged(t *testing.T) {
	before := pageSnapshot{fetched: true, links: map[string]bool{}, learnedDir: new(string)} // empty -- nothing ever learned
	original := Finding{Title: titleCouldntLocate, Severity: SeverityInfo}
	out := []Finding{original}
	pending := []pendingRelocation{{idx: 0, form: UploadForm{PageURL: "https://example.com/profile"}, p: payload{filename: "x.php"}, res: submitResult{}}}

	retryUnresolvedLocations(context.Background(), http.DefaultClient, before, httpcheck.Baseline{}, false, out, pending, nil)

	if out[0] != original {
		t.Errorf("expected the finding to be left unchanged when nothing was ever learned, got: %+v", out[0])
	}
}

// TestClassifyStored_FindsLocationInJSONResponse covers the case this
// whole package used to get completely wrong: a JSON API response
// (`{"path": "..."}`) has no href/src attribute for the old href/src-only
// search to match, so classifyStored used to report "couldn't locate it
// to verify" even though the file's location was right there in the
// response body.
func TestClassifyStored_FindsLocationInJSONResponse(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/uploads/shell.php", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("PHP Version 8.2.1\nSystem Linux ..."))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p := payload{category: "extension-bypass: plain", filename: "shell.php", classify: executedPHPClassify}
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	res := submitResult{url: "", body: `{"status":"ok","path":"/uploads/shell.php"}`}

	finding := classifyStored(context.Background(), srv.Client(), p, form, res, pageSnapshot{}, httpcheck.Baseline{}, "", false)

	if !finding.Exploited {
		t.Fatalf("expected Exploited=true via JSON-field location discovery, got: %+v", finding)
	}
	if finding.URL != srv.URL+"/uploads/shell.php" {
		t.Errorf("URL = %q, want %q", finding.URL, srv.URL+"/uploads/shell.php")
	}
}

// TestClassifyStored_FindsLocationInUnquotedPlainTextResponse locks in a
// real, live-confirmed gap (2026-09-28, server.vulnapp.id -- a DVWA
// target): DVWA's own upload.php success message is plain response TEXT
// with no surrounding quotes at all --
// `<pre>../../hackable/uploads/shell.php succesfully uploaded!</pre>` --
// which candidateStringRe (and therefore findAnyStringContaining, which
// only ever recognizes a quote-delimited href/src/JSON-string shape)
// could never see, no matter how obviously the real path sat right there
// in the response. Confirmed directly against the live target, not
// guessed from documentation.
func TestClassifyStored_FindsLocationInUnquotedPlainTextResponse(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/hackable/uploads/shell.php", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("PHP Version 8.2.1\nSystem Linux ..."))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p := payload{category: "extension-bypass: plain", filename: "shell.php", classify: executedPHPClassify}
	form := UploadForm{PageURL: srv.URL + "/vulnerabilities/upload/", ActionURL: srv.URL + "/vulnerabilities/upload/"}
	res := submitResult{url: "", body: "<pre>../../hackable/uploads/shell.php succesfully uploaded!</pre>"}

	finding := classifyStored(context.Background(), srv.Client(), p, form, res, pageSnapshot{}, httpcheck.Baseline{}, "", false)

	if !finding.Exploited {
		t.Fatalf("expected Exploited=true via unquoted-plain-text location discovery, got: %+v", finding)
	}
	if finding.URL != srv.URL+"/hackable/uploads/shell.php" {
		t.Errorf("URL = %q, want %q", finding.URL, srv.URL+"/hackable/uploads/shell.php")
	}
}

// TestFindBareFilePathContaining_RequiresPathSeparator locks in
// findBareFilePathContaining's own safety bound: a bare filename mention
// with no directory context at all (no "/" anywhere nearby) is
// indistinguishable from an unrelated coincidental mention of the same
// name, so it must be ignored rather than resolved against baseURL as
// if it were the host root.
func TestFindBareFilePathContaining_RequiresPathSeparator(t *testing.T) {
	got := findBareFilePathContaining("https://example.com/upload/", "some unrelated text mentioning shell.php by name only", "shell.php")
	if got != "" {
		t.Errorf("expected no match without a path separator, got %q", got)
	}
}

// TestClassifyStored_FindsRenamedFileViaPageDiff covers a server that
// renames the upload on storage (a generated prefix/suffix, common on
// real upload pipelines) so the exact original filename never appears
// anywhere -- but the shared per-form marker still does. Comparing the
// form's own page before vs. after upload is what surfaces the new,
// renamed link.
func TestClassifyStored_FindsRenamedFileViaPageDiff(t *testing.T) {
	var mu sync.Mutex
	revealed := false

	mux := http.NewServeMux()
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if revealed {
			w.Write([]byte(`<html><body><a href="/media/upload_abc123.php">recent upload</a></body></html>`))
			return
		}
		w.Write([]byte(`<html><body>no uploads yet</body></html>`))
	})
	mux.HandleFunc("/media/upload_abc123.php", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("PHP Version 8.2.1\nSystem Linux ..."))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	before := snapshotPage(context.Background(), srv.Client(), srv.URL+"/profile")

	mu.Lock()
	revealed = true
	mu.Unlock()

	p := payload{category: "extension-bypass: plain", filename: "bbtool-test-abc123.php", marker: "abc123", classify: executedPHPClassify}
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	res := submitResult{url: "", body: "Thanks! Your file was received."}

	finding := classifyStored(context.Background(), srv.Client(), p, form, res, before, httpcheck.Baseline{}, "", false)

	if !finding.Exploited {
		t.Fatalf("expected Exploited=true via page-diff location discovery, got: %+v", finding)
	}
	if finding.URL != srv.URL+"/media/upload_abc123.php" {
		t.Errorf("URL = %q, want the diffed, renamed location", finding.URL)
	}
}

// TestClassifyStored_FindsLocationViaDirectoryFuzzFallback covers the
// last resort: nothing in the response or the page diff reveals a
// location, but the file is genuinely reachable at one of a handful of
// common upload-directory conventions.
func TestClassifyStored_FindsLocationViaDirectoryFuzzFallback(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/uploads/bbtool-test-abc123.php", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("PHP Version 8.2.1\nSystem Linux ..."))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	baseline := httpcheck.FetchBaseline(context.Background(), srv.Client(), srv.URL)

	p := payload{category: "extension-bypass: plain", filename: "bbtool-test-abc123.php", marker: "abc123", classify: executedPHPClassify}
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	res := submitResult{url: "", body: "Thanks! Your file was received."}

	finding := classifyStored(context.Background(), srv.Client(), p, form, res, pageSnapshot{}, baseline, "", false)

	if !finding.Exploited {
		t.Fatalf("expected Exploited=true via directory-fuzz fallback, got: %+v", finding)
	}
	if finding.URL != srv.URL+"/uploads/bbtool-test-abc123.php" {
		t.Errorf("URL = %q, want the fuzzed location", finding.URL)
	}
}

// TestEicarFinding_FindsLocationViaDirectoryFuzzFallback locks in a
// real gap the fuzz fallback had to avoid: an EICAR file's own body
// never echoes its filename/marker back, so requiring a body-content
// match (the way the smarter, higher-confidence methods correctly do)
// would make the fuzz fallback useless for this payload specifically --
// the fuzzed URL's own uniqueness (it embeds the exact, marker-bearing
// filename) is the identity check instead.
func TestEicarFinding_FindsLocationViaDirectoryFuzzFallback(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/uploads/eicar-test-abc123.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(eicarContent))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	baseline := httpcheck.FetchBaseline(context.Background(), srv.Client(), srv.URL)

	p := eicarPayload("abc123")
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	res := submitResult{url: "", body: "Thanks! Your file was received."}

	finding := eicarFinding(context.Background(), srv.Client(), p, form, res, pageSnapshot{}, baseline, "", false)

	if !strings.Contains(strings.ToLower(finding.Title), "no antivirus") {
		t.Errorf("title = %q, want it to say no AV was detected (found via directory-fuzz fallback)", finding.Title)
	}
}

// TestContainsAsBoundedToken_RejectsShortFilenameEmbeddedInUnrelatedWord
// locks in a real, live-confirmed false match (2026-09-24, a real
// 37.27.30.183 scan): searching for the short, generic filename "con"
// as a bare substring matched the completely unrelated page link
// "mailto:contact@company.com" (since "contact" contains "con"),
// misreporting an ordinary contact-page mailto link as the location of
// an upload actually named "con".
func TestContainsAsBoundedToken_RejectsShortFilenameEmbeddedInUnrelatedWord(t *testing.T) {
	if containsAsBoundedToken("mailto:contact@company.com", "con") {
		t.Error(`"con" should not match inside "contact" -- it's embedded in a larger word, not a whole path segment`)
	}
	if containsAsBoundedToken("please see our auxiliary services page", "aux") {
		t.Error(`"aux" should not match inside "auxiliary"`)
	}
}

// TestContainsAsBoundedToken_AcceptsWholeSegmentMatch is the positive
// control: the same short filename DOES match when it appears as a
// real, whole path segment rather than embedded in a longer word.
func TestContainsAsBoundedToken_AcceptsWholeSegmentMatch(t *testing.T) {
	if !containsAsBoundedToken("/uploads/con", "con") {
		t.Error("expected a match: \"con\" is the whole final path segment")
	}
	if !containsAsBoundedToken("/uploads/con.txt", "con") {
		t.Error("expected a match: \"con\" is a whole segment followed by a dot")
	}
	if !containsAsBoundedToken("https://example.com/media/bbtool-test-abc123.php", "abc123") {
		t.Error("expected a match: the marker sits between '-' and '.', both boundaries")
	}
}

// TestFindLinkTo_IgnoresShortFilenameFalseMatch is the same real bug,
// tested against findLinkTo directly (the href/src scanner submit()
// itself relies on) rather than just the shared boundary helper.
func TestFindLinkTo_IgnoresShortFilenameFalseMatch(t *testing.T) {
	body := `<html><body><a href="mailto:contact@company.com">Contact us</a></body></html>`
	if got := findLinkTo("https://example.com/page", body, "con"); got != "" {
		t.Errorf("findLinkTo(%q) = %q, want no match", "con", got)
	}
}

// TestClassifyStored_FindsOverwrittenFixedReference covers a real gap
// found live (2026-09-24, dssectrainer.24livehost.com): an upload
// widget whose page always references the exact SAME image path (a
// profile picture always shown at "storage/1.png", say) regardless of
// what's actually been uploaded -- the upload overwrites that fixed
// path IN PLACE rather than ever producing a new link, so every
// new-link-based method (including the renamed-with-no-trace fallback)
// correctly finds nothing, because there genuinely is nothing NEW to
// find. Corroborated here by an exact content match, since the fixture
// stores the upload unmodified.
func TestClassifyStored_FindsOverwrittenFixedReference(t *testing.T) {
	content := []byte("BBTOOL-OVERWRITE-TEST-CONTENT")
	var mu sync.Mutex
	stored := []byte("original placeholder image bytes")

	mux := http.NewServeMux()
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		// The SAME reference appears on the page every single time,
		// whether or not an upload has happened yet.
		w.Write([]byte(`<html><body><img src="/storage/1.png"></body></html>`))
	})
	mux.HandleFunc("/storage/1.png", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Write(stored)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	before := snapshotPage(context.Background(), srv.Client(), srv.URL+"/profile")

	// Simulate the upload actually landing, overwriting the fixed path.
	mu.Lock()
	stored = content
	mu.Unlock()

	p := payload{
		category: "manual overwrite test", filename: "bbtool-test-abc123.png", marker: "abc123", content: content,
		classify: func(body, _ string) (bool, string) {
			if strings.Contains(body, "BBTOOL-OVERWRITE-TEST-CONTENT") {
				return true, "content survived unmodified at the fixed reference"
			}
			return false, ""
		},
	}
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	res := submitResult{url: "", body: "Thanks! Your file was received."}

	finding := classifyStored(context.Background(), srv.Client(), p, form, res, before, httpcheck.Baseline{}, "", false)

	if !finding.Exploited {
		t.Fatalf("expected Exploited=true via the overwritten-fixed-reference fallback, got: %+v", finding)
	}
	if finding.URL != srv.URL+"/storage/1.png" {
		t.Errorf("URL = %q, want the fixed, overwritten reference", finding.URL)
	}
}

// TestClassifyStored_OverwrittenExisting_FindsCorrectLinkAmongMany locks
// in the fix for a real bug found via a dedicated audit (2026-09-24,
// before this project's first live bug-bounty use): resolveOverwrittenExisting
// used to iterate after.links (a Go map) directly and stop after
// maxExistingLinkChecks entries -- since Go map iteration order is
// randomized per call, whether the genuinely-overwritten reference got
// checked at all was pure luck on any page with more existing links
// than that bound. This fixture has MORE existing links than
// maxExistingLinkChecks (10), with only ONE actually overwritten --
// prioritizeMediaLinks' deterministic, extension-first ordering must
// find it reliably, not by chance.
func TestClassifyStored_OverwrittenExisting_FindsCorrectLinkAmongMany(t *testing.T) {
	content := []byte("BBTOOL-OVERWRITE-TEST-CONTENT-MANY-LINKS")
	var mu sync.Mutex
	stored := []byte("original placeholder")

	mux := http.NewServeMux()
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		// 14 nav/footer-shaped links (no extension) plus the ONE real
		// image reference that actually gets overwritten -- more than
		// maxExistingLinkChecks (10) existing links in total.
		body := `<html><body>`
		for i := 0; i < 14; i++ {
			body += fmt.Sprintf(`<a href="/nav/page%d">nav</a>`, i)
		}
		body += `<img src="/media/avatar.png"></body></html>`
		w.Write([]byte(body))
	})
	mux.HandleFunc("/media/avatar.png", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Write(stored)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	before := snapshotPage(context.Background(), srv.Client(), srv.URL+"/profile")
	mu.Lock()
	stored = content
	mu.Unlock()

	p := payload{
		category: "manual overwrite test (many links)", filename: "bbtool-test-xyz789.png", marker: "xyz789", content: content,
		classify: func(body, _ string) (bool, string) {
			if strings.Contains(body, "BBTOOL-OVERWRITE-TEST-CONTENT-MANY-LINKS") {
				return true, "content survived unmodified at the fixed reference"
			}
			return false, ""
		},
	}
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	res := submitResult{url: "", body: "Thanks! Your file was received."}

	finding := classifyStored(context.Background(), srv.Client(), p, form, res, before, httpcheck.Baseline{}, "", false)

	if !finding.Exploited {
		t.Fatalf("expected Exploited=true even with %d existing links on the page, got: %+v", 15, finding)
	}
	if finding.URL != srv.URL+"/media/avatar.png" {
		t.Errorf("URL = %q, want the overwritten media link", finding.URL)
	}
}

// TestClassifyStored_XXE_NeverTrustsRecencyAloneOnOverwrittenExisting
// locks in the fix for a real, adversarially-found risk (2026-09-24,
// before this project's first live bug-bounty use): svgXXEPayload's own
// classify closure trusts real /etc/passwd content ALONE, with no
// per-attempt marker to fall back on -- so if resolveOverwrittenExisting
// accepted a candidate on Last-Modified recency alone (no content
// check), an unrelated existing link that merely LOOKS recently
// modified (a CDN/proxy stamping response-generation time, say) could
// feed classify() content that has nothing to do with the actual
// upload. This fixture's existing link is genuinely recent but its
// content is ordinary, unrelated text -- must NOT be reported as
// Exploited.
func TestClassifyStored_XXE_NeverTrustsRecencyAloneOnOverwrittenExisting(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><img src="/media/avatar.png"></body></html>`))
	})
	mux.HandleFunc("/media/avatar.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
		w.Write([]byte("ordinary, unrelated placeholder image bytes -- nothing to do with the upload"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	before := snapshotPage(context.Background(), srv.Client(), srv.URL+"/profile")

	p := svgXXEPayload("abc999")
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	res := submitResult{url: "", body: "Thanks! Your file was received."}

	finding := classifyStored(context.Background(), srv.Client(), p, form, res, before, httpcheck.Baseline{}, "", false)

	if finding.Exploited {
		t.Fatalf("should never report Exploited=true from recency alone on a marker-less classify check, got: %+v", finding)
	}
}

// TestClassifyStored_PHP_NeverTrustsRecencyAloneOnOverwrittenExisting
// covers the same false-positive class as the XXE test above, for a
// gap the fork-based audit's own weakLocationCorroborationUnsafe
// mechanism didn't originally cover: PHP's own executed() check has a
// marker-INDEPENDENT branch too ("PHP Version" alone, present in ANY
// real phpinfo() output) -- a completely unrelated, pre-existing page
// on the target (a real phpinfo.php debug file left exposed, a hosting
// control panel, a system-requirements notice) could satisfy it with
// zero relation to this upload if resolveOverwrittenExisting's recency-
// alone tier ever handed back that URL. Every other tech's executed()
// always requires the marker, so this is PHP-specific.
func TestClassifyStored_PHP_NeverTrustsRecencyAloneOnOverwrittenExisting(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><a href="/phpinfo.php">system info</a></body></html>`))
	})
	mux.HandleFunc("/phpinfo.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
		// A real, pre-existing phpinfo() page on the site -- genuinely
		// contains "PHP Version", but has NOTHING to do with this upload.
		w.Write([]byte("<html>PHP Version 8.2.1 (unrelated pre-existing debug page)</html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	before := snapshotPage(context.Background(), srv.Client(), srv.URL+"/profile")

	execTechSpec := execExtensionsByTech["PHP"]
	p := execPayloadSet("PHP", execTechSpec, "abc999")[0] // "extension-bypass: plain"
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	res := submitResult{url: "", body: "Thanks! Your file was received."}

	finding := classifyStored(context.Background(), srv.Client(), p, form, res, before, httpcheck.Baseline{}, "", false)

	if finding.Exploited {
		t.Fatalf("should never report Exploited=true from an unrelated pre-existing phpinfo page matched on recency alone, got: %+v", finding)
	}
}

// TestPageLooksStable_TrueWhenTwoLoadsMatchExactly and
// TestPageLooksStable_FalseWhenLinksChurnNaturally lock in the
// "two independent samples must agree" bar resolveRenamedWithNoTrace
// leans on: a page that returns byte-identical extracted links across
// two loads is stable; one whose own links change on every load (an ad
// slot, a cache-busting id) is not.
func TestPageLooksStable_TrueWhenTwoLoadsMatchExactly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><a href="/static">static link</a></body></html>`))
	}))
	defer srv.Close()

	before := snapshotPage(context.Background(), srv.Client(), srv.URL)
	if !pageLooksStable(context.Background(), srv.Client(), srv.URL, before) {
		t.Error("expected a byte-identical page across two loads to be reported stable")
	}
}

func TestPageLooksStable_FalseWhenLinksChurnNaturally(t *testing.T) {
	var mu sync.Mutex
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		id := n
		mu.Unlock()
		fmt.Fprintf(w, `<html><body><a href="/ad/%d">ad</a></body></html>`, id)
	}))
	defer srv.Close()

	before := snapshotPage(context.Background(), srv.Client(), srv.URL)
	if pageLooksStable(context.Background(), srv.Client(), srv.URL, before) {
		t.Error("expected a page whose own links change on every load to be reported unstable")
	}
}

// TestClassifyStored_TrustsUnrelatedNewLinkWhenPageProvenStable covers
// the hardest case: the server renames the upload to something with
// ZERO textual relation to the filename or marker (simulating a
// content-hash/sequential-ID naming scheme). On a page proven to have
// no natural churn of its own, the mere appearance of a new link is
// trusted without needing content/timing corroboration.
func TestClassifyStored_TrustsUnrelatedNewLinkWhenPageProvenStable(t *testing.T) {
	var mu sync.Mutex
	revealed := false
	mux := http.NewServeMux()
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if revealed {
			w.Write([]byte(`<html><body><a href="/media/x9k2p.php">file</a></body></html>`))
			return
		}
		w.Write([]byte(`<html><body>static content, nothing uploaded yet</body></html>`))
	})
	mux.HandleFunc("/media/x9k2p.php", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("PHP Version 8.2.1\nSystem Linux ..."))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	before := snapshotPage(context.Background(), srv.Client(), srv.URL+"/profile")
	mu.Lock()
	revealed = true
	mu.Unlock()

	// Filename/marker share NOTHING with the actual stored name.
	p := payload{category: "extension-bypass: plain", filename: "bbtool-test-zzz999.php", marker: "zzz999", classify: executedPHPClassify}
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	res := submitResult{url: "", body: "Thanks! Your file was received."}

	// pageIsStable=true passed directly: this test targets
	// resolveRenamedWithNoTrace's own behavior given that input, not
	// pageLooksStable's computation of it (covered separately above).
	finding := classifyStored(context.Background(), srv.Client(), p, form, res, before, httpcheck.Baseline{}, "", true)

	if !finding.Exploited {
		t.Fatalf("expected Exploited=true: page proven stable + new unrelated link should be trusted, got: %+v", finding)
	}
	if finding.URL != srv.URL+"/media/x9k2p.php" {
		t.Errorf("URL = %q, want the new unrelated link", finding.URL)
	}
}

// TestClassifyStored_TrustsUnrelatedNewLinkWhenContentMatchesExactly
// covers the same unrelated-rename case on a page that is NOT proven
// stable -- corroborated instead by the candidate's fetched-back body
// being byte-for-byte identical to what was actually uploaded (the
// "download it back and compare" verification real upload-testing
// guidance recommends), which works for stored-as-is content like this
// SVG payload.
func TestClassifyStored_TrustsUnrelatedNewLinkWhenContentMatchesExactly(t *testing.T) {
	var mu sync.Mutex
	revealed := false
	svgContent := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>/*marker*/</script></svg>`)

	mux := http.NewServeMux()
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if revealed {
			w.Write([]byte(`<html><body><a href="/media/9f8e7d.svg">file</a></body></html>`))
			return
		}
		w.Write([]byte(`<html><body>static content</body></html>`))
	})
	mux.HandleFunc("/media/9f8e7d.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Write(svgContent) // stored as-is -- byte-identical to what was uploaded
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	before := snapshotPage(context.Background(), srv.Client(), srv.URL+"/profile")
	mu.Lock()
	revealed = true
	mu.Unlock()

	p := payload{
		category: "polyglot: SVG script payload", filename: "bbtool-test-zzz999.svg", marker: "zzz999",
		content: svgContent,
		classify: func(body, _ string) (bool, string) {
			if strings.Contains(body, "<script>") {
				return true, "svg script survived"
			}
			return false, ""
		},
	}
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	res := submitResult{url: "", body: "Thanks! Your file was received."}

	// pageIsStable=false deliberately: it must be the content match,
	// not page stability, that makes this succeed.
	finding := classifyStored(context.Background(), srv.Client(), p, form, res, before, httpcheck.Baseline{}, "", false)

	if !finding.Exploited {
		t.Fatalf("expected Exploited=true via exact-content-match corroboration, got: %+v", finding)
	}
}

// TestClassifyStored_TrustsUnrelatedNewLinkWhenJustModified covers the
// same unrelated-rename case again, this time corroborated by the
// candidate's own Last-Modified header showing it was created within
// the last couple of minutes -- the signal that works even when the
// served content does NOT match the raw upload (e.g. it executed).
func TestClassifyStored_TrustsUnrelatedNewLinkWhenJustModified(t *testing.T) {
	var mu sync.Mutex
	revealed := false
	mux := http.NewServeMux()
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if revealed {
			w.Write([]byte(`<html><body><a href="/media/q7r8s.php">file</a></body></html>`))
			return
		}
		w.Write([]byte(`<html><body>static content</body></html>`))
	})
	mux.HandleFunc("/media/q7r8s.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
		w.Write([]byte("PHP Version 8.2.1\nSystem Linux ...")) // executed -- deliberately doesn't match raw content
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	before := snapshotPage(context.Background(), srv.Client(), srv.URL+"/profile")
	mu.Lock()
	revealed = true
	mu.Unlock()

	p := payload{category: "extension-bypass: plain", filename: "bbtool-test-zzz999.php", marker: "zzz999", content: []byte("<?php ... ?>"), classify: executedPHPClassify}
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	res := submitResult{url: "", body: "Thanks! Your file was received."}

	finding := classifyStored(context.Background(), srv.Client(), p, form, res, before, httpcheck.Baseline{}, "", false)

	if !finding.Exploited {
		t.Fatalf("expected Exploited=true via Last-Modified recency corroboration, got: %+v", finding)
	}
}

// TestClassifyStored_IgnoresUnrelatedNewLinkWithoutCorroboration is the
// negative control this whole design exists to satisfy: an unrelated
// new link (an ad slot) appearing after upload, on a page NOT proven
// stable, with content that neither matches what was uploaded nor
// carries any recent Last-Modified timestamp, must NOT be trusted --
// this is exactly the real failure mode ("any new link" alone) that was
// deliberately rejected until it could be done safely.
func TestClassifyStored_IgnoresUnrelatedNewLinkWithoutCorroboration(t *testing.T) {
	var mu sync.Mutex
	revealed := false
	mux := http.NewServeMux()
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if revealed {
			w.Write([]byte(`<html><body><a href="/ads/banner123.html">ad</a></body></html>`))
			return
		}
		w.Write([]byte(`<html><body>static content</body></html>`))
	})
	mux.HandleFunc("/ads/banner123.html", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>some unrelated ad content</html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	before := snapshotPage(context.Background(), srv.Client(), srv.URL+"/profile")
	mu.Lock()
	revealed = true
	mu.Unlock()

	p := payload{category: "extension-bypass: plain", filename: "bbtool-test-zzz999.php", marker: "zzz999", content: []byte("<?php echo 1; ?>"), classify: executedPHPClassify}
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	res := submitResult{url: "", body: "Thanks! Your file was received."}

	finding := classifyStored(context.Background(), srv.Client(), p, form, res, before, httpcheck.Baseline{}, "", false)

	if finding.Exploited {
		t.Errorf("should never trust an uncorroborated unrelated new link, got: %+v", finding)
	}
	if !strings.Contains(strings.ToLower(finding.Title), "couldn't locate") {
		t.Errorf("title = %q, want couldn't-locate since nothing corroborates the ad link", finding.Title)
	}
}

// TestClassifyStored_FindsLocationViaDirectoryListing covers the final
// fallback: directory listing (autoindex) enabled on a common upload
// directory reveals a file with a completely unrelated (e.g.
// content-hashed) name, identified by its own recent Last-Modified
// timestamp -- generalizing the manual "compare Last-Modified
// timestamps in the listing" technique real-world upload-testing
// guidance describes.
func TestClassifyStored_FindsLocationViaDirectoryListing(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/uploads/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/uploads/" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`<html><body><a href="hash8f2e1.php">hash8f2e1.php</a></body></html>`))
	})
	mux.HandleFunc("/uploads/hash8f2e1.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
		w.Write([]byte("PHP Version 8.2.1\nSystem Linux ..."))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	baseline := httpcheck.FetchBaseline(context.Background(), srv.Client(), srv.URL)

	p := payload{category: "extension-bypass: plain", filename: "bbtool-test-zzz999.php", marker: "zzz999", content: []byte("<?php ... ?>"), classify: executedPHPClassify}
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	res := submitResult{url: "", body: "Thanks! Your file was received."}

	finding := classifyStored(context.Background(), srv.Client(), p, form, res, pageSnapshot{}, baseline, "", false)

	if !finding.Exploited {
		t.Fatalf("expected Exploited=true via directory-listing discovery, got: %+v", finding)
	}
	if finding.URL != srv.URL+"/uploads/hash8f2e1.php" {
		t.Errorf("URL = %q, want the listed file", finding.URL)
	}
}
