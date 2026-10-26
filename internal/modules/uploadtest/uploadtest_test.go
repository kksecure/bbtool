package uploadtest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/httpcheck"
)

const uploadFormHTML = `<html><body>
<form action="/upload" method="post" enctype="multipart/form-data">
  <input type="hidden" name="csrf" value="tok123">
  <input type="file" name="avatar">
  <input type="submit" value="Upload">
</form>
</body></html>`

func TestFindUploadForms(t *testing.T) {
	forms := FindUploadForms("https://example.com/profile", uploadFormHTML)
	if len(forms) != 1 {
		t.Fatalf("expected 1 upload form, got %d", len(forms))
	}
	f := forms[0]
	if f.ActionURL != "https://example.com/upload" {
		t.Errorf("ActionURL = %q, want https://example.com/upload", f.ActionURL)
	}
	if f.FieldName != "avatar" {
		t.Errorf("FieldName = %q, want avatar", f.FieldName)
	}
	if f.Hidden["csrf"] != "tok123" {
		t.Errorf("Hidden[csrf] = %q, want tok123", f.Hidden["csrf"])
	}
}

func TestFindUploadForms_NoFileInput(t *testing.T) {
	forms := FindUploadForms("https://example.com/", `<form><input type="text" name="q"></form>`)
	if len(forms) != 0 {
		t.Errorf("expected 0 forms, got %d", len(forms))
	}
}

// safeUploadHandler wraps a real upload-handling func so a malformed
// multipart request (some of the extension-bypass payloads deliberately
// use unusual filenames -- trailing space, embedded "::$data", etc --
// that can trip up a parser) fails the HTTP request cleanly instead of
// panicking the test's fake server, the way a bare header.Filename
// dereference on a nil *multipart.FileHeader would.
func safeUploadHandler(t *testing.T, onFile func(w http.ResponseWriter, r *http.Request, filename string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, header, err := r.FormFile("avatar")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		onFile(w, r, header.Filename)
	}
}

// TestTest_PHPPayloadExploitedWhenServerExecutesIt covers the
// high-severity confirmed-execution path: the server "executes" any
// upload whose stored filename ends in exactly ".php" (simulated by
// echoing phpinfo-like content back), stores everything else inertly.
// Of the whole extension-bypass matrix, exactly four variants use a
// filename ending in literal ".php" (the plain one, "double extension
// valid before" -- e.g. shell.jpg.php, and the content-type-spoofing/
// magic-byte-prefixing variants, which both reuse the plain filename);
// every other variant (case-mangled, trailing dot/space, null-byte/
// CRLF/junk suffix, ADS) must NOT be reported as exploited against this
// fixture.
func TestTest_PHPPayloadExploitedWhenServerExecutesIt(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", safeUploadHandler(t, func(w http.ResponseWriter, r *http.Request, filename string) {
		http.Redirect(w, r, "/uploads/"+filename, http.StatusFound)
	}))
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

	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload", Method: "POST", FieldName: "avatar"}
	findings, _ := Test(context.Background(), srv.Client(), form, []string{"PHP"}, "", nil)

	var exploitedCategories []string
	for _, f := range findings {
		if !f.Exploited {
			continue
		}
		exploitedCategories = append(exploitedCategories, f.Title)
		if f.Severity != SeverityHigh {
			t.Errorf("exploited PHP finding severity = %q, want %q (title: %s)", f.Severity, SeverityHigh, f.Title)
		}
		if !strings.HasSuffix(f.URL, ".php") {
			t.Errorf("exploited finding URL = %q, want it to end in .php (title: %s)", f.URL, f.Title)
		}
		if !strings.Contains(f.RawRequest, "POST /upload") {
			t.Errorf("expected the captured upload raw request, got: %q", f.RawRequest)
		}
	}
	if len(exploitedCategories) != 4 {
		t.Fatalf("expected exactly 4 exploited findings (plain, double-ext-before, content-type spoof, magic-byte prefix), got %d: %v", len(exploitedCategories), exploitedCategories)
	}
}

// TestTest_NotExploitableWhenFileIsStoredInert covers the common case:
// every uploaded file is accepted and stored, but the server never
// executes any of them (serves everything back as plain inert content)
// -- none of this must be reported as exploited.
func TestTest_NotExploitableWhenFileIsStoredInert(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", safeUploadHandler(t, func(w http.ResponseWriter, r *http.Request, filename string) {
		http.Redirect(w, r, "/uploads/"+filename, http.StatusFound)
	}))
	mux.HandleFunc("/uploads/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write([]byte("just the raw file bytes, not executed"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload", Method: "POST", FieldName: "avatar"}
	findings, _ := Test(context.Background(), srv.Client(), form, []string{"PHP"}, "", nil)

	for _, f := range findings {
		if f.Exploited {
			t.Errorf("expected no exploited findings for an inert stored file, got: %+v", f)
		}
	}
}

// TestClassifyStored_UnknownLocationReportsUnverifiedNotFalseNegative
// locks in the fix for a real risk: when a stored-execution-style
// payload's response gives no clue where the upload landed,
// classifyStored must report "couldn't verify", never silently claim
// "not exploitable" -- a fabricated negative result would be just as
// wrong as a fabricated positive one. Tested directly against
// classifyStored (rather than through the full Test() pipeline, which
// now includes several other categories -- observational filename
// checks, reflected-XSS, timing, EICAR -- each with their own correct,
// different handling of "no location", not this one's concern).
func TestClassifyStored_UnknownLocationReportsUnverifiedNotFalseNegative(t *testing.T) {
	// A local, entirely generic soft-404 server -- everything returns
	// the exact same "not found" page -- so resolveUploadedFile's own
	// page-diff and directory-guess fuzz fallback (real HTTP requests
	// this now makes when res.url is empty) both come back genuinely
	// empty, the same as a live target that never reveals a file's
	// location anywhere.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("404 not found"))
	}))
	defer srv.Close()

	p := payload{
		category: "extension-bypass: plain",
		filename: "shell.php",
		classify: func(string, string) (bool, string) { return false, "" },
	}
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	res := submitResult{url: "", status: 200, body: "Thanks! Your file was received."}

	finding := classifyStored(context.Background(), srv.Client(), p, form, res, pageSnapshot{}, httpcheck.Baseline{}, "", false)

	if finding.Exploited {
		t.Error("should never report Exploited=true when the location is unknown")
	}
	if !strings.Contains(strings.ToLower(finding.Title), "couldn't locate") {
		t.Errorf("title = %q, want it to say verification wasn't possible", finding.Title)
	}
}

// TestTest_NoUsableSignalReportsNoExploitedFindings is a broader
// smoke test over the full payload set: a server that gives absolutely
// nothing to go on (no redirect, no link, no distinguishing behavior)
// must never report a confirmed exploit -- every category's own
// "couldn't verify"/"not exploitable"/observational handling should
// all independently avoid fabricating a positive result.
func TestTest_NoUsableSignalReportsNoExploitedFindings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("Thanks! Your file was received.")) // no link, no redirect, nothing to go on
	}))
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload", Method: "POST", FieldName: "avatar"}
	findings, _ := Test(context.Background(), srv.Client(), form, nil, "", nil)

	if len(findings) == 0 {
		t.Fatal("expected at least one finding")
	}
	for _, f := range findings {
		if f.Exploited {
			t.Errorf("should never report Exploited=true with no usable signal, got: %+v", f)
		}
	}
}
