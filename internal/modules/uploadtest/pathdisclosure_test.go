package uploadtest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHasPathDisclosure_FlagsRealPathInsideErrorPage(t *testing.T) {
	body := `<html><body><b>Fatal error</b>: Uncaught Exception: bad upload in <b>/var/www/html/upload.php</b> on line <b>42</b><br>` +
		`<pre>#0 /var/www/html/index.php(15): handleUpload()
#1 {main}</pre></body></html>`
	found, path := hasPathDisclosure(500, body)
	if !found {
		t.Fatal("expected a path disclosure to be flagged")
	}
	if !strings.Contains(path, "/var/www/html") {
		t.Errorf("expected the extracted path to contain /var/www/html, got %q", path)
	}
}

func TestHasPathDisclosure_NoFindingForOrdinary500WithNoPath(t *testing.T) {
	found, _ := hasPathDisclosure(500, "<html><body><h1>500 Internal Server Error</h1><p>Something went wrong. Please try again later.</p></body></html>")
	if found {
		t.Error("expected no path disclosure for an ordinary 500 with no path-shaped content")
	}
}

// TestHasPathDisclosure_NoFindingForOrdinaryPageContainingPathLookingText
// is the critical false-positive guard: a normal 200 page can easily
// contain something that superficially LOOKS like a path (a URL, a
// documented code sample, a breadcrumb) -- that alone must never be
// mistaken for a real disclosure. Only a genuine error-page signal
// (5xx status, or a stack-trace/error marker) makes a path pattern
// meaningful.
func TestHasPathDisclosure_NoFindingForOrdinaryPageContainingPathLookingText(t *testing.T) {
	body := `<html><body>
		<p>Read our docs at /var/www/examples/config.php for a sample config.</p>
		<code>C:\Users\dev\project\app.py</code>
		<p>See also /usr/local/bin/mytool for the CLI reference.</p>
	</body></html>`
	found, path := hasPathDisclosure(200, body)
	if found {
		t.Errorf("expected no path disclosure for ordinary 200 page content, got path %q", path)
	}
}

func TestHasPathDisclosure_ErrorMarkerWithoutPathIsNotFlagged(t *testing.T) {
	found, _ := hasPathDisclosure(200, "<html><body>Traceback (most recent call last): something failed, no path info here.</body></html>")
	if found {
		t.Error("expected no finding when an error marker is present but no real path pattern is")
	}
}

// TestHasPathDisclosure_GenericMarkerFarFromUnrelatedPathIsNotFlagged
// locks in the proximity requirement for the two generic, non-
// unambiguous markers ("warning:", " on line "): mentioned far away
// from an unrelated path-shaped string elsewhere on an ordinary page,
// this must not read as one real disclosure -- unlike the unambiguous
// markers (traceback, fatal error:, etc.), which stay trusted anywhere
// in the body.
func TestHasPathDisclosure_GenericMarkerFarFromUnrelatedPathIsNotFlagged(t *testing.T) {
	body := "Warning: this is a routine deprecation notice, please update your code. " +
		strings.Repeat("filler content unrelated to any error ", 30) +
		"Our docs reference /usr/local/bin/mytool as an example CLI path in an unrelated section."
	found, path := hasPathDisclosure(200, body)
	if found {
		t.Errorf("expected no path disclosure when the generic marker sits far from the path match, got path %q", path)
	}
}

func TestHasPathDisclosure_WindowsPathInsideErrorPage(t *testing.T) {
	body := `Warning: include(C:\inetpub\wwwroot\app\config.php): failed to open stream in C:\inetpub\wwwroot\app\index.php on line 10`
	found, path := hasPathDisclosure(200, body)
	if !found {
		t.Fatal("expected a Windows-style path disclosure to be flagged when an error marker is present")
	}
	if !strings.Contains(path, `C:\inetpub`) {
		t.Errorf("expected the extracted path to contain C:\\inetpub, got %q", path)
	}
}

// TestTest_ReportsPathDisclosureFromAnyPayloadNotJustPathTraversal proves
// the check is wired generically into Test()'s loop -- generalized from
// HackerOne #979110 (CS.Money): ANY upload attempt that happens to
// trigger a verbose server error with a real path in it gets flagged,
// not just a path-traversal-shaped filename.
func TestTest_ReportsPathDisclosureFromAnyPayloadNotJustPathTraversal(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", safeUploadHandler(t, func(w http.ResponseWriter, r *http.Request, filename string) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`Fatal error: Uncaught TypeError in /var/www/html/uploads/handler.php:88
Stack trace:
#0 /var/www/html/uploads/handler.php(42): validateUpload()
#1 {main}
  thrown in /var/www/html/uploads/handler.php on line 88`))
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload", Method: "POST", FieldName: "avatar"}
	findings, _ := Test(context.Background(), srv.Client(), form, nil, "", nil)

	var pathFindings int
	for _, f := range findings {
		if strings.Contains(f.Title, "internal file-system path") {
			pathFindings++
			if !f.Exploited {
				t.Errorf("expected a path-disclosure finding to be Exploited=true, got %+v", f)
			}
			if f.Severity != SeverityMedium {
				t.Errorf("expected SeverityMedium, got %q", f.Severity)
			}
		}
	}
	if pathFindings == 0 {
		t.Fatal("expected at least one path-disclosure finding across the payload set, got none")
	}
}

// TestTest_NoPathDisclosureFindingWhenServerNeverErrors is the
// end-to-end false-positive guard: a server that stores everything
// inertly and never errors must never produce a path-disclosure
// finding, regardless of how many payloads are tried.
func TestTest_NoPathDisclosureFindingWhenServerNeverErrors(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", safeUploadHandler(t, func(w http.ResponseWriter, r *http.Request, filename string) {
		w.Write([]byte("stored inertly, see /var/www/uploads/ for the storage directory layout"))
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload", Method: "POST", FieldName: "avatar"}
	findings, _ := Test(context.Background(), srv.Client(), form, nil, "", nil)

	for _, f := range findings {
		if strings.Contains(f.Title, "internal file-system path") {
			t.Errorf("expected no path-disclosure finding against a server that never errors, got %+v", f)
		}
	}
}
