package uploadtest

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/httpcheck"
)

// newMimeSniffTestPayload mirrors what payloadsFor actually produces
// via mimeSniffPayload, with a fixed marker so the test fixture below
// can recognize it.
func newMimeSniffTestPayload(marker string) payload {
	return mimeSniffPayload(marker)
}

// TestMimeSniffProbe_FlagsMissingNosniffHeader covers the real gap:
// a server that stores the HTML-content file and serves it back under
// its declared "safe" Content-Type (text/plain) but omits
// X-Content-Type-Options: nosniff must be flagged -- some browsers
// will still sniff the actual bytes and render/execute it as HTML.
func TestMimeSniffProbe_FlagsMissingNosniffHeader(t *testing.T) {
	var stored []byte
	var storedName string
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Fatalf("ParseMultipartForm: %v", err)
		}
		file, hdr, err := r.FormFile("file")
		if err != nil {
			t.Fatalf("FormFile: %v", err)
		}
		defer file.Close()
		buf := make([]byte, 1<<16)
		n, _ := file.Read(buf)
		stored = buf[:n]
		storedName = hdr.Filename
		fmt.Fprintf(w, `<html><body>uploaded: <a href="/files/%s">%s</a></body></html>`, storedName, storedName)
	})
	mux.HandleFunc("/files/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain") // no X-Content-Type-Options set at all
		w.Write(stored)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL, ActionURL: srv.URL + "/upload", Method: http.MethodPost, FieldName: "file"}
	p := newMimeSniffTestPayload("abc123")

	f, _ := mimeSniffProbe(context.Background(), srv.Client(), form, p, pageSnapshot{}, httpcheck.Baseline{}, false, func(pp payload) (submitResult, error) { return submit(context.Background(), srv.Client(), form, pp) })
	if strings.Contains(f.Title, "not exploitable") {
		t.Fatalf("expected the missing-nosniff finding, got the not-exploitable fallback: %+v", f)
	}
	if f.Exploited {
		t.Error("expected Exploited=false -- this is an observational precondition, not confirmed browser-side execution")
	}
	if !strings.Contains(f.Title, "nosniff") {
		t.Errorf("expected the title to mention nosniff, got %q", f.Title)
	}
}

// TestMimeSniffProbe_NoFindingWhenNosniffHeaderPresent is the negative
// control: a server that sets X-Content-Type-Options: nosniff on the
// stored file's response must produce no finding.
func TestMimeSniffProbe_NoFindingWhenNosniffHeaderPresent(t *testing.T) {
	var stored []byte
	var storedName string
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Fatalf("ParseMultipartForm: %v", err)
		}
		file, hdr, err := r.FormFile("file")
		if err != nil {
			t.Fatalf("FormFile: %v", err)
		}
		defer file.Close()
		buf := make([]byte, 1<<16)
		n, _ := file.Read(buf)
		stored = buf[:n]
		storedName = hdr.Filename
		fmt.Fprintf(w, `<html><body>uploaded: <a href="/files/%s">%s</a></body></html>`, storedName, storedName)
	})
	mux.HandleFunc("/files/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write(stored)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL, ActionURL: srv.URL + "/upload", Method: http.MethodPost, FieldName: "file"}
	p := newMimeSniffTestPayload("def456")

	f, _ := mimeSniffProbe(context.Background(), srv.Client(), form, p, pageSnapshot{}, httpcheck.Baseline{}, false, func(pp payload) (submitResult, error) { return submit(context.Background(), srv.Client(), form, pp) })
	if !strings.Contains(f.Title, "not exploitable") {
		t.Errorf("expected the not-exploitable fallback against a server that sets nosniff, got %+v", f)
	}
}

// TestRetryUnresolvedLocations_MimeSniffKindUsesMimeSniffClassifier
// locks in a real bug found in the SAME re-audit that produced the
// ordering fix itself: mimeSniffProbe calls resolveUploadedFile exactly
// like classifyStored does and can hit the identical "couldn't locate"
// outcome, but retryUnresolvedLocations's first version always retried
// EVERY pending entry through classifyStored's own execution-proof
// logic -- which would have silently applied the WRONG verdict (a
// missing-nosniff-header precondition is not the same finding as
// confirmed code execution) to a mimeSniff-based payload's retry. The
// `kind` field (relocationMimeSniff) exists specifically so a retry
// re-applies classifyMimeSniff, not classifyStored.
func TestRetryUnresolvedLocations_MimeSniffKindUsesMimeSniffClassifier(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/up/htmlfile.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain") // safe declared type, no nosniff header -- the exact precondition this check targets
		w.Write([]byte("<html><body><script>document.title='BBTOOL_UPLOAD_TEST_mstest1'</script></body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	baseline := httpcheck.FetchBaseline(context.Background(), srv.Client(), srv.URL)
	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload"}
	learnedDir := srv.URL + "/up"
	before := pageSnapshot{fetched: true, links: map[string]bool{}, learnedDir: &learnedDir}

	p := payload{category: "MIME-sniffing", filename: "htmlfile.txt", marker: "mstest1", mimeSniffBased: true}
	res := submitResult{url: "", body: "upload accepted"} // no location clue in the upload response itself
	original := Finding{Title: titleCouldntLocate, Severity: SeverityInfo}
	out := []Finding{original}
	pending := []pendingRelocation{{idx: 0, form: form, p: p, res: res, kind: relocationMimeSniff}}

	retryUnresolvedLocations(context.Background(), srv.Client(), before, baseline, false, out, pending, nil)

	if out[0].Exploited {
		t.Errorf("expected Exploited=false (a MIME-sniffing precondition, never claimed as confirmed execution), got: %+v", out[0])
	}
	if !strings.Contains(out[0].Title, "nosniff") {
		t.Errorf("expected the retried finding to be classifyMimeSniff's own nosniff verdict, got title %q -- "+
			"if this instead reads like a code-execution finding, the retry applied the WRONG classifier (classifyStored instead of classifyMimeSniff)", out[0].Title)
	}
}

// TestMimeSniffProbe_NoFindingWhenServedAsHTML is the negative control
// ruling out overlap with svgPayload/filenameXSSPayload: a server that
// already serves the file back with an HTML Content-Type is a
// different, already-covered bug shape, not this one.
func TestMimeSniffProbe_NoFindingWhenServedAsHTML(t *testing.T) {
	var stored []byte
	var storedName string
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Fatalf("ParseMultipartForm: %v", err)
		}
		file, hdr, err := r.FormFile("file")
		if err != nil {
			t.Fatalf("FormFile: %v", err)
		}
		defer file.Close()
		buf := make([]byte, 1<<16)
		n, _ := file.Read(buf)
		stored = buf[:n]
		storedName = hdr.Filename
		fmt.Fprintf(w, `<html><body>uploaded: <a href="/files/%s">%s</a></body></html>`, storedName, storedName)
	})
	mux.HandleFunc("/files/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html") // already renderable -- svgPayload/filenameXSSPayload's territory
		w.Write(stored)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL, ActionURL: srv.URL + "/upload", Method: http.MethodPost, FieldName: "file"}
	p := newMimeSniffTestPayload("ghi789")

	f, _ := mimeSniffProbe(context.Background(), srv.Client(), form, p, pageSnapshot{}, httpcheck.Baseline{}, false, func(pp payload) (submitResult, error) { return submit(context.Background(), srv.Client(), form, pp) })
	if !strings.Contains(f.Title, "not exploitable") {
		t.Errorf("expected the not-exploitable fallback (already-covered HTML-serving case), got %+v", f)
	}
}
