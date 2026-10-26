package uploadtest

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"testing"
)

// zipExtractorMode controls how newFakeZipExtractorServer's /upload
// handler behaves once it has parsed an uploaded ZIP's entries -- see
// each test using it for what real-world server shape each mode stands
// in for.
type zipExtractorMode int

const (
	// zipExtractorVulnerable: every entry is "extracted" to
	// path.Join("/", entry.Name) and served back from there, with no
	// sanitization -- a traversal entry name lands, and is fetchable,
	// OUTSIDE the normal upload directory.
	zipExtractorVulnerable zipExtractorMode = iota
	// zipExtractorEchoOnly: a non-traversal entry is extracted and
	// served normally, but an entry whose name contains ".." is only
	// named in the response's own manifest text, never actually served
	// anywhere -- the archive was processed, but this fixture can't
	// independently prove where (if anywhere) the file landed.
	zipExtractorEchoOnly
	// zipExtractorSanitizing: the WHOLE archive is rejected (400, no
	// manifest at all) if any entry name contains "..".
	zipExtractorSanitizing
	// zipExtractorOpaque: every upload is accepted (200), but nothing is
	// ever extracted/served/named anywhere -- stored as an opaque blob.
	zipExtractorOpaque
)

// newFakeZipExtractorServer returns a server plus a pointer to a
// counter incremented once per /upload request (so a test can assert
// how many upload attempts TestZipSlip actually made).
func newFakeZipExtractorServer(t *testing.T, mode zipExtractorMode) (*httptest.Server, *int) {
	t.Helper()
	extracted := map[string][]byte{}
	uploadCount := 0

	mux := http.NewServeMux()
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		uploadCount++
		file, _, err := r.FormFile("avatar")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer file.Close()
		data, err := io.ReadAll(file)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		if mode == zipExtractorSanitizing {
			for _, f := range zr.File {
				if strings.Contains(f.Name, "..") {
					w.WriteHeader(http.StatusBadRequest)
					fmt.Fprint(w, "invalid archive entry rejected")
					return
				}
			}
		}

		var manifest []string
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				continue
			}
			content, _ := io.ReadAll(rc)
			rc.Close()

			landingPath := path.Join("/", f.Name)
			switch mode {
			case zipExtractorVulnerable:
				extracted[landingPath] = content
				// A real vulnerable extractor's manifest reports where it
				// ACTUALLY stored the file (the post-join landing path),
				// not the raw pre-join input -- this is also what lets
				// resolveUploadedFile's own bare-path-in-body tier
				// recognize it (it requires a "/" in the candidate text,
				// which a bare top-level filename alone doesn't have).
				manifest = append(manifest, landingPath)
			case zipExtractorEchoOnly:
				if !strings.Contains(f.Name, "..") {
					extracted[landingPath] = content
					manifest = append(manifest, landingPath)
				} else {
					// Echoes the RAW, un-normalized input string verbatim
					// (a manifest feature that doesn't share the same
					// path-resolution code as the actual extraction logic)
					// -- never stored/served anywhere.
					manifest = append(manifest, f.Name)
				}
			case zipExtractorOpaque:
				// Never extracted/served/named anywhere.
			}
		}

		if mode == zipExtractorOpaque {
			fmt.Fprint(w, "upload received")
			return
		}
		fmt.Fprintf(w, "Extracted: %s", strings.Join(manifest, ", "))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if content, ok := extracted[r.URL.Path]; ok {
			w.Write(content)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})

	srv := httptest.NewServer(mux)
	return srv, &uploadCount
}

func TestTestZipSlip_FindsConfirmedZipSlip(t *testing.T) {
	srv, uploadCount := newFakeZipExtractorServer(t, zipExtractorVulnerable)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload", Method: "POST", FieldName: "avatar"}
	findings := TestZipSlip(context.Background(), srv.Client(), form, "", nil)

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Error("expected Exploited=true for a fetchable traversal-written file")
	}
	if f.Severity != SeverityCritical {
		t.Errorf("expected Critical severity, got %q", f.Severity)
	}
	if !strings.Contains(f.URL, "/tmp/bbtool-zipslip-") {
		t.Errorf("expected the finding URL to point at the escaped location, got %q", f.URL)
	}
	if *uploadCount != 2 {
		t.Errorf("expected exactly 2 uploads (control + attack), got %d", *uploadCount)
	}
}

func TestTestZipSlip_PossibleFindingWhenPathEchoedButNotFetchable(t *testing.T) {
	srv, _ := newFakeZipExtractorServer(t, zipExtractorEchoOnly)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload", Method: "POST", FieldName: "avatar"}
	findings := TestZipSlip(context.Background(), srv.Client(), form, "", nil)

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Exploited {
		t.Error("expected Exploited=false -- the file's landing location was never independently confirmed")
	}
	if f.Severity != SeverityHigh {
		t.Errorf("expected High severity for the weaker echoed-but-unconfirmed signal, got %q", f.Severity)
	}
	if !strings.Contains(f.Title, "Possible Zip Slip") {
		t.Errorf("expected a 'Possible Zip Slip' title, got %q", f.Title)
	}
}

func TestTestZipSlip_NoFindingWhenServerSanitizesEntryNames(t *testing.T) {
	srv, _ := newFakeZipExtractorServer(t, zipExtractorSanitizing)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload", Method: "POST", FieldName: "avatar"}
	findings := TestZipSlip(context.Background(), srv.Client(), form, "", nil)

	if len(findings) != 0 {
		t.Fatalf("expected no findings against a server that rejects traversal entry names outright, got %+v", findings)
	}
}

func TestTestZipSlip_NoFindingWhenControlCannotBeLocated(t *testing.T) {
	srv, uploadCount := newFakeZipExtractorServer(t, zipExtractorOpaque)
	defer srv.Close()

	form := UploadForm{PageURL: srv.URL + "/profile", ActionURL: srv.URL + "/upload", Method: "POST", FieldName: "avatar"}
	findings := TestZipSlip(context.Background(), srv.Client(), form, "", nil)

	if len(findings) != 0 {
		t.Fatalf("expected no findings when even the control entry can't be located, got %+v", findings)
	}
	if *uploadCount != 1 {
		t.Errorf("expected TestZipSlip to stop after the control upload alone (no reliable way to test the attack attempt), got %d uploads", *uploadCount)
	}
}

func TestZipSlipTraversalAttempts_BothVariantsCarryTheMarker(t *testing.T) {
	attempts := zipSlipTraversalAttempts("abc123")
	if len(attempts) != 2 {
		t.Fatalf("expected 2 traversal attempt variants, got %d", len(attempts))
	}
	for _, a := range attempts {
		if !strings.Contains(a.entryName, "abc123") {
			t.Errorf("expected entry name %q to contain the marker", a.entryName)
		}
	}
	if !strings.Contains(attempts[0].entryName, "../") || strings.Contains(attempts[0].entryName, `\`) {
		t.Errorf("expected the first (plain) variant to be forward-slash-based, got %q", attempts[0].entryName)
	}
	if attempts[0].predictedPath == "" {
		t.Error("expected the forward-slash variant to have a predictable escape path")
	}
	if !strings.Contains(attempts[1].entryName, `\`) {
		t.Errorf("expected the second (fallback) variant to be backslash-based, got %q", attempts[1].entryName)
	}
	if attempts[1].predictedPath != "" {
		t.Error("expected the backslash fallback variant to have NO predictable escape path (target-OS-dependent)")
	}
}
