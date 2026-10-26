package wpplugincve

import (
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const elementorFormHomepage = `<html><body>
<form class="elementor-form">
<input type="hidden" name="post_id" value="42">
<input type="hidden" name="form_id" value="abcd123">
<input type="file" name="form_fields[upload_field][]">
</form>
</body></html>`

// newElementorProFixture reproduces the real CVE-2026-32475 logic bug:
// the validator loop "returns" (stops validating entirely) the moment
// it sees an empty first file part for the upload field, while the
// mover loop still writes every real file part that follows -- so
// patched==false accepts a .php second part exactly like a .jpg one;
// patched==true runs a single, correct loop that rejects .php
// regardless of an empty first part.
func newElementorProFixture(t *testing.T, patched bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(elementorFormHomepage))
	})
	mux.HandleFunc("/wp-admin/admin-ajax.php", func(w http.ResponseWriter, r *http.Request) {
		// Deliberately NOT using r.FormValue/r.ParseMultipartForm here:
		// Go's standard multipart form parsing fully drains r.Body, and
		// this handler needs to walk the raw parts itself (including an
		// intentionally empty-filename part a standard form-value read
		// would just discard) -- reading both ways would mean the
		// second read sees nothing.
		_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			w.Write([]byte(`{"success":false}`))
			return
		}
		mr := multipart.NewReader(r.Body, params["boundary"])
		action := ""
		sawEmptyFirst := false
		rejected := false
		for {
			part, perr := mr.NextPart()
			if perr != nil {
				break
			}
			if part.FormName() == "action" {
				buf := make([]byte, 256)
				n, _ := part.Read(buf)
				action = string(buf[:n])
				continue
			}
			if part.FormName() != "form_fields[upload_field][]" {
				continue
			}
			if part.FileName() == "" {
				sawEmptyFirst = true
				continue
			}
			ext := part.FileName()[strings.LastIndex(part.FileName(), ".")+1:]
			allowed := ext == "jpg" || ext == "png"
			if patched {
				// Correct behavior: every part is validated,
				// regardless of any earlier empty part.
				if !allowed {
					rejected = true
				}
			} else {
				// Buggy behavior: an empty first part makes the
				// validator stop checking ANYTHING that follows.
				if !sawEmptyFirst && !allowed {
					rejected = true
				}
			}
		}
		if action != elementorProFormsAction {
			w.Write([]byte(`{"success":false}`))
			return
		}
		if rejected {
			w.Write([]byte(`{"success":false,"data":{"message":"File type not allowed."}}`))
			return
		}
		w.Write([]byte(`{"success":true,"data":{"message":"Your submission was sent successfully."}}`))
	})
	return httptest.NewServer(mux)
}

func TestExploitElementorProFormUploadBypass_Confirmed(t *testing.T) {
	srv := newElementorProFixture(t, false)
	defer srv.Close()

	f, ok := exploitElementorProFormUploadBypass(t.Context(), srv.URL)
	if !ok {
		t.Fatal("expected a confirmed validation-bypass finding against the vulnerable form handler")
	}
	if f.Exploited {
		t.Error("expected Exploited=false -- this entry confirms the validation-bypass signature only, never fetches/executes the uploaded file")
	}
	if f.ConfirmabilityTier != TierExploitablePrimitive {
		t.Errorf("expected ConfirmabilityTier=%q, got %q", TierExploitablePrimitive, f.ConfirmabilityTier)
	}
}

func TestExploitElementorProFormUploadBypass_PatchedVersionNotConfirmed(t *testing.T) {
	srv := newElementorProFixture(t, true)
	defer srv.Close()

	_, ok := exploitElementorProFormUploadBypass(t.Context(), srv.URL)
	if ok {
		t.Fatal("expected no finding against a patched form handler that validates every file part correctly")
	}
}

// newElementorProAlwaysSucceedsFixture simulates a target whose AJAX
// handler reports "success":true regardless of input (e.g. real async/
// queued validation that always acks the HTTP request immediately) --
// the exact false-positive scenario the negative control exists to
// catch: without it, both the valid-image control AND the double-
// part .php payload would return identical "success":true, wrongly
// confirming a bypass that was never actually exercised.
func newElementorProAlwaysSucceedsFixture(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(elementorFormHomepage))
	})
	mux.HandleFunc("/wp-admin/admin-ajax.php", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"success":true,"data":{"message":"Your submission was sent successfully."}}`))
	})
	return httptest.NewServer(mux)
}

func TestExploitElementorProFormUploadBypass_NoFalsePositiveWhenHandlerAlwaysSucceeds(t *testing.T) {
	srv := newElementorProAlwaysSucceedsFixture(t)
	defer srv.Close()

	_, ok := exploitElementorProFormUploadBypass(t.Context(), srv.URL)
	if ok {
		t.Fatal("expected no finding when the negative control (a plain .php, no bypass shape) ALSO succeeds -- proves this target's \"success\":true doesn't mean anything specific to the bypass technique")
	}
}

func TestExploitElementorProFormUploadBypass_NoFormOnHomepage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>no elementor form here</body></html>"))
	}))
	defer srv.Close()

	_, ok := exploitElementorProFormUploadBypass(t.Context(), srv.URL)
	if ok {
		t.Fatal("expected no finding when the homepage carries no discoverable Elementor File Upload form")
	}
}
