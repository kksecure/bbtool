package wpplugincve

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newStartklarFixture reproduces the real plugin's own
// startklarDropZoneUploadProcess::process() behavior (verified
// directly against the shipped 1.7.13 source, see startklar.go's own
// doc comment): accepts an unauthenticated multipart upload keyed by
// any POST field containing "hash", writes it to
// /elementor/forms/0/temp/{hash}/{filename}, serves it back verbatim
// (simulating real PHP execution of the uploaded file for the
// purposes of this test), and supports mode=remove cleanup the same
// vulnerable handler exposes.
func newStartklarFixture(t *testing.T) *httptest.Server {
	t.Helper()
	files := map[string][]byte{} // "hash/filename" -> content
	mux := http.NewServeMux()
	mux.HandleFunc("/wp-admin/admin-ajax.php", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("action") != "startklar_drop_zone_upload_process" {
			w.Write([]byte("0"))
			return
		}
		hash := r.FormValue("hash")
		if hash == "" {
			w.Write([]byte("No HASH code match."))
			return
		}
		if r.FormValue("mode") == "remove" {
			fileName := r.FormValue("fileName")
			delete(files, hash+"/"+fileName)
			w.Write([]byte("deleted"))
			return
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			w.Write([]byte("There is no file to upload."))
			return
		}
		defer file.Close()
		content, _ := io.ReadAll(file)
		files[hash+"/"+header.Filename] = content
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("/wp-content/uploads/elementor/forms/0/temp/", func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/wp-content/uploads/elementor/forms/0/temp/")
		content, ok := files[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// Simulate the server executing the uploaded PHP: a real PHP
		// server would run `<?php echo "MARKER"; ?>` and output just
		// MARKER, not the source -- reproduced here the same way
		// wp-file-manager's own test fixture does, by extracting the
		// echoed string rather than serving the raw .php source back.
		s := string(content)
		if i := strings.Index(s, `echo "`); i >= 0 {
			rest := s[i+len(`echo "`):]
			if j := strings.Index(rest, `"`); j >= 0 {
				w.Write([]byte(rest[:j]))
				return
			}
		}
		w.Write(content)
	})
	return httptest.NewServer(mux)
}

func TestExploitStartklarUploadRCE_Confirmed(t *testing.T) {
	srv := newStartklarFixture(t)
	defer srv.Close()

	f, ok := exploitStartklarUploadRCE(t.Context(), srv.URL)
	if !ok || !f.Exploited {
		t.Fatalf("expected confirmed RCE against the vulnerable upload handler, got ok=%v f=%+v", ok, f)
	}
	if f.ConfirmabilityTier != TierExploited {
		t.Errorf("expected ConfirmabilityTier=%q, got %q", TierExploited, f.ConfirmabilityTier)
	}
}

func TestExploitStartklarUploadRCE_PluginNotPresent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("0")) // WordPress' own generic unregistered-ajax-action response
	}))
	defer srv.Close()

	_, ok := exploitStartklarUploadRCE(t.Context(), srv.URL)
	if ok {
		t.Fatal("expected no finding when the plugin's own ajax action isn't registered at all")
	}
}

func TestExploitStartklarUploadRCE_WAFBlocked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("<html><title>Attention Required! | Cloudflare</title>cf-error-details</html>"))
	}))
	defer srv.Close()

	f, ok := exploitStartklarUploadRCE(t.Context(), srv.URL)
	if f.Exploited {
		t.Fatal("expected no confirmed exploit against a WAF block page")
	}
	if !ok || !strings.Contains(f.Description, "WAF") {
		t.Fatalf("expected an honest WAF-block attempt note, got ok=%v f=%+v", ok, f)
	}
}
