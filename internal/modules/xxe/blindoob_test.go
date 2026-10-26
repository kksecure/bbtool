package xxe

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"bbtool/internal/modules/apischema"
)

// fakeConfirmer is a scripted oob.Confirmer for tests -- never talks to
// a real Burp instance. Mirrors ssrf/log4shell's identical test helper
// (see ssrf/blindoob_test.go) since every package consuming oob.Confirmer
// uses the same one.
type fakeConfirmer struct {
	confirmed bool
	detail    string
	err       error
	calls     int
}

func (f *fakeConfirmer) Confirm(ctx context.Context, send func(host string) error) (bool, string, error) {
	f.calls++
	if f.err != nil {
		return false, "", f.err
	}
	if err := send("fake-collab-host.oastify.com"); err != nil {
		return false, "", err
	}
	return f.confirmed, f.detail, nil
}

func TestTestBlindOOB_NilConfirmer_NoBehaviorChange(t *testing.T) {
	if f := testBlindOOB(context.Background(), http.DefaultClient, "http://target/parse", nil, nil); f != nil {
		t.Errorf("expected nil confirmer to skip the check entirely, got %+v", f)
	}
}

func TestTestBlindOOB_RealInteraction_ReturnsConfirmedExploitedFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<result>ok</result>"))
	}))
	defer srv.Close()

	confirmer := &fakeConfirmer{confirmed: true, detail: "real HTTP interaction from 203.0.113.7 at 2026-10-24T12:00:00Z"}
	f := testBlindOOB(context.Background(), srv.Client(), srv.URL+"/parse", confirmer, nil)
	if f == nil {
		t.Fatal("expected a finding when the OOB provider reports a real interaction")
	}
	if !f.Exploited {
		t.Error("expected Exploited=true -- a real observed OOB interaction is definitive proof")
	}
	if f.Severity != SeverityCritical {
		t.Errorf("severity = %q, want %q", f.Severity, SeverityCritical)
	}
	if f.Evidence != confirmer.detail {
		t.Errorf("evidence = %q, want the real interaction detail %q", f.Evidence, confirmer.detail)
	}
	if confirmer.calls != 1 {
		t.Errorf("expected the confirmer to be called exactly once, got %d", confirmer.calls)
	}
}

// TestTestBlindOOB_NoInteraction_SuppressesEntirely locks in the
// deliberate design choice (see the function's own doc comment, mirrors
// ssrf.testBlindOOB's identical reasoning): a negative real-OOB result
// produces NO finding at all, not a downgraded one.
func TestTestBlindOOB_NoInteraction_SuppressesEntirely(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<result>ok</result>"))
	}))
	defer srv.Close()

	confirmer := &fakeConfirmer{confirmed: false}
	if f := testBlindOOB(context.Background(), srv.Client(), srv.URL+"/parse", confirmer, nil); f != nil {
		t.Errorf("expected no finding when the OOB provider observed no interaction, got %+v", f)
	}
}

func TestTestBlindOOB_ConfirmerUnreachable_ReturnsNil(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<result>ok</result>"))
	}))
	defer srv.Close()

	confirmer := &fakeConfirmer{err: errors.New("burp mcp connection lost")}
	if f := testBlindOOB(context.Background(), srv.Client(), srv.URL+"/parse", confirmer, nil); f != nil {
		t.Errorf("expected no finding when the OOB provider itself is unreachable, got %+v", f)
	}
}

// TestTest_EndToEnd_BlindXXEConfirmedViaOOB proves the full Test ->
// testBlindOOB wiring: a target whose response never carries any of the
// content-based signatures (file content never reflected -- a
// genuinely blind parser) still produces a confirmed finding once a
// real OOB provider reports an interaction.
func TestTest_EndToEnd_BlindXXEConfirmedViaOOB(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<result>ok</result>")) // never reflects anything, regardless of payload
	}))
	defer srv.Close()

	confirmer := &fakeConfirmer{confirmed: true, detail: "real DNS interaction observed"}
	findings := Test(context.Background(), srv.Client(), srv.URL+"/parse", confirmer, nil)

	var found bool
	for _, f := range findings {
		if f.Title == "Blind XML External Entity (XXE) injection confirmed via real OOB callback" {
			found = true
			if !f.Exploited {
				t.Error("expected the end-to-end blind XXE finding to be Exploited=true")
			}
		}
	}
	if !found {
		t.Errorf("expected a blind XXE finding via the real OOB confirmer, got %+v", findings)
	}
}

// TestTestMultipartUpload_EndToEnd_BlindXXEConfirmedViaOOB is the same
// end-to-end proof for the file-upload path.
func TestTestMultipartUpload_EndToEnd_BlindXXEConfirmedViaOOB(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok"}`)) // never reflects anything
	}))
	defer srv.Close()

	upload := apischema.MultipartUpload{
		FileFieldName:    "file",
		OriginalFilename: "invoice.pdf",
		OtherFields:      map[string]string{"message": "a real complaint message"},
	}
	confirmer := &fakeConfirmer{confirmed: true, detail: "real DNS interaction observed"}
	findings := TestMultipartUpload(context.Background(), srv.Client(), srv.URL+"/file-upload", http.MethodPost, upload, confirmer, nil)

	var found bool
	for _, f := range findings {
		if f.Title == "Blind XML External Entity (XXE) injection confirmed via file upload and real OOB callback" {
			found = true
			if !f.Exploited {
				t.Error("expected the end-to-end blind XXE finding to be Exploited=true")
			}
		}
	}
	if !found {
		t.Errorf("expected a blind XXE finding via the real OOB confirmer, got %+v", findings)
	}
}
