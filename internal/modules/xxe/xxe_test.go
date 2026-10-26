package xxe

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf16"

	"bbtool/internal/modules/apischema"
)

const fakePasswdBody = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
const fakeAWSMetadataBody = `{"instance-id":"i-0123456789abcdef0","ami-id":"ami-0abcdef1234567890"}`

// newFakeXMLParser simulates a real endpoint whose XML parser resolves
// external entities when vulnerable is true: it "reads" the SYSTEM
// identifier out of the posted DOCTYPE and returns fake content for a
// recognized target (mirroring what a real vulnerable parser would
// substitute for the &xxe; entity reference), or just echoes a generic
// response when not vulnerable (a parser that disables external
// entity resolution, the correct default in any modern XML library).
func newFakeXMLParser(t *testing.T, vulnerable bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		text := string(body)
		if !vulnerable || !strings.Contains(text, "<!ENTITY xxe SYSTEM") {
			fmt.Fprint(w, "<result>ok</result>")
			return
		}
		switch {
		case strings.Contains(text, `"file:///etc/passwd"`):
			fmt.Fprintf(w, "<result>%s</result>", fakePasswdBody)
		case strings.Contains(text, `"file:///C:/Windows/win.ini"`):
			fmt.Fprint(w, "<result>[fonts]\nfor 16-bit app support</result>")
		case strings.Contains(text, `"http://169.254.169.254/latest/meta-data/"`):
			fmt.Fprintf(w, "<result>%s</result>", fakeAWSMetadataBody)
		default:
			fmt.Fprint(w, "<result>ok</result>")
		}
	}))
}

// newFakeFileUploadParser simulates a real multipart file-upload
// endpoint shaped exactly like the live-caught gap TestMultipartUpload
// closes (2026-10-08, OWASP Juice Shop's own #/complain form): a
// required "message" field alongside the file, where the server
// REJECTS the whole submission if that field is missing or empty
// (mirroring a real required-field validation) -- confirming
// TestMultipartUpload's own resubmission of the original captured
// field value is load-bearing, not cosmetic -- and, only once that
// passes, parses the uploaded file's content as XML with external
// entity resolution enabled.
func newFakeFileUploadParser(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(r.FormValue("message")) == "" {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, "message is required")
			return
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer file.Close()
		body, _ := io.ReadAll(file)
		text := string(body)
		if !strings.Contains(text, "<!ENTITY xxe SYSTEM") || !strings.Contains(text, `"file:///etc/passwd"`) {
			fmt.Fprint(w, `{"status":"ok"}`)
			return
		}
		fmt.Fprintf(w, `{"status":"ok","parsed":"%s"}`, fakePasswdBody)
	}))
}

// TestTestMultipartUpload_ConfirmsXXEAndPreservesOtherFields is the
// real fix behind a live-caught gap (2026-10-08, OWASP Juice Shop):
// neither the dedicated uploadtest module (its UploadForm only ever
// carries hidden fields, never other visible ones) nor
// authcrawl.FillAndSubmitForms (its own dummy file exists purely to
// get PAST upload validation, never to carry an attack payload) could
// ever submit a form's OTHER required fields alongside a real
// file-upload attack payload at the same time -- a complaint form's
// required "message" field got the whole submission rejected before
// the file's content was ever parsed. This proves both halves at
// once: the captured "message" value is resubmitted unchanged (the
// server would 400 without it) AND the file's own content carries a
// real, confirmed XXE payload.
func TestTestMultipartUpload_ConfirmsXXEAndPreservesOtherFields(t *testing.T) {
	srv := newFakeFileUploadParser(t)
	defer srv.Close()

	upload := apischema.MultipartUpload{
		FileFieldName:    "file",
		OriginalFilename: "invoice.pdf",
		FileContentType:  "application/pdf",
		OtherFields:      map[string]string{"message": "a real complaint message", "customer": "John Smith"},
	}
	findings := TestMultipartUpload(context.Background(), srv.Client(), srv.URL+"/file-upload", http.MethodPost, upload, nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited || findings[0].Severity != SeverityCritical {
		t.Errorf("expected Exploited=true, Critical severity, got %+v", findings[0])
	}
	if !strings.Contains(findings[0].Evidence, "root:") {
		t.Errorf("expected evidence to contain the real extracted /etc/passwd content, got %q", findings[0].Evidence)
	}
}

// TestTestMultipartUpload_MissingOtherFieldFindsNothing is the
// negative control: without resubmitting the original "message"
// field, the server's own required-field validation rejects every
// attempt with 400 before ever reaching the vulnerable parser --
// proving the finding above genuinely depends on the other-fields
// preservation, not a test that would have passed regardless.
func TestTestMultipartUpload_MissingOtherFieldFindsNothing(t *testing.T) {
	srv := newFakeFileUploadParser(t)
	defer srv.Close()

	upload := apischema.MultipartUpload{
		FileFieldName:    "file",
		OriginalFilename: "invoice.pdf",
		OtherFields:      map[string]string{}, // "message" deliberately omitted
	}
	findings := TestMultipartUpload(context.Background(), srv.Client(), srv.URL+"/file-upload", http.MethodPost, upload, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when a required field is missing, got %+v", findings)
	}
}

func TestTest_ConfirmsFileReadXXE(t *testing.T) {
	srv := newFakeXMLParser(t, true)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/api/parse", nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited || findings[0].Severity != SeverityCritical {
		t.Errorf("expected Exploited=true, Critical severity, got %+v", findings[0])
	}
	if !strings.Contains(findings[0].Title, "/etc/passwd") {
		t.Errorf("expected the file-read variant to fire first, got %q", findings[0].Title)
	}
}

// TestTest_NoFindingWhenResponseOnlyHasBareAccountIdField locks in a
// fix for a real false-positive gap: xxe.go's AWS-metadata regex was a
// stale, un-synced duplicate of ssrf/metadata.go's own regex, which was
// deliberately tightened on 2026-09-08 to drop a bare "accountId"
// alternate (common in ordinary, unrelated billing/user-account API
// responses). xxe.go's copy had drifted and still contained it.
func TestTest_NoFindingWhenResponseOnlyHasBareAccountIdField(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		text := string(body)
		if strings.Contains(text, `"http://169.254.169.254/latest/meta-data/"`) {
			// A generic, unrelated JSON response that happens to contain a
			// bare "accountId" field (e.g. an ordinary billing/account
			// API) -- NOT real AWS instance metadata, which always
			// includes its own distinctive field names (instance-id/
			// ami-id/iam-security-credentials/etc).
			fmt.Fprint(w, `<result>{"accountId":"123456789012","region":"us-east-1"}</result>`)
			return
		}
		fmt.Fprint(w, "<result>ok</result>")
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/api/parse", nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding for a bare 'accountId' field with no real AWS metadata markers, got %d: %+v", len(findings), findings)
	}
}

func TestTest_NoFindingWhenExternalEntitiesDisabled(t *testing.T) {
	srv := newFakeXMLParser(t, false)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/api/parse", nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a properly-configured XML parser, got %+v", findings)
	}
}

// decodeUTF16LEBody mirrors what a real UTF-16-aware XML parser does
// with a BOM-prefixed body: strip the BOM, decode 2-byte little-endian
// code units back to text.
func decodeUTF16LEBody(raw []byte) string {
	if len(raw) < 2 || raw[0] != 0xFF || raw[1] != 0xFE {
		return string(raw)
	}
	raw = raw[2:]
	if len(raw)%2 != 0 {
		return ""
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	return string(utf16.Decode(units))
}

// newFakeWAFProtectedXMLParser simulates a WAF that blocks any request
// whose raw body contains the literal ASCII "<!ENTITY"/"SYSTEM"
// keywords -- which blocks every payload variant except the UTF-16LE-
// encoded one (those keywords are 2-byte-per-character there, so the
// ASCII substring never appears in the raw bytes). Whatever gets past
// the WAF still reaches a real, vulnerable parser that honors the
// declared encoding.
func newFakeWAFProtectedXMLParser(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(string(raw), "<!ENTITY") && strings.Contains(string(raw), "SYSTEM") {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "blocked by WAF")
			return
		}
		text := decodeUTF16LEBody(raw)
		if strings.Contains(text, `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) {
			fmt.Fprintf(w, "<result>%s</result>", fakePasswdBody)
			return
		}
		fmt.Fprint(w, "<result>ok</result>")
	}))
}

func TestTest_ConfirmsFileReadXXEViaUTF16WAFBypassEncoding(t *testing.T) {
	srv := newFakeWAFProtectedXMLParser(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/api/parse", nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding (via the UTF-16LE variant that gets past the simulated WAF), got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited=true, got %+v", findings[0])
	}
	if !strings.Contains(findings[0].Title, "UTF-16LE") {
		t.Errorf("expected the UTF-16LE variant to be the one that fired, got title %q", findings[0].Title)
	}
}

// TestUTF16Payload_HasNoRawASCIIEntityKeywords locks in the whole
// point of this payload variant: the raw bytes sent over the wire
// must never contain the literal ASCII "<!ENTITY" sequence a naive
// WAF pattern-matches on, even though a real parser still decodes and
// resolves it correctly.
func TestUTF16Payload_HasNoRawASCIIEntityKeywords(t *testing.T) {
	var raw string
	for _, p := range fileReadPayloads() {
		if strings.Contains(p.name, "UTF-16LE") {
			raw = p.body()
		}
	}
	if raw == "" {
		t.Fatal("expected to find a UTF-16LE payload variant in fileReadPayloads()")
	}
	if strings.Contains(raw, "<!ENTITY") {
		t.Error("the UTF-16LE-encoded payload's raw bytes must not contain the literal ASCII \"<!ENTITY\" sequence")
	}
	decoded := decodeUTF16LEBody([]byte(raw))
	if !strings.Contains(decoded, `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) {
		t.Errorf("decoded payload missing the expected entity declaration, got: %q", decoded)
	}
}

func TestTest_NoFindingWhenPayloadOnlyReflectedVerbatim(t *testing.T) {
	// A page that just echoes back whatever XML it received, with no
	// real parsing/entity resolution at all -- should never match any
	// of the real-content signatures, since the reflected text is the
	// payload itself, not /etc/passwd's or AWS metadata's real content.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "<result>received: %s</result>", body)
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/api/parse", nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when the payload is only reflected verbatim, got %+v", findings)
	}
}
