package apischema

import (
	"bytes"
	"mime/multipart"
	"testing"
)

// buildRealMultipartBody constructs an actual multipart/form-data body
// via Go's own multipart.Writer -- the same encoding a real browser
// produces -- rather than a hand-typed string, so this test exercises
// the exact wire format ParseMultipartCapture has to parse.
func buildRealMultipartBody(t *testing.T, fields map[string]string, fileFieldName, filename, fileContentType, fileContent string) (body, contentType string) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for name, val := range fields {
		if err := w.WriteField(name, val); err != nil {
			t.Fatalf("WriteField: %v", err)
		}
	}
	part, err := w.CreatePart(map[string][]string{
		"Content-Disposition": {`form-data; name="` + fileFieldName + `"; filename="` + filename + `"`},
		"Content-Type":        {fileContentType},
	})
	if err != nil {
		t.Fatalf("CreatePart: %v", err)
	}
	if _, err := part.Write([]byte(fileContent)); err != nil {
		t.Fatalf("writing file part: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return buf.String(), w.FormDataContentType()
}

// TestParseMultipartCapture_ExtractsFileAndOtherFields is the real fix
// behind a live-caught gap (2026-10-08, OWASP Juice Shop): a captured
// multipart/form-data request (a real file-upload submission) used to
// be silently dropped entirely by addCapturedEndpoints, since
// FromRequest only ever handles a JSON body -- leaving every
// file-upload endpoint with zero vulnerability-testing coverage at
// all, no matter how the scan discovered it.
func TestParseMultipartCapture_ExtractsFileAndOtherFields(t *testing.T) {
	body, contentType := buildRealMultipartBody(t,
		map[string]string{"customer": "John Smith", "message": "a real complaint"},
		"file", "invoice.pdf", "application/pdf", "%PDF-1.4 fake content")

	got, ok := ParseMultipartCapture(contentType, body)
	if !ok {
		t.Fatal("expected ok=true for a real multipart/form-data capture with a file part")
	}
	if got.FileFieldName != "file" {
		t.Errorf("FileFieldName = %q, want %q", got.FileFieldName, "file")
	}
	if got.OriginalFilename != "invoice.pdf" {
		t.Errorf("OriginalFilename = %q, want %q", got.OriginalFilename, "invoice.pdf")
	}
	if got.FileContentType != "application/pdf" {
		t.Errorf("FileContentType = %q, want %q", got.FileContentType, "application/pdf")
	}
	wantFields := map[string]string{"customer": "John Smith", "message": "a real complaint"}
	if len(got.OtherFields) != len(wantFields) {
		t.Fatalf("OtherFields = %+v, want %+v", got.OtherFields, wantFields)
	}
	for k, v := range wantFields {
		if got.OtherFields[k] != v {
			t.Errorf("OtherFields[%q] = %q, want %q", k, got.OtherFields[k], v)
		}
	}
}

// TestParseMultipartCapture_NoFilePartReturnsNotOK confirms a plain
// multipart form with no file input at all (nothing for
// xxe.TestMultipartUpload to attack) is correctly rejected rather than
// returning a zero-value "success".
func TestParseMultipartCapture_NoFilePartReturnsNotOK(t *testing.T) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	_ = w.WriteField("message", "hello")
	_ = w.Close()
	body, contentType := buf.String(), w.FormDataContentType()

	if _, ok := ParseMultipartCapture(contentType, body); ok {
		t.Error("expected ok=false for a multipart body with no file part")
	}
}

// TestParseMultipartCapture_NonMultipartContentTypeReturnsNotOK
// confirms a plain JSON request (FromRequest's own job, not this
// function's) is correctly rejected.
func TestParseMultipartCapture_NonMultipartContentTypeReturnsNotOK(t *testing.T) {
	if _, ok := ParseMultipartCapture("application/json", `{"a":1}`); ok {
		t.Error("expected ok=false for a non-multipart Content-Type")
	}
}
