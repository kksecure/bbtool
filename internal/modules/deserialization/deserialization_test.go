package deserialization

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestDetectSignatures_Java(t *testing.T) {
	// Real Java serialization magic bytes 0xAC 0xED 0x00 0x05 followed
	// by arbitrary payload bytes, base64-encoded the way it would show
	// up in a cookie or hidden field.
	raw := append([]byte{0xAC, 0xED, 0x00, 0x05}, []byte("some object payload bytes here")...)
	b64 := base64.StdEncoding.EncodeToString(raw)
	content := `<html><input type="hidden" name="session" value="` + b64 + `"></html>`

	findings := DetectSignatures(content, "https://example.com/page", "page body", "GET /page HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Title, "Java") {
		t.Errorf("expected Java finding, got %q", findings[0].Title)
	}
	if findings[0].RawRequest == "" {
		t.Error("expected the caller-supplied raw request to be threaded onto the finding")
	}
}

func TestDetectSignatures_PHP(t *testing.T) {
	content := `cookie=O:8:"stdClass":1:{s:4:"name";s:3:"bob";}`
	findings := DetectSignatures(content, "https://example.com/", "cookie", "raw-request-placeholder")
	if len(findings) == 0 {
		t.Fatal("expected at least one finding")
	}
	found := false
	for _, f := range findings {
		if strings.Contains(f.Title, "PHP") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a PHP finding, got %+v", findings)
	}
}

func TestDetectSignatures_DotNetBinaryFormatter(t *testing.T) {
	// 00 01 00 00 00 FF FF FF FF is BinaryFormatter's real
	// SerializationHeaderRecord (RootId = -1) -- base64-encodes to the
	// well-known "AAEAAAD/////" prefix cited throughout ysoserial.net.
	raw := append([]byte{0x00, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF}, []byte("more payload bytes")...)
	b64 := base64.StdEncoding.EncodeToString(raw)
	findings := DetectSignatures(b64, "https://example.com/api", "response", "raw-request-placeholder")
	found := false
	for _, f := range findings {
		if strings.Contains(f.Title, ".NET BinaryFormatter") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a .NET BinaryFormatter finding, got %+v", findings)
	}
}

// TestDetectSignatures_ViewStateNotFlagged locks in the FP fix: a plain
// __VIEWSTATE hidden field is present on EVERY ASP.NET WebForms page, so
// its mere presence is no longer flagged (MAC-absence, the only thing that
// would make it reportable, isn't observable from the value alone).
func TestDetectSignatures_ViewStateNotFlagged(t *testing.T) {
	content := `<input type="hidden" name="__VIEWSTATE" value="dDwtMTQyODmZmNzY0MDdkZGtleSBub3QgcmVhbA==xyzabc" />`
	findings := DetectSignatures(content, "https://example.com/form", "page body", "raw-request-placeholder")
	for _, f := range findings {
		if strings.Contains(f.Title, "__VIEWSTATE") {
			t.Errorf("__VIEWSTATE presence must no longer be flagged (always-fires FP), got %+v", f)
		}
	}
}

func TestDetectSignatures_NoFalsePositiveOnOrdinaryContent(t *testing.T) {
	content := `<html><body><p>Welcome back, bob! Your balance is $42.00.</p></body></html>`
	findings := DetectSignatures(content, "https://example.com/", "page body", "raw-request-placeholder")
	if len(findings) != 0 {
		t.Errorf("expected no findings on ordinary content, got %+v", findings)
	}
}

func TestDetectSignatures_Dedupes(t *testing.T) {
	raw := append([]byte{0xAC, 0xED, 0x00, 0x05}, []byte("payload")...)
	b64 := base64.StdEncoding.EncodeToString(raw)
	content := b64 + " " + b64 // same value appears twice
	findings := DetectSignatures(content, "https://example.com/", "page body", "raw-request-placeholder")
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 deduped finding, got %d", len(findings))
	}
}
