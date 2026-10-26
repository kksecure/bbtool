package report

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
	"time"

	"bbtool/internal/store"
)

func TestDOCX_ProducesValidZipWithExpectedParts(t *testing.T) {
	scan := store.Scan{ID: "s1", TargetDomain: "example.com", Status: "completed", CreatedAt: time.Now()}
	findings := []store.Finding{
		{Title: "Local File Inclusion", Severity: "critical", Source: "lfirce", URL: "http://example.com/download.php?file=x", Description: "The app is vulnerable to LFI.", Exploited: true},
		{Title: "Missing Security Headers", Severity: "low", Source: "webenum", URL: "http://example.com/"},
	}
	out, err := DOCX(scan, nil, findings, nil)
	if err != nil {
		t.Fatalf("DOCX returned error: %v", err)
	}
	if len(out) == 0 {
		t.Fatal("DOCX returned empty bytes")
	}

	zr, err := zip.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatalf("output is not a valid zip: %v", err)
	}
	want := []string{"[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/styles.xml", "word/numbering.xml"}
	got := map[string]bool{}
	for _, f := range zr.File {
		got[f.Name] = true
	}
	for _, name := range want {
		if !got[name] {
			t.Errorf("expected zip part %q, not found (have: %v)", name, got)
		}
	}

	var doc *zip.File
	for _, f := range zr.File {
		if f.Name == "word/document.xml" {
			doc = f
		}
	}
	rc, err := doc.Open()
	if err != nil {
		t.Fatalf("open document.xml: %v", err)
	}
	defer rc.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(rc); err != nil {
		t.Fatalf("read document.xml: %v", err)
	}
	xmlStr := buf.String()

	for _, want := range []string{
		"Calibri",
		"Local File Inclusion",
		"VERIFIED",
		"REPORTED",
		"CVSS Score",
		"Affected URL",
		"Summary",
		"Proof of Concept",
		"Corrective control",
		"Detective control",
		"References",
		"Insert evidence screenshot here",
		"Missing Security Headers",
	} {
		if !strings.Contains(xmlStr, want) {
			t.Errorf("expected document.xml to contain %q", want)
		}
	}
}

func TestDOCX_EmptyFindingsStillProducesValidDocument(t *testing.T) {
	scan := store.Scan{ID: "s2", TargetDomain: "example.com", Status: "completed", CreatedAt: time.Now()}
	out, err := DOCX(scan, nil, nil, nil)
	if err != nil {
		t.Fatalf("DOCX returned error: %v", err)
	}
	if _, err := zip.NewReader(bytes.NewReader(out), int64(len(out))); err != nil {
		t.Fatalf("output is not a valid zip: %v", err)
	}
}

// TestDOCX_EmbedsRealScreenshotAsMediaPart locks in the actual OOXML
// wiring a proof-of-execution screenshot needs to render in Word: a
// media part under word/media/, a matching relationship entry in
// word/_rels/document.xml.rels, and a <w:drawing> in document.xml
// referencing that relationship -- not just that DOCX() runs without
// erroring. Without all three, Word either shows nothing or a broken-
// image icon instead of the actual screenshot.
func TestDOCX_EmbedsRealScreenshotAsMediaPart(t *testing.T) {
	scan := store.Scan{ID: "s3", TargetDomain: "example.com", Status: "completed", CreatedAt: time.Now()}
	// A minimal real 1x1 PNG (not just arbitrary bytes) so
	// image.DecodeConfig -- which screenshotImage relies on to size the
	// drawing -- actually succeeds.
	onePxPNG := []byte{
		0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
		0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
		0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x64, 0x60, 0x60, 0x60,
		0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x5a, 0x8e, 0x43, 0xe4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
		0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
	}
	findings := []store.Finding{
		{ID: 42, Title: "Reflected XSS", Severity: "critical", Source: "reflectedxss", Exploited: true},
	}
	out, err := DOCX(scan, nil, findings, map[int64][]byte{42: onePxPNG})
	if err != nil {
		t.Fatalf("DOCX returned error: %v", err)
	}

	zr, err := zip.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatalf("output is not a valid zip: %v", err)
	}
	files := map[string]*zip.File{}
	for _, f := range zr.File {
		files[f.Name] = f
	}
	if files["word/media/screenshot1.png"] == nil {
		t.Fatal("expected the screenshot to be written as a media part")
	}

	readPart := func(name string) string {
		f := files[name]
		if f == nil {
			t.Fatalf("missing zip part %q", name)
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %q: %v", name, err)
		}
		defer rc.Close()
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(rc); err != nil {
			t.Fatalf("read %q: %v", name, err)
		}
		return buf.String()
	}

	rels := readPart("word/_rels/document.xml.rels")
	if !strings.Contains(rels, `Target="media/screenshot1.png"`) {
		t.Errorf("expected a relationship pointing at the screenshot media part, got:\n%s", rels)
	}

	doc := readPart("word/document.xml")
	if !strings.Contains(doc, "<w:drawing>") || !strings.Contains(doc, "a:blip") {
		t.Errorf("expected a <w:drawing>/<a:blip> element embedding the screenshot, got:\n%s", doc)
	}
	if strings.Contains(doc, "Insert evidence screenshot here") {
		t.Error("expected the real screenshot to replace the blank placeholder, not sit alongside it")
	}
}

func TestLookupKB_FallsBackForUnknownSource(t *testing.T) {
	e := lookupKB("some-unmapped-module", "medium")
	if e.CVSSVector == "" {
		t.Error("expected a fallback CVSS vector for an unmapped source")
	}
	if len(e.Corrective) == 0 || len(e.Detective) == 0 || len(e.References) == 0 {
		t.Error("expected fallback corrective/detective/references to be non-empty")
	}
}

func TestLookupKB_MatchesNamespacedSource(t *testing.T) {
	e := lookupKB("webenum:cors", "medium")
	found := false
	for _, r := range e.References {
		if strings.Contains(strings.ToLower(r), "cors") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected webenum:cors to resolve to the CORS-specific KB entry, got references: %v", e.References)
	}
}

func TestLookupKB_OpenRedirectAndCRLFAreDistinctEntries(t *testing.T) {
	openRedirect := lookupKB("openredirect", "medium")
	crlf := lookupKB("openredirect:crlf", "high")
	if openRedirect.CVSSVector == crlf.CVSSVector {
		t.Error("expected openredirect and openredirect:crlf to resolve to distinct KB entries, got the same CVSS vector for both")
	}
	found := false
	for _, r := range crlf.References {
		if strings.Contains(strings.ToLower(r), "crlf") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected openredirect:crlf to resolve to the CRLF-specific KB entry, got references: %v", crlf.References)
	}
}
