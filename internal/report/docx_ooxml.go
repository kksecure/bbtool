package report

// This file implements a minimal, self-contained OOXML (.docx) writer.
// It does not depend on any third-party library: a .docx is just a zip
// of a handful of XML parts, and the layout bbtool needs (paragraphs,
// runs, bulleted/numbered lists, simple tables, page breaks) is a small
// enough subset of the spec to hand-build directly. Every part below is
// static except word/document.xml, which docxBody() assembles from the
// finding data at report-generation time.

import (
	"archive/zip"
	"bytes"
	"fmt"
	"hash/fnv"
	"image"
	_ "image/png"
	"strings"
)

// docxFont is the font used for every run in the generated report.
// Verified directly against the house template's own raw OOXML (not
// just its unused styles.xml definitions): docDefaults, every visible
// section title, every table cell, and every finding's own big title
// heading all resolve to Calibri (the theme's minorFont) -- there is no
// visible Century Gothic text anywhere in the actual rendered template,
// despite its Heading1/2/3 style definitions claiming it.
const docxFont = "Calibri"

// ---- colors used throughout the generated report ----
const (
	colorNavy       = "213E99" // cover-page typography ONLY (title/client/subtitle) -- matches accent1/dk2 in theme1.xml
	colorHeadingNvy = "002060" // the house template's actual Heading2/Heading3 color -- "Table of Contents", "Overall Security Observations",
	// every front-matter section title, the severity-group banners' navy equivalent, and each finding's "Summary" sub-heading
	colorLabelGray = "585858" // page footer text only
	colorBlack     = "000000"
	colorTableHead = "213E99" // dark blue table header fill
	colorWhite     = "FFFFFF"
	colorCritical  = "C00000"
	colorHigh      = "FF0000"
	colorMedium    = "FFC000"
	colorLow       = "92D050"
	colorInfo      = "808080"
)

func severityColor(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return colorCritical
	case "high":
		return colorHigh
	case "medium":
		return colorMedium
	case "low":
		return colorLow
	default:
		return colorInfo
	}
}

// severityLabel renders a severity as the ALL-CAPS display text a reader
// should actually see -- every severity shows its own name uppercased,
// except "info", which spells out "INFORMATIONAL" rather than the
// internal short code "INFO". Every place the report displays a
// severity as text (not just colors it) goes through this, so the two
// can never drift apart.
func severityLabel(sev string) string {
	if strings.EqualFold(sev, "info") {
		return "INFORMATIONAL"
	}
	if sev == "" {
		return "UNKNOWN"
	}
	return strings.ToUpper(sev)
}

func xesc(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "\"", "&quot;")
	return s
}

// runOpts controls the appearance of a single run of text.
type runOpts struct {
	Bold     bool
	Italic   bool
	Color    string // hex, no '#'; defaults to colorBlack
	SizeHalf int    // half-points; defaults to 24 (12pt)
}

func run(text string, o runOpts) string {
	color := o.Color
	if color == "" {
		color = colorBlack
	}
	size := o.SizeHalf
	if size == 0 {
		size = 24
	}
	b := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	// xml:space="preserve" keeps leading/trailing spaces and lets \n split into <w:br/>.
	lines := strings.Split(text, "\n")
	var out strings.Builder
	for i, line := range lines {
		if i > 0 {
			out.WriteString("<w:br/>")
		}
		fmt.Fprintf(&out,
			`<w:r><w:rPr><w:rFonts w:ascii="%s" w:hAnsi="%s" w:eastAsia="%s" w:cs="%s"/><w:b w:val="%s"/><w:bCs w:val="%s"/><w:i w:val="%s"/><w:iCs w:val="%s"/><w:color w:val="%s"/><w:sz w:val="%d"/><w:szCs w:val="%d"/></w:rPr><w:t xml:space="preserve">%s</w:t></w:r>`,
			docxFont, docxFont, docxFont, docxFont, b(o.Bold), b(o.Bold), b(o.Italic), b(o.Italic), color, size, size, xesc(line))
	}
	return out.String()
}

// hyperlinkRun renders a run styled as a link (does not need a real
// relationship target -- shown as plain colored/underlined text, which
// is enough for a report someone reads rather than clicks through Word).
func hyperlinkRun(text string) string {
	return fmt.Sprintf(
		`<w:r><w:rPr><w:rFonts w:ascii="%s" w:hAnsi="%s" w:eastAsia="%s" w:cs="%s"/><w:color w:val="2E74B4"/><w:u w:val="single"/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr><w:t xml:space="preserve">%s</w:t></w:r>`,
		docxFont, docxFont, docxFont, docxFont, xesc(text))
}

type paraOpts struct {
	SpaceBefore     int
	SpaceAfter      int
	Bullet          bool // numId 1
	Numbered        bool // numId NumID (see numberedList)
	NumID           int  // which numbered-list instance this paragraph belongs to; 0 defaults to 2
	PageBreakBefore bool
	// KeepNext ties this paragraph to the one immediately following it so
	// Word's own pagination can never split them across a page break --
	// every heading-like paragraph (section titles, severity banners, a
	// finding's own title, its "Summary"/"Proof of Concept"/etc.
	// sub-headings) sets this, otherwise Word is free to strand the
	// heading alone at the bottom of a page with its actual content
	// pushed to the next one.
	KeepNext bool
	Style    string // paragraph style id, e.g. "Heading1"/"Heading2" -- purely for Word's
	// outline/navigation-pane/TOC-field detection (outlineLvl lives on the style); it does not
	// affect the run's own visual formatting, which callers still set explicitly via runOpts.
	Jc string // "center"/"right"; "" = left (the default)
}

func para(inner string, o paraOpts) string {
	var ppr strings.Builder
	ppr.WriteString("<w:pPr>")
	if o.Style != "" {
		fmt.Fprintf(&ppr, `<w:pStyle w:val="%s"/>`, o.Style)
	}
	if o.PageBreakBefore {
		ppr.WriteString(`<w:pageBreakBefore/>`)
	}
	if o.KeepNext {
		ppr.WriteString(`<w:keepNext/>`)
	}
	if o.Bullet {
		ppr.WriteString(`<w:pStyle w:val="ListParagraph"/><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr>`)
	} else if o.Numbered {
		numID := o.NumID
		if numID == 0 {
			numID = 2
		}
		fmt.Fprintf(&ppr, `<w:pStyle w:val="ListParagraph"/><w:numPr><w:ilvl w:val="0"/><w:numId w:val="%d"/></w:numPr>`, numID)
	}
	fmt.Fprintf(&ppr, `<w:spacing w:before="%d" w:after="%d" w:line="259" w:lineRule="auto"/>`, o.SpaceBefore, o.SpaceAfter)
	if o.Jc != "" {
		fmt.Fprintf(&ppr, `<w:jc w:val="%s"/>`, o.Jc)
	}
	ppr.WriteString("</w:pPr>")
	return "<w:p>" + ppr.String() + inner + "</w:p>"
}

// heading renders a bold, non-italic sub-heading label within a finding
// write-up (e.g. "Summary", "Proof of Concept") -- not a top-level,
// TOC-visible section. Every one of these sub-headings (Summary, Proof
// of Concept, Corrective control, Detective control, References) renders
// in the same plain bold weight -- never italic -- so they read as one
// consistent format throughout the report. sizeHalf of 0 defaults to 28
// (14pt, the house template's Heading4 size, used by every one of these
// sub-headings except "Summary" itself, which is 16pt/navy to match the
// template's Heading3).
func heading(text string, color string, sizeHalf int) string {
	if sizeHalf == 0 {
		sizeHalf = 28
	}
	return para(run(text, runOpts{Bold: true, Color: color, SizeHalf: sizeHalf}), paraOpts{SpaceBefore: 240, SpaceAfter: 60, KeepNext: true})
}

// bookmarkName turns a section title into a stable, valid OOXML bookmark
// name (letters/digits/underscores only, starting with a letter) so a
// PAGEREF field in the table of contents (see tocEntryParagraph) can
// target it by name -- derived purely from the title text, so sectionHeading
// and the TOC always agree on the same name for the same section without
// needing any shared registry/counter threaded between them.
func bookmarkName(title string) string {
	var b strings.Builder
	b.WriteString("Toc")
	for _, r := range title {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return b.String()
}

// bookmarkID derives a stable, document-unique-enough numeric id for a
// bookmarkStart/bookmarkEnd pair from its name. OOXML only requires the
// id to pair a start with its end and not collide with another bookmark's
// id -- PAGEREF targets the name, not the id -- so a hash is sufficient
// for the small, fixed set of section titles this report ever bookmarks.
func bookmarkID(name string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	return int(h.Sum32()%900000) + 100000
}

// sectionHeading renders a top-level report section title -- tagged with
// the matching Heading1/Heading2 paragraph style purely so Word's Table
// of Contents field and navigation pane pick it up; the visual
// weight/color/size is still set directly on the run so it renders
// identically with or without the style resolving. Heading2 (every
// front-matter section, e.g. "Scope of Test") is bold deep-navy 16pt;
// Heading1 (the three Appendix titles only) is non-bold, non-italic,
// bright-navy 16pt -- both confirmed directly against the house
// template's own rendered output, not just its style definitions (which
// turned out not to match the actual per-heading run overrides). Every
// call also wraps its run in a bookmark (see bookmarkName) so the static
// table of contents (tocEntries/tocEntryParagraph) can PAGEREF it for a
// real, Word-computed page number instead of a guessed or absent one.
func sectionHeading(level int, text string) string {
	bm := bookmarkName(text)
	id := bookmarkID(bm)
	open := fmt.Sprintf(`<w:bookmarkStart w:id="%d" w:name="%s"/>`, id, bm)
	shut := fmt.Sprintf(`<w:bookmarkEnd w:id="%d"/>`, id)
	if level == 1 {
		return para(open+run(text, runOpts{Color: colorNavy, SizeHalf: 32})+shut, paraOpts{SpaceBefore: 360, SpaceAfter: 160, Style: "Heading1", KeepNext: true})
	}
	return para(open+run(text, runOpts{Bold: true, Color: colorHeadingNvy, SizeHalf: 32})+shut, paraOpts{SpaceBefore: 360, SpaceAfter: 160, Style: "Heading2", KeepNext: true})
}

// divider renders a thin horizontal rule across the text width -- used on
// the cover page under the title block, standing in for the decorative
// bar in the hand-built template without needing to hand-roll a VML shape.
func divider(color string) string {
	return `<w:p><w:pPr><w:spacing w:after="240"/><w:pBdr><w:bottom w:val="single" w:sz="12" w:color="` + color + `"/></w:pBdr></w:pPr></w:p>`
}

// evidenceBox renders captured evidence/PoC text (raw HTTP traffic,
// sqlmap output, etc.) inside a single shaded cell so it reads as a
// distinct "code block" the way a reviewer expects -- still in Calibri
// per the house style, just visually set apart by a light-gray fill
// rather than a monospace font swap.
func evidenceBox(text string) string {
	var b strings.Builder
	b.WriteString(`<w:tbl><w:tblPr><w:tblW w:w="0" w:type="auto"/><w:tblBorders>` +
		`<w:top w:val="single" w:color="D9D9D9" w:sz="4"/><w:left w:val="single" w:color="D9D9D9" w:sz="4"/>` +
		`<w:bottom w:val="single" w:color="D9D9D9" w:sz="4"/><w:right w:val="single" w:color="D9D9D9" w:sz="4"/></w:tblBorders></w:tblPr>`)
	b.WriteString(`<w:tblGrid><w:gridCol w:w="9510"/></w:tblGrid>`)
	b.WriteString(tableRow([]tableCell{{Text: text, FillHex: "F2F2F2", WidthDXA: 9510}}))
	b.WriteString(`</w:tbl>`)
	return b.String()
}

// pageField renders Word's live " PAGE " field (not a cached literal
// number), styled to match the surrounding footer text.
func pageField(sizeHalf int, color string) string {
	rpr := fmt.Sprintf(`<w:rPr><w:rFonts w:ascii="%s" w:hAnsi="%s"/><w:color w:val="%s"/><w:sz w:val="%d"/><w:szCs w:val="%d"/></w:rPr>`,
		docxFont, docxFont, color, sizeHalf, sizeHalf)
	return `<w:r>` + rpr + `<w:fldChar w:fldCharType="begin"/></w:r>` +
		`<w:r>` + rpr + `<w:instrText xml:space="preserve"> PAGE   \* MERGEFORMAT </w:instrText></w:r>` +
		`<w:r>` + rpr + `<w:fldChar w:fldCharType="separate"/></w:r>` +
		`<w:r>` + rpr + `<w:t>1</w:t></w:r>` +
		`<w:r>` + rpr + `<w:fldChar w:fldCharType="end"/></w:r>`
}

// tocEntries lists, in order, every section DOCX() tags with
// sectionHeading (and therefore bookmarks -- see bookmarkName) -- the
// exact set a real `TOC \o "1-2"` field would itself pick up. Keeping
// this in sync with DOCX()'s actual sectionHeading calls is what lets the
// static fallback below and Word's own live recomputation agree on the
// same entries; a title that's bookmarked here but never bookmarked in
// the body (or vice versa) is the one thing that would break it.
var tocEntries = []string{
	"Version Information", "Scope of Test", "Out of Scope", "Summary",
	"Introduction", "Objective", "Success Criteria", "Reporting", "Standards",
	"Quality Assurance", "Code of Ethics", "Testing Narrative", "Contact List",
	"Appendix A: Review Methodology", "Appendix B: Tools Utilized", "Appendix C: Vulnerability Rating",
}

// tocEntryParagraph renders one table-of-contents line the way Word
// itself builds a TOC entry: the title as a hyperlink to that section's
// bookmark (see bookmarkName), a right-aligned dot-leader tab, and a
// PAGEREF field for the page number -- not a plain line of text. The "1"
// is only the field's cached placeholder; <w:updateFields/> (settingsXML)
// makes Word recompute every PAGEREF to the section's real page number
// the first time the report is opened, the same live mechanism that
// gives the house template's own table of contents its page numbers.
func tocEntryParagraph(title string) string {
	bm := bookmarkName(title)
	rpr := fmt.Sprintf(`<w:rPr><w:rFonts w:ascii="%s" w:hAnsi="%s"/><w:color w:val="%s"/></w:rPr>`, docxFont, docxFont, colorBlack)
	return `<w:p><w:pPr><w:tabs><w:tab w:val="right" w:leader="dot" w:pos="9577"/></w:tabs><w:spacing w:after="80"/></w:pPr>` +
		`<w:hyperlink w:anchor="` + bm + `" w:history="1">` +
		`<w:r>` + rpr + `<w:t xml:space="preserve">` + xesc(title) + `</w:t></w:r>` +
		`<w:r>` + rpr + `<w:tab/></w:r>` +
		`<w:r>` + rpr + `<w:fldChar w:fldCharType="begin"/></w:r>` +
		`<w:r>` + rpr + `<w:instrText xml:space="preserve"> PAGEREF ` + bm + ` \h </w:instrText></w:r>` +
		`<w:r>` + rpr + `<w:fldChar w:fldCharType="separate"/></w:r>` +
		`<w:r>` + rpr + `<w:t>1</w:t></w:r>` +
		`<w:r>` + rpr + `<w:fldChar w:fldCharType="end"/></w:r>` +
		`</w:hyperlink></w:p>`
}

// tocField renders a real Word Table of Contents field covering Heading
// 1-2 (the top-level report sections and the appendices -- individual
// finding write-ups are Heading 3/4 and deliberately excluded so the TOC
// stays short). settingsXML sets <w:updateFields/> so Word recomputes it
// -- entries, page numbers, and all -- automatically the first time the
// report is opened. The field's cached result -- what's shown before
// that first recomputation, or in a viewer that never evaluates fields
// at all -- is tocEntries rendered as real dot-leader/PAGEREF lines via
// tocEntryParagraph, so it already looks and reads like a normal
// contents page rather than an instruction to the reader.
func tocField() string {
	var cached strings.Builder
	for _, title := range tocEntries {
		cached.WriteString(tocEntryParagraph(title))
	}
	return `<w:p><w:r><w:fldChar w:fldCharType="begin" w:dirty="true"/></w:r>` +
		`<w:r><w:instrText xml:space="preserve"> TOC \o "1-2" \z \u \h </w:instrText></w:r>` +
		`<w:r><w:fldChar w:fldCharType="separate"/></w:r></w:p>` +
		cached.String() +
		`<w:p><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>`
}

// bodyText renders one or more plain paragraphs of body copy.
func bodyText(text string) string {
	var b strings.Builder
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		b.WriteString(para(run(line, runOpts{}), paraOpts{SpaceAfter: 120}))
	}
	return b.String()
}

func bulletList(items []string) string {
	var b strings.Builder
	for _, it := range items {
		b.WriteString(para(run(it, runOpts{}), paraOpts{Bullet: true, SpaceBefore: 60}))
	}
	return b.String()
}

// numberedList renders a decimal-numbered list using its own numId
// instance (numID, from numberedListNumID) so each call's numbering
// restarts at 1 -- every finding's Proof of Concept otherwise shares one
// document-wide counter and keeps counting up across findings instead of
// restarting.
func numberedList(items []string, numID int) string {
	var b strings.Builder
	for _, it := range items {
		b.WriteString(para(run(it, runOpts{}), paraOpts{Numbered: true, NumID: numID, SpaceBefore: 60}))
	}
	return b.String()
}

// numberedListNumID returns the numId to give the nth (1-based) distinct
// numbered list in the document, each its own restart-capable instance
// of the same decimal abstract numbering definition (abstractNumId 1) --
// see numberingXML, which pre-declares a generous pool of these.
func numberedListNumID(n int) int {
	return n + 1
}

func pageBreak() string {
	return `<w:p><w:r><w:br w:type="page"/></w:r></w:p>`
}

func emptyPara() string {
	return `<w:p><w:pPr><w:spacing w:after="0"/></w:pPr></w:p>`
}

// screenshotPlaceholder renders a bordered, empty box where a reviewer
// can paste an evidence screenshot -- deliberately left blank. Used
// only when a finding has no REAL captured screenshot (see
// screenshotImage below, which replaces this for one that does).
// screenshotPlaceholder renders a single bordered, shaded box with the
// placeholder message centered inside it -- one paragraph, not an empty
// line of text sitting on top of a separate blank bordered paragraph, so
// it reads as one deliberate box instead of leaving a stretch of dead
// whitespace on the page.
func screenshotPlaceholder() string {
	return `<w:p><w:pPr><w:spacing w:before="120" w:after="200"/><w:jc w:val="center"/>` +
		`<w:pBdr>` +
		`<w:top w:val="single" w:sz="6" w:space="10" w:color="BFBFBF"/>` +
		`<w:left w:val="single" w:sz="6" w:space="10" w:color="BFBFBF"/>` +
		`<w:bottom w:val="single" w:sz="6" w:space="10" w:color="BFBFBF"/>` +
		`<w:right w:val="single" w:sz="6" w:space="10" w:color="BFBFBF"/>` +
		`</w:pBdr><w:shd w:val="clear" w:color="auto" w:fill="FAFAFA"/></w:pPr>` +
		`<w:r><w:rPr><w:rFonts w:ascii="` + docxFont + `" w:hAnsi="` + docxFont + `"/><w:i w:val="1"/><w:color w:val="A6A6A6"/><w:sz w:val="20"/></w:rPr>` +
		`<w:t xml:space="preserve">[ Insert evidence screenshot here ]</w:t></w:r></w:p>`
}

// docxImage is one PNG registered for embedding via docxImageRegistry
// -- RelID/FileName are assigned when it's registered, and buildDocx
// uses both to write the media part and its relationship entry.
type docxImage struct {
	RelID    string
	FileName string
	Data     []byte
}

// docxImageRegistry collects every image a report's findings embed,
// in the order they're added, across the whole document -- one
// registry per DOCX() call, threaded through docxFinding so
// buildDocx can write each image's media part/relationship once,
// after the body XML (which already references each image's RelID)
// has been fully built.
type docxImageRegistry struct {
	images []docxImage
}

// maxImageWidthEMU is the page's usable width (8.5in page, 1in margins
// each side -- see buildDocx's sectPr -- leaves 6.5in) expressed in
// EMU (914400 per inch), so a screenshot wider than the page gets
// scaled down proportionally rather than overflowing/getting cropped
// by Word.
const maxImageWidthEMU = 6 * 914400 // 6in, leaving a small margin either side of the 6.5in usable width

// maxImageHeightEMU keeps a tall evidence image on a single page.
const maxImageHeightEMU = 8 * 914400

// add registers data (PNG bytes) for embedding and returns its
// assigned docxImage plus its rendered size in EMU, proportionally
// capped to maxImageWidthEMU. cx/cy are 0 if data isn't a decodable
// PNG (a truncated/corrupt capture) -- the caller falls back to the
// blank placeholder in that case rather than embedding a broken image.
func (r *docxImageRegistry) add(data []byte) (img docxImage, cx, cy int64) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return docxImage{}, 0, 0
	}
	n := len(r.images) + 1
	img = docxImage{
		RelID:    fmt.Sprintf("rId%d", 100+n), // offset well clear of the base parts' rId1-rId5
		FileName: fmt.Sprintf("screenshot%d.png", n),
		Data:     data,
	}
	r.images = append(r.images, img)

	const emuPerPixel = 9525 // 914400 EMU/inch / 96 px/inch, the standard screen-DPI assumption
	cx = int64(cfg.Width) * emuPerPixel
	cy = int64(cfg.Height) * emuPerPixel
	if cx > maxImageWidthEMU {
		cy = cy * maxImageWidthEMU / cx
		cx = maxImageWidthEMU
	}
	// Tall evidence captures must still fit one page (9in usable height).
	if cy > maxImageHeightEMU {
		cx = cx * maxImageHeightEMU / cy
		cy = maxImageHeightEMU
	}
	return img, cx, cy
}

// screenshotImage renders a real, embedded proof-of-execution
// screenshot (registering it in registry) in place of
// screenshotPlaceholder's blank box -- falls back to that same blank
// placeholder if data doesn't decode as a PNG.
func screenshotImage(registry *docxImageRegistry, data []byte) string {
	img, cx, cy := registry.add(data)
	if cx == 0 {
		return screenshotPlaceholder()
	}
	docPrID := 100 + len(registry.images)
	return imageParagraph(img, cx, cy, docPrID, paraOpts{SpaceBefore: 120, SpaceAfter: 200, Jc: "center"})
}

// logoImage renders the company logo (registered via registry.add, same
// as any other embedded image) centered on the cover page.
func logoImage(registry *docxImageRegistry, data []byte) string {
	img, cx, cy := registry.add(data)
	if cx == 0 {
		return ""
	}
	docPrID := 100 + len(registry.images)
	return imageParagraph(img, cx, cy, docPrID, paraOpts{SpaceBefore: 240, SpaceAfter: 120, Jc: "left"})
}

// imageParagraph renders one already-registered image as an inline
// drawing inside its own paragraph -- the shared XML both
// screenshotImage and logoImage build on.
func imageParagraph(img docxImage, cx, cy int64, docPrID int, po paraOpts) string {
	drawing := fmt.Sprintf(
		`<w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing">`+
			`<wp:extent cx="%d" cy="%d"/><wp:docPr id="%d" name="%s"/>`+
			`<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">`+
			`<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">`+
			`<pic:nvPicPr><pic:cNvPr id="%d" name="%s"/><pic:cNvPicPr/></pic:nvPicPr>`+
			`<pic:blipFill><a:blip r:embed="%s" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>`+
			`<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="%d" cy="%d"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>`+
			`</pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing>`,
		cx, cy, docPrID, img.FileName, docPrID, img.FileName, img.RelID, cx, cy)
	return para(`<w:r>`+drawing+`</w:r>`, po)
}

// ---- tables ----

type tableCell struct {
	Text     string
	Bold     bool
	Color    string
	FillHex  string // "" = no shading
	WidthDXA int
	Center   bool
}

func tableRow(cells []tableCell) string {
	var b strings.Builder
	b.WriteString("<w:tr>")
	for _, c := range cells {
		b.WriteString("<w:tc><w:tcPr>")
		if c.WidthDXA > 0 {
			fmt.Fprintf(&b, `<w:tcW w:w="%d" w:type="dxa"/>`, c.WidthDXA)
		}
		b.WriteString(`<w:tcBorders><w:top w:val="single" w:color="BFBFBF" w:sz="4"/><w:left w:val="single" w:color="BFBFBF" w:sz="4"/><w:bottom w:val="single" w:color="BFBFBF" w:sz="4"/><w:right w:val="single" w:color="BFBFBF" w:sz="4"/></w:tcBorders>`)
		if c.FillHex != "" {
			fmt.Fprintf(&b, `<w:shd w:val="clear" w:color="auto" w:fill="%s"/>`, c.FillHex)
		}
		b.WriteString(`<w:tcMar><w:top w:w="60" w:type="dxa"/><w:left w:w="105" w:type="dxa"/><w:right w:w="105" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/></w:tcMar><w:vAlign w:val="center"/></w:tcPr>`)
		color := c.Color
		if color == "" {
			color = colorBlack
		}
		jc := ""
		if c.Center {
			jc = `<w:jc w:val="center"/>`
		}
		b.WriteString("<w:p><w:pPr>" + jc + `<w:spacing w:after="0"/></w:pPr>` + run(c.Text, runOpts{Bold: c.Bold, Color: color, SizeHalf: 24}) + "</w:p>")
		b.WriteString("</w:tc>")
	}
	b.WriteString("</w:tr>")
	return b.String()
}

// simpleTable renders a table with a shaded header row and plain data rows.
// colWidths is optional (nil lets Word auto-size columns).
func simpleTable(header []string, rows [][]tableCell, colWidths []int) string {
	var b strings.Builder
	b.WriteString(`<w:tbl><w:tblPr><w:tblStyle w:val="TableGrid"/><w:tblW w:w="0" w:type="auto"/><w:tblBorders>` +
		`<w:top w:val="single" w:color="BFBFBF" w:sz="4"/><w:left w:val="single" w:color="BFBFBF" w:sz="4"/>` +
		`<w:bottom w:val="single" w:color="BFBFBF" w:sz="4"/><w:right w:val="single" w:color="BFBFBF" w:sz="4"/>` +
		`<w:insideH w:val="single" w:color="BFBFBF" w:sz="4"/><w:insideV w:val="single" w:color="BFBFBF" w:sz="4"/></w:tblBorders></w:tblPr>`)
	b.WriteString("<w:tblGrid>")
	if len(colWidths) > 0 {
		for _, w := range colWidths {
			fmt.Fprintf(&b, `<w:gridCol w:w="%d"/>`, w)
		}
	} else {
		for range header {
			b.WriteString(`<w:gridCol/>`)
		}
	}
	b.WriteString("</w:tblGrid>")

	headCells := make([]tableCell, len(header))
	for i, h := range header {
		width := 0
		if len(colWidths) == len(header) {
			width = colWidths[i]
		}
		headCells[i] = tableCell{Text: h, Bold: true, Color: colorWhite, FillHex: colorTableHead, WidthDXA: width, Center: i > 0}
	}
	b.WriteString(tableRow(headCells))
	for _, r := range rows {
		b.WriteString(tableRow(r))
	}
	b.WriteString("</w:tbl>")
	return b.String()
}

// ---- package assembly ----

const contentTypesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Default Extension="png" ContentType="image/png"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
<Override PartName="/word/numbering.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/>
<Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/>
<Override PartName="/word/fontTable.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.fontTable+xml"/>
<Override PartName="/word/theme/theme1.xml" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/>
<Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>
<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
</Types>`

const rootRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
</Relationships>`

const documentRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" Target="numbering.xml"/>
<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings" Target="settings.xml"/>
<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/fontTable" Target="fontTable.xml"/>
<Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="theme/theme1.xml"/>
<Relationship Id="rId6" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>
</Relationships>`

const settingsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:defaultTabStop w:val="720"/>
<w:updateFields w:val="true"/>
<w:compat/>
</w:settings>`

const fontTableXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:fonts xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:font w:name="Calibri"><w:family w:val="swiss"/><w:pitch w:val="variable"/></w:font>
</w:fonts>`

const theme1XML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" name="GoAllSecure">
<a:themeElements>
<a:clrScheme name="GoAllSecure">
<a:dk1><a:sysClr val="windowText" lastClr="000000"/></a:dk1>
<a:lt1><a:sysClr val="window" lastClr="FFFFFF"/></a:lt1>
<a:dk2><a:srgbClr val="213E99"/></a:dk2>
<a:lt2><a:srgbClr val="EEECE1"/></a:lt2>
<a:accent1><a:srgbClr val="213E99"/></a:accent1>
<a:accent2><a:srgbClr val="2E74B4"/></a:accent2>
<a:accent3><a:srgbClr val="C00000"/></a:accent3>
<a:accent4><a:srgbClr val="FFC000"/></a:accent4>
<a:accent5><a:srgbClr val="92D050"/></a:accent5>
<a:accent6><a:srgbClr val="595959"/></a:accent6>
<a:hlink><a:srgbClr val="2E74B4"/></a:hlink>
<a:folHlink><a:srgbClr val="954F72"/></a:folHlink>
</a:clrScheme>
<a:fontScheme name="GoAllSecure">
<a:majorFont><a:latin typeface="Calibri"/><a:ea typeface=""/><a:cs typeface=""/></a:majorFont>
<a:minorFont><a:latin typeface="Calibri"/><a:ea typeface=""/><a:cs typeface=""/></a:minorFont>
</a:fontScheme>
<a:fmtScheme name="GoAllSecure">
<a:fillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:fillStyleLst>
<a:lnStyleLst><a:ln><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln><a:ln><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln><a:ln><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln></a:lnStyleLst>
<a:effectStyleLst><a:effectStyle><a:effectLst/></a:effectStyle><a:effectStyle><a:effectLst/></a:effectStyle><a:effectStyle><a:effectLst/></a:effectStyle></a:effectStyleLst>
<a:bgFillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:bgFillStyleLst>
</a:fmtScheme>
</a:themeElements>
</a:theme>`

const stylesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:docDefaults>
<w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="Calibri" w:cs="Calibri"/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr></w:rPrDefault>
</w:docDefaults>
<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:qFormat/>
<w:pPr><w:spacing w:before="360" w:after="160"/><w:outlineLvl w:val="0"/></w:pPr>
<w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:color w:val="213E99"/><w:sz w:val="32"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:qFormat/>
<w:pPr><w:spacing w:before="360" w:after="160"/><w:outlineLvl w:val="1"/></w:pPr>
<w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:b/><w:color w:val="002060"/><w:sz w:val="32"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="TOC1"><w:name w:val="toc 1"/><w:basedOn w:val="Normal"/>
<w:pPr><w:spacing w:after="100"/></w:pPr><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:b/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="TOC2"><w:name w:val="toc 2"/><w:basedOn w:val="Normal"/>
<w:pPr><w:ind w:left="240"/><w:spacing w:after="100"/></w:pPr><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/><w:qFormat/>
<w:pPr><w:spacing w:before="240" w:after="60"/><w:outlineLvl w:val="2"/></w:pPr>
<w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:b/><w:sz w:val="28"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading4"><w:name w:val="heading 4"/><w:basedOn w:val="Normal"/><w:qFormat/>
<w:pPr><w:spacing w:before="240" w:after="60"/><w:outlineLvl w:val="3"/></w:pPr>
<w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:b/><w:i/><w:color w:val="595959"/><w:sz w:val="28"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="ListParagraph"><w:name w:val="List Paragraph"/><w:basedOn w:val="Normal"/><w:qFormat/>
<w:pPr><w:ind w:left="720"/><w:contextualSpacing/></w:pPr></w:style>
<w:style w:type="table" w:styleId="TableGrid"><w:name w:val="Table Grid"/>
<w:tblPr><w:tblBorders>
<w:top w:val="single" w:sz="4" w:color="BFBFBF"/><w:left w:val="single" w:sz="4" w:color="BFBFBF"/>
<w:bottom w:val="single" w:sz="4" w:color="BFBFBF"/><w:right w:val="single" w:sz="4" w:color="BFBFBF"/>
<w:insideH w:val="single" w:sz="4" w:color="BFBFBF"/><w:insideV w:val="single" w:sz="4" w:color="BFBFBF"/>
</w:tblBorders></w:tblPr></w:style>
</w:styles>`

// numberingXML declares the bullet list (numId 1) plus numberedListPoolSize
// independent instances (numId 2..numberedListPoolSize+1) of the same
// decimal abstract numbering definition -- one per finding's Proof of
// Concept, each its own restart-capable instance, so numbering goes back
// to "1." for every finding instead of counting up across the whole
// document (Word only restarts a list at a fresh <w:num> instance, not
// just because the paragraphs are in different places).
func numberingXML() string {
	// Each instance needs its own explicit <w:lvlOverride>/<w:startOverride>
	// -- without it, Word treats numId instances that share an
	// abstractNumId and have no override as redundant duplicates of the
	// same list on save/reopen, silently consolidating them back into one
	// continuously-counting list (observed directly: opening and
	// resaving via Word collapsed ~2000 override-less instances down to
	// one). The override is what actually tells Word "this is a distinct
	// list, restart it at 1" rather than numId alone.
	var pool strings.Builder
	for i := 0; i < numberedListPoolSize; i++ {
		fmt.Fprintf(&pool, `<w:num w:numId="%d"><w:abstractNumId w:val="1"/><w:lvlOverride w:ilvl="0"><w:startOverride w:val="1"/></w:lvlOverride></w:num>`, i+2)
	}
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:numbering xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:abstractNum w:abstractNumId="0">
<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="&#8226;"/><w:lvlJc w:val="left"/>
<w:pPr><w:ind w:left="720" w:hanging="360"/></w:pPr><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:hint="default"/></w:rPr></w:lvl>
</w:abstractNum>
<w:abstractNum w:abstractNumId="1">
<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="decimal"/><w:lvlText w:val="%1."/><w:lvlJc w:val="left"/>
<w:pPr><w:ind w:left="720" w:hanging="360"/></w:pPr></w:lvl>
</w:abstractNum>
<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num>
` + pool.String() + `
</w:numbering>`
}

// numberedListPoolSize caps how many findings can each get their own
// restart-at-1 Proof of Concept list; comfortably above any realistic
// per-scan finding count.
const numberedListPoolSize = 2000

// footerXML renders the footer applied to every page of the report
// (Word applies a lone "default" footerReference to odd/even/first pages
// alike when no others are declared): "Version [Version] ... Cyber
// Security Assessment ... Classification: Confidential" on one line, a
// live page-number field on the next -- mirroring the house report
// template's footer.
func footerXML() string {
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:p><w:pPr><w:tabs><w:tab w:val="center" w:pos="4680"/><w:tab w:val="right" w:pos="9360"/></w:tabs><w:spacing w:after="0"/><w:pBdr><w:top w:val="single" w:sz="4" w:color="BFBFBF"/></w:pBdr></w:pPr>` +
		run("Version [Version]", runOpts{Color: colorLabelGray, SizeHalf: 18}) + `<w:r><w:tab/></w:r>` +
		run("Cyber Security Assessment", runOpts{Color: colorLabelGray, SizeHalf: 18}) + `<w:r><w:tab/></w:r>` +
		run("Classification: ", runOpts{Color: colorLabelGray, SizeHalf: 18}) + run("Confidential", runOpts{Bold: true, Color: colorLabelGray, SizeHalf: 18}) +
		`</w:p>` +
		`<w:p><w:pPr><w:jc w:val="right"/><w:spacing w:before="40" w:after="0"/></w:pPr>` +
		run("Page ", runOpts{Color: colorLabelGray, SizeHalf: 18}) + pageField(18, colorLabelGray) +
		`</w:p></w:ftr>`
}

const coreXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">
<dc:title>Cyber Security Assessment</dc:title>
<dc:creator>GoAllSecure</dc:creator>
</cp:coreProperties>`

const appXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
<Application>Microsoft Office Word</Application>
</Properties>`

// buildDocx assembles the final .docx zip from the generated body XML
// (the <w:p>/<w:tbl> sequence that goes inside <w:body>, page size/margins
// appended automatically) plus any images screenshotImage registered
// during that body's construction -- each gets its own media part and
// document-relationship entry, added to the base parts rather than
// replacing them.
func buildDocx(bodyXML string, images []docxImage) ([]byte, error) {
	const sectPr = `<w:sectPr><w:footerReference w:type="default" r:id="rId6" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/><w:pgSz w:w="12240" w:h="15840" w:orient="portrait"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720" w:gutter="0"/></w:sectPr>`
	documentXML := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">` +
		`<w:body>` + bodyXML + sectPr + `</w:body></w:document>`

	var relsBuilder strings.Builder
	relsBuilder.WriteString(strings.TrimSuffix(documentRelsXML, "</Relationships>"))
	for _, img := range images {
		fmt.Fprintf(&relsBuilder, `<Relationship Id="%s" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/%s"/>`, img.RelID, img.FileName)
	}
	relsBuilder.WriteString("</Relationships>")

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	files := map[string]string{
		"[Content_Types].xml":          contentTypesXML,
		"_rels/.rels":                  rootRelsXML,
		"word/document.xml":            documentXML,
		"word/_rels/document.xml.rels": relsBuilder.String(),
		"word/styles.xml":              stylesXML,
		"word/numbering.xml":           numberingXML(),
		"word/settings.xml":            settingsXML,
		"word/fontTable.xml":           fontTableXML,
		"word/theme/theme1.xml":        theme1XML,
		"word/footer1.xml":             footerXML(),
		"docProps/core.xml":            coreXML,
		"docProps/app.xml":             appXML,
	}
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(content)); err != nil {
			return nil, err
		}
	}
	for _, img := range images {
		w, err := zw.Create("word/media/" + img.FileName)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(img.Data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
