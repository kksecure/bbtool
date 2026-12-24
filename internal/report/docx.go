package report

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"bbtool/internal/modules/portscan"
	"bbtool/internal/store"
)

//go:embed assets/goallsecure_logo.png
var goallsecureLogoPNG []byte

// datePlaceholder stands in for every date the report would otherwise
// print (cover date, version-history dates, the testing window). The
// scan's own CreatedAt/CompletedAt timestamps are when bbtool happened to
// run -- not necessarily the dates the engagement is reported against
// (retests, scheduling, client-facing dates can all differ) -- so every
// date in the generated report is left as this placeholder for whoever
// finalizes the report to fill in by hand.
const datePlaceholder = "[DD/MM/YYYY]"

// versionPlaceholder stands in for the report's version/revision number,
// which (like the dates above) is only actually assigned when the report
// is finalized for delivery.
const versionPlaceholder = "[Version]"

// DOCX renders a full security-assessment report for a scan as a
// Microsoft Word (.docx / OOXML) document, in the "Overall Security
// Observations" format: a cover section, a severity-sorted index
// table, and one fully written finding per section -- its title, a
// RISK RATING/EFFORT TO FIX/STATUS/AREA OF TESTING table, CVSS 3.0
// vector (plus computed base score), affected URL, summary, proof of
// concept (steps are always written out; the screenshot itself is
// left as a blank placeholder box for the reviewer to paste into),
// corrective control, detective control, and references. Every finding
// starts on its own fresh page. The font is Calibri throughout, matching
// the house template's own rendered output (its Heading1-4 style
// definitions claim Century Gothic, but no visible text in the template
// actually resolves to that font).
//
// The CVSS vector, corrective/detective controls, and references come
// from the internal knowledge base (knowledge.go), keyed off the
// finding's vulnerability class (its Source) -- they are generic,
// class-level guidance, not a per-target assessment, and should be
// sanity-checked before the report ships. The Summary and Proof of
// Concept sections are built from the finding's own recorded
// Description/Evidence/URL.
func DOCX(scan store.Scan, assets []store.Asset, findings []store.Finding, screenshots map[int64][]byte) ([]byte, error) {
	deduped := Dedupe(findings)
	registry := &docxImageRegistry{}

	var b strings.Builder
	b.WriteString(docxCover(scan, registry))
	b.WriteString(pageBreak())
	b.WriteString(bigTitle("Table of Contents", false, 96))
	b.WriteString(tocField())
	b.WriteString(pageBreak())
	b.WriteString(docxVersionInfo())
	b.WriteString(docxScopeOfTest(scan, assets))
	b.WriteString(docxNetworkServices(assets, deduped))
	b.WriteString(docxOutOfScope(scan))
	b.WriteString(docxExecutiveSummary(scan, deduped))
	b.WriteString(docxIntroduction(scan))
	b.WriteString(docxObjective())
	b.WriteString(docxSuccessCriteria())
	b.WriteString(docxReporting())
	b.WriteString(docxStandards())
	b.WriteString(docxQualityAssurance())
	b.WriteString(docxCodeOfEthics())
	b.WriteString(docxTestingNarrative(scan))
	b.WriteString(docxContactList())
	b.WriteString(pageBreak())
	b.WriteString(docxIndex(deduped))

	// Findings are grouped into contiguous severity bands (Dedupe already
	// sorts by descending severity). Each band gets its own banner and one
	// combined summary table listing every finding in that band -- the
	// house template's "{SEVERITY} RISK FINDINGS" section -- before the
	// band's findings are each written out in full. Every band banner and
	// every single finding's full write-up always starts on its own fresh
	// page -- including the very first band, right after Overall Security
	// Observations, and the first finding right after its band's summary
	// table -- nothing is ever allowed to overlap the page of the content
	// before it.
	findingIndex := 0
	for bandStart := 0; bandStart < len(deduped); {
		bandEnd := bandStart + 1
		for bandEnd < len(deduped) && strings.EqualFold(deduped[bandEnd].Severity, deduped[bandStart].Severity) {
			bandEnd++
		}
		band := deduped[bandStart:bandEnd]

		b.WriteString(pageBreak())
		b.WriteString(severityBanner(band[0].Severity))
		b.WriteString(severitySummaryTable(band))
		b.WriteString(emptyPara())

		for _, f := range band {
			b.WriteString(pageBreak())
			findingIndex++
			b.WriteString(docxFinding(scan, f, screenshots[f.ID], registry, findingIndex))
		}
		bandStart = bandEnd
	}

	b.WriteString(pageBreak())
	b.WriteString(docxAppendixA())
	b.WriteString(pageBreak())
	b.WriteString(docxAppendixB())
	b.WriteString(pageBreak())
	b.WriteString(docxAppendixC())

	return buildDocx(b.String(), registry.images)
}

// docxCover renders the title page: right-aligned title block, a thin
// divider rule, and the GoAllSecure logo -- the same layout/typography as
// the house "Cyber Security Assessment" report template. The engagement
// date is always left as datePlaceholder (see its doc comment).
func docxCover(scan store.Scan, registry *docxImageRegistry) string {
	var b strings.Builder
	client := scan.TargetDomain
	if client == "" {
		client = "[Client Name]"
	}
	b.WriteString(para(run("Cyber Security Assessment", runOpts{Color: colorNavy, SizeHalf: 96}), paraOpts{SpaceAfter: 0, Jc: "right"}))
	b.WriteString(para(run(client, runOpts{Color: colorNavy, SizeHalf: 72}), paraOpts{SpaceAfter: 120, Jc: "right"}))
	b.WriteString(divider(colorNavy))
	b.WriteString(para(run("External Penetration Testing", runOpts{Bold: true, Color: colorNavy, SizeHalf: 40}), paraOpts{SpaceAfter: 60, Jc: "right"}))
	b.WriteString(para(run(datePlaceholder, runOpts{Color: colorNavy}), paraOpts{SpaceAfter: 480, Jc: "right"}))

	b.WriteString(logoImage(registry, goallsecureLogoPNG))
	return b.String()
}

// docxVersionInfo renders the standard revision-history table. The
// version/date/author cells are left as placeholders -- see
// datePlaceholder/versionPlaceholder -- since they're only actually
// assigned when the report is reviewed and finalized for delivery.
func docxVersionInfo() string {
	var b strings.Builder
	b.WriteString(sectionHeading(2, "Version Information"))
	rows := [][]tableCell{
		{{Text: "0.1"}, {Text: datePlaceholder}, {Text: "[Author Name]"}, {Text: "Draft Report"}},
		{{Text: versionPlaceholder}, {Text: datePlaceholder}, {Text: "[Author Name]"}, {Text: "Final Report"}},
	}
	b.WriteString(simpleTable([]string{"VERSION", "DATE", "AUTHOR", "COMMENTS"}, rows, []int{1500, 2000, 3000, 3010}))
	b.WriteString(emptyPara())
	return b.String()
}

// docxScopeOfTest renders the Scope of Test section, with the asset
// table populated from the scan's own discovered/configured assets
// rather than hand-typed per report.
func docxScopeOfTest(scan store.Scan, assets []store.Asset) string {
	var b strings.Builder
	b.WriteString(sectionHeading(2, "Scope of Test"))
	b.WriteString(bodyText("An external penetration test was performed utilizing the grey box test approach, which included:"))
	b.WriteString(para(run("Web application penetration testing", runOpts{}), paraOpts{Bullet: true, SpaceAfter: 60}))
	b.WriteString(bodyText("The following components were in scope of the assessment (including client and admin):"))

	rows := make([][]tableCell, 0, len(assets))
	if len(assets) == 0 {
		rows = append(rows, []tableCell{{Text: "1"}, {Text: "Web Application"}, {Text: scan.TargetDomain}})
	} else {
		for i, a := range assets {
			rows = append(rows, []tableCell{
				{Text: fmt.Sprintf("%d", i+1)},
				{Text: "Web Application"},
				{Text: a.Subdomain},
			})
		}
	}
	b.WriteString(simpleTable([]string{"SR. NO", "ASSET", "DOMAIN/FQDN/IP"}, rows, []int{1200, 3800, 4510}))
	b.WriteString(emptyPara())
	return b.String()
}

func docxOutOfScope(scan store.Scan) string {
	var b strings.Builder
	b.WriteString(sectionHeading(2, "Out of Scope"))
	target := scan.TargetDomain
	if target == "" {
		target = "the client"
	}
	b.WriteString(bodyText(fmt.Sprintf(
		"Due care was taken in order not to damage any property of %s, not to have an impact on live systems, or to interfere with daily business operations. Specifically, the following approaches were not in scope of the assessment; situations that would allow such proceedings were documented rather than exploited:",
		target)))
	b.WriteString(bulletList([]string{
		"Denial of Service attacks",
		"Tampering with information integrity",
		"Testing that would affect live users, customer data, or business operations",
	}))
	return b.String()
}

// docxExecutiveSummary is the one section built entirely from the scan's
// own findings rather than boilerplate -- the overall risk rating and
// the bulleted impact summary both come from what was actually found,
// not a fixed example list.
func docxExecutiveSummary(scan store.Scan, findings []store.Finding) string {
	var b strings.Builder
	b.WriteString(sectionHeading(2, "Summary"))
	target := scan.TargetDomain
	if target == "" {
		target = "the client"
	}
	b.WriteString(bodyText(fmt.Sprintf(
		"This report reflects the results of the grey box external penetration test of selected components of %s's application and infrastructure as highlighted in the scope of test.",
		target)))
	b.WriteString(bodyText("Most security controls were tested utilizing a set of automated tools combined with targeted manual tests following a standardized approach. Identified security issues were reviewed to eliminate false positives, prioritized according to business risk, and measures for their remediation have been proposed."))

	risk := overallRisk(findings)
	if len(findings) == 0 {
		b.WriteString(para(
			run("No security observations were confirmed during this assessment; the overall risk score of the environment in scope was identified as ", runOpts{})+
				run(severityLabel(risk), runOpts{Bold: true, Color: severityColor(risk)})+
				run(".", runOpts{}),
			paraOpts{SpaceAfter: 120}))
		return b.String()
	}
	b.WriteString(para(
		run("The overall risk score of the application(s) in scope was identified as ", runOpts{})+
			run(severityLabel(risk), runOpts{Bold: true, Color: severityColor(risk)})+
			run(".", runOpts{}),
		paraOpts{SpaceAfter: 120}))

	b.WriteString(bodyText("Below is a high-level summary of the issues that were identified during the assessment:"))
	count := 0
	for _, f := range findings {
		if count >= 8 {
			break
		}
		count++
		kb := lookupFindingKB(f.Source, f.Title, f.Severity)
		impact := firstNonEmpty(kb.SummaryIntro, kb.SummaryFallback)
		item := run(f.Title+" ", runOpts{Bold: true}) +
			run("("+severityLabel(f.Severity)+")", runOpts{Bold: true, Color: severityColor(f.Severity)}) +
			run(": "+firstSentence(impact), runOpts{})
		b.WriteString(para(item, paraOpts{Bullet: true, SpaceBefore: 60}))
	}
	return b.String()
}

func docxIntroduction(scan store.Scan) string {
	var b strings.Builder
	b.WriteString(sectionHeading(2, "Introduction"))
	b.WriteString(bodyText("GoAllSecure has conducted an external penetration test on the assets defined in \"Scope of Test\". The results of the assessment are covered in this document."))
	b.WriteString(bodyText(fmt.Sprintf("Actual security testing started on %s and was concluded on %s. The objective of the assessment was to pinpoint application security weaknesses and vulnerabilities, and to propose recommendations for their remediation.", datePlaceholder, datePlaceholder)))
	b.WriteString(bodyText("Issues were discovered using targeted manual security testing procedures backed up with tools that allow automation of certain tasks. The identified issues were evaluated and prioritized according to their relative risk, and measures for their remediation were proposed."))
	b.WriteString(bodyText("The proposed countermeasures to reduce risk for identified security issues are presented in this security assessment report."))
	return b.String()
}

func docxObjective() string {
	var b strings.Builder
	b.WriteString(sectionHeading(2, "Objective"))
	b.WriteString(bodyText("The aim of the assessment was to provide an independent and reliable opinion on the security of the application and infrastructure components. The assessment identifies weaknesses and vulnerabilities and quantifies their severity so they can be managed, addressed, and therefore help reduce the overall risk to the organization."))
	return b.String()
}

func docxSuccessCriteria() string {
	var b strings.Builder
	b.WriteString(sectionHeading(2, "Success Criteria"))
	b.WriteString(bodyText("The intent of the penetration test was to simulate a real-world attack situation with a goal of identifying how far an attacker may be able to penetrate the environment."))
	return b.String()
}

func docxReporting() string {
	var b strings.Builder
	b.WriteString(sectionHeading(2, "Reporting"))
	b.WriteString(bodyText("The client is regularly informed about status and progress of the assessment work. This regular status update consists of a summary of the overall progress and information about any issues interfering with the achievement of the assessment objective. In the case of imminent danger, the client is informed without delay so as to prevent damage."))
	b.WriteString(bodyText("The results of the assessment are documented and delivered in the form of this assessment report, containing an executive summary outlining the overall risk posture of the environment as well as key findings, a summary of the environment in scope, a description of the assessment methodology and the assessment work conducted, and a detailed list of findings and recommendations."))
	return b.String()
}

func docxStandards() string {
	var b strings.Builder
	b.WriteString(sectionHeading(2, "Standards"))
	b.WriteString(bodyText("Assurance work is conducted in accordance with the \"Information Technology Assurance Framework\" (ITAF), a recognized standard for conducting IT assurance issued by the \"Information Systems Audit and Control Association\" (ISACA). Industry standards for penetration testing are followed, specifically the \"Open-Source Security Testing Methodology Manual\" (OSSTMM) for the testing of infrastructure and the OWASP testing guide for verification of application controls."))
	return b.String()
}

func docxQualityAssurance() string {
	var b strings.Builder
	b.WriteString(sectionHeading(2, "Quality Assurance"))
	b.WriteString(bodyText("Planning fieldwork, as well as reporting, is led by experienced and certified experts only. The comprehensive quality assurance process is executed in parallel to the assurance phases, and the assigned quality manager checks the results of every single phase for completeness and accuracy before advancing to the next phase."))
	return b.String()
}

func docxCodeOfEthics() string {
	var b strings.Builder
	b.WriteString(sectionHeading(2, "Code of Ethics"))
	b.WriteString(bodyText("Assessors are expected to apply and uphold the following principles:"))
	b.WriteString(bulletList([]string{
		"Integrity: The integrity of auditors establishes trust and thus provides the basis for reliance on their judgment.",
		"Objectivity: Auditors exhibit the highest level of professional objectivity in gathering, evaluating, and communicating information about the activity or process being examined, and are not unduly influenced by their own interests or by others in forming judgments.",
		"Confidentiality: Auditors respect the value and ownership of information they receive and do not disclose information without appropriate authority unless there is a legal or professional obligation to do so.",
		"Competency: Auditors apply the knowledge, skills, and experience needed in the performance of audit services.",
	}))
	return b.String()
}

// testingApproach inspects the scan's scope for any configured
// authenticated-crawl credential (a login or a pre-authenticated session
// cookie) to report whether this engagement was grey box (credentialed)
// or black box (unauthenticated) -- rather than hard-coding one.
func testingApproach(scan store.Scan) string {
	if scan.ScopeJSON == "" {
		return "black box (unauthenticated)"
	}
	var probe struct {
		AuthCredentials   []json.RawMessage `json:"authCredentials"`
		CookieCredentials []json.RawMessage `json:"cookieCredentials"`
	}
	if err := json.Unmarshal([]byte(scan.ScopeJSON), &probe); err != nil {
		return "black box (unauthenticated)"
	}
	if len(probe.AuthCredentials) > 0 || len(probe.CookieCredentials) > 0 {
		return "grey box (credentialed)"
	}
	return "black box (unauthenticated)"
}

func docxTestingNarrative(scan store.Scan) string {
	var b strings.Builder
	b.WriteString(sectionHeading(2, "Testing Narrative"))
	b.WriteString(bodyText(fmt.Sprintf("All test cases were performed using a %s approach.", testingApproach(scan))))
	return b.String()
}

// docxContactList renders the standard project-team table. Names,
// specific titles, and certifications vary per engagement and are left
// as placeholders for whoever finalizes the report to fill in.
func docxContactList() string {
	var b strings.Builder
	b.WriteString(sectionHeading(2, "Contact List"))
	rows := [][]tableCell{
		{{Text: "[Name]"}, {Text: "Lead - Offensive Security Operations"}, {Text: "[Certifications]"}},
		{{Text: "[Name]"}, {Text: "Cyber Security Consultant"}, {Text: "[Certifications]"}},
	}
	b.WriteString(simpleTable([]string{"NAME", "TITLE", "CERTIFICATIONS"}, rows, []int{2500, 4000, 3010}))
	return b.String()
}

// severityBanner renders the big "{SEVERITY} RISK FINDINGS" banner the
// house template places once before each severity band's group of
// findings -- bold, un-styled (not a TOC entry), colored to match that
// severity, 20pt, the same treatment as "Overall Security Observations"
// just with the severity's own color instead of navy.
func severityBanner(severity string) string {
	return para(run(fmt.Sprintf("%s RISK FINDINGS", severityLabel(severity)), runOpts{Bold: true, Color: severityColor(severity), SizeHalf: 40}), paraOpts{SpaceAfter: 160, KeepNext: true})
}

// overallRisk mirrors the house template's "overall risk score of the
// environment" line: the single highest severity among the confirmed
// findings (critical if any exist, else high, and so on), as a lowercase
// severity key -- the caller renders it via severityLabel/severityColor,
// same as everywhere else a severity is displayed. Falls back to "info"
// (informational) when nothing ranked above the zero/unknown floor.
func overallRisk(findings []store.Finding) string {
	best := 0
	bestSev := "info"
	for _, f := range findings {
		if r := rank(f.Severity); r > best {
			best = r
			bestSev = strings.ToLower(f.Severity)
		}
	}
	return bestSev
}

// firstSentence trims a KB write-up down to its first sentence, for the
// one-line-per-finding executive summary bullet list.
// sentenceAbbreviations lists the periods firstSentence must NOT treat as
// a sentence end -- without this, a KB write-up like "...files/paths
// (e.g. missing security headers, ...)" truncates after "e." instead of
// at the real sentence boundary.
var sentenceAbbreviations = []string{"e.g.", "i.e.", "etc.", "vs."}

func firstSentence(s string) string {
	s = strings.TrimSpace(s)
	lower := strings.ToLower(s)

	// Mark every byte covered by an abbreviation occurrence (both of
	// "e.g."'s two periods included) so neither is mistaken for a
	// sentence-ending period below.
	inAbbrev := make([]bool, len(s))
	for _, a := range sentenceAbbreviations {
		for start := 0; ; {
			idx := strings.Index(lower[start:], a)
			if idx < 0 {
				break
			}
			idx += start
			for k := idx; k < idx+len(a); k++ {
				inAbbrev[k] = true
			}
			start = idx + len(a)
		}
	}

	for i, c := range s {
		if c == '\n' {
			return s[:i+1]
		}
		if c == '.' && !inAbbrev[i] {
			return s[:i+1]
		}
	}
	return s
}

// bigTitle renders a large, un-styled (not tagged with any pStyle,
// deliberately excluded from the TOC field) title -- the house
// template's own treatment for "Table of Contents" and "Overall Security
// Observations": bold, the template's deep navy, no outline level.
func bigTitle(text string, bold bool, sizeHalf int) string {
	return para(run(text, runOpts{Bold: bold, Color: colorHeadingNvy, SizeHalf: sizeHalf}), paraOpts{SpaceAfter: 160, KeepNext: true})
}

func docxIndex(findings []store.Finding) string {
	var b strings.Builder
	b.WriteString(bigTitle("Overall Security Observations", true, 40))
	if len(findings) == 0 {
		b.WriteString(bodyText("No findings were confirmed for this scan."))
		return b.String()
	}
	rows := make([][]tableCell, 0, len(findings))
	for _, f := range findings {
		rows = append(rows, []tableCell{
			{Text: f.Title, WidthDXA: 7260},
			{Text: severityLabel(f.Severity), Bold: true, Color: severityColor(f.Severity), WidthDXA: 2250, Center: true},
		})
	}
	b.WriteString(simpleTable([]string{"SECURITY OBSERVATIONS", "SEVERITY"}, rows, []int{7260, 2250}))
	return b.String()
}

// severitySummaryTable renders the per-severity-band combined summary
// table the house template places directly under each "{SEVERITY} RISK
// FINDINGS" banner (see severityBanner) -- one row per finding in that
// band, just the clean title and its effort to fix. Column widths
// (7182/1962 dxa) match the house template's own CRITICAL/MEDIUM/LOW
// RISK FINDINGS tables, distinct from the Overall Security Observations
// table's widths in docxIndex. Confirmation/exploited status is not
// repeated here -- it is conveyed once, per finding, via the STATUS
// column of the detail table in docxFinding.
func severitySummaryTable(findings []store.Finding) string {
	rows := make([][]tableCell, 0, len(findings))
	for _, f := range findings {
		rows = append(rows, []tableCell{
			{Text: f.Title, WidthDXA: 7182},
			{Text: effortToFix(f.Severity), Bold: true, WidthDXA: 1962, Center: true},
		})
	}
	return simpleTable([]string{"SECURITY OBSERVATIONS", "EFFORT TO FIX"}, rows, []int{7182, 1962})
}

func effortToFix(severity string) string {
	switch strings.ToLower(severity) {
	case "critical", "high":
		return "HIGH"
	case "medium":
		return "MEDIUM"
	default:
		return "LOW"
	}
}

func areaOfTesting(source string) string {
	s := strings.ToLower(source)
	switch {
	case strings.HasPrefix(s, "nmap") || strings.HasPrefix(s, "portscan") || strings.Contains(s, "hostheader"):
		return "NETWORK"
	case strings.HasPrefix(s, "graphql") || strings.HasPrefix(s, "apibola") || strings.HasPrefix(s, "apischema"):
		return "API"
	case strings.HasPrefix(s, "cloudstorage") || strings.Contains(s, "s3"):
		return "CLOUD"
	case strings.HasPrefix(s, "wpscan"):
		return "CMS"
	default:
		return "APPLICATION"
	}
}

func hostFromFinding(f store.Finding, fallback string) string {
	if f.URL != "" {
		if u, err := url.Parse(f.URL); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return fallback
}

// cvssLabel renders the vector alongside its computed base score and
// qualitative rating, e.g. "CVSS:3.0/AV:N/... (Base Score: 9.1 / CRITICAL)".
// Vectors the calculator can't parse (e.g. the KB's informational
// "N/A (...)" placeholders) are shown as-is.
func cvssLabel(vector string) string {
	score, err := BaseScore(vector)
	if err != nil {
		return vector
	}
	return fmt.Sprintf("%s  (Base Score: %.1f / %s)", vector, score, strings.ToUpper(SeverityForScore(score)))
}

func docxFinding(scan store.Scan, f store.Finding, screenshot []byte, registry *docxImageRegistry, findingIndex int) string {
	kb := lookupFindingKB(f.Source, f.Title, f.Severity)
	if strings.HasPrefix(f.Source, "nmap:") {
		kb = nmapKB(f)
	}
	// The class vector is representative; when its band disagrees with
	// the finding's own (context-aware) severity, the report would show a
	// LOW risk rating next to a MEDIUM CVSS score -- use a vector that
	// matches the rating instead.
	if score, err := BaseScore(kb.CVSSVector); err == nil && !strings.EqualFold(SeverityForScore(score), f.Severity) {
		kb.CVSSVector = severityCVSS(f.Severity)
	}
	host := hostFromFinding(f, scan.TargetDomain)

	var b strings.Builder

	b.WriteString(para(run(f.Title, runOpts{Bold: true, SizeHalf: 36}), paraOpts{SpaceAfter: 120, KeepNext: true}))

	status := "REPORTED"
	if f.Exploited {
		status = "VERIFIED"
	}
	b.WriteString(simpleTable([]string{"RISK RATING", "EFFORT TO FIX", "STATUS", "AREA OF TESTING"}, [][]tableCell{
		{
			{Text: severityLabel(f.Severity), Bold: true, Color: severityColor(f.Severity), WidthDXA: 2338, Center: true},
			{Text: effortToFix(f.Severity), Bold: true, WidthDXA: 2342, Center: true},
			{Text: status, Bold: true, WidthDXA: 2074, Center: true},
			{Text: areaOfTesting(f.Source), Bold: true, WidthDXA: 2602, Center: true},
		},
	}, []int{2338, 2342, 2074, 2602}))
	b.WriteString(emptyPara())

	b.WriteString(para(run("CVSS Score ", runOpts{Bold: true, Color: colorBlack, SizeHalf: 28}), paraOpts{SpaceAfter: 0, KeepNext: true}))
	b.WriteString(para(run(cvssLabel(kb.CVSSVector), runOpts{}), paraOpts{SpaceAfter: 120}))

	b.WriteString(para(run(affectedLabel(f), runOpts{Bold: true, Color: colorBlack, SizeHalf: 28}), paraOpts{SpaceAfter: 0, KeepNext: true}))
	affected := firstNonEmpty(f.URL, "https://"+host)
	if f.URL == "" && strings.HasPrefix(f.Source, "nmap:") {
		// A network service, not a web page: name host + port/service.
		affected = host
		if i := strings.LastIndex(f.Title, " ["); i > 0 && strings.HasSuffix(f.Title, "]") {
			affected = host + " -- " + f.Title[i+2:len(f.Title)-1]
		} else if p := FindingPort(f); p > 0 {
			affected = fmt.Sprintf("%s:%d/tcp", host, p)
		}
	}
	b.WriteString(para(run(affected, runOpts{}), paraOpts{Bullet: true, SpaceAfter: 120}))

	b.WriteString(heading("Summary", colorBlack, 0))
	summary := f.Description
	if strings.HasPrefix(f.Source, "nmap:") {
		summary = portscan.SummaryFrom(f.Description)
	}
	if summary == "" {
		summary = kb.SummaryFallback
	}
	if kb.SummaryIntro != "" {
		summary = kb.SummaryIntro + "\n\n" + summary
	}
	b.WriteString(bodyText(summary))

	b.WriteString(heading("Proof of Concept", colorBlack, 0))
	steps := kb.PoCSteps
	if len(steps) == 0 {
		steps = []string{"Send the request described above to the affected endpoint.", "Observe the response confirming the vulnerable behaviour described in the summary."}
	}
	rendered := make([]string, 0, len(steps))
	for _, s := range steps {
		rendered = append(rendered, expandPoCTemplate(s, f, host))
	}
	b.WriteString(numberedList(rendered, numberedListNumID(findingIndex)))
	if f.Evidence != "" {
		b.WriteString(para(run("Captured evidence:", runOpts{Color: colorBlack}), paraOpts{SpaceBefore: 120, SpaceAfter: 60, KeepNext: true}))
		b.WriteString(evidenceBox(f.Evidence))
	}
	if len(screenshot) > 0 {
		caption := "Evidence captured in a headless browser during the assessment:"
		if f.Exploited {
			caption = "Proof of exploitation (captured in a real browser):"
		}
		b.WriteString(para(run(caption, runOpts{Color: colorBlack, Italic: true}), paraOpts{SpaceBefore: 120, SpaceAfter: 60, KeepNext: true}))
		b.WriteString(screenshotImage(registry, screenshot))
	} else {
		b.WriteString(screenshotPlaceholder())
	}

	b.WriteString(heading("Corrective control", colorBlack, 0))
	b.WriteString(bulletList(kb.Corrective))

	b.WriteString(heading("Detective control", colorBlack, 0))
	b.WriteString(bulletList(kb.Detective))

	b.WriteString(heading("References", colorBlack, 0))
	b.WriteString(bulletList(kb.References))

	return b.String()
}

func expandPoCTemplate(tmpl string, f store.Finding, host string) string {
	r := strings.NewReplacer(
		"{{url}}", firstNonEmpty(f.URL, "https://"+host),
		"{{host}}", host,
		"{{title}}", f.Title,
	)
	return r.Replace(tmpl)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// docxAppendixA, docxAppendixB, and docxAppendixC render the three
// standard appendices (review methodology, tools utilized, and the
// CVSS-based vulnerability-rating legend) that close out the house
// report template -- static, class-level methodology content that holds
// across engagements rather than anything specific to this scan.
func docxAppendixA() string {
	var b strings.Builder
	b.WriteString(sectionHeading(1, "Appendix A: Review Methodology"))
	b.WriteString(bodyText("The test categories described in the following list (based on the OWASP Testing Guide) are assessed during the testing phase. The following steps were conducted to deliver an independent and professional opinion in regard to the effectiveness and adequacy of the security controls of the information systems:"))
	b.WriteString(bulletList([]string{
		"Identification of threats and potential attack surface",
		"Evaluation of current security posture",
		"Evaluation and prioritization of the identified weaknesses and vulnerabilities",
		"Penetration of systems to demonstrate potential impact to confidentiality, integrity, and availability",
		"Determination and reporting of appropriate measures to eliminate or minimize risk",
	}))
	rows := [][]tableCell{
		{{Text: "Authentication Mechanisms"}, {Text: "Determine whether any authenticated content exists within the site. Assuming some are found, assess the strength of the authentication mechanism in use and attempt to bypass it -- user enumeration, default or guessable passwords, brute-forcing, and client password caching."}},
		{{Text: "Authorisation Issues"}, {Text: "Evaluate whether the authorisation scheme adequately protects access to files and objects -- directory/path traversal, cookie modification, requesting hidden objects with guessable names, canonicalization attacks, privilege escalation, and SQL injection."}},
		{{Text: "Data Validation"}, {Text: "Ensures the integrity of information used by the application by injecting unexpected data into each function -- cross-site scripting, SQL/LDAP/ORM/XML/SSI/XPath/IMAP/SMTP injection, code injection, OS commanding, overflow testing, and format strings."}},
		{{Text: "Session Management"}, {Text: "Review the techniques used to manage sessions -- cookies, URL rewriting, session identifiers and lifetime -- including session ID prediction/brute-forcing, session fixation, CSRF, session timeouts, and token spoofing."}},
		{{Text: "Auditing and Logging"}, {Text: "Assess whether logs form a complete, accurate record of actions performed against the system and data, the mechanisms preventing their modification/deletion, and the incident response process around adverse events."}},
		{{Text: "Error Condition Handling"}, {Text: "Assess how the application handles faults and error conditions -- unrecognised input, unsupported file extensions, tampered URLs, and unauthorised navigation between parts of the site."}},
		{{Text: "Exception Management"}, {Text: "Evaluate whether the application captures and tracks erroneous events, and whether it audits exception anomalies to enable monitoring and logging of these events."}},
		{{Text: "Cryptography"}, {Text: "Evaluate the effectiveness/suitability of cryptographic technologies in place between client and server or between entities in the system, both in transport and at rest."}},
		{{Text: "Data Connectivity"}, {Text: "Review the nature of connections between the front-end and backend databases and the security implications, including SQL injection via modified input variables."}},
		{{Text: "Management Interface"}, {Text: "Determine whether a remote management interface exists (web server administration, content management, network/system management) and the security implications this may have."}},
		{{Text: "Client Issues"}, {Text: "Assess the exposure of web clients to attack by manipulating server-side code -- active content attacks, cross-site scripting, client-side caching, and cookie manipulation."}},
		{{Text: "Business Logic"}, {Text: "Evaluate the application's workflows and business rules for flaws that allow actions outside those workflows, providing a vector for system or data compromise."}},
	}
	b.WriteString(simpleTable([]string{"COMPONENT", "DESCRIPTION"}, rows, []int{2500, 7010}))
	return b.String()
}

func docxAppendixB() string {
	var b strings.Builder
	b.WriteString(sectionHeading(1, "Appendix B: Tools Utilized"))
	b.WriteString(bodyText("GoAllSecure uses a suite of tools during the execution of a security review, including in-house developed, commercial, and best-of-breed open-source tools. This avoids reliance on any one class of tool and ensures that results are verified and cross-referenced whilst minimizing false positives and negatives, backed by an in-house automation platform used to drive and coordinate this assessment's reconnaissance, fuzzing, and exploitation-confirmation steps."))
	rows := [][]tableCell{
		{{Text: "Port Scanning / Network Mapping"}, {Text: "Nmap, Hping, Yapscan"}},
		{{Text: "Enumeration"}, {Text: "Snmpwalk, Enum, DumpSec, Enum4linux, Nmap, RPC Tools"}},
		{{Text: "CGI Scanner"}, {Text: "N-Stealth, Nikto"}},
		{{Text: "OSINT / Client-side Exploitation"}, {Text: "Datasploit, Browser Exploitation Framework (BeEF), Social Engineering Toolkit (SET), Metasploit"}},
		{{Text: "Vulnerability Scanners"}, {Text: "Nessus, Nuclei"}},
		{{Text: "Penetration Testing Suite"}, {Text: "Metasploit and assorted public and private exploit code"}},
		{{Text: "Password Crackers"}, {Text: "Hashcat, THC-Hydra, John the Ripper, Medusa"}},
		{{Text: "Packet Sniffers / Packet Crafting"}, {Text: "Wireshark, TCP Dump, Scapy"}},
		{{Text: "Web Application Assessments"}, {Text: "OWASP ZAP Proxy, Burp Suite Professional, sqlmap, wget, curl"}},
	}
	b.WriteString(simpleTable([]string{"CLASS OF TOOL", "TOOLS USED"}, rows, []int{3500, 6010}))
	return b.String()
}

func docxAppendixC() string {
	var b strings.Builder
	b.WriteString(sectionHeading(1, "Appendix C: Vulnerability Rating"))
	b.WriteString(bodyText("The severity levels used in the findings section to categorize the impact and exploitability of vulnerabilities adhere to the Common Vulnerability Scoring System Version 3 (CVSS v3). Reports use the base score composed of the type of access, the access complexity, and the required level of authentication to exploit a vulnerability, as well as the related impact on confidentiality, integrity, and availability. The score ranges from 0 to 10 and is normalized into critical, high, medium, low, and informational severity levels; the exact vector used to calculate each score is also provided for transparency."))
	rows := [][]tableCell{
		{{Text: "CRITICAL", Bold: true, Color: colorCritical}, {Text: "CVSS v3 Base Score 9.0-10. Exploitation is trivial. Complete loss of confidentiality, integrity, and availability. Immediate remediation is business critical."}},
		{{Text: "HIGH", Bold: true, Color: colorHigh}, {Text: "CVSS v3 Base Score 7.0-8.9. Exploitation is nearly trivial. Complete loss of at least one of C, I, or A. Remediation is business critical."}},
		{{Text: "MEDIUM", Bold: true, Color: "A15C00"}, {Text: "CVSS v3 Base Score 4.0-6.9. Exploitation possible and common, requires skill. Serious impact on CIA. Corrective actions required within a reasonable timeframe."}},
		{{Text: "LOW", Bold: true, Color: "4A6A00"}, {Text: "CVSS v3 Base Score 0.1-3.9. Exploitation possible but difficult and unlikely. Measurable impact on CIA. Corrective actions are nice to have."}},
		{{Text: "INFORMATIONAL", Bold: true, Color: colorInfo}, {Text: "No actual vulnerability has been identified, but there is some information that might be of interest."}},
	}
	b.WriteString(simpleTable([]string{"RATING", "DEFINITION"}, rows, []int{2000, 7510}))
	b.WriteString(emptyPara())
	b.WriteString(bodyText("Summarized, the CVSS vector is built upon the following metrics:"))
	b.WriteString(bulletList([]string{
		"Attack Vector (AV): the required source of attack in order to exploit a vulnerability -- Network (N), Adjacent (A), Local (L), or Physical (P).",
		"Attack Complexity (AC): the conditions beyond the attacker's control that must exist to exploit the vulnerability -- Low (L) or High (H).",
		"Privileges Required (PR) / User Interaction (UI): the level of access/interaction needed before the vulnerability can be exploited.",
		"Confidentiality (C), Integrity (I), Availability (A): the impact on each, described as None (N), Low (L), or High (H).",
	}))
	return b.String()
}

// nmapKB builds the write-up for an nmap script finding from the finding
// itself: portscan.Present already wrote script-specific remediation and
// the script's own references into the description, so the generic
// "portscan" class entry (one text for every port and script) is only
// the fallback.
func nmapKB(f store.Finding) kbEntry {
	kb := lookupKB("portscan", f.Severity)
	kb.SummaryIntro = ""
	kb.CVSSVector = severityCVSS(f.Severity)
	script := strings.TrimPrefix(f.Source, "nmap:")
	if r := portscan.RemediationFrom(f.Description); len(r) > 0 {
		kb.Corrective = r
	}
	kb.PoCSteps = []string{
		"Run the nmap NSE script \"" + script + "\" against the affected port (the exact command is shown in the captured evidence below).",
		"Observe the script output reproduced in the evidence, which reports the condition described in the summary.",
	}
	kb.Detective = []string{
		"Re-run `nmap -sV -p <port> --script " + script + " <host>` after remediation and include it in recurring external scans so a regression is caught.",
		"Alert on new or changed listening services on internet-facing hosts (external attack-surface monitoring).",
		"Monitor the affected service's logs for repeated connection attempts or protocol downgrade/handshake anomalies from untrusted sources.",
	}
	refs := []string{"https://nmap.org/nsedoc/scripts/" + script + ".html"}
	seen := map[string]bool{refs[0]: true}
	for _, c := range cveIDs(f.Description) {
		u := "https://nvd.nist.gov/vuln/detail/" + c
		if !seen[u] && len(refs) < 12 {
			seen[u] = true
			refs = append(refs, u)
		}
	}
	for _, r := range portscan.ReferencesFrom(f.Description) {
		if !seen[r] {
			seen[r] = true
			refs = append(refs, r)
		}
	}
	kb.References = refs
	return kb
}

func cveIDs(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\n' || r == ',' || r == '\t' }) {
		if strings.HasPrefix(f, "CVE-") && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

// severityCVSS is a representative vector for a severity (used for nmap
// findings, which carry no vector, and wherever a class vector disagrees
// with the finding's own rating), so the shown base score always
// agrees with the reported risk rating.
func severityCVSS(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	case "high":
		return "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
	case "medium":
		return "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
	case "low":
		return "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"
	}
	return "N/A (informational)"
}

// docxNetworkServices renders the "Network Services" section: one table
// per host with every open port nmap found, its service/version, a short
// exposure note, and the findings filed against that port.
func docxNetworkServices(assets []store.Asset, findings []store.Finding) string {
	var b strings.Builder
	wrote := false
	for _, a := range assets {
		ports := portscan.ParsePortsJSON(a.PortsJSON)
		if len(ports) == 0 {
			continue
		}
		if !wrote {
			b.WriteString(sectionHeading(2, "Network Services"))
			b.WriteString(bodyText("A full TCP port scan (all 65,535 ports) with service/version detection and nmap vulnerability scripts was run against each in-scope host. The open ports, the service identified on each, and the findings raised against it are listed below."))
			wrote = true
		}
		b.WriteString(para(run(fmt.Sprintf("%s (%s) -- %d open ports", a.Subdomain, a.ResolvedIPs, len(ports)), runOpts{Bold: true}), paraOpts{SpaceBefore: 120, SpaceAfter: 60, KeepNext: true}))
		byPort := PortFindings(findings, a.ID)
		rows := make([][]tableCell, 0, len(ports))
		for _, p := range ports {
			obs := portscan.ExposureNote(p)
			var fl []string
			for _, f := range byPort[p.Port] {
				fl = append(fl, severityLabel(f.Severity)+": "+StripPortSuffix(f.Title))
			}
			if len(fl) > 0 {
				if obs != "" {
					obs += "\n"
				}
				obs += strings.Join(fl, "\n")
			}
			if obs == "" {
				obs = "-"
			}
			prod := strings.TrimSpace(p.Product + " " + p.Version)
			if prod == "" {
				prod = "-"
			}
			rows = append(rows, []tableCell{
				{Text: portscan.PortLabel(p.Port, p.Protocol), WidthDXA: 1300},
				{Text: p.Service, WidthDXA: 1500},
				{Text: prod, WidthDXA: 2700},
				{Text: obs, WidthDXA: 4010},
			})
		}
		b.WriteString(simpleTable([]string{"PORT", "SERVICE", "PRODUCT / VERSION", "OBSERVATIONS / FINDINGS"}, rows, []int{1300, 1500, 2700, 4010}))
		b.WriteString(emptyPara())
	}
	return b.String()
}

func affectedLabel(f store.Finding) string {
	if f.URL == "" && strings.HasPrefix(f.Source, "nmap:") {
		return "Affected Service"
	}
	return "Affected URL"
}
