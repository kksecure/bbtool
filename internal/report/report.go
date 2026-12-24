// Package report aggregates a scan's assets and findings into a
// deduplicated, severity-sorted Markdown or HTML report.
package report

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"bbtool/internal/modules/portscan"
	"bbtool/internal/store"
)

var severityRank = map[string]int{
	"critical": 5,
	"high":     4,
	"medium":   3,
	"low":      2,
	"info":     1,
	"unknown":  0,
}

func rank(sev string) int {
	if r, ok := severityRank[strings.ToLower(sev)]; ok {
		return r
	}
	return 0
}

// Dedupe collapses findings that share the same title, severity, and
// URL (e.g. the same header check firing on a redirected vs. final URL)
// into one entry, and returns findings sorted by descending severity.
func Dedupe(findings []store.Finding) []store.Finding {
	seen := make(map[string]bool)
	out := make([]store.Finding, 0, len(findings))
	for _, f := range findings {
		key := strings.ToLower(f.Title) + "|" + strings.ToLower(f.Severity) + "|" + strings.ToLower(f.URL)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return rank(out[i].Severity) > rank(out[j].Severity)
	})
	return out
}

func severityCounts(findings []store.Finding) map[string]int {
	counts := map[string]int{}
	for _, f := range findings {
		counts[strings.ToLower(f.Severity)]++
	}
	return counts
}

func exploitedCount(findings []store.Finding) int {
	n := 0
	for _, f := range findings {
		if f.Exploited {
			n++
		}
	}
	return n
}

// Markdown renders a full report for a completed (or in-progress) scan.
// screenshots (keyed by finding id) is optional real proof-of-
// execution evidence -- embedded inline as a base64 data URI, so the
// report is a single self-contained file with no separate image
// attachments to keep track of.
func Markdown(scan store.Scan, assets []store.Asset, findings []store.Finding, screenshots map[int64][]byte) string {
	deduped := Dedupe(findings)
	counts := severityCounts(deduped)

	var b strings.Builder
	fmt.Fprintf(&b, "# Security Assessment Report: %s\n\n", scan.TargetDomain)
	fmt.Fprintf(&b, "**Scan ID:** %s  \n", scan.ID)
	fmt.Fprintf(&b, "**Status:** %s  \n", scan.Status)
	fmt.Fprintf(&b, "**Started:** %s  \n", scan.CreatedAt.Format(time.RFC1123))
	if scan.CompletedAt != nil {
		fmt.Fprintf(&b, "**Completed:** %s  \n", scan.CompletedAt.Format(time.RFC1123))
	}
	b.WriteString("## Summary\n\n")
	fmt.Fprintf(&b, "- Assets discovered: **%d**\n", len(assets))
	live := 0
	for _, a := range assets {
		if a.HTTPStatus > 0 {
			live++
		}
	}
	fmt.Fprintf(&b, "- Live hosts: **%d**\n", live)
	fmt.Fprintf(&b, "- Findings: **%d** (critical: %d, high: %d, medium: %d, low: %d, info: %d)\n",
		len(deduped), counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"])
	if n := exploitedCount(deduped); n > 0 {
		fmt.Fprintf(&b, "- **Confirmed exploited: %d** -- actively verified, not just pattern-matched\n\n", n)
	} else {
		b.WriteString("\n")
	}

	b.WriteString("## Assets\n\n")
	b.WriteString("| Host | IPs | HTTP Status | Title | Technologies |\n")
	b.WriteString("|---|---|---|---|---|\n")
	for _, a := range assets {
		status := "-"
		if a.HTTPStatus > 0 {
			status = fmt.Sprintf("%d", a.HTTPStatus)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", a.Subdomain, a.ResolvedIPs, status, a.Title, reportTech(a))
	}
	b.WriteString("\n")

	for _, a := range assets {
		ports := portscan.ParsePortsJSON(a.PortsJSON)
		if len(ports) == 0 {
			continue
		}
		byPort := PortFindings(findings, a.ID)
		fmt.Fprintf(&b, "## Open Ports & Services: %s (%s)\n\n", a.Subdomain, a.ResolvedIPs)
		b.WriteString("| Port | Service | Product / Version | Observations / Findings |\n|---|---|---|---|\n")
		for _, p := range ports {
			obs := portObservations(p, byPort[p.Port])
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", portscan.PortLabel(p.Port, p.Protocol), p.Service,
				dashIfEmpty(strings.TrimSpace(p.Product+" "+p.Version)), strings.Join(obs, "<br>"))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Findings\n\n")
	if len(deduped) == 0 {
		b.WriteString("No findings were confirmed for this scan.\n\n")
	}
	for i, f := range deduped {
		if f.Exploited {
			fmt.Fprintf(&b, "### %d. %s -- **[CONFIRMED EXPLOITED]**\n\n", i+1, f.Title)
		} else {
			fmt.Fprintf(&b, "### %d. %s\n\n", i+1, f.Title)
		}
		fmt.Fprintf(&b, "- **Severity:** %s\n", strings.ToUpper(f.Severity))
		fmt.Fprintf(&b, "- **Source:** %s\n", f.Source)
		if f.Exploited {
			fmt.Fprintf(&b, "- **Exploited:** Yes -- this was actively verified, not just pattern-matched.\n")
		}
		if f.URL != "" {
			fmt.Fprintf(&b, "- **URL:** %s\n", f.URL)
		}
		if f.Description != "" {
			fmt.Fprintf(&b, "\n%s\n", f.Description)
		}
		if f.Evidence != "" {
			fmt.Fprintf(&b, "\n**Evidence:**\n```\n%s\n```\n", f.Evidence)
		}
		if shot := screenshots[f.ID]; len(shot) > 0 {
			fmt.Fprintf(&b, "\n**%s:**\n\n![screenshot](data:image/png;base64,%s)\n", screenshotCaption(f), base64.StdEncoding.EncodeToString(shot))
		}
		b.WriteString("\n")
	}

	return b.String()
}

// HTML renders the same report as a minimal, dependency-free HTML page.
// screenshots is the same optional proof-of-execution evidence
// Markdown accepts -- see its own doc comment.
func HTML(scan store.Scan, assets []store.Asset, findings []store.Finding, screenshots map[int64][]byte) string {
	deduped := Dedupe(findings)
	counts := severityCounts(deduped)

	esc := html.EscapeString
	var b strings.Builder
	b.WriteString("<!doctype html><html><head><meta charset=\"utf-8\">")
	fmt.Fprintf(&b, "<title>Security Report - %s</title>", esc(scan.TargetDomain))
	b.WriteString(`<style>
body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#1a1a1a}
table{border-collapse:collapse;width:100%;margin:1rem 0}
th,td{border:1px solid #ddd;padding:6px 10px;text-align:left;font-size:14px}
th{background:#f4f4f4}
.sev-critical{color:#7a0916;font-weight:700}
.sev-high{color:#b3261e;font-weight:700}
.sev-medium{color:#a15c00}
.sev-low{color:#4a6a00}
.sev-info{color:#555}
.finding{border:1px solid #ddd;border-radius:6px;padding:12px 16px;margin:12px 0}
.finding.exploited{border:2px solid #b3061e;background:#fff5f6;box-shadow:0 0 0 3px rgba(179,6,30,0.08)}
.exploited-badge{display:inline-block;background:#b3061e;color:#fff;font-weight:700;font-size:12px;letter-spacing:0.04em;padding:2px 8px;border-radius:4px;margin-left:8px;vertical-align:middle}
code,pre{background:#f6f6f6;padding:2px 4px;border-radius:4px}
pre{padding:10px;overflow-x:auto;white-space:pre-wrap;word-break:break-word}
.desc{white-space:pre-wrap}
.ports td:first-child{white-space:nowrap;font-family:Consolas,monospace}
</style></head><body>`)

	fmt.Fprintf(&b, "<h1>Security Assessment Report: %s</h1>", esc(scan.TargetDomain))
	fmt.Fprintf(&b, "<p><b>Scan ID:</b> %s<br><b>Status:</b> %s<br><b>Started:</b> %s", esc(scan.ID), esc(scan.Status), esc(scan.CreatedAt.Format(time.RFC1123)))
	if scan.CompletedAt != nil {
		fmt.Fprintf(&b, "<br><b>Completed:</b> %s", esc(scan.CompletedAt.Format(time.RFC1123)))
	}
	b.WriteString("</p>")

	live := 0
	for _, a := range assets {
		if a.HTTPStatus > 0 {
			live++
		}
	}
	exploited := exploitedCount(deduped)
	exploitedLI := ""
	if exploited > 0 {
		exploitedLI = fmt.Sprintf(`<li><span class="exploited-badge">%d CONFIRMED EXPLOITED</span> -- actively verified, not just pattern-matched</li>`, exploited)
	}
	fmt.Fprintf(&b, "<h2>Summary</h2><ul><li>Assets discovered: <b>%d</b></li><li>Live hosts: <b>%d</b></li>"+
		"<li>Findings: <b>%d</b> (critical: %d, high: %d, medium: %d, low: %d, info: %d)</li>%s</ul>",
		len(assets), live, len(deduped), counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"], exploitedLI)

	b.WriteString("<h2>Assets</h2><table><tr><th>Host</th><th>IPs</th><th>HTTP Status</th><th>Title</th><th>Technologies</th></tr>")
	for _, a := range assets {
		status := "-"
		if a.HTTPStatus > 0 {
			status = fmt.Sprintf("%d", a.HTTPStatus)
		}
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
			esc(a.Subdomain), esc(a.ResolvedIPs), esc(status), esc(a.Title), esc(reportTech(a)))
	}
	b.WriteString("</table>")

	for _, a := range assets {
		ports := portscan.ParsePortsJSON(a.PortsJSON)
		if len(ports) == 0 {
			continue
		}
		byPort := PortFindings(findings, a.ID)
		fmt.Fprintf(&b, "<h2>Open Ports &amp; Services: %s (%s)</h2>", esc(a.Subdomain), esc(a.ResolvedIPs))
		b.WriteString(`<table class="ports"><tr><th>Port</th><th>Service</th><th>Product / Version</th><th>Observations / Findings</th></tr>`)
		for _, p := range ports {
			obs := portObservations(p, byPort[p.Port])
			for i := range obs {
				obs[i] = esc(obs[i])
			}
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>", esc(portscan.PortLabel(p.Port, p.Protocol)), esc(p.Service),
				esc(dashIfEmpty(strings.TrimSpace(p.Product+" "+p.Version))), strings.Join(obs, "<br>"))
		}
		b.WriteString("</table>")
	}

	b.WriteString("<h2>Findings</h2>")
	if len(deduped) == 0 {
		b.WriteString("<p>No findings were confirmed for this scan.</p>")
	}
	for i, f := range deduped {
		divClass := "finding"
		badge := ""
		if f.Exploited {
			divClass = "finding exploited"
			badge = `<span class="exploited-badge">CONFIRMED EXPLOITED</span>`
		}
		fmt.Fprintf(&b, `<div class="%s"><h3>%d. %s%s</h3><p><span class="sev-%s">%s</span> &middot; source: %s`,
			divClass, i+1, esc(f.Title), badge, esc(strings.ToLower(f.Severity)), esc(strings.ToUpper(f.Severity)), esc(f.Source))
		if f.URL != "" {
			fmt.Fprintf(&b, ` &middot; <a href="%s">%s</a>`, esc(f.URL), esc(f.URL))
		}
		b.WriteString("</p>")
		if f.Description != "" {
			fmt.Fprintf(&b, "<p class=\"desc\">%s</p>", esc(f.Description))
		}
		if f.Evidence != "" {
			fmt.Fprintf(&b, "<pre>%s</pre>", esc(f.Evidence))
		}
		if shot := screenshots[f.ID]; len(shot) > 0 {
			fmt.Fprintf(&b, "<p><b>%s:</b></p><img src=\"data:image/png;base64,%s\" style=\"max-width:100%%;border:1px solid #ddd;border-radius:6px\">", esc(screenshotCaption(f)), base64.StdEncoding.EncodeToString(shot))
		}
		b.WriteString("</div>")
	}

	b.WriteString("</body></html>")
	return b.String()
}

// reportTech renders an asset's full fingerprint, versions included
// ("Next.js 14.2.3, nginx 1.25.3"), falling back to the bare-name list
// for scans recorded before tech_detail_json existed.
func reportTech(a store.Asset) string {
	var detail []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal([]byte(a.TechDetailJSON), &detail) == nil && len(detail) > 0 {
		parts := make([]string, 0, len(detail))
		for _, t := range detail {
			if t.Version != "" {
				parts = append(parts, t.Name+" "+t.Version)
			} else {
				parts = append(parts, t.Name)
			}
		}
		return strings.Join(parts, ", ")
	}
	var names []string
	if json.Unmarshal([]byte(a.TechJSON), &names) == nil {
		return strings.Join(names, ", ")
	}
	return a.TechJSON
}

var (
	portTitleRe  = regexp.MustCompile(`\[(\d+)/(?:tcp|udp)\b[^\]]*\]\s*$`)
	legacyPortRe = regexp.MustCompile(`\(port (\d+)\)\s*$`)
)

// FindingPort returns the port an nmap finding was filed against (from
// its "[21/tcp ftp]" title suffix, or the older "(port 21)" form), or 0.
func FindingPort(f store.Finding) int {
	if !strings.HasPrefix(f.Source, "nmap:") {
		return 0
	}
	for _, re := range []*regexp.Regexp{portTitleRe, legacyPortRe} {
		if m := re.FindStringSubmatch(f.Title); m != nil {
			n, _ := strconv.Atoi(m[1])
			return n
		}
	}
	return 0
}

// PortFindings groups an asset's nmap findings by port.
func PortFindings(findings []store.Finding, assetID int64) map[int][]store.Finding {
	out := map[int][]store.Finding{}
	for _, f := range findings {
		if f.AssetID != nil && *f.AssetID != assetID {
			continue
		}
		if p := FindingPort(f); p > 0 {
			out[p] = append(out[p], f)
		}
	}
	for p := range out {
		fs := out[p]
		sort.SliceStable(fs, func(i, j int) bool { return rank(fs[i].Severity) > rank(fs[j].Severity) })
	}
	return out
}

// StripPortSuffix drops the trailing "[21/tcp ftp ...]" from a title
// (redundant inside a per-port table).
func StripPortSuffix(title string) string {
	if loc := portTitleRe.FindStringIndex(title); loc != nil {
		return strings.TrimSpace(title[:loc[0]])
	}
	if loc := legacyPortRe.FindStringIndex(title); loc != nil {
		return strings.TrimSpace(title[:loc[0]])
	}
	return title
}

func portObservations(p portscan.Port, fs []store.Finding) []string {
	var obs []string
	if n := portscan.ExposureNote(p); n != "" {
		obs = append(obs, n)
	}
	for _, f := range fs {
		obs = append(obs, strings.ToUpper(f.Severity)+": "+StripPortSuffix(f.Title))
	}
	if len(obs) == 0 {
		obs = []string{"-"}
	}
	return obs
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func screenshotCaption(f store.Finding) string {
	if f.Exploited {
		return "Proof of exploitation (captured in a real browser)"
	}
	return "Evidence (captured in a headless browser during the assessment)"
}
