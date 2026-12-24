// Package portscan wraps nmap to enumerate open ports, services, and
// versions for a host, plus flag suspected vulnerabilities via nmap's
// "vuln" NSE script category.
package portscan

import (
	"bufio"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
)

// ErrNotInstalled is returned when the nmap binary isn't on PATH.
var ErrNotInstalled = fmt.Errorf("nmap: binary not found on PATH")

// Available reports whether the nmap binary is installed.
func Available() bool {
	_, err := exec.LookPath("nmap")
	return err == nil
}

// Port describes a single open port found on a host.
type Port struct {
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"`
	Service   string `json:"service"`
	Product   string `json:"product"`
	Version   string `json:"version"`
	ExtraInfo string `json:"extraInfo"`
	// Tunnel is "ssl" when nmap's service detection found the service
	// wrapped in TLS (e.g. https reported as service "http" + tunnel
	// "ssl"). Empty for plaintext services and for scans recorded before
	// this field existed.
	Tunnel string `json:"tunnel,omitempty"`
}

// VulnHit is a single nmap "vuln" category NSE script result. Port is 0
// for host-level scripts.
type VulnHit struct {
	Port     int
	ScriptID string
	Output   string
}

// Result is everything learned about one target from a single nmap run.
type Result struct {
	Ports []Port
	Vulns []VulnHit
}

// Scan runs `nmap -sT -sC -sV -p- -Pn --script vuln` against target
// (hostname or IP) and returns discovered open ports/services and any
// vuln-script hits. This is a full 65535-port scan with version
// detection and vulnerability scripts -- it can legitimately take many
// minutes per host.
//
// -sT (TCP connect scan) is used instead of the default SYN scan (-sS)
// because -sS requires raw-socket/Npcap admin privileges that aren't
// always available (notably on Windows without an elevated prompt and a
// proper capture driver); -sT works everywhere at the cost of being
// slightly slower and less stealthy, which doesn't matter for authorized
// testing.
//
// onProgress, if non-nil, is called with every line nmap writes to
// either stdout or stderr as the scan runs -- port discoveries, phase
// transitions ("Completed SYN Stealth Scan..."), periodic
// --stats-every percentage/ETA updates, and the final human-readable
// per-host report -- so callers can show nmap's real live output
// instead of a synthetic summary.
func Scan(ctx context.Context, target string, onProgress func(string)) (Result, error) {
	if !Available() {
		return Result{}, ErrNotInstalled
	}

	tmp, err := os.CreateTemp("", "bbtool-nmap-*.xml")
	if err != nil {
		return Result{}, fmt.Errorf("nmap: creating output file: %w", err)
	}
	tmpPath := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpPath)

	cmd := exec.CommandContext(ctx, "nmap",
		"-sT", "-sC", "-sV", "-p-", "-Pn", "-v",
		"--script", "vuln",
		"--stats-every", "5s",
		// Per-SCRIPT timeout -- the guard that was missing. A single NSE
		// "vuln" script can wedge on a slow/filtered service (an http-*
		// script against an unresponsive web port, an ssl-* handshake that
		// never completes) and hang the ENTIRE Script Scan phase at ~99%
		// with nmap's ETC frozen at "0:00:01 remaining" -- confirmed live
		// 2026-11-18 on 128.140.50.207, "Active NSE Script Threads: 1
		// (1 waiting)" for 14+ minutes. --host-timeout alone does NOT help
		// here: it bounds the whole host, so one stuck script would run for
		// the full 3h below before nmap gives up. --script-timeout bounds
		// each script individually, so a hung one is killed and nmap
		// finalizes the host instead of stalling near 100%. Generous enough
		// (4m) that a legitimately slow-but-progressing script is never cut
		// short; a real vuln script finishes in seconds to a minute or two.
		"--script-timeout", "4m",
		// nmap's own per-target escape hatch: a full 65535-port + vuln-
		// script scan against a firewalled/filtering host can otherwise
		// hang effectively forever (nmap keeps retrying filtered ports),
		// and portScanConcurrency is only 2 -- two such hosts would
		// permanently occupy both pool slots and starve every other
		// target queued behind them. Generous on purpose: this only
		// guards against a genuine hang, never trims a real scan. Outer
		// backstop to the per-script timeout above.
		"--host-timeout", "3h",
		"-oX", tmpPath,
		target,
	)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return Result{}, fmt.Errorf("nmap: stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return Result{}, fmt.Errorf("nmap: stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return Result{}, fmt.Errorf("nmap: start: %w", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); streamOutput(stdout, onProgress) }()
	go func() { defer wg.Done(); streamOutput(stderr, onProgress) }()

	waitErr := cmd.Wait()
	wg.Wait()
	if ctx.Err() != nil {
		return Result{}, ctx.Err()
	}
	if waitErr != nil {
		return Result{}, fmt.Errorf("nmap: %w", waitErr)
	}

	return parseXML(tmpPath)
}

// streamOutput relays every non-empty line read from r to onProgress. If
// onProgress is nil, the reader is still drained (required so nmap
// doesn't block writing to a full, unread pipe).
func streamOutput(r io.Reader, onProgress func(string)) {
	if onProgress == nil {
		_, _ = io.Copy(io.Discard, r)
		return
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		onProgress(line)
	}
}

type nmapRunXML struct {
	Hosts []nmapHostXML `xml:"host"`
}

type nmapHostXML struct {
	Ports       nmapPortsXML    `xml:"ports"`
	HostScripts []nmapScriptXML `xml:"hostscript>script"`
}

type nmapPortsXML struct {
	Ports []nmapPortXML `xml:"port"`
}

type nmapPortXML struct {
	Protocol string          `xml:"protocol,attr"`
	PortID   int             `xml:"portid,attr"`
	State    nmapStateXML    `xml:"state"`
	Service  nmapServiceXML  `xml:"service"`
	Scripts  []nmapScriptXML `xml:"script"`
}

type nmapStateXML struct {
	State string `xml:"state,attr"`
}

type nmapServiceXML struct {
	Name      string `xml:"name,attr"`
	Product   string `xml:"product,attr"`
	Version   string `xml:"version,attr"`
	ExtraInfo string `xml:"extrainfo,attr"`
	Tunnel    string `xml:"tunnel,attr"`
}

type nmapScriptXML struct {
	ID     string `xml:"id,attr"`
	Output string `xml:"output,attr"`
}

func parseXML(path string) (Result, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Result{}, fmt.Errorf("nmap: reading XML output: %w", err)
	}
	var run nmapRunXML
	if err := xml.Unmarshal(data, &run); err != nil {
		return Result{}, fmt.Errorf("nmap: parsing XML output: %w", err)
	}

	var result Result
	for _, h := range run.Hosts {
		for _, p := range h.Ports.Ports {
			if p.State.State != "open" {
				continue // closed/filtered ports aren't worth reporting
			}
			result.Ports = append(result.Ports, Port{
				Port:      p.PortID,
				Protocol:  p.Protocol,
				Service:   p.Service.Name,
				Product:   p.Service.Product,
				Version:   p.Service.Version,
				ExtraInfo: p.Service.ExtraInfo,
				Tunnel:    p.Service.Tunnel,
			})
			for _, s := range p.Scripts {
				result.Vulns = append(result.Vulns, VulnHit{Port: p.PortID, ScriptID: s.ID, Output: s.Output})
			}
		}
		for _, s := range h.HostScripts {
			result.Vulns = append(result.Vulns, VulnHit{Port: 0, ScriptID: s.ID, Output: s.Output})
		}
	}
	return result, nil
}

// ClassifySeverity applies a best-effort heuristic to an nmap vuln-script
// output block. Nmap's vuln scripts don't carry a standardized severity
// field, so this looks for the phrasing those scripts conventionally use
// ("VULNERABLE:", "Risk factor: High", "NOT VULNERABLE") rather than
// inventing a score. Ambiguous output defaults to medium so it isn't
// silently dropped.
func ClassifySeverity(output string) string {
	lower := strings.ToLower(output)
	switch {
	case strings.Contains(lower, "state: vulnerable"):
		// Checked BEFORE the "likely vulnerable" case below, deliberately:
		// a single combined vuln-script output block can report several
		// CVEs at once, each with its OWN independent State line -- one
		// hard-confirmed "State: VULNERABLE" CVE alongside another that's
		// merely "State: LIKELY VULNERABLE" used to downgrade the WHOLE
		// block to medium/unconfirmed before this fix, hiding the real
		// confirmed one purely because the word "likely" appeared
		// somewhere else in the same text (see IsConfirmedVulnerable's own
		// doc comment for the exact live risk this posed).
		switch {
		case strings.Contains(lower, "risk factor: high"):
			return "critical"
		case strings.Contains(lower, "risk factor: low"):
			return "low"
		default:
			return "high"
		}
	case strings.Contains(lower, "likely vulnerable"):
		// nmap's vulns.lua prints the SAME "VULNERABLE:" section heading
		// for both a hard-confirmed State AND this merely heuristic/
		// banner-based guess -- only the inner State line differs, so
		// "likely" (with no separate "state: vulnerable" elsewhere in the
		// block, per the case above) downgrades this specific case.
		return "medium"
	case strings.Contains(lower, "vulnerable:"):
		switch {
		case strings.Contains(lower, "risk factor: high"):
			return "critical"
		case strings.Contains(lower, "risk factor: low"):
			return "low"
		default:
			return "high"
		}
	case strings.Contains(lower, "not vulnerable"), strings.Contains(lower, "no exploits found"):
		// Checked AFTER every "actually vulnerable" case above, for the
		// exact same reason IsConfirmedVulnerable checks "state:
		// vulnerable" first: a combined multi-CVE block can carry BOTH a
		// hard-confirmed "State: VULNERABLE" line for one CVE and a
		// "State: NOT VULNERABLE" line for another. Checking this case
		// first (as this function used to) matched "not vulnerable"
		// anywhere in the block and returned "info" for the WHOLE block --
		// silently filing a genuinely confirmed exploit (Exploited:true,
		// per IsConfirmedVulnerable's own independent, correctly-ordered
		// check) under severity "info".
		return "info"
	default:
		return "medium"
	}
}

// infoOnlyScripts are nmap default (-sC) scripts whose output is pure
// service/context information, never a vulnerability on its own. nmap's
// -sC runs alongside --script vuln, so parseXML collects these too; left
// ungated, applyPortScanResult filed every one of them as a bogus
// "medium" finding (confirmed live 2026-11-17, a full amazon.fr scan:
// http-server-header -> "CloudFront", fingerprint-strings -> a raw 400/
// 404 banner, etc., each a medium finding). The port/service/version
// data these feed (Result.Ports) is kept regardless -- this set only
// keeps them OUT of the findings list.
var infoOnlyScripts = map[string]bool{
	"fingerprint-strings":   true,
	"http-server-header":    true,
	"http-title":            true,
	"http-favicon":          true,
	"http-generator":        true,
	"http-security-headers": true,
	"ssl-cert":              true,
	"ssl-date":              true,
	"tls-alpn":              true,
	"tls-nextprotoneg":      true,
	"http-trane-info":       true,
	// More -sC default scripts that only enumerate/describe a service.
	// The port/service list (and the Open Ports table built from it)
	// already carries this; as "findings" they were pure noise -- live
	// 2026-12-08: rpcinfo's program table filed as a MEDIUM finding.
	"rpcinfo":            true,
	"ssh-hostkey":        true,
	"ssh2-enum-algos":    true,
	"ftp-syst":           true,
	"smtp-commands":      true,
	"imap-capabilities":  true,
	"pop3-capabilities":  true,
	"mysql-info":         true,
	"banner":             true,
	"dns-nsid":           true,
	"http-robots.txt":    true,
	"nbstat":             true,
	"smb-os-discovery":   true,
	"smb2-time":          true,
	"smb2-security-mode": true,
	"clock-skew":         true,
}

// dosScripts are nmap scripts that assess a denial-of-service condition.
// bbtool never surfaces a DoS as a finding (see internal/modules/rscdos
// and the project memory on DoS overclaims): these scripts only ever
// report nmap's own heuristic "LIKELY VULNERABLE" banner guess, never an
// independently triggered outage, and a CDN/edge (CloudFront, etc.) in
// front makes that guess a near-certain false positive anyway. Confirmed
// live 2026-11-17: http-slowloris-check "LIKELY VULNERABLE ... CVE-2007-
// 6750" against a CloudFront-fronted amazon.fr host.
var dosScripts = map[string]bool{
	"http-slowloris-check": true,
	"http-slowloris":       true,
}

// nmapNegativeMarkers are substrings that mean a script affirmatively
// found NOTHING (or could not run). An output block containing any of
// them is not a finding. Confirmed live 2026-11-17 on amazon.fr, every
// one filed as a "medium" finding before this gate: http-csrf ->
// "Couldn't find any CSRF vulnerabilities.", http-dombased-xss ->
// "Couldn't find any DOM based XSS.", http-stored-xss -> "Couldn't find
// any stored XSS vulnerabilities.", http-aspnet-debug / tls-ticketbleed
// / http-vuln-cve2014-3704 -> "ERROR: Script execution failed (use -d to
// debug)".
var nmapNegativeMarkers = []string{
	"error: script execution failed",
	"couldn't find any",
	"couldnt find any",
	"could not find any",
	"no exploits found",
	"not vulnerable",
	"nothing found",
	// nmap could not reach a verdict at all -- live 2026-12-08:
	// http-iis-webdav-vuln "Could not determine vulnerability, since root
	// folder is password protected" (filed MEDIUM x2) and
	// http-phpmyadmin-dir-traversal "State: UNKNOWN (unable to test)"
	// whose "evidence" was an Apache Exporter page (filed HIGH).
	"could not determine",
	"couldn't determine",
	"state: unknown",
	"unable to test",
}

// IsReportableFinding reports whether an nmap script's output block is
// worth surfacing as a bbtool finding at all. It drops the three classes
// of non-finding output that nmap's -sC + --script vuln run routinely
// emits and that applyPortScanResult used to file as "medium" findings:
//
//  1. a script that errored out or affirmatively found nothing
//     (nmapNegativeMarkers),
//  2. a purely-informational default (-sC) script (infoOnlyScripts),
//  3. a denial-of-service assessment (dosScripts), per bbtool's standing
//     DoS-overclaim policy.
//
// Everything else -- any script output that genuinely asserts something,
// including the real "VULNERABLE"/"risk factor" vuln hits ClassifySeverity
// and IsConfirmedVulnerable key off -- stays reportable. The open-port/
// service/version data (Result.Ports) is unaffected either way.
func IsReportableFinding(scriptID, output string) bool {
	o := strings.TrimSpace(output)
	if o == "" {
		return false
	}
	if infoOnlyScripts[scriptID] || dosScripts[scriptID] {
		return false
	}
	lower := strings.ToLower(o)
	if strings.HasPrefix(lower, "error:") {
		return false
	}
	// A block that carries a real positive State line stays reportable even
	// when ANOTHER CVE in the same combined block is "NOT VULNERABLE" or
	// "UNKNOWN" -- the negative-marker scan below used to drop the whole
	// block, hiding the genuine hit (same ordering bug ClassifySeverity and
	// IsConfirmedVulnerable already guard against).
	if strings.Contains(lower, "state: vulnerable") || strings.Contains(lower, "state: likely vulnerable") {
		return true
	}
	for _, m := range nmapNegativeMarkers {
		if strings.Contains(lower, m) {
			return false
		}
	}
	return true
}

// IsConfirmedVulnerable reports whether an nmap vuln-script output block
// carries nmap's OWN "state: vulnerable"/"VULNERABLE:" assertion -- i.e.
// the script itself, not bbtool, already confirmed the issue (typically
// by successfully triggering or directly verifying it, depending on the
// script). Excludes "likely vulnerable" explicitly: vulns.lua prints the
// SAME "VULNERABLE:" heading for that merely heuristic/banner-based guess
// as it does for a real confirmed State, so matching the heading alone
// (without this exclusion) read every "likely" hit as confirmed. The
// ambiguous "neither phrase present" case (this function's false,
// ClassifySeverity's "medium" default) deliberately stays unconfirmed
// rather than guessed.
func IsConfirmedVulnerable(output string) bool {
	lower := strings.ToLower(output)
	// Checked FIRST, deliberately: a single combined vuln-script output
	// block can report several CVEs at once, each with its own
	// independent State line -- a hard-confirmed "State: VULNERABLE" CVE
	// must count as confirmed even if ANOTHER CVE in the same block is
	// only "State: LIKELY VULNERABLE" (checked next). Before this
	// ordering fix, "likely" appearing anywhere in the block always won,
	// silently downgrading a real confirmed hit to unconfirmed.
	if strings.Contains(lower, "state: vulnerable") {
		return true
	}
	if strings.Contains(lower, "likely vulnerable") {
		return false
	}
	return strings.Contains(lower, "vulnerable:")
}
