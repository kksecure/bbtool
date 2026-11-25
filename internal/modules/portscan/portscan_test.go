package portscan

import "testing"

// TestParseXML_RealSample locks in the XML parsing contract against a
// real nmap run (nmap -sT -sC -sV -p 1-200 --script vuln scanme.nmap.org,
// nmap.org's own explicitly-authorized public test target) captured
// during development, including a Windows NSE-engine hiccup partway
// through the run -- the parser must still extract everything nmap did
// manage to write before that.
func TestParseXML_RealSample(t *testing.T) {
	result, err := parseXML("testdata/scanme_sample.xml")
	if err != nil {
		t.Fatalf("parseXML: %v", err)
	}

	if len(result.Ports) != 2 {
		t.Fatalf("expected 2 open ports, got %d: %+v", len(result.Ports), result.Ports)
	}

	byPort := map[int]Port{}
	for _, p := range result.Ports {
		byPort[p.Port] = p
	}

	ssh, ok := byPort[22]
	if !ok {
		t.Fatal("expected port 22 in results")
	}
	if ssh.Service != "ssh" || ssh.Product != "OpenSSH" {
		t.Errorf("port 22: got service=%q product=%q, want ssh/OpenSSH", ssh.Service, ssh.Product)
	}

	http, ok := byPort[80]
	if !ok {
		t.Fatal("expected port 80 in results")
	}
	if http.Service != "http" || http.Product != "Apache httpd" {
		t.Errorf("port 80: got service=%q product=%q, want http/Apache httpd", http.Service, http.Product)
	}

	if len(result.Vulns) != 6 {
		t.Fatalf("expected 6 vuln-script hits (1 on port 22 + 5 on port 80), got %d", len(result.Vulns))
	}

	foundVulners := false
	for _, v := range result.Vulns {
		if v.Port == 22 && v.ScriptID == "vulners" {
			foundVulners = true
			if len(v.Output) == 0 {
				t.Error("vulners output on port 22 should not be empty")
			}
		}
	}
	if !foundVulners {
		t.Error("expected a vulners script hit on port 22")
	}
}

func TestClassifySeverity(t *testing.T) {
	cases := []struct {
		output string
		want   string
	}{
		{"State: NOT VULNERABLE", "info"},
		{"VULNERABLE:\nSome CVE\n  Risk factor: High", "critical"},
		{"VULNERABLE:\nSome CVE\n  Risk factor: Low", "low"},
		{"State: VULNERABLE", "high"},
		{"some ambiguous script output with no clear verdict", "medium"},
		{"VULNERABLE:\nSome CVE\n  State: LIKELY VULNERABLE\n  Risk factor: High", "medium"},
		// A combined script output reporting TWO CVEs, one hard-confirmed
		// and one merely "likely" -- the confirmed one must win, not get
		// silently downgraded just because "likely" also appears
		// somewhere else in the same block (found live, 2026-09-23 audit).
		{"VULNERABLE:\nCVE-A\n  State: LIKELY VULNERABLE\nVULNERABLE:\nCVE-B\n  State: VULNERABLE\n  Risk factor: High", "critical"},
		// A combined script output reporting TWO CVEs, one hard-confirmed
		// VULNERABLE and one hard-confirmed NOT VULNERABLE -- the confirmed
		// one must win. Before this fix, the "not vulnerable" case was
		// checked FIRST (ahead of "state: vulnerable"/"vulnerable:"), so
		// this exact block returned "info" for the whole thing, silently
		// filing a genuinely confirmed exploit as informational even
		// though IsConfirmedVulnerable (checked in the correct order)
		// independently returns true for the identical block (see
		// TestIsConfirmedVulnerable_MixedVulnerableAndNotVulnerableBlock).
		{"VULNERABLE:\nCVE-A\n  State: VULNERABLE\n  Risk factor: High\nVULNERABLE:\nCVE-B\n  State: NOT VULNERABLE", "critical"},
	}
	for _, c := range cases {
		if got := ClassifySeverity(c.output); got != c.want {
			t.Errorf("ClassifySeverity(%q) = %q, want %q", c.output, got, c.want)
		}
	}
}

// TestIsConfirmedVulnerable_MixedVulnerableAndNotVulnerableBlock proves
// IsConfirmedVulnerable's own already-correct ordering returns true for
// the exact same mixed block ClassifySeverity was returning "info" for
// before this fix -- the two functions must agree on a genuinely
// confirmed exploit, not contradict each other.
func TestIsConfirmedVulnerable_MixedVulnerableAndNotVulnerableBlock(t *testing.T) {
	block := "VULNERABLE:\nCVE-A\n  State: VULNERABLE\n  Risk factor: High\nVULNERABLE:\nCVE-B\n  State: NOT VULNERABLE"
	if !IsConfirmedVulnerable(block) {
		t.Fatal("expected IsConfirmedVulnerable to return true for a block containing a hard-confirmed State: VULNERABLE CVE, even alongside another State: NOT VULNERABLE CVE")
	}
	if got := ClassifySeverity(block); got == "info" {
		t.Errorf("ClassifySeverity(%q) = %q, want a real severity consistent with IsConfirmedVulnerable=true, not \"info\"", block, got)
	}
}

// TestIsReportableFinding locks in the gate that keeps nmap's non-finding
// script output OUT of the findings list -- every case below was filed as
// a bogus "medium" finding before the gate (confirmed live 2026-11-17 on
// a full amazon.fr scan).
func TestIsReportableFinding(t *testing.T) {
	cases := []struct {
		scriptID string
		output   string
		want     bool
	}{
		// Negative / errored output -- not findings.
		{"http-csrf", "Couldn't find any CSRF vulnerabilities.", false},
		{"http-dombased-xss", "Couldn't find any DOM based XSS.", false},
		{"http-stored-xss", "Couldn't find any stored XSS vulnerabilities.", false},
		{"http-aspnet-debug", "ERROR: Script execution failed (use -d to debug)", false},
		{"tls-ticketbleed", "ERROR: Script execution failed (use -d to debug)", false},
		{"http-vuln-cve2014-3704", "ERROR: Script execution failed (use -d to debug)", false},
		// Purely-informational -sC default scripts -- context, not findings.
		{"http-server-header", "CloudFront", false},
		{"http-server-header", "Amazon Web Server", false},
		{"fingerprint-strings", "FourOhFourRequest:\n  HTTP/1.1 404 Not Found\n  Server: Server", false},
		{"ssl-cert", "Subject: commonName=example.com", false},
		// DoS assessment -- bbtool never surfaces DoS as a finding.
		{"http-slowloris-check", "VULNERABLE:\n  Slowloris DOS attack\n  State: LIKELY VULNERABLE\n  IDs: CVE:CVE-2007-6750", false},
		// Empty / whitespace -- not a finding.
		{"http-enum", "   ", false},
		// Genuine vuln assertions -- MUST stay reportable.
		{"http-vuln-cve2017-5638", "VULNERABLE:\n  Apache Struts RCE\n  State: VULNERABLE\n  Risk factor: High", true},
		{"ssl-poodle", "VULNERABLE:\n  SSL POODLE\n  State: LIKELY VULNERABLE", true},
		// A non-denylisted default script that genuinely enumerated
		// something stays reportable (http-enum found a real path).
		{"http-enum", "/admin/: Possible admin folder", true},
	}
	for _, c := range cases {
		if got := IsReportableFinding(c.scriptID, c.output); got != c.want {
			t.Errorf("IsReportableFinding(%q, %q) = %v, want %v", c.scriptID, c.output, got, c.want)
		}
	}
}

// TestIsConfirmedVulnerable locks in that only nmap's OWN "VULNERABLE"
// assertion (not bbtool's severity heuristic) drives Exploited -- the
// ambiguous "medium" default case must stay unconfirmed rather than
// guessed.
func TestIsConfirmedVulnerable(t *testing.T) {
	cases := []struct {
		output string
		want   bool
	}{
		{"State: NOT VULNERABLE", false},
		{"VULNERABLE:\nSome CVE\n  Risk factor: High", true},
		{"VULNERABLE:\nSome CVE\n  Risk factor: Low", true},
		{"State: VULNERABLE", true},
		{"some ambiguous script output with no clear verdict", false},
		{"VULNERABLE:\nSome CVE\n  State: LIKELY VULNERABLE\n  Risk factor: High", false},
		// Same mixed-block case as TestClassifySeverity: a hard-confirmed
		// CVE must still count as confirmed even though a different
		// "likely" CVE is reported in the same combined output.
		{"VULNERABLE:\nCVE-A\n  State: LIKELY VULNERABLE\nVULNERABLE:\nCVE-B\n  State: VULNERABLE\n  Risk factor: High", true},
	}
	for _, c := range cases {
		if got := IsConfirmedVulnerable(c.output); got != c.want {
			t.Errorf("IsConfirmedVulnerable(%q) = %v, want %v", c.output, got, c.want)
		}
	}
}
