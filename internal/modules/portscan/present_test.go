package portscan

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// liveOutputs are the real nmap script outputs from a 2026-12-08 scan
// (key "<script>@<port>").
func liveOutputs(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("testdata/live_2026-12-08_scripts.json")
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// The three live false positives must never become findings.
func TestIsReportableFinding_LiveNonFindings(t *testing.T) {
	m := liveOutputs(t)
	for key, script := range map[string]string{
		"rpcinfo@111":                        "rpcinfo",
		"http-iis-webdav-vuln@2078":          "http-iis-webdav-vuln",
		"http-iis-webdav-vuln@2091":          "http-iis-webdav-vuln",
		"http-phpmyadmin-dir-traversal@9117": "http-phpmyadmin-dir-traversal",
	} {
		if IsReportableFinding(script, m[key]) {
			t.Errorf("%s: reported as a finding, want dropped", key)
		}
	}
	for key, script := range map[string]string{
		"ssl-poodle@21":    "ssl-poodle",
		"ssl-dh-params@21": "ssl-dh-params",
		"vulners@22":       "vulners",
	} {
		if !IsReportableFinding(script, m[key]) {
			t.Errorf("%s: dropped, want reported", key)
		}
	}
}

func TestIsReportableFinding_MixedStateBlockKept(t *testing.T) {
	block := "VULNERABLE:\n  Foo\n    State: VULNERABLE\n    IDs: CVE:CVE-2020-1111\nVULNERABLE:\n  Bar\n    State: NOT VULNERABLE\n"
	if !IsReportableFinding("http-vuln-x", block) {
		t.Error("a block with one confirmed and one negative CVE must stay reportable")
	}
}

func TestPresent_LiveOutputs(t *testing.T) {
	m := liveOutputs(t)
	ftp := &Port{Port: 21, Protocol: "tcp", Service: "ftp", Product: "ProFTPD"}
	ssh := &Port{Port: 22, Protocol: "tcp", Service: "ssh", Product: "OpenSSH", Version: "7.4"}

	dh := Present(VulnHit{Port: 21, ScriptID: "ssl-dh-params", Output: m["ssl-dh-params@21"]}, ftp, "example.com", "1.2.3.4")
	if dh.Title != "Anonymous Diffie-Hellman Key Exchange MitM Vulnerability [21/tcp ftp (ProFTPD)]" {
		t.Errorf("dh title = %q", dh.Title)
	}
	if dh.Severity != "high" || dh.URL != "" {
		t.Errorf("dh severity=%q url=%q", dh.Severity, dh.URL)
	}
	for _, want := range []string{"Affected service: 21/tcp", "Verdict: VULNERABLE", "TLS_DH_anon_WITH_AES_256_CBC_SHA", "Remediation:", "aNULL", "https://www.ietf.org/rfc/rfc2246.txt"} {
		if !strings.Contains(dh.Description, want) {
			t.Errorf("dh description missing %q:\n%s", want, dh.Description)
		}
	}
	if !strings.Contains(dh.Evidence, "--script ssl-dh-params") {
		t.Errorf("evidence should carry the reproducing command: %q", dh.Evidence[:80])
	}

	poodle := Present(VulnHit{Port: 21, ScriptID: "ssl-poodle", Output: m["ssl-poodle@21"]}, ftp, "example.com", "")
	if poodle.Severity != "low" || !strings.Contains(poodle.Description, "CVE-2014-3566") || !strings.Contains(poodle.Description, "TLS_FALLBACK_SCSV") {
		t.Errorf("poodle: sev=%q\n%s", poodle.Severity, poodle.Description)
	}

	vul := Present(VulnHit{Port: 22, ScriptID: "vulners", Output: m["vulners@22"]}, ssh, "example.com", "")
	if !strings.HasPrefix(vul.Title, "Outdated OpenSSH 7.4 with ") || !strings.Contains(vul.Title, "highest CVSS") {
		t.Errorf("vulners title = %q", vul.Title)
	}
	if vul.Severity != "medium" {
		t.Errorf("vulners is banner-only, must be capped at medium, got %q", vul.Severity)
	}
	if !strings.Contains(vul.Description, "CVE-2023-38408") || !strings.Contains(vul.Description, "backport") {
		t.Errorf("vulners description:\n%s", vul.Description)
	}
	if got := RemediationFrom(vul.Description); len(got) != 3 {
		t.Errorf("RemediationFrom = %v", got)
	}
	if strings.Contains(SummaryFrom(vul.Description), "Remediation:") {
		t.Error("SummaryFrom must strip the remediation section")
	}
}

func TestWebURL(t *testing.T) {
	cases := []struct {
		p    Port
		want string
	}{
		{Port{Port: 80, Service: "http"}, "http://h/"},
		{Port{Port: 443, Service: "http", Tunnel: "ssl"}, "https://h/"},
		{Port{Port: 443, Service: "http"}, "https://h/"},
		{Port{Port: 2091, Service: "http", Product: "cPanel httpd"}, "https://h:2091/"},
		{Port{Port: 2083, Service: "radsec"}, "https://h:2083/"},
		{Port{Port: 2082, Service: "infowave"}, "http://h:2082/"},
		{Port{Port: 9117, Service: "http", Product: "Golang net/http server"}, "http://h:9117/"},
		{Port{Port: 22, Service: "ssh"}, ""},
		{Port{Port: 3306, Service: "mysql"}, ""},
	}
	for _, c := range cases {
		if got := WebURL("h", c.p); got != c.want {
			t.Errorf("WebURL(%+v) = %q, want %q", c.p, got, c.want)
		}
	}
}
