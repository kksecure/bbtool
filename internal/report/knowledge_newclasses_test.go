package report

import "testing"

// The 2026-12 vuln classes must each resolve to their OWN report KB
// entry, not the generic fallback, or the DOCX deliverable shows generic
// "review against OWASP/CWE" boilerplate instead of class-specific
// remediation. (CRLF-path, OOB-SQLi and CSRF-active are covered by the
// existing openredirect:crlf / blindsqli / webenum:csrf entries.)
func TestNewVulnClassesHaveDedicatedKB(t *testing.T) {
	generic := genericKB("high")
	for _, src := range []string{"ldapinjection", "xpathinjection", "domtaint"} {
		e := lookupKB(src, "high")
		if e.SummaryFallback == generic.SummaryFallback {
			t.Errorf("source %q falls back to genericKB -- needs its own vulnKB entry", src)
		}
	}
	// openredirect:crlf must resolve to the CRLF entry (exact match),
	// NOT get stripped to the plain open-redirect entry.
	crlf := lookupKB("openredirect:crlf", "high")
	redir := lookupKB("openredirect", "high")
	if crlf.SummaryFallback == redir.SummaryFallback {
		t.Error("openredirect:crlf resolved to the open-redirect entry, not the CRLF entry")
	}
}
