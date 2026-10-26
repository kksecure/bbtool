package cvematch

import (
	"context"
	"os"
	"testing"
)

// TestRealCheck_ResearchRealPoCs is a throwaway manual-validation
// helper, the same shape as TestRealCheck_ExtractFromRealFile: set
// BBTOOL_REAL_POC_CHECK=1 and run with -v to see what ResearchPoCs
// actually finds against the REAL trickest/cve and ExploitDB sources
// (not a local fixture) for a real CVE ID -- defaults to CVE-2018-1312
// (the exact CVE this feature was built for, live-confirmed to have
// zero NVD-tagged "Exploit" references, proving the value of these
// extra sources), overridable via BBTOOL_REAL_POC_CVE_ID. Skipped
// otherwise -- this package's other tests never touch the real network.
func TestRealCheck_ResearchRealPoCs(t *testing.T) {
	if os.Getenv("BBTOOL_REAL_POC_CHECK") == "" {
		t.Skip("set BBTOOL_REAL_POC_CHECK=1 (optionally BBTOOL_REAL_POC_CVE_ID) to exercise this against the real network")
	}
	cveID := os.Getenv("BBTOOL_REAL_POC_CVE_ID")
	if cveID == "" {
		cveID = "CVE-2018-1312"
	}

	origTrickest, origExploitDB := trickestCVEBase, exploitDBCSVURL
	trickestCVEBase = "https://raw.githubusercontent.com/trickest/cve/main/"
	exploitDBCSVURL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
	resetExploitDBIndexForTest()
	defer func() {
		trickestCVEBase, exploitDBCSVURL = origTrickest, origExploitDB
		resetExploitDBIndexForTest()
	}()

	refs := ResearchPoCs(context.Background(), nil, cveID, func(msg string) { t.Log("onAttempt: " + msg) })
	t.Logf("%s: found %d researched PoC reference(s)", cveID, len(refs))
	for _, r := range refs {
		t.Logf("  [%s] %s %s", r.Source, r.URL, r.Note)
	}
}
