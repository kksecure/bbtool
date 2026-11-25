package cvematch

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestMain points trickestCVEBase/exploitDBCSVURL at an address that
// fails fast (matching nvdAPIBase's own TestLookup_UnreachableAPIProducesNoFindings
// pattern) by default, so every EXISTING Lookup test -- which only
// cares about NVD's own reference list -- gets a quick, deterministic
// "no additional researched PoCs" result instead of making a real
// network call to GitHub/GitLab on every test run. Tests that
// specifically exercise poc.go's own functions override these (and
// reset the exploitDB index cache) locally, the same override/restore
// idiom nvdAPIBase already uses.
func TestMain(m *testing.M) {
	trickestCVEBase = "http://127.0.0.1:1/"
	exploitDBCSVURL = "http://127.0.0.1:1/"
	m.Run()
}

// resetExploitDBIndexForTest clears the process-wide cached ExploitDB
// index so a test can force a fresh fetch against its own local
// fixture server, regardless of what an earlier test (or TestMain's
// own unreachable default) already cached.
func resetExploitDBIndexForTest() {
	exploitDBIndexMu.Lock()
	defer exploitDBIndexMu.Unlock()
	exploitDBIndexCache = nil
}

func TestCVEYear(t *testing.T) {
	cases := map[string]string{
		"CVE-2018-1312":  "2018",
		"cve-2021-44228": "2021",
		"not-a-cve":      "",
		"CVE-18-1312":    "",
		"CVE-20184-1312": "",
		"CVE-abcd-1312":  "",
		"":               "",
	}
	for in, want := range cases {
		if got := cveYear(in); got != want {
			t.Errorf("cveYear(%q) = %q, want %q", in, got, want)
		}
	}
}

// realShapedTrickestMarkdown mirrors the exact structure confirmed
// directly against trickest/cve's real files for CVE-2018-1312 and
// CVE-2021-44228: "### POC" -> "#### Reference" bullets -> "#### Github"
// bullets, one URL per line. Deliberately includes several GitHub
// links that do NOT mention the CVE ID at all (the real, confirmed
// noise this package must filter out) alongside two that do.
const realShapedTrickestMarkdown = `### CVE-2021-44228
` + "```" + `
Apache Log4j2 JNDI features do not protect against attacker controlled LDAP...
` + "```" + `

### POC
#### Reference
- http://packetstormsecurity.com/files/165225/Apache-Log4j2-2.14.1-Remote-Code-Execution.html

#### Github
- https://github.com/some-org/generic-vuln-scanner
- https://github.com/tangxiaofeng7/CVE-2021-44228-Apache-Log4j-Rce
- https://github.com/random-user/pentest-notes
- https://github.com/christophetd/CVE-2021-44228-log4j-poc
`

func TestTrickestGitHubPoCs_FiltersToCVEIDMatchingReposOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "2021/CVE-2021-44228.md") {
			t.Errorf("expected the year/CVE-ID-shaped path, got %q", r.URL.Path)
		}
		w.Write([]byte(realShapedTrickestMarkdown))
	}))
	defer srv.Close()

	orig := trickestCVEBase
	trickestCVEBase = srv.URL + "/"
	defer func() { trickestCVEBase = orig }()

	links := trickestGitHubPoCs(context.Background(), srv.Client(), "CVE-2021-44228")
	if len(links) != 2 {
		t.Fatalf("expected exactly the 2 CVE-ID-matching repos, got %+v", links)
	}
	for _, want := range []string{"tangxiaofeng7/CVE-2021-44228", "christophetd/CVE-2021-44228"} {
		found := false
		for _, l := range links {
			if strings.Contains(l, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("expected a link containing %q, got %+v", want, links)
		}
	}
	for _, l := range links {
		if strings.Contains(l, "generic-vuln-scanner") || strings.Contains(l, "pentest-notes") {
			t.Errorf("expected a repo not naming the CVE ID to be filtered out, got %+v", links)
		}
	}
}

func TestTrickestGitHubPoCs_UnknownCVEReturnsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	orig := trickestCVEBase
	trickestCVEBase = srv.URL + "/"
	defer func() { trickestCVEBase = orig }()

	links := trickestGitHubPoCs(context.Background(), srv.Client(), "CVE-2099-99999")
	if len(links) != 0 {
		t.Errorf("expected no links for a CVE with no curated entry, got %+v", links)
	}
}

func TestTrickestGitHubPoCs_MalformedCVEIDNeverRequestsAnything(t *testing.T) {
	requested := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = true
	}))
	defer srv.Close()

	orig := trickestCVEBase
	trickestCVEBase = srv.URL + "/"
	defer func() { trickestCVEBase = orig }()

	trickestGitHubPoCs(context.Background(), srv.Client(), "not-a-real-cve-id")
	if requested {
		t.Error("expected a malformed CVE ID to never even attempt a request")
	}
}

const realShapedExploitDBCSV = `id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url
50592,exploits/multiple/webapps/50592.py,"Apache HTTP Server 2.4.49 - Path Traversal & Remote Code Execution",2021-10-08,"Ricardo Ruiz",webapps,multiple,,2021-10-08,2021-10-08,1,CVE-2021-41773,"Remote Code Execution",,,,
16929,exploits/aix/dos/16929.rb,"AIX Calendar Manager Service Daemon - Buffer Overflow",2010-11-11,Metasploit,dos,aix,,2010-11-11,2011-03-06,0,CVE-2009-3699,"Metasploit Framework (MSF)",,,,
99999,exploits/linux/remote/99999.py,"Unrelated Product - Remote Code Execution",2020-01-01,"Someone",remote,linux,,2020-01-01,2020-01-01,1,CVE-2020-00000,"Remote Code Execution",,,,
`

func TestExploitDBPoCs_FindsMatchAndFlagsDosType(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(realShapedExploitDBCSV))
	}))
	defer srv.Close()

	origURL := exploitDBCSVURL
	exploitDBCSVURL = srv.URL
	resetExploitDBIndexForTest()
	defer func() { exploitDBCSVURL = origURL; resetExploitDBIndexForTest() }()

	pocs := exploitDBPoCs(context.Background(), srv.Client(), "CVE-2021-41773")
	if len(pocs) != 1 {
		t.Fatalf("expected exactly 1 match, got %+v", pocs)
	}
	if !strings.Contains(pocs[0].URL, "exploits/multiple/webapps/50592.py") {
		t.Errorf("expected the URL to point at the real exploit file, got %q", pocs[0].URL)
	}
	if pocs[0].Note != "marked verified by ExploitDB" {
		t.Errorf("expected a verified note, got %q", pocs[0].Note)
	}

	dosMatch := exploitDBPoCs(context.Background(), srv.Client(), "CVE-2009-3699")
	if len(dosMatch) != 1 {
		t.Fatalf("expected exactly 1 match for the dos-typed CVE, got %+v", dosMatch)
	}
	if !strings.Contains(dosMatch[0].Note, "denial-of-service") {
		t.Errorf("expected a dos-type warning note, got %q", dosMatch[0].Note)
	}
}

// TestExploitDBPoCs_TruncatedBodyDoesNotHang is the regression test for
// the live incident where a whole scan wedged for 33 minutes in the
// probe phase: fetchExploitDBIndex's parse loop treated EVERY read error
// as "skip one malformed row" and `continue`d. A malformed row is a
// *csv.ParseError and recovers, but an underlying reader failure (here a
// body truncated below its declared Content-Length, which the client
// surfaces as a persistent io.ErrUnexpectedEOF) is permanent: csv.Reader
// returns the same error on every subsequent Read and never reaches EOF,
// so the old `continue` spun a 100%-CPU infinite loop forever while
// holding exploitDBIndexMu and starving every other PoC lookup. The fix
// must bail out on any non-ParseError read error. A watchdog turns a
// regression into a failed test instead of a hung test run.
func TestExploitDBPoCs_TruncatedBodyDoesNotHang(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Declare far more bytes than we actually write, then return so
		// the connection closes mid-body. The client's body Read then
		// returns io.ErrUnexpectedEOF -- a non-ParseError error that
		// recurs on every subsequent Read.
		w.Header().Set("Content-Length", "1000000")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "id,file,description,codes,verified,type\n1,exploits/x.py,partial row with no newline and a dangling field")
	}))
	defer srv.Close()

	origURL := exploitDBCSVURL
	exploitDBCSVURL = srv.URL
	resetExploitDBIndexForTest()
	defer func() { exploitDBCSVURL = origURL; resetExploitDBIndexForTest() }()

	done := make(chan struct{})
	go func() {
		// We only care that this RETURNS; it legitimately yields no PoCs
		// because the index fetch fails. The point is it must not spin.
		_ = exploitDBPoCs(context.Background(), srv.Client(), "CVE-2021-41773")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("exploitDBPoCs hung on a truncated body -- the parse loop is spinning on a persistent read error instead of bailing out (regression of the 33-minute probe-phase hang)")
	}
}

func TestExploitDBPoCs_NoMatchReturnsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(realShapedExploitDBCSV))
	}))
	defer srv.Close()

	origURL := exploitDBCSVURL
	exploitDBCSVURL = srv.URL
	resetExploitDBIndexForTest()
	defer func() { exploitDBCSVURL = origURL; resetExploitDBIndexForTest() }()

	pocs := exploitDBPoCs(context.Background(), srv.Client(), "CVE-2099-99999")
	if len(pocs) != 0 {
		t.Errorf("expected no matches for an unrelated CVE, got %+v", pocs)
	}
}

func TestExploitDBPoCs_IndexFetchedOnlyOnce(t *testing.T) {
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Write([]byte(realShapedExploitDBCSV))
	}))
	defer srv.Close()

	origURL := exploitDBCSVURL
	exploitDBCSVURL = srv.URL
	resetExploitDBIndexForTest()
	defer func() { exploitDBCSVURL = origURL; resetExploitDBIndexForTest() }()

	exploitDBPoCs(context.Background(), srv.Client(), "CVE-2021-41773")
	exploitDBPoCs(context.Background(), srv.Client(), "CVE-2009-3699")
	exploitDBPoCs(context.Background(), srv.Client(), "CVE-2099-99999")

	if requests != 1 {
		t.Errorf("expected the multi-MB CSV to be fetched exactly once across 3 lookups, got %d fetches", requests)
	}
}

func TestExploitDBPoCs_UnreachableIndexProducesNoMatchesNotAPanic(t *testing.T) {
	origURL := exploitDBCSVURL
	exploitDBCSVURL = "http://127.0.0.1:1/"
	resetExploitDBIndexForTest()
	defer func() { exploitDBCSVURL = origURL; resetExploitDBIndexForTest() }()

	pocs := exploitDBPoCs(context.Background(), nil, "CVE-2021-41773")
	if len(pocs) != 0 {
		t.Errorf("expected no matches against an unreachable index, got %+v", pocs)
	}
}

// TestExploitDBPoCs_RetriesAfterTransientFailure locks in the fix for
// a real bug: the index used to be cached via sync.Once, which meant
// one transient fetch failure (a network blip, a slow response) would
// permanently poison every PoC lookup for the rest of the server
// process's uptime. A failed fetch must be retried on the next call;
// only a genuinely successful fetch gets cached.
func TestExploitDBPoCs_RetriesAfterTransientFailure(t *testing.T) {
	origURL := exploitDBCSVURL
	exploitDBCSVURL = "http://127.0.0.1:1/" // unreachable -- first call fails
	resetExploitDBIndexForTest()
	defer func() { exploitDBCSVURL = origURL; resetExploitDBIndexForTest() }()

	if pocs := exploitDBPoCs(context.Background(), nil, "CVE-2021-41773"); len(pocs) != 0 {
		t.Fatalf("expected no matches on the first, failing fetch, got %+v", pocs)
	}

	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Write([]byte(realShapedExploitDBCSV))
	}))
	defer srv.Close()
	exploitDBCSVURL = srv.URL

	pocs := exploitDBPoCs(context.Background(), srv.Client(), "CVE-2021-41773")
	if requests != 1 {
		t.Fatalf("expected the now-reachable index to be fetched on retry, got %d fetches", requests)
	}
	if len(pocs) == 0 {
		t.Errorf("expected a real match after recovering from the earlier failure, got none")
	}
}

func TestResearchPoCs_CombinesBothSources(t *testing.T) {
	trickestSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(realShapedTrickestMarkdown))
	}))
	defer trickestSrv.Close()
	exploitDBSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(realShapedExploitDBCSV))
	}))
	defer exploitDBSrv.Close()

	origTrickest, origExploitDB := trickestCVEBase, exploitDBCSVURL
	trickestCVEBase = trickestSrv.URL + "/"
	exploitDBCSVURL = exploitDBSrv.URL
	resetExploitDBIndexForTest()
	defer func() {
		trickestCVEBase, exploitDBCSVURL = origTrickest, origExploitDB
		resetExploitDBIndexForTest()
	}()

	refs := ResearchPoCs(context.Background(), trickestSrv.Client(), "CVE-2021-44228", nil)
	var sawTrickest bool
	for _, r := range refs {
		if r.Source == "trickest/cve (GitHub)" {
			sawTrickest = true
		}
	}
	if !sawTrickest {
		t.Errorf("expected at least one trickest/cve result, got %+v", refs)
	}

	refs2 := ResearchPoCs(context.Background(), exploitDBSrv.Client(), "CVE-2021-41773", nil)
	var sawExploitDB bool
	for _, r := range refs2 {
		if r.Source == "ExploitDB" {
			sawExploitDB = true
		}
	}
	if !sawExploitDB {
		t.Errorf("expected at least one ExploitDB result, got %+v", refs2)
	}
}
