// poc.go extends Lookup's own NVD-tagged "Exploit" reference links
// (cvematch.go) with two more real, independently-verified public PoC
// sources, so a matched CVE surfaces the best available lead rather
// than whatever NVD happened to tag (many real, actively-exploited
// CVEs -- confirmed live against CVE-2018-1312 -- carry NO NVD-tagged
// exploit reference at all, even though public PoC code exists).
//
// This does NOT change this package's absolute rule (see cvematch.go's
// doc comment): bbtool never downloads or runs any of these -- every
// link here is surfaced as a researched, human-verifiable reference,
// never fetched-and-executed against the scan target.
package cvematch

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// trickestCVEBase is trickest/cve's own GitHub raw-markdown convention:
// one curated file per CVE at "<year>/<CVE-ID>.md", where <year> is
// simply the CVE ID's own year component. Confirmed directly against
// CVE-2018-1312 and CVE-2021-44228 before relying on this shape -- a
// var (not const) purely so tests can point it at a local fixture.
var trickestCVEBase = "https://raw.githubusercontent.com/trickest/cve/main/"

// exploitDBCSVURL is ExploitDB's own metadata index. ExploitDB moved
// off GitHub to GitLab in 2022 (the old github.com/offensive-security/
// exploit-database raw URL 404s now, confirmed directly) -- this is
// its current real location. A var so tests can point it at a local
// fixture.
var exploitDBCSVURL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"

const (
	// maxTrickestPoCsPerCVE bounds how many GitHub PoC links get
	// surfaced from trickest/cve per CVE -- its "Github" section can
	// carry 40+ entries (confirmed against CVE-2018-1312), most of
	// which are unrelated security-tooling repos that merely mention
	// the CVE somewhere (a scanner's signature database, a report
	// template) rather than being a dedicated PoC for it -- see
	// trickestGitHubPoCs' own filtering for how this is narrowed down
	// before this bound even applies.
	maxTrickestPoCsPerCVE = 3

	// maxExploitDBPoCsPerCVE bounds ExploitDB matches surfaced per CVE
	// -- in practice almost always 1-2 (ExploitDB entries are curated,
	// one submission per distinct exploit), so this is a generous
	// ceiling, not a real-world-binding one.
	maxExploitDBPoCsPerCVE = 3

	// exploitDBFetchTimeout is generous because this is a several-MB
	// CSV fetched, at most, once per server process lifetime (see
	// exploitDBIndexOnce) -- not a per-CVE cost.
	exploitDBFetchTimeout = 30 * time.Second
)

// PoCReference is one independently-sourced public PoC/exploit
// reference for a CVE, beyond NVD's own tagged reference list.
type PoCReference struct {
	Source string // "trickest/cve (GitHub)" or "ExploitDB"
	URL    string
	// Note flags something a reader should know before treating this
	// as a safe, drop-in exploit -- e.g. an ExploitDB entry's own
	// "dos" type, since running a denial-of-service PoC against a
	// real target has real availability consequences bbtool itself
	// will never risk unprompted.
	Note string
}

// cveYear extracts the year component from a CVE ID ("CVE-2018-1312"
// -> "2018") -- trickest/cve's own directory convention. Returns ""
// for anything that doesn't look like a real CVE ID, so callers can
// skip cleanly rather than construct a garbage URL.
func cveYear(cveID string) string {
	parts := strings.SplitN(strings.ToUpper(strings.TrimSpace(cveID)), "-", 3)
	if len(parts) != 3 || parts[0] != "CVE" || len(parts[1]) != 4 {
		return ""
	}
	for _, c := range parts[1] {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return parts[1]
}

// trickestGitHubSectionRe extracts every "- <url>" bullet under the
// "#### Github" markdown heading, up to the next "#" heading or end of
// file -- trickest/cve's own stable per-CVE file structure (confirmed
// directly against real files: "### POC" -> "#### Reference" -> a
// bullet list -> "#### Github" -> another bullet list).
var trickestGitHubSectionRe = regexp.MustCompile(`(?is)####\s*Github\s*\n(.*?)(?:\n#|\z)`)
var trickestBulletLinkRe = regexp.MustCompile(`(?m)^-\s*(\S+)\s*$`)

// trickestGitHubPoCs fetches trickest/cve's curated markdown for cveID
// and returns only the GitHub links that look like a DEDICATED PoC
// repo for this exact CVE -- its own repo name/path contains the CVE
// ID verbatim (e.g. "github.com/0-x-2-2/CVE-2021-44228"). This
// narrowing matters: confirmed directly that the raw "Github" section
// for a widely-known CVE is mostly unrelated security-tooling repos
// (vulnerability scanners, report templates, pentest checklists) that
// merely reference the CVE ID somewhere in their own database, not a
// working exploit for it -- a bare "40+ links" dump would bury the
// real signal.
func trickestGitHubPoCs(ctx context.Context, client *http.Client, cveID string) []string {
	if client == nil {
		client = newClient(ctx)
	}
	year := cveYear(cveID)
	if year == "" {
		return nil
	}
	reqURL := trickestCVEBase + year + "/" + strings.ToUpper(cveID) + ".md"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil // no curated entry for this CVE yet -- not an error
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil
	}

	section := trickestGitHubSectionRe.FindStringSubmatch(string(body))
	if section == nil {
		return nil
	}
	var out []string
	upperID := strings.ToUpper(cveID)
	for _, m := range trickestBulletLinkRe.FindAllStringSubmatch(section[1], -1) {
		link := m[1]
		if !strings.Contains(strings.ToUpper(link), upperID) {
			continue // not obviously dedicated to this exact CVE -- see doc comment
		}
		out = append(out, link)
		if len(out) >= maxTrickestPoCsPerCVE {
			break
		}
	}
	return out
}

// exploitDBEntry is one row of ExploitDB's own metadata index relevant
// to PoC lookup.
type exploitDBEntry struct {
	edbID    string
	file     string // repo-relative path, e.g. "exploits/aix/dos/16929.rb"
	verified bool
	// exploitType is ExploitDB's own category ("dos", "webapps",
	// "remote", "local", ...) -- "dos" specifically flags a PoC whose
	// whole point is crashing/degrading the target, never something to
	// treat as a routine drop-in exploit.
	exploitType string
}

var (
	exploitDBIndexMu    sync.Mutex
	exploitDBIndexCache map[string][]exploitDBEntry // CVE ID (upper) -> entries; nil until a fetch SUCCEEDS
)

// loadExploitDBIndex fetches and parses ExploitDB's full CSV metadata
// index once per server process and caches it -- it's a several-MB
// file covering ~45,000 exploits, wasteful to re-fetch per CVE lookup,
// and CVE-to-exploit mappings don't change fast enough within one
// process's lifetime to need re-fetching mid-run.
//
// Deliberately NOT a sync.Once: a transient failure (a network blip, a
// slow GitLab response past exploitDBFetchTimeout) must not poison
// every PoC lookup for the rest of this server process's uptime --
// only a genuinely successful fetch is cached; a failed one is retried
// on the next call.
func loadExploitDBIndex(ctx context.Context, client *http.Client) (map[string][]exploitDBEntry, error) {
	exploitDBIndexMu.Lock()
	defer exploitDBIndexMu.Unlock()
	if exploitDBIndexCache != nil {
		return exploitDBIndexCache, nil
	}
	idx, err := fetchExploitDBIndex(ctx, client)
	if err != nil {
		return nil, err
	}
	exploitDBIndexCache = idx
	return idx, nil
}

func fetchExploitDBIndex(ctx context.Context, client *http.Client) (map[string][]exploitDBEntry, error) {
	if client == nil {
		client = newClient(ctx)
	}
	fetchCtx, cancel := context.WithTimeout(ctx, exploitDBFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, exploitDBCSVURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("exploitdb csv: unexpected status %d", resp.StatusCode)
	}

	r := csv.NewReader(io.LimitReader(resp.Body, 64*1024*1024))
	r.FieldsPerRecord = -1 // a handful of rows have fewer trailing columns than the header
	header, err := r.Read()
	if err != nil {
		return nil, err
	}
	col := make(map[string]int, len(header))
	for i, h := range header {
		col[h] = i
	}
	idIdx, fileIdx, verifiedIdx, codesIdx, typeIdx := col["id"], col["file"], col["verified"], col["codes"], col["type"]

	index := make(map[string][]exploitDBEntry)
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			// A *csv.ParseError is ONE malformed row (e.g. a stray quote):
			// skip just that row and keep going -- that is all `continue`
			// was ever meant to handle. ANY other error is the underlying
			// reader itself failing: fetchCtx's deadline expiring mid-body,
			// an i/o timeout, a connection reset, a trickling/truncated
			// body. Those are PERMANENT -- csv.Reader returns the SAME
			// error on every subsequent Read and never reaches io.EOF, so
			// a blind `continue` spins a 100%-CPU infinite loop forever
			// while holding exploitDBIndexMu, starving every other PoC
			// lookup. That is exactly what hung a live scan for 33 minutes
			// in the probe phase. Bail out instead; loadExploitDBIndex
			// then caches nothing, so the next call retries a fresh fetch.
			var parseErr *csv.ParseError
			if errors.As(err, &parseErr) {
				continue
			}
			return nil, fmt.Errorf("exploitdb csv: read: %w", err)
		}
		// Defence in depth: even a well-formed but pathologically large or
		// slow-trickling body can no longer outrun the fetch deadline --
		// the raw-reader-error break above already covers a tripped
		// deadline, but an explicit check keeps the loop honest regardless
		// of how a given transport surfaces cancellation.
		if fetchCtx.Err() != nil {
			return nil, fetchCtx.Err()
		}
		codes := getCSVField(row, codesIdx)
		if !strings.Contains(strings.ToUpper(codes), "CVE-") {
			continue
		}
		entry := exploitDBEntry{
			edbID:       getCSVField(row, idIdx),
			file:        getCSVField(row, fileIdx),
			verified:    getCSVField(row, verifiedIdx) == "1",
			exploitType: getCSVField(row, typeIdx),
		}
		for _, code := range strings.Split(codes, ";") {
			code = strings.ToUpper(strings.TrimSpace(code))
			if strings.HasPrefix(code, "CVE-") {
				index[code] = append(index[code], entry)
			}
		}
	}
	return index, nil
}

func getCSVField(row []string, idx int) string {
	if idx < 0 || idx >= len(row) {
		return ""
	}
	return strings.TrimSpace(row[idx])
}

// exploitDBPoCs looks up cveID in ExploitDB's index (loading it once,
// lazily, on first use), returning each match as a PoCReference
// pointing at the real exploit file's raw GitLab URL, bounded to
// maxExploitDBPoCsPerCVE and flagging a "dos"-typed entry explicitly.
func exploitDBPoCs(ctx context.Context, client *http.Client, cveID string) []PoCReference {
	index, err := loadExploitDBIndex(ctx, client)
	if err != nil || index == nil {
		return nil
	}
	entries := index[strings.ToUpper(cveID)]
	if len(entries) > maxExploitDBPoCsPerCVE {
		entries = entries[:maxExploitDBPoCsPerCVE]
	}
	var out []PoCReference
	for _, e := range entries {
		if e.file == "" {
			continue
		}
		note := ""
		if strings.EqualFold(e.exploitType, "dos") {
			note = "ExploitDB categorizes this as a denial-of-service exploit -- running it can crash/degrade the real target; manual review only, bbtool never runs this itself"
		} else if e.verified {
			note = "marked verified by ExploitDB"
		}
		out = append(out, PoCReference{
			Source: "ExploitDB",
			URL:    "https://gitlab.com/exploit-database/exploitdb/-/blob/main/" + e.file,
			Note:   note,
		})
	}
	return out
}

// ResearchPoCs cross-references cveID against trickest/cve's curated
// GitHub PoC list and ExploitDB's own index -- real, independently-
// maintained sources beyond NVD's own (sometimes empty, see this
// file's own doc comment) "Exploit"-tagged reference list. Every
// result is a reference to go verify manually; see this package's
// top-level doc comment for why bbtool never fetches/runs any of them
// itself. A failure in either source is silent (best-effort research,
// same standard Lookup's own NVD call holds itself to) -- never an
// error to the caller.
func ResearchPoCs(ctx context.Context, client *http.Client, cveID string, onAttempt func(string)) []PoCReference {
	if onAttempt != nil {
		onAttempt("researching public PoCs for " + cveID + " (trickest/cve + ExploitDB)")
	}
	var out []PoCReference
	for _, link := range trickestGitHubPoCs(ctx, client, cveID) {
		out = append(out, PoCReference{Source: "trickest/cve (GitHub)", URL: link})
	}
	out = append(out, exploitDBPoCs(ctx, client, cveID)...)
	return out
}
