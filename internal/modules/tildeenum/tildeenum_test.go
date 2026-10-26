package tildeenum

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// mockEntry is one fake 8.3 short-name entry in a fake IIS directory.
type mockEntry struct {
	name string // upper-case 8-char-or-fewer name part, e.g. "REPORT"
	ctr  int
	ext  string // upper-case extension part, "" if none
}

func (e mockEntry) short() string {
	s := e.name + "~" + strconv.Itoa(e.ctr)
	if e.ext != "" {
		s += "." + e.ext
	}
	return s
}

// parseSegment mirrors this package's own magic-segment shape so the
// mock server can decide match/no-match exactly the way a real IIS
// box's tilde parser would, without hardcoding per-test-case request
// strings.
func parseSegment(seg string) (kind, prefix string, counter int, extPrefix string) {
	idx := strings.Index(seg, "~")
	if idx < 0 {
		return "invalid", "", 0, ""
	}
	before := seg[:idx]
	after := seg[idx+1:]
	i := 0
	for i < len(after) && after[i] >= '0' && after[i] <= '9' {
		i++
	}
	counter, _ = strconv.Atoi(after[:i])
	rest := after[i:]
	if strings.HasPrefix(rest, ".") {
		extPrefix = strings.TrimSuffix(strings.TrimPrefix(rest, "."), "*")
		return "ext", strings.TrimSuffix(before, "*"), counter, extPrefix
	}
	return "name", strings.TrimSuffix(before, "*"), counter, ""
}

// newFakeIIS builds a real server that reproduces the tilde-parsing
// status-code differential this package looks for, backed by a small
// fake filesystem: dirs maps an upper-cased directory key ("" for the
// webroot, "ADMINB~1" for a nested directory) to the short-name
// entries that "exist" there. When vulnerable is false, every magic
// probe gets the exact same status regardless of content -- the
// patched/hardened/no-8.3-generation case this package must report
// nothing for.
func newFakeIIS(t *testing.T, vulnerable bool, dirs map[string][]mockEntry) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		path := strings.TrimPrefix(r.URL.Path, "/")
		parts := strings.Split(path, "/")
		if len(parts) >= 2 && strings.HasPrefix(parts[len(parts)-1], "bbtool-tilde-probe") {
			if !vulnerable {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			segment := parts[len(parts)-2]
			dirKey := strings.ToUpper(strings.Join(parts[:len(parts)-2], "/"))
			kind, prefix, counter, extPrefix := parseSegment(segment)
			matched := false
			for _, e := range dirs[dirKey] {
				if e.ctr != counter {
					continue
				}
				switch kind {
				case "name":
					if strings.HasPrefix(e.name, strings.ToUpper(prefix)) {
						matched = true
					}
				case "ext":
					if e.name == strings.ToUpper(prefix) && strings.HasPrefix(e.ext, strings.ToUpper(extPrefix)) {
						matched = true
					}
				}
				if matched {
					break
				}
			}
			if matched {
				w.WriteHeader(http.StatusBadRequest)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}

		// Direct (non-magic) request -- classify() or a final direct
		// fetch of a resolved short name.
		key := strings.ToUpper(path)
		if _, isDir := dirs[key]; isDir {
			http.Redirect(w, r, "/"+path+"/", http.StatusMovedPermanently)
			return
		}
		parentKey := ""
		leaf := key
		if idx := strings.LastIndex(path, "/"); idx >= 0 {
			parentKey = strings.ToUpper(path[:idx])
			leaf = strings.ToUpper(path[idx+1:])
		}
		for _, e := range dirs[parentKey] {
			if e.short() == leaf {
				fmt.Fprint(w, "ok")
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	})
	return httptest.NewServer(mux)
}

func TestScan_ResolvesFileAndRecursesIntoDirectory(t *testing.T) {
	dirs := map[string][]mockEntry{
		"":         {{name: "REPORT", ctr: 1, ext: "TXT"}, {name: "ADMINB", ctr: 1, ext: ""}},
		"ADMINB~1": {{name: "SECRET", ctr: 1, ext: "TXT"}},
	}

	srv := newFakeIIS(t, true, dirs)
	defer srv.Close()

	findings := Scan(context.Background(), http.DefaultClient, srv.URL+"/", nil, func(msg string) { t.Log(msg) })
	if len(findings) == 0 {
		t.Fatal("expected at least one finding")
	}

	var gotFile, gotDir bool
	for _, f := range findings {
		if !f.Exploited {
			t.Errorf("expected Exploited=true, got false: %+v", f)
		}
		if f.RawRequest == "" {
			t.Errorf("expected a captured raw request, got none: %+v", f)
		}
		if strings.Contains(f.Evidence, "REPORT~1.TXT") {
			gotFile = true
		}
		if strings.Contains(f.Evidence, "ADMINB~1/SECRET~1.TXT") {
			gotDir = true
		}
	}
	if !gotFile {
		t.Errorf("expected a finding resolving REPORT~1.TXT at the webroot, got: %+v", findings)
	}
	if !gotDir {
		t.Errorf("expected recursion into ADMINB~1 to resolve SECRET~1.TXT, got: %+v", findings)
	}
}

func TestScan_NotVulnerable_ReportsNothing(t *testing.T) {
	dirs := map[string][]mockEntry{"": {{name: "REPORT", ctr: 1, ext: "TXT"}}}
	srv := newFakeIIS(t, false, dirs)
	defer srv.Close()

	findings := Scan(context.Background(), http.DefaultClient, srv.URL+"/", nil, func(msg string) { t.Log(msg) })
	if len(findings) != 0 {
		t.Fatalf("expected no findings against a non-differential (patched/normalized) server, got: %+v", findings)
	}
}

func TestScan_EmptyDirectory_ReportsGenericConfirmationOnly(t *testing.T) {
	// Root has zero short-named entries with counter 1 (so charset
	// resolution can never find a first character), but the server
	// still fakes a match for the bare confirm() probes below (via a
	// dummy entry that never actually gets matched by any real
	// charset character) -- to keep this test simple, instead give
	// the mock a single entry whose name uses a character NOT in this
	// package's own charset, so confirm() sees a genuine differential
	// (bare "*~1*" matches something) but resolveChars can never find
	// the first character.
	dirs := map[string][]mockEntry{"": {{name: "éééééé", ctr: 1, ext: ""}}}
	srv := newFakeIIS(t, true, dirs)
	defer srv.Close()

	findings := Scan(context.Background(), http.DefaultClient, srv.URL+"/", nil, func(msg string) { t.Log(msg) })
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 generic confirmation finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != SeverityLow {
		t.Errorf("expected SeverityLow for an unresolved confirmation, got %q", findings[0].Severity)
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited=true (the disclosure primitive itself IS confirmed), got false")
	}
}

// newPatternArtifactServer reproduces the live false-positive found
// 2026-10-05 against dotsquares.com's own hosts (including a genuine
// Microsoft-IIS/10.0 one): the magic wildcard probes "*~1*"/"*~9*" come
// back stable and mutually different, but driven ENTIRELY by the
// counter digit in the segment -- never by whether any real entry
// actually matches. Scan must report NOTHING against this, since the
// differential confirm() would otherwise trust isn't real.
func newPatternArtifactServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		path := strings.TrimPrefix(r.URL.Path, "/")
		parts := strings.Split(path, "/")
		if len(parts) >= 2 && strings.HasPrefix(parts[len(parts)-1], "bbtool-tilde-probe") {
			_, _, counter, _ := parseSegment(parts[len(parts)-2])
			if counter == 1 {
				w.WriteHeader(http.StatusNotFound) // "match" status -- same for EVERY stem
			} else {
				w.WriteHeader(http.StatusFound) // "no-match" status -- same for EVERY stem
			}
			return
		}
		w.WriteHeader(http.StatusFound) // every direct/plain path also just "redirects", same as the live target
	})
	return httptest.NewServer(mux)
}

func TestScan_NoFalsePositiveOnPatternShapeArtifact(t *testing.T) {
	srv := newPatternArtifactServer(t)
	defer srv.Close()

	findings := Scan(context.Background(), http.DefaultClient, srv.URL+"/", nil, func(msg string) { t.Log(msg) })
	if len(findings) != 0 {
		t.Fatalf("expected no findings -- the status differential is driven by the counter digit alone, not real content, got: %+v", findings)
	}
}

// newUncorroboratedServer reproduces the OTHER half of the same live
// incident: here the wildcard differential genuinely reflects real
// prefix matching (passes the pattern-shape artifact check -- an
// invented random stem correctly gets the no-match status), but EVERY
// direct, non-magic fetch -- whether for a real resolved entry or a
// totally nonexistent path -- gets the exact same generic response
// (a site-wide auth-wall redirect, exactly like the live target). A
// resolved name here can never be independently corroborated.
func newUncorroboratedServer(t *testing.T, dirs map[string][]mockEntry) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		path := strings.TrimPrefix(r.URL.Path, "/")
		parts := strings.Split(path, "/")
		if len(parts) >= 2 && strings.HasPrefix(parts[len(parts)-1], "bbtool-tilde-probe") {
			segment := parts[len(parts)-2]
			dirKey := strings.ToUpper(strings.Join(parts[:len(parts)-2], "/"))
			kind, prefix, counter, extPrefix := parseSegment(segment)
			matched := false
			for _, e := range dirs[dirKey] {
				if e.ctr != counter {
					continue
				}
				switch kind {
				case "name":
					if strings.HasPrefix(e.name, strings.ToUpper(prefix)) {
						matched = true
					}
				case "ext":
					if e.name == strings.ToUpper(prefix) && strings.HasPrefix(e.ext, strings.ToUpper(extPrefix)) {
						matched = true
					}
				}
				if matched {
					break
				}
			}
			if matched {
				w.WriteHeader(http.StatusBadRequest)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		// Every direct fetch -- real entry or not -- redirects to the
		// SAME generic location, indistinguishable from each other.
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	return httptest.NewServer(mux)
}

func TestScan_DowngradesUncorroboratedResolution(t *testing.T) {
	dirs := map[string][]mockEntry{"": {{name: "REPORT", ctr: 1, ext: "TXT"}}}
	srv := newUncorroboratedServer(t, dirs)
	defer srv.Close()

	findings := Scan(context.Background(), http.DefaultClient, srv.URL+"/", nil, func(msg string) { t.Log(msg) })
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Exploited {
		t.Errorf("expected Exploited=false -- the resolved name can't be independently corroborated, got true: %+v", f)
	}
	if f.Severity != SeverityLow {
		t.Errorf("expected SeverityLow for an uncorroborated resolution, got %q", f.Severity)
	}
	if !strings.Contains(f.Title, "unconfirmed") {
		t.Errorf("expected title to say unconfirmed, got %q", f.Title)
	}
}

func TestLooksLikeIIS(t *testing.T) {
	cases := []struct {
		name    string
		server  string
		headers map[string]string
		tech    []string
		want    bool
	}{
		{"IIS server header", "Microsoft-IIS/10.0", nil, nil, true},
		{"lowercase iis in server header", "some-iis/2.0 proxy", nil, nil, true},
		{"aspnet version header", "nginx", map[string]string{"X-Aspnet-Version": "4.0.30319"}, nil, true},
		{"powered-by asp.net", "nginx", map[string]string{"X-Powered-By": "ASP.NET"}, nil, true},
		{"webanalyze IIS tech", "nginx", nil, []string{"IIS"}, true},
		{"webanalyze ASP.NET tech", "nginx", nil, []string{"Microsoft ASP.NET"}, true},
		{"nothing matches", "nginx", map[string]string{"X-Powered-By": "PHP/8.1"}, []string{"WordPress"}, false},
		{"apache, no signals", "Apache/2.4", nil, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := LooksLikeIIS(tc.server, tc.headers, tc.tech); got != tc.want {
				t.Errorf("LooksLikeIIS(%q, %v, %v) = %v, want %v", tc.server, tc.headers, tc.tech, got, tc.want)
			}
		})
	}
}
