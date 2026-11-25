package nuclei

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestScan_NoTargetsReturnsNil(t *testing.T) {
	if err := Scan(context.Background(), nil, func(Finding) {}); err != nil {
		t.Errorf("expected nil error for an empty target list, got: %v", err)
	}
}

// TestUpdateTemplates_RealRun exercises the real `nuclei -update-templates`
// invocation against the actually-installed binary -- a real command,
// not a mock, matching this file's existing Available()-gated pattern.
// nuclei only actually re-downloads when a newer version exists, so a
// clean local install should complete quickly either way.
func TestUpdateTemplates_RealRun(t *testing.T) {
	if !Available() {
		t.Skip("nuclei not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := UpdateTemplates(ctx); err != nil {
		t.Errorf("expected a real nuclei -update-templates run to succeed, got: %v", err)
	}
}

func TestUpdateTemplates_NotInstalledReturnsErrNotInstalled(t *testing.T) {
	if Available() {
		t.Skip("this test only means something when nuclei is NOT installed")
	}
	if err := UpdateTemplates(context.Background()); err != ErrNotInstalled {
		t.Errorf("expected ErrNotInstalled, got: %v", err)
	}
}

// TestHTTPShapedRawRequest_FiltersNonHTTPNetworkProtocolRequests locks
// in a real bug found live: nuclei's "network" protocol templates (raw
// TCP, not HTTP -- e.g. pgsql-detect, which fingerprints a PostgreSQL
// server over its own wire protocol, confirmed via nuclei-templates'
// own docs) still populate the same JSON "request" field bbtool reads
// for HTTP templates, but with non-HTTP bytes. Passed through
// uncritically, that used to reach Finding.RawRequest and break "Send
// to Repeater" downstream with a confusing "could not determine the
// target host/port from this finding's URL" (url.Parse on a bare
// "host:port" matched-at string, no scheme, so no Host) instead of the
// correct, already-existing "no raw request was captured for this
// finding" every other non-HTTP-request finding gets.
func TestHTTPShapedRawRequest_FiltersNonHTTPNetworkProtocolRequests(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"real GET request", "GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n", "GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n"},
		{"real POST request", "POST /login HTTP/1.1\r\nHost: example.com\r\n\r\nuser=a", "POST /login HTTP/1.1\r\nHost: example.com\r\n\r\nuser=a"},
		{"empty", "", ""},
		{"non-HTTP binary-ish network protocol bytes", "\x00\x00\x00\x08\x04\xd2\x16/\x00\x00", ""},
		{"garbage text with no HTTP method", "not a real request at all", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := httpShapedRawRequest(c.raw); got != c.want {
				t.Errorf("httpShapedRawRequest(%q) = %q, want %q", c.raw, got, c.want)
			}
		})
	}
}

// TestRunNuclei_CapturesRawRequest proves nuclei's own JSONL output
// carries the exact raw request it sent (nuclei's -irr/-include-rr
// defaults to true, confirmed with a real local run before this was
// wired in) and that runNuclei threads it onto Finding.RawRequest --
// without waiting for a full-corpus Scan(), this runs a single fast
// template (no -headless) against a real local server so the test
// stays quick.
func TestRunNuclei_CapturesRawRequest(t *testing.T) {
	if !Available() {
		t.Skip("nuclei not installed")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>ok</body></html>"))
	}))
	defer srv.Close()

	tmp, err := os.CreateTemp("", "bbtool-nuclei-test-targets-*.txt")
	if err != nil {
		t.Fatalf("creating target list: %v", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(srv.URL + "/\n"); err != nil {
		t.Fatalf("writing target list: %v", err)
	}
	tmp.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var findings []Finding
	err = runNuclei(ctx, tmp.Name(), []string{"-t", "http/misconfiguration/http-missing-security-headers.yaml"}, func(f Finding) {
		findings = append(findings, f)
	})
	if err != nil {
		t.Fatalf("runNuclei error: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("expected at least one finding from the missing-security-headers template")
	}
	for _, f := range findings {
		if !strings.Contains(f.RawRequest, "GET / HTTP/1.1") {
			t.Errorf("expected the captured raw request to be the actual GET nuclei sent, got: %q", f.RawRequest)
		}
	}
}

// TestCheckTLSReachable_SucceedsAgainstARealTLSServer proves the
// mechanism against a real (local) TLS listener, not a mock -- a
// genuine handshake succeeding is what "OOB connectivity is fine"
// actually means.
func TestCheckTLSReachable_SucceedsAgainstARealTLSServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	host := srv.Listener.Addr().String() // "127.0.0.1:PORT"
	ok, detail := checkTLSReachable(context.Background(), []string{"nonexistent.invalid.example", host})
	if !ok {
		t.Fatalf("expected ok=true, got false (detail: %s)", detail)
	}
	if detail != host {
		t.Errorf("expected detail to name the server that worked (%s), got %q", host, detail)
	}
}

// TestCheckTLSReachable_FailsWhenNothingIsListening proves the
// negative case is reported honestly, with per-server detail.
func TestCheckTLSReachable_FailsWhenNothingIsListening(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // bound-then-closed: nothing listening, connection refused fast

	ok, detail := checkTLSReachable(context.Background(), []string{addr})
	if ok {
		t.Fatal("expected ok=false when nothing is listening")
	}
	if !strings.Contains(detail, addr) {
		t.Errorf("expected detail to mention %s, got %q", addr, detail)
	}
}

// TestCheckInteractshConnectivity_RealPublicServers is a live,
// informational check against nuclei's actual default OOB servers --
// not a pass/fail assertion (a real network's ability to reach them is
// exactly the kind of thing that varies by environment, which is the
// whole reason this function exists), but its result is logged so a
// test run against a new environment surfaces the same finding this
// feature was built from: on at least one real network, ALL of these
// were reset at the TLS layer, silently breaking every OOB-tagged
// nuclei template.
func TestCheckInteractshConnectivity_RealPublicServers(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live network check in -short mode")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ok, detail := CheckInteractshConnectivity(ctx)
	t.Logf("interactsh connectivity from this network: ok=%v detail=%s", ok, detail)
}

// TestScan_TwoPassesAgainstUnreachableTargetCompletes is the fast,
// always-on regression test for the two-pass fix: it doesn't wait for
// nuclei's real (multi-minute, see below) default-corpus pass to run
// to completion against a live target -- it just confirms Scan()
// issues both passes and returns cleanly (no panic, no hang, no
// crash) against a target nothing is listening on, where every
// request fails near-instantly rather than timing out.
func TestScan_TwoPassesAgainstUnreachableTargetCompletes(t *testing.T) {
	if !Available() {
		t.Skip("nuclei not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	err := Scan(ctx, []string{"http://127.0.0.1:1/search?q=1"}, func(Finding) {})
	if err != nil {
		t.Errorf("expected Scan to complete cleanly against an unreachable target, got: %v", err)
	}
}

// TestScan_CatchesRealVulnerabilitiesAcrossBothPasses is the slow,
// real, end-to-end regression test locking in the actual bug found
// and fixed here: comparing "Templates loaded for current scan"
// across flag combinations directly against the nuclei CLI showed
// -dast REPLACES nuclei's ~10,000-template default corpus rather than
// adding to it -- a single -dast invocation (what this package used
// to run) was silently skipping the vast majority of nuclei's real
// vulnerability coverage (every CVE/exposed-panel/misconfig/tech-
// detection template), not just missing a nice-to-have.
//
// This is genuinely slow (nuclei's real default corpus took ~8
// minutes against a single idle localhost target in direct testing --
// most of its ~10,000 templates are not web-specific, and many
// legitimately wait out a connection-refused/timeout against ports
// and protocols the target doesn't have) and is NOT part of the
// normal `go test ./...` run for that reason -- opt in with
// BBTOOL_RUN_SLOW_NUCLEI_TESTS=1 to actually re-verify this end to
// end; otherwise trust the fast smoke test above plus this recorded
// history for the underlying nuclei CLI behavior.
func TestRunCVETemplate_EmptyArgsReturnFalse(t *testing.T) {
	if _, ok := RunCVETemplate(context.Background(), "", "CVE-2020-25213"); ok {
		t.Error("expected ok=false for an empty target")
	}
	if _, ok := RunCVETemplate(context.Background(), "https://example.com", ""); ok {
		t.Error("expected ok=false for an empty CVE ID")
	}
}

// TestRunCVETemplate_NoMatchingTemplateReturnsFalseFast locks in the
// real bug found while building this: nuclei templates do NOT tag
// themselves with their own CVE ID (a real template's `tags:` line is
// just generic categories like cve,cve2020,wordpress,rce -- confirmed
// by reading CVE-2020-25213.yaml directly), so a -tags-based lookup
// silently matched nothing for every single CVE ("no templates
// provided for scan" from nuclei itself). RunCVETemplate uses -id
// instead, which matches a template's own `id:` field -- reliably the
// exact CVE ID for every CVE template. This test just proves a
// made-up, non-existent CVE ID correctly returns ok=false rather than
// hanging or erroring.
func TestRunCVETemplate_NoMatchingTemplateReturnsFalseFast(t *testing.T) {
	if !Available() {
		t.Skip("nuclei not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, ok := RunCVETemplate(ctx, "https://example.com", "CVE-1999-99999999"); ok {
		t.Error("expected ok=false for a CVE ID with no matching nuclei template")
	}
}

// TestRunCVETemplate_ConfirmsRealCVEMatch runs nuclei's own real,
// unmodified CVE-2018-17207 template (Duplicator leftover installer
// exposure -- the same CVE wpplugincve's own native catalog covers,
// chosen here because its template is a simple, easily-faked
// POST+word-match+version-compare, unlike most CVE templates which
// need a much more elaborate vulnerable fixture) against a fake server
// built to satisfy that exact template's matchers, proving
// RunCVETemplate really does invoke the real template and parse a
// genuine match, not just a hardcoded "it ran" assumption.
func TestRunCVETemplate_ConfirmsRealCVEMatch(t *testing.T) {
	if os.Getenv("BBTOOL_RUN_SLOW_NUCLEI_TESTS") == "" {
		t.Skip("slow real nuclei template test -- set BBTOOL_RUN_SLOW_NUCLEI_TESTS=1 to run it")
	}
	if !Available() {
		t.Skip("nuclei not installed")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/installer-backup.php" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`<title>Duplicator</title><body>dupx-header-version Plugin Version: 1.2.41<br>Deployment Path: /var/www/html</body>`))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	f, ok := RunCVETemplate(ctx, srv.URL, "CVE-2018-17207")
	if !ok {
		t.Fatal("expected RunCVETemplate to confirm a real match against the fake vulnerable Duplicator fixture")
	}
	if !f.Exploited {
		t.Errorf("expected Exploited=true, got %+v", f)
	}
	if f.TemplateID != "CVE-2018-17207" {
		t.Errorf("expected TemplateID CVE-2018-17207, got %q", f.TemplateID)
	}
}

func TestScan_CatchesRealVulnerabilitiesAcrossBothPasses(t *testing.T) {
	if os.Getenv("BBTOOL_RUN_SLOW_NUCLEI_TESTS") == "" {
		t.Skip("slow (~10+ min) real end-to-end nuclei corpus test -- set BBTOOL_RUN_SLOW_NUCLEI_TESTS=1 to run it")
	}
	if !Available() {
		t.Skip("nuclei not installed")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Write([]byte("<html><body><p>You searched for: " + q + "</p></body></html>"))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	var findings []Finding
	if err := Scan(ctx, []string{srv.URL + "/search?q=1"}, func(f Finding) {
		findings = append(findings, f)
	}); err != nil {
		t.Fatalf("Scan error: %v", err)
	}

	var sawXSS, sawDefaultCorpusMatch bool
	for _, f := range findings {
		if f.TemplateID == "reflected-xss" {
			sawXSS = true
		}
		if f.TemplateID == "http-missing-security-headers" || f.TemplateID == "tech-detect" {
			sawDefaultCorpusMatch = true
		}
	}
	if !sawXSS {
		t.Errorf("expected the DAST pass's reflected-xss template to match, got %d finding(s): %+v", len(findings), findings)
	}
	if !sawDefaultCorpusMatch {
		t.Errorf("expected a default-corpus template (missing-security-headers/tech-detect) to match -- "+
			"this is exactly what a -dast-only invocation would miss, got %d finding(s): %+v", len(findings), findings)
	}
}

// TestIsPoCConfirmed_DistinguishesDetectionFromExploitation locks in the
// core of the RunCVETemplate overclaim fix: a version/banner/panel
// DETECTION match must NOT clear the Exploited bar, while a hand-vetted
// request/response PoC match must. The inputs are real nuclei JSONL
// lines parsed through the exact same nucleiResult struct RunCVETemplate
// uses, so this also pins the "type" / "matcher-status" json tags.
func TestIsPoCConfirmed_DistinguishesDetectionFromExploitation(t *testing.T) {
	cases := []struct {
		name  string
		jsonl string
		want  bool
	}{
		{
			// Version-only detection: a CVE template that merely confirms a
			// vulnerable-looking version. Real HTTP request + matcher-status
			// true, but the template is NOT on the PoC allowlist -> weak.
			name: "version-only matcher (not allowlisted) -> not confirmed",
			jsonl: `{"template-id":"CVE-2021-24762","type":"http","matcher-status":true,` +
				`"host":"https://t.example","matched-at":"https://t.example/readme.txt",` +
				`"extracted-results":["1.2.3"],"info":{"name":"Plugin x <1.2.4","severity":"high"},` +
				`"request":"GET /readme.txt HTTP/1.1\r\nHost: t.example\r\n\r\n"}`,
			want: false,
		},
		{
			// Hand-vetted response-matcher PoC template on the allowlist,
			// real HTTP request, matcher fired -> confirmed exploitation.
			name: "allowlisted response-matcher PoC -> confirmed",
			jsonl: `{"template-id":"CVE-2018-17207","type":"http","matcher-status":true,` +
				`"host":"https://t.example","matched-at":"https://t.example/installer-backup.php",` +
				`"info":{"name":"Duplicator installer exposure","severity":"high"},` +
				`"request":"GET /installer-backup.php HTTP/1.1\r\nHost: t.example\r\n\r\n"}`,
			want: true,
		},
		{
			// Allowlisted CVE but a raw-protocol (network) banner grab: the
			// "request" field is non-HTTP bytes -> httpShapedRawRequest gate
			// rejects it, so never confirmed.
			name: "allowlisted but non-HTTP banner request -> not confirmed",
			jsonl: `{"template-id":"CVE-2018-17207","type":"network","matcher-status":true,` +
				`"host":"t.example:5432","matched-at":"t.example:5432",` +
				`"info":{"name":"pg banner","severity":"high"},` +
				`"request":"\u0000\u0000\u0000\u0008\u0004Òpostgres"}`,
			want: false,
		},
		{
			// Allowlisted + HTTP request but no matcher actually fired
			// (extractor-only line) -> not confirmed.
			name: "allowlisted http but matcher-status false -> not confirmed",
			jsonl: `{"template-id":"CVE-2018-17207","type":"http","matcher-status":false,` +
				`"host":"https://t.example","matched-at":"https://t.example/",` +
				`"info":{"name":"Duplicator","severity":"high"},` +
				`"request":"GET / HTTP/1.1\r\nHost: t.example\r\n\r\n"}`,
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var r nucleiResult
			if err := json.Unmarshal([]byte(tc.jsonl), &r); err != nil {
				t.Fatalf("unmarshal JSONL: %v", err)
			}
			if got := isPoCConfirmed(r); got != tc.want {
				t.Errorf("isPoCConfirmed = %v, want %v (parsed: %+v)", got, tc.want, r)
			}
		})
	}
}
