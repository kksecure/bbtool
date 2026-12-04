package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	_ "modernc.org/sqlite"

	"bbtool/internal/modules/reverseip"
	"bbtool/internal/modules/sqlmap"
	"bbtool/internal/rawreq"
	"bbtool/internal/scan"
	"bbtool/internal/scope"
	"bbtool/internal/sse"
	"bbtool/internal/store"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	st := store.OpenTest(t)
	hub := sse.NewHub()
	orch := scan.New(st, hub)
	srv := NewServer(st, hub, orch)
	// A test that starts a real scan must stop it (and its browsers)
	// before the store goes away -- otherwise its Chrome instances and
	// their temp profiles outlived the test binary.
	t.Cleanup(func() {
		orch.Shutdown(30 * time.Second)
		srv.CloseBrowsers()
	})
	return srv
}

// TestCreateScanRequest_ToScope_CarriesEveryOptIntoScope locks in a
// real bug: createScanRequest and scope.Scope had drifted out of sync
// -- EnableVisibleBrowserDemo existed on scope.Scope and was sent by
// the frontend, but toScope() never copied it over, so every scan
// silently ran with the "Watch it happen" browser demo off regardless
// of what the New Scan form's checkbox was set to, with no error
// anywhere. Asserting every bool/string field here (not just the new
// SingleHostOnly one) is deliberate -- this exact shape of bug (a field
// added to scope.Scope and the frontend, but never wired into this one
// manual mapping function) has already happened once.
func TestCreateScanRequest_ToScope_CarriesEveryOptIntoScope(t *testing.T) {
	req := createScanRequest{
		TargetDomain:                  "example.com",
		EnablePortScan:                true,
		EnableWPScan:                  true,
		EnableDirectoryFuzzing:        true,
		EnableHiddenParamDiscovery:    true,
		EnableFileUploadTest:          true,
		CheckCDNScripts:               true,
		EnableAuthHardeningTest:       true,
		EnableBusinessLogicTest:       true,
		EnableRaceConditionTest:       true,
		APIDocsSource:                 "https://example.com/openapi.json",
		MaxRPS:                        10,
		EnableMassAssignmentTest:      true,
		EnableStoredXSSTest:           true,
		EnableRequestSmugglingTest:    true,
		EnableVerticalBOLAWriteTest:   true,
		EnableAggressiveExploit:       true,
		EnableBlindSQLiExtractionTest: true,
		EnableCVELookup:               true,
		EnableVisibleBrowserDemo:      true,
		EnableLiveBrowser:             true,
		SingleHostOnly:                true,
		SinglePageURL:                 "https://example.com/checkout",
		CookieCredentials:             []scope.CookieCredential{{Host: "portal.example.com", Cookie: "session=abc"}},
		BurpMCPAddr:                   "127.0.0.1:9876",
	}
	sc := req.toScope()

	if !sc.EnablePortScan || !sc.EnableWPScan || !sc.EnableDirectoryFuzzing || !sc.EnableHiddenParamDiscovery || !sc.EnableFileUploadTest || !sc.CheckCDNScripts ||
		!sc.EnableAuthHardeningTest || !sc.EnableBusinessLogicTest || !sc.EnableRaceConditionTest ||
		!sc.EnableMassAssignmentTest || !sc.EnableStoredXSSTest || !sc.EnableRequestSmugglingTest ||
		!sc.EnableVerticalBOLAWriteTest || !sc.EnableAggressiveExploit || !sc.EnableBlindSQLiExtractionTest || !sc.EnableCVELookup ||
		!sc.EnableVisibleBrowserDemo || !sc.EnableLiveBrowser || !sc.SingleHostOnly {
		t.Errorf("toScope() dropped at least one bool opt-in: %+v", sc)
	}
	if sc.RootDomain != "example.com" {
		t.Errorf("RootDomain = %q, want %q", sc.RootDomain, "example.com")
	}
	if sc.APIDocsSource != req.APIDocsSource {
		t.Errorf("APIDocsSource = %q, want %q", sc.APIDocsSource, req.APIDocsSource)
	}
	if sc.MaxRPS != req.MaxRPS {
		t.Errorf("MaxRPS = %d, want %d (toScope dropped the rate cap)", sc.MaxRPS, req.MaxRPS)
	}
	// Normalized must carry MaxRPS through AND clamp it to [0,100].
	if got := sc.Normalized().MaxRPS; got != 10 {
		t.Errorf("Normalized().MaxRPS = %d, want 10 (dropped by Normalized)", got)
	}
	if got := (scope.Scope{MaxRPS: 999}).Normalized().MaxRPS; got != 100 {
		t.Errorf("Normalized() clamp: MaxRPS 999 -> %d, want 100", got)
	}
	if got := (scope.Scope{MaxRPS: -5}).Normalized().MaxRPS; got != 0 {
		t.Errorf("Normalized() clamp: MaxRPS -5 -> %d, want 0 (no limit)", got)
	}
	if sc.BurpMCPAddr != req.BurpMCPAddr {
		t.Errorf("BurpMCPAddr = %q, want %q", sc.BurpMCPAddr, req.BurpMCPAddr)
	}
	if sc.SinglePageURL != req.SinglePageURL {
		t.Errorf("SinglePageURL = %q, want %q", sc.SinglePageURL, req.SinglePageURL)
	}
	if len(sc.CookieCredentials) != 1 || sc.CookieCredentials[0].Host != "portal.example.com" {
		t.Errorf("CookieCredentials dropped by toScope(): %+v", sc.CookieCredentials)
	}
}

// TestSubmitSessionCookie_UnknownHostReturns400 proves the popup's
// submission endpoint fails cleanly (not a 500) for a host with no
// active session watch -- a stale popup left open from a scan that's
// since finished, say.
func TestSubmitSessionCookie_UnknownHostReturns400(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: "s1", TargetDomain: "example.com", ScopeJSON: `{"rootDomain":"example.com"}`, Status: store.StatusRunning, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	body := strings.NewReader(`{"host":"example.com","cookie":"session=abc"}`)
	resp, err := http.Post(fmt.Sprintf("%s/api/scans/s1/session-cookie", httpSrv.URL), "application/json", body)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (no session watch registered for that host)", resp.StatusCode)
	}
}

// TestSubmitSessionCookie_MissingFieldsReturns400 proves both host and
// cookie are required, rather than silently no-op-ing on a partial body.
func TestSubmitSessionCookie_MissingFieldsReturns400(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: "s1", TargetDomain: "example.com", ScopeJSON: `{"rootDomain":"example.com"}`, Status: store.StatusRunning, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	resp, err := http.Post(fmt.Sprintf("%s/api/scans/s1/session-cookie", httpSrv.URL), "application/json", strings.NewReader(`{"host":"example.com"}`))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (missing cookie field)", resp.StatusCode)
	}
}

// TestSpaFallback_DeepLinkServesIndexWithoutRedirect locks in a real
// bug: routing an unknown deep link (a react-router path like
// /scans/abc123, not a real file) back through http.FileServer with
// the path rewritten to "/index.html" tripped FileServer's own
// built-in redirect for any path ending in "/index.html" (it 301s to
// strip that suffix, for URL canonicalization) -- turning every
// SPA deep link/refresh into a redirect loop that ultimately 404s
// instead of loading the app shell.
func TestSpaFallback_DeepLinkServesIndexWithoutRedirect(t *testing.T) {
	webFS := fstest.MapFS{
		"index.html":    {Data: []byte("<html>app shell</html>")},
		"assets/app.js": {Data: []byte("console.log('hi')")},
	}
	fileServer := http.FileServer(http.FS(webFS))
	handler := spaFallback(webFS, fileServer)

	req := httptest.NewRequest(http.MethodGet, "/scans/abc123-def456", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (no redirect for an unknown deep link)", rec.Code)
	}
	if rec.Body.String() != "<html>app shell</html>" {
		t.Errorf("body = %q, want the index.html shell", rec.Body.String())
	}
}

func TestSpaFallback_RealAssetServedNormally(t *testing.T) {
	webFS := fstest.MapFS{
		"index.html":    {Data: []byte("<html>app shell</html>")},
		"assets/app.js": {Data: []byte("console.log('hi')")},
	}
	fileServer := http.FileServer(http.FS(webFS))
	handler := spaFallback(webFS, fileServer)

	req := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != "console.log('hi')" {
		t.Errorf("body = %q, want the real asset content", rec.Body.String())
	}
}

// TestDeleteScan_RemovesCompletedScan is a real end-to-end check of
// the DELETE /api/scans/{id} route (not just the store layer): a
// completed scan can be deleted and a second GET for it 404s.
func TestDeleteScan_RemovesCompletedScan(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: store.StatusCompleted, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	req, _ := http.NewRequest(http.MethodDelete, httpSrv.URL+"/api/scans/s1", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, want 202 (deleted in the background)", resp.StatusCode)
	}

	// Gone once the background delete finishes.
	deadline := time.Now().Add(15 * time.Second)
	for {
		getResp, err := http.Get(httpSrv.URL + "/api/scans/s1")
		if err != nil {
			t.Fatalf("GET request: %v", err)
		}
		getResp.Body.Close()
		if getResp.StatusCode == http.StatusNotFound {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("scan still there %s after delete (status %d)", 15*time.Second, getResp.StatusCode)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestGetReport_IdsParamFiltersFindings locks in the report-selection
// feature: passing ?ids=<comma-separated finding IDs> restricts the
// generated report to exactly those findings, so a person can pick
// which findings actually belong in a client-facing report instead of
// always getting every single one.
func TestGetReport_IdsParamFiltersFindings(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: store.StatusCompleted, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	keepID, err := srv.st.InsertFinding(t.Context(), store.Finding{ScanID: "s1", Source: "webenum", Title: "keep me", Severity: "high"})
	if err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}
	if _, err := srv.st.InsertFinding(t.Context(), store.Finding{ScanID: "s1", Source: "webenum", Title: "leave me out", Severity: "low"}); err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	resp, err := http.Get(fmt.Sprintf("%s/api/scans/s1/report?format=md&ids=%d", httpSrv.URL, keepID))
	if err != nil {
		t.Fatalf("GET report: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "keep me") {
		t.Errorf("expected the selected finding's title in the report, got: %s", body)
	}
	if strings.Contains(string(body), "leave me out") {
		t.Errorf("expected the unselected finding to be excluded from the report, got: %s", body)
	}
}

// TestGetReport_NoIdsParamIncludesEveryFinding ensures the default,
// no-selection-made behavior is unchanged: every finding is included
// when the "ids" query param is absent entirely.
func TestGetReport_NoIdsParamIncludesEveryFinding(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: "s1", TargetDomain: "example.com", ScopeJSON: "{}", Status: store.StatusCompleted, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if _, err := srv.st.InsertFinding(t.Context(), store.Finding{ScanID: "s1", Source: "webenum", Title: "finding one", Severity: "high"}); err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}
	if _, err := srv.st.InsertFinding(t.Context(), store.Finding{ScanID: "s1", Source: "webenum", Title: "finding two", Severity: "low"}); err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	resp, err := http.Get(httpSrv.URL + "/api/scans/s1/report?format=md")
	if err != nil {
		t.Fatalf("GET report: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "finding one") || !strings.Contains(string(body), "finding two") {
		t.Errorf("expected both findings with no ids param, got: %s", body)
	}
}

// TestDeleteScan_RefusesRunningScan ensures a scan the orchestrator
// might still be actively writing findings/assets against can't be
// deleted out from under it -- doing so would make every subsequent
// INSERT for that scan_id fail its own foreign key constraint instead
// of cleanly finishing or erroring in an understandable way.
func TestDeleteScan_RefusesRunningScan(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: "s2", TargetDomain: "example.com", ScopeJSON: "{}", Status: store.StatusRunning, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	req, _ := http.NewRequest(http.MethodDelete, httpSrv.URL+"/api/scans/s2", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want 409", resp.StatusCode)
	}

	if _, err := srv.st.GetScan(t.Context(), "s2"); err != nil {
		t.Error("expected the running scan to still exist after a refused delete")
	}
}

// TestResumeScan_RefusesCompletedScan ensures a scan with nothing left
// to resume can't be re-launched by mistake.
func TestResumeScan_RefusesCompletedScan(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: "s3", TargetDomain: "example.com", ScopeJSON: "{}", Status: store.StatusCompleted, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	resp, err := http.Post(httpSrv.URL+"/api/scans/s3/resume", "application/json", nil)
	if err != nil {
		t.Fatalf("POST resume: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want 409", resp.StatusCode)
	}
}

// TestCreateScan_RejectsDuplicateForSameDomain locks in the duplicate-
// scan guard: found live -- the same domain could have two scans
// running at once, doubling load on both this machine's resources
// (2x the browser/nuclei/wpscan usage) and the target itself (2x the
// request volume it sees), completely uncoordinated with each other.
func TestCreateScan_RejectsDuplicateForSameDomain(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: "already-running", TargetDomain: "example.com", ScopeJSON: "{}", Status: store.StatusRunning, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	body := strings.NewReader(`{"targetDomain":"example.com"}`)
	resp, err := http.Post(httpSrv.URL+"/api/scans", "application/json", body)
	if err != nil {
		t.Fatalf("POST /api/scans: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want 409", resp.StatusCode)
	}
}

// TestCreateScan_AllowsDifferentDomainWhileOneIsRunning proves the
// guard is scoped to the SAME domain only -- an unrelated domain must
// still be free to start a scan of its own.
func TestCreateScan_AllowsDifferentDomainWhileOneIsRunning(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: "already-running", TargetDomain: "example.com", ScopeJSON: "{}", Status: store.StatusRunning, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	body := strings.NewReader(`{"targetDomain":"other-example.com"}`)
	resp, err := http.Post(httpSrv.URL+"/api/scans", "application/json", body)
	if err != nil {
		t.Fatalf("POST /api/scans: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201", resp.StatusCode)
	}
}

// TestResumeScan_RejectsWhenSameDomainAlreadyActive is the same guard
// on the resume path: resuming scan A must not be allowed to start
// running alongside an already-active scan B of the identical domain.
func TestResumeScan_RejectsWhenSameDomainAlreadyActive(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: "stopped", TargetDomain: "example.com", ScopeJSON: "{}", Status: store.StatusCancelled, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: "already-running", TargetDomain: "example.com", ScopeJSON: "{}", Status: store.StatusRunning, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	resp, err := http.Post(httpSrv.URL+"/api/scans/stopped/resume", "application/json", nil)
	if err != nil {
		t.Fatalf("POST resume: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want 409", resp.StatusCode)
	}
}

func TestResumeScan_NotFoundForUnknownID(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	resp, err := http.Post(httpSrv.URL+"/api/scans/does-not-exist/resume", "application/json", nil)
	if err != nil {
		t.Fatalf("POST resume: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
}

// TestResumeScan_ContinuesFromStoredPhaseAndCleansUpDuplicates is a
// real end-to-end check of the whole resume mechanism through the
// actual HTTP route and the real Orchestrator (not just the store
// layer): a cancelled scan recorded as having stopped in "webenum"
// resumes from there, a finding left behind by the interrupted
// attempt of that same phase is cleaned up, and a finding from an
// earlier, already-completed phase survives untouched.
func TestResumeScan_ContinuesFromStoredPhaseAndCleansUpDuplicates(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()
	ctx := t.Context()

	if err := srv.st.CreateScan(ctx, store.Scan{
		ID: "s4", TargetDomain: "example.com", ScopeJSON: `{"rootDomain":"example.com"}`, Status: store.StatusCancelled, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if _, err := srv.st.InsertFinding(ctx, store.Finding{ScanID: "s4", Source: "probe", Title: "from the completed probe phase", Severity: "info"}); err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}
	// A real phase transition is never this fast, but in this test
	// nothing else separates the two calls in real time -- without a
	// deliberate gap here (matching the one already below, between the
	// interrupted attempt's own finding and the resume it precedes),
	// time.Now() can return the IDENTICAL instant for this insert and
	// the UpdateScanPhase call right after it on a fast local run,
	// which makes DeleteFindingsSince's own (deliberately inclusive)
	// "created_at >= cutoff" correctly, but here wrongly for the
	// test's intent, sweep up this "already completed" finding too.
	time.Sleep(10 * time.Millisecond)

	if err := srv.st.UpdateScanPhase(ctx, "s4", "webenum"); err != nil {
		t.Fatalf("UpdateScanPhase: %v", err)
	}
	time.Sleep(10 * time.Millisecond)
	if _, err := srv.st.InsertFinding(ctx, store.Finding{ScanID: "s4", Source: "webenum", Title: "left behind by the interrupted attempt", Severity: "info"}); err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	resp, err := http.Post(httpSrv.URL+"/api/scans/s4/resume", "application/json", nil)
	if err != nil {
		t.Fatalf("POST resume: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	deadline := time.Now().Add(10 * time.Second)
	var final store.Scan
	for time.Now().Before(deadline) {
		final, err = srv.st.GetScan(ctx, "s4")
		if err != nil {
			t.Fatalf("GetScan: %v", err)
		}
		if final.Status == store.StatusCompleted || final.Status == store.StatusFailed {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if final.Status != store.StatusCompleted {
		t.Fatalf("resumed scan ended as %q (error: %q), want completed", final.Status, final.Error)
	}

	findings, err := srv.st.ListFindings(ctx, "s4", "")
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	var titles []string
	for _, f := range findings {
		titles = append(titles, f.Title)
	}
	foundOld, foundDuplicate := false, false
	for _, ti := range titles {
		if ti == "from the completed probe phase" {
			foundOld = true
		}
		if ti == "left behind by the interrupted attempt" {
			foundDuplicate = true
		}
	}
	if !foundOld {
		t.Errorf("expected the pre-cutoff finding to survive resume, got titles: %v", titles)
	}
	if foundDuplicate {
		t.Errorf("expected the interrupted attempt's finding to be cleaned up by resume, got titles: %v", titles)
	}
}

// TestResumeScan_EditedSettingsPersistScopeAndCompletes is a real
// end-to-end check of the "edit settings & resume" flow's HTTP/
// persistence plumbing: resuming with a body that edits the scope
// (adding BOLA credentials -- a field earliestAffectedPhase forces
// back to "authcrawl", verified directly at the unit level in
// internal/scan's TestEarliestAffectedPhase_BOLACredentialsChangeForcesAuthCrawl)
// persists the new scope immediately and the scan runs to completion
// without error against zero known hosts (this scan never had a real
// probe phase, so recon/probe reconstruct to an empty host list --
// every later phase then finishes instantly, which is also why this
// test can't reliably catch the transient "authcrawl" phase value in
// between; that decision itself is covered by the scan-package unit
// tests instead).
func TestResumeScan_EditedSettingsPersistScopeAndCompletes(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()
	ctx := t.Context()

	if err := srv.st.CreateScan(ctx, store.Scan{
		ID: "s5", TargetDomain: "example.com", ScopeJSON: `{"rootDomain":"example.com"}`, Status: store.StatusCancelled, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if err := srv.st.UpdateScanPhase(ctx, "s5", "vuln"); err != nil {
		t.Fatalf("UpdateScanPhase: %v", err)
	}

	body := `{
		"targetDomain": "example.com",
		"enablePortScan": false,
		"bolaCredentials": [
			{"host": "example.com", "role": "admin", "username": "a", "password": "p"},
			{"host": "example.com", "role": "user", "username": "u", "password": "p"}
		]
	}`
	resp, err := http.Post(httpSrv.URL+"/api/scans/s5/resume", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST resume: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	// The edited scope is persisted synchronously, before Resume even
	// launches the background goroutine -- no need to poll for this part.
	sc, err := srv.st.GetScan(ctx, "s5")
	if err != nil {
		t.Fatalf("GetScan: %v", err)
	}
	if !strings.Contains(sc.ScopeJSON, "bolaCredentials") {
		t.Fatalf("expected the edited scope (with bolaCredentials) to be persisted, got %q", sc.ScopeJSON)
	}

	deadline := time.Now().Add(10 * time.Second)
	var final store.Scan
	for time.Now().Before(deadline) {
		final, err = srv.st.GetScan(ctx, "s5")
		if err != nil {
			t.Fatalf("GetScan: %v", err)
		}
		if final.Status == store.StatusCompleted || final.Status == store.StatusFailed {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if final.Status != store.StatusCompleted {
		t.Fatalf("resumed scan ended as %q (error: %q), want completed", final.Status, final.Error)
	}
}

func TestDeleteScan_NotFoundForUnknownID(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	req, _ := http.NewRequest(http.MethodDelete, httpSrv.URL+"/api/scans/does-not-exist", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

func TestSpaFallback_RootServesIndex(t *testing.T) {
	webFS := fstest.MapFS{"index.html": {Data: []byte("<html>app shell</html>")}}
	fileServer := http.FileServer(http.FS(webFS))
	handler := spaFallback(webFS, fileServer)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
}

// mockBurpMCP is a minimal stand-in for Burp's real MCP server -- just
// enough of the real HTTP+SSE handshake + tools/call flow (see
// internal/mcpclient's own, more detailed mock for the full transport
// rationale) to prove the send-to-repeater API route calls through to
// a real MCP client correctly. A single shared channel relays each
// POST's reply onto the one open GET/SSE connection, since this test
// only ever has one connection open at a time.
type mockBurpMCP struct {
	calls   int32
	replyCh chan string
}

func (m *mockBurpMCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		flusher := w.(http.Flusher)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "event: endpoint\ndata: ?sessionId=test\n\n")
		flusher.Flush()
		for {
			select {
			case msg := <-m.replyCh:
				fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
				flusher.Flush()
			case <-r.Context().Done():
				return
			}
		}
	}
	var req struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	w.WriteHeader(http.StatusAccepted)

	var result string
	switch req.Method {
	case "initialize":
		result = fmt.Sprintf(`{"id":%d,"jsonrpc":"2.0","result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"mock","version":"0"}}}`, req.ID)
	case "tools/call":
		atomic.AddInt32(&m.calls, 1)
		result = fmt.Sprintf(`{"id":%d,"jsonrpc":"2.0","result":{"content":[{"type":"text","text":"Executed tool"}],"isError":false}}`, req.ID)
	default:
		return // e.g. notifications/initialized -- no reply expected
	}
	select {
	case m.replyCh <- result:
	default:
	}
}

func TestSendFindingToRepeater_Success(t *testing.T) {
	mock := &mockBurpMCP{replyCh: make(chan string, 8)}
	mockSrv := httptest.NewServer(mock)
	defer mockSrv.Close()
	mockAddr := strings.TrimPrefix(mockSrv.URL, "http://")

	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	scopeJSON := `{"rootDomain":"example.com","burpMCPAddr":"` + mockAddr + `"}`
	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: "s1", TargetDomain: "example.com", ScopeJSON: scopeJSON, Status: store.StatusCompleted, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	findingID, err := srv.st.InsertFinding(t.Context(), store.Finding{
		ScanID: "s1", Source: "hostheader", Title: "Host header injection", Severity: "medium",
		URL: "http://example.com/forgot", Exploited: true,
		RawRequest: "GET /forgot HTTP/1.1\r\nHost: attacker.invalid\r\n\r\n",
	})
	if err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	resp, err := http.Post(fmt.Sprintf("%s/api/scans/s1/findings/%d/send-to-repeater", httpSrv.URL, findingID), "application/json", nil)
	if err != nil {
		t.Fatalf("POST send-to-repeater: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if atomic.LoadInt32(&mock.calls) != 1 {
		t.Errorf("expected exactly one tools/call to reach the mock Burp MCP server, got %d", mock.calls)
	}
}

func TestSendFindingToRepeater_NoBurpMCPAddrConfigured(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: "s1", TargetDomain: "example.com", ScopeJSON: `{"rootDomain":"example.com"}`, Status: store.StatusCompleted, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	findingID, err := srv.st.InsertFinding(t.Context(), store.Finding{
		ScanID: "s1", Source: "hostheader", Title: "x", Severity: "medium", RawRequest: "GET / HTTP/1.1\r\n\r\n",
	})
	if err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	resp, err := http.Post(fmt.Sprintf("%s/api/scans/s1/findings/%d/send-to-repeater", httpSrv.URL, findingID), "application/json", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (no Burp MCP address configured)", resp.StatusCode)
	}
}

func TestSendFindingToRepeater_FindingHasNoRawRequest(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: "s1", TargetDomain: "example.com", ScopeJSON: `{"rootDomain":"example.com","burpMCPAddr":"127.0.0.1:9876"}`, Status: store.StatusCompleted, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	findingID, err := srv.st.InsertFinding(t.Context(), store.Finding{
		ScanID: "s1", Source: "webenum", Title: "no raw request", Severity: "info",
	})
	if err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	resp, err := http.Post(fmt.Sprintf("%s/api/scans/s1/findings/%d/send-to-repeater", httpSrv.URL, findingID), "application/json", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (no raw request captured)", resp.StatusCode)
	}
}

func TestSendFindingToRepeater_FindingNotFound(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: "s1", TargetDomain: "example.com", ScopeJSON: `{"rootDomain":"example.com","burpMCPAddr":"127.0.0.1:9876"}`, Status: store.StatusCompleted, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	resp, err := http.Post(httpSrv.URL+"/api/scans/s1/findings/999/send-to-repeater", "application/json", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

func TestSendFindingToRepeater_ScanNotFound(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	resp, err := http.Post(httpSrv.URL+"/api/scans/does-not-exist/findings/1/send-to-repeater", "application/json", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

func createTestScan(t *testing.T, srv *Server, id string) {
	t.Helper()
	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: id, TargetDomain: "example.com", ScopeJSON: `{"rootDomain":"example.com"}`, Status: store.StatusCompleted, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
}

func TestHohExploit_ScanNotFound(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	resp, err := http.Post(httpSrv.URL+"/api/scans/does-not-exist/findings/1/exploit", "application/json", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

func TestHohExploit_FindingNotFound(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()
	createTestScan(t, srv, "s1")

	resp, err := http.Post(httpSrv.URL+"/api/scans/s1/findings/999/exploit", "application/json", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

// TestHohExploit_UnknownFindingSource_NotImplemented locks in the
// honest "no dedicated routine built yet" response for a finding
// category this project has genuinely never seen (not even one with a
// documented not-exploitable reason) -- never a silent no-op or a
// fabricated attempt.
func TestHohExploit_UnknownFindingSource_NotImplemented(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()
	createTestScan(t, srv, "s1")

	findingID, err := srv.st.InsertFinding(t.Context(), store.Finding{
		ScanID: "s1", Source: "totally-unrecognized-source", Title: "made up finding", Severity: "info",
	})
	if err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	resp, err := http.Post(fmt.Sprintf("%s/api/scans/s1/findings/%d/exploit", httpSrv.URL, findingID), "application/json", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented {
		t.Errorf("status = %d, want 501 (no dedicated routine built yet)", resp.StatusCode)
	}
}

// TestHohExploit_AlreadyExploited_ShortCircuits locks in the universal
// rule: any finding already marked Exploited at detection time gets an
// honest "already confirmed, nothing further to run" answer, regardless
// of its Source -- checked BEFORE the per-category switch, so it also
// covers every category that has no dedicated switch case at all (most
// of them: they're always Exploited:true at detection, e.g. ssti,
// storedxss, hostheader, ...).
func TestHohExploit_AlreadyExploited_ShortCircuits(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()
	createTestScan(t, srv, "s1")

	// cvematch deliberately has no exploitGuideFor entry (its
	// hohNotExploitableReasons entry explains why: this tool never
	// downloads/runs third-party PoCs automatically) -- this test is
	// specifically about the generic fallback for a category with
	// neither a dedicated routine nor a guide.
	findingID, err := srv.st.InsertFinding(t.Context(), store.Finding{
		ScanID: "s1", Source: "cvematch", Title: "Known CVE matched", Severity: "critical", Exploited: true,
	})
	if err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	resp, err := http.Post(fmt.Sprintf("%s/api/scans/s1/findings/%d/exploit", httpSrv.URL, findingID), "application/json", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["status"] != "already-exploited" {
		t.Errorf("status field = %q, want already-exploited", body["status"])
	}
	if !strings.Contains(body["message"], "Evidence") {
		t.Errorf("expected the message to point back at the finding's own Evidence, got %q", body["message"])
	}
}

// TestHohExploit_ExploitGuide_ForCoveredCategory covers the new
// exploit-guide path: a category with no dedicated ACTIVE routine but
// with a real guide built (see exploitguide.go) must return the guide's
// concrete steps, not the generic "see Evidence" fallback -- and must
// use the finding's OWN captured data (RawRequest present) to build
// step text that references it, not boilerplate.
func TestHohExploit_ExploitGuide_ForCoveredCategory(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()
	createTestScan(t, srv, "s1")

	findingID, err := srv.st.InsertFinding(t.Context(), store.Finding{
		ScanID: "s1", Source: "cmdinjection", Title: "OS command injection confirmed in parameter hostname",
		Severity: "critical", Exploited: true,
		RawRequest: "GET /?hostname=test%3B+echo+MARKER+%3B HTTP/1.1\r\nHost: example.com\r\n\r\n",
	})
	if err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	resp, err := http.Post(fmt.Sprintf("%s/api/scans/s1/findings/%d/exploit", httpSrv.URL, findingID), "application/json", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var body struct {
		Status  string   `json:"status"`
		Message string   `json:"message"`
		Steps   []string `json:"steps"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Status != "exploit-guide" {
		t.Errorf("status = %q, want exploit-guide", body.Status)
	}
	if len(body.Steps) < 3 {
		t.Fatalf("expected at least 3 concrete steps, got %d: %+v", len(body.Steps), body.Steps)
	}
	if !strings.Contains(body.Steps[0], "Repeater") {
		t.Errorf("expected the first step to reference replaying the captured request, got %q", body.Steps[0])
	}
	foundCommandStep := false
	for _, s := range body.Steps {
		if strings.Contains(s, "echo <marker>") {
			foundCommandStep = true
		}
	}
	if !foundCommandStep {
		t.Errorf("expected a step explaining how to replace the marker with a real command, got steps: %+v", body.Steps)
	}
}

// TestHohExploit_NotExploitableReason_IsSpecificPerCategory locks in
// that a heuristic-only category with a documented reason gets that
// SPECIFIC reason (not a generic message), and a distinct one for a
// different category -- proving the map is actually wired to the
// source, not just always returning the same string.
func TestHohExploit_NotExploitableReason_IsSpecificPerCategory(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()
	createTestScan(t, srv, "s1")

	cases := []struct {
		source        string
		wantSubstring string
	}{
		{"webenum", "no active exploitation step"},
		{"deserialization", "gadget chain"},
		{"cvematch", "never downloads or runs a third-party"},
		{"nmap:vulners", "nmap's own vulnerability script"},
		{"nuclei:CVE-2021-12345", "default signature/CVE template corpus"},
	}
	for _, c := range cases {
		t.Run(c.source, func(t *testing.T) {
			findingID, err := srv.st.InsertFinding(t.Context(), store.Finding{
				ScanID: "s1", Source: c.source, Title: "some finding", Severity: "info",
			})
			if err != nil {
				t.Fatalf("InsertFinding: %v", err)
			}
			resp, err := http.Post(fmt.Sprintf("%s/api/scans/s1/findings/%d/exploit", httpSrv.URL, findingID), "application/json", nil)
			if err != nil {
				t.Fatalf("POST: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			var body map[string]string
			if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if body["status"] != "not-exploitable" {
				t.Errorf("status field = %q, want not-exploitable", body["status"])
			}
			if !strings.Contains(body["message"], c.wantSubstring) {
				t.Errorf("message = %q, want it to contain %q", body["message"], c.wantSubstring)
			}
		})
	}
}

// TestHohExploit_CSRFPoC_GeneratesRealAutoSubmitForm is a real,
// end-to-end test of the CSRF PoC generation path: a live local server
// serves the exact page a CheckCSRFProtection finding would have been
// recorded against, hohExploit re-fetches it live, and the returned PoC
// HTML must carry that page's OWN real form action/method/field values.
func TestHohExploit_CSRFPoC_GeneratesRealAutoSubmitForm(t *testing.T) {
	pageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><form action="/change-email" method="POST">
			<input type="email" name="new_email" value="current@example.com" />
			<input type="submit" value="Save" />
		</form></body></html>`))
	}))
	defer pageSrv.Close()

	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()
	createTestScan(t, srv, "s1")

	actionURL := pageSrv.URL + "/change-email"
	findingID, err := srv.st.InsertFinding(t.Context(), store.Finding{
		ScanID: "s1", Source: "webenum:csrf", Title: "Form submits state changes with no visible anti-CSRF token",
		Severity: "low", URL: pageSrv.URL + "/settings", Evidence: actionURL,
	})
	if err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	resp, err := http.Post(fmt.Sprintf("%s/api/scans/s1/findings/%d/exploit", httpSrv.URL, findingID), "application/json", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["status"] != "poc-generated" {
		t.Fatalf("status field = %q, want poc-generated (body: %+v)", body["status"], body)
	}
	if !strings.Contains(body["poc"], actionURL) {
		t.Errorf("expected the real action URL in the generated PoC, got:\n%s", body["poc"])
	}
	if !strings.Contains(body["poc"], `name="new_email" value="current@example.com"`) {
		t.Errorf("expected the real current field value to be pre-filled, got:\n%s", body["poc"])
	}
	if !strings.Contains(body["poc"], ".submit()") {
		t.Error("expected an auto-submit script in the generated PoC")
	}
}

func TestHohExploit_BlindSQLiMissingRawRequest(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()
	createTestScan(t, srv, "s1")

	findingID, err := srv.st.InsertFinding(t.Context(), store.Finding{
		ScanID: "s1", Source: "blindsqli", Title: "Boolean-blind SQL injection confirmed via query parameter id", Severity: "high",
	})
	if err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	resp, err := http.Post(fmt.Sprintf("%s/api/scans/s1/findings/%d/exploit", httpSrv.URL, findingID), "application/json", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (no raw request to replay)", resp.StatusCode)
	}
}

func TestHohExploit_BlindSQLiUnparseableTitle(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()
	createTestScan(t, srv, "s1")

	findingID, err := srv.st.InsertFinding(t.Context(), store.Finding{
		ScanID: "s1", Source: "blindsqli", Title: "Boolean-blind SQL injection confirmed", Severity: "high",
		RawRequest: "GET /?id=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
	})
	if err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	resp, err := http.Post(fmt.Sprintf("%s/api/scans/s1/findings/%d/exploit", httpSrv.URL, findingID), "application/json", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (couldn't determine the parameter name)", resp.StatusCode)
	}
}

// newHohVulnerableServer mirrors internal/modules/sqlmap's own test
// fixture: a real SQLite-backed server with a genuine, unparameterized-
// query SQL injection, seeded with real credentials to prove real data
// extraction (not just a positive/negative result) end to end through
// the actual HTTP API, not just the sqlmap package directly.
func newHohVulnerableServer(t *testing.T) *httptest.Server {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("opening sqlite: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, email TEXT)`); err != nil {
		t.Fatalf("creating table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (username, password, email) VALUES ('admin', 'S3cretAdminPass!', 'admin@target.test')`); err != nil {
		t.Fatalf("seeding table: %v", err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		query := fmt.Sprintf("SELECT id, username, email FROM users WHERE id = %s", id) // deliberately vulnerable
		rows, err := db.Query(query)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, "DB error: %v", err)
			return
		}
		defer rows.Close()
		w.Write([]byte("<html><body><table>"))
		for rows.Next() {
			var uid int
			var username, email string
			rows.Scan(&uid, &username, &email)
			fmt.Fprintf(w, "<tr><td>%d</td><td>%s</td><td>%s</td></tr>", uid, username, email)
		}
		w.Write([]byte("</table></body></html>"))
	}))
}

// TestHohExploit_SQLiEndToEndWithRealSqlmap is a real, end-to-end
// integration test (skipped if sqlmap isn't installed) through the
// ACTUAL HTTP API a "Try Hand-to-Hand Exploit" button click hits: POST
// the exploit endpoint for a real blindsqli-shaped finding against a
// genuinely vulnerable local server, then poll ListFindings until the
// background sqlmap run finishes and confirm the resulting finding
// really did extract the seeded credentials.
func TestHohExploit_SQLiEndToEndWithRealSqlmap(t *testing.T) {
	if !sqlmap.Available() {
		t.Skip("sqlmap not installed")
	}
	if testing.Short() {
		t.Skip("skipping real sqlmap run in -short mode")
	}

	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()
	createTestScan(t, srv, "s1")

	vulnSrv := newHohVulnerableServer(t)
	defer vulnSrv.Close()

	req, err := http.NewRequest(http.MethodGet, vulnSrv.URL+"/?id=1", nil)
	if err != nil {
		t.Fatalf("building request: %v", err)
	}
	raw := rawreq.Capture(req)

	findingID, err := srv.st.InsertFinding(t.Context(), store.Finding{
		ScanID: "s1", Source: "blindsqli", Title: "Boolean-blind SQL injection confirmed via query parameter id",
		Severity: "high", URL: vulnSrv.URL + "/?id=1", RawRequest: raw, Exploited: true,
	})
	if err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}

	// Subscribed before POSTing so we can confirm persistExploitFinding
	// publishes a matching "EXPLOITED [...]" log line for the Live
	// Activity feed, not just the "finding" event the table listens to.
	sseCh, unsubscribe := srv.hub.Subscribe("s1")
	defer unsubscribe()

	resp, err := http.Post(fmt.Sprintf("%s/api/scans/s1/findings/%d/exploit", httpSrv.URL, findingID), "application/json", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", resp.StatusCode)
	}

	deadline := time.Now().Add(90 * time.Second)
	var hohFinding *store.Finding
	for time.Now().Before(deadline) {
		findings, err := srv.st.ListFindings(t.Context(), "s1", "")
		if err != nil {
			t.Fatalf("ListFindings: %v", err)
		}
		for i := range findings {
			if findings[i].Source == "sqlmap:hoh-exploit" {
				hohFinding = &findings[i]
				break
			}
		}
		if hohFinding != nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if hohFinding == nil {
		t.Fatal("timed out waiting for the sqlmap:hoh-exploit finding to appear")
	}
	if !hohFinding.Exploited {
		t.Errorf("expected the hoh-exploit finding to be Exploited, got %+v", hohFinding)
	}
	// sqlmap.Run deliberately never dumps real application data (see
	// its own package doc comment) -- the seeded credentials must NEVER
	// appear anywhere in the persisted evidence.
	if strings.Contains(hohFinding.Evidence, "admin@target.test") {
		t.Errorf("evidence contains real application data -- sqlmap must never dump data, got:\n%s", hohFinding.Evidence)
	}
	if strings.Contains(hohFinding.Evidence, "S3cretAdminPass!") {
		t.Errorf("evidence contains a real seeded password -- sqlmap must never dump data, got:\n%s", hohFinding.Evidence)
	}

	// The Live Activity feed must ALSO show this as a distinctly
	// formatted "EXPLOITED [...]" log line, not just a row in the
	// findings table -- drain the already-buffered SSE events (the
	// background goroutine finished before we got here) looking for it.
	foundExploitedLog := false
drain:
	for {
		select {
		case ev := <-sseCh:
			if ev.Type != "log" {
				continue
			}
			data, ok := ev.Data.(map[string]any)
			if !ok {
				continue
			}
			msg, _ := data["message"].(string)
			if strings.HasPrefix(msg, "EXPLOITED [") && strings.Contains(msg, "sqlmap:hoh-exploit") {
				foundExploitedLog = true
				break drain
			}
		default:
			break drain
		}
	}
	if !foundExploitedLog {
		t.Error("expected an \"EXPLOITED [...]\" log event for the hoh-exploit finding, got none")
	}
}

// TestCreateScan_IPTargetIsDetected locks in createScan's own routing
// decision: a bare IP address as targetDomain must be recognized and
// handled as a reverse-IP scan (a domain named "127.0.0.1" would
// instead hit scope.Validate's own "must be a bare domain" rejection
// with a 400, a different, distinguishable failure shape -- this test
// instead gets all the way to a scan actually being created). 127.0.0.1
// has no real reverse-IP presence on the public sources this package
// queries, so Discover comes back empty -- which used to mean a 404
// "nothing to scan" (see createScansFromIP's own doc comment for why
// that was wrong: the IP itself can be a perfectly real, directly-
// reachable target with no domain name at all -- found live,
// 2026-10-26, a real practice web app reachable only by bare IP). Zero
// discovered domains now falls back to scanning the bare IP directly as
// its own target instead of erroring.
func TestCreateScan_IPTargetIsDetected(t *testing.T) {
	srv := newTestServer(t)
	httpSrv := httptest.NewServer(srv.Routes(nil))
	defer httpSrv.Close()

	body := strings.NewReader(`{"targetDomain":"127.0.0.1"}`)
	resp, err := http.Post(httpSrv.URL+"/api/scans", "application/json", body)
	if err != nil {
		t.Fatalf("POST /api/scans: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (falls back to scanning the bare IP itself when no domain is discovered on it)", resp.StatusCode)
	}
	var parsed struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if parsed.ID == "" {
		t.Fatal("expected a real scan ID in the response")
	}
	sc, err := srv.st.GetScan(t.Context(), parsed.ID)
	if err != nil {
		t.Fatalf("expected the created scan to actually exist in the store, err=%v", err)
	}
	if sc.TargetDomain != "127.0.0.1" {
		t.Errorf("expected the fallback scan's TargetDomain to be the bare IP itself, got %q", sc.TargetDomain)
	}
}

// TestLaunchScansForDomains_CreatesOneScanPerDiscoveredDomain is the
// real core of the reverse-IP feature, tested directly against a hand-
// built discovery result (no real network call to reverseip.Discover's
// own external sources needed to reach it -- that package's own tests
// already cover discovery/verification in isolation): each discovered
// domain must get its own real, independently launched scan.
func TestLaunchScansForDomains_CreatesOneScanPerDiscoveredDomain(t *testing.T) {
	srv := newTestServer(t)

	results := []reverseip.Result{
		{Domain: "alpha.example", Sources: []string{"hackertarget.com"}},
		{Domain: "beta.example", Sources: []string{"shodan InternetDB"}},
	}
	req := createScanRequest{EnableBlindSQLiExtractionTest: true}
	out := srv.launchScansForDomains(t.Context(), req, "203.0.113.5", results)

	if len(out) != 2 {
		t.Fatalf("expected 2 results, got %d: %+v", len(out), out)
	}
	seen := map[string]bool{}
	for _, r := range out {
		if r.Error != "" {
			t.Errorf("expected no error for %s, got %q", r.Domain, r.Error)
		}
		if r.ID == "" {
			t.Errorf("expected a real scan ID for %s", r.Domain)
		}
		seen[r.Domain] = true

		sc, err := srv.st.GetScan(t.Context(), r.ID)
		if err != nil {
			t.Fatalf("expected scan %s to actually exist in the store, err=%v", r.ID, err)
		}
		if sc.TargetDomain != r.Domain {
			t.Errorf("expected the created scan's TargetDomain to be %s, got %s", r.Domain, sc.TargetDomain)
		}
	}
	if !seen["alpha.example"] || !seen["beta.example"] {
		t.Errorf("expected both discovered domains to get their own scan, got %+v", out)
	}
}

// TestLaunchScansForDomains_OneFailureDoesntBlockTheOthers is the real
// safety property this whole feature depends on: a shared-hosting IP
// can return many domains, and one of them already having a scan
// running (or any other per-domain failure) must never silently drop,
// or abort launching, the rest.
func TestLaunchScansForDomains_OneFailureDoesntBlockTheOthers(t *testing.T) {
	srv := newTestServer(t)

	if err := srv.st.CreateScan(t.Context(), store.Scan{
		ID: "already-running", TargetDomain: "busy.example", ScopeJSON: "{}", Status: store.StatusRunning, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	results := []reverseip.Result{
		{Domain: "busy.example", Sources: []string{"hackertarget.com"}},
		{Domain: "free.example", Sources: []string{"hackertarget.com"}},
	}
	out := srv.launchScansForDomains(t.Context(), createScanRequest{}, "203.0.113.5", results)

	if len(out) != 2 {
		t.Fatalf("expected 2 results (one failure, one success), got %d: %+v", len(out), out)
	}
	for _, r := range out {
		switch r.Domain {
		case "busy.example":
			if r.Error == "" {
				t.Error("expected busy.example to report the already-running conflict as an error")
			}
			if r.ID != "" {
				t.Error("expected busy.example to have no new scan ID")
			}
		case "free.example":
			if r.Error != "" {
				t.Errorf("expected free.example to succeed despite busy.example failing, got error %q", r.Error)
			}
			if r.ID == "" {
				t.Error("expected free.example to get a real scan ID")
			}
		default:
			t.Errorf("unexpected domain in results: %s", r.Domain)
		}
	}
}

// TestLaunchScansForDomains_ClearsHostSpecificFieldsPerDomain ensures a
// SinglePageURL (or SingleHostOnly/CrawlFromSinglePageURL) the original
// request carried -- authored with whatever the user had in mind for
// the bare IP itself -- never gets blindly reused against a completely
// different, unrelated discovered domain, where it would be either
// meaningless or (for SinglePageURL specifically) a validation error
// scope.Validate would reject outright (its host must match
// rootDomain).
func TestLaunchScansForDomains_ClearsHostSpecificFieldsPerDomain(t *testing.T) {
	srv := newTestServer(t)

	req := createScanRequest{
		SinglePageURL:          "https://original-target.example/login",
		CrawlFromSinglePageURL: true,
		SingleHostOnly:         true,
	}
	results := []reverseip.Result{{Domain: "discovered.example", Sources: []string{"hackertarget.com"}}}
	out := srv.launchScansForDomains(t.Context(), req, "203.0.113.5", results)

	if len(out) != 1 || out[0].Error != "" || out[0].ID == "" {
		t.Fatalf("expected a successfully created scan, got %+v", out)
	}
	sc, err := srv.st.GetScan(t.Context(), out[0].ID)
	if err != nil {
		t.Fatalf("expected the created scan to exist, err=%v", err)
	}
	var stored scope.Scope
	if err := json.Unmarshal([]byte(sc.ScopeJSON), &stored); err != nil {
		t.Fatalf("unmarshaling stored scope: %v", err)
	}
	if stored.SinglePageURL != "" {
		t.Errorf("expected SinglePageURL to be cleared for a reverse-IP-discovered domain, got %q", stored.SinglePageURL)
	}
	if stored.CrawlFromSinglePageURL {
		t.Error("expected CrawlFromSinglePageURL to be cleared for a reverse-IP-discovered domain")
	}
	if stored.SingleHostOnly {
		t.Error("expected SingleHostOnly to be cleared for a reverse-IP-discovered domain")
	}
}
