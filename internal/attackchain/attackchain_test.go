package attackchain

import (
	"strings"
	"testing"

	"bbtool/internal/store"
)

func f(id int64, source, title, url string, exploited bool) store.Finding {
	return store.Finding{ID: id, Source: source, Title: title, URL: url, Exploited: exploited, Evidence: "evidence for " + title}
}

// fd is f plus an explicit Description -- needed for any rule matching
// on Description text (isWPCVEMatch's wpCVEMatchDescPrefix check).
func fd(id int64, source, title, desc, url string, exploited bool) store.Finding {
	return store.Finding{ID: id, Source: source, Title: title, Description: desc, URL: url, Exploited: exploited, Evidence: "evidence for " + title}
}

// wpCVEFinding builds a realistic wpscan CVE-match finding -- Description
// carries the exact prefix wpscan.go's own vulnDescription always
// builds (see wpCVEMatchDescPrefix's own doc comment), same as a real
// scan produces.
func wpCVEFinding(id int64, title, url string, exploited bool) store.Finding {
	return fd(id, "wpscan", title, "wpscan matched a known vulnerability against plugin \"foo\": "+title+".", url, exploited)
}

func titles(chains []Chain) []string {
	out := make([]string, len(chains))
	for i, c := range chains {
		out[i] = c.Title
	}
	return out
}

func TestDetectChains_Takeover(t *testing.T) {
	findings := []store.Finding{
		f(1, "takeover", "Subdomain takeover: dangling CNAME to abandoned S3 bucket", "https://old.example.com/", true),
		f(2, "storedxss", "Stored XSS in comment field", "https://old.example.com/comments", true),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d: %v", len(chains), titles(chains))
	}
	if chains[0].Severity != "Critical" {
		t.Errorf("expected Critical severity, got %q", chains[0].Severity)
	}
}

func TestDetectChains_JWTBola(t *testing.T) {
	for _, bolaSource := range []string{"bolacheck", "apibola"} {
		findings := []store.Finding{
			f(1, "jwtscan", "JWT accepts alg=none forged token", "https://api.example.com/v1/orders", true),
			f(2, bolaSource, "Broken object-level authorization: can read other users' orders", "https://api.example.com/v1/orders/123", true),
		}
		chains := DetectChains(findings)
		if len(chains) != 1 {
			t.Fatalf("source=%s: expected 1 chain, got %d: %v", bolaSource, len(chains), titles(chains))
		}
	}
}

func TestDetectChains_XSSCsrf(t *testing.T) {
	for _, xssSource := range []string{"reflectedxss", "storedxss", "domxss"} {
		findings := []store.Finding{
			f(1, xssSource, "Confirmed script execution", "https://app.example.com/profile", true),
			f(2, "webenum:csrf", "CSRF token not bound to session", "https://app.example.com/settings", true),
		}
		chains := DetectChains(findings)
		if len(chains) != 1 {
			t.Fatalf("source=%s: expected 1 chain, got %d: %v", xssSource, len(chains), titles(chains))
		}
	}
}

// TestDetectChains_XSSCsrf_TokenPresentStillChains locks in the fix for
// a real gap found live (2026-09-30, DVWA's own "CSRF" lab at its High
// level): fixing CheckCSRFProtection's token-name-recognition false
// positive ("user_token" wasn't matched as CSRF-token-shaped) would have
// silently made this whole rule stop firing for any properly token-
// protected form, since it originally only ever paired against the
// "missing token" finding. A same-origin XSS defeats a CSRF token
// regardless of whether the token itself is well implemented (see
// CheckCSRFTokenPresent's own doc comment, grounded in PortSwigger's own
// CSRF documentation) -- so the chain must still fire here, just with a
// title/description that doesn't wrongly claim the token itself is
// broken.
func TestDetectChains_XSSCsrf_TokenPresentStillChains(t *testing.T) {
	findings := []store.Finding{
		f(1, "reflectedxss", "Confirmed script execution", "https://app.example.com/profile", true),
		f(2, "webenum:csrf", "CSRF-protected form present (token found)", "https://app.example.com/settings", false),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d: %v", len(chains), titles(chains))
	}
	if !chains[0].Exploited {
		t.Error("expected Exploited=true: XSS deterministically defeats any CSRF token on the same origin")
	}
	if strings.Contains(chains[0].Title, "missing CSRF protection") {
		t.Errorf("title wrongly claims the token is missing when it's actually present: %q", chains[0].Title)
	}
	if !strings.Contains(chains[0].Description, "same-origin XSS") {
		t.Errorf("expected description to explain the same-origin-XSS-defeats-any-token mechanism, got: %s", chains[0].Description)
	}
}

func TestDetectChains_OpenRedirectOAuth(t *testing.T) {
	findings := []store.Finding{
		f(1, "openredirect", "Open redirect via ?next= parameter", "https://login.example.com/go", true),
		f(2, "oauthscan", "redirect_uri validation accepts arbitrary path on registered host", "https://login.example.com/oauth/authorize", true),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d: %v", len(chains), titles(chains))
	}
}

func TestDetectChains_SessionFixationXSS(t *testing.T) {
	for _, title := range []string{"Session fixation: session cookie unchanged after login", "Session not invalidated after logout"} {
		findings := []store.Finding{
			f(1, "authharden", title, "https://app.example.com/login", true),
			f(2, "reflectedxss", "Confirmed script execution", "https://app.example.com/search", true),
		}
		chains := DetectChains(findings)
		if len(chains) != 1 {
			t.Fatalf("title=%q: expected 1 chain, got %d: %v", title, len(chains), titles(chains))
		}
	}
}

// TestDetectChains_ProtoPollutionCVEGadgetChain proves the new
// protopollution + cvematch pairing fires honestly: Exploited=true
// since protopollution independently confirmed the precondition, but
// the Description must explicitly disclaim full exploitation.
func TestDetectChains_ProtoPollutionCVEGadgetChain(t *testing.T) {
	findings := []store.Finding{
		f(1, "protopollution", "Server-side prototype pollution confirmed (http-errors \"status\" gadget)", "https://app.example.com/api/items", true),
		fd(2, "cvematch", "Detected axios 0.19 matches CVE-2026-44495",
			"Axios contains prototype-pollution gadgets in request config processing. If another vulnerability in the same "+
				"JavaScript process has already polluted Object.prototype.transformResponse...", "https://app.example.com/", false),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d: %v", len(chains), titles(chains))
	}
	c := chains[0]
	if !c.Exploited {
		t.Error("expected Exploited=true: protopollution side is independently confirmed")
	}
	if !strings.Contains(c.Description, "NOT claimed") {
		t.Errorf("expected the Description to explicitly disclaim full exploitation, got: %s", c.Description)
	}
}

// TestDetectChains_ProtoPollutionWithUnrelatedCVE_DoesNotChain proves
// the rule is keyed on the CVE's own description text, not merely "a
// protopollution finding plus any cvematch finding at all."
func TestDetectChains_ProtoPollutionWithUnrelatedCVE_DoesNotChain(t *testing.T) {
	findings := []store.Finding{
		f(1, "protopollution", "Server-side prototype pollution confirmed (cors \"exposedHeaders\" gadget)", "https://app.example.com/api/items", true),
		fd(2, "cvematch", "Detected nginx 1.18 matches CVE-2021-23017",
			"A security issue in the nginx resolver returns a 1-byte memory overwrite off-by-one error.", "https://app.example.com/", false),
	}
	chains := DetectChains(findings)
	if len(chains) != 0 {
		t.Fatalf("expected no chain for an unrelated CVE, got %d: %v", len(chains), titles(chains))
	}
}

func TestDetectChains_AuthhardenBruteForce_DoesNotTriggerRule5(t *testing.T) {
	for _, title := range []string{"Account lockout/rate-limiting observed", "No account lockout/rate-limiting observed"} {
		findings := []store.Finding{
			f(1, "authharden", title, "https://app.example.com/login", true),
			f(2, "reflectedxss", "Confirmed script execution", "https://app.example.com/search", true),
		}
		chains := DetectChains(findings)
		if len(chains) != 0 {
			t.Fatalf("title=%q: expected 0 chains (brute-force finding must not feed rule 5), got %d: %v", title, len(chains), titles(chains))
		}
	}
}

func TestDetectChains_DifferentHosts_NoChain(t *testing.T) {
	findings := []store.Finding{
		f(1, "takeover", "Subdomain takeover", "https://old.example.com/", true),
		f(2, "storedxss", "Confirmed script execution", "https://other.example.com/comments", true),
	}
	if chains := DetectChains(findings); len(chains) != 0 {
		t.Fatalf("expected 0 chains across different hosts, got %d: %v", len(chains), titles(chains))
	}
}

func TestDetectChains_NotExploited_NoChain(t *testing.T) {
	findings := []store.Finding{
		f(1, "takeover", "Subdomain takeover", "https://old.example.com/", true),
		f(2, "storedxss", "Reflected but unconfirmed", "https://old.example.com/comments", false),
	}
	if chains := DetectChains(findings); len(chains) != 0 {
		t.Fatalf("expected 0 chains when one side isn't Exploited, got %d: %v", len(chains), titles(chains))
	}
}

func TestDetectChains_WWWPrefixNormalized(t *testing.T) {
	findings := []store.Finding{
		f(1, "takeover", "Subdomain takeover", "https://old.example.com/", true),
		f(2, "storedxss", "Confirmed script execution", "https://www.old.example.com/comments", true),
	}
	if chains := DetectChains(findings); len(chains) != 1 {
		t.Fatalf("expected www./bare host to normalize to the same host, got %d chains", len(chains))
	}
}

func TestDetectChains_MultipleMatches_OneRepresentativePairingEach(t *testing.T) {
	findings := []store.Finding{
		f(1, "takeover", "Subdomain takeover", "https://old.example.com/", true),
		f(2, "storedxss", "Confirmed script execution A", "https://old.example.com/a", true),
		f(3, "reflectedxss", "Confirmed script execution B", "https://old.example.com/b", true),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 {
		t.Fatalf("expected exactly 1 representative chain for the takeover rule, got %d: %v", len(chains), titles(chains))
	}
}

// TestDetectChains_XSSCsrf_RealWorldUnexploitedCSRFStillChains locks in
// a real bug fix: webenum's own CSRF checks (csrf.go) are explicitly
// heuristic-only and NEVER set Exploited=true by design, but the
// original xss-csrf rule required b.Exploited too -- meaning this rule
// could never fire against a real scan at all, only against the
// existing test's synthetic exploited=true CSRF finding. This test
// uses exploited=false on the CSRF side, exactly like every real CSRF
// finding this project's own code ever produces.
func TestDetectChains_XSSCsrf_RealWorldUnexploitedCSRFStillChains(t *testing.T) {
	findings := []store.Finding{
		f(1, "reflectedxss", "Confirmed script execution", "https://app.example.com/search", true),
		f(2, "webenum:csrf", "Form submits state changes with no visible anti-CSRF token", "https://app.example.com/settings", false),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain even with a real (unexploited) CSRF finding, got %d: %v", len(chains), titles(chains))
	}
	if !chains[0].Exploited {
		t.Errorf("expected the xss-csrf chain itself to be Exploited:true (the XSS alone makes it deterministic), got %+v", chains[0])
	}
}

func TestDetectChains_SSRFMetadataCloudStorage(t *testing.T) {
	findings := []store.Finding{
		f(1, "ssrf", "SSRF confirmed: AWS instance metadata leaked via parameter url", "https://app.example.com/fetch", true),
		f(2, "cloudstorage", "Publicly readable S3 bucket", "https://app.example.com/", true),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d: %v", len(chains), titles(chains))
	}
	if chains[0].Severity != "Critical" || !chains[0].Exploited {
		t.Errorf("expected Critical/Exploited chain, got %+v", chains[0])
	}
}

func TestDetectChains_SSRFMetadataCloudStorage_RequiresBothExploited(t *testing.T) {
	findings := []store.Finding{
		f(1, "ssrf", "SSRF confirmed: AWS instance metadata leaked via parameter url", "https://app.example.com/fetch", true),
		f(2, "cloudstorage", "Publicly readable S3 bucket", "https://app.example.com/", false),
	}
	if chains := DetectChains(findings); len(chains) != 0 {
		t.Fatalf("expected 0 chains when the cloud storage side isn't confirmed, got %d: %v", len(chains), titles(chains))
	}
}

func TestDetectChains_ClickjackCSRF(t *testing.T) {
	findings := []store.Finding{
		f(1, "webenum", "Missing clickjacking protection", "https://app.example.com/transfer", false),
		f(2, "webenum:csrf", "Form submits state changes with no visible anti-CSRF token", "https://app.example.com/transfer", false),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain even with neither side individually exploited, got %d: %v", len(chains), titles(chains))
	}
	if !chains[0].Exploited {
		t.Errorf("expected the clickjack-csrf chain to be Exploited:true (deterministic technique), got %+v", chains[0])
	}
}

func TestDetectChains_EnumNoLockout(t *testing.T) {
	findings := []store.Finding{
		f(1, "wpscan", "WordPress username enumerated: admin", "https://blog.example.com/", false),
		f(2, "authharden", "No account lockout/rate-limiting observed", "https://blog.example.com/wp-login.php", false),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d: %v", len(chains), titles(chains))
	}
	if chains[0].Exploited {
		t.Errorf("expected Exploited:false (risk amplification, not a proven compromise), got %+v", chains[0])
	}
	if chains[0].Severity != "High" {
		t.Errorf("expected High severity, got %q", chains[0].Severity)
	}
}

func TestDetectChains_EnumHealthyLockout_NoChain(t *testing.T) {
	findings := []store.Finding{
		f(1, "wpscan", "WordPress username enumerated: admin", "https://blog.example.com/", false),
		f(2, "authharden", "Account lockout/rate-limiting observed", "https://blog.example.com/wp-login.php", false),
	}
	if chains := DetectChains(findings); len(chains) != 0 {
		t.Fatalf("expected 0 chains against a HEALTHY lockout result, got %d: %v", len(chains), titles(chains))
	}
}

func TestDetectChains_RCELeakedCreds(t *testing.T) {
	for _, rceSource := range []string{"cmdinjection", "ssti", "deserialization", "log4shell"} {
		findings := []store.Finding{
			f(1, rceSource, "Confirmed remote code execution", "https://app.example.com/upload", true),
			f(2, "gitsecrets", "Exposed .git directory leaked a verified database credential", "https://app.example.com/.git/config", true),
		}
		chains := DetectChains(findings)
		if len(chains) != 1 {
			t.Fatalf("source=%s: expected 1 chain, got %d: %v", rceSource, len(chains), titles(chains))
		}
		if chains[0].Severity != "Critical" || !chains[0].Exploited {
			t.Errorf("source=%s: expected Critical/Exploited chain, got %+v", rceSource, chains[0])
		}
	}
}

func TestDetectChains_RCELeakedCreds_NonRCESourceDoesNotMatch(t *testing.T) {
	findings := []store.Finding{
		f(1, "blindsqli", "Confirmed blind SQL injection", "https://app.example.com/search", true),
		f(2, "gitsecrets", "Exposed .git directory leaked a verified database credential", "https://app.example.com/.git/config", true),
	}
	if chains := DetectChains(findings); len(chains) != 0 {
		t.Fatalf("expected 0 chains for a non-RCE-class source (blindsqli isn't in isRCESource), got %d: %v", len(chains), titles(chains))
	}
}

func TestDetectChains_NoFindings(t *testing.T) {
	if chains := DetectChains(nil); len(chains) != 0 {
		t.Fatalf("expected 0 chains for empty input, got %d", len(chains))
	}
}

// TestDetectChains_ExcludesPriorChainFindings locks in that a
// Source=="attackchain" finding (e.g. from an earlier resumed run, or in
// principle any other origin) never becomes part of a new chain, in
// either the "a" or "b" role -- a chain is a narrative synthesis, never
// itself a fresh vulnerability to chain again. The broad "takeover" rule
// (b.Source != "takeover") is the specific rule this would otherwise
// slip through, since it accepts any non-takeover source as b.
func TestDetectChains_ExcludesPriorChainFindings(t *testing.T) {
	findings := []store.Finding{
		f(1, "takeover", "Subdomain takeover", "https://old.example.com/", true),
		f(2, "attackchain", "Forged JWT + broken object-level authorization on old.example.com", "https://old.example.com/", true),
	}
	if chains := DetectChains(findings); len(chains) != 0 {
		t.Fatalf("expected 0 chains when the only candidate pairing involves a prior attackchain finding, got %d: %v", len(chains), titles(chains))
	}
}

// TestDetectChains_ExcludesPriorChainFindings_AsASide covers the "a"
// role too, using the jwt-bola rule's specific positive match on
// a.Source=="jwtscan" -- an attackchain finding must never be misread as
// a fresh jwtscan/BOLA-shaped source either.
func TestDetectChains_ExcludesPriorChainFindings_StillDetectsRealPairs(t *testing.T) {
	findings := []store.Finding{
		f(1, "attackchain", "Full host compromise via subdomain takeover on old.example.com", "https://old.example.com/", true),
		f(2, "storedxss", "Confirmed script execution", "https://old.example.com/comments", true),
		f(3, "takeover", "Subdomain takeover", "https://old.example.com/", true),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 {
		t.Fatalf("expected exactly 1 chain (takeover+storedxss, ignoring the prior attackchain finding), got %d: %v", len(chains), titles(chains))
	}
	if chains[0].Title != "Full host compromise via subdomain takeover on old.example.com" {
		t.Errorf("unexpected chain title: %q", chains[0].Title)
	}
}

// ---- isBOLASource widening (2026-09 audit) ----

func TestIsBOLASource_CoversAllRealSubSources(t *testing.T) {
	for _, source := range []string{"bolacheck", "apibola", "apibola:function-level", "apibola:function-level-write", "apibola:body-field", "graphqlscan:mutation-bola"} {
		if !isBOLASource(source) {
			t.Errorf("isBOLASource(%q) = false, want true", source)
		}
	}
	if isBOLASource("graphqlscan") {
		t.Error("isBOLASource(\"graphqlscan\") = true, want false (the generic Source, not the mutation-bola sub-check, must not match)")
	}
}

func TestDetectChains_JWTBola_CoversAPIBolaSubSources(t *testing.T) {
	for _, bolaSource := range []string{"apibola:function-level", "apibola:function-level-write", "apibola:body-field", "graphqlscan:mutation-bola"} {
		findings := []store.Finding{
			f(1, "jwtscan", "JWT accepts alg=none forged token", "https://api.example.com/v1/orders", true),
			f(2, bolaSource, "Broken object-level authorization", "https://api.example.com/v1/orders/123", true),
		}
		if chains := DetectChains(findings); len(chains) != 1 {
			t.Fatalf("source=%s: expected 1 chain, got %d: %v", bolaSource, len(chains), titles(chains))
		}
	}
}

// ---- rce-leaked-creds widening: wpscan-sourced RCE + wpscan-sourced leak ----

func TestDetectChains_RCELeakedCreds_WPRCECVE(t *testing.T) {
	findings := []store.Finding{
		wpCVEFinding(1, "WP File Manager <= 6.9 - Unauthenticated Arbitrary File Upload -> RCE", "https://blog.example.com/", true),
		f(2, "gitsecrets", "Exposed .git directory leaked a verified database credential", "https://blog.example.com/.git/config", true),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 || chains[0].Severity != "Critical" || !chains[0].Exploited {
		t.Fatalf("expected 1 Critical/Exploited chain for a confirmed wpscan RCE CVE, got %d: %v", len(chains), titles(chains))
	}
}

func TestDetectChains_RCELeakedCreds_WPConfigLeak(t *testing.T) {
	findings := []store.Finding{
		f(1, "cmdinjection", "Confirmed remote code execution", "https://blog.example.com/upload", true),
		f(2, "wpscan", "Exposed WordPress configuration backup", "https://blog.example.com/wp-config.php.bak", true),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 || !chains[0].Exploited {
		t.Fatalf("expected 1 chain pairing RCE with a confirmed wp-config leak, got %d: %v", len(chains), titles(chains))
	}
}

// TestDetectChains_RCELeakedCreds_UnconfirmedWPCVEDoesNotMatch locks in
// that the DETERMINISTIC rce-leaked-creds rule specifically never fires
// off an unconfirmed wpscan CVE (isWPRCECVE requires Exploited==true) --
// the separate wpcve-leaked-creds-unconfirmed rule below IS expected to
// fire for this same input (that's its whole purpose), so the assertion
// here is "no rce-leaked-creds-shaped title", not "zero chains".
func TestDetectChains_RCELeakedCreds_UnconfirmedWPCVEDoesNotMatch(t *testing.T) {
	findings := []store.Finding{
		wpCVEFinding(1, "Some Plugin <= 1.0 - Remote Code Execution", "https://blog.example.com/", false),
		f(2, "gitsecrets", "Exposed .git directory leaked a verified database credential", "https://blog.example.com/.git/config", true),
	}
	for _, title := range titles(DetectChains(findings)) {
		if strings.HasPrefix(title, "Remote code execution + leaked credentials") {
			t.Fatalf("rce-leaked-creds must not fire for an unconfirmed wpscan CVE, got chain %q", title)
		}
	}
}

// ---- wpcve-leaked-creds-unconfirmed ----

func TestDetectChains_WPCVELeakedCredsUnconfirmed(t *testing.T) {
	findings := []store.Finding{
		wpCVEFinding(1, "Duplicator < 1.3.28 - Unauthenticated Arbitrary File Download", "https://blog.example.com/", false),
		f(2, "gitsecrets", "Exposed .git directory leaked a verified database credential", "https://blog.example.com/.git/config", true),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d: %v", len(chains), titles(chains))
	}
	if chains[0].Exploited {
		t.Errorf("expected Exploited:false (unconfirmed CVE), got %+v", chains[0])
	}
}

func TestDetectChains_WPCVELeakedCredsUnconfirmed_NonMatchingKeywordDoesNotFire(t *testing.T) {
	findings := []store.Finding{
		wpCVEFinding(1, "Some Plugin <= 1.0 - Cross-Site Request Forgery", "https://blog.example.com/", false),
		f(2, "gitsecrets", "Exposed .git directory leaked a verified database credential", "https://blog.example.com/.git/config", true),
	}
	if chains := DetectChains(findings); len(chains) != 0 {
		t.Fatalf("expected 0 chains for a non-file/RCE/SQLi CVE title, got %d: %v", len(chains), titles(chains))
	}
}

// ---- wpcve-xmlrpc-amplification ----

func TestDetectChains_WPCVEXMLRPCAmplification(t *testing.T) {
	findings := []store.Finding{
		wpCVEFinding(1, "Some Plugin <= 2.0 - Authentication Bypass", "https://blog.example.com/", false),
		f(2, "wpxmlrpc", "WordPress XML-RPC system.multicall accepts brute-force-amplifiable batching", "https://blog.example.com/xmlrpc.php", true),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d: %v", len(chains), titles(chains))
	}
	if chains[0].Exploited {
		t.Errorf("expected Exploited:false (unconfirmed CVE), got %+v", chains[0])
	}
}

// ---- cors-credentialed-xss (crossHost) ----

func TestDetectChains_CORSCredentialedXSS_CrossHost(t *testing.T) {
	findings := []store.Finding{
		f(1, "webenum:cors", "CORS reflects an arbitrary Origin with credentials allowed", "https://api.example.com/", true),
		f(2, "reflectedxss", "Confirmed script execution", "https://app.example.com/search", true),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 {
		t.Fatalf("expected 1 cross-host chain, got %d: %v", len(chains), titles(chains))
	}
	if !chains[0].Exploited || chains[0].Severity != "Critical" {
		t.Errorf("expected Critical/Exploited chain, got %+v", chains[0])
	}
}

func TestDetectChains_CORSCredentialedXSS_SameHostDoesNotFire(t *testing.T) {
	// Same-host CORS+XSS is redundant (same-origin already gives full
	// access without needing CORS at all) -- the crossHost guard
	// (hostOf(a.URL) != hostOf(b.URL)) must exclude this case.
	findings := []store.Finding{
		f(1, "webenum:cors", "CORS reflects an arbitrary Origin with credentials allowed", "https://app.example.com/", true),
		f(2, "reflectedxss", "Confirmed script execution", "https://app.example.com/search", true),
	}
	if chains := DetectChains(findings); len(chains) != 0 {
		t.Fatalf("expected 0 chains for same-host CORS+XSS, got %d: %v", len(chains), titles(chains))
	}
}

func TestDetectChains_CORSCredentialedXSS_NonCredentialedDoesNotFire(t *testing.T) {
	findings := []store.Finding{
		f(1, "webenum:cors", "CORS reflects an arbitrary Origin", "https://api.example.com/", false),
		f(2, "reflectedxss", "Confirmed script execution", "https://app.example.com/search", true),
	}
	if chains := DetectChains(findings); len(chains) != 0 {
		t.Fatalf("expected 0 chains when CORS isn't credentialed (Exploited:false), got %d: %v", len(chains), titles(chains))
	}
}

// ---- jslibs-xss-colocation (crossHost) ----

func TestDetectChains_JSLibsXSSColocation_ThirdPartyCDNScript(t *testing.T) {
	findings := []store.Finding{
		f(1, "jslibs", "Vulnerable JS library: jquery 1.8.3 -- Cross-site scripting in jQuery.fn.init", "https://cdn.jsdelivr.net/npm/jquery@1.8.3/dist/jquery.min.js", false),
		f(2, "domxss", "Confirmed DOM XSS via postMessage", "https://app.example.com/dashboard", true),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain even though the script URL is a third-party CDN host, got %d: %v", len(chains), titles(chains))
	}
	if chains[0].Exploited {
		t.Errorf("expected Exploited:false (never claims the library CAUSED the XSS), got %+v", chains[0])
	}
}

func TestDetectChains_JSLibsXSSColocation_NonXSSKeywordDoesNotFire(t *testing.T) {
	findings := []store.Finding{
		f(1, "jslibs", "Vulnerable JS library: lodash 4.17.10 -- Regular Expression Denial of Service (ReDoS)", "https://cdn.example.com/lodash.js", false),
		f(2, "domxss", "Confirmed DOM XSS via postMessage", "https://app.example.com/dashboard", true),
	}
	if chains := DetectChains(findings); len(chains) != 0 {
		t.Fatalf("expected 0 chains for a non-XSS/prototype-pollution jslibs finding (e.g. ReDoS), got %d: %v", len(chains), titles(chains))
	}
}

// ---- broader same-host rules ----

func TestDetectChains_SmugglingCachePoison(t *testing.T) {
	for _, cacheSource := range []string{"cachepoison", "cachedeception"} {
		findings := []store.Finding{
			f(1, "smuggling", "Confirmed HTTP request smuggling (CL.TE)", "https://app.example.com/", true),
			f(2, cacheSource, "Confirmed web cache poisoning via unkeyed header", "https://app.example.com/", true),
		}
		if chains := DetectChains(findings); len(chains) != 1 {
			t.Fatalf("cacheSource=%s: expected 1 chain, got %d: %v", cacheSource, len(chains), titles(chains))
		}
	}
}

func TestDetectChains_SmugglingBola(t *testing.T) {
	findings := []store.Finding{
		f(1, "smuggling", "Confirmed HTTP request smuggling (CL.TE)", "https://app.example.com/", true),
		f(2, "bolacheck", "Broken object-level authorization", "https://app.example.com/admin", true),
	}
	if chains := DetectChains(findings); len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d: %v", len(chains), titles(DetectChains(findings)))
	}
}

func TestDetectChains_CachePoisonReflectedXSS(t *testing.T) {
	for _, cacheSource := range []string{"cachepoison", "cachedeception"} {
		findings := []store.Finding{
			f(1, cacheSource, "Confirmed web cache poisoning via unkeyed header", "https://app.example.com/", true),
			f(2, "reflectedxss", "Confirmed script execution", "https://app.example.com/search", true),
		}
		if chains := DetectChains(findings); len(chains) != 1 {
			t.Fatalf("cacheSource=%s: expected 1 chain, got %d: %v", cacheSource, len(chains), titles(chains))
		}
	}
}

func TestDetectChains_MassAssignBola(t *testing.T) {
	findings := []store.Finding{
		f(1, "massassign", "Mass assignment: isAdmin field accepted on profile update", "https://app.example.com/profile", true),
		f(2, "apibola", "Broken object-level authorization", "https://app.example.com/api/users/123", true),
	}
	if chains := DetectChains(findings); len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d: %v", len(chains), titles(DetectChains(findings)))
	}
}

func TestDetectChains_AccessControlBypassBola(t *testing.T) {
	for _, bypassSource := range []string{"forbiddenbypass", "middlewarebypass"} {
		findings := []store.Finding{
			f(1, bypassSource, "403 bypassed via path normalization trick", "https://app.example.com/admin/", true),
			f(2, "bolacheck", "Broken object-level authorization", "https://app.example.com/admin/users", true),
		}
		if chains := DetectChains(findings); len(chains) != 1 {
			t.Fatalf("bypassSource=%s: expected 1 chain, got %d: %v", bypassSource, len(chains), titles(chains))
		}
	}
}

func TestDetectChains_NoSQLiAuthBypassBola(t *testing.T) {
	for _, source := range []string{"nosqli", "sqliauthbypass"} {
		findings := []store.Finding{
			f(1, source, "Authentication bypass via NoSQL operator injection ($ne)", "https://app.example.com/login", true),
			f(2, "bolacheck", "Broken object-level authorization", "https://app.example.com/admin", true),
		}
		if chains := DetectChains(findings); len(chains) != 1 {
			t.Fatalf("source=%s: expected 1 chain, got %d: %v", source, len(chains), titles(chains))
		}
	}
}

func TestDetectChains_GraphQLIntrospectionBola(t *testing.T) {
	findings := []store.Finding{
		f(1, "graphqlscan", "GraphQL introspection enabled", "https://app.example.com/graphql", false),
		f(2, "graphqlscan:mutation-bola", "Broken object-level authorization via GraphQL mutation", "https://app.example.com/graphql", true),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d: %v", len(chains), titles(chains))
	}
	if chains[0].Exploited {
		t.Errorf("expected Exploited:false (amplification, not new compromise), got %+v", chains[0])
	}
}

func TestDetectChains_SSRFDeserialization(t *testing.T) {
	findings := []store.Finding{
		f(1, "ssrf", "Blind SSRF confirmed via real OOB callback", "https://app.example.com/fetch", true),
		f(2, "deserialization", "Insecure deserialization confirmed via gadget chain", "https://app.example.com/internal/status", true),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 || !chains[0].Exploited || chains[0].Severity != "Critical" {
		t.Fatalf("expected 1 Critical/Exploited chain, got %d: %v", len(chains), titles(chains))
	}
}

// ---- detectWPPluginStackRisk (aggregate, not pairwise) ----

func TestDetectChains_WPPluginStackRisk(t *testing.T) {
	findings := []store.Finding{
		wpCVEFinding(1, "Plugin A <= 1.0 - Cross-Site Scripting", "https://blog.example.com/", false),
		wpCVEFinding(2, "Plugin B <= 2.0 - SQL Injection", "https://blog.example.com/", false),
		wpCVEFinding(3, "Plugin C <= 3.0 - Cross-Site Request Forgery", "https://blog.example.com/", false),
	}
	chains := DetectChains(findings)
	if len(chains) != 1 {
		t.Fatalf("expected 1 aggregate chain for 3 stacked CVEs, got %d: %v", len(chains), titles(chains))
	}
	if chains[0].Exploited {
		t.Errorf("expected Exploited:false (purely a prioritization signal), got %+v", chains[0])
	}
	if chains[0].Title != "3 stacked vulnerable-plugin CVEs on blog.example.com" {
		t.Errorf("unexpected title: %q", chains[0].Title)
	}
}

func TestDetectChains_WPPluginStackRisk_BelowThresholdNoChain(t *testing.T) {
	findings := []store.Finding{
		wpCVEFinding(1, "Plugin A <= 1.0 - Cross-Site Scripting", "https://blog.example.com/", false),
		wpCVEFinding(2, "Plugin B <= 2.0 - SQL Injection", "https://blog.example.com/", false),
	}
	if chains := DetectChains(findings); len(chains) != 0 {
		t.Fatalf("expected 0 chains with only 2 stacked CVEs (below threshold), got %d: %v", len(chains), titles(chains))
	}
}

func TestDetectChains_WPPluginStackRisk_IgnoresNonCVEFindings(t *testing.T) {
	findings := []store.Finding{
		f(1, "wpscan", "WordPress username enumerated: admin", "https://blog.example.com/", false),
		f(2, "wpscan", "Exposed WordPress configuration backup", "https://blog.example.com/wp-config.php.bak", false),
		f(3, "wpscan", "WordPress recon finding: xmlrpc", "https://blog.example.com/xmlrpc.php", false),
	}
	if chains := DetectChains(findings); len(chains) != 0 {
		t.Fatalf("expected 0 chains -- none of these are real CVE-match findings (no wpCVEMatchDescPrefix), got %d: %v", len(chains), titles(chains))
	}
}
