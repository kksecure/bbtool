package report

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// isInformationalCVSS reports whether v is one of the KB's deliberate
// "N/A (...)" placeholders that cvssLabel renders verbatim.
func isInformationalCVSS(v string) bool {
	return strings.HasPrefix(v, "N/A (") && strings.HasSuffix(v, ")")
}

func checkEntry(t *testing.T, name string, e kbEntry) {
	t.Helper()
	if _, err := BaseScore(e.CVSSVector); err != nil && !isInformationalCVSS(e.CVSSVector) {
		t.Errorf("%s: CVSS vector %q does not parse (%v) and is not an N/A informational placeholder", name, e.CVSSVector, err)
	}
	if len(e.Corrective) == 0 || len(e.Detective) == 0 || len(e.References) == 0 {
		t.Errorf("%s: Corrective/Detective/References must all be non-empty", name)
	}
	if e.SummaryIntro == "" && e.SummaryFallback == "" {
		t.Errorf("%s: no summary text", name)
	}
	for _, ref := range e.References {
		if strings.Contains(ref, "nvd.nist.gov") {
			t.Errorf("%s: NVD links render as a SPA shell; use the vendor/GHSA advisory instead: %s", name, ref)
		}
	}
}

// (a) every vector in vulnKB (incl. merged sourceKB/aliases) and classKB parses.
func TestKBVectorsParse(t *testing.T) {
	for k, e := range vulnKB {
		if _, err := BaseScore(e.CVSSVector); err != nil && !isInformationalCVSS(e.CVSSVector) {
			t.Errorf("vulnKB[%q]: CVSS vector %q does not parse: %v", k, e.CVSSVector, err)
		}
	}
	for k, e := range classKB {
		checkEntry(t, "classKB["+k+"]", e)
	}
	for k, e := range sourceKB {
		checkEntry(t, "sourceKB["+k+"]", e)
	}
}

// Every rule must point at a real entry.
func TestClassRulesResolve(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range classRules {
		if seen[r.name] {
			t.Errorf("duplicate rule name %q", r.name)
		}
		seen[r.name] = true
		_, inClass := classKB[r.key]
		_, inVuln := vulnKB[r.key]
		if !inClass && !inVuln {
			t.Errorf("rule %q points at unknown key %q", r.name, r.key)
		}
	}
}

// (b) representative (source, title) pairs resolve to the class entry.
func TestLookupFindingKB_ClassMatching(t *testing.T) {
	cases := []struct {
		source, title, wantKey string
	}{
		// webenum security headers / cookies
		{"webenum", "Missing HSTS header", "hdr:hsts"},
		{"webenum", "Missing clickjacking protection", "hdr:clickjacking"},
		{"webenum", "Missing Content-Security-Policy", "hdr:csp-missing"},
		{"webenum", "Content-Security-Policy allows 'unsafe-inline' scripts", "hdr:csp-unsafe-inline"},
		{"webenum", "Content-Security-Policy has no base-uri restriction", "hdr:csp-base-uri"},
		{"webenum", "Missing X-Content-Type-Options", "hdr:nosniff"},
		{"webenum", "Missing Referrer-Policy", "hdr:referrer-policy"},
		{"webenum", "Missing Permissions-Policy", "hdr:permissions-policy"},
		{"webenum", "Permissive CORS policy (Access-Control-Allow-Origin: *)", "hdr:cors-wildcard"},
		{"webenum", "Cookie missing security attribute(s): PHPSESSID", "hdr:cookie-flags"},
		{"webenum:csrf", "CSRF-protected form present (token found)", "info:csrf-present"},
		// webenum exposed files
		{"webenum", "Exposed .git directory", "file:git"},
		{"webenum", "Exposed .env file", "file:secret"},
		{"webenum", "Exposed .env.example file", "exposure:info"},
		{"webenum", "Exposed AWS credentials file", "file:secret"},
		{"webenum", "Exposed .npmrc file with an auth token", "file:secret"},
		{"webenum", "Exposed Terraform state file", "file:secret"},
		{"webenum", "Exposed .htpasswd file", "file:secret"},
		{"webenum", "Exposed backup archive", "file:backup"},
		{"webenum", "Exposed database backup", "file:backup"},
		{"webenum", "Exposed PHP error log", "file:log"},
		{"webenum", "Exposed access log", "file:log"},
		{"webenum", "Exposed phpinfo() page", "file:debug"},
		{"webenum", "Exposed Apache server-status", "file:debug"},
		{"webenum", "Exposed dependency manifest (package.json)", "file:manifest"},
		{"webenum", "Exposed .DS_Store file", "file:dsstore"},
		{"webenum", "Exposed Jenkinsfile", "file:ci"},
		{"webenum", "Exposed GitLab CI/CD configuration", "file:ci"},
		{"webenum", "Exposed .htaccess file", "file:config"},
		{"webenum", "Exposed web.config file", "file:config"},
		{"webenum", "Exposed API documentation (Swagger)", "apischema"},
		{"webenum", "Exposed GraphQL endpoint", "info:graphql-endpoint"},
		{"webenum", "Laravel Ignition execute-solution route reachable (potential CVE-2021-3129 unauthenticated RCE)", "file:ignition"},
		{"webenum", "Exposed Spring Boot Actuator env endpoint", "actuator:env"},
		{"webenum", "Exposed Spring Boot Actuator health endpoint", "exposure:info"},
		{"webenum", "Exposed Spring Boot Actuator metrics endpoint", "actuator"},
		{"webenum:fuzz", "webenum:fuzz found an exposed secret at: /config.js", "file:secret"},
		// dorking / wpscan exposures
		{"dork:google", "Exposed SQL Dump", "file:backup"},
		{"dork:google", "Directory Listing Exposed (indexed, unverified)", "file:dirlist"},
		{"dork:google", "Exposed Admin Login Panel", "exposure:admin"},
		{"dork:google", "Exposed Private Key or Certificate", "webenum:cert"},
		{"dork:google", "Exposed Docker Compose File", "file:config"},
		{"wpscan", "Exposed WordPress configuration backup", "file:backup"},
		{"wpscan", "WordPress username enumerated: admin", "auth:userenum"},
		// actuator
		{"actuator", "Spring Boot Actuator /heapdump exposed", "actuator:heapdump"},
		{"actuator", "Spring Boot Actuator /shutdown exposed", "actuator:shutdown"},
		{"actuator", "Jolokia JMX agent exposed through Spring Boot Actuator", "actuator:jolokia"},
		{"actuator", "Spring Boot Actuator /env exposed", "actuator:env"},
		{"actuator", "Spring Boot Actuator /configprops exposed", "actuator:env"},
		// email
		{"emailsec", "Missing SPF record for example.com", "email:spf-missing"},
		{"emailsec", "Multiple SPF records found for example.com", "email:spf-multiple"},
		{"emailsec", "Overly permissive SPF record for example.com", "email:spf-permissive"},
		{"emailsec", `SPF record has no explicit "all" mechanism for example.com`, "email:spf-no-all"},
		{"emailsec", "Missing DMARC record for example.com", "email:dmarc-missing"},
		{"emailsec", "DMARC policy is monitor-only (p=none) for example.com", "email:dmarc-none"},
		// TLS
		{"tlscheck", "TLS certificate has expired", "tls:expired"},
		{"tlscheck", "TLS certificate expires within 14 days", "tls:expiring"},
		{"tlscheck", "Self-signed TLS certificate", "tls:selfsigned"},
		{"tlscheck", "TLS cipher suite lacks forward secrecy", "tls:no-pfs"},
		// auth
		{"authcrawl", "Login succeeded", "info:authcrawl"},
		{"authharden", "No account lockout/rate-limiting observed", "auth:lockout"},
		{"authharden", "Account lockout/rate-limiting observed", "info:test-note"},
		{"authharden", "Session fixation: session cookie unchanged after login", "auth:fixation"},
		{"authharden", "Session not invalidated after logout", "auth:logout"},
		{"secquestion", "Account enumeration via differential response on password-recovery endpoint", "auth:userenum"},
		{"otpbrute", "Second-factor (2FA/OTP) code bypassed with a common/predictable value", "otp:bypass"},
		{"jwtscan", "JWT has no expiration claim", "jwt:noexp"},
		{"jwtscan", "JWT alg=none forgery rejected", "info:test-note"},
		{"oauthscan", "OAuth authorization request uses the implicit flow", "oauth:implicit"},
		{"oauthscan", `OAuth/OIDC server advertises the insecure PKCE "plain" challenge method`, "oauth:pkce-plain"},
		// graphql
		{"graphqlscan", "GraphQL alias overloading accepted (DoS risk)", "graphqlscan:dos"},
		{"graphqlscan", "Possible ReDoS via query argument on Query.user(name: ...)", "graphqlscan:redos"},
		{"graphqlscan", "GraphQL endpoint executes queries via a plain GET request", "graphqlscan:csrf"},
		{"graphqlscan", "Automatic Persisted Queries is not a safelist here", "graphqlscan:apq"},
		{"graphqlscan", "GraphQL engine fingerprinted: Apollo", "graphqlscan:fingerprint"},
		{"graphqlscan", "Error-based SQL injection confirmed via user(id: ...)", "blindsqli"},
		{"graphqlscan", "GraphQL mutation vertical-BOLA: role \"user\" can call deleteUser", "authz:bfla"},
		// upload
		{"uploadtest", "ImageTragick (ImageMagick/Ghostscript) RCE confirmed via disguised PostScript upload", "upload:imagetragick"},
		{"uploadtest", "Upload accepted a path-traversal filename without rejection", "upload:filename"},
		{"uploadtest", "No antivirus/malware scanning detected on file upload", "upload:noav"},
		{"uploadtest", "Uploaded file with HTML content is served without X-Content-Type-Options: nosniff", "upload:nosniff"},
		{"uploadtest", "Tried ImageTragick (ImageMagick/Ghostscript) RCE via disguised PostScript upload; not exploitable", "info:test-note"},
		{"zipslip", "Zip Slip: arbitrary file write via path traversal in ZIP entry name", "zipslip"},
		// misc
		{"cloudstorage", "Publicly listable S3 bucket: foo", "cloudstorage"},
		{"cloudstorage", "Referenced S3 bucket does not exist: foo", "cloud:dangling"},
		{"cloudstorage", "S3 bucket exists and is not publicly listable: foo", "info:test-note"},
		{"errordisclosure", "Possible internal filesystem path disclosure", "err:path"},
		{"h2smuggling", "HTTP/2 header-value CRLF injection (request/response splitting) confirmed", "h2:crlf"},
		{"reflectedxss", "Client-Side Template Injection (AngularJS) confirmed via query parameter q", "xss:csti"},
		{"attackchain", "XSS + missing CSRF protection on example.com", "chain:client"},
		{"attackchain", "Forged JWT + broken object-level authorization on example.com", "chain:authz"},
		{"attackchain", "Full host compromise via subdomain takeover on example.com", "chain:critical"},
		// nuclei overlays keep nuclei's narrative but use the class remediation
		{"nuclei:CVE-2021-44228", "Apache Log4j2 Remote Code Injection", "nuclei:cve"},
		{"nuclei:reflected-xss", "Reflected Cross-Site Scripting", "reflectedxss"},
		{"nuclei:apache-default-login", "Apache Tomcat Default Login", "nuclei:default-login"},
		{"nuclei:tech-detect", "Wappalyzer Technology Detection", "info:fingerprint"},
	}
	for _, c := range cases {
		got := lookupFindingKB(c.source, c.title, "low")
		want := resolveKBKey(c.wantKey)
		if !reflect.DeepEqual(got.Corrective, want.Corrective) || got.CVSSVector != want.CVSSVector || !reflect.DeepEqual(got.References, want.References) {
			r, _ := matchClassRule(strings.ToLower(c.source), c.title)
			t.Errorf("(%q, %q): want class %q, got rule %q (CVSS %q)", c.source, c.title, c.wantKey, r.name, got.CVSSVector)
		}
	}

	// HSTS must get the exact HSTS remediation, not the old exposed-files text.
	hsts := lookupFindingKB("webenum", "Missing HSTS header", "low")
	if !strings.Contains(strings.Join(hsts.Corrective, " "), "max-age=31536000") {
		t.Errorf("HSTS corrective control lacks the header value: %v", hsts.Corrective)
	}
	spf := lookupFindingKB("emailsec", "Missing SPF record for example.com", "medium")
	if !strings.Contains(strings.Join(spf.Corrective, " "), "-all") {
		t.Errorf("SPF corrective control lacks -all: %v", spf.Corrective)
	}
	dmarc := lookupFindingKB("emailsec", "DMARC policy is monitor-only (p=none) for example.com", "low")
	if !strings.Contains(strings.Join(dmarc.Corrective, " "), "p=reject") {
		t.Errorf("DMARC corrective control lacks p=reject: %v", dmarc.Corrective)
	}

	// nuclei overlay keeps the nuclei narrative.
	nuc := lookupFindingKB("nuclei:reflected-xss", "Reflected XSS", "medium")
	if nuc.SummaryIntro != vulnKB["nuclei"].SummaryIntro {
		t.Errorf("nuclei overlay should keep nuclei's SummaryIntro")
	}

	// nmap sources are never class-matched.
	if got, want := lookupFindingKB("nmap:http-title", "Missing HSTS header", "low"), lookupKB("nmap:http-title", "low"); !reflect.DeepEqual(got, want) {
		t.Errorf("nmap: sources must go straight to lookupKB")
	}
}

// scannerSourceLiterals collects every literal Source string passed to
// the finding-persistence helpers in internal/scan, internal/api and
// internal/correlate.
func scannerSourceLiterals(t *testing.T) []string {
	t.Helper()
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`persistFinding\w*\(ctx, scanID, [^,]+, "([^"]+)"`),
		regexp.MustCompile(`persistExploitFinding\(ctx, scanID, "([^"]+)"`),
		regexp.MustCompile(`b\.persist\("([^"]+)"`),
		regexp.MustCompile(`source = "([^"]+)"`),
		regexp.MustCompile(`source := "([^"]+)"`),
	}
	set := map[string]bool{}
	for _, dir := range []string{"../scan", "../api", "../correlate"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, re := range patterns {
				for _, m := range re.FindAllStringSubmatch(string(b), -1) {
					set[m[1]] = true
				}
			}
		}
	}
	if len(set) < 50 {
		t.Fatalf("only found %d source literals -- has the persistence call shape changed?", len(set))
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// (c) every scanner Source (other than nmap:) resolves to a non-generic entry.
func TestEverySourceHasSpecificKB(t *testing.T) {
	generic := genericKB("low")
	for _, src := range scannerSourceLiterals(t) {
		if strings.HasPrefix(src, "nmap:") {
			continue
		}
		if strings.HasSuffix(src, ":") {
			src += "example-template" // dynamic "nuclei:"+TemplateID
		}
		e := lookupFindingKB(src, "", "low")
		if reflect.DeepEqual(e.References, generic.References) && reflect.DeepEqual(e.Corrective, generic.Corrective) {
			t.Errorf("source %q falls through to genericKB", src)
		}
		// webenum:<x> sub-sources must not inherit the parent's exposed-files text.
		if strings.HasPrefix(src, "webenum:") && reflect.DeepEqual(e.Corrective, vulnKB["webenum"].Corrective) {
			t.Errorf("source %q inherits the generic webenum entry", src)
		}
	}
}
