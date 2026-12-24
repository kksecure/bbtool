package report

import "strings"

// kbEntry is the generic, vulnerability-class-level write-up content
// that report.DOCX pairs with each live finding: a representative CVSS
// 3.0 vector, boilerplate corrective/detective control guidance, and
// standard references. It is deliberately class-level, not
// per-finding -- the finding's own Description/Evidence/URL (already
// captured by the scan) supplies the specifics for the Summary and
// Proof of Concept sections; this table supplies the parts a scanner
// can't observe (how to fix it, how to catch it again, where to read
// more).
type kbEntry struct {
	CVSSVector      string
	SummaryIntro    string   // generic one-liner prepended before the finding's own Description
	SummaryFallback string   // used only when the finding has no Description at all
	PoCSteps        []string // {{url}}, {{host}}, {{title}} are expanded against the live finding
	Corrective      []string
	Detective       []string
	References      []string
}

// lookupKB resolves a finding's Source (e.g. "webenum:cors",
// "cmdinjection", "nmap:http-vuln-cve2017-5638") to a kbEntry, trying
// progressively less specific keys before falling back to a
// severity-only generic entry so every finding renders a complete
// write-up.
func lookupKB(source, severity string) kbEntry {
	s := strings.ToLower(strings.TrimSpace(source))
	if e, ok := vulnKB[s]; ok {
		return e
	}
	if i := strings.Index(s, ":"); i > 0 {
		if e, ok := vulnKB[s[:i]]; ok {
			return e
		}
	}
	if strings.HasPrefix(s, "nmap:") || strings.HasPrefix(s, "portscan") {
		if e, ok := vulnKB["portscan"]; ok {
			return e
		}
	}
	return genericKB(severity)
}

func genericKB(severity string) kbEntry {
	return kbEntry{
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
		SummaryFallback: "Automated testing flagged this condition as a deviation from secure-configuration/secure-coding baselines for the affected asset.",
		PoCSteps: []string{
			"The request or condition described in the summary was observed against {{url}}.",
			"The response/behaviour confirmed the condition reported above.",
		},
		Corrective: []string{
			"Review the affected component against the relevant OWASP/CWE guidance for this finding class and remediate the root cause.",
			"Apply the principle of least privilege and defense-in-depth so a single control failure is not sufficient for exploitation.",
			"Re-test the fix in a staging environment before deploying to production.",
		},
		Detective: []string{
			"Log and monitor requests to the affected endpoint for anomalous or repeated probing.",
			"Add this finding class to recurring vulnerability scanning so a regression is caught automatically.",
		},
		References: []string{
			"OWASP Top 10: https://owasp.org/www-project-top-ten/",
			"CWE (MITRE): https://cwe.mitre.org/",
		},
	}
}

var vulnKB = map[string]kbEntry{
	// ---------------- Injection ----------------
	"cmdinjection": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		SummaryIntro:    "The application passes user-controlled input into a system shell/OS command without adequate sanitisation, allowing arbitrary command execution on the underlying host.",
		SummaryFallback: "User-supplied input reaches a shell command execution sink without sanitisation, allowing arbitrary OS command execution.",
		PoCSteps: []string{
			"A request was sent to {{url}} with a shell metacharacter/command-chaining payload injected into the vulnerable parameter (e.g. `; id`, `| whoami`, `$(id)`).",
			"The response (or an out-of-band callback) showed output from the injected command, confirming execution on the server.",
			"A second, distinct command was injected to rule out a coincidental/reflected string match and confirm genuine execution.",
		},
		Corrective: []string{
			"Never build shell commands from user input; use language-native APIs (e.g. execve-style argument arrays) instead of a shell.",
			"If a shell is unavoidable, use a strict allowlist of permitted characters/values and reject everything else.",
			"Run the application process with the minimum OS privileges required, and isolate it (container/sandbox) to limit blast radius.",
			"Patch/remove any debug or admin functionality that shells out to system utilities.",
		},
		Detective: []string{
			"Enable command-execution auditing (e.g. Linux auditd/execve logging) and alert on unexpected child processes spawned by the web server.",
			"Deploy a WAF rule set that flags shell metacharacters and common command-injection payloads in request parameters.",
		},
		References: []string{
			"OWASP Command Injection: https://owasp.org/www-community/attacks/Command_Injection",
			"CWE-78: OS Command Injection: https://cwe.mitre.org/data/definitions/78.html",
			"OWASP Testing Guide WSTG-INPV-12",
		},
	},
	"nosqli": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "The application concatenates user input into a NoSQL query (e.g. MongoDB operators) without sanitisation, allowing query logic to be manipulated by the attacker.",
		SummaryFallback: "User-supplied input is used to build a NoSQL query without sanitisation, allowing operator injection (e.g. `$ne`, `$gt`, `$where`).",
		PoCSteps: []string{
			"A request was sent to {{url}} with a NoSQL operator payload (e.g. `{\"$ne\": null}`, `{\"$gt\": \"\"}`) in the vulnerable field.",
			"The response showed the query returned results/authenticated the attacker despite invalid credentials/filters, confirming the injection altered query logic.",
		},
		Corrective: []string{
			"Use parameterised queries/the driver's query builder instead of concatenating user input into query objects.",
			"Reject request bodies where a field expected to be a scalar (string/number) is instead an object/array before it reaches the query layer.",
			"Enforce strict schema validation on all API input.",
		},
		Detective: []string{
			"Log and alert on requests where scalar fields contain JSON operator syntax (`$ne`, `$gt`, `$where`, etc.).",
			"Monitor for authentication attempts with non-scalar credential fields.",
		},
		References: []string{
			"OWASP NoSQL Injection: https://owasp.org/www-community/Injection_Theory",
			"CWE-943: Improper Neutralization of Special Elements in Data Query Logic",
		},
	},
	"sqlmap": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		SummaryIntro:    "The affected parameter is vulnerable to SQL injection, confirmed via automated exploitation (sqlmap), allowing an attacker to read, modify, or in some cases gain command execution on the backend database.",
		SummaryFallback: "The affected parameter is vulnerable to SQL injection, confirmed via automated exploitation.",
		PoCSteps: []string{
			"sqlmap was run against {{url}} targeting the vulnerable parameter, using the request captured for this finding.",
			"sqlmap confirmed the injection point and enumerated database metadata (banner/current user/available databases), demonstrating unauthorized data access.",
			"Where applicable, sqlmap's `--dump` or `--os-shell` output further confirmed impact (data exfiltration / command execution) -- see Evidence below.",
		},
		Corrective: []string{
			"Use parameterised queries/prepared statements (or a vetted ORM) for every database call -- never concatenate user input into SQL.",
			"Apply least-privilege database accounts (no need for the web app's DB user to have DROP/FILE/superuser rights).",
			"Validate and type-check input server-side in addition to query parameterisation.",
			"Rotate any credentials or secrets that may have been exposed via the injected queries.",
		},
		Detective: []string{
			"Deploy a WAF/RASP with SQL-injection signature and anomaly detection in front of the affected endpoint.",
			"Enable database query logging/auditing and alert on queries containing SQL comment sequences, UNION SELECT, or stacked queries from application accounts.",
		},
		References: []string{
			"OWASP SQL Injection Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
			"CWE-89: SQL Injection: https://cwe.mitre.org/data/definitions/89.html",
			"OWASP Testing Guide WSTG-INPV-05",
		},
	},
	"blindsqli": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		SummaryIntro:    "The affected parameter is vulnerable to blind SQL injection: no query output is reflected directly, but boolean/time-based responses confirm the query is influenced by attacker input.",
		SummaryFallback: "The affected parameter is vulnerable to blind (boolean/time-based) SQL injection.",
		PoCSteps: []string{
			"A baseline request was sent to {{url}}, followed by requests with a true condition (e.g. `AND 1=1`) and a false condition (e.g. `AND 1=2`) injected into the parameter.",
			"The true/false payloads produced consistently different responses (content length, status, or response time for time-based payloads), confirming the injection controls query logic even though no data is reflected.",
		},
		Corrective: []string{
			"Use parameterised queries/prepared statements for every database call -- never concatenate user input into SQL.",
			"Apply least-privilege database accounts and disable dangerous functions (e.g. `SLEEP`/`WAITFOR`/xp_cmdshell) for the application's DB user.",
		},
		Detective: []string{
			"Alert on requests containing SQL boolean/time-based injection patterns (`AND 1=1`, `SLEEP(`, `WAITFOR DELAY`, etc.).",
			"Monitor for abnormally slow responses correlated with specific parameters -- a hallmark of time-based blind injection probing.",
		},
		References: []string{
			"OWASP Blind SQL Injection: https://owasp.org/www-community/attacks/Blind_SQL_Injection",
			"CWE-89: SQL Injection",
		},
	},
	"sqliauthbypass": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "The login endpoint is vulnerable to SQL injection in a way that allows authentication to be bypassed entirely, without valid credentials.",
		SummaryFallback: "A SQL injection payload in the login form bypasses authentication without valid credentials.",
		PoCSteps: []string{
			"An authentication bypass payload (e.g. `' OR '1'='1`, `admin'--`) was submitted to the login endpoint at {{url}} in place of a valid username/password.",
			"The application responded with an authenticated session/redirect to an authenticated page, confirming the login check was bypassed via SQL injection.",
		},
		Corrective: []string{
			"Use parameterised queries/prepared statements for the authentication query -- never concatenate the submitted username/password into SQL.",
			"Add a secondary authentication integrity check (e.g. verify the returned row's password hash server-side) so a bypassed WHERE clause alone cannot authenticate.",
		},
		Detective: []string{
			"Alert on login attempts containing SQL syntax (quotes, `--`, `OR 1=1`) in the username/password fields.",
			"Monitor for logins that succeed without a corresponding password-hash verification event.",
		},
		References: []string{
			"OWASP SQL Injection Prevention Cheat Sheet",
			"CWE-89: SQL Injection",
			"OWASP Testing Guide WSTG-ATHN-01",
		},
	},

	// ---------------- XSS ----------------
	"reflectedxss": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		SummaryIntro:    "User input is reflected back into the HTML response without adequate output encoding, allowing an attacker-crafted link to execute arbitrary JavaScript in a victim's browser session.",
		SummaryFallback: "A request parameter is reflected into the page response without output encoding, allowing reflected cross-site scripting.",
		PoCSteps: []string{
			"A request was sent to {{url}} with a JavaScript payload (e.g. `<script>alert(document.domain)</script>` or an event-handler payload) in the vulnerable parameter.",
			"The response rendered the payload unescaped in the page HTML/DOM, and the script executed in the browser, confirming reflected XSS.",
			"A unique marker string was used in place of a generic alert to rule out a false positive from the payload merely being present in a non-executing context (e.g. inside a comment or attribute that doesn't execute).",
		},
		Corrective: []string{
			"Context-aware output-encode all user input before it is written into HTML, HTML attributes, JavaScript, or URLs (e.g. via a templating engine with auto-escaping enabled).",
			"Deploy a strict Content-Security-Policy (no 'unsafe-inline'/'unsafe-eval') as a defence-in-depth control.",
			"Set cookies with `HttpOnly` and `Secure` so a successful XSS cannot trivially steal session cookies.",
		},
		Detective: []string{
			"Deploy a WAF rule set for XSS payload patterns (`<script`, `onerror=`, `javascript:`, etc.) on request parameters.",
			"Monitor CSP violation reports (`report-uri`/`report-to`) for blocked inline-script attempts in production.",
		},
		References: []string{
			"OWASP XSS Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
			"CWE-79: Improper Neutralization of Input During Web Page Generation",
			"OWASP Testing Guide WSTG-INPV-01",
		},
	},
	"domxss": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		SummaryIntro:    "Attacker-controlled data (e.g. from location.hash, document.URL, or postMessage) flows into a dangerous client-side sink (e.g. innerHTML, eval, document.write) without sanitisation, allowing DOM-based cross-site scripting.",
		SummaryFallback: "Attacker-controlled client-side data reaches a dangerous DOM sink without sanitisation, allowing DOM-based XSS.",
		PoCSteps: []string{
			"A crafted URL/fragment (e.g. `{{url}}#<img src=x onerror=alert(document.domain)>`) or postMessage payload was delivered to a victim's browser.",
			"The page's client-side JavaScript read the attacker-controlled source and wrote it into a dangerous sink without sanitisation, and the payload executed in the page's origin.",
		},
		Corrective: []string{
			"Avoid dangerous DOM sinks (`innerHTML`, `outerHTML`, `document.write`, `eval`) for any data that originates from the URL, referrer, storage, or postMessage; use `textContent`/safe DOM APIs instead.",
			"If HTML must be inserted dynamically, sanitise it with a vetted library (e.g. DOMPurify) before insertion.",
			"Validate the origin of incoming `postMessage` events before acting on their data.",
			"Deploy a strict Content-Security-Policy to limit the impact of any script that does execute.",
		},
		Detective: []string{
			"Add DOM-XSS-focused rules to periodic dynamic scanning (source -> sink taint tracking) rather than relying on server-side WAF alone.",
			"Monitor CSP violation reports for unexpected inline-script execution.",
		},
		References: []string{
			"OWASP DOM-based XSS Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html",
			"CWE-79: Improper Neutralization of Input During Web Page Generation",
		},
	},
	"storedxss": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:H/A:N",
		SummaryIntro:    "Attacker-supplied content is stored by the application (e.g. in a profile field, comment, or uploaded file) and later rendered to other users without output encoding, allowing persistent cross-site scripting. A rich-text/HTML-accepting field can be vulnerable even with a real sanitizer running: HackerOne report #988272 (Basecamp/HEY.com, \"stored XSS in message content\") is a real, disclosed example of a specific construct bypassing an otherwise-working HTML sanitizer.",
		SummaryFallback: "User-supplied content is stored and later rendered to other users without output encoding, allowing stored XSS.",
		PoCSteps: []string{
			"A JavaScript payload was submitted through the affected input at {{url}} and stored by the application.",
			"A separate (victim) session subsequently viewed the page displaying the stored content, and the payload executed in that victim's browser session -- confirming persistent, multi-user impact.",
			"Where a plain payload was already stripped/escaped (i.e. some sanitizer is running), a curated set of known HTML-sanitizer/mutation-XSS bypass constructs (SVG <animate> event handlers, details/ontoggle, marquee/onstart, noscript/title mXSS, malformed-comment parser differentials, MathML namespace confusion) was tried against the same field to check whether a specific construct still passes through intact.",
		},
		Corrective: []string{
			"Context-aware output-encode all stored user content at render time, regardless of what validation was applied at input time.",
			"Sanitise any user-supplied HTML/SVG/rich-text content with a vetted, actively-maintained allowlist-based sanitiser (e.g. DOMPurify, or the server-side equivalent for your stack) before storage or rendering -- and keep it updated, since sanitizer bypasses are an ongoing cat-and-mouse research area, not a one-time fix.",
			"Prefer an allowlist of specific safe tags/attributes over a blocklist of known-dangerous ones -- a blocklist has to anticipate every event-handler attribute and parser quirk (onbegin, ontoggle, onstart, malformed comments, namespace confusion), while an allowlist only has to get the small safe set right.",
			"Deploy a strict Content-Security-Policy as defence-in-depth.",
			"Set session cookies with `HttpOnly` and `Secure`.",
		},
		Detective: []string{
			"Scan stored user content (profiles, comments, uploads) for script/event-handler patterns on write, and alert on matches -- including less common handler attributes (onbegin/onend/onrepeat/ontoggle/onstart), not just onerror/onload/onclick.",
			"Monitor CSP violation reports for blocked inline-script execution.",
		},
		References: []string{
			"OWASP XSS Prevention Cheat Sheet",
			"CWE-79: Improper Neutralization of Input During Web Page Generation",
			"OWASP Testing Guide WSTG-INPV-02",
			"HackerOne Report #988272 -- Basecamp/HEY.com stored XSS in message content: https://hackerone.com/reports/988272",
		},
	},

	// ---------------- SSRF / XXE / RCE-class ----------------
	"ssrf": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		SummaryIntro:    "The application fetches a user-supplied URL server-side without validating its destination, allowing an attacker to make the server issue requests to internal-only resources (Server-Side Request Forgery).",
		SummaryFallback: "A server-side request is built from a user-supplied URL/host without validation, allowing SSRF.",
		PoCSteps: []string{
			"A request was sent to {{url}} with the target parameter pointing at an internal/loopback address, the cloud metadata endpoint (e.g. 169.254.169.254), or an attacker-controlled listener.",
			"The server-side fetch succeeded and its response (or the callback received on the attacker-controlled listener) confirmed the server made the outbound request on the attacker's behalf.",
		},
		Corrective: []string{
			"Validate and allowlist destination hosts/schemes for any server-side outbound request; reject internal/loopback/link-local ranges (RFC1918, 127.0.0.0/8, 169.254.0.0/16) by default.",
			"Disable following of redirects on server-side fetches, or re-validate the destination after each redirect hop.",
			"Isolate the fetching component from sensitive internal services/metadata endpoints via network segmentation, and require IMDSv2 (or equivalent) for cloud metadata.",
		},
		Detective: []string{
			"Log all server-initiated outbound requests and alert on destinations outside the expected allowlist, especially internal IP ranges or metadata endpoints.",
			"Monitor cloud metadata service logs for unexpected access from application instances.",
		},
		References: []string{
			"OWASP SSRF Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Server-Side_Request_Forgery_Prevention_Cheat_Sheet.html",
			"CWE-918: Server-Side Request Forgery (SSRF)",
			"OWASP Testing Guide WSTG-INPV-19",
		},
	},
	"wppagetemplate": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		SummaryIntro:    "WordPress core's page-template resolution (get_page_template()) includes an attacker-chosen local .php file via a percent-encoded path-traversal sequence in the 'pagename' parameter, which survives WordPress's own slug sanitizer where a literal \"../\" would not (CVE-2026-87902).",
		SummaryFallback: "WordPress core's get_page_template() includes an attacker-chosen local file via a percent-encoded traversal in the 'pagename' parameter, allowing local file inclusion (CVE-2026-87902).",
		PoCSteps: []string{
			"A request with a valid 'page_id' and a 'pagename' value starting with a real theme directory beginning with \"page-\", followed by a percent-encoded traversal sequence (%2e%2e%2f) and the target filename \"wp-links-opml\", was sent to {{url}}.",
			"The response contained wp-links-opml.php's own distinctive OPML XML output -- a real WordPress core file executing OUTSIDE the active theme -- while an identical request against a nonexistent filename (same prefix, same traversal depth) did not, ruling out a coincidental match.",
		},
		Corrective: []string{
			"Upgrade WordPress core to >=7.1.2 (or the matching 7.0.6/6.9.9/6.8.10 point release), which fixes the pagename sanitizer/get_page_template() decoding mismatch.",
			"As defense-in-depth, remove or restrict access to pearcmd.php (PHP's bundled PEAR CLI script) on the server -- it is the primary real-world RCE vector chained through this LFI -- and disable register_argc_argv where not required.",
			"Restrict PHP's open_basedir to the WordPress install path so an LFI cannot reach files like pearcmd.php outside it, and make /tmp and /var/tmp non-executable for the web server user where the hosting platform allows it.",
		},
		Detective: []string{
			"Monitor access logs for 'pagename' parameter values containing '%2e%2e' or '%252e%252e', especially combined with a 'page_id' parameter -- both together are rare in normal traffic.",
			"Check /tmp and /var/tmp for unexpected .php files (observed in-the-wild names include wp-pear-rce-flag.php, poc87902.php, and random luci_*/zeta_* names) as a sign of prior exploitation attempts.",
		},
		References: []string{
			"GitHub Security Advisory GHSA-7hp8-65ch-5whp: WordPress core page-template path traversal",
			"CVE-2026-87902",
			"CWE-98: Improper Control of Filename for Include/Require Statement in PHP Program",
		},
	},
	"nextjsog": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
		SummaryIntro:    "The application's Next.js ImageResponse (next/og) endpoint reflects a request parameter into the SVG document it builds via Satori without escaping it, allowing arbitrary SVG markup injection into the server-side image-rendering pipeline (CVE-2026-94545).",
		SummaryFallback: "A request parameter reaches Next.js's ImageResponse/Satori SVG rendering pipeline without escaping, allowing SVG injection (CVE-2026-94545).",
		PoCSteps: []string{
			"A value containing balanced SVG markup (an SVG text-node close/reopen, or a quoted-attribute break, followed by a visible `<rect fill=\"#ff0000\">`) was submitted to {{url}} via the reflected parameter.",
			"The returned PNG contained the injected red rectangle as real rendered pixels, while an identically-fetched baseline (same parameter, a benign control value) did not -- confirming the value reached the SVG document as markup, not escaped text.",
		},
		Corrective: []string{
			"Upgrade Next.js to >=16.3.6 (or >=15.5.26 for the 15.5 line) and/or the `satori` package to >=0.33.5, which properly escape values before they reach generated SVG output.",
			"Until upgraded, never pass untrusted/request-controlled values into an ImageResponse route's SVG content, attributes, or styles -- render them only as sibling text nodes with no attacker influence over surrounding markup, or move the route to the Edge runtime implementation (not affected).",
			"Treat this as a precondition for remote code execution, not just a rendering bug: the same unescaped path can carry markup that reaches a downstream SVG-parser vulnerability (Sharp/librsvg).",
		},
		Detective: []string{
			"Monitor ImageResponse/OG-image routes for parameter values containing SVG/XML markup characters (`<`, `>`, `\"`) that shouldn't appear in plain display text.",
			"Alert on unusually large or malformed responses from image-generation endpoints, which can indicate a rendering pipeline processing unexpected injected markup.",
		},
		References: []string{
			"GitHub Security Advisory GHSA-vcvr-r3jv-pc5j: Remote Code Execution in next/og ImageResponse",
			"CVE-2026-94545",
			"CWE-79: Improper Neutralization of Input During Web Page Generation (an SVG-generation analogue of XSS-class escaping failures)",
		},
	},
	"xxe": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		SummaryIntro:    "The application's XML parser resolves external entities in attacker-supplied XML/SVG documents, allowing local file disclosure, SSRF, or (in blind scenarios) out-of-band data exfiltration.",
		SummaryFallback: "The XML parser processes external entities in user-supplied documents without restriction, allowing XXE.",
		PoCSteps: []string{
			"An XML (or SVG, which is XML) document containing a DOCTYPE with an external entity (e.g. `<!ENTITY xxe SYSTEM \"file:///etc/passwd\">`) was submitted to {{url}}.",
			"The parsed response included the contents of the referenced local file (or, for blind XXE, an out-of-band callback was received), confirming external entities are resolved.",
		},
		Corrective: []string{
			"Disable DTD processing and external entity resolution in the XML parser configuration (e.g. `disallow-doctype-decl`, disable external general/parameter entities) -- this is the primary, complete fix.",
			"If XML upload is required (e.g. SVG images), parse it with a hardened parser configuration or convert/re-render it through a safe pipeline that strips DOCTYPE declarations.",
			"Run the parsing process with minimal filesystem/network privileges as defence-in-depth.",
		},
		Detective: []string{
			"Alert on uploaded/submitted XML content containing `<!DOCTYPE` or `<!ENTITY` declarations.",
			"Monitor outbound network connections from the parsing service for unexpected destinations (a sign of blind/OOB XXE).",
		},
		References: []string{
			"OWASP XXE Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html",
			"CWE-611: Improper Restriction of XML External Entity Reference",
			"OWASP Testing Guide WSTG-INPV-07",
		},
	},
	"ssti": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		SummaryIntro:    "User input is embedded directly into a server-side template and evaluated by the template engine, allowing Server-Side Template Injection that can escalate to arbitrary code execution.",
		SummaryFallback: "User input is evaluated by the server-side template engine without sandboxing, allowing SSTI.",
		PoCSteps: []string{
			"A template-syntax probe (e.g. `{{7*7}}` / `${7*7}` / `#{7*7}` depending on engine) was submitted to {{url}} in the vulnerable parameter.",
			"The response contained the evaluated result (`49`) rather than the literal payload, confirming server-side template evaluation of user input.",
			"Where applicable, a template-engine-specific gadget payload was used to escalate from expression evaluation to OS command execution, confirmed via command output or an out-of-band callback.",
		},
		Corrective: []string{
			"Never embed user input directly into a template string; pass it only as template *data* (a variable), never as part of the template source.",
			"If user-controlled templates are a required feature, use a sandboxed template engine/logic-less templates (e.g. a restricted subset) and disable access to dangerous built-ins/globals.",
			"Run the templating/rendering process with minimal OS privileges to limit impact if sandboxing is bypassed.",
		},
		Detective: []string{
			"Alert on user input containing template-engine delimiter syntax (`{{`, `${`, `#{`, `<%`) in fields that are never expected to contain markup.",
			"Enable command-execution auditing on the application host and alert on unexpected child processes spawned by the rendering service.",
		},
		References: []string{
			"PortSwigger SSTI: https://portswigger.net/web-security/server-side-template-injection",
			"CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine",
		},
	},
	"log4shell": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
		SummaryIntro:    "A JNDI lookup payload placed in a logged, attacker-controlled field produced a reproducible response-time delay when pointed at an unroutable address -- consistent with, but NOT proof of, a vulnerable Log4j configuration resolving the lookup (CVE-2021-44228, \"Log4Shell\"). This timing side-channel cannot distinguish a real JNDI lookup from unrelated network-layer behavior (a WAF/security-scanner egress check, an unrelated SSRF-prone code path) attempting the same outbound connection, so it must be treated as an indicator requiring manual out-of-band confirmation, not a confirmed vulnerability.",
		SummaryFallback: "A JNDI-lookup payload placed in a logged, attacker-controlled field caused a reproducible outbound-connection delay -- a possible Log4Shell indicator that still needs OOB confirmation.",
		PoCSteps: []string{
			"A JNDI lookup payload (e.g. `${jndi:ldap://<callback-host>/a}`) was placed in a header/parameter likely to be logged (User-Agent, X-Forwarded-For, a form field) and sent to {{url}}, pointed at a reserved/unroutable address.",
			"The response consistently took longer than baseline, reproduced twice with a fresh request each time -- consistent with a blocking JNDI lookup attempt, but this alone does not confirm Log4j specifically evaluated it.",
			"To confirm: re-send the same payload with a real out-of-band domain you control (Burp Collaborator/interactsh) in place of the reserved address, then check that collaborator for an actual logged DNS/LDAP interaction. Only a real interaction confirms this; the absence of a timing delta against a real OOB host does NOT rule it out (a genuine vulnerable lookup to a live listener also completes fast).",
		},
		Corrective: []string{
			"Upgrade Log4j to a patched version (>= 2.17.1) on every affected system; this is the definitive fix.",
			"Where upgrading is not immediately possible, set `log4j2.formatMsgNoLookups=true` / remove the `JndiLookup` class as an interim mitigation.",
			"Restrict outbound network access from application servers to only what is required, limiting the impact of any JNDI callback.",
		},
		Detective: []string{
			"Monitor outbound LDAP/RMI/DNS connections from application servers to unexpected external hosts.",
			"Alert on inbound requests containing `${jndi:` in headers or parameters, and retroactively scan logs for the same pattern.",
		},
		References: []string{
			"CVE-2021-44228: https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
			"CISA Log4Shell guidance: https://www.cisa.gov/log4j",
		},
	},
	"lfirce": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H",
		SummaryIntro:    "The application includes/reads a file whose path is influenced by user input without adequate validation, allowing Local File Inclusion that in this case was escalated to remote code execution.",
		SummaryFallback: "A user-controlled file path reaches a file-include/read sink without sanitisation, allowing LFI escalated to RCE.",
		PoCSteps: []string{
			"Directory-traversal sequences (e.g. `../../../../etc/passwd`) were submitted in the vulnerable file parameter at {{url}}, confirming arbitrary file read.",
			"A log-poisoning or wrapper technique (e.g. PHP `php://filter`/`data://`, or writing PHP code into a log file and then including it) was used to escalate the file read into code execution.",
			"Command output returned in the response (or an out-of-band callback) confirmed the injected code executed on the server.",
		},
		Corrective: []string{
			"Validate and sanitise all user-supplied file path parameters; reject `../`, `..\\`, and their encoded variants.",
			"Implement a strict allowlist of permitted files/templates that can be included, and never construct include paths directly from user input.",
			"Disable dangerous PHP wrappers/`allow_url_include` (or the equivalent in your stack) in production.",
			"Rotate any credentials/secrets exposed via files read during exploitation.",
		},
		Detective: []string{
			"Configure a WAF to detect and block directory-traversal and PHP-wrapper patterns in request parameters.",
			"Alert on repeated access attempts targeting sensitive files (`/etc/passwd`, `.env`, log files) or unusual `include()`/`require()` targets.",
		},
		References: []string{
			"OWASP Path Traversal Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.html",
			"CWE-98: Improper Control of Filename for Include/Require Statement in PHP Program",
			"OWASP Testing Guide WSTG-ATHZ-01",
		},
	},
	"deserialization": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		SummaryIntro:    "The application processes attacker-controlled serialized data -- either a byte-signature match found serialized-looking content in a cookie/field/response (passive, not yet proven exploitable), or an active probe confirmed a legacy JBoss invoker servlet is live and genuinely attempts to deserialize its request body (a deliberately truncated, non-functional probe -- no gadget chain was run, and no code execution was attempted or confirmed here). Either way, turning this into confirmed remote code execution needs a gadget chain built for the target's exact classpath/library versions (the ysoserial/ysoserial.net approach), which was not attempted as part of this automated assessment.",
		SummaryFallback: "Attacker-controlled data matches a serialized-object byte signature or a legacy Java invoker endpoint was confirmed live -- insecure deserialization, not yet escalated to confirmed code execution.",
		PoCSteps: []string{
			"This finding's own Evidence shows exactly what was observed (a byte-signature match, or the specific Java-deserialization parse error a live JBoss invoker endpoint returned) -- review it for the real basis of this finding before assuming full RCE.",
			"Building an actual working exploit needs a gadget chain crafted with a tool like ysoserial (Java) or ysoserial.net, matched to the specific libraries present on the target's classpath -- not something this generic check can determine or attempt safely on its own.",
		},
		Corrective: []string{
			"Avoid deserialising untrusted data entirely; prefer data formats that don't carry executable semantics (e.g. JSON with a fixed schema) over native serialization formats.",
			"If native deserialization is unavoidable, use integrity checks (e.g. HMAC-signed payloads validated before deserialization) and a strict class/type allowlist.",
			"Keep serialization libraries and frameworks patched, and remove unused gadget-chain-capable dependencies from the classpath/environment.",
		},
		Detective: []string{
			"Monitor for deserialization exceptions/unexpected object types, which often precede a working exploit attempt.",
			"Enable process/command-execution auditing and alert on unexpected child processes spawned by the application.",
		},
		References: []string{
			"OWASP Deserialization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
			"CWE-502: Deserialization of Untrusted Data",
		},
	},
	"smuggling": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:L",
		SummaryIntro:    "The front-end proxy/load balancer and the back-end application disagree on where one HTTP request ends and the next begins (conflicting Content-Length/Transfer-Encoding handling), allowing HTTP request smuggling.",
		SummaryFallback: "Conflicting Content-Length/Transfer-Encoding handling between the front-end and back-end allows HTTP request smuggling.",
		PoCSteps: []string{
			"A crafted request with ambiguous framing (duplicate/conflicting `Content-Length` and `Transfer-Encoding` headers -- CL.TE, TE.CL, or TE.TE) was sent to {{url}}.",
			"A follow-up 'victim' request on the same connection received a response associated with the smuggled request (or was itself smuggled to another back-end), confirming the front-end and back-end parse request boundaries differently.",
		},
		Corrective: []string{
			"Standardise on HTTP/1.1 request handling across every hop, or upgrade internal connections to HTTP/2 end-to-end, which removes the ambiguity that enables smuggling.",
			"Reject (rather than 'best-effort' normalise) requests containing both `Content-Length` and `Transfer-Encoding`, or multiple conflicting instances of either.",
			"Ensure the front-end proxy and back-end application use the same, spec-compliant HTTP parser/library version.",
		},
		Detective: []string{
			"Log and alert on requests containing duplicate or conflicting `Content-Length`/`Transfer-Encoding` headers at the edge.",
			"Monitor for anomalous request/response pairing (a response that doesn't match the request that appears to have triggered it) on shared back-end connections.",
		},
		References: []string{
			"PortSwigger HTTP Request Smuggling: https://portswigger.net/web-security/request-smuggling",
			"CVE-2020-8287 (Twisted TE.TE): https://nvd.nist.gov/vuln/detail/CVE-2020-8287",
			"CWE-444: Inconsistent Interpretation of HTTP Requests",
		},
	},

	// ---------------- Access control / IDOR / BOLA ----------------
	"bolacheck": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
		SummaryIntro:    "The application returns another user's object when the object identifier in the request is changed, without verifying the requesting user is authorized to access that specific object (Broken Object Level Authorization / IDOR).",
		SummaryFallback: "Changing the object identifier in an otherwise-valid request returns another user's data, confirming missing object-level authorization.",
		PoCSteps: []string{
			"An authenticated request was sent to {{url}} using the current user's own object identifier, and the response was recorded as a baseline.",
			"The same request was repeated with the object identifier changed to belong to a different user/account, using the same session.",
			"The response returned the other user's data/object rather than an authorization error, confirming the object-level access check is missing or insufficient.",
		},
		Corrective: []string{
			"Enforce an ownership/authorization check server-side on every object-returning endpoint: verify the authenticated user is entitled to the specific object ID requested, not just that they are authenticated.",
			"Prefer indirect, per-user object references (or re-verify ownership against the database on every request) over trusting a client-supplied ID directly.",
			"Apply the same checks consistently across all CRUD verbs (GET/PUT/PATCH/DELETE), not just the initially reported one.",
		},
		Detective: []string{
			"Log object-access requests together with the requesting user and the object owner; alert when they differ.",
			"Add automated BOLA/IDOR regression tests (varying the object ID across two test accounts) to CI.",
		},
		References: []string{
			"OWASP API Security Top 10 - API1:2023 Broken Object Level Authorization: https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
			"CWE-639: Authorization Bypass Through User-Controlled Key",
		},
	},
	"apibola": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
		SummaryIntro:    "An API endpoint returns or modifies another account's object when the identifier in the request is changed, without verifying the caller is authorized for that specific object (Broken Object Level Authorization).",
		SummaryFallback: "Changing the object identifier in an API request returns or modifies another account's data, confirming missing object-level authorization.",
		PoCSteps: []string{
			"An authenticated API request was sent to {{url}} with the caller's own resource ID, recorded as a baseline.",
			"The same request was repeated with the resource ID changed to another account's resource, using the same API credentials/session.",
			"The API returned/modified the other account's data rather than rejecting the request, confirming the missing authorization check.",
		},
		Corrective: []string{
			"Verify object ownership/entitlement server-side for every API operation, keyed off the authenticated principal -- never trust a client-supplied resource ID alone.",
			"Apply the same authorization middleware/check consistently across all API versions and all CRUD verbs.",
			"Add contract/schema tests that assert cross-account access is rejected.",
		},
		Detective: []string{
			"Log API resource access together with caller identity and resource owner; alert on mismatches.",
			"Add BOLA regression tests (two test accounts, cross-referencing IDs) to the API test suite and run them in CI.",
		},
		References: []string{
			"OWASP API Security Top 10 - API1:2023 Broken Object Level Authorization",
			"CWE-639: Authorization Bypass Through User-Controlled Key",
		},
	},
	"massassign": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
		SummaryIntro:    "The API binds request body fields directly onto an internal model without an allowlist, letting the caller set fields that should be server-controlled (e.g. role, isAdmin, price, balance) -- Mass Assignment.",
		SummaryFallback: "Extra fields added to a write request are accepted and applied to server-controlled attributes, confirming mass assignment.",
		PoCSteps: []string{
			"A normal write request (e.g. profile update) was sent to {{url}} to establish the expected accepted fields.",
			"An additional, normally server-controlled field (e.g. `role`, `isAdmin`, `price`, `balance`) was added to the request body.",
			"The response/subsequent read showed the extra field had been applied, confirming the endpoint does not restrict bindable fields.",
		},
		Corrective: []string{
			"Bind requests to an explicit allowlist (DTO) of client-settable fields per endpoint, rather than binding directly onto the internal/persistence model.",
			"Enforce privilege-sensitive fields (role, entitlement, balance, pricing) to be settable only through dedicated, separately-authorized endpoints.",
			"Add schema validation that rejects unknown/unexpected fields in write requests.",
		},
		Detective: []string{
			"Log write requests containing fields outside the documented schema and alert when a privilege-sensitive field is present in a normal user request.",
			"Add regression tests asserting that privileged fields in a request body are ignored/rejected for non-privileged callers.",
		},
		References: []string{
			"OWASP API Security Top 10 - API6:2023 Unrestricted Access to Sensitive Business Flows / Mass Assignment: https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/",
			"CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes",
		},
	},
	"forbiddenbypass": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		SummaryIntro:    "A 401/403-protected path can be reached by altering the request (path case, trailing slash/dot, extra headers, alternate HTTP verb, URL-encoded characters), indicating the access-control check is enforced at the wrong layer (e.g. only by the reverse proxy path match, not the application).",
		SummaryFallback: "Altering the request path/method bypasses a 401/403 restriction that should have blocked it.",
		PoCSteps: []string{
			"A direct request to {{url}} was confirmed to return 401/403 as expected.",
			"The same path was requested again with a bypass technique applied (e.g. trailing slash, `/./`, double-encoding, case variation, an alternate HTTP verb, or an `X-Original-URL`/`X-Rewrite-URL` header).",
			"The bypassed request returned 200 (or otherwise served the protected content), confirming the access control is not consistently enforced.",
		},
		Corrective: []string{
			"Enforce authorization inside the application itself, keyed off the normalized/canonical path -- do not rely solely on a reverse proxy's literal path match.",
			"Normalize request paths (case, trailing slashes, dot-segments, encoding) before evaluating access-control rules, on both the proxy and the application.",
			"Deny-by-default: any path bypass technique should still hit an authorization check before reaching protected functionality.",
		},
		Detective: []string{
			"Log and alert on requests using known bypass techniques (path traversal segments, verb tampering, `X-Original-URL`-style headers) against protected paths.",
			"Add automated regression tests that replay known 403-bypass techniques against every protected route in CI.",
		},
		References: []string{
			"PortSwigger Access Control Vulnerabilities: https://portswigger.net/web-security/access-control",
			"CWE-425: Direct Request ('Forced Browsing')",
		},
	},
	"middlewarebypass": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "A security-enforcing middleware (authentication, WAF, or access-control layer) can be bypassed by manipulating request routing/headers, allowing requests to reach protected logic without passing through the intended check.",
		SummaryFallback: "The security middleware protecting this route can be bypassed by manipulating request routing/headers.",
		PoCSteps: []string{
			"A request through the normal path confirmed the middleware enforces its check (e.g. blocks unauthenticated access) at {{url}}.",
			"A modified request (alternate path alias, header injection, or routing quirk that skips the middleware's matcher) was sent to the same underlying handler.",
			"The modified request reached the protected logic without the middleware's check being applied, confirming the bypass.",
		},
		Corrective: []string{
			"Enforce security checks as close to the business logic as possible (e.g. in the handler/service layer), not only in an outer middleware that can be routed around.",
			"Ensure the middleware's route-matching logic and the application's own routing table agree on canonical path handling.",
			"Add a deny-by-default fallback so any unmatched/ambiguous route is rejected rather than passed through.",
		},
		Detective: []string{
			"Log requests that reach protected handlers without a corresponding middleware-check log entry, and alert on the gap.",
			"Add regression tests that attempt known middleware-bypass techniques against every protected route in CI.",
		},
		References: []string{
			"PortSwigger Access Control Vulnerabilities",
			"CWE-284: Improper Access Control",
		},
	},
	"bizlogic": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
		SummaryIntro:    "The application's business workflow can be manipulated (step skipped, a price/quantity/amount value out of its expected range, integer overflow, a required parameter silently omitted, or an operation replayed) to reach a state the business rules were intended to prevent -- a business logic flaw. A curated survey of 10 disclosed HackerOne price-manipulation reports (Shopify-adjacent programs, Stripe, Glovo, Semrush, and others) informed the specific techniques tried here.",
		SummaryFallback: "A step in the business workflow can be skipped, replayed, or manipulated to reach an unintended state.",
		PoCSteps: []string{
			"The normal multi-step workflow was completed once at {{url}} to establish the expected sequence/values.",
			"A price/quantity/amount-shaped field was resubmitted with a negative value, zero, a tiny-but-still-positive value (e.g. 0.01), an integer-overflow boundary value (e.g. 2^32+1), or removed from the request entirely.",
			"The application accepted the manipulated value (or its silent omission) and reflected it back with no rejection wording, confirming the logic flaw -- reaching a state (a near-free item, a negative total, a silently-zeroed fee) the business rules should have prevented.",
		},
		Corrective: []string{
			"Enforce workflow state server-side (e.g. a state machine that rejects out-of-order steps) rather than trusting the client to follow the intended sequence.",
			"Re-validate business-critical values (price, quantity, eligibility) server-side at the point of use, against the server's own known-good value (e.g. the catalog price), never the client-submitted one -- rejecting negative/zero alone is not sufficient, since a plausible-looking positive value that simply doesn't match the real price is the more common real-world bug.",
			"Validate numeric input against a sane, application-specific range before use in any calculation, and use an arbitrary-precision or explicitly-bounds-checked numeric type for monetary calculations so an oversized value errors out instead of silently wrapping around.",
			"Treat every price/fee/amount-shaped parameter as required and reject the request if it's absent, rather than silently defaulting it to zero.",
			"Make sensitive operations idempotent or otherwise safe to reject on replay (e.g. one-time tokens per step).",
		},
		Detective: []string{
			"Log workflow-step transitions per session/user and alert on out-of-order or repeated sensitive steps.",
			"Add business-rule invariant checks (e.g. reconciliation jobs) that flag an order/transaction whose recorded total doesn't match quantity times catalog price, or that completed with a required fee/amount field absent from the request.",
		},
		References: []string{
			"OWASP Testing Guide WSTG-BUSL-01: Business Logic Data Validation",
			"CWE-840: Business Logic Errors",
			"CWE-190: Integer Overflow or Wraparound",
			"HackerOne Report #1562515 -- Glovo integer overflow: https://hackerone.com/reports/1562515",
			"HackerOne Report #614523 -- Eternal order-amount manipulation via parameter omission: https://hackerone.com/reports/614523",
		},
	},
	"racecheck": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
		SummaryIntro:    "A sensitive operation (e.g. redeeming a coupon, transferring funds, submitting a limited-use action) is not protected against concurrent execution, allowing a race condition that lets the operation succeed more times than intended.",
		SummaryFallback: "A sensitive operation can be triggered concurrently, allowing it to succeed more times than the business rule permits.",
		PoCSteps: []string{
			"A single legitimate request to the operation at {{url}} was confirmed to succeed exactly once under normal conditions.",
			"Multiple identical requests were sent concurrently (e.g. via parallel connections/HTTP/2 request grouping) using the same account/token.",
			"More than the intended number of requests succeeded (e.g. a single-use coupon applied multiple times, or a balance check bypassed), confirming the race condition.",
		},
		Corrective: []string{
			"Use database-level atomic operations (row locks, unique constraints, atomic increment/decrement, or `SELECT ... FOR UPDATE`) to enforce single-use/limited-use business rules, rather than a read-then-write check in application code.",
			"Apply idempotency keys or per-request locking for sensitive, non-idempotent operations.",
		},
		Detective: []string{
			"Monitor for the same sensitive operation succeeding multiple times for one account/token within an implausibly short window.",
			"Add automated concurrency regression tests (parallel requests against limited-use operations) to CI.",
		},
		References: []string{
			"PortSwigger Race Conditions: https://portswigger.net/web-security/race-conditions",
			"CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition)",
		},
	},

	// ---------------- Auth / session / crypto ----------------
	"jwtscan": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "The application's JWT validation accepts a token that should be rejected (e.g. `alg: none`, a weak/guessable HMAC secret, or algorithm confusion between RS256 and HS256), allowing session/authorization forgery.",
		SummaryFallback: "The JWT validation logic accepts a forged or improperly-signed token, allowing authentication/authorization bypass.",
		PoCSteps: []string{
			"A JWT issued by {{url}} was decoded and modified (claims changed, algorithm set to `none`, or re-signed with a guessed/derived key).",
			"The modified token was submitted in place of a legitimate one, and the application accepted it as valid, confirming the signature/algorithm is not properly enforced.",
		},
		Corrective: []string{
			"Explicitly pin the expected signing algorithm server-side and reject tokens using any other algorithm (never accept `alg: none`, and never accept HS256 when RS256/ES256 is expected).",
			"Use a strong, high-entropy signing secret (or asymmetric keys) and rotate it if compromise is suspected.",
			"Validate all standard claims (`exp`, `iss`, `aud`) on every request, and use short token lifetimes with refresh-token rotation.",
		},
		Detective: []string{
			"Log and alert on JWTs presented with an unexpected `alg` header value or failing signature verification.",
			"Monitor for tokens used after their `exp` or from an unexpected `iss`/`aud`.",
		},
		References: []string{
			"OWASP JSON Web Token Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html",
			"CWE-347: Improper Verification of Cryptographic Signature",
		},
	},
	"oauthscan": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
		SummaryIntro:    "The OAuth/OIDC flow is missing a control it depends on for security (e.g. `state` parameter validation, redirect_uri allowlisting, or PKCE), allowing account takeover or authorization-code theft.",
		SummaryFallback: "A required OAuth/OIDC control (state validation, redirect_uri allowlisting, or PKCE) is missing or not enforced.",
		PoCSteps: []string{
			"An OAuth authorization request was initiated against {{url}} with the `redirect_uri`/`state` parameter manipulated (e.g. pointed at an attacker-controlled domain, or omitted).",
			"The identity provider/application accepted the manipulated parameter and completed the flow, allowing the authorization code/token to be redirected to or replayed by the attacker.",
		},
		Corrective: []string{
			"Enforce an exact-match allowlist of registered `redirect_uri` values server-side (no wildcard/subdomain matching).",
			"Require and validate a per-request, unpredictable `state` parameter to prevent CSRF on the OAuth callback.",
			"Implement PKCE for all OAuth flows, including confidential clients, as defence-in-depth.",
		},
		Detective: []string{
			"Log OAuth callback requests with a missing/invalid `state` parameter and alert on them.",
			"Monitor for authorization codes/tokens redeemed from redirect URIs outside the registered allowlist.",
		},
		References: []string{
			"OWASP OAuth 2.0 security best practices / RFC 9700 (OAuth 2.0 Security BCP)",
			"CWE-352: Cross-Site Request Forgery",
		},
	},
	"authharden": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
		SummaryIntro:    "Authentication/session handling is missing a hardening control (e.g. account lockout, session invalidation on password change, session timeout, or a strong password policy), increasing the likelihood other attacks against accounts succeed.",
		SummaryFallback: "A standard authentication-hardening control is missing, weakening the account's defense against credential-based attacks.",
		PoCSteps: []string{
			"The relevant authentication control (lockout threshold, session timeout, session invalidation on password change, password policy) was tested against {{url}}.",
			"The control was found to be absent or ineffective (e.g. unlimited login attempts accepted, an old session remained valid after a password change, or a trivially weak password was accepted), confirming the gap.",
		},
		Corrective: []string{
			"Implement account lockout/backoff (or CAPTCHA) after a small number of failed login attempts.",
			"Invalidate all other active sessions/refresh tokens when a password is changed or a security-relevant setting is updated.",
			"Enforce a minimum password strength policy and check new passwords against a breached-password list.",
			"Apply a reasonable idle/absolute session timeout.",
		},
		Detective: []string{
			"Log and alert on repeated failed login attempts against a single account or from a single source.",
			"Monitor for session tokens used after a password change or explicit logout.",
		},
		References: []string{
			"OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
			"CWE-307: Improper Restriction of Excessive Authentication Attempts",
		},
	},
	"authcrawl": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
		SummaryIntro:    "Authenticated crawling of the application surfaced a weakness in the login/session-handling flow (e.g. a brute-forceable login with no rate limiting, or content improperly gated behind the session).",
		SummaryFallback: "Authenticated crawling surfaced a weakness in the login or session-handling flow for this application.",
		PoCSteps: []string{
			"The login flow at {{url}} was exercised programmatically to establish an authenticated session.",
			"The observed behaviour (e.g. no rate limiting across many attempts, or content reachable without a valid session) confirmed the weakness described in the summary.",
		},
		Corrective: []string{
			"Rate-limit and/or lock out repeated login attempts against a single account or source IP.",
			"Ensure every authenticated page/API performs a real server-side session check, not just a client-side redirect.",
		},
		Detective: []string{
			"Log and alert on high-volume login attempts against a single account or from a single source.",
			"Monitor for authenticated content served to requests lacking a valid session cookie/token.",
		},
		References: []string{
			"OWASP Authentication Cheat Sheet",
			"CWE-307: Improper Restriction of Excessive Authentication Attempts",
		},
	},

	// ---------------- Misconfiguration / info disclosure ----------------
	"webenum": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "Enumeration of the web root uncovered sensitive files/paths (e.g. missing security headers, exposed configuration, an exposed dependency manifest, or a sensitive file) that should not be publicly reachable.",
		SummaryFallback: "A sensitive file/path or missing security control was found reachable on the web root without authentication.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"The response confirmed the condition described in the summary (e.g. the file's contents were returned, or the expected security header was absent).",
			"Where the exposed file was a dependency manifest (package.json/package-lock.json/etc.), its declared runtime/library versions were additionally correlated against the National Vulnerability Database -- see any separate cvematch finding(s) on this asset. HackerOne report #988103 (CVE-2020-8265, a Node.js core use-after-free) is a real example of the class of bug this correlation exists to catch: it can only be found at all if the target's Node.js version is known.",
		},
		Corrective: []string{
			"Remove or restrict access to any file/path that isn't intended to be public (build artefacts, `.env`, backups, admin panels, dependency manifests/lockfiles).",
			"Add the missing security headers (e.g. `Strict-Transport-Security`, `X-Content-Type-Options`, `Content-Security-Policy`) at the web server/framework level.",
			"Rotate any credentials/secrets that were exposed.",
			"If a dependency manifest was exposed, treat it as a signal to also verify every version it names against known CVEs (not just whatever cvematch's best-effort NVD keyword search already surfaced) and patch anything outdated.",
		},
		Detective: []string{
			"Run recurring content-discovery/header-baseline scans against the web root and alert on regressions.",
			"Alert on requests to known-sensitive paths (`.env`, `.git/`, backup extensions, dependency manifests) from outside expected maintenance sources.",
		},
		References: []string{
			"OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/",
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
			"HackerOne Report #988103 -- CVE-2020-8265, Node.js core use-after-free: https://hackerone.com/reports/988103",
		},
	},
	"webenum:cert": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "A certificate or private-key-related file was found reachable on the web root without authentication.",
		SummaryFallback: "A certificate/key file was found reachable on the web root without authentication.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}.",
			"The response returned the certificate/key file's contents, confirming it is publicly reachable.",
		},
		Corrective: []string{
			"Remove certificate/key material from the web root entirely; store it outside any publicly served directory.",
			"Rotate the exposed certificate/private key immediately -- treat it as compromised.",
		},
		Detective: []string{
			"Run recurring content-discovery scans for common certificate/key file extensions (.pem, .key, .pfx, .crt) on all web roots.",
			"Alert on any request to those extensions from outside expected maintenance sources.",
		},
		References: []string{
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
			"CWE-522: Insufficiently Protected Credentials",
		},
	},
	"webenum:cors": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
		SummaryIntro:    "The application's CORS configuration reflects an arbitrary Origin (or uses a wildcard together with credentials), allowing a malicious website to make authenticated cross-origin requests on a victim's behalf and read the response.",
		SummaryFallback: "The CORS policy reflects an arbitrary Origin with credentials allowed, enabling cross-origin data theft.",
		PoCSteps: []string{
			"A request was sent to {{url}} with an arbitrary `Origin` header (e.g. `https://attacker.example`).",
			"The response included `Access-Control-Allow-Origin` reflecting that arbitrary origin together with `Access-Control-Allow-Credentials: true`, confirming a malicious site could read authenticated responses cross-origin.",
		},
		Corrective: []string{
			"Return an explicit allowlist of trusted origins from `Access-Control-Allow-Origin` -- never reflect the request's `Origin` header verbatim, and never combine a wildcard with `Access-Control-Allow-Credentials: true`.",
			"Scope CORS to only the specific endpoints that genuinely need cross-origin access.",
		},
		Detective: []string{
			"Log and alert on `Origin` headers outside the expected allowlist reaching CORS-enabled endpoints.",
			"Add a regression test asserting an arbitrary Origin is never reflected with credentials allowed.",
		},
		References: []string{
			"PortSwigger CORS Vulnerabilities: https://portswigger.net/web-security/cors",
			"CWE-942: Permissive Cross-domain Policy with Untrusted Domains",
		},
	},
	"webenum:csrf": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
		SummaryIntro:    "A state-changing request is not effectively protected against forgery from another origin -- either no CSRF-token-shaped field is present at all, or one is present but was found not to be tied to any session-specific secret (report #994504, Shopify, is a real example of a token that looked normal in the HTML while the server never actually validated it) -- allowing a malicious page to force a logged-in victim's browser to perform the action.",
		SummaryFallback: "A state-changing endpoint accepts requests without effective CSRF protection.",
		PoCSteps: []string{
			"The state-changing request to {{url}} was replayed either with no CSRF token at all, or with the token altered/from an unrelated session, using only the victim's session cookie (or from a cross-site form/page for the missing-token case).",
			"The request succeeded despite the missing or invalid token, confirming the endpoint does not effectively validate it.",
			"A proof-of-concept HTML page auto-submitting the forged request was built to demonstrate a one-click exploit against a logged-in victim.",
		},
		Corrective: []string{
			"Require a unique, unpredictable, per-session CSRF token on every state-changing request, validated server-side.",
			"Set session cookies with `SameSite=Lax` (or `Strict` where compatible with the app's flows) as defence-in-depth.",
			"Re-verify sensitive actions (e.g. password/email change) with re-authentication or a confirmation step.",
		},
		Detective: []string{
			"Log and alert on state-changing requests missing or failing CSRF-token validation.",
			"Monitor `Origin`/`Referer` headers on state-changing requests for unexpected cross-site sources.",
		},
		References: []string{
			"OWASP CSRF Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
			"CWE-352: Cross-Site Request Forgery",
		},
	},
	"webenum:fuzz": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "Tech-aware path fuzzing uncovered a reachable, unintended resource (e.g. a debug endpoint, backup file, or framework-default path) that discloses information or functionality.",
		SummaryFallback: "Path fuzzing uncovered a reachable, unintended resource that discloses information or functionality.",
		PoCSteps: []string{
			"An unauthenticated request was sent to {{url}}, a path identified from the detected technology stack's known default/debug paths.",
			"The response confirmed the resource is reachable and discloses the information/functionality described in the summary.",
		},
		Corrective: []string{
			"Remove or authenticate framework-default/debug endpoints before deploying to production.",
			"Disable directory listing and verbose framework error/debug pages in production configuration.",
		},
		Detective: []string{
			"Run recurring content-discovery scans against known framework-default paths for the detected stack and alert on new hits.",
		},
		References: []string{
			"OWASP Testing Guide WSTG-CONF-04: Review Old, Backup and Unreferenced Files",
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
		},
	},
	"cachedeception": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
		SummaryIntro:    "A shared cache stores a response containing user/session-specific content under a URL an attacker can predict (web cache deception/poisoning), allowing that private content to be served to other users -- or attacker-controlled content to be served to victims.",
		SummaryFallback: "A shared cache can be tricked into storing and serving private or attacker-controlled content under a predictable URL.",
		PoCSteps: []string{
			"A request containing session-specific content was sent to a URL variant likely to be cached (e.g. {{url}} with an appended static-looking suffix such as `/profile/nonexistent.css`).",
			"A second, unauthenticated request to the exact same URL returned the first user's cached, session-specific content (or an attacker-poisoned response), confirming the cache does not key on the factors that make the response private.",
		},
		Corrective: []string{
			"Configure the cache to key on all factors that affect the response (session cookie presence, Vary headers) or, simpler, mark authenticated/personalised responses `Cache-Control: private, no-store`.",
			"Normalize and strictly validate the URL path before it reaches the origin, so cache-key/origin-parsing discrepancies (extra path segments, encoded characters) cannot be exploited.",
		},
		Detective: []string{
			"Monitor cache-hit responses for personalised/session-specific content served under unauthenticated requests.",
			"Alert on requests with unusual path suffixes appended to normally-dynamic routes.",
		},
		References: []string{
			"PortSwigger Web Cache Deception: https://portswigger.net/web-security/web-cache-deception",
			"CWE-524: Use of Cache Containing Sensitive Information",
		},
	},
	"cloudstorage": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		SummaryIntro:    "A cloud storage bucket (e.g. AWS S3) is misconfigured to allow public read/list/write access, exposing its contents (or allowing tampering) to anyone on the internet.",
		SummaryFallback: "A cloud storage bucket is misconfigured to allow public access beyond what is intended.",
		PoCSteps: []string{
			"An unauthenticated request was sent to the bucket endpoint identified for {{host}} (e.g. listing its contents or requesting an object directly).",
			"The bucket returned its object listing/contents (or accepted an unauthenticated write), confirming the bucket policy/ACL grants unintended public access.",
		},
		Corrective: []string{
			"Set the bucket ACL/policy to private, and enable the provider's public-access-block setting (e.g. AWS S3 Block Public Access) at the account level.",
			"Serve any content that genuinely needs to be public through a CDN/signed-URL layer rather than a directly public bucket.",
			"Audit all buckets in the account for the same misconfiguration, not just the one reported.",
		},
		Detective: []string{
			"Enable continuous cloud-configuration monitoring (e.g. AWS Config / Security Hub, or an equivalent CSPM) to alert on any bucket becoming publicly readable/writable.",
			"Enable object-level access logging on the bucket and alert on access from unexpected principals.",
		},
		References: []string{
			"AWS S3 Security Best Practices: https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html",
			"CWE-284: Improper Access Control",
		},
	},
	"dorking": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "Search-engine dorking against the target's indexed content surfaced sensitive information (credentials, internal documents, or configuration) that was not intended to be publicly discoverable.",
		SummaryFallback: "Search-engine indexing surfaced sensitive information that was not intended to be publicly discoverable.",
		PoCSteps: []string{
			"A targeted search-engine query (a \"dork\") scoped to {{host}} was used to search for sensitive file types/content.",
			"The search returned a publicly indexed page/document confirming the exposure described in the summary.",
		},
		Corrective: []string{
			"Remove the sensitive content from public reach, and request its removal from the search engine's index (e.g. Google Search Console removal tool) in addition to fixing the underlying exposure.",
			"Add a `robots.txt`/`noindex` policy for any path that should never be crawled, as defence-in-depth (not a substitute for actually restricting access).",
			"Rotate any credentials/secrets that were exposed.",
		},
		Detective: []string{
			"Run recurring dork-based monitoring against the organisation's domains to catch new sensitive-content exposure early.",
		},
		References: []string{
			"OWASP Testing Guide WSTG-INFO-01: Search Engine Discovery",
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
		},
	},
	"jslibs": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
		SummaryIntro:    "The page loads a client-side JavaScript library with a known, publicly disclosed vulnerability, which an attacker able to reach the page can exploit against visiting users.",
		SummaryFallback: "The page loads a client-side JavaScript library with a known, publicly disclosed vulnerability.",
		PoCSteps: []string{
			"The library and version were identified from the page's loaded scripts on {{url}} (e.g. via version string or file hash).",
			"The version was matched against public vulnerability databases, confirming it corresponds to a disclosed CVE with a known exploitation technique.",
		},
		Corrective: []string{
			"Upgrade the library to a patched version (or an actively maintained alternative if the library is abandoned).",
			"Add client-side dependency scanning (e.g. `npm audit`/Snyk/Dependabot) to CI so vulnerable versions are caught before deployment.",
		},
		Detective: []string{
			"Run recurring client-side dependency scans against production pages and alert on newly disclosed CVEs affecting in-use libraries.",
		},
		References: []string{
			"OWASP Vulnerable and Outdated Components: https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
			"CWE-1104: Use of Unmaintained Third Party Components",
		},
	},
	"cvematch": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		SummaryIntro:    "The fingerprinted software/version running on this asset matches a publicly disclosed CVE with an available proof-of-concept/exploit.",
		SummaryFallback: "The fingerprinted software version matches a publicly disclosed CVE with an available proof-of-concept/exploit.",
		PoCSteps: []string{
			"The software and version exposed by {{url}} were fingerprinted (via banner, headers, a version-disclosing endpoint, or an exposed dependency manifest such as package.json/package-lock.json).",
			"The version was matched against the National Vulnerability Database, confirming it corresponds to the CVE referenced below -- see the linked advisory/exploit reference for the exact reproduction steps for that CVE.",
			"Note: a version pulled from a manifest's declared range (e.g. package.json's \"engines\"/\"dependencies\", which are constraints, not necessarily the exact deployed version) is a softer signal than one read directly off a live banner/header -- a package-lock.json's exact resolved version, or a live banner, is stronger evidence than a range. Verify the actually-running version before treating this as confirmed.",
		},
		Corrective: []string{
			"Upgrade the affected software to a version that includes the fix for the referenced CVE.",
			"Where an immediate upgrade isn't possible, apply the vendor's documented workaround/mitigation and compensating controls (WAF rule, network restriction) until patched.",
		},
		Detective: []string{
			"Add recurring version/CVE-matching scans for all externally exposed software to catch newly disclosed vulnerabilities quickly.",
			"Monitor vendor security advisories for the affected product.",
		},
		References: []string{
			"National Vulnerability Database: https://nvd.nist.gov/",
			"CWE-1104: Use of Unmaintained Third Party Components",
		},
	},
	"nuclei": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
		SummaryIntro:    "An automated DAST template (nuclei) matched a known vulnerability signature or misconfiguration against this asset, and the match was confirmed against live response content.",
		SummaryFallback: "An automated DAST template matched a known vulnerability signature against this asset.",
		PoCSteps: []string{
			"The nuclei template's request was sent to {{url}}.",
			"The response matched the template's confirmation condition (specific content, status code, or behaviour), confirming the finding against live content rather than a heuristic guess.",
		},
		Corrective: []string{
			"Apply the fix appropriate to the specific matched template/CVE (see the finding's Description/Evidence for the exact signature that matched).",
			"Keep the affected software/component patched and re-run the template after remediation to confirm closure.",
		},
		Detective: []string{
			"Run nuclei (or an equivalent template-based scanner) on a recurring schedule against all externally exposed assets.",
		},
		References: []string{
			"Nuclei Templates project: https://github.com/projectdiscovery/nuclei-templates",
			"CWE-1035: OWASP Top Ten 2017 Category A9",
		},
	},
	"hostheader": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
		SummaryIntro:    "The application trusts the client-supplied Host (or X-Forwarded-Host) header for security-sensitive logic (e.g. building password-reset links or cache keys), allowing Host Header Injection.",
		SummaryFallback: "The application trusts a client-supplied Host header for security-sensitive logic, allowing Host Header Injection.",
		PoCSteps: []string{
			"A request was sent to {{url}} with the `Host` (or `X-Forwarded-Host`) header set to an attacker-controlled domain.",
			"The application used the attacker-controlled value in security-sensitive output (e.g. a generated password-reset link, or a redirect), confirming it trusts the header without validation.",
		},
		Corrective: []string{
			"Use a server-side configuration value (not the request's Host header) to build absolute URLs for security-sensitive functionality such as password-reset links.",
			"If `X-Forwarded-Host` must be honoured, validate it against an allowlist of expected front-end hostnames.",
		},
		Detective: []string{
			"Log and alert on requests where the `Host`/`X-Forwarded-Host` header doesn't match the expected production hostname(s).",
		},
		References: []string{
			"PortSwigger HTTP Host Header Attacks: https://portswigger.net/web-security/host-header",
			"CWE-350: Reliance on Reverse DNS/IP Resolution for a Security-Critical Action",
		},
	},
	"hpp": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
		SummaryIntro:    "The application does not consistently process the first occurrence of a duplicated HTTP parameter the way most WAFs, reverse proxies, and front-end validation layers conventionally do -- confirmed by submitting the same parameter twice with two distinctive values and observing the SECOND value reflected instead of the first. This is the exact precondition HTTP Parameter Pollution (HPP) attacks exploit: a value that looks safe to whatever validates the parameter upstream can differ from the value the application actually acts on. HackerOne report #2341038 (Mars) used a duplicated `email` parameter on a password-reset endpoint to redirect the reset link to an attacker-controlled address this exact way.",
		SummaryFallback: "Submitting a parameter twice with different values caused the second value to be processed instead of the first, an HTTP Parameter Pollution precedence mismatch.",
		PoCSteps: []string{
			"The confirming request already carries the parameter twice (see this finding's Evidence for the exact duplicate-parameter shape -- a plain repeated key or PHP/Node-style `name[]=` array notation) with two distinctive marker values.",
			"Replay it, substituting a real value for the FIRST occurrence (the one a validating layer -- a WAF, a front-end check, an allowlist -- would plausibly see) and an attacker-controlled value for the SECOND (the one this application actually processed, per this finding).",
			"Confirm the application's real, security-relevant behavior follows the SECOND value (e.g. a password-reset/notification email is sent to the attacker-controlled address, a redirect target changes, an authorization check reads a different role) rather than the first.",
		},
		Corrective: []string{
			"Reject any request carrying a duplicated parameter that isn't explicitly expected to be an array/list, rather than silently picking one occurrence.",
			"Ensure every layer in the request path (WAF, reverse proxy, application framework) uses the IDENTICAL precedence rule for duplicate parameters -- the vulnerability exists specifically because different layers disagree.",
			"For any security-sensitive parameter (a destination email/phone, a redirect target, a role/permission value), validate it once, in the application layer that actually acts on it, not in an upstream layer that might parse it differently.",
		},
		Detective: []string{
			"Log and alert when a request contains a duplicated parameter name that the application doesn't explicitly expect as an array.",
			"Add HTTP Parameter Pollution payloads (duplicated critical parameters) to periodic dynamic scanning, especially against password-reset, account-recovery, and redirect endpoints.",
		},
		References: []string{
			"OWASP Testing Guide: Testing for HTTP Parameter Pollution (WSTG-INPV-04)",
			"CWE-235: Improper Handling of Extra Parameters",
		},
	},
	"wpxmlrpc": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
		SummaryIntro:    "WordPress's XML-RPC interface (xmlrpc.php) is enabled and exposes at least one of two disclosed technique classes: system.multicall lets many independent calls (including credential-guess attempts) be bundled into a single HTTP request, bypassing simple per-request rate limiting; pingback.ping makes the server itself fetch an attacker-supplied URL, a real, disclosed SSRF vector in WordPress core's own history (HackerOne report #187520, $750 bounty, bypassed WP's own internal-address filter entirely).",
		SummaryFallback: "WordPress's XML-RPC interface exposes a brute-force-amplification or SSRF-shaped risk via system.multicall or pingback.ping.",
		PoCSteps: []string{
			"This finding's Evidence shows exactly what was confirmed: either real independent per-call results from a bundled system.multicall request, or a reproduced response-time delay from pingback.ping pointed at a reserved/unroutable address.",
			"For system.multicall: rebuild the same request bundling real credential-guess attempts (using usernames from this scan's own wpscan/REST-API findings) instead of harmless calls, to demonstrate the amplification attack directly.",
			"For pingback.ping: replay with sourceURI pointed at a real OOB collector domain (Burp Collaborator/interactsh) instead of the reserved address, using the SAME real post URL as targetURI, and check the collaborator for an actual inbound request before treating this as confirmed SSRF (the timing signal alone does not confirm it -- see this finding's own Description).",
		},
		Corrective: []string{
			"Disable xmlrpc.php entirely if it isn't in active use (most modern WordPress sites use the REST API instead and don't need it).",
			"If XML-RPC must stay enabled for a specific integration, disable system.multicall and the pingback.* methods specifically via a filter (`xmlrpc_methods`), and block xmlrpc.php at the reverse proxy/WAF layer for all but known-necessary source IPs.",
			"Ensure any remaining login path (XML-RPC included) enforces rate limiting keyed on ATTEMPT count, not request count, so multicall bundling can't bypass it.",
		},
		Detective: []string{
			"Monitor xmlrpc.php request volume and alert on system.multicall requests bundling an unusual number of calls.",
			"Monitor for outbound connections initiated by the web server process to unexpected internal/external hosts, which pingback.ping abuse would produce.",
		},
		References: []string{
			"Sucuri: WordPress XML-RPC Vulnerabilities: https://blog.sucuri.net/2015/10/brute-force-amplification-attacks-against-wordpress-xmlrpc.html",
			"CWE-918: Server-Side Request Forgery (SSRF)",
			"CWE-307: Improper Restriction of Excessive Authentication Attempts",
		},
	},
	"openredirect": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
		SummaryIntro:    "A parameter controls where the application sends the browser next without validating that the destination stays on this site, allowing an attacker to craft a link that starts on this trusted domain but ends up redirecting the victim somewhere else entirely -- useful for phishing, OAuth/redirect_uri-based token theft, and bypassing link-scanning filters that only check the first hostname. A curated survey of ~3,500 disclosed HackerOne reports found 90 confirmed instances of this exact class (Shopify's checkout_url, GitLab's web IDE, Semrush, Valve's link filter, among others).",
		SummaryFallback: "A parameter controls the application's redirect destination without validating it stays on this site, allowing open redirect.",
		PoCSteps: []string{
			"The affected parameter at {{url}} was set to an external URL (e.g. `https://attacker-controlled-example.com/`).",
			"The response was an HTTP 3xx with a `Location` header pointing at that exact external host, confirming the server sends the browser off-site without validating the destination.",
			"Where a naive filter blocks an `http(s)://`-prefixed value specifically, the schemeless/protocol-relative form (`//attacker-controlled-example.com/`) was also tried -- a browser follows it identically, but some filters only check for a full scheme prefix.",
		},
		Corrective: []string{
			"Validate any user-controlled redirect target against an allowlist of permitted destinations (exact paths or exact hostnames), rejecting anything else -- including protocol-relative (`//host`) and backslash variants some parsers treat as scheme-relative too.",
			"Where the destination must be flexible (e.g. post-login return URLs), accept only a relative path with no scheme/host component, or an opaque token the server maps server-side to a pre-registered destination, rather than trusting the URL itself.",
			"Add an interstitial \"You are leaving this site\" confirmation page for any redirect that must legitimately leave the domain.",
		},
		Detective: []string{
			"Log and alert on redirect responses whose `Location` header points outside this application's own domain(s).",
			"Monitor for the redirect parameter being used in phishing campaigns (e.g. via abuse reports or unusual referrer patterns pointing at this URL from external phishing infrastructure).",
		},
		References: []string{
			"PortSwigger Open Redirection: https://portswigger.net/kb/issues/00500100_open-redirection-reflected",
			"OWASP Unvalidated Redirects and Forwards Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
			"CWE-601: URL Redirection to Untrusted Site ('Open Redirect')",
		},
	},
	"openredirect:crlf": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
		SummaryIntro:    "A parameter's value is written into the raw HTTP response header block after URL-decoding, without stripping CR/LF characters -- letting an attacker inject an arbitrary extra response header (CRLF injection / HTTP response splitting). A curated survey of ~3,500 disclosed HackerOne reports found 7 confirmed instances of this class, including application-level cases at Starbucks and Snapchat, and a header-injection-driven mass-email bug at New Relic.",
		SummaryFallback: "A parameter's value reaches the raw response headers without stripping CR/LF, allowing CRLF injection / HTTP response splitting.",
		PoCSteps: []string{
			"The affected parameter at {{url}} was set to a value containing an encoded CRLF sequence (`%0d%0a`) followed by a fake header line.",
			"The fake header appeared in the raw response as a genuine, separate header -- confirmed by an HTTP client actually parsing it out as one, not just a substring match -- proving the server decodes the parameter and writes it into its own header block unsanitized.",
		},
		Corrective: []string{
			"Never build raw HTTP response headers from user input directly; use the web framework's header-setting API, which should already reject or strip embedded CR/LF (if it doesn't, upgrade -- this is a framework-level bug).",
			"Strictly validate/allowlist any user-controlled value that reaches a response header (redirect targets, echoed request IDs, etc.), rejecting anything containing `\\r`, `\\n`, or their percent-encoded forms.",
		},
		Detective: []string{
			"Log and alert on request parameters containing `%0d%0a`/`%0D%0A` or literal CR/LF bytes.",
			"Monitor for unexpected extra headers (especially `Set-Cookie`) in responses that shouldn't set one.",
		},
		References: []string{
			"OWASP CRLF Injection: https://owasp.org/www-community/vulnerabilities/CRLF_Injection",
			"CWE-93: Improper Neutralization of CRLF Sequences ('CRLF Injection')",
		},
	},
	"ldapinjection": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "A parameter's value is concatenated into an LDAP search filter without escaping the RFC 4515 metacharacters (`* ( ) \\ NUL`), letting an attacker alter the filter's boolean logic. This enables authentication bypass, retrieval of directory entries the query was never meant to return, and blind extraction of attribute values one character at a time.",
		SummaryFallback: "User input reaches an LDAP search filter without RFC 4515 escaping, allowing an attacker to alter the filter logic (authentication bypass / directory data disclosure).",
		PoCSteps: []string{
			"A payload that widens the filter (e.g. `*)(objectClass=*` or `*` in a bare value) was placed in the affected parameter at {{url}}, and the response changed to reflect a TRUE/matched filter.",
			"A paired payload that forces an impossible, unambiguously FALSE condition returned the opposite response, and a syntactically-neutral control value collapsed back to the FALSE response -- proving a genuine boolean oracle in the LDAP filter, not reflected content or a coincidental length match.",
		},
		Corrective: []string{
			"Escape every user-supplied value placed into an LDAP filter using the platform's filter-encoding routine (e.g. a function equivalent to OWASP ESAPI `encodeForLDAP`), which escapes `* ( ) \\ /` and the NUL byte per RFC 4515.",
			"Prefer parameterised directory APIs / strict allowlists for filter-bearing input; never build the filter string by raw concatenation.",
			"Bind and query with the least-privileged service account so a logic-altering injection cannot read sensitive attributes.",
		},
		Detective: []string{
			"Log and alert on request parameters containing unescaped LDAP metacharacters (`*`, `(`, `)`, `\\`) reaching directory-query endpoints.",
			"Monitor the directory server for searches returning unusually broad result sets.",
		},
		References: []string{
			"OWASP LDAP Injection Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html",
			"CWE-90: Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection')",
		},
	},
	"xpathinjection": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		SummaryIntro:    "A parameter's value is concatenated into an XPath query over an XML data store without escaping, letting an attacker break out of the intended node/predicate and alter the query's boolean logic. This enables authentication bypass and blind extraction of arbitrary nodes from the XML document.",
		SummaryFallback: "User input reaches an XPath query without sanitisation, allowing an attacker to alter the query logic (authentication bypass / XML data disclosure).",
		PoCSteps: []string{
			"A quote-breakout payload that forces an always-TRUE predicate (e.g. `' or '1'='1`) was placed in the affected parameter at {{url}}, and the response changed to the matched/TRUE state.",
			"A paired always-FALSE payload (`' or '1'='2`) returned the opposite response and a neutral control collapsed to FALSE -- proving a genuine boolean oracle in the XPath expression, not reflected content.",
		},
		Corrective: []string{
			"Never build XPath expressions from raw user input; use parameterised/precompiled XPath with variable binding (e.g. `XPathExpression` with a variable resolver) so input can never change the query structure.",
			"If concatenation is unavoidable, strictly allowlist the input and escape the XPath string/metacharacters.",
			"Validate input types server-side before it reaches the query.",
		},
		Detective: []string{
			"Log and alert on request parameters containing XPath metacharacters (quotes, `or`, `and`, `[`, `]`) reaching XML-query endpoints.",
			"Monitor for query errors or anomalously large XML result sets.",
		},
		References: []string{
			"OWASP XPath Injection: https://owasp.org/www-community/attacks/XPATH_Injection",
			"CWE-643: Improper Neutralization of Data within XPath Expressions ('XPath Injection')",
		},
	},
	"domtaint": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
		SummaryIntro:    "Attacker-controllable client-side input (the URL fragment/`location.hash`, query string, `window.name`, a cookie, or a web message) flows unsanitised into a dangerous DOM sink -- an HTML sink (`innerHTML`, `document.write`, `insertAdjacentHTML`), a code-execution sink (`eval`, `Function`, string `setTimeout`), a navigation sink (`location`/`location.assign`), an attribute sink (`src`/`href`), or `document.cookie`. Depending on the sink this yields DOM-based XSS, open redirect, or client-side cookie/parameter manipulation.",
		SummaryFallback: "A client-controlled source flows into a dangerous DOM sink without sanitisation (DOM-based client-side injection).",
		PoCSteps: []string{
			"A unique marker was seeded into the client-side source (e.g. `location.hash`/a named query parameter/`window.name`/a cookie) for the page at {{url}}.",
			"The page's own JavaScript carried that exact marker into the dangerous sink -- observed by instrumenting the sink in a real browser before the page's scripts ran -- proving a genuine source-to-sink taint flow, not a static string match.",
		},
		Corrective: []string{
			"Treat all client-side input (hash, query, `window.name`, cookies, `postMessage` data) as untrusted; never pass it to an HTML/code/navigation sink without context-appropriate encoding or validation.",
			"Assign text with `textContent`/safe DOM APIs instead of `innerHTML`/`document.write`; for rich HTML, sanitise with a vetted library (e.g. DOMPurify).",
			"Allowlist redirect targets and `postMessage` origins; avoid `eval`/`Function`/string-timer sinks entirely.",
		},
		Detective: []string{
			"Enforce a strict Content-Security-Policy (no `unsafe-inline`/`unsafe-eval`) to limit the impact of a DOM-XSS sink.",
			"Use client-side runtime instrumentation / Trusted Types to detect tainted data reaching DOM sinks.",
		},
		References: []string{
			"OWASP DOM-based XSS Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html",
			"CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
		},
	},
	"uploadtest": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N",
		SummaryIntro:    "The file-upload feature accepts a file type/content it should reject (e.g. an executable script, an HTML file enabling stored XSS, or an SVG carrying an XXE/script payload), without adequate type and content validation.",
		SummaryFallback: "The file-upload feature accepts a file type/content that should have been rejected, without adequate validation.",
		PoCSteps: []string{
			"A file with a disallowed type/payload (e.g. a web-shell script, an HTML file with a script payload, or a crafted SVG) was uploaded through the form at {{url}}.",
			"The application accepted and stored the file, and the uploaded file's URL was then requested/rendered, confirming the payload executes or the disallowed type was accepted.",
		},
		Corrective: []string{
			"Validate uploaded file type by content (magic bytes / re-encoding through a trusted library), not just by file extension or client-supplied Content-Type.",
			"Store uploads outside the web root (or serve them from a separate, script-disabled origin/domain) with a randomised filename and a forced `Content-Disposition: attachment` / correct, restrictive `Content-Type`.",
			"Re-encode images (strip metadata/scripts) and sanitise any SVG/XML uploads before storage.",
		},
		Detective: []string{
			"Scan uploaded files for known web-shell/script signatures on ingest, and quarantine matches.",
			"Alert on uploaded files whose declared and sniffed content-type disagree.",
		},
		References: []string{
			"OWASP File Upload Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
			"CWE-434: Unrestricted Upload of File with Dangerous Type",
		},
	},
	"wpscan": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "WordPress core, a theme, or a plugin running on this asset is an outdated version with one or more publicly disclosed vulnerabilities.",
		SummaryFallback: "An outdated WordPress core/theme/plugin version with publicly disclosed vulnerabilities was identified.",
		PoCSteps: []string{
			"WPScan fingerprinted the WordPress core/theme/plugin version running at {{url}}.",
			"The identified version was matched against the WPScan vulnerability database, confirming it corresponds to one or more disclosed CVEs -- see the reference link(s) below for exploitation details of the specific CVE.",
		},
		Corrective: []string{
			"Update the affected WordPress core/theme/plugin to the latest patched version (or remove it if unmaintained/unused).",
			"Enable automatic security updates for WordPress core and, where feasible, plugins.",
			"Remove any plugins/themes that are inactive but still installed.",
		},
		Detective: []string{
			"Run recurring WordPress vulnerability scans (WPScan or equivalent) against all WordPress sites in scope.",
			"Subscribe to a WordPress vulnerability feed for the specific plugins/themes in use.",
		},
		References: []string{
			"WPScan Vulnerability Database: https://wpscan.com/",
			"CWE-1104: Use of Unmaintained Third Party Components",
		},
	},
	"wsscan": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "The WebSocket endpoint is missing a control it depends on for security (e.g. origin validation on the handshake, authentication on the socket itself, or per-message authorization), allowing cross-site WebSocket hijacking or unauthorized actions over the socket.",
		SummaryFallback: "The WebSocket endpoint is missing a required security control (origin validation, authentication, or per-message authorization).",
		PoCSteps: []string{
			"A WebSocket handshake was initiated against {{url}} from an unexpected/cross-site `Origin`, or without the session credentials a legitimate client would present.",
			"The server accepted the connection and served/accepted messages regardless, confirming the missing control.",
		},
		Corrective: []string{
			"Validate the `Origin` header on the WebSocket handshake against an allowlist, and require the same authentication used by the rest of the application (not just an open, unauthenticated socket).",
			"Authorize each message/action sent over the socket individually -- do not assume a successfully-established connection implies the sender is entitled to every action.",
		},
		Detective: []string{
			"Log WebSocket handshakes together with their `Origin` header and authentication state; alert on mismatches.",
			"Monitor for messages performing privileged actions from connections that never completed authentication.",
		},
		References: []string{
			"OWASP Testing Guide WSTG-CLNT-10: Testing WebSockets",
			"CWE-346: Origin Validation Error",
		},
	},

	// ---------------- GraphQL ----------------
	"graphqlscan": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		SummaryIntro:    "The GraphQL endpoint exposes more capability than intended (schema introspection, unauthenticated queries, or excessive query complexity), which was used to enumerate and query data beyond what the API's REST-equivalent surface would expose.",
		SummaryFallback: "The GraphQL endpoint exposes more capability than intended for an unauthenticated or under-privileged caller.",
		PoCSteps: []string{
			"An introspection query (or a schema obtained via the sourcemap/leaked SDL) was sent to {{url}} to enumerate the full schema.",
			"A query built from that schema was sent and returned data/functionality that should not have been reachable by the caller, confirming the exposure.",
		},
		Corrective: []string{
			"Disable introspection in production (or restrict it to authenticated internal tooling only).",
			"Enforce field-level and query-level authorization consistently -- do not rely on hiding a field from the schema/docs as the only control.",
			"Apply query complexity/depth limiting and cost analysis to prevent excessive or abusive queries.",
		},
		Detective: []string{
			"Log and alert on introspection queries reaching the production GraphQL endpoint.",
			"Monitor query complexity/depth and alert on outliers.",
		},
		References: []string{
			"OWASP GraphQL Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html",
			"CWE-284: Improper Access Control",
		},
	},
	"graphqlscan:redos": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
		SummaryIntro:    "A GraphQL argument is matched against a regular expression vulnerable to catastrophic backtracking, allowing an attacker-supplied value to cause denial of service (ReDoS).",
		SummaryFallback: "A GraphQL argument is validated with a regular expression vulnerable to catastrophic backtracking, allowing ReDoS.",
		PoCSteps: []string{
			"A crafted string designed to trigger catastrophic backtracking in the vulnerable field's validation regex was submitted as a GraphQL argument to {{url}}.",
			"The request took dramatically longer to respond (or timed out) compared to a baseline request, confirming the regex evaluation time grows exponentially with the crafted input.",
		},
		Corrective: []string{
			"Replace the vulnerable regular expression with a non-backtracking equivalent (or a linear-time validation approach), or bound input length strictly before it reaches the regex.",
			"Apply a timeout to regex evaluation (or use a regex engine with guaranteed linear-time matching) as defence-in-depth.",
		},
		Detective: []string{
			"Monitor GraphQL request latency per field/resolver and alert on outliers that could indicate ReDoS probing.",
			"Add automated regex-complexity/ReDoS static analysis to CI for validation patterns.",
		},
		References: []string{
			"OWASP Regular Expression Denial of Service: https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS",
			"CWE-1333: Inefficient Regular Expression Complexity",
		},
	},
	"graphqlscan:dos": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
		SummaryIntro:    "The GraphQL endpoint does not limit query cost/complexity, allowing a single request (e.g. deeply nested or highly aliased) to consume disproportionate server resources -- a denial-of-service vector.",
		SummaryFallback: "The GraphQL endpoint does not limit query cost/complexity, allowing resource-exhaustion denial of service.",
		PoCSteps: []string{
			"A deeply nested or heavily aliased query was sent to {{url}}.",
			"The response time/resource usage was disproportionate to the request size, confirming the endpoint lacks query cost/depth limiting.",
		},
		Corrective: []string{
			"Apply query depth limiting, complexity/cost analysis, and a per-request timeout on the GraphQL server.",
			"Rate-limit GraphQL requests per client/IP in addition to query-level protections.",
		},
		Detective: []string{
			"Monitor GraphQL server resource usage and alert on requests exceeding expected complexity/duration.",
		},
		References: []string{
			"OWASP GraphQL Cheat Sheet - DoS Protection",
			"CWE-400: Uncontrolled Resource Consumption",
		},
	},
	"graphqlscan:csrf": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
		SummaryIntro:    "The GraphQL endpoint accepts state-changing mutations via a simple cross-site request (e.g. `GET`/form-encoded `POST` without a CSRF token), allowing cross-site request forgery.",
		SummaryFallback: "The GraphQL endpoint accepts state-changing mutations without CSRF protection.",
		PoCSteps: []string{
			"A mutation was sent to {{url}} as a simple cross-site request (form-encoded POST, or GET with the query string), without any CSRF token or custom header a cross-site page cannot set.",
			"The mutation executed successfully using only the victim's session cookie, confirming the endpoint is vulnerable to CSRF.",
		},
		Corrective: []string{
			"Require a non-simple request (e.g. `Content-Type: application/json` plus a custom header) or a CSRF token for all GraphQL mutations, so a cross-site HTML form/fetch cannot trigger them.",
			"Set session cookies with `SameSite=Lax`/`Strict`.",
		},
		Detective: []string{
			"Log and alert on GraphQL mutations arriving via form-encoded content types or without the expected custom header/CSRF token.",
		},
		References: []string{
			"OWASP GraphQL Cheat Sheet - CSRF",
			"CWE-352: Cross-Site Request Forgery",
		},
	},
	"graphqlscan:websocket": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		SummaryIntro:    "The GraphQL subscription WebSocket accepts operations without adequately authenticating/authorizing the connection, allowing an unauthenticated or cross-account caller to read or write data via subscriptions/mutations sent over the socket.",
		SummaryFallback: "The GraphQL subscription WebSocket accepts operations without adequately authenticating/authorizing the connection.",
		PoCSteps: []string{
			"A WebSocket connection was opened to {{url}} without the credentials a legitimate client would present (or with another user's identifier substituted).",
			"The server accepted subscription/mutation operations over that connection and returned/applied another account's data, confirming the missing check.",
		},
		Corrective: []string{
			"Authenticate the WebSocket connection at handshake/`connection_init` time using the same session/token validation as the REST/HTTP GraphQL endpoint.",
			"Authorize every subscription/mutation payload against the authenticated identity of the connection, not a client-supplied identifier.",
		},
		Detective: []string{
			"Log WebSocket connection attempts together with their authentication outcome, and alert on operations performed on unauthenticated connections.",
		},
		References: []string{
			"OWASP Testing Guide WSTG-CLNT-10: Testing WebSockets",
			"CWE-306: Missing Authentication for Critical Function",
		},
	},
	"graphqlscan:apq": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "Automatic Persisted Queries (APQ) allow an attacker to register and later resolve an arbitrary query hash, effectively re-enabling free-form querying even when the client is meant to be restricted to a fixed allowlist of persisted queries.",
		SummaryFallback: "Automatic Persisted Queries allow registering an arbitrary query, bypassing the intended persisted-query allowlist.",
		PoCSteps: []string{
			"An arbitrary GraphQL query was registered against {{url}} via the APQ `extensions.persistedQuery` mechanism, computing its own sha256 hash.",
			"The server accepted and cached the new query, and it was subsequently resolvable by hash, confirming APQ is not restricted to a pre-approved allowlist.",
		},
		Corrective: []string{
			"Restrict APQ registration to a build-time-generated allowlist of known query hashes; reject registration of previously-unseen queries from untrusted clients.",
			"Apply the same field-level authorization and cost limiting to persisted queries as to ad-hoc ones.",
		},
		Detective: []string{
			"Log newly registered APQ hashes and alert on registrations from production/untrusted clients outside the build pipeline.",
		},
		References: []string{
			"Apollo Automatic Persisted Queries docs (security considerations): https://www.apollographql.com/docs/apollo-server/performance/apq",
			"CWE-284: Improper Access Control",
		},
	},
	"graphqlscan:chaining": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
		SummaryIntro:    "Multiple GraphQL operations can be batched/aliased into a single request, allowing rate-limiting or per-operation authorization checks that assume one operation per request to be bypassed (e.g. credential stuffing via a batched login mutation).",
		SummaryFallback: "Batching/aliasing multiple GraphQL operations into one request bypasses per-request rate limiting or authorization checks.",
		PoCSteps: []string{
			"A single request to {{url}} was crafted containing many aliased copies of the same sensitive operation (e.g. a login mutation with different credential guesses).",
			"All aliased operations executed and returned independent results within the one request, confirming per-request rate-limiting/controls are bypassed by batching.",
		},
		Corrective: []string{
			"Apply rate limiting and abuse controls per *operation*, not per HTTP request, when batching/aliasing is enabled.",
			"Limit the number of aliased operations/batched queries permitted in a single request.",
		},
		Detective: []string{
			"Log and alert on requests containing an unusually high number of aliased/batched operations targeting sensitive mutations.",
		},
		References: []string{
			"OWASP GraphQL Cheat Sheet - Batching Attacks",
			"CWE-799: Improper Control of Interaction Frequency",
		},
	},
	"graphqlscan:noscheme": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "The GraphQL schema/SDL was recovered even though introspection is disabled (e.g. via field-suggestion errors or a leaked schema source), allowing the same enumeration introspection is meant to prevent.",
		SummaryFallback: "The GraphQL schema was recovered despite introspection being disabled, via an alternate disclosure path.",
		PoCSteps: []string{
			"With introspection disabled, {{url}} was probed using field-suggestion/error-message-based schema reconstruction (or a leaked schema source file was located).",
			"The recovered schema was confirmed accurate against the live API, showing introspection-disabling alone did not prevent schema disclosure.",
		},
		Corrective: []string{
			"Disable detailed GraphQL error messages (field-suggestion hints) in production in addition to disabling introspection.",
			"Ensure schema/SDL source files are not published to any client-reachable location (bundles, source maps, public repos).",
		},
		Detective: []string{
			"Monitor for repeated malformed-query probing consistent with schema-reconstruction attempts.",
		},
		References: []string{
			"OWASP GraphQL Cheat Sheet - Introspection",
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
		},
	},
	"graphqlscan:sourcescan": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "Client-side source (bundled JS, source maps, or a schema file) discloses the GraphQL schema, internal field names, or other implementation details useful for further attack.",
		SummaryFallback: "Client-side source discloses the GraphQL schema or internal implementation details.",
		PoCSteps: []string{
			"The client-side JavaScript/source maps served from {{url}} were fetched and inspected.",
			"They contained the GraphQL schema/query definitions or other internal implementation detail, confirming the disclosure.",
		},
		Corrective: []string{
			"Exclude source maps from production builds (or serve them only to authenticated internal tooling).",
			"Avoid bundling the full GraphQL schema/introspection result into client-side code; fetch only what a given page needs.",
		},
		Detective: []string{
			"Add a build-pipeline check that fails the build if source maps or schema files are present in the production bundle.",
		},
		References: []string{
			"CWE-540: Inclusion of Sensitive Information in Source Code",
		},
	},
	"graphqlscan:fingerprint": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "The GraphQL engine/implementation was fingerprinted from error messages or response characteristics, disclosing information that narrows down applicable known vulnerabilities.",
		SummaryFallback: "The GraphQL engine/implementation was fingerprinted from error messages or response characteristics.",
		PoCSteps: []string{
			"A malformed/edge-case query was sent to {{url}}.",
			"The error message/response format matched a known GraphQL engine's signature, confirming the implementation and version family.",
		},
		Corrective: []string{
			"Return generic error messages in production; avoid engine-identifying stack traces or debug fields in GraphQL error responses.",
			"Keep the underlying GraphQL engine patched to the latest version.",
		},
		Detective: []string{
			"Monitor for probing requests designed to trigger engine-identifying error responses.",
		},
		References: []string{
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
		},
	},

	// ---------------- Recon / network ----------------
	"portscan": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "Port/service scanning identified an exposed service or a service-specific vulnerability reachable from the internet that increases the asset's attack surface.",
		SummaryFallback: "Port/service scanning identified an exposed service that increases the asset's attack surface.",
		PoCSteps: []string{
			"A port/service scan against {{host}} identified the service and, where applicable, a version-specific script check confirmed the vulnerable condition.",
			"See the Evidence section for the exact scan output/script result.",
		},
		Corrective: []string{
			"Restrict the exposed service to only the networks/clients that need it (firewall/security-group rules), or place it behind a VPN/bastion.",
			"Patch the service to the latest version if the finding corresponds to a known vulnerability.",
		},
		Detective: []string{
			"Run recurring external port/service scans against all in-scope assets and alert on newly exposed services.",
		},
		References: []string{
			"CIS Benchmarks: https://www.cisecurity.org/cis-benchmarks/",
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
		},
	},
	"probe": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "Initial live-host probing of this asset surfaced information (server banner, technology fingerprint, or redirect behaviour) worth recording as part of the overall attack-surface picture.",
		SummaryFallback: "Live-host probing surfaced information worth recording as part of the overall attack-surface picture.",
		PoCSteps: []string{
			"A request was sent to {{url}} and the response headers/body were inspected.",
			"The response confirmed the information described in the summary.",
		},
		Corrective: []string{
			"Suppress version-identifying banners/headers where the framework/server allows it, to reduce information available to an attacker doing reconnaissance.",
		},
		Detective: []string{
			"Include this asset in recurring attack-surface/asset-inventory scanning so its exposed fingerprint is tracked over time.",
		},
		References: []string{
			"OWASP Testing Guide WSTG-INFO-02: Fingerprint Web Server",
		},
	},
	"subdomain": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
		SummaryIntro:    "A subdomain resolves to a third-party service (e.g. a cloud provider, SaaS host, or abandoned CNAME target) that no longer serves content for this organisation, allowing a subdomain takeover.",
		SummaryFallback: "A subdomain points at a de-provisioned or unclaimed third-party service, allowing subdomain takeover.",
		PoCSteps: []string{
			"DNS resolution for the subdomain under {{host}} was found to point at a third-party service (e.g. via CNAME) that returned a \"not found\"/\"unclaimed\" response characteristic of that provider.",
			"The subdomain was confirmed takeover-able by (safely, without actually claiming it in an unauthorized way) matching the response against the provider's known takeover fingerprint.",
		},
		Corrective: []string{
			"Remove the dangling DNS record if the third-party resource is no longer in use, or re-claim/re-provision the resource at that provider.",
			"Audit all DNS records for the domain for other dangling references to de-provisioned cloud/SaaS resources.",
		},
		Detective: []string{
			"Run recurring subdomain-takeover scanning against the full DNS zone and alert on any record matching a known takeover fingerprint.",
		},
		References: []string{
			"can-i-take-over-xyz (fingerprint database): https://github.com/EdOverflow/can-i-take-over-xyz",
			"CWE-284: Improper Access Control",
		},
	},
	"fuzz": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "Parameter/path fuzzing surfaced an unexpected, security-relevant response (an error revealing internal detail, an unintended endpoint, or a validation gap) worth investigating.",
		SummaryFallback: "Parameter/path fuzzing surfaced an unexpected, security-relevant response worth investigating.",
		PoCSteps: []string{
			"A fuzzed request was sent to {{url}}.",
			"The response confirmed the unexpected/security-relevant behaviour described in the summary.",
		},
		Corrective: []string{
			"Add input validation/error handling for the specific case that produced the unexpected response, and re-test with the same fuzz case after the fix.",
		},
		Detective: []string{
			"Include this endpoint in recurring fuzz-testing so regressions are caught automatically.",
		},
		References: []string{
			"OWASP Testing Guide WSTG-ERRH-01: Testing for Improper Error Handling",
		},
	},
	"tickettrick": {
		CVSSVector:      "N/A (informational precondition -- real-world impact depends on manual verification of anonymous ticket creation and chaining through an unrelated third-party service; see HackerOne report #999765)",
		SummaryIntro:    "A live, provisioned third-party helpdesk (Zendesk/Freshdesk) instance was found at a subdomain matching this organization's name -- the necessary infrastructure precondition for the \"Ticket Trick\" technique (Inti De Ceukelaire, 2017; PortSwigger's #1 web hacking technique of 2017). This assessment only confirmed the subdomain is live; it never attempted to create a ticket, sign up for a third-party service, or send any email, since doing so would mean actively testing services this scan was never authorized against.",
		SummaryFallback: "A live, provisioned third-party helpdesk subdomain matching this organization's name was found -- a precondition for the \"Ticket Trick\" account-takeover technique.",
		PoCSteps: []string{
			"This assessment confirmed the helpdesk subdomain is live: {{url}}. The remaining steps must be completed manually by a human tester, with explicit authorization, since they involve a third-party service unrelated to this scan's target.",
			"Manually check whether the helpdesk accepts anonymous ticket creation (a public \"Submit a request\"/\"New ticket\" form reachable without login, or an email address that creates a ticket from any sender) -- if it requires authentication, this finding is not exploitable and can be closed.",
			"If anonymous ticket creation is open, register for a third-party service known to auto-join users by email domain (e.g. a company's Slack/Yammer/Trello workspace configured to let anyone with an @{{host}}-looking address join) using an email address at the helpdesk's own domain (e.g. an address at the ticketing subdomain, or a company alias the helpdesk is configured to accept mail for).",
			"Monitor the helpdesk's shared ticket queue (with authorization from the program/organization) for the resulting confirmation email arriving as a new ticket, and observe whether a support agent, or the helpdesk's own link-preview/scanning bot, opens the verification link -- this is the step that completes the takeover, and is exactly what a report should capture as evidence (screenshot of the joined workspace).",
		},
		Corrective: []string{
			"Disable anonymous/unauthenticated ticket creation on the helpdesk instance, or require a CAPTCHA and requester-email verification before a new ticket is accepted from an unrecognized sender.",
			"Never gate access to an internal collaboration tool (Slack, Yammer, Trello, etc.) solely on \"the email address looks like it belongs to our domain\" -- require an actual company mailbox login (SSO) to join, not just a domain-matching confirmation email.",
			"Train support staff never to click links inside inbound ticket content, and disable any helpdesk feature that auto-fetches/previews links in incoming tickets.",
			"If a custom-domain helpdesk isn't in use, consider moving off a guessable third-party-provider subdomain (or keeping the provisioned instance private) so it can't be enumerated from the company name alone.",
		},
		Detective: []string{
			"Monitor the helpdesk platform's audit log for tickets created by unauthenticated/anonymous requesters, especially ones whose only content is a link or button.",
			"Alert on internal workspace (Slack/Yammer/etc.) join events immediately preceded by a new helpdesk ticket from an unfamiliar address.",
		},
		References: []string{
			"HackerOne Report #999765 -- \"Ticket Trick\" at account.acronis.com: https://hackerone.com/reports/999765",
			"Inti De Ceukelaire, \"How I hacked hundreds of companies through their helpdesk\": https://medium.com/intigriti/how-i-hacked-hundreds-of-companies-through-their-helpdesk-b7680ddc2d4c",
			"PortSwigger, Top 10 web hacking techniques of 2017 (Ticket Trick, #1): https://portswigger.net/research/top-10-web-hacking-techniques-of-2017",
		},
	},
	"apischema": {
		CVSSVector:      "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		SummaryIntro:    "A publicly reachable API schema/specification document (e.g. OpenAPI/Swagger, GraphQL SDL) discloses endpoints, parameters, or internal details beyond what the application's documented public surface should expose.",
		SummaryFallback: "A publicly reachable API schema document discloses endpoints/parameters beyond the intended public surface.",
		PoCSteps: []string{
			"An unauthenticated request was sent to the schema/specification document at {{url}}.",
			"The document was returned and enumerated endpoints/parameters not otherwise documented or intended to be public, confirming the exposure.",
		},
		Corrective: []string{
			"Restrict access to the API schema document to authenticated developers/internal tooling in production, or ensure the published schema reflects only the intended public surface.",
			"Remove undocumented/internal-only endpoints from the schema before it is exposed externally.",
		},
		Detective: []string{
			"Monitor access to the schema document endpoint and alert on unexpected/high-volume access.",
		},
		References: []string{
			"OWASP API Security Top 10 - API9:2023 Improper Inventory Management",
			"CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
		},
	},
}
