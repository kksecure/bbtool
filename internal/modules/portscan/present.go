package portscan

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Presentation is one nmap script hit turned into a report-ready
// finding: a plain-English title that names the affected port/service, a
// structured description (service, verdict, CVEs, check results,
// remediation, references), nmap's raw script output as evidence, and --
// for an HTTP(S) service -- the URL a tester can open in a browser.
type Presentation struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
}

// PortLabel renders "21/tcp" (or "host-level" for port 0).
func PortLabel(port int, proto string) string {
	if port == 0 {
		return "host-level"
	}
	if proto == "" {
		proto = "tcp"
	}
	return fmt.Sprintf("%d/%s", port, proto)
}

// ServiceLabel renders "ftp (ProFTPD)" / "ssh (OpenSSH 7.4)" / "smtp".
func ServiceLabel(p Port) string {
	svc := p.Service
	if svc == "" {
		svc = "unknown"
	}
	if p.Tunnel == "ssl" && !strings.HasPrefix(svc, "ssl/") && svc != "https" {
		svc = "ssl/" + svc
	}
	prod := strings.TrimSpace(strings.Join(nonEmpty(p.Product, p.Version), " "))
	if prod != "" {
		return svc + " (" + prod + ")"
	}
	return svc
}

func nonEmpty(vals ...string) []string {
	out := vals[:0:0]
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			out = append(out, v)
		}
	}
	return out
}

// tlsWebPorts are ports conventionally serving HTTPS. Only consulted when
// nmap gave no tunnel attribute (scans recorded before Tunnel existed).
var tlsWebPorts = map[int]bool{443: true, 8443: true, 9443: true, 4443: true, 2078: true, 2083: true, 2087: true, 2091: true, 2096: true}

// cpanelPorts are cPanel/WHM/Webmail web ports. nmap's -sV frequently
// fails to fingerprint them and falls back to its port-table guess
// (2082 "infowave", 2083 "radsec", 2086 "gnunet", 2087 "eli", 2095
// "nbx-ser", 2096 "nbx-dir" -- all seen live 2026-12-08); they are web
// logins all the same.
var cpanelPorts = map[int]string{
	2082: "cPanel (HTTP)", 2083: "cPanel (HTTPS)",
	2086: "WHM (HTTP)", 2087: "WHM (HTTPS)",
	2095: "Webmail (HTTP)", 2096: "Webmail (HTTPS)",
	2077: "cPanel WebDAV (HTTP)", 2078: "cPanel WebDAV (HTTPS)",
	2079: "cPanel CalDAV/CardDAV (HTTP)", 2080: "cPanel CalDAV/CardDAV (HTTPS)",
	2091: "cPanel CalDAV/CardDAV (HTTPS)",
}

// WebURL returns the http(s) URL of p on host, or "" when p is not a web
// service. Used for the "Open in browser" action and as a web finding's
// affected URL.
func WebURL(host string, p Port) string {
	if host == "" || p.Port == 0 {
		return ""
	}
	svc := strings.ToLower(p.Service)
	_, isCpanel := cpanelPorts[p.Port]
	isWeb := strings.Contains(svc, "http") || isCpanel && p.Product == ""
	if !isWeb {
		return ""
	}
	tls := p.Tunnel == "ssl" || svc == "https" || strings.HasPrefix(svc, "ssl/") || strings.Contains(svc, "https")
	if p.Tunnel == "" && tlsWebPorts[p.Port] {
		tls = true
	}
	scheme, def := "http", 80
	if tls {
		scheme, def = "https", 443
	}
	if p.Port == def {
		return scheme + "://" + host + "/"
	}
	return fmt.Sprintf("%s://%s:%d/", scheme, host, p.Port)
}

// ExposureNote is a short, factual note on why an open port deserves a
// look -- shown in the Open Ports table, never filed as a finding (an open
// port alone is not a vulnerability).
func ExposureNote(p Port) string {
	svc := strings.ToLower(p.Service)
	if n, ok := cpanelPorts[p.Port]; ok && (p.Product == "" || strings.Contains(strings.ToLower(p.Product), "cpanel")) {
		return n + " login reachable from the internet"
	}
	switch {
	case p.Port == 3306 || strings.Contains(svc, "mysql"):
		return "Database (MySQL) reachable from the internet"
	case p.Port == 5432 || strings.Contains(svc, "postgres"):
		return "Database (PostgreSQL) reachable from the internet"
	case p.Port >= 27017 && p.Port <= 27019 || strings.Contains(svc, "mongo"):
		return "Database (MongoDB) reachable from the internet"
	case p.Port == 6379 || strings.Contains(svc, "redis"):
		return "Redis reachable from the internet"
	case p.Port == 9200 || strings.Contains(svc, "elasticsearch"):
		return "Elasticsearch reachable from the internet"
	case p.Port == 11211 || strings.Contains(svc, "memcache"):
		return "Memcached reachable from the internet"
	case p.Port == 1433 || strings.Contains(svc, "ms-sql"):
		return "Database (MS SQL) reachable from the internet"
	case svc == "ftp":
		return "FTP -- credentials travel in cleartext unless explicit TLS is enforced"
	case svc == "telnet":
		return "Telnet -- cleartext remote administration"
	case svc == "rpcbind":
		return "RPC portmapper exposed (service enumeration, reflection abuse)"
	case svc == "pop3" || svc == "imap":
		return "Mail access over a plaintext port (STARTTLS should be enforced)"
	case p.Port == 3389 || strings.Contains(svc, "ms-wbt"):
		return "RDP reachable from the internet"
	case p.Port == 5900 || strings.Contains(svc, "vnc"):
		return "VNC reachable from the internet"
	case p.Port >= 9100 && p.Port <= 9199 && (strings.Contains(strings.ToLower(p.Product), "golang") || strings.Contains(strings.ToLower(p.Product), "exporter") || svc == "jetdirect"):
		return "Likely a Prometheus exporter -- /metrics may disclose internal data"
	case svc == "tcpwrapped":
		return "Port open, service hidden behind tcpwrappers"
	}
	return ""
}

// ParsePortsJSON decodes an asset's stored ports_json, tolerating junk.
func ParsePortsJSON(s string) []Port {
	var ports []Port
	if json.Unmarshal([]byte(s), &ports) != nil {
		return nil
	}
	sort.SliceStable(ports, func(i, j int) bool { return ports[i].Port < ports[j].Port })
	return ports
}

var (
	cveRe      = regexp.MustCompile(`CVE-\d{4}-\d{4,7}`)
	stateRe    = regexp.MustCompile(`(?im)^\s*State:\s*(.+?)\s*$`)
	discloseRe = regexp.MustCompile(`(?im)^\s*Disclosure date:\s*(.+?)\s*$`)
	riskRe     = regexp.MustCompile(`(?im)^\s*Risk factor:\s*(\w+)`)
	vulnersRe  = regexp.MustCompile(`^\s*(\S+)\s+(\d+(?:\.\d+)?)\s+(https?://\S+)\s*(\*EXPLOIT\*)?\s*$`)
	sectionRe  = regexp.MustCompile(`(?i)^\s*(State|IDs|Risk factor|Disclosure date|Check results|Extra information|References)\s*:`)
)

// vulnsBlock is the parsed form of nmap's vulns.lua report layout:
//
//	VULNERABLE:
//	  <title>
//	    State: VULNERABLE
//	    IDs:  CVE:CVE-2014-3566  BID:70574
//	      <description>
//	    Disclosure date: 2014-10-14
//	    Check results: / Extra information:
//	      ...
//	    References:
//	      https://...
type vulnsBlock struct {
	Title, State, Risk, Disclosed string
	CVEs                          []string
	Desc, Check, Refs             []string
}

func parseVulnsBlock(out string) (vulnsBlock, bool) {
	lines := strings.Split(strings.ReplaceAll(out, "\r", ""), "\n")
	var b vulnsBlock
	start := -1
	for i, l := range lines {
		if strings.EqualFold(strings.TrimSpace(l), "VULNERABLE:") {
			start = i
			break
		}
	}
	if start < 0 {
		return b, false
	}
	section := "desc"
	for _, raw := range lines[start+1:] {
		l := strings.TrimSpace(raw)
		if l == "" {
			continue
		}
		if b.Title == "" {
			b.Title = l
			continue
		}
		if m := sectionRe.FindStringSubmatch(l); m != nil {
			name := strings.ToLower(m[1])
			rest := strings.TrimSpace(l[len(m[0]):])
			switch name {
			case "state":
				if b.State == "" {
					b.State = rest
				}
				section = "desc"
			case "ids":
				section = "desc"
			case "risk factor":
				b.Risk = strings.Fields(rest + " ")[0]
				section = "desc"
			case "disclosure date":
				b.Disclosed = rest
				section = "desc"
			case "check results", "extra information":
				section = "check"
				if rest != "" {
					b.Check = append(b.Check, rest)
				}
			case "references":
				section = "refs"
			}
			continue
		}
		if strings.HasPrefix(l, "[bbtool note]") {
			break
		}
		switch section {
		case "refs":
			if strings.HasPrefix(l, "http") {
				b.Refs = append(b.Refs, l)
			}
		case "check":
			b.Check = append(b.Check, l)
		default:
			b.Desc = append(b.Desc, l)
		}
	}
	b.CVEs = uniqueCVEs(out)
	return b, b.Title != ""
}

func uniqueCVEs(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range cveRe.FindAllString(s, -1) {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

type vulnersRow struct {
	ID      string
	CVSS    float64
	URL     string
	Exploit bool
}

// parseVulners reads the vulners NSE table: an optional "cpe:/a:..:"
// header, then one "<id>\t<cvss>\t<url>\t[*EXPLOIT*]" row per entry.
func parseVulners(out string) (cpe string, rows []vulnersRow) {
	for _, l := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "cpe:") && cpe == "" {
			cpe = strings.TrimSuffix(t, ":")
			continue
		}
		m := vulnersRe.FindStringSubmatch(t)
		if m == nil {
			continue
		}
		score, _ := strconv.ParseFloat(m[2], 64)
		rows = append(rows, vulnersRow{ID: m[1], CVSS: score, URL: m[3], Exploit: m[4] != ""})
	}
	return cpe, rows
}

// friendlyNames are plain-English titles for scripts whose output is not
// in the vulns.lua layout (no "VULNERABLE:" heading to take a title from).
var friendlyNames = map[string]string{
	"ftp-anon":                    "Anonymous FTP login allowed",
	"ftp-bounce":                  "FTP bounce (PORT) scanning permitted",
	"smtp-open-relay":             "SMTP server is an open relay",
	"http-git":                    "Exposed .git repository",
	"http-enum":                   "Interesting paths disclosed by the web server",
	"http-cookie-flags":           "Session cookie missing HttpOnly/Secure flags",
	"http-methods":                "Potentially risky HTTP methods enabled",
	"http-open-proxy":             "Web server acts as an open HTTP proxy",
	"http-internal-ip-disclosure": "Internal IP address disclosed",
	"http-passwd":                 "Directory traversal to /etc/passwd",
	"http-trace":                  "HTTP TRACE method enabled",
	"http-csrf":                   "Possible CSRF-vulnerable forms",
	"http-stored-xss":             "Possible stored XSS",
	"http-dombased-xss":           "Possible DOM-based XSS sources",
	"mysql-empty-password":        "MySQL account with an empty password",
	"mongodb-info":                "MongoDB accessible without authentication",
	"mongodb-databases":           "MongoDB databases listable without authentication",
	"redis-info":                  "Redis accessible without authentication",
	"memcached-info":              "Memcached accessible without authentication",
	"ms-sql-empty-password":       "MS SQL account with an empty password",
	"smb-double-pulsar-backdoor":  "DoublePulsar SMB backdoor detected",
	"sslv2":                       "SSLv2 protocol supported",
	"sslv2-drown":                 "SSLv2 enabled (DROWN)",
	"ssl-known-key":               "TLS certificate uses a publicly known (compromised) key",
	"dns-recursion":               "DNS server allows open recursion",
	"dns-zone-transfer":           "DNS zone transfer (AXFR) allowed",
	"vnc-info":                    "VNC service information disclosure",
	"realvnc-auth-bypass":         "RealVNC authentication bypass",
	"rmi-vuln-classloader":        "Java RMI registry remote class loading",
	"distcc-cve2004-2687":         "distcc remote command execution",
}

// remediation is per-script corrective guidance, researched against each
// script's own advisory. Scripts not listed get the CVE/patch fallback.
var remediation = map[string][]string{
	"ssl-dh-params": {
		"Remove anonymous Diffie-Hellman suites (ADH/aNULL) from the service's TLS cipher list -- e.g. OpenSSL cipher string \"HIGH:!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5\"; for ProFTPD set TLSCipherSuite accordingly in mod_tls.",
		"Use DH groups of at least 2048 bits (generate unique ones with `openssl dhparam 2048`), or prefer ECDHE key exchange.",
		"Restart the service and re-run `nmap --script ssl-dh-params -p <port> <host>` to confirm.",
	},
	"ssl-poodle": {
		"Disable SSLv3 on this service (OpenSSL: SSLProtocol/TLSProtocol \"-SSLv3\"; ProFTPD: TLSProtocol TLSv1.2 TLSv1.3).",
		"Keep TLS_FALLBACK_SCSV support enabled (prevents forced protocol downgrade).",
	},
	"ssl-ccs-injection": {
		"Upgrade OpenSSL to a release fixing CVE-2014-0224 (0.9.8za / 1.0.0m / 1.0.1h or later) and restart every service linked against it.",
	},
	"ssl-heartbleed": {
		"Upgrade OpenSSL to 1.0.1g or later and restart all linked services.",
		"Revoke and reissue the TLS certificate/private key and rotate any credentials or session secrets that may have been exposed.",
	},
	"sslv2-drown": {
		"Disable SSLv2 on every service sharing this certificate/private key (DROWN works across servers sharing a key).",
		"Upgrade OpenSSL to 1.0.2g / 1.0.1s or later.",
	},
	"sslv2":            {"Disable SSLv2 (and SSLv3); allow only TLS 1.2 and TLS 1.3."},
	"ssl-cert-intaddr": {"Reissue the certificate without internal IP addresses/hostnames."},
	"tls-ticketbleed":  {"Apply the F5 BIG-IP fix for CVE-2016-9244 or disable the Session Tickets option on the affected SSL profile."},
	"ftp-anon": {
		"Disable anonymous login (ProFTPD: remove the <Anonymous> block; vsftpd: anonymous_enable=NO).",
		"If anonymous access is a business need, make it read-only and confine it to a dedicated directory with no sensitive files.",
	},
	"smtp-open-relay":      {"Restrict relaying to authenticated users and the organisation's own networks/domains."},
	"http-git":             {"Remove the .git directory from the web root (deploy build artefacts only) and block /.git/ at the web server.", "Rotate any secrets that were committed to the repository."},
	"http-enum":            {"Review every listed path; remove unused admin/backup/test resources and restrict the rest behind authentication."},
	"http-cookie-flags":    {"Set HttpOnly and Secure (and SameSite) on session cookies."},
	"http-methods":         {"Disable HTTP methods the application does not need (PUT, DELETE, TRACE, CONNECT) at the web server."},
	"http-trace":           {"Disable TRACE (Apache: TraceEnable off; nginx rejects it by default)."},
	"mysql-empty-password": {"Set strong passwords on every MySQL account and remove anonymous accounts (mysql_secure_installation).", "Firewall port 3306 so only application hosts can reach it."},
	"mongodb-info":         {"Enable authentication (security.authorization: enabled) and bind MongoDB to localhost/private interfaces only.", "Firewall the MongoDB ports from the internet."},
	"mongodb-databases":    {"Enable authentication (security.authorization: enabled) and bind MongoDB to localhost/private interfaces only."},
	"dns-recursion":        {"Disable recursion for external clients (BIND: allow-recursion { trusted; }; PowerDNS Authoritative does not recurse -- check for a separate recursor)."},
	"dns-zone-transfer":    {"Restrict AXFR to the secondary name servers only (allow-transfer / allow-axfr-ips)."},
	"vulners": {
		"Upgrade the service to the latest vendor-supported release.",
		"Before treating any listed CVE as exploitable, check the distribution's patch level: enterprise distributions (RHEL/CentOS/AlmaLinux, Debian, Ubuntu) backport security fixes without changing the upstream version string, which is all this check sees.",
		"Restrict the service to the networks that need it (firewall / allow-list) to reduce exposure while patching.",
	},
}

// RemediationFor returns the corrective steps for scriptID.
func RemediationFor(scriptID string, cves []string) []string {
	if r, ok := remediation[scriptID]; ok {
		return r
	}
	switch {
	case strings.HasPrefix(scriptID, "smb-vuln-"):
		return []string{"Apply the Microsoft security update for the listed CVE/bulletin.", "Disable SMBv1 and block TCP 139/445 at the perimeter."}
	case strings.HasPrefix(scriptID, "http-vuln-") || strings.HasPrefix(scriptID, "smtp-vuln-") || strings.HasPrefix(scriptID, "ftp-vuln-"):
		if len(cves) > 0 {
			return []string{"Apply the vendor security update that fixes " + strings.Join(cves, ", ") + ".", "Until patched, restrict access to the affected service."}
		}
	}
	if len(cves) > 0 {
		return []string{"Apply the vendor security update that fixes " + strings.Join(cves, ", ") + ".", "Until patched, restrict access to the affected service with firewall rules."}
	}
	return []string{"Review the reported condition against the service vendor's hardening guide and correct the configuration.", "Restrict access to the service to the networks that need it."}
}

func titleCase(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// Present turns one reportable nmap script hit into a professional
// finding. p is the port the hit belongs to (nil for host-level scripts),
// host the hostname the finding is filed against, ip its address.
func Present(v VulnHit, p *Port, host, ip string) Presentation {
	port := Port{Port: v.Port, Protocol: "tcp"}
	if p != nil {
		port = *p
	}
	where := PortLabel(port.Port, port.Protocol)
	svc := ServiceLabel(port)
	if port.Port == 0 {
		svc = "host"
	}
	out := strings.TrimSpace(v.Output)
	severity := ClassifySeverity(out)
	var (
		name    string
		verdict string
		body    []string
		check   []string
		refs    []string
		cves    []string
		extra   []string
	)

	if v.ScriptID == "vulners" {
		cpe, rows := parseVulners(out)
		var cveRows []vulnersRow
		exploits := 0
		maxScore := 0.0
		for _, r := range rows {
			if r.Exploit {
				exploits++
			}
			if r.CVSS > maxScore {
				maxScore = r.CVSS
			}
			if strings.HasPrefix(r.ID, "CVE-") {
				cveRows = append(cveRows, r)
			}
		}
		sort.SliceStable(cveRows, func(i, j int) bool { return cveRows[i].CVSS > cveRows[j].CVSS })
		product := strings.TrimSpace(strings.Join(nonEmpty(port.Product, port.Version), " "))
		if product == "" {
			product = cpe
		}
		name = fmt.Sprintf("Outdated %s with %d known CVEs (highest CVSS %.1f)", product, len(cveRows), maxScore)
		if len(cveRows) == 0 {
			name = fmt.Sprintf("Outdated %s with %d published vulnerability/exploit entries", product, len(rows))
		}
		verdict = "VERSION-BASED -- matched from the service banner only; nothing was sent to exploit it"
		// Banner-only: never rated above medium (distribution backports
		// keep the old upstream version string after patching).
		switch {
		case maxScore >= 7:
			severity = "medium"
		case maxScore >= 4:
			severity = "low"
		default:
			severity = "info"
		}
		body = append(body, fmt.Sprintf("The %s service on %s identifies itself as %s. The vulners.com database lists %d CVE(s) for this version, %d of the listed entries reference public exploit code.", port.Service, where, product, len(cveRows), exploits))
		limit := len(cveRows)
		if limit > 15 {
			limit = 15
		}
		for _, r := range cveRows[:limit] {
			tag := ""
			if r.Exploit {
				tag = "  [public exploit]"
			}
			check = append(check, fmt.Sprintf("%-16s CVSS %4.1f  %s%s", r.ID, r.CVSS, r.URL, tag))
			cves = append(cves, r.ID)
		}
		if len(cveRows) > limit {
			check = append(check, fmt.Sprintf("... and %d more CVE(s) -- see the raw nmap output in Evidence.", len(cveRows)-limit))
		}
		refs = append(refs, "https://vulners.com/", "https://nvd.nist.gov/")
	} else if b, ok := parseVulnsBlock(out); ok {
		name = b.Title
		cves = b.CVEs
		state := strings.ToUpper(b.State)
		switch {
		case strings.HasPrefix(state, "VULNERABLE"):
			verdict = "VULNERABLE -- nmap's own check reports the service as vulnerable (not independently re-verified by bbtool; confirm before treating as exploited)"
		case strings.HasPrefix(state, "LIKELY VULNERABLE"):
			verdict = "LIKELY VULNERABLE -- nmap's heuristic (banner/behaviour) check; manual confirmation required"
		case state != "":
			verdict = state
		}
		if len(b.Desc) > 0 {
			body = append(body, strings.Join(b.Desc, " "))
		}
		check = b.Check
		refs = b.Refs
		if b.Disclosed != "" {
			extra = append(extra, "Disclosure date: "+b.Disclosed)
		}
		if b.Risk != "" {
			extra = append(extra, "nmap risk factor: "+b.Risk)
		}
		// ssl-poodle with fallback-SCSV support: the downgrade that makes
		// POODLE practical against modern clients is blocked; only clients
		// that speak nothing newer than SSLv3 remain exposed.
		if v.ScriptID == "ssl-poodle" && strings.Contains(strings.ToLower(out), "tls_fallback_scsv properly implemented") {
			severity = "low"
			extra = append(extra, "Mitigating factor: the server implements TLS_FALLBACK_SCSV, so modern clients cannot be forced down to SSLv3; only SSLv3-only clients remain exposed.")
		}
	} else {
		name = friendlyNames[v.ScriptID]
		if name == "" {
			name = "nmap " + v.ScriptID + " result"
		}
		cves = uniqueCVEs(out)
		check = strings.Split(strings.ReplaceAll(out, "\r", ""), "\n")
		if len(check) > 40 {
			check = append(check[:40:40], fmt.Sprintf("... (%d more lines in Evidence)", len(check)-40))
		}
	}
	if n, ok := friendlyNames[v.ScriptID]; ok && name == "" {
		name = n
	}
	name = titleCase(name)

	var d strings.Builder
	fmt.Fprintf(&d, "Affected service: %s  %s\n", where, svc)
	if host != "" {
		if ip != "" && ip != host {
			fmt.Fprintf(&d, "Host: %s (%s)\n", host, ip)
		} else {
			fmt.Fprintf(&d, "Host: %s\n", host)
		}
	}
	fmt.Fprintf(&d, "Detected by: nmap NSE script \"%s\"\n", v.ScriptID)
	if verdict != "" {
		fmt.Fprintf(&d, "Verdict: %s\n", verdict)
	}
	if len(cves) > 0 && v.ScriptID != "vulners" {
		fmt.Fprintf(&d, "CVE: %s\n", strings.Join(cves, ", "))
	}
	for _, e := range extra {
		d.WriteString(e + "\n")
	}
	if len(body) > 0 {
		d.WriteString("\nDescription:\n" + strings.Join(body, "\n") + "\n")
	}
	if len(check) > 0 {
		label := "Check results"
		if v.ScriptID == "vulners" {
			label = "Known CVEs (highest CVSS first)"
		}
		d.WriteString("\n" + label + ":\n")
		for _, c := range check {
			if strings.TrimSpace(c) != "" {
				d.WriteString("  " + strings.TrimSpace(c) + "\n")
			}
		}
	}
	d.WriteString("\nRemediation:\n")
	for _, r := range RemediationFor(v.ScriptID, cves) {
		d.WriteString("- " + r + "\n")
	}
	if len(refs) > 0 {
		d.WriteString("\nReferences:\n")
		for _, r := range refs {
			d.WriteString("- " + r + "\n")
		}
	}

	evidence := fmt.Sprintf("$ nmap -sT -sV -p %d --script %s %s\n\n%s", port.Port, v.ScriptID, firstNonEmptyStr(ip, host), out)
	if port.Port == 0 {
		evidence = fmt.Sprintf("$ nmap -sT -sV --script %s %s\n\n%s", v.ScriptID, firstNonEmptyStr(ip, host), out)
	}
	if len(evidence) > 8000 {
		evidence = evidence[:8000] + "\n... (truncated)"
	}

	return Presentation{
		Title:       fmt.Sprintf("%s [%s %s]", name, where, svc),
		Severity:    severity,
		Description: strings.TrimRight(d.String(), "\n"),
		Evidence:    evidence,
		URL:         WebURL(host, port),
	}
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// ReferencesFrom extracts the "References:" list from a description built
// by Present (used by the DOCX report's References section).
func ReferencesFrom(description string) []string {
	return listSection(description, "References:")
}

// RemediationFrom extracts the "Remediation:" list from a description
// built by Present.
func RemediationFrom(description string) []string {
	return listSection(description, "Remediation:")
}

// SummaryFrom is the description without its Remediation/References lists
// (the DOCX report renders those in their own sections).
func SummaryFrom(description string) string {
	if i := strings.Index(description, "\nRemediation:\n"); i >= 0 {
		return strings.TrimSpace(description[:i])
	}
	return description
}

func listSection(description, header string) []string {
	i := strings.Index(description, "\n"+header+"\n")
	if i < 0 {
		return nil
	}
	var out []string
	for _, l := range strings.Split(description[i+len(header)+2:], "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			break
		}
		if strings.HasPrefix(l, "- ") {
			out = append(out, strings.TrimPrefix(l, "- "))
		}
	}
	return out
}
