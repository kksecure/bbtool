// Package outofscope detects a host that, despite resolving under an
// in-scope domain, is actually serving a third-party hosting-provider
// control panel (cPanel, Plesk, and similar) or a Microsoft identity-
// platform login page (login.microsoftonline.com, on-prem ADFS, ...)
// rather than the target's own application.
//
// Bug bounty programs near-universally exclude exactly this class of
// infrastructure from scope: cPanel's own bug bounty program excludes
// third-party software it merely ships; hosting-provider policies
// exclude "any Site, Service, domain, asset... that is not included
// within the Bug Bounty Program scope"; and a login page that hands
// off to Microsoft's own servers means any further testing targets
// Microsoft's production identity systems, not the in-scope
// application -- the same reasoning bug bounty scopes apply to any
// CNAME/redirect that lands on a third-party platform. Testing this
// kind of host risks affecting OTHER customers of the same shared
// hosting provider (or Microsoft's own tenants), not just the
// in-scope target, and is out of scope on essentially every real
// program regardless of what the scan's own AllowPatterns/DenyPatterns
// say -- so bbtool skips ALL active testing against a host matched
// here unconditionally, the same way internal/scope gates hosts
// outside the configured allow/deny boundary.
package outofscope

import (
	"net/url"
	"regexp"
	"strings"

	"bbtool/internal/modules/probe"
)

// microsoftIdentityHosts are exact hostnames Microsoft itself operates
// for sign-in -- a match here (after following redirects) means the
// PAGE ITSELF is served by Microsoft's own infrastructure, not the
// scanned target, no matter which in-scope hostname redirected there.
var microsoftIdentityHosts = map[string]bool{
	"login.microsoftonline.com":        true,
	"login.microsoftonline.us":         true, // Microsoft 365 GCC High/DoD
	"login.microsoftonline.de":         true, // legacy Germany cloud
	"login.chinacloudapi.cn":           true,
	"login.partner.microsoftonline.cn": true,
	"login.live.com":                   true,
	"login.windows.net":                true,
	"account.microsoft.com":            true,
	"account.live.com":                 true,
	"sts.windows.net":                  true,
}

// microsoftIdentityHostSuffixes covers per-tenant Microsoft identity
// domains, where every customer's tenant gets its own subdomain of a
// shared, Microsoft-operated apex.
var microsoftIdentityHostSuffixes = []string{
	".b2clogin.com",  // Azure AD B2C
	".ciamlogin.com", // Microsoft Entra External ID
}

// adfsPathRe matches the standard ADFS login/OAuth endpoint path --
// stable across on-prem ADFS versions.
var adfsPathRe = regexp.MustCompile(`/adfs/(?:ls|oauth2)/`)

// hostingPanelSignatures are (display name, distinctive title-substring
// pattern) pairs for widely-used hosting/server-management control
// panels. Each pattern is matched as a whole word/phrase against the
// page's lowercased title -- specific and branded enough that a
// genuinely unrelated application's own title would essentially never
// contain it by coincidence.
var hostingPanelSignatures = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{"cPanel", regexp.MustCompile(`\bcpanel login\b`)},
	{"cPanel Webmail", regexp.MustCompile(`\bwebmail login\b`)},
	{"WHM (Web Host Manager)", regexp.MustCompile(`\bwhm login\b`)},
	{"Plesk", regexp.MustCompile(`- plesk\b`)},
	{"DirectAdmin", regexp.MustCompile(`\bdirectadmin login\b`)},
	{"Webmin", regexp.MustCompile(`\bwebmin\b`)},
	{"Virtualmin", regexp.MustCompile(`\bvirtualmin\b`)},
	{"ISPConfig", regexp.MustCompile(`\bispconfig\b`)},
	{"CyberPanel", regexp.MustCompile(`\bcyberpanel\b`)},
	{"VestaCP", regexp.MustCompile(`\bvesta control panel\b`)},
	{"HestiaCP", regexp.MustCompile(`\bhestia control panel\b`)},
	{"CentOS Web Panel", regexp.MustCompile(`\bcentos web panel\b`)},
	{"CyberPanel/CWP", regexp.MustCompile(`\bcwp login\b`)},
}

// Detect reports whether res represents a third-party hosting-panel or
// Microsoft-identity-platform page rather than the target's own
// application, and if so, a short human-readable reason. Every check
// here is deliberately conservative (an exact or highly distinctive
// signal): wrongly skipping a legitimate target has a real cost, but
// so does testing infrastructure that was never the target's own, so
// ambiguous or generic signals are not enough to match here.
func Detect(res probe.Result) (matched bool, reason string) {
	if reason, ok := detectMicrosoftIdentity(res); ok {
		return true, reason
	}
	if reason, ok := detectHostingPanel(res); ok {
		return true, reason
	}
	return false, ""
}

func detectMicrosoftIdentity(res probe.Result) (string, bool) {
	if host := finalHost(res); host != "" {
		if microsoftIdentityHosts[host] {
			return "Microsoft identity-platform login page (redirects to Microsoft's own " + host +
				") -- any further testing here would target Microsoft's infrastructure, not the in-scope application", true
		}
		for _, suf := range microsoftIdentityHostSuffixes {
			if strings.HasSuffix(host, suf) {
				return "Microsoft identity-platform login page (" + host +
					", a Microsoft-operated per-tenant identity domain) -- out of scope for active testing", true
			}
		}
	}

	// On-prem ADFS: hosted AT the target's own domain (no redirect to
	// a different host the way a full Azure AD tenant has), but still
	// Microsoft-federated authentication infrastructure -- the same
	// "not the target's own application logic" concern, detected by
	// the standard ADFS URL path plus its standard sign-in title.
	lowerTitle := strings.ToLower(res.Title)
	if adfsPathRe.MatchString(res.FinalURL) && strings.Contains(lowerTitle, "sign in") {
		return "Active Directory Federation Services (ADFS) sign-in page -- Microsoft-federated authentication infrastructure, out of scope for active testing", true
	}
	return "", false
}

func detectHostingPanel(res probe.Result) (string, bool) {
	lowerTitle := strings.ToLower(strings.TrimSpace(res.Title))
	if lowerTitle != "" {
		for _, sig := range hostingPanelSignatures {
			if sig.pattern.MatchString(lowerTitle) {
				return sig.name + " hosting control panel login page -- third-party hosting infrastructure, out of scope for active testing", true
			}
		}
	}
	for _, c := range res.Cookies {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(c)), "cpsession=") {
			return "cPanel hosting control panel (cpsession session cookie observed) -- third-party hosting infrastructure, out of scope for active testing", true
		}
	}
	return "", false
}

// cpanelServiceSubdomains are exact leftmost-label subdomain names
// cPanel (and, for the mail-related ones, essentially every other mail
// hosting stack) auto-generates for EVERY domain it hosts, regardless
// of what the actual target application is -- cpanel./webmail./
// webdisk./cpcalendars./cpcontacts. are cPanel's own standard service
// endpoints (control panel, webmail client, WebDAV file access,
// CalDAV/CardDAV), and out./outmail./smtp./mailbox. are common mail-
// server-infrastructure subdomains. None of these ever serve the
// target's own application logic -- they're the hosting provider's
// shared mail/control-panel software, the same "third-party
// infrastructure, not the in-scope application" category the rest of
// this package already exists for, just identified by NAMING
// CONVENTION instead of by probed content. Requested directly by the
// user, who'd seen these show up as noise in subdomain enumeration
// results.
//
// Matched as an EXACT leftmost-label equality, not a substring/prefix
// scan across the whole hostname -- "outreach.example.com" or
// "webmailapp.example.com" must NOT be caught by this just because
// they happen to start with "out"/"webmail": a real custom subdomain
// coincidentally sharing a short prefix is a real, plausible
// application host this package must never wrongly skip.
var cpanelServiceSubdomains = map[string]bool{
	"cpanel":      true,
	"webdisk":     true,
	"cpcalendars": true,
	"cpcontacts":  true,
	"webmail":     true,
	"out":         true,
	"outmail":     true,
	"smtp":        true,
	"mailbox":     true,
}

// genericMailSubdomains are exact leftmost-label names for generic mail-
// infrastructure subdomains, matched the same EXACT-equality way as
// cpanelServiceSubdomains -- not the strings.HasPrefix(label, "mail")
// scan this replaced, which caught genuinely custom application hosts
// like "mailchimp."/"mailgun."/"mailer."/"mailroom."/"maildev." purely
// because they happen to start with "mail", silently excluding them
// from ALL active testing. This violated the exact-leftmost-label-
// equality design principle documented on cpanelServiceSubdomains
// itself two comments above the very prefix check that ignored it.
var genericMailSubdomains = map[string]bool{
	"mail":    true,
	"webmail": true,
	"smtp":    true,
	"imap":    true,
	"pop":     true,
	"pop3":    true,
	"mx":      true,
}

// DetectByHostname reports whether host's own leftmost DNS label
// matches a known cPanel-service or generic mail-infrastructure
// subdomain naming convention (see cpanelServiceSubdomains and
// genericMailSubdomains). Unlike Detect (which needs a completed probe
// to inspect the page's title/cookies), this needs only the hostname
// itself, so callers can skip a host BEFORE ever resolving/probing it
// at all -- real recon effort saved, not just active-testing effort.
func DetectByHostname(host string) (matched bool, reason string) {
	label, _, _ := strings.Cut(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), ".")), ".")
	if label == "" {
		return false, ""
	}
	if cpanelServiceSubdomains[label] {
		return true, "hostname matches a known cPanel-service/mail-infrastructure subdomain convention (" + label +
			") -- this is shared hosting-provider software, not the target's own application"
	}
	if genericMailSubdomains[label] {
		return true, "hostname matches a known generic mail-infrastructure subdomain (" + label +
			") -- almost always mail-server infrastructure, not the target's own application"
	}
	return false, ""
}

func finalHost(res probe.Result) string {
	if res.FinalURL == "" {
		return ""
	}
	u, err := url.Parse(res.FinalURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}
