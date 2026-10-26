package outofscope

import (
	"testing"

	"bbtool/internal/modules/probe"
)

func TestDetect_MicrosoftLoginExactHost(t *testing.T) {
	res := probe.Result{
		Host:     "sso.example.com",
		FinalURL: "https://login.microsoftonline.com/tenant-id-here/oauth2/authorize?client_id=abc",
		Title:    "Sign in to your account",
	}
	matched, reason := Detect(res)
	if !matched {
		t.Fatal("expected a match for a redirect landing on login.microsoftonline.com")
	}
	if reason == "" {
		t.Error("expected a non-empty reason")
	}
}

func TestDetect_MicrosoftB2CTenantSuffix(t *testing.T) {
	res := probe.Result{
		Host:     "auth.example.com",
		FinalURL: "https://contoso.b2clogin.com/contoso.onmicrosoft.com/oauth2/v2.0/authorize",
		Title:    "Sign in",
	}
	matched, _ := Detect(res)
	if !matched {
		t.Fatal("expected a match for a *.b2clogin.com tenant domain")
	}
}

// TestDetectByHostname_CPanelServiceSubdomains locks in the exact
// leftmost-label list requested by the user (cpcontacts./webdisk./
// cpcalendars./cpanel./webmail./outmail./out./smtp./mailbox./mail./
// imap./pop./pop3./mx.), matched by EXACT label equality, not a
// prefix/substring scan.
func TestDetectByHostname_CPanelServiceSubdomains(t *testing.T) {
	cases := []string{
		"cpanel.example.com", "webmail.example.com", "webdisk.example.com",
		"cpcalendars.example.com", "cpcontacts.example.com", "out.example.com",
		"outmail.example.com", "smtp.example.com", "mailbox.example.com",
		"mail.example.com", "imap.example.com", "pop.example.com",
		"pop3.example.com", "mx.example.com",
		"CPANEL.example.com", // case-insensitive
	}
	for _, host := range cases {
		t.Run(host, func(t *testing.T) {
			matched, reason := DetectByHostname(host)
			if !matched {
				t.Errorf("expected %q to match a cPanel-service/mail-infrastructure subdomain", host)
			}
			if reason == "" {
				t.Error("expected a non-empty reason")
			}
		})
	}
}

// TestDetectByHostname_NoFalsePositiveOnSimilarLookingRealSubdomains
// locks in the exact-label-match requirement: a real, custom
// application subdomain that merely happens to share a short prefix
// with one of the blocked names (e.g. "outreach", "webmailapp") must
// NEVER be caught by this -- only an exact leftmost-label match counts.
func TestDetectByHostname_NoFalsePositiveOnSimilarLookingRealSubdomains(t *testing.T) {
	cases := []string{
		"outreach.example.com", "outlet.example.com", "webmailapp.example.com",
		"cpanelapp.example.com", "smtpclient.example.com", "app.example.com",
		"www.example.com", "api.example.com",
	}
	for _, host := range cases {
		t.Run(host, func(t *testing.T) {
			if matched, reason := DetectByHostname(host); matched {
				t.Errorf("expected %q NOT to match (a real, unrelated subdomain), got reason: %q", host, reason)
			}
		})
	}
}

// TestDetectByHostname_MailPrefixNoLongerFalsePositives locks in the
// fix for a real bug: DetectByHostname used to skip ANY label merely
// starting with "mail" (strings.HasPrefix), which wrongly caught real,
// distinct third-party mail-service application subdomains like
// "mailchimp."/"mailgun."/"mailer."/"mailroom."/"maildev." purely
// because they share a prefix with "mail" -- these are plausible real
// application hosts (or at least not cPanel/hosting-provider mail
// infrastructure this package exists to skip) and must never be
// silently excluded from active testing. Only an EXACT label match
// (e.g. "mail.", "webmail.") is still skipped.
func TestDetectByHostname_MailPrefixNoLongerFalsePositives(t *testing.T) {
	noLongerSkipped := []string{
		"mailchimp.example.com", "mailgun.example.com",
		"mailer.example.com", "mailroom.example.com", "maildev.example.com",
	}
	for _, host := range noLongerSkipped {
		t.Run(host, func(t *testing.T) {
			if matched, reason := DetectByHostname(host); matched {
				t.Errorf("expected %q NOT to match (a real subdomain merely sharing the \"mail\" prefix), got reason: %q", host, reason)
			}
		})
	}

	stillSkipped := []string{"mail.example.com", "webmail.example.com"}
	for _, host := range stillSkipped {
		t.Run(host, func(t *testing.T) {
			if matched, _ := DetectByHostname(host); !matched {
				t.Errorf("expected %q to still match (exact \"mail\"/\"webmail\" label)", host)
			}
		})
	}
}

func TestDetect_OnPremADFS(t *testing.T) {
	res := probe.Result{
		Host:     "sts.example.com",
		FinalURL: "https://sts.example.com/adfs/ls/?SAMLRequest=abc",
		Title:    "Sign In",
	}
	matched, reason := Detect(res)
	if !matched {
		t.Fatal("expected a match for an on-prem ADFS sign-in page")
	}
	if reason == "" {
		t.Error("expected a non-empty reason")
	}
}

func TestDetect_ADFSPathAloneWithoutSignInTitleDoesNotMatch(t *testing.T) {
	// The ADFS path alone, on a page that clearly isn't a login form
	// (e.g. an ADFS federation metadata endpoint), shouldn't be enough
	// -- avoids over-matching every /adfs/ path as a login page.
	res := probe.Result{
		Host:     "sts.example.com",
		FinalURL: "https://sts.example.com/adfs/ls/idpinitiatedsignon.aspx",
		Title:    "Federation Metadata",
	}
	matched, _ := Detect(res)
	if matched {
		t.Error("expected no match without a sign-in-shaped title")
	}
}

func TestDetect_CPanelLoginTitle(t *testing.T) {
	res := probe.Result{
		Host:     "mail.example.com",
		FinalURL: "https://mail.example.com:2083/",
		Title:    "cPanel Login",
	}
	matched, reason := Detect(res)
	if !matched {
		t.Fatal("expected a match for a cPanel login page title")
	}
	if reason == "" {
		t.Error("expected a non-empty reason")
	}
}

func TestDetect_CPanelSessionCookie(t *testing.T) {
	res := probe.Result{
		Host:     "server.example.com",
		FinalURL: "https://server.example.com/",
		Title:    "Untitled",
		Cookies:  []string{"cpsession=WHM0.abcdef123456; path=/; secure; HttpOnly"},
	}
	matched, _ := Detect(res)
	if !matched {
		t.Fatal("expected a match via the cpsession cookie even without a matching title")
	}
}

func TestDetect_PleskLoginTitle(t *testing.T) {
	res := probe.Result{
		Host:     "panel.example.com",
		FinalURL: "https://panel.example.com:8443/",
		Title:    "Home - Plesk Obsidian",
	}
	matched, _ := Detect(res)
	if !matched {
		t.Fatal("expected a match for a Plesk title")
	}
}

func TestDetect_WHMLoginTitle(t *testing.T) {
	res := probe.Result{FinalURL: "https://server.example.com:2087/", Title: "WHM Login"}
	matched, _ := Detect(res)
	if !matched {
		t.Fatal("expected a match for a WHM login title")
	}
}

func TestDetect_OtherHostingPanels(t *testing.T) {
	cases := []struct {
		name  string
		title string
	}{
		{"DirectAdmin", "DirectAdmin Login"},
		{"Webmin", "Webmin 2.1"},
		{"Virtualmin", "Virtualmin | System Information"},
		{"ISPConfig", "ISPConfig 3"},
		{"CyberPanel", "CyberPanel"},
		{"VestaCP", "Vesta Control Panel"},
		{"HestiaCP", "Hestia Control Panel"},
		{"CentOS Web Panel", "CentOS Web Panel"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matched, _ := Detect(probe.Result{Title: tc.title})
			if !matched {
				t.Errorf("expected a match for title %q", tc.title)
			}
		})
	}
}

func TestDetect_NoFalsePositiveOnOrdinaryApplicationTitle(t *testing.T) {
	cases := []string{
		"Welcome to Acme Corp",
		"Login - My Awesome App",
		"Dashboard",
		"",
		"Sign in",       // sign-in alone, no ADFS path, no Microsoft host -- must not match
		"Administrator", // generic word, not a real panel signature
	}
	for _, title := range cases {
		t.Run(title, func(t *testing.T) {
			matched, reason := Detect(probe.Result{
				Host:     "app.example.com",
				FinalURL: "https://app.example.com/login",
				Title:    title,
			})
			if matched {
				t.Errorf("expected no match for ordinary title %q, got reason: %s", title, reason)
			}
		})
	}
}

func TestDetect_NoFalsePositiveOnUnrelatedRedirectHost(t *testing.T) {
	// A redirect to some other, unrelated third-party host must not be
	// mistaken for a Microsoft identity host just because it also ends
	// up somewhere else -- only the specific curated Microsoft hosts/
	// suffixes should ever match.
	res := probe.Result{
		Host:     "shop.example.com",
		FinalURL: "https://checkout.stripe.com/pay/cs_test_abc",
		Title:    "Checkout",
	}
	matched, _ := Detect(res)
	if matched {
		t.Error("expected no match for an unrelated third-party redirect host")
	}
}

func TestDetect_NoFalsePositiveOnUnrelatedCookie(t *testing.T) {
	res := probe.Result{
		Title:   "My App",
		Cookies: []string{"session_id=abc123; path=/"},
	}
	matched, _ := Detect(res)
	if matched {
		t.Error("expected no match for an unrelated cookie name")
	}
}
