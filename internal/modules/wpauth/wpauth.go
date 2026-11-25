// Package wpauth self-registers a fresh, real WordPress account and
// escalates it to a genuine Contributor-or-higher session wherever the
// target's own configuration allows it -- built specifically so
// wpplugincve's catalog entries that are only reachable by an
// authenticated Contributor+/Author+ session (several real, disclosed
// Yoast SEO/Autoptimize CVEs this project's own scans keep matching
// but never auto-exploiting) can actually be exploited instead of
// silently left as "requires auth" notes forever.
//
// This deliberately draws a hard line the SAME way the rest of this
// project already does for authorization/escalation it can't safely
// construct: WordPress's own "New User Default Role" setting decides
// what role a self-registered account actually gets, and the
// overwhelming majority of real sites leave that at Subscriber (no
// edit_posts capability at all) -- which is NOT Contributor+, and
// there is no safe, generic, unauthenticated way to escalate a
// Subscriber into a Contributor without an admin's own action. This
// package never pretends otherwise: EnsureContributorSession always
// independently PROBES the resulting session's actual capability
// (can it reach the real post-editor at wp-admin/post-new.php, not
// just "did registration return 200") before ever reporting ok=true,
// and callers must treat ok=false as "this target's self-registration
// only yields Subscriber (or registration is closed/misconfigured
// entirely) -- there is nothing more to try here without an existing
// admin granting access", never as a reason to guess or escalate
// further on their own. This is the exact line the user drew
// themselves: register and exploit where Contributor/Author-level
// access is enough; leave anything that genuinely needs
// Administrator alone, the same as every Admin+-gated catalog entry
// already does.
//
// Reuses internal/modules/autoregister's own disposable-mailbox
// infrastructure (Mailinator, already verified live against its real
// public API) rather than duplicating it: WordPress's own modern
// registration flow never emails a plaintext password, only a
// password-RESET KEY link (wp-login.php?action=rp&key=...&login=...),
// which this package follows itself, the same way register.go's own
// Attempt already follows a generic confirmation link for other
// registration forms.
package wpauth

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/modules/autoregister"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

// Session is a real, live WordPress session this package registered
// and logged into -- Client already carries its auth cookies via its
// own cookie jar, so a caller just needs to reuse Client for every
// further request against the same siteRoot.
type Session struct {
	Client   *http.Client
	Username string
	Password string
	Email    string
	// CanEditPosts is the independently-probed result of actually
	// requesting wp-admin/post-new.php with this session -- the one
	// fact every caller needs before trusting this is really
	// Contributor+, not just "registration succeeded".
	CanEditPosts bool
}

func newClient(ctx context.Context) *http.Client {
	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(ctx, transport)
	return &http.Client{
		Timeout:   20 * time.Second,
		Transport: ratelimit.WrapTransport(ctx, transport),
		Jar:       jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			return nil // registration/login/reset all rely on following WordPress' own redirects
		},
	}
}

func fetch(ctx context.Context, client *http.Client, method, target string, form url.Values) (status int, body, rawReq string, err error) {
	var req *http.Request
	if form != nil {
		req, err = http.NewRequestWithContext(ctx, method, target, strings.NewReader(form.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	} else {
		req, err = http.NewRequestWithContext(ctx, method, target, nil)
	}
	if err != nil {
		return 0, "", "", err
	}
	req.Header.Set("User-Agent", "bbtool/0.1 (authorized-scan)")
	rawReq = rawreq.Capture(req)
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", rawReq, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	return resp.StatusCode, string(raw), rawReq, nil
}

// registrationClosedRe matches WordPress core's own fixed wording for
// "Settings > General > Membership: Anyone can register" being
// unchecked -- a real, stable string core has used for years, not a
// guess at plugin-specific phrasing.
var registrationClosedRe = regexp.MustCompile(`(?i)user registration is currently not allowed`)

// registrationFormPresentRe confirms the page actually rendered
// WordPress core's own registration form (not a themed 404, a
// redirect to a membership plugin's own different page, ...) --
// user_login and user_email are WordPress core's own fixed field
// names for this form, unchanged across every modern version.
var registrationFormPresentRe = regexp.MustCompile(`(?i)name=['"]user_login['"]`)

// registrationSucceededRe matches core's own confirmation wording
// ("Registration complete. Please check your email.") shown after a
// successful signup.
var registrationSucceededRe = regexp.MustCompile(`(?i)registration complete|check your e-?mail`)

func loginPageURL(siteRoot string) string { return strings.TrimRight(siteRoot, "/") + "/wp-login.php" }

// resetKeyLinkRe pulls key/login straight out of the password-reset
// link WordPress emails -- reading them from the link's own query
// string is more robust than re-parsing the reset-password PAGE's
// hidden form fields, and is exactly what a real user clicking the
// email link would have WordPress do for them anyway.
var resetKeyLinkRe = regexp.MustCompile(`action=rp&(?:amp;)?key=([^&]+)&(?:amp;)?login=([^&"'\s]+)`)

// EnsureContributorSession self-registers a fresh account on siteRoot
// (via WordPress core's own wp-login.php?action=register), completes
// its password-reset-key activation email, logs in, and independently
// probes whether the resulting session can actually reach the real
// post editor. ok is false whenever ANY step fails honestly --
// registration is closed, the confirmation email never arrived, or
// (most commonly on a real site) the account activates fine but only
// as a Subscriber with no edit_posts capability at all. See this
// package's own doc comment for why that last case is a deliberate,
// permanent stopping point, not a bug.
func EnsureContributorSession(ctx context.Context, siteRoot string, onEvent func(string)) (*Session, bool) {
	log := func(msg string) {
		if onEvent != nil {
			onEvent("wpauth: " + msg)
		}
	}
	client := newClient(ctx)
	siteRoot = strings.TrimRight(siteRoot, "/")
	registerURL := loginPageURL(siteRoot) + "?action=register"

	status, body, _, err := fetch(ctx, client, http.MethodGet, registerURL, nil)
	if err != nil || status != http.StatusOK {
		return nil, false
	}
	if registrationClosedRe.MatchString(body) || !registrationFormPresentRe.MatchString(body) {
		log("self-registration is closed on this site (or isn't WordPress core's own registration form) -- nothing to escalate to")
		return nil, false
	}

	localPart, email := autoregister.NewDisposableEmail()
	username := localPart
	log("registering a fresh account (" + email + ") via " + registerURL)
	regStatus, regBody, _, err := fetch(ctx, client, http.MethodPost, registerURL, url.Values{
		"user_login": {username}, "user_email": {email}, "wp-submit": {"Register"}, "redirect_to": {""},
	})
	if err != nil || regStatus != http.StatusOK || !registrationSucceededRe.MatchString(regBody) {
		log("registration submission wasn't accepted -- username/email may already exist, or a CAPTCHA/anti-spam plugin blocked it")
		return nil, false
	}

	log("waiting for WordPress' own password-reset-key email to " + email)
	_, emailBody, found := autoregister.PollForVerificationLink(ctx, client, localPart, func(msg string) { log(msg) })
	if !found {
		log("no activation email arrived within the polling window")
		return nil, false
	}
	m := resetKeyLinkRe.FindStringSubmatch(emailBody)
	if m == nil {
		log("the email arrived but didn't contain a recognizable wp-login.php?action=rp reset-key link -- not WordPress core's own new-user email shape")
		return nil, false
	}
	resetKey, resetLogin := m[1], m[2]

	password := wpAuthPassword()
	log("setting the account's password via WordPress' own reset-password handler")
	resetStatus, _, _, err := fetch(ctx, client, http.MethodPost, loginPageURL(siteRoot)+"?action=resetpass", url.Values{
		"pass1": {password}, "pass2": {password}, "rp_key": {resetKey}, "user_login": {resetLogin},
	})
	if err != nil || (resetStatus != http.StatusOK && resetStatus != http.StatusFound) {
		return nil, false
	}

	log("logging in as " + username)
	loginStatus, _, _, err := fetch(ctx, client, http.MethodPost, loginPageURL(siteRoot), url.Values{
		"log": {username}, "pwd": {password}, "wp-submit": {"Log In"},
		"redirect_to": {siteRoot + "/wp-admin/"}, "testcookie": {"1"},
	})
	if err != nil || (loginStatus != http.StatusOK && loginStatus != http.StatusFound) {
		return nil, false
	}
	if !hasWordPressAuthCookie(client, siteRoot) {
		log("login didn't actually establish a session (no wordpress_logged_in_* cookie) -- the account may need email re-verification this flow didn't anticipate")
		return nil, false
	}

	canEditPosts := probeCanEditPosts(ctx, client, siteRoot)
	if canEditPosts {
		log("confirmed: this account can reach the real post editor (Contributor-or-higher capability)")
	} else {
		log("this account logged in successfully but cannot reach the post editor -- this site's own default role for new registrations is Subscriber (or lower), not Contributor+; nothing further to escalate to without an existing admin granting access")
	}

	return &Session{Client: client, Username: username, Password: password, Email: email, CanEditPosts: canEditPosts}, canEditPosts
}

func wpAuthPassword() string {
	// Same complexity shape as autoregister's own randomPassword
	// (upper+lower+digit+symbol+length), generated independently here
	// since this package has no reason to import register.go's
	// unexported helper for four fixed characters.
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "Bb1!" + hex.EncodeToString(b)
}

// hasWordPressAuthCookie reports whether client's cookie jar now holds
// WordPress core's own fixed-prefix auth cookie for siteRoot --
// wordpress_logged_in_<hash> is set on every successful login
// regardless of WordPress version/theme/plugins, so this is a stable,
// core-level signal rather than anything page-content-based.
func hasWordPressAuthCookie(client *http.Client, siteRoot string) bool {
	u, err := url.Parse(siteRoot)
	if err != nil || client.Jar == nil {
		return false
	}
	for _, c := range client.Jar.Cookies(u) {
		if strings.HasPrefix(c.Name, "wordpress_logged_in_") {
			return true
		}
	}
	return false
}

// postEditorMarkerRe matches either the classic editor's own title
// input or the block editor's own root -- whichever this site/version
// renders, both are ONLY ever present on a genuinely-authorized
// post-new.php response, never on a permission-denied/redirect
// response.
var postEditorMarkerRe = regexp.MustCompile(`(?i)id=['"]title['"]|id=['"]post-title-0['"]|block-editor__container`)

// probeCanEditPosts independently confirms the session can actually
// reach wp-admin/post-new.php (the real post editor) -- the one WP
// core capability ("edit_posts") that separates Subscriber from
// Contributor-and-above, checked by content, not status code alone (a
// permission-denied page can still return HTTP 200 with WordPress'
// own "Sorry, you are not allowed..." wording).
func probeCanEditPosts(ctx context.Context, client *http.Client, siteRoot string) bool {
	status, body, _, err := fetch(ctx, client, http.MethodGet, siteRoot+"/wp-admin/post-new.php", nil)
	if err != nil || status != http.StatusOK {
		return false
	}
	if strings.Contains(strings.ToLower(body), "sorry, you are not allowed") {
		return false
	}
	return postEditorMarkerRe.MatchString(body)
}
