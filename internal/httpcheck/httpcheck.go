// Package httpcheck holds the false-positive-avoidance logic shared by
// every "does this path actually exist" checker in bbtool (curated
// sensitive-file checks, certificate/key checks, and the tech-aware
// fuzzer): a soft-404 baseline against a random nonexistent path, and a
// cross-path content-signature comparison that catches a WAF/CDN rule
// returning one identical block page for many different-looking paths.
package httpcheck

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"bbtool/internal/rawreq"
)

// Baseline is the response to a near-certainly-nonexistent random path,
// used to detect soft-404s (apps that return 200 for everything).
type Baseline struct {
	Status int
	Length int
	Body   string
}

// CompareCap is the body-read cap EVERY fetch whose result will ever be
// compared (via ResemblesBaseline/LooksPresentAgainstBaselines/
// bodiesResemble) against another fetch's result must use -- on both
// sides of the comparison, not just one. This package's own
// FetchPath/FetchPathDetailed (and therefore FetchBaseline/
// FetchShortBaseline) already use it; a caller that captures its OWN
// response body with a hand-rolled io.LimitReader instead of calling
// into this package MUST use this exact same constant for that read.
//
// Found live (2026-10-05, pos.eightsleep.com): forbiddenbypass.go
// captured its own candidate responses with a 32KB cap but compared
// them against a baseline this package fetched with what was then a
// 16KB cap. That target's real homepage/SPA-catchall page is ~19KB --
// comfortably past 16KB, comfortably under 32KB -- so the baseline
// came back truncated while the candidate didn't, the two no longer
// "resembled" each other on length, and 5 different soft-404-page hits
// got misreported as confirmed 403-bypasses. The same mismatched-cap
// shape was separately found, live-auditing the rest of the codebase
// for this exact class right after, in
// internal/modules/deserialization/jbossinvoker.go (8KB vs this
// package's then-16KB) and internal/modules/wpplugincve/catalog.go
// (64KB vs 16KB) -- both fixed the same way, by switching their own
// read to this constant, the same day. This constant (and the shared
// SoftCatchAllHandler test fixture below) exist so this bug class gets
// fixed ONCE, structurally, instead of being rediscovered and manually
// patched module-by-module forever: any FUTURE module that fetches its
// own comparison-side response must use CompareCap, and its test
// should exercise SoftCatchAllHandler to prove it does.
const CompareCap = 32 * 1024

// FetchBaseline requests a random nonexistent path under baseURL.
func FetchBaseline(ctx context.Context, client *http.Client, baseURL string) Baseline {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	randPath := "/bbtool-nonexistent-" + hex.EncodeToString(b)
	status, length, body, _ := FetchPath(ctx, client, baseURL+randPath)
	return Baseline{Status: status, Length: length, Body: body}
}

// shortRandomWord letters is deliberately small-alphabet/lowercase-only
// (unlike the hex+prefix shape FetchBaseline uses) to resemble a real
// wordlist entry's shape, not a machine-generated token.
const shortRandomWordLetters = "abcdefghijklmnopqrstuvwxyz"

// FetchShortBaseline requests a random nonexistent path shaped like a
// short wordlist entry (a handful of lowercase letters, no long hex
// prefix) rather than FetchBaseline's long random-hex path. Found live
// (2026-09-18, gdc-tech.com's calcium/curry subdomains): a generic
// catch-all backend's "not found" response size varies with the
// requested path in some way that makes a long ~34-character probe
// path resemble nothing like a short 2-4 character wordlist candidate
// (/css, /h, /m, /t), so FetchBaseline's own probe alone let every one
// of those through as a false "genuinely present" hit. Callers should
// add this alongside FetchBaseline in their baselines slice, not use
// it as a replacement -- either shape of soft-404 page can appear on
// its own on a different target.
func FetchShortBaseline(ctx context.Context, client *http.Client, baseURL string) Baseline {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	word := make([]byte, len(b))
	for i, v := range b {
		word[i] = shortRandomWordLetters[int(v)%len(shortRandomWordLetters)]
	}
	status, length, body, _ := FetchPath(ctx, client, baseURL+"/"+string(word))
	return Baseline{Status: status, Length: length, Body: body}
}

// FetchPath GETs url and returns its status, body length, a
// (size-limited) copy of the body for signature/content comparison,
// and the exact raw HTTP/1.1 request sent -- so a caller that turns
// this into a Finding can offer it for replay (e.g. Burp Repeater)
// without needing to reconstruct the request itself.
func FetchPath(ctx context.Context, client *http.Client, url string) (status, length int, body string, rawReq string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, 0, "", ""
	}
	req.Header.Set("User-Agent", "bbtool/0.1 (authorized-scan)")

	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, "", ""
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, CompareCap))
	return resp.StatusCode, len(raw), string(raw), rawreq.Capture(req)
}

// FetchResult is FetchPathDetailed's return value.
type FetchResult struct {
	Status   int
	Length   int
	Body     string
	RawReq   string
	FinalURL string // the URL actually landed on after following any redirects -- "" only on a request-build/network failure
}

// FetchPathDetailed is FetchPath plus the URL actually landed on after
// following any redirects -- lets a caller notice "this candidate got
// silently redirected somewhere else entirely" (see
// LooksLikeUnrelatedLoginRedirect) separately from "the final page's
// status/length happens to look like it exists." FetchPath itself stays
// a thin wrapper around this rather than the two duplicating request/
// response handling, so every existing caller that only needs
// status/length/body/rawReq is unaffected.
func FetchPathDetailed(ctx context.Context, client *http.Client, pageURL string) FetchResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
	if err != nil {
		return FetchResult{}
	}
	req.Header.Set("User-Agent", "bbtool/0.1 (authorized-scan)")

	resp, err := client.Do(req)
	if err != nil {
		return FetchResult{}
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, CompareCap))
	finalURL := pageURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	return FetchResult{
		Status: resp.StatusCode, Length: len(raw), Body: string(raw),
		RawReq: rawreq.Capture(req), FinalURL: finalURL,
	}
}

// loginPathSegmentRe matches a path segment that's unambiguously
// login/auth-shaped -- the exact same pattern already trusted elsewhere
// in this codebase (internal/scan/sessioncookie.go's identical regex,
// used there to detect an authenticated session dying mid-scan)
// reused here for the opposite purpose: recognizing when a candidate's
// OWN requested path is itself meant to reach a login page (landing on
// one is then the expected, worth-reporting result) versus when it
// clearly isn't (landing on one anyway is noise from an unrelated
// redirect, not a genuine finding).
var loginPathSegmentRe = regexp.MustCompile(`(?i)(?:^|[/_-])(log[_-]?in|sign[_-]?in|sso|auth(?:entication)?)(?:[/_.-]|$|\?)`)

// loginFormFieldRe matches a real HTML password input -- the same
// signal sessioncookie.go's passwordFieldRe already uses to recognize
// an actual login form, not just a page that mentions the word.
var loginFormFieldRe = regexp.MustCompile(`(?i)<input[^>]+type=["']?password["']?`)

// LooksLikeUnrelatedLoginRedirect reports whether a candidate path that
// has NOTHING to do with login/authentication by name (requestedURL's
// own path doesn't look login-shaped) was, after following any
// redirects, silently bounced to a DIFFERENT URL that renders a real
// login form -- a signal LooksPresentAgainstBaselines' own baseline
// comparison structurally cannot catch on its own, since it requires
// the candidate's and the baseline's status codes to match, and a
// baseline probe (a random nonexistent path) commonly gets a clean 404
// with no redirect at all while a path an auth-gate happens to
// recognize gets 302'd into a 200 login wall -- two different status
// codes the whole comparison never even engages for.
//
// Found live (2026-09-22, auth.mygreenlab.org -- a FusionAuth-hosted
// OAuth2/OIDC portal): 32+ completely unrelated fuzzed/curated paths
// (.env, .git, .bashrc, .htaccess, ...) all funneled through a 302 to
// /admin/login and then an OAuth2 /oauth2/authorize hop, landing on the
// exact same login form every time -- each reported as its own
// distinct "reachable path" finding. Deliberately narrower than a
// blanket "any password field means reject": a candidate that's ITSELF
// login-shaped (a wordlist's own "login"/"wp-login.php" entry, say)
// landing on a login form is the genuinely interesting result worth
// reporting; only an unrelated path being silently redirected there
// is noise. Also requires an actual redirect to have happened
// (finalURL != requestedURL) -- a real, distinct static page that
// happens to directly serve password-field-shaped content AT the
// exact requested path (no redirect involved) is never suppressed by
// this check.
func LooksLikeUnrelatedLoginRedirect(requestedURL, finalURL, body string) bool {
	if finalURL == "" || finalURL == requestedURL {
		return false // no redirect happened -- whatever this content is, it's what was actually asked for
	}
	if PathIsLoginShaped(requestedURL) {
		return false // the candidate itself is login-shaped -- landing on a login form is expected/interesting
	}
	return loginFormFieldRe.MatchString(body)
}

// PathIsLoginShaped reports whether rawURL's own path is unambiguously
// login/auth-shaped (/login, /sign-in, /sso, /authentication, ...) --
// the carve-out LooksLikeUnrelatedLoginRedirect and RedirectedAway's
// callers use to keep a candidate that is ITSELF meant to reach a login
// page: landing on (or being redirected to) a login page is then the
// expected, genuinely interesting result, not noise.
func PathIsLoginShaped(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return loginPathSegmentRe.MatchString(u.Path)
}

// RedirectedAway reports whether a probe for requestedURL was, after
// following redirects, served from a DIFFERENT location than it asked for
// -- a different host, or a different path (ignoring a trailing-slash
// difference and an http->https scheme upgrade on the same host+path).
//
// For content-discovery probers (fuzz, sensitive-file / certificate
// checks) a redirect to somewhere else means the path does not serve its
// own content at all: the server is bouncing the request to a catch-all
// landing page, and following that redirect and then trusting the final
// 200's status/length is exactly what turns a blanket redirect into
// thousands of bogus "reachable path" hits. Confirmed live 2026-11-17 (a
// full amazon.fr scan): every subdomain 301'd EVERY path -- /.env,
// /actuator/health, and a random nonexistent path alike -- to
// www.amazon.fr/<section>, and the followed 200 homepage was filed as
// 2031 bogus reachable-path hits plus two HIGH "exposed .env file"
// findings. This is deliberately broader than
// LooksLikeUnrelatedLoginRedirect, which only caught the subset that
// happened to land on a login form: this catches ANY off-path/off-host
// bounce. A genuine directory redirect (/admin -> /admin/) and a plain
// http->https scheme upgrade on the same path are NOT flagged. Callers
// that want to still report a candidate which is ITSELF login-shaped
// (/login redirecting to a canonical login URL is the interesting
// result) gate this with PathIsLoginShaped, the same carve-out the login
// check makes.
func RedirectedAway(requestedURL, finalURL string) bool {
	if finalURL == "" || finalURL == requestedURL {
		return false // no redirect happened -- this is what was actually asked for
	}
	req, err1 := url.Parse(requestedURL)
	fin, err2 := url.Parse(finalURL)
	if err1 != nil || err2 != nil {
		return false // can't parse one of them -- don't suppress on a guess
	}
	if !strings.EqualFold(req.Host, fin.Host) {
		return true // bounced to a different host entirely
	}
	return strings.TrimRight(req.Path, "/") != strings.TrimRight(fin.Path, "/")
}

// LooksPresent applies a conservative "is this really there" heuristic:
// the path must return a success/interesting status, must not look like
// the site's generic soft-404 page, and must not be empty. This is only
// a first filter -- callers should additionally drop results that share
// their exact signature with another checked path on the same host
// (see ContentSignature), which catches WAF block pages this baseline
// comparison alone cannot.
func LooksPresent(status, length int, body string, baseline Baseline) bool {
	return LooksPresentAgainstBaselines(status, length, body, baseline)
}

// LooksPresentAgainstBaselines is LooksPresent generalized to check
// against MULTIPLE candidate soft-404 baselines, not just one -- found
// live (2026-09-08, 1stopinstruction-statging.24livehost.com): some
// targets serve a COMPLETELY DIFFERENT generic "not found" page
// depending on the requested path's file extension (a static-asset
// middleware's own catch-all for .json/.html/.txt-shaped paths,
// distinct from an SPA's client-side-routing shell fallback for an
// extensionless path) -- confirmed live, a random extensionless path
// returned a 6KB SPA shell while a random ".json" path returned a
// COMPLETELY DIFFERENT ~25KB generic page. A single extensionless
// baseline never captures that second shape, so every curated
// .json/.html/.txt-suffixed sensitive-path check (swagger.json,
// package.json, requirements.txt, ...) misread that generic page as
// real, distinct content. A candidate resembling ANY given baseline is
// treated as absent.
func LooksPresentAgainstBaselines(status, length int, body string, baselines ...Baseline) bool {
	if length == 0 {
		return false
	}
	switch {
	case status == 200, status == 401, status == 403:
		// fall through to soft-404 comparison
	default:
		return false
	}

	// Folded in here (2026-09-18) rather than left for each caller to
	// remember separately: fuzz.go was never calling either check
	// despite httpcheck existing specifically to be the ONE shared
	// gate every "does this path actually exist" prober uses -- a
	// WAF/app block page or a meta-refresh/JS-redirect interstitial
	// both commonly come back as status 200 with substantial, distinct-
	// looking (i.e. not soft-404-shaped) content, so neither the
	// baseline comparison below nor a naive length check ever catches
	// them on their own.
	if LooksLikeBlockPage(body) || LooksLikeClientRedirect(body) {
		return false
	}

	for _, baseline := range baselines {
		if baseline.Status == status && ResemblesBaseline(length, body, baseline) {
			return false
		}
	}
	return true
}

// FetchExtensionBaseline requests a random nonexistent path sharing
// candidatePath's own file extension (if it has one) under baseURL --
// see LooksPresentAgainstBaselines' doc comment for why this is a
// necessary SEPARATE baseline from FetchBaseline's extensionless one.
// ok is false when candidatePath has no extension, since there's
// nothing meaningfully different to test for that case.
func FetchExtensionBaseline(ctx context.Context, client *http.Client, baseURL, candidatePath string) (baseline Baseline, ok bool) {
	ext := path.Ext(candidatePath)
	if ext == "" {
		return Baseline{}, false
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	randPath := "/bbtool-nonexistent-" + hex.EncodeToString(b) + ext
	status, length, body, _ := FetchPath(ctx, client, baseURL+randPath)
	return Baseline{Status: status, Length: length, Body: body}, true
}

// ResemblesBaseline reports whether a response's length/body closely
// matches baseline's -- the same soft-404/catch-all signature check
// LooksPresent applies. Exposed standalone (rather than folded only
// into LooksPresent) for a caller like a 403-bypass prober that needs
// to compare a response against baseline regardless of whether the two
// share the same status code -- e.g. a bypassed request returning 200
// still needs to be checked against a baseline that itself happened to
// return 200 for a random path (an app that's a soft-404/catch-all
// behind a WAF rule that only blocks specific paths).
func ResemblesBaseline(length int, body string, baseline Baseline) bool {
	return bodiesResemble(length, body, len(baseline.Body), baseline.Body)
}

// bodiesResemble is the actual length/content tolerance ResemblesBaseline
// applies, factored out so GroupSimilarCounts below can apply the exact
// same tolerance PAIRWISE between checked paths, not just against one
// baseline. Two responses are treated as "the same page": either their
// lengths are within 10%+16 bytes of each other (the fuzzy band a
// template's own small unpredictable segments -- a CSRF token, a
// timestamp, the echoed request path itself -- fits inside, without
// needing to know what that segment is), or, failing that, their
// trimmed bodies are byte-identical.
func bodiesResemble(l1 int, b1 string, l2 int, b2 string) bool {
	base := l1
	if l2 > base {
		base = l2
	}
	diff := l1 - l2
	if diff < 0 {
		diff = -diff
	}
	if base > 0 && diff < base/10+16 {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(b1), strings.TrimSpace(b2))
}

// blockPageMarkers are body strings indicating a WAF/edge/app "access
// denied" block page rather than genuinely unrestricted content -- a
// block page commonly comes back with status 200 (many WAFs and
// app-level gates deliberately avoid a 401/403 status to not confirm
// they're blocking), so it passes right through a soft-404/homepage
// comparison and would otherwise be misread as real, distinct content.
// This is the same marker list middlewarebypass's looksRejected uses
// for the same reason, generalized so any prober comparing a candidate
// response against a baseline can reuse it.
var blockPageMarkers = []string{
	"request rejected", "the requested url was rejected", "your support id is",
	"access denied", "access is denied", "request blocked",
	"web application firewall", "security policy", "you don't have permission",
	"you do not have permission",
	// Cloudflare's own WAF/bot-management interstitial (title "Attention
	// Required! | Cloudflare", body "Sorry, you have been blocked") --
	// added after it was confirmed live (raincards.xyz, 2026-10-17) to
	// slip through every marker above: it's a 403 with ordinary-looking
	// HTML, no "access denied"/"blocked" phrasing this list already had,
	// and it only shows up on SOME requests to a payload shape (not
	// every request, and not necessarily the same shape every time),
	// which is exactly the pattern a boolean-blind diff oracle
	// (blindsqli/nosqli's own) reads as a genuine true/false split.
	"attention required! | cloudflare", "sorry, you have been blocked",
	"cf-error-details",
	// A raw HTTP-server-level protocol/framing-error page -- NOT a WAF
	// denial, but the exact same practical consequence for every caller
	// here: this body is not real, meaningful application content, so
	// a differential oracle (blindsqli/nosqli/ssrf's own) must not trust
	// it as a genuine true/false signal. Found live (2026-10-19, the
	// real Intigriti "Halloween Store" challenge): under bbtool's own
	// concurrent request load, a connection-reuse desync on the
	// target's backend (a Python http.server-family app) let one
	// request's own leftover body bytes bleed into the START of the
	// NEXT request sent over the same kept-alive connection -- e.g. a
	// GET's request line arriving as literal garbage like
	// `{"email":"x@y.com"}GET`, which the server's own default
	// BaseHTTPRequestHandler error template (the exact text matched
	// here) correctly rejects as an "unsupported method" from ITS point
	// of view. blindsqli's boolean-oracle read this 501 (appearing only
	// for SOME concurrent requests, never a stable/reproducible subset)
	// as a genuine TRUE-vs-FALSE content split and "extracted" a
	// garbage database-version string from pure connection noise, not
	// real SQL injection. "error code explanation" is Python's
	// http.server default error page's own fixed, distinctive wording
	// -- a widely-used template (any lightweight Python backend/dev
	// server using BaseHTTPRequestHandler's own default error handling,
	// not just this one target), so this guard applies generically
	// wherever that same connection-desync noise class can occur, not
	// just this one site.
	"error code explanation",
}

// LooksLikeBlockPage reports whether body reads like a WAF/edge/app
// denial page rather than genuinely unrestricted content.
func LooksLikeBlockPage(body string) bool {
	lower := strings.ToLower(body)
	for _, m := range blockPageMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// clientRedirectMarkers catch a server-rendered "redirecting..."
// interstitial: a raw HTTP fetch (no JS engine) sees status 200 with
// distinct-looking content that resembles neither a soft-404 page nor
// the real homepage, so it passes every other check here -- but a real
// browser opening the same URL never sees that content at all, because
// a meta-refresh or inline redirect script bounces it straight to
// wherever the page names (very often back to the homepage or a login
// page) before a person can look at it. That's the same "not actually
// unblocked content" false positive LooksLikeBlockPage exists for, just
// shaped as a redirect instead of a denial page.
var clientRedirectMarkers = []string{
	`http-equiv="refresh"`, `http-equiv='refresh'`, "http-equiv=refresh",
	"window.location.href", "window.location.replace(", "window.location.assign(",
	"document.location.href", "document.location.replace(",
	"top.location.href", "top.location.replace(",
}

// bareLocationAssignment catches "window.location = ...", "document.
// location=...", etc. (an assignment rather than a .href/.replace(
// call) -- kept as a separate regex rather than another literal marker
// since the whitespace around "=" varies.
var bareLocationAssignment = regexp.MustCompile(`(window|document|top|self)\.location\s*=[^=]`)

// LooksLikeClientRedirect reports whether body is a redirect wrapper --
// a meta-refresh tag or an inline script that immediately navigates
// the browser elsewhere -- rather than genuinely reachable content. A
// real, substantial page occasionally contains a location assignment
// somewhere deep in application JS, but a raw server-rendered redirect
// interstitial (the shape this exists to catch) is what a browser
// opening the URL will actually show, regardless of what else the
// fetched bytes contain.
func LooksLikeClientRedirect(body string) bool {
	lower := strings.ToLower(body)
	for _, m := range clientRedirectMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return bareLocationAssignment.MatchString(lower)
}

// commonPrefixLen/commonSuffixLen return how many leading/trailing
// bytes two strings share -- used by sharesTemplateWith to locate
// "the same page, with one contiguous stretch of embedded per-request
// content" without needing to know what that stretch is or where it
// sits.
func commonPrefixLen(a, b string) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	i := 0
	for i < n && a[i] == b[i] {
		i++
	}
	return i
}

func commonSuffixLen(a, b string) int {
	na, nb := len(a), len(b)
	i := 0
	for i < na && i < nb && a[na-1-i] == b[nb-1-i] {
		i++
	}
	return i
}

// sharesTemplateWith reports whether two responses are genuinely the
// same underlying page (a shared login wall, WAF/CDN block page,
// custom "not found" page, or SPA client-side-routing shell) rather
// than two distinct pages that merely happen to be similar-length --
// NOT a length-tolerance check on its own (a length-only "within X%"
// test was tried and immediately over-merged: several curated
// sensitive-path checks return short, completely unrelated bodies --
// e.g. a phpinfo() page, an Apache server-status page, and a Spring
// actuator/env JSON blob -- that coincidentally land within a few
// bytes of each other purely by chance, which a length-only check
// wrongly treated as one shared template and silently dropped all of
// them). Instead this requires the two bodies' common leading +
// trailing byte runs to cover most of the shorter body -- true for
// "the same template with one contiguous embedded value (a CSRF
// token, a timestamp, the echoed request path) changed somewhere in
// the middle", false for two bodies that are simply unrelated content
// of similar size (which share close to no meaningful prefix/suffix
// at all).
const sharedTemplateCoverage = 0.7

// minDistinctMiddleBytes/middleOwnCoverage guard against the pure
// prefix+suffix-coverage rule above over-merging on a heavily templated
// CMS site: two genuinely DISTINCT, real pages that happen to share a
// large common header+footer (nav chrome, site footer) can clear
// sharedTemplateCoverage purely from that shared boilerplate even
// though the actual per-page content sitting between the prefix and
// suffix is completely different. Below minDistinctMiddleBytes there's
// too little left over to reliably tell "a genuinely different page"
// apart from "the same template with one small embedded value (a CSRF
// token, a timestamp, an echoed path) changed", so that short-middle
// case is left to the outer coverage check alone, same as before this
// fix. At or above it, the two middles must themselves share at least
// middleOwnCoverage of their own prefix+suffix -- true for "the same
// middle template with one embedded value swapped", false for two
// middles that are simply different real content.
const minDistinctMiddleBytes = 40
const middleOwnCoverage = 0.3

// minReliableShorterBodyBytes guards the OUTER prefix+suffix-coverage
// check below against a different pathological case than
// minDistinctMiddleBytes handles: when the SHORTER body itself is tiny
// (an empty-ish API response like "{}", "[]", "null"), its first and
// last byte alone can trivially "cover" 100% of it purely by
// coincidence against almost ANY other body -- nearly every JSON
// response starts with '{' and ends with '}' regardless of actual
// content. Below this floor, the raw lengths themselves must also be
// reasonably close (the same sharedTemplateCoverage bar, applied to
// length instead of byte-overlap) before the coverage math below is
// trusted at all. Found live (2026-10-12, a real Juice Shop account-
// enumeration oracle): a 145-byte real security-question JSON object
// compared against "{}" for a nonexistent account -- a genuine,
// reportable enumeration finding -- was silently judged "the same
// template" by the un-guarded coverage math alone, purely because both
// bodies merely start with '{' and end with '}'.
const minReliableShorterBodyBytes = 40

func sharesTemplateWith(l1 int, b1 string, l2 int, b2 string) bool {
	if strings.EqualFold(strings.TrimSpace(b1), strings.TrimSpace(b2)) {
		return true
	}
	shorter := l1
	if l2 < shorter {
		shorter = l2
	}
	if shorter == 0 {
		return false
	}
	if shorter < minReliableShorterBodyBytes {
		larger := l1
		if l2 > larger {
			larger = l2
		}
		if float64(shorter)/float64(larger) < sharedTemplateCoverage {
			return false
		}
	}
	prefixLen := commonPrefixLen(b1, b2)
	suffixLen := commonSuffixLen(b1, b2)
	covered := prefixLen + suffixLen
	if covered > shorter {
		covered = shorter
	}
	if float64(covered) < sharedTemplateCoverage*float64(shorter) {
		return false
	}
	return !middlesLookGenuinelyDistinct(middleSlice(b1, prefixLen, suffixLen), middleSlice(b2, prefixLen, suffixLen))
}

// middleSlice returns the portion of b NOT covered by the outer
// prefix/suffix match -- "" if prefixLen/suffixLen (computed against
// the OTHER body too) overrun b's own length, which happens when b is
// the shorter of the two bodies being compared.
func middleSlice(b string, prefixLen, suffixLen int) string {
	end := len(b) - suffixLen
	if end < prefixLen {
		return ""
	}
	return b[prefixLen:end]
}

func middlesLookGenuinelyDistinct(mid1, mid2 string) bool {
	if len(mid1) < minDistinctMiddleBytes || len(mid2) < minDistinctMiddleBytes {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(mid1), strings.TrimSpace(mid2)) {
		return false
	}
	shorter := len(mid1)
	if len(mid2) < shorter {
		shorter = len(mid2)
	}
	covered := commonPrefixLen(mid1, mid2) + commonSuffixLen(mid1, mid2)
	if covered > shorter {
		covered = shorter
	}
	return float64(covered) < middleOwnCoverage*float64(shorter)
}

// GroupSimilarCounts clusters checked paths whose responses are
// genuinely the same underlying page (see sharesTemplateWith) and
// returns, for each index into lengths/bodies, how many entries
// landed in its cluster -- so a caller can drop any result whose own
// count is >= 2 as a shared page rather than genuinely distinct
// content.
//
// This replaces an earlier exact-byte-hash comparison (ContentSignature/
// SharedSignatureCounts), which missed exactly this case: found live
// (2026-09-19, gdc-tech.com's root domain), a single wildcard SPA-shell
// route returned the SAME >16KB page for 838 of 870 fuzzed candidate
// paths -- each response truncated to FetchPath's identical 16384-byte
// read limit (so even a plain length comparison couldn't tell them
// apart) but differing by a few bytes of embedded per-request content
// (the requested path itself, echoed back near the top of the page),
// which made every single one hash to a DIFFERENT exact signature and
// silently let all 838 through as "genuinely distinct" hits.
//
// Union-find over pairwise sharesTemplateWith comparisons: O(n^2) in
// the number of PASSED-baseline hits for one host (not the full
// candidate wordlist) -- cheap enough at the scale a single host's
// real hit count reaches even on a badly-behaved wildcard target (the
// count this runs against is gated by fuzz's own wildcard circuit
// breaker long before it could reach wordlist-sized n).
func GroupSimilarCounts(lengths []int, bodies []string) []int {
	n := len(lengths)
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			ri, rj := find(i), find(j)
			if ri == rj {
				continue
			}
			if sharesTemplateWith(lengths[i], bodies[i], lengths[j], bodies[j]) {
				parent[ri] = rj
			}
		}
	}
	clusterSize := make(map[int]int, n)
	roots := make([]int, n)
	for i := range roots {
		r := find(i)
		roots[i] = r
		clusterSize[r]++
	}
	counts := make([]int, n)
	for i, r := range roots {
		counts[i] = clusterSize[r]
	}
	return counts
}
