// Package nuclei wraps the `nuclei` binary to run template-based
// vulnerability scanning against already-confirmed live hosts.
package nuclei

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"bbtool/internal/httpproxy"
)

// ErrNotInstalled is returned when the nuclei binary isn't on PATH.
var ErrNotInstalled = fmt.Errorf("nuclei: binary not found on PATH")

// Available reports whether the nuclei binary is installed.
func Available() bool {
	_, err := exec.LookPath("nuclei")
	return err == nil
}

var interactshServer, interactshToken string

// ConfigureInteractsh points nuclei's OOB detection at a self-hosted
// interactsh server instead of its own public default rotation
// (oast.pro/oast.live/...) -- useful when those defaults are
// unreachable from this network (see CheckInteractshConnectivity) or
// when a private server is simply preferred. token is optional, for a
// server that requires authentication.
func ConfigureInteractsh(server, token string) {
	interactshServer = strings.TrimSpace(server)
	interactshToken = strings.TrimSpace(token)
}

// defaultInteractshServers mirrors nuclei's own default rotation (`nuclei
// -h`'s INTERACTSH section) -- the public servers it registers with for
// out-of-band (OOB) detection: every template tagged for blind SSRF,
// blind command injection, blind SSTI, etc. needs one of these
// reachable to report anything at all, silently producing zero
// findings for that whole template class otherwise.
var defaultInteractshServers = []string{"oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me"}

// CheckInteractshConnectivity reports whether at least one of nuclei's
// default public interactsh servers is reachable (a real TLS
// handshake, not just a DNS lookup) -- OOB-tagged templates need
// exactly this to ever produce a finding, and a network that resets
// these connections (a corporate/ISP firewall or DPI blocking known
// pentest-OOB domains, confirmed as the cause on at least one real
// network this was tested from) makes every OOB template silently
// report nothing, with no error anywhere in bbtool's own output --
// nuclei itself only mentions it in verbose (-v) stderr, which bbtool
// doesn't surface. detail names whichever server (if any) worked, or
// summarizes the failures.
func CheckInteractshConnectivity(ctx context.Context) (ok bool, detail string) {
	return checkTLSReachable(ctx, defaultInteractshServers)
}

// checkTLSReachable is CheckInteractshConnectivity's actual logic,
// taking the server list as a parameter so a test can point it at a
// local httptest TLS server instead of the real public ones. Each
// entry may be a bare host (":443" is assumed) or a "host:port" pair.
func checkTLSReachable(ctx context.Context, servers []string) (ok bool, detail string) {
	// InsecureSkipVerify is deliberate and harmless here: this check
	// only cares whether a TLS handshake completes at all (basic
	// network reachability), not whether the server's certificate
	// validates -- the same reasoning bbtool's other recon-only HTTP
	// clients already use.
	dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{InsecureSkipVerify: true}}
	var errs []string
	for _, hostport := range servers {
		addr := hostport
		if !strings.Contains(addr, ":") {
			addr += ":443"
		}
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err == nil {
			conn.Close()
			return true, hostport
		}
		errs = append(errs, hostport+": "+err.Error())
	}
	return false, strings.Join(errs, "; ")
}

// UpdateTemplates runs `nuclei -update-templates` once, best-effort --
// nuclei's own template corpus is a separate, independently-versioned
// download (github.com/projectdiscovery/nuclei-templates) that does
// NOT update itself just because the nuclei binary is up to date, and
// a stale local template cache can silently run an OLDER, weaker
// revision of a given CVE template than the one currently published
// upstream (found live: a real CVE-2022-0592 match that looked like a
// confirmed critical SQLi turned out to be exactly this -- the current
// real template requires four AND-combined conditions; a timing-only
// or otherwise weaker cached revision would explain a match the
// current template's own logic should never have produced). nuclei
// itself only actually re-downloads when a newer version exists, so
// this is normally fast; a failure here is logged, never fatal --
// scans still run against whatever templates are already cached.
func UpdateTemplates(ctx context.Context) error {
	if !Available() {
		return ErrNotInstalled
	}
	cmd := exec.CommandContext(ctx, "nuclei", "-update-templates", "-silent")
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nuclei -update-templates: %w [stderr: %s]", err, stderrBuf.String())
	}
	return nil
}

// Finding is a single nuclei template match, normalized from its JSONL
// output.
type Finding struct {
	TemplateID  string
	Name        string
	Severity    string // info, low, medium, high, critical, unknown
	Host        string
	MatchedAt   string
	RawRequest  string
	Description string
	// Exploited is always false straight out of this package -- see
	// runNuclei's own doc comment for why. bbtool's dedicated,
	// independently-verifying checks (sqlmap, reflectedxss,
	// cmdinjection's marker-echo, middlewarebypass.Confirm,
	// forbiddenbypass.Confirm, ...) are this project's actual source of
	// truth for "Exploited: true" on any specific vulnerability class;
	// a caller that recognizes a match as one of those classes should
	// re-verify through the real check (as scan.go's
	// isMiddlewareBypassMatch/isBlockedShapedNucleiMatch already do)
	// rather than trust this field.
	Exploited bool
}

type nucleiInfo struct {
	Name        string `json:"name"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

type nucleiResult struct {
	TemplateID string     `json:"template-id"`
	Info       nucleiInfo `json:"info"`
	Host       string     `json:"host"`
	MatchedAt  string     `json:"matched-at"`
	// Request is the exact raw request nuclei itself sent for this
	// match -- nuclei includes it in JSON/JSONL output by default
	// (-irr/-include-rr defaults to true; runNuclei never passes
	// -omit-raw), confirmed via a real local run before relying on it,
	// not assumed from nuclei's own docs alone. Only genuinely raw
	// HTTP/1.1 text for an http-protocol template match, though --
	// see httpShapedRawRequest's doc comment for why this needs
	// filtering before it reaches Finding.RawRequest.
	Request string `json:"request"`
}

// httpMethods are the methods a genuine raw HTTP/1.1 request line can
// start with -- used to recognize whether nuclei's own "request" field
// for a given match is actually HTTP text worth offering through
// "Send to Repeater" (which only ever replays HTTP), or something
// else entirely.
var httpMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "DELETE": true, "HEAD": true,
	"OPTIONS": true, "PATCH": true, "CONNECT": true, "TRACE": true,
}

// httpShapedRawRequest returns raw unchanged if it looks like a real
// HTTP/1.1 request (a recognized method as the first word of its first
// line), or "" otherwise. Found live: nuclei's "network" protocol
// templates (raw TCP, not HTTP -- e.g. pgsql-detect, which fingerprints
// a PostgreSQL server over its own wire protocol) still populate this
// same JSON "request" field, but with whatever non-HTTP bytes nuclei
// actually sent over the socket. Passed through uncritically, that
// non-HTTP text used to reach Finding.RawRequest and, downstream, the
// "Send to Repeater" button/API -- which then failed with a confusing
// "could not determine the target host/port from this finding's URL"
// (url.Parse on a bare "host:port" nuclei "network" matched-at string,
// with no scheme, has no Host at all) instead of the honest "no raw
// request was captured for this finding -- this check hasn't been
// wired up to capture one" every OTHER non-HTTP-request finding
// already gets. Filtering it out here, at the source, fixes both: no
// misleading Repeater button for a protocol Repeater can't replay
// anyway, and a correct, already-existing error message for the rare
// case something does try to use it.
func httpShapedRawRequest(raw string) string {
	firstLine, _, _ := strings.Cut(raw, "\r\n")
	firstLine, _, _ = strings.Cut(firstLine, "\n")
	method, _, ok := strings.Cut(strings.TrimSpace(firstLine), " ")
	if !ok || !httpMethods[strings.ToUpper(method)] {
		return ""
	}
	return raw
}

// Scan runs nuclei against targets (full URLs), invoking onFinding as
// each match streams in. Intrusive/DoS-tagged templates are excluded by
// default -- this is a passive/safe detection pass, not an exploitation
// tool. Scan blocks until both passes below finish or ctx is cancelled.
//
// This runs nuclei TWICE, not once -- confirmed by direct testing
// (comparing "Templates loaded for current scan" across flag
// combinations), not assumed: -dast is a mode switch, not an additive
// flag. Passing it REPLACES nuclei's default ~10,000-template
// signature/CVE/exposed-panel/misconfig/default-credential corpus with
// ONLY its much smaller DAST/fuzzing template set (a few hundred) --
// it does not run both. A single invocation with -dast (which is what
// this package used to do) was therefore never running the vast
// majority of nuclei's actual vulnerability coverage at all, just the
// payload-fuzzing slice of it. Running default mode and -dast mode as
// two separate passes is the only way to get both.
func Scan(ctx context.Context, targets []string, onFinding func(Finding)) error {
	if !Available() {
		return ErrNotInstalled
	}
	if len(targets) == 0 {
		return nil
	}

	tmp, err := os.CreateTemp("", "bbtool-nuclei-targets-*.txt")
	if err != nil {
		return fmt.Errorf("nuclei: creating target list: %w", err)
	}
	defer os.Remove(tmp.Name())
	for _, t := range targets {
		fmt.Fprintln(tmp, t)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("nuclei: writing target list: %w", err)
	}

	// Passes 1 and 2 run as two CONCURRENT nuclei processes rather than
	// sequentially -- each is a fully independent `exec.Command`
	// invocation (its own OS process, own stdout pipe, own nuclei-
	// internal state) reading the SAME read-only target file, so there
	// is no shared mutable state between them to race on. onFinding
	// (the one thing both goroutines call into) is already safe for
	// concurrent invocation: scan.go's own implementation of it
	// (internal/scan/scan.go, the sole caller of Scan) already
	// increments its match counter via atomic.AddInt32 and guards its
	// one shared map read with assetIDs.mu -- built that way already,
	// not changed for this. This roughly halves nuclei's own wall-clock
	// phase time; it does at the cost of roughly doubling peak resource
	// usage for that window (two concurrent -headless passes each
	// launch their own Chrome instance), an explicit, understood
	// tradeoff for the requested speedup, not a correctness risk.
	var wg sync.WaitGroup
	var err1, err2 error
	wg.Add(2)
	go func() {
		defer wg.Done()
		// Pass 1: nuclei's default template corpus -- CVEs, exposed
		// panels/files, default credentials, tech-specific
		// misconfigurations, etc. -headless is additive here (confirmed:
		// it only adds DOM-XSS/JS-rendered templates on top of the
		// default set, unlike -dast). -system-chrome makes it reuse the
		// machine's real installed Chrome instead of nuclei's own
		// separately-managed copy -- without it, found live, nuclei
		// happily launched a stale Chromium a completely different tool
		// (go-rod, for authcrawl) had auto-downloaded into its own cache
		// directory, rather than either downloading its own or using the
		// properly-installed browser. That specific leftover happened to
		// work here, but it's the exact same "silently auto-download/
		// launch an unmanaged Chromium" shape that once crashed this
		// whole server with an OOM (see authcrawl's own
		// launcher.LookPath() fix) -- this closes the same gap for
		// nuclei.
		err1 = runNuclei(ctx, tmp.Name(), []string{"-headless", "-system-chrome"}, onFinding)
	}()
	go func() {
		defer wg.Done()
		// Pass 2: the DAST/fuzzing template set -- real payload-based
		// detection for SQLi, XSS, SSTI, SSRF, XXE, command injection,
		// LFI/RFI, CRLF, open redirect, etc. against parameters actually
		// present in the target URLs. -fuzz-aggression low keeps payload
		// count/request volume conservative; -headless here additionally
		// unlocks the DAST set's own DOM-based fuzzing templates.
		//
		// Matches from THIS pass used to be marked Exploited: true
		// unconditionally, on the theory that a DAST template mutating a
		// real parameter and confirming via the response is inherently
		// "genuine active exploitation." That overclaims: several DAST
		// template classes (reflected-content checks in particular) rely
		// on exactly the same "payload text reappeared in the response"
		// signal this project's OWN cmdinjection/ssti packages were
		// found to false-positive on when that reappearance turns out to
		// be an unrelated/differently-encoded reflection rather than
		// proof something executed -- and nuclei's JSONL output gives no
		// reliable per-template way to tell a genuinely strong
		// confirmation (a reproduced time-based delay, a real OOB
		// callback) apart from a weaker one from here. So this pass
		// reports real, useful matches (severity/description intact) but
		// never marks them Exploited on its own; scan.go re-verifies
		// specific recognizable categories through this project's own
		// dedicated, independently-verifying checks (see
		// Finding.Exploited's doc comment) instead of trusting this
		// field.
		err2 = runNuclei(ctx, tmp.Name(), []string{"-dast", "-fuzz-aggression", "low", "-headless", "-system-chrome"}, onFinding)
	}()
	wg.Wait()

	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err1 != nil {
		return err1
	}
	return err2
}

// RunCVETemplate runs nuclei scoped to ONLY the official template
// whose own `id:` field is cveID (nuclei's own community template
// repo names every CVE template file/id after the CVE itself, e.g.
// "CVE-2020-25213") against a single target -- matched via nuclei's
// -id/-template-id flag, NOT -tags: confirmed by inspecting a real
// template file (CVE-2020-25213.yaml) that its `tags:` line is just
// generic categories (cve,cve2020,wordpress,rce,...), never the CVE ID
// itself, so a -tags-based lookup silently found nothing for every
// single CVE during real testing ("no templates provided for scan").
// The `id:` field, by contrast, reliably IS the exact CVE ID for every
// CVE template, and -id matches templates by that field directly.
// Unlike Scan's own two passes -- which
// deliberately exclude "intrusive"-tagged templates for a broad,
// passive-by-default sweep across every host in a scan -- this is a
// narrow, single-CVE, explicitly-requested active-exploitation
// attempt: callers only reach for this after wpscan has ALREADY
// version-matched this exact plugin/CVE pair against this exact host,
// so an intrusive template is allowed to run here (the vulnerability
// is already known-likely-present, not a blind guess across every
// host bbtool touches). Deliberately does NOT pass -exclude-tags at
// all -- the whole point is running the one template this CVE ID
// names, even if nuclei's own maintainers tagged it intrusive.
//
// Exploited is true on Finding here (unlike Scan's own Finding.
// Exploited, always false) because this genuinely is a real, vetted,
// community-maintained PoC template that only produces a match by
// running its own real confirmation logic (a distinctive response,
// header diff, or callback) -- the same trust bbtool already places in
// nuclei's template corpus for passive detection, extended here to its
// exploit-confirmation half, scoped to exactly one already-suspected
// CVE rather than nuclei's entire template set.
//
// ok is false whenever nuclei has no template tagged with this exact
// CVE ID, the binary isn't installed, or the template ran but didn't
// confirm anything against this target -- never a reason to alter or
// downgrade whatever finding the caller already has.
func RunCVETemplate(ctx context.Context, target, cveID string) (Finding, bool) {
	if !Available() || strings.TrimSpace(target) == "" || strings.TrimSpace(cveID) == "" {
		return Finding{}, false
	}
	id := strings.TrimSpace(cveID)

	args := []string{
		"-u", target,
		"-id", id,
		"-jsonl",
		"-silent",
		"-no-color",
	}
	if interactshServer != "" {
		args = append(args, "-iserver", interactshServer)
		if interactshToken != "" {
			args = append(args, "-itoken", interactshToken)
		}
	}
	args = append(args, httpproxy.NucleiArgs(ctx)...)
	cmd := exec.CommandContext(ctx, "nuclei", args...)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return Finding{}, false
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		return Finding{}, false
	}

	var found *Finding
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var r nucleiResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			continue
		}
		severity := strings.ToLower(strings.TrimSpace(r.Info.Severity))
		if severity == "" {
			severity = "unknown"
		}
		f := Finding{
			TemplateID:  r.TemplateID,
			Name:        r.Info.Name,
			Severity:    severity,
			Host:        r.Host,
			MatchedAt:   r.MatchedAt,
			Description: r.Info.Description,
			RawRequest:  httpShapedRawRequest(r.Request),
			Exploited:   true,
		}
		found = &f
		break // one confirmed match against one already-suspected CVE is enough
	}
	// Drain and discard the rest of stdout so nuclei's process isn't left
	// blocked writing to a full pipe buffer after the early break above.
	go func() {
		_, _ = io.Copy(io.Discard, stdout)
	}()
	_ = cmd.Wait()

	if found == nil {
		return Finding{}, false
	}
	return *found, true
}

func runNuclei(ctx context.Context, targetsFile string, extraArgs []string, onFinding func(Finding)) error {
	args := append([]string{
		"-l", targetsFile,
		"-jsonl",
		"-silent",
		"-exclude-tags", "dos,intrusive,fuzz",
		"-no-color",
	}, extraArgs...)
	if interactshServer != "" {
		args = append(args, "-iserver", interactshServer)
		if interactshToken != "" {
			args = append(args, "-itoken", interactshToken)
		}
	}
	// Route nuclei's own requests through the configured proxy (Burp/
	// ZAP/...) too, if one is set -- BBTOOL_PROXY covers this binary's
	// traffic the same as every in-process http.Client bbtool builds.
	args = append(args, httpproxy.NucleiArgs(ctx)...)
	cmd := exec.CommandContext(ctx, "nuclei", args...)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("nuclei: stdout pipe: %w", err)
	}
	// Captured (rather than discarded) so a real failure's actual
	// reason ends up in the returned error instead of just "exit
	// status N" -- nuclei's progress/banner noise also goes to
	// stderr, but that's harmless clutter in an error message that
	// should be rare in the first place.
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("nuclei: start: %w", err)
	}

	// 8MB, not the original 1MB: a DAST-pass match's "request"/omitted
	// "response" JSON fields can carry a full reflected page body (a
	// large HTML response, a verbose stack trace, ...), and a single
	// JSONL line exceeding the scanner's max buffer previously failed
	// SILENTLY -- scanner.Scan() just returns false with no panic, and
	// the code below never checked scanner.Err() at all, so this read
	// as "nuclei finished cleanly, found little" rather than "nuclei's
	// output stream was truncated mid-scan." Worse, since nothing was
	// draining stdout anymore, nuclei itself would then block writing
	// further matches once the OS pipe buffer filled, silently
	// deadlocking until the whole-phase 4-hour circuit breaker (see
	// scan.go's nucleiPhaseCircuitBreaker) eventually killed it via ctx
	// cancellation. A bigger ceiling makes hitting it far less likely;
	// checking the error below (like sqlmap.go already does) makes it
	// visible instead of silent on the rare line that still exceeds it.
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var r nucleiResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			continue // skip unparsable lines rather than aborting the whole scan
		}
		severity := strings.ToLower(strings.TrimSpace(r.Info.Severity))
		if severity == "" {
			severity = "unknown"
		}
		onFinding(Finding{
			TemplateID:  r.TemplateID,
			Name:        r.Info.Name,
			Severity:    severity,
			Host:        r.Host,
			MatchedAt:   r.MatchedAt,
			Description: r.Info.Description,
			RawRequest:  httpShapedRawRequest(r.Request),
		})
	}
	scanErr := scanner.Err()

	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if waitErr != nil {
		// nuclei can exit non-zero on some benign conditions (e.g. no
		// templates matched under certain versions); don't fail the
		// whole scan for that, but surface the error for logging.
		return fmt.Errorf("nuclei: %w [stderr: %s]", waitErr, stderrBuf.String())
	}
	if scanErr != nil {
		return fmt.Errorf("nuclei: reading output: %w (some matches past this point may have been lost)", scanErr)
	}
	return nil
}
