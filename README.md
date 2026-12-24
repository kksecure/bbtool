# bbtool

A local web dashboard for authorized bug bounty / security assessment recon: subdomain
discovery, live-host probing, full-port nmap scanning (services/versions/vuln scripts),
web enumeration (headers, cookies, tech fingerprinting, curated sensitive-file checks),
Google dorking for publicly indexed exposure (leaked files, credentials, backups, admin
panels), WPScan-based enumeration for any host running WordPress, and nuclei-based
vulnerability scanning, with live progress and a downloadable report.

## Screenshots

**New scan — a single form where every check is opt-in and explained inline:**

![New scan form](docs/screenshots/new-scan.png)

**Live scan detail — findings, assets, and a live request/response browser pane:**

![Scan detail](docs/screenshots/scan-detail.png)

## ⚠️ Scope and safety

**Only scan targets you own or have explicit written authorization to test** (a bug
bounty program's published scope, or a signed pentest agreement). Every scan requires a
target domain and is gated by an in-scope matcher — hosts outside the configured scope
are never contacted, with exactly one deliberate, opt-in exception: [checking CDN-hosted
JS libraries](#vulnerable-js-library-detection) for known vulnerabilities, which is a
plain read-only GET of a public static file, not a scan of the CDN, and is off unless
you explicitly enable it. This tool sends real DNS/HTTP requests and, if `nuclei` is
installed, runs its full non-destructive template set against live hosts — including
DAST payload-based injection testing (`-dast`, ~250 templates: SQLi, XSS, SSTI, SSRF,
XXE, command injection, LFI/RFI, CRLF, open redirect) and headless/DOM-based checks
(`-headless`, ~190 templates). These send real attack-pattern payloads to *detect*
vulnerabilities (a reflected payload, a delayed response, an OOB callback) — this is
what real-world OWASP Top 10 detection requires — but it never runs an actual exploit
chain, modifies data, or attempts destructive actions: `dos`/`intrusive`/`fuzz`-tagged
nuclei templates are excluded by default (none of the DAST/headless templates carry
those tags). If `wpscan` is installed, any host fingerprinted as running WordPress also
gets a full wpscan pass with aggressive plugin detection and username/config-backup/
database-export enumeration enabled (see [WPScan setup](#wpscan-setup)) — a
correspondingly larger request burst against that specific host. Because all of this
sends materially more requests than a passive scan, confirm your target's rules of
engagement permit this level of automated testing before scanning. **File-upload
exploitation testing** (off by default, opt-in per scan — see
[File-upload exploitation testing](#file-upload-exploitation-testing)) goes further
still: it's the one check here that writes to the target instead of only reading,
uploading real (non-destructive) proof-of-concept files that are not automatically
cleaned up afterward. You are responsible for how you use it.

## Installation

Two one-shot, all-in-one installer scripts at the repo root install **everything**
bbtool needs — Go, Node.js, MariaDB (database left empty, schema auto-created on first
run), a Chromium-based browser for the headless-browser checks, and every optional
recon tool below — then build and start the server for you. No separate database
script: each installer does the full install, database included, in one run.

**Linux** (any distro — apt/dnf/yum/pacman/zypper/apk auto-detected):

```sh
cd bbtool          # the folder containing go.mod
chmod +x install_linux.sh
sudo ./install_linux.sh
```

**Windows** (PowerShell, elevated):

```powershell
cd bbtool          # the folder containing go.mod
powershell -ExecutionPolicy Bypass -File install_windows.ps1
```

Either way, once it finishes, open **http://localhost:9090**. Both scripts are safe to
re-run — anything already installed/configured is detected and skipped — and print a
summary of which optional recon tools (below) were found so you know what's covered.

## Prerequisites

The [installer scripts](#installation) above install all of this automatically — the
list below is only needed if you're setting up manually instead.

- Go 1.22+
- Node.js 18+ / npm
- [`subfinder`](https://github.com/projectdiscovery/subfinder) on `PATH` (optional —
  recon falls back to just the root domain if it's missing)
- [`nuclei`](https://github.com/projectdiscovery/nuclei) on `PATH` (optional —
  vulnerability scanning is skipped if it's missing; run `nuclei -update-templates`
  once after installing)
- [`nmap`](https://nmap.org/) on `PATH` (optional — port/service/version enumeration and
  vuln-script scanning is skipped if it's missing)
- A Google Custom Search API key + Custom Search Engine ID (optional — Google dorking is
  skipped if either is missing; see [Google dorking setup](#google-dorking-setup))
- [`wpscan`](https://github.com/wpscanteam/wpscan) on `PATH` (optional — WordPress-
  specific scanning is skipped if it's missing; see [WPScan setup](#wpscan-setup))

## Manual setup

Prefer the [installer scripts](#installation) above — this is the same process by
hand, for anyone who wants to do it step by step instead.

```sh
# 1. Build the frontend (required at least once — the Go binary embeds web/dist)
cd web
npm install
npm run build
cd ..

# 2. Run the backend (serves the API and the built dashboard on the same port)
go run ./cmd/server
```

Then open http://localhost:9090.

Environment variables:

- `BBTOOL_ADDR` — listen address (default `:9090`; this default is fixed in code rather
  than 8080 because Windows/Hyper-V/WSL2's dynamic NAT port reservations commonly claim
  8080, causing bind failures)
- `BBTOOL_DB` — MySQL/MariaDB DSN (default `root:@tcp(127.0.0.1:3306)/bbtool` — a local
  MySQL/MariaDB with the common default root/no-password account; the database and schema
  are created automatically on first run if they don't already exist)
- `BBTOOL_GOOGLE_API_KEY` / `BBTOOL_GOOGLE_CSE_ID` — enable the Google dorking phase; both
  must be set or dorking is skipped (see below)
- `BBTOOL_WPSCAN_API_TOKEN` — optional WPScan Vulnerability Database API token (see
  [WPScan setup](#wpscan-setup)); wpscan still runs without one, but only returns
  enumeration results (users/config backups/db exports), not matched CVE data
- `BBTOOL_VISIBLE_BROWSER` — set to `1` or `true` to run the authenticated-crawl browser
  (login + page/menu discovery) with a visible, watchable window instead of headless;
  default is headless. Only meaningful when the server runs on a machine with a display.
- `BBTOOL_PROXY` — e.g. `http://127.0.0.1:8081`, routes every active-testing HTTP request
  bbtool sends (middlewarebypass, forbiddenbypass, jwtscan, nosqli, bolacheck, uploadtest,
  graphqlscan, cloudstorage, the shared recon client used by webenum/fuzz), the
  authenticated-crawl browser, and nuclei's own requests through a local intercepting
  proxy (Burp Suite, ZAP, mitmproxy) so you can watch/replay everything bbtool does.
  Unset by default. Every client this covers already disables TLS certificate
  verification, so HTTPS through the proxy's own certificate works with no extra setup.
  Not covered: wpscan (external Ruby process) and Google dorking's API calls.

## Google dorking setup

The dorking phase queries Google's official **Custom Search JSON API** (not scraping
google.com) for each in-scope host, running a curated set of dork queries (`filetype:env`,
`inurl:wp-config.php`, `intitle:"index of"`, exposed `.git` directories, credential-bearing
JSON/YAML/text/log files, private keys, admin panels, etc. — see
`internal/modules/dorking/dorking.go` for the full catalog) to surface publicly indexed
files/pages relevant to the target's exposure.

1. Get an API key from the [Google Cloud Console](https://console.cloud.google.com/apis/credentials)
   and enable the "Custom Search API" for that project.
2. Create a search engine at the [Programmable Search Engine control panel](https://programmablesearchengine.google.com/)
   and, under its settings, turn on **"Search the entire web"** — without this the engine
   only searches whatever sites you explicitly listed, and every dork query will return
   zero results regardless of the `site:` operator. Copy its Search engine ID (`cx`).
3. Set `BBTOOL_GOOGLE_API_KEY` and `BBTOOL_GOOGLE_CSE_ID` before starting the server.

Google's free tier is **100 queries/day**; each dorked host uses one query per catalog
entry (18 as of writing), so a scan is bounded to the first 20 in-scope hosts to avoid
silently burning through a day's quota in one run — see `maxDorkHosts` in
`internal/scan/scan.go` if you have a paid quota and want to raise it. If the API reports
the quota exhausted mid-scan, dorking stops for the rest of that scan (a system finding
records this) rather than continuing to fail host after host.

GitHub dorking (searching public repos/code for a domain's leaked secrets) is not
implemented yet — it needs a GitHub personal access token to get a usable rate limit,
which isn't configured in this environment.

## WPScan setup

1. Install Ruby (e.g. on Windows: `winget install RubyInstallerTeam.RubyWithDevKit.3.3`),
   then `gem install wpscan` and confirm it's on `PATH` (`wpscan --version`).
   - **Windows-specific gotcha:** wpscan's `ethon`/`ffi` dependency needs a `libcurl.dll`
     it can find by that exact name. If you install curl via MSYS2's pacman (bundled with
     the RubyInstaller DevKit — `ridk exec pacman -S mingw-w64-ucrt-x86_64-curl`, or
     manually via `<ruby>\msys64\usr\bin\pacman.exe` after `pacman-key --init` +
     `--populate msys2` on first use), the package ships it as `libcurl-4.dll`, which
     `ffi_lib`'s exact-name lookup won't match. Copy/rename it to `libcurl.dll` in the
     same `ucrt64\bin` directory (which must be on `PATH`) to fix
     `LoadError: Could not open library 'libcurl'`.
2. Get an API token from [wpscan.com](https://wpscan.com/api/) (25 requests/day free
   tier, paid plans for more) and set `BBTOOL_WPSCAN_API_TOKEN` before starting the
   server. **This is effectively required, not optional**: wpscan's `vp`/`vt`
   (vulnerable plugins/themes) flags — part of the fixed `--enumerate` set this
   integration always passes — make wpscan *abort the entire scan* with no results at
   all if no token is present (confirmed directly: exit code 4, `{"scan_aborted": "An
   API token is required for vulnerable plugin/theme enumeration. ..."}`), not just skip
   that one category. bbtool surfaces that exact message as a system finding rather than
   a generic error, but there's no useful wpscan run without a token in this
   configuration.
3. **Treat the token as a secret** — set it as an environment variable, never commit it
   into a file in this repo.

Any subdomain fingerprinted as running WordPress (via `wp-content`/`wp-includes` paths
or the generator meta tag in its response body — see `probe.Result.WordPress`) is
automatically scanned with:

```
wpscan --url <host> --random-user-agent --force --enumerate u,cb,vp,vt,tt,dbe \
  --plugins-detection aggressive --api-token <token> --ignore-main-redirect \
  --format jsonl --no-banner
```

`--plugins-detection aggressive` and the `u,cb,vp,vt,tt,dbe` enumeration (users, config
backups, vulnerable plugins/themes, timthumbs, database exports) mean a noticeably
larger request burst against that specific host than the rest of the scan — bounded to
the first 10 WordPress hosts per scan (`maxWPScanHosts` in `internal/scan/scan.go`).
Findings are tagged `wpscan` and severity-mapped from the WPScan Vulnerability Database's
own CVSS band when available, defaulting to high for a matched vulnerability with no
CVSS data (wpscan has already confirmed it applies to the detected version) — see
`internal/modules/wpscan/wpscan.go`.

**Live status while it runs:** wpscan's own per-item progress bar/status notices are
hardcoded to its human-facing `cli` output format only ([confirmed in its source](https://github.com/wpscanteam/CMSScanner/blob/master/lib/cms_scanner/formatter.rb) —
`user_interaction?` is `format == 'cli'`), so in the `--format jsonl` mode this tool uses
for structured output there's no "checked 142/900 plugins" signal available from wpscan
itself, at any format. What the activity feed shows instead is everything wpscan *does*
expose: an upfront "started, checking plugins first" note (plugin enumeration is
normally the slowest step), then a status line the moment each category (plugins →
themes → timthumbs → config backups → database exports → users, wpscan's own fixed
order) finishes — including a "0 found" line for an empty category, so silence always
means "still working," never "forgot to report." A 5-second heartbeat fills the gaps
between categories with the elapsed time and the last status seen.

## Authenticated scan

Every live host is crawled in a real headless browser (go-rod driving Chromium — the
same engine nuclei's `-headless` mode already uses on this machine, so it's typically
already cached with nothing extra to download). This isn't a plain-HTTP-GET-and-regex
approach: pages are actually opened, JS-rendered content and links are read from the
real rendered DOM, and if a login page is found, credentials are *typed into the real
form fields and submitted* like a person would, not sent as a hand-crafted HTTP POST. A
host with no credentials configured for it just gets its public pages crawled this way;
a host with credentials gets a login attempt first, then a (deeper) authenticated crawl
on success or the same public crawl on failure — either way, every page found is fed
into the nuclei vulnerability-scan phase's target list, so the DAST/headless/signature
checks that already run against the homepage also run against whatever else was found.

Add one credential row per subdomain in the New Scan form (a subdomain, a username/
email, and a password) — different subdomains commonly run entirely separate login
systems (a customer portal vs. an admin panel vs. a CMS), so each gets its own login
rather than one credential pair applied everywhere. Login detection covers WordPress
(via a precise session-cookie check after submitting) and standard HTML username+
password forms generically (the form is submitted via its own `submit()` — not via
Chromium's Enter-key implicit-submission heuristics, which turned out to be unreliable
for a form with no explicit submit button when this was tested against a real form; the
outcome is judged by whether the login form is still present afterward). A subdomain
whose credentials don't work is noted ("Login attempt did not succeed") and still gets
its public pages crawled, never treated as skipped or failed.

**Every live host gets crawled — no host-count cutoff, and no low page-count cutoff
either.** Earlier versions of this capped both the number of hosts crawled and pages
per host to small fixed numbers, which silently left most of a normal-sized site
unchecked. Coverage now comes first: there's no cap on how many hosts get crawled, and
each host is bounded by a **time budget** instead of a page count (`publicCrawlBudget` /
`authCrawlBudget` in `internal/scan/scan.go` — 5/10 minutes; the deeper authenticated
budget only applies once a login has actually succeeded). A normal site, even a few
hundred pages, finishes well inside that budget and gets crawled in full; a
pathologically large or infinite one (calendar "next day" links, faceted search
generating endless URL combinations) still can't run forever — it just stops
gracefully at the time limit instead of hanging. `maxPublicCrawlPages`/
`maxAuthCrawlPages` (500/2000) are a secondary backstop against a degenerate page space
ballooning the in-memory page list before the time budget even elapses, not a
day-to-day limit.

What actually keeps this from hanging the machine, independent of coverage, is
resource-shape, not scope: one shared headless Chromium *process* per scan (never one
process per host), a small bounded number of concurrent tabs
(`authCrawlConcurrency`, tabs closed as each host finishes), and a hard per-operation
timeout on every navigation/element lookup/form submission so one unresponsive page
fails that one step and moves on rather than stalling the phase. The crawl itself stays
same-host and skips anything that looks like a logout/delete/destroy/unsubscribe link,
so it can't log its own session out or trigger a state change mid-crawl.

**Windows note:** go-rod's "leakless" helper (which force-kills the browser if the Go
process dies unexpectedly) is disabled here (`Leakless(false)`) because Windows Defender
misidentified it as a virus/PUA on this machine. The browser is still closed
deterministically via `Browser.Close()` in normal operation either way.

**This only covers broader authenticated coverage per account** (crawl more, test more
for whichever subdomains you gave a login). It does not compare access across two
different accounts/roles on the *same* subdomain to catch IDOR/BOLA (OWASP A01 Broken
Access Control) — that would need two credential rows for one host plus a response-
diffing check, neither of which exist yet.

**Use dedicated test accounts, not real ones.** Credentials are stored in `scope_json`
in the local MySQL/MariaDB database in plain text, the same database everything else in a
scan is stored in — there's no encryption-at-rest here, consistent with this being a
local, single-user tool. See `internal/modules/authcrawl/login.go` and `crawl.go` for the
implementation.

## Tech-aware fuzzing

Every host also gets a small, tech-aware content-discovery fuzz as part of the web
enumeration phase (`internal/modules/fuzz`): a curated wordlist (~130 common directory/
file names — `admin`, `backup`, `config`, `phpmyadmin`, `actuator`, etc., deliberately
small, not a SecLists-scale dump) combined with file extensions chosen from the host's
already-fingerprinted tech, so a PHP-detected host gets `admin.php` candidates while an
ASP.NET/IIS host gets `admin.aspx`/`admin.asp` and a Java/Tomcat host gets `admin.jsp` —
never the wrong stack's extensions wasted against it. A host with no recognized language/
framework signal is probed extension-less only. Uses the same soft-404-baseline +
shared-response-signature false-positive filtering as the curated sensitive-path/
certificate checks (`internal/httpcheck`, shared by all three). Findings are tagged
`webenum:fuzz`, severity low (a reachable path worth a manual look, not yet a confirmed
issue on its own).

## File-upload exploitation testing

Optional, off by default (a checkbox + a separate risk acknowledgment in the New Scan
form) — this is the one check in the whole tool that **writes to the target** rather
than only reading. Wherever an upload form is found (checked on each host's homepage,
plus whatever pages the authenticated crawl above reached), it runs the generic
(not product/CVE-specific) upload-bypass techniques documented on
[HackTricks' file-upload page](https://hacktricks.wiki/en/pentesting-web/file-upload/index.html) —
roughly 20 real, individually-reported proof-of-concept attempts per form:

- **Extension-bypass matrix** (for hosts fingerprinted as PHP, ASP.NET/IIS, or Java/
  Tomcat): the same PoC content (a snippet that echoes a unique marker — `phpinfo()`
  for PHP, `Response.Write` for classic ASP, `out.println` for JSP) tried under the
  plain filename, a case-mangled extension (`.PhP`), a double extension both orders
  (`shell.jpg.php` / `shell.php.jpg`), a trailing dot or space, a null-byte/CRLF/
  junk-data suffix before a fake image extension, and an NTFS alternate-data-stream
  name (`shell.php::$data`) — plus the plain payload again with a spoofed
  `Content-Type: image/png` header, and again with real PNG magic bytes prepended to
  the content (a polyglot).
- **Stack-agnostic, every host regardless of tech:** an SVG `<script>` polyglot; a
  path-traversal filename (`../../../tmp/x.txt`); several special/reserved filenames
  (`.`, `..`, `con`, `prn`, `aux`, invalid characters); a filename containing an SVG
  payload to check for **reflected XSS via the filename itself** (confirmable —
  checked against the immediate upload response, not the stored file); a filename
  containing a shell delay trigger to blind-test for **command injection via the
  filename** (timing-based against a baseline upload — always reported as "possible,"
  never "confirmed," since timing tests are inherently probabilistic); the standard
  **EICAR** antivirus test file (industry-standard, not real malware) to check whether
  uploads are scanned at all; and a 10MB upload to check for a size limit.

Deliberately **not** implemented: the same HackTricks page's product/CVE-specific
pre-auth RCE chains for named software (Gibbon LMS, Axis2 SOAP, UniSharp Laravel
Filemanager, TRUfusion, uWSGI `.ini`, Jetty XML auto-deploy) — those target
already-fingerprinted software via hardcoded endpoints, which is what nuclei's own CVE
templates (already running elsewhere in this pipeline) are for, not generic "found an
upload form" testing; ImageTragick's shell-pipe RCE variant (nuclei already covers
CVE-2016-3714 via its own OOB infrastructure); and ZIP/tar extraction symlink attacks
(would need the form to specifically be an archive-upload feature).

Each stored-file-style payload is fetched back afterward and classified from the
response: marker/`phpinfo()` output present means confirmed arbitrary code execution
(high severity); an unsanitized, renderable SVG script is stored-XSS-shaped but
unconfirmed without a real browser render (medium); reflected filename XSS is checked
directly against the immediate response, no fetch-back needed, and is a real confirmed
finding when it fires (high); the special-filename/path-traversal checks are purely
observational ("did the server accept this without rejecting it," never claimed as
confirmed). If the response gives no clue where a stored-file payload ended up, that's
reported honestly as "couldn't verify" rather than guessed at (an earlier version
guessed a conventional `/uploads/<filename>` path, which risked reporting a real
vulnerability as safe just because the guess was wrong — removed for exactly that
reason). See `internal/modules/uploadtest/uploadtest.go` and `payloads.go`.

**This tool never deletes what it uploads**, and this expanded version uploads roughly
ten times more files per form than the original single-payload check did. Every
uploaded file's URL is in the findings/report specifically so you can go verify and
remove them — check the report after any scan with this enabled, and expect
meaningfully more artifacts left on the target than before.

## Vulnerable JS library detection

Every `<script src="...">` found while crawling (read from the rendered DOM — see
[Authenticated scan](#authenticated-scan) — so a script injected by JS after load is
caught too, not just ones written directly in the HTML) is checked for known-vulnerable
JavaScript libraries, the same way [Retire.js](https://github.com/retirejs/retire.js)
does: identify the library + version from the file's URL/filename/content using the same
regex-based extractors Retire.js ships, then look that version up against a
vulnerability database for known CVEs affecting that range.

The database (`internal/modules/jslibs/jsrepository.json`) is a point-in-time snapshot
of Retire.js's own `repository/jsrepository.json` (76 libraries at snapshot time),
embedded directly — Copyright 2018 Erlend Oftedal, Apache License 2.0. It's a snapshot,
not a live feed: a library/CVE added to Retire.js after this copy was taken won't be
detected until the embedded file is refreshed by hand. A handful of Retire.js's most
complex content-matching patterns use JS regex backreferences, which Go's RE2-based
`regexp` package cannot compile at all (a deliberate RE2 design limitation) — those
specific patterns (10 out of several hundred at snapshot time) are skipped at startup
rather than failing the whole database load; filename/URL matching and the large
majority of content patterns are unaffected. Verified against a real, historically
vulnerable jQuery 1.6.2 build (downloaded from code.jquery.com) during development: all
7 real CVEs Retire.js itself would flag for that exact build were correctly identified.

**Off-target (CDN) scripts are skipped by default.** A vulnerable jQuery/Bootstrap/etc.
loaded from a public CDN (code.jquery.com, cdnjs.cloudflare.com, ...) is exactly as real
a risk to the page as one hosted on the target's own domain, and Retire.js normally
checks both — but fetching from a CDN means contacting a host outside the configured
scope, which this tool's core safety promise says never happens by default. Check
**"Also check CDN-hosted JS libraries"** in the New Scan form to opt in; the request
itself is a plain, read-only GET of a static, publicly-cacheable file (not a scan of the
CDN), done only to identify a library version already being served to the target's own
pages. Findings are tagged `jslibs`, severity taken from Retire.js's own classification
for that CVE.

## Frontend development

For hot-reload frontend development, run the backend and the Vite dev server side by
side; Vite proxies `/api/*` to the Go server:

```sh
go run ./cmd/server            # terminal 1, serves the API on :9090
cd web && npm run dev          # terminal 2, dashboard on :5173 with hot reload
```

## What a scan does

1. **Recon** — `subfinder` discovers candidate subdomains (bounded to 500 in-scope
   hosts per scan; excess is reported as a truncation finding, not silently dropped).
2. **Probe** — native DNS resolution + HTTP liveness probing (status, redirects,
   title, TLS, headers) for each in-scope host, no external tools required.
3. **Port scan** — `nmap -sT -sC -sV -p- -Pn --script vuln` against every unique
   resolved IP (hosts sharing an IP are scanned once, not once each; bounded to 20
   unique IPs per scan). `-sT` is used instead of the default SYN scan so it works
   without raw-socket/admin privileges. This is a full 65535-port scan with version
   detection and vulnerability scripts, so it can legitimately take many minutes per
   host — live per-host progress (nmap's own percentage/ETA) streams to the activity
   feed. Open ports/services/versions are shown per host in the Assets table; anything
   nmap's `vuln` scripts flag becomes a finding (severity is a best-effort heuristic
   over the script's own output, since nmap doesn't provide a standardized severity).
4. **Web enumeration** — security header/cookie analysis, lightweight tech
   fingerprinting, a curated sensitive-path check, a dedicated certificate/private-key/
   keystore check (common paths like `/privkey.pem`, `/server.key`, `/id_rsa`,
   `/keystore.jks`, `/client.pfx`) with soft-404 detection plus content classification
   (PEM headers, Java KeyStore magic bytes, DER/PKCS#12 structure) to avoid false
   positives — a bare certificate is low severity (public by design), a private key or
   keystore is high severity — and a small tech-aware content-discovery fuzz (see
   [Tech-aware fuzzing](#tech-aware-fuzzing)).
5. **Google dorking** — a curated set of `site:<host> <dork>` queries via Google's
   Custom Search API against each in-scope host, looking for publicly indexed exposure
   (leaked `.env`/SQL/backup/config/key files, `.git` directories, credential-bearing
   text/JSON/YAML, admin panels, etc.). Skipped entirely if `BBTOOL_GOOGLE_API_KEY` /
   `BBTOOL_GOOGLE_CSE_ID` aren't set (see [Google dorking setup](#google-dorking-setup));
   bounded to 20 hosts per scan to protect the API's daily quota.
6. **WPScan** — any host fingerprinted as running WordPress gets a full `wpscan` pass
   (users, config backups, database exports, vulnerable plugins/themes/timthumbs, with
   aggressive plugin detection). Skipped entirely if `wpscan` isn't installed (see
   [WPScan setup](#wpscan-setup)); bounded to 10 WordPress hosts per scan.
7. **Browser-driven crawl** — every live host is crawled in a real headless browser;
   hosts given credentials get a real login attempt (typed into the actual form) first.
   Every page found is fed into the vulnerability-scan phase below, and every
   `<script src>` found is checked for known-vulnerable JS libraries. See
   [Authenticated scan](#authenticated-scan) and
   [Vulnerable JS library detection](#vulnerable-js-library-detection). Immediately
   followed by **file-upload exploitation testing**, if enabled — see
   [File-upload exploitation testing](#file-upload-exploitation-testing).
8. **Vulnerability scan** — `nuclei` against confirmed live hosts (plus any pages found
   by the authenticated crawl), with `-dast`
   (payload-based SQLi/XSS/SSTI/SSRF/XXE/command-injection/LFI/RFI/CRLF/open-redirect
   detection) and `-headless` (DOM XSS, JS-rendered checks) both enabled, on top of its
   full signature template set (CVEs, exposures, misconfigurations, TLS/cert issues,
   subdomain takeovers, CORS misconfiguration, HTTP verb tampering, default logins, etc.)
   — `dos`/`intrusive`/`fuzz`-tagged templates are still excluded. `-headless` drives a
   real (auto-downloaded, cached) Chromium instance and is noticeably slower per host
   than plain HTTP checks.
9. **Report** — findings are deduplicated and severity-sorted; download as Markdown
   or view as HTML from the scan detail page.

## Current limitations

Single-account authenticated crawling exists (see [Authenticated scan](#authenticated-scan)),
but cross-role access-control testing (OWASP A01 Broken Access Control / IDOR/BOLA --
comparing what two different accounts can access) does not; that needs a second
credential pair and a response-diffing check, neither built yet. GraphQL/OAuth/JWT-
specific checks and CVSS vector scoring also aren't implemented — see the findings'
nuclei severity classification for template-based results, and the port-scan finding
descriptions (nmap's own script output) for vuln-script results, instead. GitHub dorking
(searching public repos/code for a domain's leaked secrets) is also not implemented —
see [Google dorking setup](#google-dorking-setup).

## Dashboard preview

The full New Scan form — every check is opt-in and explained inline:

![New scan form](docs/screenshots/new-scan.png)

A running scan's detail view — findings, assets, and the live request/response browser pane:

![Scan detail](docs/screenshots/scan-detail.png)
