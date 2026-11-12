import { FormEvent, useState } from "react";
import { AuthCredential, BOLACredential, CookieCredential, CreateScanInput } from "../api/client";

let nextCredKey = 1;
let nextBolaKey = 1;
let nextCookieKey = 1;

export interface ScanConfigFormProps {
  initial?: CreateScanInput;
  submitLabel: string;
  submittingLabel: string;
  onSubmit: (input: CreateScanInput) => Promise<void>;
}

// ScanConfigForm is the shared body of "New scan" and "Edit settings &
// Resume" -- same fields, same validation, only what happens on submit
// differs (create a brand-new scan vs. update the stored scope of an
// existing one and continue it from wherever it stopped).
export default function ScanConfigForm({ initial, submitLabel, submittingLabel, onSubmit }: ScanConfigFormProps) {
  const [targetDomain, setTargetDomain] = useState(initial?.targetDomain ?? "");
  const [allowPatterns, setAllowPatterns] = useState((initial?.allowPatterns ?? []).join("\n"));
  const [denyPatterns, setDenyPatterns] = useState((initial?.denyPatterns ?? []).join("\n"));
  const [authorized, setAuthorized] = useState(false);
  const [enablePortScan, setEnablePortScan] = useState(initial?.enablePortScan ?? true);
  const [enableWPScan, setEnableWPScan] = useState(initial?.enableWPScan ?? false);
  const [enableDirectoryFuzzing, setEnableDirectoryFuzzing] = useState(initial?.enableDirectoryFuzzing ?? false);
  const [enableHiddenParamDiscovery, setEnableHiddenParamDiscovery] = useState(
    initial?.enableHiddenParamDiscovery ?? false,
  );
  const [credentials, setCredentials] = useState<(AuthCredential & { key: number })[]>(
    (initial?.authCredentials ?? []).map((c) => ({ ...c, key: nextCredKey++ })),
  );
  const [enableFileUploadTest, setEnableFileUploadTest] = useState(initial?.enableFileUploadTest ?? false);
  const [fileUploadAcknowledged, setFileUploadAcknowledged] = useState(!!initial?.enableFileUploadTest);
  const [checkCDNScripts, setCheckCDNScripts] = useState(initial?.checkCDNScripts ?? false);
  const [bolaCredentials, setBolaCredentials] = useState<(BOLACredential & { key: number })[]>(
    (initial?.bolaCredentials ?? []).map((c) => ({ ...c, key: nextBolaKey++ })),
  );
  const [cookieCredentials, setCookieCredentials] = useState<(CookieCredential & { key: number })[]>(
    (initial?.cookieCredentials ?? []).map((c) => ({ ...c, key: nextCookieKey++ })),
  );
  const [enableAuthHardeningTest, setEnableAuthHardeningTest] = useState(initial?.enableAuthHardeningTest ?? false);
  const [enableBusinessLogicTest, setEnableBusinessLogicTest] = useState(initial?.enableBusinessLogicTest ?? false);
  const [enableRaceConditionTest, setEnableRaceConditionTest] = useState(initial?.enableRaceConditionTest ?? false);
  const [apiDocsSource, setApiDocsSource] = useState(initial?.apiDocsSource ?? "");
  const [enableMassAssignmentTest, setEnableMassAssignmentTest] = useState(initial?.enableMassAssignmentTest ?? false);
  const [enableStoredXSSTest, setEnableStoredXSSTest] = useState(initial?.enableStoredXSSTest ?? false);
  const [enableRequestSmugglingTest, setEnableRequestSmugglingTest] = useState(initial?.enableRequestSmugglingTest ?? false);
  const [enableVerticalBOLAWriteTest, setEnableVerticalBOLAWriteTest] = useState(initial?.enableVerticalBOLAWriteTest ?? false);
  const [verticalBOLAWriteAcknowledged, setVerticalBOLAWriteAcknowledged] = useState(!!initial?.enableVerticalBOLAWriteTest);
  const [enableBlindSQLiExtractionTest, setEnableBlindSQLiExtractionTest] = useState(
    initial?.enableBlindSQLiExtractionTest ?? false,
  );
  const [enableCVELookup, setEnableCVELookup] = useState(initial?.enableCVELookup ?? false);
  const [enableVisibleBrowserDemo, setEnableVisibleBrowserDemo] = useState(initial?.enableVisibleBrowserDemo ?? false);
  const [singleHostOnly, setSingleHostOnly] = useState(initial?.singleHostOnly ?? false);
  const [singlePageURL, setSinglePageURL] = useState(initial?.singlePageURL ?? "");
  const [enableSubdomainBruteforce, setEnableSubdomainBruteforce] = useState(
    initial?.enableSubdomainBruteforce ?? false,
  );
  const [enableCredentialCorrelation, setEnableCredentialCorrelation] = useState(
    initial?.enableCredentialCorrelation ?? false,
  );
  const [enableAutoRegisterTest, setEnableAutoRegisterTest] = useState(initial?.enableAutoRegisterTest ?? false);
  const [autoRegisterAcknowledged, setAutoRegisterAcknowledged] = useState(!!initial?.enableAutoRegisterTest);
  const [burpMCPAddr, setBurpMCPAddr] = useState(initial?.burpMCPAddr ?? "");
  const [captchaProvider, setCaptchaProvider] = useState(initial?.captchaProvider ?? "");
  const [captchaKey, setCaptchaKey] = useState(initial?.captchaKey ?? "");
  const [manualLoginWhenNeeded, setManualLoginWhenNeeded] = useState(initial?.manualLoginWhenNeeded ?? false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // singlePageURL implies singleHostOnly server-side (scope.Normalized)
  // -- this mirrors that here so the checkbox and every field it
  // disables reflect the real effective scope, not just the raw
  // (possibly unchecked) singleHostOnly state.
  const singleHostOnlyEffective = singleHostOnly || !!singlePageURL.trim();

  const splitLines = (s: string) =>
    s.split(/\n|,/).map((v) => v.trim()).filter(Boolean);

  function addCredentialRow() {
    setCredentials((rows) => [...rows, { key: nextCredKey++, host: "", username: "", password: "", loginUrl: "" }]);
  }

  function updateCredentialRow(key: number, field: "host" | "username" | "password" | "loginUrl", value: string) {
    setCredentials((rows) => rows.map((r) => (r.key === key ? { ...r, [field]: value } : r)));
  }

  function removeCredentialRow(key: number) {
    setCredentials((rows) => rows.filter((r) => r.key !== key));
  }

  function addBolaRow() {
    setBolaCredentials((rows) => [...rows, { key: nextBolaKey++, host: "", role: "", username: "", password: "" }]);
  }

  function updateBolaRow(key: number, field: "host" | "role" | "username" | "password", value: string) {
    setBolaCredentials((rows) => rows.map((r) => (r.key === key ? { ...r, [field]: value } : r)));
  }

  function removeBolaRow(key: number) {
    setBolaCredentials((rows) => rows.filter((r) => r.key !== key));
  }

  function addCookieRow() {
    setCookieCredentials((rows) => [...rows, { key: nextCookieKey++, host: "", cookie: "" }]);
  }

  function updateCookieRow(key: number, field: "host" | "cookie", value: string) {
    setCookieCredentials((rows) => rows.map((r) => (r.key === key ? { ...r, [field]: value } : r)));
  }

  function removeCookieRow(key: number) {
    setCookieCredentials((rows) => rows.filter((r) => r.key !== key));
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!authorized) {
      setError("You must confirm you are authorized to test this target before starting a scan.");
      return;
    }
    const trimmedSinglePageURL = singlePageURL.trim();
    if (trimmedSinglePageURL) {
      let parsed: URL | null = null;
      try {
        parsed = new URL(trimmedSinglePageURL);
      } catch {
        parsed = null;
      }
      if (!parsed || (parsed.protocol !== "http:" && parsed.protocol !== "https:")) {
        setError("Single-page URL must be a full http(s) URL, e.g. https://" + (targetDomain.trim() || "example.com") + "/some/page.");
        return;
      }
      if (parsed.hostname.toLowerCase() !== targetDomain.trim().toLowerCase()) {
        setError(`Single-page URL's host (${parsed.hostname}) must exactly match the target root domain (${targetDomain.trim()}).`);
        return;
      }
    }
    for (const row of credentials) {
      const filled = [row.host.trim(), row.username.trim(), row.password].filter(Boolean).length;
      if (filled > 0 && filled < 3) {
        setError("Each credential row needs a subdomain, a username/email, and a password -- or remove the incomplete row.");
        return;
      }
    }
    for (const row of bolaCredentials) {
      const filled = [row.host.trim(), row.role.trim(), row.username.trim(), row.password].filter(Boolean).length;
      if (filled > 0 && filled < 4) {
        setError("Each BOLA Check row needs a subdomain, a role name, a username/email, and a password -- or remove the incomplete row.");
        return;
      }
    }
    const bolaHostCounts = new Map<string, number>();
    for (const row of bolaCredentials) {
      const host = row.host.trim().toLowerCase();
      if (host) bolaHostCounts.set(host, (bolaHostCounts.get(host) ?? 0) + 1);
    }
    for (const [host, count] of bolaHostCounts) {
      if (count < 2) {
        setError(`BOLA Check for ${host} needs at least two roles (two rows with the same subdomain, different role/credentials) to cross-test -- add a second role or remove this row.`);
        return;
      }
    }
    for (const row of cookieCredentials) {
      const filled = [row.host.trim(), row.cookie.trim()].filter(Boolean).length;
      if (filled > 0 && filled < 2) {
        setError("Each session cookie row needs both a subdomain and the cookie text -- or remove the incomplete row.");
        return;
      }
    }
    if (enableFileUploadTest && !fileUploadAcknowledged) {
      setError("Check the file-upload risk acknowledgment, or turn off file-upload testing, before starting.");
      return;
    }
    if (enableVerticalBOLAWriteTest && !verticalBOLAWriteAcknowledged) {
      setError("Check the vertical BOLA write-test risk acknowledgment, or turn off that test, before starting.");
      return;
    }
    if (enableAutoRegisterTest && !autoRegisterAcknowledged) {
      setError("Check the auto-registration risk acknowledgment, or turn off that test, before starting.");
      return;
    }
    setSubmitting(true);
    try {
      await onSubmit({
        targetDomain: targetDomain.trim(),
        allowPatterns: splitLines(allowPatterns),
        denyPatterns: splitLines(denyPatterns),
        enablePortScan,
        enableWPScan,
        enableDirectoryFuzzing,
        enableHiddenParamDiscovery,
        authCredentials: credentials
          .filter((r) => r.host.trim() && (r.manualLogin || (r.username.trim() && r.password)))
          .map((r) => ({
            host: r.host.trim(),
            username: r.username.trim(),
            password: r.password,
            ...(r.loginUrl?.trim() ? { loginUrl: r.loginUrl.trim() } : {}),
            ...(r.manualLogin ? { manualLogin: true } : {}),
          })),
        enableFileUploadTest,
        checkCDNScripts,
        bolaCredentials: bolaCredentials
          .filter((r) => r.host.trim() && r.role.trim() && (r.manualLogin || (r.username.trim() && r.password)))
          .map((r) => ({
            host: r.host.trim(),
            role: r.role.trim(),
            username: r.username.trim(),
            password: r.password,
            ...(r.manualLogin ? { manualLogin: true } : {}),
          })),
        cookieCredentials: cookieCredentials
          .filter((r) => r.host.trim() && r.cookie.trim())
          .map((r) => ({ host: r.host.trim(), cookie: r.cookie.trim() })),
        enableAuthHardeningTest,
        enableBusinessLogicTest,
        enableRaceConditionTest,
        apiDocsSource: apiDocsSource.trim(),
        enableMassAssignmentTest,
        enableStoredXSSTest,
        enableRequestSmugglingTest,
        enableVerticalBOLAWriteTest,
        enableBlindSQLiExtractionTest,
        enableCVELookup,
        enableVisibleBrowserDemo,
        singleHostOnly,
        singlePageURL: trimmedSinglePageURL,
        enableCredentialCorrelation,
        enableSubdomainBruteforce,
        enableAutoRegisterTest,
        burpMCPAddr: burpMCPAddr.trim(),
        captchaProvider: captchaProvider.trim(),
        captchaKey: captchaKey.trim(),
        manualLoginWhenNeeded,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <>
      {error && <div className="error-box">{error}</div>}

      <form onSubmit={handleSubmit}>
        <label htmlFor="targetDomain">Target root domain (or a bare IP address)</label>
        <input
          id="targetDomain"
          placeholder="example.com, or an IP like 203.0.113.5"
          value={targetDomain}
          onChange={(e) => setTargetDomain(e.target.value)}
          required
        />
        <p className="muted" style={{ marginTop: "-0.5rem" }}>
          A bare IP instead of a domain runs a reverse-IP lookup first (hackertarget.com + Shodan
          InternetDB, each result independently confirmed to still resolve to that IP) and starts
          one full, independent scan per domain actually found hosted there. A shared-hosting IP
          can return many unrelated domains belonging to other organizations entirely -- only
          point this at an IP you're authorized to test every domain on.
        </p>

        <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.75rem" }}>
          <input
            type="checkbox"
            checked={singleHostOnlyEffective}
            onChange={(e) => setSingleHostOnly(e.target.checked)}
            disabled={!!singlePageURL.trim()}
          />
          Scan only this exact domain — skip subdomain discovery entirely, ignore any
          in-scope patterns below, and never test anything but the domain above
          {!!singlePageURL.trim() && " — always on while a single-page URL below is set"}
        </label>

        <label htmlFor="singlePageURL">
          Scan only this exact page (optional) — full URL with path, e.g. https://
          {targetDomain.trim() || "example.com"}/some/page. Skips crawling/link-following
          entirely: no other page is ever discovered or tested, but every vulnerability check
          bbtool supports (today's and any added later) still runs fully against this one URL.
          Host-wide checks (ports, WordPress, TLS, DNS) are unaffected and still run against the
          whole host. Implies "scan only this exact domain" above.
        </label>
        <input
          id="singlePageURL"
          placeholder={`https://${targetDomain.trim() || "example.com"}/some/page`}
          value={singlePageURL}
          onChange={(e) => setSinglePageURL(e.target.value)}
        />

        <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.75rem" }}>
          <input
            type="checkbox"
            style={{ width: "auto", marginBottom: 0 }}
            checked={enableSubdomainBruteforce}
            onChange={(e) => setEnableSubdomainBruteforce(e.target.checked)}
            disabled={singleHostOnlyEffective}
          />
          Also brute-force subdomains (active DNS guessing against a large wordlist, plus
          permutation scanning) in addition to subfinder + crt.sh + amass. Off by default,
          since unlike those three passive sources this sends real DNS queries for guessed
          hostnames directly at the target's own nameservers.
          {singleHostOnlyEffective && " — ignored while \"scan only this exact domain\" is checked"}
        </label>

        <label htmlFor="allowPatterns">
          Additional in-scope patterns (optional, one per line — e.g. *.example.org)
          {singleHostOnlyEffective && " — ignored while \"scan only this exact domain\" is checked"}
        </label>
        <textarea
          id="allowPatterns"
          rows={2}
          value={allowPatterns}
          onChange={(e) => setAllowPatterns(e.target.value)}
          disabled={singleHostOnlyEffective}
        />

        <label htmlFor="denyPatterns">
          Out-of-scope exclusions (optional, one per line — e.g. staging.example.com)
        </label>
        <textarea
          id="denyPatterns"
          rows={2}
          value={denyPatterns}
          onChange={(e) => setDenyPatterns(e.target.value)}
        />

        <fieldset style={{ border: "1px solid var(--border, #444)", borderRadius: "6px", padding: "0.75rem 1rem", marginBottom: "0.75rem" }}>
          <legend>Burp Suite integration (optional)</legend>

          <label htmlFor="burpMCPAddr">
            Burp MCP server address (Burp → MCP tab → Server host/port, e.g. 127.0.0.1:9876) —
            lets a "Send to Repeater" button on each finding push that finding's exact request
            straight into a new Burp Repeater tab.
          </label>
          <input
            id="burpMCPAddr"
            placeholder="127.0.0.1:9876"
            value={burpMCPAddr}
            onChange={(e) => setBurpMCPAddr(e.target.value)}
          />
        </fieldset>

        <fieldset>
          <legend>CAPTCHA solving (optional)</legend>

          <label htmlFor="captchaProvider">
            CAPTCHA-solving service — lets the authenticated-crawl and BOLA logins get through a
            Cloudflare Turnstile challenge sitting on the login form, which browser stealth alone
            cannot beat on a hardened widget. The widget's token is solved and injected into the form
            exactly as a real solve. Leave blank to skip (best-effort click, then reports the wall
            honestly).
            <br />
            <strong>Free (self-hosted):</strong> run a local solver once — EzSolver (<code>python
            service.py</code>, :8191), Theyka/Turnstile-Solver (:5000), or camoufox-turnstile-solver
            (<code>docker run …</code>, :8193) — and pick it below; the key field then holds its URL
            (blank = that tool's default localhost port). These use a real stealth browser and clear
            the common managed/invisible Turnstile for free; a forced-interactive widget may still
            need a paid service.
            <br />
            <strong>Paid:</strong> 2Captcha / CapSolver — most reliable, ~$1–2 per 1000 solves; the
            key field holds your API key.
          </label>
          <select
            id="captchaProvider"
            value={captchaProvider}
            onChange={(e) => setCaptchaProvider(e.target.value)}
          >
            <option value="">— none —</option>
            <option value="selfhosted">Free: EzSolver / nodriver (local)</option>
            <option value="theyka">Free: Theyka Turnstile-Solver (local)</option>
            <option value="camoufox">Free: camoufox-turnstile-solver (local)</option>
            <option value="2captcha">Paid: 2Captcha</option>
            <option value="capsolver">Paid: CapSolver</option>
          </select>
          <label htmlFor="captchaKey" style={{ marginTop: "0.5rem" }}>
            API key (paid) — or local solver URL (free; blank = default port)
          </label>
          <input
            id="captchaKey"
            type="password"
            placeholder="API key, or http://127.0.0.1:8191"
            value={captchaKey}
            onChange={(e) => setCaptchaKey(e.target.value)}
            autoComplete="off"
          />

          <label style={{ display: "flex", alignItems: "flex-start", gap: "0.5rem", marginTop: "0.75rem" }}>
            <input
              type="checkbox"
              style={{ width: "auto", marginBottom: 0, marginTop: "0.25rem" }}
              checked={manualLoginWhenNeeded}
              onChange={(e) => setManualLoginWhenNeeded(e.target.checked)}
            />
            <span>
              <strong>Manual login when needed</strong> — for any in-scope host that has a login page but no
              credential/cookie above (or one bbtool can't drive: a Turnstile/OTP/SSO wall), open a browser and let
              you log in by hand. That host is then crawled as the logged-in user and gets the full per-page
              vulnerability battery; hosts with no login are crawled normally. One switch, applies to every host —
              you don't need to add a credential per host.
            </span>
          </label>
        </fieldset>

        <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.75rem" }}>
          <input
            type="checkbox"
            style={{ width: "auto", marginBottom: 0 }}
            checked={enablePortScan}
            onChange={(e) => setEnablePortScan(e.target.checked)}
          />
          Run a full port scan (nmap -p- -sC -sV --script vuln). This checks every port on
          every resolved host and can take a long time per host -- uncheck to skip it.
        </label>

        <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.75rem" }}>
          <input
            type="checkbox"
            style={{ width: "auto", marginBottom: 0 }}
            checked={enableWPScan}
            onChange={(e) => setEnableWPScan(e.target.checked)}
          />
          Run WPScan against any host fingerprinted as WordPress (off by default). WPScan's
          own "aggressive" plugin/theme detection fires a large burst of requests per
          WordPress host and can take many minutes -- requires wpscan installed and, for
          vulnerability-database lookups, a WPScan API token configured server-side (see
          README); check this box to enable it for this scan.
        </label>

        <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.75rem" }}>
          <input
            type="checkbox"
            style={{ width: "auto", marginBottom: 0 }}
            checked={enableDirectoryFuzzing}
            onChange={(e) => setEnableDirectoryFuzzing(e.target.checked)}
          />
          Run webenum:fuzz (off by default)
        </label>

        <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.75rem" }}>
          <input
            type="checkbox"
            style={{ width: "auto", marginBottom: 0 }}
            checked={enableHiddenParamDiscovery}
            onChange={(e) => setEnableHiddenParamDiscovery(e.target.checked)}
          />
          Probe for hidden/unlinked GET parameters (off by default): tries a ~6,450-entry
          wordlist of common parameter names (SecLists' burp-parameter-names.txt, the same
          list Arjun/x8/Burp's own param miner use) against one representative page per
          host, looking for a genuine behavioral change (the value being reflected back, or
          a real response difference) -- never just "the server didn't error," which proves
          nothing on its own. Any parameter that's demonstrably consumed gets folded into
          the normal per-page vulnerability battery (SQLi/XSS/SSRF/BOLA/...) automatically.
          Read-only (GET requests only), but real request volume -- the same category of
          concern as directory fuzzing above.
        </label>

        <fieldset style={{ border: "1px solid var(--border, #444)", borderRadius: "6px", padding: "0.75rem 1rem", marginBottom: "0.75rem" }}>
          <legend style={{ padding: "0 0.25rem" }}>Authenticated scan (optional)</legend>
          <p className="muted" style={{ marginTop: 0 }}>
            Every host is crawled in a real headless browser -- pages are actually opened
            and rendered, not just fetched as raw HTML. Add a row per subdomain that needs
            its own login -- different subdomains often run entirely separate login
            systems (a customer portal vs. an admin panel), so each gets its own username/
            password; credentials are typed into the real login form and submitted, the
            same as a person would. A subdomain with no row here just has its publicly
            accessible pages crawled the same way. A row whose credentials don't work is
            noted and skipped -- it doesn't fail the scan, and that subdomain's public
            pages are still crawled. A subdomain that <em>does</em> log in gets crawled
            while authenticated, and every vulnerability check in this scan also runs
            against those pages. Every host is crawled in full -- there's no page-count
            cutoff, just a per-host time budget (a normal site finishes well within it;
            a pathologically huge/infinite one stops gracefully at the limit instead of
            running forever). One browser process is shared across the whole scan (a
            bounded few tabs at a time, each step time-limited) so this can't hang the
            scan or the machine it's running on.
          </p>
          <p className="muted">
            Use dedicated test accounts, not real/production ones:{" "}
            <strong>credentials are stored in this tool's local database in plain text.</strong>
          </p>

          {credentials.map((row) => (
            <div key={row.key} style={{ marginBottom: "0.75rem" }}>
              <div style={{ display: "flex", gap: "0.5rem", alignItems: "flex-start" }}>
                <input
                  placeholder="admin.example.com"
                  aria-label="Subdomain"
                  value={row.host}
                  onChange={(e) => updateCredentialRow(row.key, "host", e.target.value)}
                  style={{ flex: 1, marginBottom: 0 }}
                />
                <input
                  placeholder="Username or email"
                  aria-label="Username or email"
                  autoComplete="off"
                  value={row.username}
                  onChange={(e) => updateCredentialRow(row.key, "username", e.target.value)}
                  style={{ flex: 1, marginBottom: 0 }}
                />
                <input
                  type="password"
                  placeholder="Password"
                  aria-label="Password"
                  autoComplete="off"
                  value={row.password}
                  onChange={(e) => updateCredentialRow(row.key, "password", e.target.value)}
                  style={{ flex: 1, marginBottom: 0 }}
                />
                <button type="button" className="secondary" onClick={() => removeCredentialRow(row.key)}>
                  Remove
                </button>
              </div>
              <input
                placeholder="Login page URL (optional) -- e.g. https://admin.example.com/portal/access/gateway"
                aria-label="Login page URL (optional)"
                value={row.loginUrl ?? ""}
                onChange={(e) => updateCredentialRow(row.key, "loginUrl", e.target.value)}
                style={{ width: "100%", marginTop: "0.35rem", marginBottom: 0 }}
              />
              <p className="muted" style={{ margin: "0.2rem 0 0" }}>
                Leave blank to let bbtool guess the login page (homepage, /login, /wp-login.php, /admin, ...). If
                authcrawl can't find the real login page on this subdomain, paste its exact URL here instead.
              </p>
              <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", margin: "0.35rem 0 0" }}>
                <input
                  type="checkbox"
                  style={{ width: "auto", marginBottom: 0 }}
                  checked={!!row.manualLogin}
                  onChange={(e) => setCredentials((rows) => rows.map((r) => (r.key === row.key ? { ...r, manualLogin: e.target.checked } : r)))}
                />
                Manual login — bbtool opens a browser, <strong>you</strong> log in by hand (solve the Turnstile/OTP/SSO),
                then it captures your session and crawls as you. Username/password above become optional.
              </label>
            </div>
          ))}
          <button type="button" className="secondary" onClick={addCredentialRow}>
            + Add subdomain login
          </button>

          <p className="muted" style={{ marginTop: "1rem" }}>
            Some logins can't be automated this way at all -- an OTP/2FA step, SSO, or a
            CAPTCHA. For those, log in yourself in a real browser, copy the session cookie
            (from devtools' Application/Storage tab, or Burp), and paste it below instead --
            the automated login form is skipped entirely for a subdomain with a row here.
            One row can cover an exact subdomain, or every subdomain at once with a{" "}
            <code>*.example.com</code> host. If the session dies partway through the scan
            (it gets logged out, or the cookie simply expires), a popup will ask for a fresh
            one instead of silently testing as a logged-out user for the rest of the scan.
          </p>

          {cookieCredentials.map((row) => (
            <div key={row.key} style={{ display: "flex", gap: "0.5rem", marginBottom: "0.5rem", alignItems: "flex-start" }}>
              <input
                placeholder="portal.example.com or *.example.com"
                aria-label="Subdomain"
                value={row.host}
                onChange={(e) => updateCookieRow(row.key, "host", e.target.value)}
                style={{ flex: 1, marginBottom: 0 }}
              />
              <textarea
                placeholder="session=abc123; auth_token=xyz"
                aria-label="Session cookie"
                rows={2}
                value={row.cookie}
                onChange={(e) => updateCookieRow(row.key, "cookie", e.target.value)}
                style={{ flex: 2, marginBottom: 0 }}
              />
              <button type="button" className="secondary" onClick={() => removeCookieRow(row.key)}>
                Remove
              </button>
            </div>
          ))}
          <button type="button" className="secondary" onClick={addCookieRow}>
            + Add session cookie
          </button>

          <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginTop: "0.75rem" }}>
            <input
              type="checkbox"
              style={{ width: "auto", marginBottom: 0 }}
              checked={enableAuthHardeningTest}
              onChange={(e) => setEnableAuthHardeningTest(e.target.checked)}
            />
            Also test authentication hardening (off by default): checks whether the
            session cookie survives login unchanged (session fixation -- read-only), and
            submits 5 deliberately wrong passwords followed by the real one to see if the
            account gets rate-limited or locked. <strong>The second part is a real test
            against the real account above -- it can genuinely lock that account out</strong>,
            which is why this needs its own opt-in; use a dedicated test account, not a
            real one.
          </label>
        </fieldset>

        <fieldset style={{ border: "1px solid var(--border, #444)", borderRadius: "6px", padding: "0.75rem 1rem", marginBottom: "0.75rem" }}>
          <legend style={{ padding: "0 0.25rem" }}>File-upload exploitation testing (optional, off by default)</legend>
          <p className="muted" style={{ marginTop: 0 }}>
            Unlike every other check in this tool, this one <strong>writes to the target</strong>:
            wherever an upload form is found (public or, if login succeeded above,
            authenticated) -- including a file input with no surrounding &lt;form&gt; at
            all, submitted purely via JavaScript (common on React/Vue/Next.js-style
            sites), driven through the real browser so it works the same way a plain
            HTML form does -- it runs roughly 20 real, non-destructive proof-of-concept
            upload attempts per form -- the generic techniques from HackTricks' file-upload
            page (extension-bypass tricks, Content-Type/magic-byte spoofing, path
            traversal, special filenames, filename-based reflected XSS and blind
            command-injection checks, an antivirus-detection check, a size-limit check).
            Every attempt is reported, exploited or not, and every uploaded file's URL is
            included in the findings/report --{" "}
            <strong>this tool does not delete what it uploads, and this uploads far more
            files per form than a single test payload would</strong>; please verify and
            remove the files afterward.
          </p>

          <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: enableFileUploadTest ? "0.5rem" : 0 }}>
            <input
              type="checkbox"
              style={{ width: "auto", marginBottom: 0 }}
              checked={enableFileUploadTest}
              onChange={(e) => setEnableFileUploadTest(e.target.checked)}
            />
            Enable file-upload exploitation testing
          </label>

          {enableFileUploadTest && (
            <label style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <input
                type="checkbox"
                style={{ width: "auto", marginBottom: 0 }}
                checked={fileUploadAcknowledged}
                onChange={(e) => setFileUploadAcknowledged(e.target.checked)}
              />
              I understand this uploads roughly 20 real files per upload form found on
              the target and accept that they won't be automatically cleaned up.
            </label>
          )}
        </fieldset>

        <fieldset style={{ border: "1px solid var(--border, #444)", borderRadius: "6px", padding: "0.75rem 1rem", marginBottom: "0.75rem" }}>
          <legend style={{ padding: "0 0.25rem" }}>BOLA Check (optional)</legend>
          <p className="muted" style={{ marginTop: 0 }}>
            Broken Object Level Authorization (IDOR) testing: log in as two or more roles
            on the same subdomain and see whether one role's session can reach a page that
            only turned up while crawling as a different role -- the classic "does my
            account let me see someone else's data" bug, which needs two real accounts to
            test at all. Add a subdomain, a role name (a free-text label like "admin" or
            "regular user" -- it's not used to guess who's more privileged, just to tell
            findings apart), and that role's login. Add at least two rows with the{" "}
            <strong>same subdomain</strong> and different roles/credentials for this to run
            -- a single role for a host does nothing here. Read-only against pages: this
            never writes anything to the target through the page-comparison check itself.
          </p>

          {bolaCredentials.map((row) => (
            <div key={row.key} style={{ marginBottom: "0.5rem" }}>
            <div style={{ display: "flex", gap: "0.5rem", alignItems: "flex-start" }}>
              <input
                placeholder="app.example.com"
                aria-label="Subdomain"
                value={row.host}
                onChange={(e) => updateBolaRow(row.key, "host", e.target.value)}
                style={{ flex: 1, marginBottom: 0 }}
              />
              <input
                placeholder="Role (e.g. admin)"
                aria-label="Role"
                value={row.role}
                onChange={(e) => updateBolaRow(row.key, "role", e.target.value)}
                style={{ flex: 1, marginBottom: 0 }}
              />
              <input
                placeholder="Username or email"
                aria-label="Username or email"
                autoComplete="off"
                value={row.username}
                onChange={(e) => updateBolaRow(row.key, "username", e.target.value)}
                style={{ flex: 1, marginBottom: 0 }}
              />
              <input
                type="password"
                placeholder="Password"
                aria-label="Password"
                autoComplete="off"
                value={row.password}
                onChange={(e) => updateBolaRow(row.key, "password", e.target.value)}
                style={{ flex: 1, marginBottom: 0 }}
              />
              <button type="button" className="secondary" onClick={() => removeBolaRow(row.key)}>
                Remove
              </button>
            </div>
            <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", margin: "0.35rem 0 0" }}>
                <input
                  type="checkbox"
                  style={{ width: "auto", marginBottom: 0 }}
                  checked={!!row.manualLogin}
                  onChange={(e) => setBolaCredentials((rows) => rows.map((r) => (r.key === row.key ? { ...r, manualLogin: e.target.checked } : r)))}
                />
                Manual login — bbtool opens a browser for this role, <strong>you</strong> log in by hand, then it
                captures that user's session for cross-account (BOLA) testing. Username/password become optional.
              </label>
            </div>
          ))}
          <button type="button" className="secondary" onClick={addBolaRow}>
            + Add role
          </button>

          <label htmlFor="apiDocsSource" style={{ display: "block", marginTop: "1rem" }}>
            API base URL, Swagger/OpenAPI doc URL, Postman collection URL/JSON, or raw pasted JSON (optional)
          </label>
          <textarea
            id="apiDocsSource"
            rows={2}
            placeholder="https://api.example.com  or  https://api.example.com/api/docs  or a pasted OpenAPI/Postman JSON document"
            value={apiDocsSource}
            onChange={(e) => setApiDocsSource(e.target.value)}
          />
          <p className="muted" style={{ marginTop: 0 }}>
            When given, this is read directly instead of relying only on guessed-path
            discovery -- every documented endpoint (from a Swagger/OpenAPI doc OR an
            exported Postman collection, whichever format this turns out to be) gets added
            to the vulnerability scan's targets, and, whenever 2+ BOLA roles above share a
            host, gets cross-tested for object-level authorization (BOLA/IDOR) directly
            against the API: real object IDs are harvested from each role's own "list"
            endpoints, then a role is tried against another role's own object. Read (GET)
            access and same-value write replays (POST/PUT/PATCH resubmitting the owner's
            own current data, so nothing actually changes) are tested --{" "}
            <strong>DELETE is never attempted, under any circumstance.</strong>
          </p>

          <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginTop: "0.5rem" }}>
            <input
              type="checkbox"
              style={{ width: "auto", marginBottom: 0 }}
              checked={enableMassAssignmentTest}
              onChange={(e) => setEnableMassAssignmentTest(e.target.checked)}
            />
            Also test for mass assignment (off by default): for each documented write
            endpoint above that has a matching read endpoint, submits a real request adding
            one extra, undocumented, privilege-shaped field (e.g. <code>isAdmin</code>,{" "}
            <code>role=admin</code>) alongside the endpoint's own fields (kept at their own
            current values) -- <strong>if the target is vulnerable, this can genuinely grant
            the test account extra privileges</strong>, which is why this needs its own
            opt-in; only use it with a dedicated test account.
          </label>

          <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginTop: "0.5rem", marginBottom: enableVerticalBOLAWriteTest ? "0.5rem" : 0 }}>
            <input
              type="checkbox"
              style={{ width: "auto", marginBottom: 0 }}
              checked={enableVerticalBOLAWriteTest}
              onChange={(e) => setEnableVerticalBOLAWriteTest(e.target.checked)}
            />
            Also test vertical (function-level) privilege escalation on WRITE endpoints (off
            by default): for a role above whose name doesn't contain "admin", tries any
            documented POST/PUT/PATCH endpoint whose path looks admin/management/internal-only
            (DELETE is never attempted). Unlike the mass-assignment/read-only checks above,{" "}
            <strong>a successful call here genuinely performs the real action</strong> --
            there's no safe same-value replay for "can a non-admin promote a user or change a
            setting". Endpoints whose path suggests sending an email/notification or a
            payment/crypto/financial transaction are always skipped regardless of this
            setting. Only use this against a target/environment you're prepared to have a
            real admin-level change made to.
          </label>

          {enableVerticalBOLAWriteTest && (
            <label style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <input
                type="checkbox"
                style={{ width: "auto", marginBottom: 0 }}
                checked={verticalBOLAWriteAcknowledged}
                onChange={(e) => setVerticalBOLAWriteAcknowledged(e.target.checked)}
              />
              I understand this will actually perform whatever admin-shaped write action it
              finds a non-admin role can reach, not just detect it.
            </label>
          )}
        </fieldset>

        <fieldset style={{ border: "1px solid var(--border, #444)", borderRadius: "6px", padding: "0.75rem 1rem", marginBottom: "0.75rem" }}>
          <legend style={{ padding: "0 0.25rem" }}>Auto-registration testing (optional)</legend>
          <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: enableAutoRegisterTest ? "0.5rem" : 0 }}>
            <input
              type="checkbox"
              style={{ width: "auto", marginBottom: 0 }}
              checked={enableAutoRegisterTest}
              onChange={(e) => setEnableAutoRegisterTest(e.target.checked)}
            />
            When a crawled page's form looks like registration/signup (2+ password fields, a
            confirm-password field, or register/signup wording), smartly fill it in and submit
            it: a fresh, real, disposable email address (a random{" "}
            <code>@mailinator.com</code> address -- no signup/API key needed, publicly readable
            at mailinator.com), a freshly generated strong password, and realistic values for
            every other field (name/phone/address/company/etc., a "I agree to the Terms"
            checkbox checked so the submission isn't rejected). Best-effort polls that inbox for
            a verification email and follows its confirmation link. <strong>This genuinely
            creates a real account on the target</strong> -- the generated email/username/
            password are always reported back in a finding either way, so the account stays
            usable for further authenticated testing.
          </label>

          {enableAutoRegisterTest && (
            <label style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <input
                type="checkbox"
                style={{ width: "auto", marginBottom: 0 }}
                checked={autoRegisterAcknowledged}
                onChange={(e) => setAutoRegisterAcknowledged(e.target.checked)}
              />
              I understand this will actually create a real account on the target using a
              disposable email address, not just detect that registration is possible.
            </label>
          )}
        </fieldset>

        <fieldset style={{ border: "1px solid var(--border, #444)", borderRadius: "6px", padding: "0.75rem 1rem", marginBottom: "0.75rem" }}>
          <legend style={{ padding: "0 0.25rem" }}>Business logic &amp; race conditions (best-effort, optional)</legend>
          <p className="muted" style={{ marginTop: 0 }}>
            Both of these are heuristic, best-effort checks -- there's no generic way to know
            what a given business actually intends to allow, so every result is reported as
            evidence to verify manually, never a proven exploit.
          </p>

          <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.5rem" }}>
            <input
              type="checkbox"
              style={{ width: "auto", marginBottom: 0 }}
              checked={enableBusinessLogicTest}
              onChange={(e) => setEnableBusinessLogicTest(e.target.checked)}
            />
            Business logic testing: submits a negative and a zero value into any detected
            price/quantity/amount field (<strong>a real request against the target</strong>),
            and fetches a later step of any detected multi-step workflow (checkout/step-3,
            say) directly with a fresh session to see if it's reachable without completing
            earlier steps (read-only).
          </label>

          <label style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <input
              type="checkbox"
              style={{ width: "auto", marginBottom: 0 }}
              checked={enableRaceConditionTest}
              onChange={(e) => setEnableRaceConditionTest(e.target.checked)}
            />
            Race-condition testing: fires a burst of concurrent, identical requests at a
            narrowly-scoped set of discovered forms (coupon/redeem/vote/claim-shaped actions
            only -- never anything that reads as payment/checkout/transfer/deletion) to check
            whether a single-use action can be triggered more than once at the same time.{" "}
            <strong>This has real side effects: it actually performs the action several times
            over</strong>, so only use it against a test account/coupon you don't mind being
            consumed repeatedly.
          </label>

          <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginTop: "0.5rem" }}>
            <input
              type="checkbox"
              style={{ width: "auto", marginBottom: 0 }}
              checked={enableStoredXSSTest}
              onChange={(e) => setEnableStoredXSSTest(e.target.checked)}
            />
            Stored (second-order) XSS testing: submits a distinctive, non-executing marker (a
            fake HTML tag name, not a real script) into every field of discovered forms{" "}
            <strong>(a real request against the target)</strong>, then checks other already-known
            pages for that marker showing up unescaped -- e.g. a "bio" field that later renders
            on a public profile page. Only use it against a test account, since it stores real
            data.
          </label>

          <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginTop: "0.5rem" }}>
            <input
              type="checkbox"
              style={{ width: "auto", marginBottom: 0 }}
              checked={enableRequestSmugglingTest}
              onChange={(e) => setEnableRequestSmugglingTest(e.target.checked)}
            />
            HTTP request smuggling testing: sends a crafted request per crawled page whose
            Content-Length and Transfer-Encoding headers deliberately disagree about where the
            body ends, timing whether the response hangs (the standard CL.TE/TE.CL desync
            signal). Read-only -- it never attempts to smuggle a second request's content into
            another user's response -- but <strong>even a "safe" timing probe carries a small,
            recognized risk of disrupting a genuinely vulnerable proxy's request queue for other
            concurrent users</strong>, so only use it with authorization.
          </label>

          <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginTop: "0.5rem" }}>
            <input
              type="checkbox"
              style={{ width: "auto", marginBottom: 0 }}
              checked={enableBlindSQLiExtractionTest}
              onChange={(e) => setEnableBlindSQLiExtractionTest(e.target.checked)}
            />
            Blind SQL injection data extraction: boolean-blind SQLi detection itself always
            runs (read-only). Enabling this goes further -- once a parameter is confirmed
            injectable, it binary-searches out the database's own real version banner one
            character at a time (up to ~220 additional read-only requests per confirmed
            injection point) as concrete proof of extraction, not just a positive/negative
            result.
          </label>

          <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginTop: "0.5rem" }}>
            <input
              type="checkbox"
              style={{ width: "auto", marginBottom: 0 }}
              checked={enableCVELookup}
              onChange={(e) => setEnableCVELookup(e.target.checked)}
            />
            CVE lookup: for each detected Server/X-Powered-By/X-Generator/X-Aspnet-Version
            header, queries the public National Vulnerability Database (nvd.nist.gov) for
            known, high-severity CVEs matching that exact product and version -- correlation
            only, it never downloads or runs a matching exploit. <strong>Sends a generic
            product-name-and-version string (never this target's URL/domain) to a third
            party (NVD)</strong>, which is why it needs its own opt-in.
          </label>

          <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginTop: "0.5rem" }}>
            <input
              type="checkbox"
              style={{ width: "auto", marginBottom: 0 }}
              checked={enableCredentialCorrelation}
              onChange={(e) => setEnableCredentialCorrelation(e.target.checked)}
            />
            Credential-reuse correlation: when this scan finds a leaked secret (an AWS/
            Stripe/GitHub/Slack/SendGrid key, or a username/password pair from an exposed
            .env/wp-config.php) or cracks a JWT signing secret, actively try reusing it
            elsewhere in the same scan -- a read-only identity check against the cloud
            provider's own API for a cloud key, or a real login/API-request attempt against
            a discovered login form/API endpoint/JWT-protected page. Turns a passive "secret
            found" (Low: information disclosure) into a confirmed "secret grants real
            access" (Critical) wherever that's genuinely reproducible. <strong>More invasive
            than the passive detection this builds on</strong> -- it issues real login
            attempts and forged-auth replays using material this scan itself recovered,
            which has real consequences (account lockout, an alerted security team) if the
            credential turns out to still be live, which is why it needs its own opt-in.
          </label>
        </fieldset>

        <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.75rem" }}>
          <input
            type="checkbox"
            style={{ width: "auto", marginBottom: 0 }}
            checked={checkCDNScripts}
            onChange={(e) => setCheckCDNScripts(e.target.checked)}
          />
          Also check CDN-hosted JS libraries (e.g. code.jquery.com, cdnjs.cloudflare.com)
          for known vulnerabilities, not just scripts served from the target itself. This
          fetches those public files directly -- a deliberate, narrow exception to "only
          in-scope hosts are contacted", since it's a read-only request for a static file
          used to identify what's already being loaded on the target's pages.
        </label>

        <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.75rem" }}>
          <input
            type="checkbox"
            style={{ width: "auto", marginBottom: 0 }}
            checked={enableVisibleBrowserDemo}
            onChange={(e) => setEnableVisibleBrowserDemo(e.target.checked)}
          />
          Watch it happen: opens a real, visible browser window that navigates to whatever
          page is currently being tested (SQLi, XSS, and everything else in the main
          per-page check loop), so you can watch a scan happen live -- e.g. for
          demonstrations or teaching. Purely cosmetic: it never changes how any check
          actually confirms a finding -- most checks (SQLi, command injection, SSRF, ...)
          send plain HTTP requests and were never browser-driven to begin with; this just
          adds a best-effort navigation alongside them.
        </label>

        <label style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
          <input
            type="checkbox"
            style={{ width: "auto", marginBottom: 0 }}
            checked={authorized}
            onChange={(e) => setAuthorized(e.target.checked)}
          />
          I own this target or have explicit written authorization to test it (e.g. a bug
          bounty program's published scope, or a signed pentest agreement).
        </label>

        <div className="actions">
          <button type="submit" disabled={submitting}>
            {submitting ? submittingLabel : submitLabel}
          </button>
        </div>
      </form>
    </>
  );
}
