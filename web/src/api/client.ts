// CreateScanResult is POST /api/scans' response shape. A plain domain
// target returns just { id }. A bare IP address instead triggers a
// reverse-IP scan: bbtool discovers every domain actually hosted there
// (see internal/modules/reverseip's own doc comment) and launches one
// independent, fully normal scan per domain found -- returning { scans }
// instead, one entry per discovered domain, each either a real created
// scan (id set) or a reason it couldn't be started (error set, e.g.
// already running from an earlier scan). Every discovered domain is
// always listed, successful or not, so nothing about what an IP scan
// actually covered is ever silently hidden from the person who
// launched it.
export interface IPScanEntry {
  domain: string;
  id?: string;
  error?: string;
  sources: string[];
}
export type CreateScanResult = { id: string } | { sourceIP: string; scans: IPScanEntry[] };

export interface Scan {
  id: string;
  targetDomain: string;
  scopeJson: string;
  status: "pending" | "running" | "completed" | "error" | "failed" | "cancelled" | "deleting";
  phase: string;
  error?: string;
  createdAt: string;
  completedAt?: string;
  // When the CURRENT phase (see `phase`) last started -- distinct from
  // createdAt, which never changes across a cancel/resume cycle. Use
  // this (not createdAt) to show accurate "time in this phase".
  phaseStartedAt?: string;
}

// GlobalStats is a read-only aggregate across every scan ever run --
// purely a dashboard summary, never anything that drives scan behavior.
export interface GlobalStats {
  totalScans: number;
  runningScans: number;
  completedScans: number;
  totalAssets: number;
  totalFindings: number;
  exploitedCount: number;
  findingsBySeverity: Record<string, number>;
}

export interface Port {
  port: number;
  protocol: string;
  service: string;
  product: string;
  version: string;
  extraInfo: string;
  tunnel?: string;
}

export interface Asset {
  id: number;
  scanId: string;
  subdomain: string;
  resolvedIps: string;
  httpStatus: number;
  title: string;
  techJson: string;
  techDetailJson?: string;
  finalUrl: string;
  portsJson: string;
  createdAt: string;
}

// A host is only worth presenting as a clickable link once it's been
// confirmed live with a normal (non-error) response -- 2xx/3xx. 4xx/5xx
// or a host that never responded (httpStatus 0) means opening it in a
// browser would just be a 403/404/timeout.
export function isOpenable(httpStatus: number): boolean {
  return httpStatus >= 200 && httpStatus < 400;
}

export interface Finding {
  id: number;
  scanId: string;
  assetId?: number;
  source: string;
  title: string;
  severity: string;
  description?: string;
  evidence?: string;
  url?: string;
  exploited?: boolean;
  rawRequest?: string;
  hasScreenshot?: boolean;
  createdAt: string;
}

// REQUEST_TIMEOUT_MS bounds every plain API call. Found live: with no
// timeout at all, a request that lands while the backend is mid-restart
// or its DB connection is saturated just hangs forever -- the fetch
// promise never resolves OR rejects, so a page like History.tsx (a
// bare `api.listScans().then(...).catch(...)`) sits on "Loading..."
// permanently with no error ever surfacing. This turns that into a
// visible, actionable error instead of an indefinite silent hang.
const REQUEST_TIMEOUT_MS = 20_000;

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const res = await fetch(`/api${path}`, {
      headers: { "Content-Type": "application/json" },
      ...init,
      signal: init?.signal ?? controller.signal,
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({ error: res.statusText }));
      throw new Error(body.error ?? `request failed: ${res.status}`);
    }
    return await res.json();
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") {
      throw new Error(`request timed out after ${REQUEST_TIMEOUT_MS / 1000}s -- the server may be restarting or overloaded`);
    }
    throw e;
  } finally {
    clearTimeout(timeout);
  }
}

export interface AuthCredential {
  host: string;
  username: string;
  password: string;
  // Optional: the exact login page URL to navigate to for this host,
  // instead of authcrawl's own guessed search (homepage + a short
  // curated list of common paths like /login, /wp-login.php). Set this
  // when the real login page lives somewhere that guessed list doesn't
  // cover.
  loginUrl?: string;
}

export interface BOLACredential {
  host: string;
  role: string;
  username: string;
  password: string;
  // Optional pasted session cookie for this role. When set, the role
  // authenticates via this cookie instead of a scripted username/password
  // login (same accepted shapes as CookieCredential.cookie). A row with a
  // cookie does not need username/password.
  cookie?: string;
}

export interface CookieCredential {
  host: string;
  cookie: string;
}

export interface CreateScanInput {
  targetDomain: string;
  allowPatterns?: string[];
  denyPatterns?: string[];
  enablePortScan: boolean;
  enableWPScan?: boolean;
  enableDirectoryFuzzing?: boolean;
  enableHiddenParamDiscovery?: boolean;
  authCredentials?: AuthCredential[];
  enableFileUploadTest?: boolean;
  checkCDNScripts?: boolean;
  bolaCredentials?: BOLACredential[];
  cookieCredentials?: CookieCredential[];
  enableAuthHardeningTest?: boolean;
  enableBusinessLogicTest?: boolean;
  enableRaceConditionTest?: boolean;
  apiDocsSource?: string;
  maxRps?: number;
  enableMassAssignmentTest?: boolean;
  enableStoredXSSTest?: boolean;
  enableRequestSmugglingTest?: boolean;
  enableVerticalBOLAWriteTest?: boolean;
  enableAggressiveExploit?: boolean;
  enableBlindSQLiExtractionTest?: boolean;
  enableCVELookup?: boolean;
  enableVisibleBrowserDemo?: boolean;
  enableLiveBrowser?: boolean;
  singleHostOnly?: boolean;
  singlePageURL?: string;
  crawlFromSinglePageURL?: boolean;
  enableCredentialCorrelation?: boolean;
  enableSubdomainBruteforce?: boolean;
  enableAutoRegisterTest?: boolean;
  burpMCPAddr?: string;
}

// A scan's scope_json is stored as-is server-side; parse it to read
// scan-level options like whether port scanning was enabled.
export function parseScope(scopeJson: string): { enablePortScan?: boolean; enableWPScan?: boolean; enableDirectoryFuzzing?: boolean; burpMCPAddr?: string; singlePageURL?: string; enableLiveBrowser?: boolean } {
  try {
    return JSON.parse(scopeJson);
  } catch {
    return {};
  }
}

// scopeToRescanInput turns a completed scan's stored scope_json back
// into a CreateScanInput for "Rescan" -- same configuration, a brand
// new scan record, the original left untouched. The stored JSON uses
// the scope.Scope field names (notably "rootDomain"), one of which
// ("rootDomain" -> "targetDomain") differs from what POST /api/scans
// expects; every other field name is identical between the two, so
// this is a rename plus a pass-through, not a real transformation.
export function scopeToRescanInput(scopeJson: string): CreateScanInput | null {
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(scopeJson);
  } catch {
    return null;
  }
  const targetDomain = parsed.rootDomain;
  if (typeof targetDomain !== "string" || !targetDomain) return null;
  return {
    targetDomain,
    allowPatterns: (parsed.allowPatterns as string[]) ?? [],
    denyPatterns: (parsed.denyPatterns as string[]) ?? [],
    enablePortScan: Boolean(parsed.enablePortScan),
    enableWPScan: Boolean(parsed.enableWPScan),
    enableDirectoryFuzzing: Boolean(parsed.enableDirectoryFuzzing),
    enableHiddenParamDiscovery: Boolean(parsed.enableHiddenParamDiscovery),
    authCredentials: (parsed.authCredentials as AuthCredential[]) ?? [],
    enableFileUploadTest: Boolean(parsed.enableFileUploadTest),
    checkCDNScripts: Boolean(parsed.checkCDNScripts),
    bolaCredentials: (parsed.bolaCredentials as BOLACredential[]) ?? [],
    cookieCredentials: (parsed.cookieCredentials as CookieCredential[]) ?? [],
    enableAuthHardeningTest: Boolean(parsed.enableAuthHardeningTest),
    enableBusinessLogicTest: Boolean(parsed.enableBusinessLogicTest),
    enableRaceConditionTest: Boolean(parsed.enableRaceConditionTest),
    apiDocsSource: typeof parsed.apiDocsSource === "string" ? parsed.apiDocsSource : "",
    maxRps: typeof parsed.maxRps === "number" ? parsed.maxRps : 0,
    enableMassAssignmentTest: Boolean(parsed.enableMassAssignmentTest),
    enableStoredXSSTest: Boolean(parsed.enableStoredXSSTest),
    enableRequestSmugglingTest: Boolean(parsed.enableRequestSmugglingTest),
    enableVerticalBOLAWriteTest: Boolean(parsed.enableVerticalBOLAWriteTest),
    enableAggressiveExploit: Boolean(parsed.enableAggressiveExploit),
    enableBlindSQLiExtractionTest: Boolean(parsed.enableBlindSQLiExtractionTest),
    enableCVELookup: Boolean(parsed.enableCVELookup),
    enableVisibleBrowserDemo: Boolean(parsed.enableVisibleBrowserDemo),
    enableLiveBrowser: Boolean(parsed.enableLiveBrowser),
    singleHostOnly: Boolean(parsed.singleHostOnly),
    singlePageURL: typeof parsed.singlePageURL === "string" ? parsed.singlePageURL : "",
    crawlFromSinglePageURL: Boolean(parsed.crawlFromSinglePageURL),
    enableCredentialCorrelation: Boolean(parsed.enableCredentialCorrelation),
    enableSubdomainBruteforce: Boolean(parsed.enableSubdomainBruteforce),
    enableAutoRegisterTest: Boolean(parsed.enableAutoRegisterTest),
    burpMCPAddr: typeof parsed.burpMCPAddr === "string" ? parsed.burpMCPAddr : "",
  };
}

export const api = {
  createScan: (input: CreateScanInput) =>
    request<CreateScanResult>("/scans", { method: "POST", body: JSON.stringify(input) }),
  listScans: () => request<Scan[]>("/scans"),
  getStats: () => request<GlobalStats>("/stats"),
  getScan: (id: string) => request<Scan>(`/scans/${id}`),
  cancelScan: (id: string) => request<{ status: string }>(`/scans/${id}/cancel`, { method: "POST" }),
  // resumeScan continues a cancelled/failed scan from wherever it
  // stopped. Pass newConfig to also edit its settings first (e.g. add
  // BOLA credentials or an API docs source) -- the backend figures out
  // whether that requires re-running an earlier phase than the one it
  // actually stopped in, and resumes from whichever is earlier.
  resumeScan: (id: string, newConfig?: CreateScanInput) =>
    request<{ status: string }>(`/scans/${id}/resume`, {
      method: "POST",
      body: newConfig ? JSON.stringify(newConfig) : undefined,
    }),
  deleteScan: (id: string) => request<{ status: string }>(`/scans/${id}`, { method: "DELETE" }),
  // submitSessionCookie answers the "session expired" popup: applies a
  // freshly-pasted cookie for host, resuming authenticated testing on
  // it wherever it paused. Fails with a clear error if this scan has no
  // authenticated session tracked for that host at all (e.g. a stale
  // popup left open after the scan finished).
  submitSessionCookie: (scanId: string, host: string, role: string, cookie: string) =>
    request<{ status: string }>(`/scans/${scanId}/session-cookie`, {
      method: "POST",
      body: JSON.stringify({ host, role, cookie }),
    }),
  // skipPage is the Live Activity view's per-page Skip control --
  // stops every further vulnerability check against that exact page
  // (whatever already ran stays recorded) for the rest of the scan. If
  // url is itself a directory (ends in "/"), this also stops testing
  // on everything discovered under it. One-way/permanent -- there is
  // no undo. host/url identify the page exactly the way every
  // per-check call in the backend's own formchecks battery already
  // does.
  skipPage: (scanId: string, host: string, url: string) =>
    request<{ status: string }>(`/scans/${scanId}/pages/skip`, {
      method: "POST",
      body: JSON.stringify({ host, url }),
    }),
  // listSkippedPages hydrates which pages are already marked skipped on
  // page load/reload -- the live "page-skip" SSE event covers every
  // change from that point on.
  listSkippedPages: (scanId: string) => request<{ urls: string[] }>(`/scans/${scanId}/pages/skipped`),
  listAssets: (id: string) => request<Asset[]>(`/scans/${id}/assets`),
  listFindings: (id: string, severity?: string) =>
    request<Finding[]>(`/scans/${id}/findings${severity ? `?severity=${severity}` : ""}`),
  // listLogs returns every Activity line ever recorded for the scan --
  // used to repopulate the Activity view on page load, so reopening a
  // scan (and, above all, resuming a cancelled/failed one) shows its
  // whole history instead of starting blank until the next live event.
  listLogs: (id: string) => request<LogEventData[]>(`/scans/${id}/logs`),
  // sendFindingToRepeater pushes one finding's exact captured raw
  // request into a new Burp Repeater tab via Burp's own MCP server, at
  // the scan's configured burpMCPAddr. Fails with a clear error if the
  // scan has no Burp MCP address set, or if this particular finding
  // has no raw request captured (not every check is wired up to
  // capture one yet).
  sendFindingToRepeater: (scanId: string, findingId: number) =>
    request<{ status: string }>(`/scans/${scanId}/findings/${findingId}/send-to-repeater`, { method: "POST" }),
  // hohExploit asks the backend to go further on one finding. The
  // response shape depends on what's actually possible for that
  // finding's category -- there's no single meaning of "success" here:
  //   - status "started" (202): a real background exploitation attempt
  //     (currently: SQL injection via the real sqlmap binary) is
  //     running; the actual result arrives later as a new finding over
  //     the scan's existing SSE stream, not a response to this call.
  //   - status "already-exploited" (200): this finding was already
  //     independently confirmed at detection time -- nothing further to
  //     run, message explains why.
  //   - status "poc-generated" (200): a real, ready-to-use proof-of-
  //     concept was generated synchronously (currently: CSRF) -- `poc`
  //     carries the HTML to open/save.
  //   - status "exploit-guide" (200): this finding was already
  //     independently confirmed (Exploited:true) and bbtool has a real,
  //     finding-specific step-by-step manual-exploitation guide for its
  //     category (see internal/api/exploitguide.go) -- `steps` carries
  //     the concrete steps, built from this exact finding's own captured
  //     data, only ever offered because the exploit is already
  //     cross-verified to work, never a generic template.
  //   - status "not-exploitable" (200): this category has no safe/
  //     meaningful further automated action -- message explains why,
  //     honestly, rather than silently doing nothing or pretending.
  // A request that fails outright (missing prerequisites, tool not
  // installed) throws, same as before.
  hohExploit: (scanId: string, findingId: number, sessionCookie?: string) =>
    request<{ status: string; message?: string; poc?: string; steps?: string[]; evidence?: string; screenshotPng?: string }>(
      `/scans/${scanId}/findings/${findingId}/exploit`,
      sessionCookie
        ? { method: "POST", body: JSON.stringify({ sessionCookie }) }
        : { method: "POST" },
    ),
  // selectedFindingIds, when given, restricts the generated report to
  // exactly those findings (backend: getReport's "ids" query param) --
  // omitted entirely (undefined, or every finding already selected)
  // includes everything, same as before this existed.
  reportUrl: (id: string, format: "md" | "html" | "docx", selectedFindingIds?: number[]) => {
    const base = `/api/scans/${id}/report?format=${format}`;
    return selectedFindingIds ? `${base}&ids=${selectedFindingIds.join(",")}` : base;
  },
};

export interface ScanEvent {
  type: "phase" | "progress" | "asset" | "finding" | "finding-update" | "log" | "done" | "sessionExpired" | "dbUnavailable" | "dbRestored";
  data: unknown;
}

export interface PhaseEventData {
  phase: string;
  index: number;
  total: number;
  startedAt: number; // unix ms
}

export interface ProgressEventData {
  phase: string;
  done: number;
  total: number;
}

export interface LogEventData {
  message: string;
  at: number; // unix ms
}

export interface SessionExpiredEventData {
  host: string;
  // role names which BOLA/IDOR role's session expired (e.g. "PR"), so the
  // popup can ask for that specific role's fresh cookie. Empty/absent for
  // the host's single main authenticated session.
  role?: string;
}

export function subscribeToScan(id: string, onEvent: (ev: ScanEvent) => void): () => void {
  const source = new EventSource(`/api/scans/${id}/events`);
  const types: ScanEvent["type"][] = ["phase", "progress", "asset", "finding", "finding-update", "log", "done", "sessionExpired", "dbUnavailable", "dbRestored"];
  for (const type of types) {
    source.addEventListener(type, (e) => {
      const msgEvent = e as MessageEvent<string>;
      try {
        onEvent({ type, data: JSON.parse(msgEvent.data) });
      } catch {
        // ignore malformed frames
      }
    });
  }
  return () => source.close();
}

// ---- Live Browser (scope.enableLiveBrowser) ----

export interface LiveSummary {
  id: number;
  time: string;
  module: string;
  method: string;
  url: string;
  host: string;
  status: number;
  reqSize: number;
  respSize: number;
  contentType?: string;
  durationMs: number;
  error?: string;
  tunnel?: boolean;
}

export interface LiveStats {
  active: boolean;
  total: number;
  byModule: Record<string, number>;
}

export interface LiveEntry extends LiveSummary {
  reqHeaders: string;
  reqTruncated: boolean;
  respHeaders: string;
  respTruncated: boolean;
  reqBody: string;
  respBody: string;
  respBinary: boolean;
}

export type LiveEvent =
  | { type: "snapshot"; data: { stats: LiveStats; entries: LiveSummary[] } }
  | { type: "batch"; data: LiveSummary[] }
  | { type: "stats"; data: LiveStats }
  | { type: "stopped"; data: LiveStats };

// subscribeLive streams a scan's live request feed. The server answers
// 404 until the scan's tap exists (scan queued / not started), so this
// reconnects every few seconds until it gets a stream, and stops
// reconnecting once the tap reports "stopped".
export function subscribeLive(
  id: string,
  onEvent: (ev: LiveEvent) => void,
  onState: (connected: boolean) => void,
  keepRetrying: () => boolean,
): () => void {
  let source: EventSource | null = null;
  let retry: ReturnType<typeof setTimeout> | null = null;
  let closed = false;
  let finished = false;
  const connect = () => {
    if (closed || finished) return;
    source = new EventSource(`/api/scans/${id}/live/stream`);
    source.onopen = () => onState(true);
    for (const type of ["snapshot", "batch", "stats", "stopped"] as const) {
      source.addEventListener(type, (e) => {
        try {
          const data = JSON.parse((e as MessageEvent<string>).data);
          if (type === "stopped") finished = true;
          onEvent({ type, data } as LiveEvent);
        } catch {
          // ignore malformed frames
        }
      });
    }
    source.onerror = () => {
      onState(false);
      source?.close();
      if (!closed && !finished && keepRetrying()) retry = setTimeout(connect, 3000);
    };
  };
  connect();
  return () => {
    closed = true;
    if (retry) clearTimeout(retry);
    source?.close();
  };
}

export function getLiveEntry(scanId: string, entryId: number): Promise<LiveEntry> {
  return request<LiveEntry>(`/scans/${scanId}/live/entries/${entryId}`);
}

// queryLive asks the server for captured requests of one module and/or
// matching a URL search, newest first. The pane only holds the newest
// few thousand rows itself, which a noisy module (fuzz) can fill alone.
// before: only requests older than this id (paging through history).
export function queryLive(scanId: string, module: string, q: string, limit = 500, before = 0): Promise<LiveSummary[]> {
  const p = new URLSearchParams();
  if (before > 0) p.set("before", String(before));
  if (module) p.set("module", module);
  if (q) p.set("q", q);
  p.set("limit", String(limit));
  return request<LiveSummary[]>(`/scans/${scanId}/live/entries?${p.toString()}`);
}
