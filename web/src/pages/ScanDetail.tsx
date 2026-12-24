import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  api,
  Asset,
  Finding,
  isOpenable,
  LogEventData,
  parseScope,
  PhaseEventData,
  ProgressEventData,
  Scan,
  SessionExpiredEventData,
  subscribeToScan,
} from "../api/client";
import { SeverityBadge, StatusBadge } from "../components/SeverityBadge";
import { SeverityDonut } from "../components/SeverityDonut";
import LivePane from "../components/LivePane";
import PortsPanel, { PortChips } from "../components/PortsPanel";

const PHASES = ["recon", "probe", "portscan", "webenum", "dorking", "wpscan", "authcrawl", "vuln", "report", "done"];

// splitLogTag pulls the "module: " prefix every o.log() call on the
// backend writes (e.g. "webenum: checking...", "jwtscan: found...")
// off the front of a log line, so it can be rendered as its own
// colored tag instead of just being part of an undifferentiated wall
// of text -- a line with no such prefix is shown as-is.
function splitLogTag(message: string): { tag: string | null; rest: string } {
  const m = message.match(/^([a-zA-Z0-9_-]+(?::[a-zA-Z0-9_-]+)?):\s(.*)$/s);
  if (!m) return { tag: null, rest: message };
  return { tag: m[1], rest: m[2] };
}

// truncate keeps the Hand-to-Hand Exploit status text from blowing up
// a findings-table row's height when the backend's honest explanation
// (an "already exploited" note, or a specific not-exploitable reason)
// runs to a full paragraph -- the full text is still available via the
// title attribute (hover), same tooltip convention this page already
// uses for the button itself.
function truncate(message: string, maxLen: number): string {
  if (message.length <= maxLen) return message;
  return message.slice(0, maxLen - 1).trimEnd() + "…";
}

// extractManualPoC pulls a trailing "Manual PoC (...): <value>" sentence
// off a finding's Description (several XSS-confirmation modules append
// one to a real, alert()-based payload/URL a human can paste into their
// own browser to see it fire) and returns it separately so the UI can
// render it in its own highlighted block -- found live: buried at the
// tail of one long paragraph, it read as invisible/unchanged next to the
// (unavoidably still short, internal-marker-based) Evidence cell right
// above it, even though the two fields answer different questions.
function extractManualPoC(description?: string): string | null {
  if (!description) return null;
  const idx = description.indexOf("Manual PoC (");
  if (idx === -1) return null;
  const colonIdx = description.indexOf("): ", idx);
  if (colonIdx === -1) return null;
  return description.slice(colonIdx + 3).trim();
}

// classifyLogLine sorts a live log line into one of four categories so
// each renders in a visibly distinct format, per an explicit user ask:
// every step verbose, but a confirmed exploit unmistakable at a glance
// rather than reading the same as routine narration.
//   - "exploited": persistFindingWithRequest's own literal "EXPLOITED
//     [...]" prefix (see scan.go) -- a real, confirmed successful
//     exploit, never guessed at from severity/wording alone.
//   - "finding": its "finding [...]" counterpart -- a result, but not
//     (yet) a confirmed exploit.
//   - "attempt": an exploit/technique currently being tried -- nearly
//     every onAttempt callback across this codebase already phrases
//     these as "trying X" (blindsqli, nosqli, sqliauthbypass, sqlmap's
//     own wrapped output, uploadtest, ...), so this is real, existing
//     text, not a new convention invented just for styling.
//   - "step": everything else -- ordinary progress narration.
function classifyLogLine(message: string, rest: string): "exploited" | "finding" | "attempt" | "step" {
  if (message.startsWith("EXPLOITED [")) return "exploited";
  if (message.startsWith("finding [")) return "finding";
  if (/^trying\b/i.test(rest)) return "attempt";
  return "step";
}

// extractPageURL pulls the first absolute http(s) URL out of an
// Activity line's own text -- every per-page check this tool runs
// already logs the exact page it's testing somewhere in its message
// (fetched/testing/found at .../checking ...), so this is what lets a
// Skip button appear next to ANY line that names a specific page,
// without the backend having to emit a separate structured event just
// for this. Trims a handful of trailing punctuation a sentence commonly
// ends a URL with (".", ",", ")") so "...at https://x/y." doesn't skip
// https://x/y.
function extractPageURL(text: string): string | null {
  const m = text.match(/https?:\/\/[^\s"'<>]+/);
  if (!m) return null;
  return m[0].replace(/[.,)]+$/, "");
}

// isDirectoryURL mirrors the backend's own internal/scan/pageskip.go
// isDirectoryURL exactly (same "ends in a trailing slash" convention
// webenum/fuzz's own directory discovery already uses) -- kept in sync
// with it deliberately, since this is what tells the button here
// whether skipping this exact URL will also cover everything discovered
// under it.
function isDirectoryURL(pageURL: string): boolean {
  try {
    return new URL(pageURL).pathname.endsWith("/");
  } catch {
    return pageURL.endsWith("/");
  }
}

// isEffectivelySkipped mirrors the backend's own isPageSkipped: true
// either for an exact match in skipped, or when pageURL falls under a
// directory URL that's in skipped (see isDirectoryURL) -- so a page
// under an already-skipped directory (like /twiki/readme.txt under a
// skipped /twiki/) renders as already-skipped too, not as a live
// button, even though it was never individually clicked.
function isEffectivelySkipped(pageURL: string, skipped: Set<string>): boolean {
  if (skipped.has(pageURL)) return true;
  for (const skippedURL of skipped) {
    if (!isDirectoryURL(skippedURL)) continue;
    if (pageURL.startsWith(skippedURL) || pageURL + "/" === skippedURL) return true;
  }
  return false;
}

// tagClass groups the many module prefixes this tool logs under into
// a handful of colors so the live feed reads at a glance -- which
// phase/category a line belongs to -- without needing a legend.
function tagClass(tag: string): string {
  const t = tag.toLowerCase();
  if (t === "system") return "log-tag-system";
  if (t.includes("nuclei") || t === "vuln") return "log-tag-vuln";
  if (t.includes("wpscan") || t.includes("dorking")) return "log-tag-amber";
  if (t.includes("jwt") || t.includes("bola") || t.includes("nosqli") || t.includes("auth") || t.includes("csrf") || t.includes("cors")) return "log-tag-auth";
  if (t.includes("upload") || t.includes("jslibs") || t.includes("fuzz")) return "log-tag-upload";
  return "log-tag-recon";
}

// The Activity log can grow to hundreds of thousands of lines over a long
// scan. Auto-clean (see autoCleanEnabled below) trims the browser-side view
// once it passes LOG_AUTOCLEAN_THRESHOLD lines -- the full history always
// stays in the DB (listLogs / the eventual report keep seeing everything)
// -- but a plain in-memory slice would come right back on the next page
// load, since listLogs re-fetches the whole history. These two helpers
// persist how many of the oldest lines have been cleared, per scan, in
// localStorage, so a refresh re-applies the same trim instead of
// un-clearing it. "Restore" (restoreClearedLogs below) is the only way
// those lines come back.
const LOG_TRIM_STORAGE_PREFIX = "bbtool:logsTrimmed:";
// LOG_AUTOCLEAN_THRESHOLD is the line count that triggers a one-time
// auto-clean sweep on the browser-side view whenever it's ON -- the
// INSTANT the view would hold more than this many lines, everything
// currently shown is cleared and the view restarts from that point. This
// is deliberately a one-off sweep per crossing, NOT a steady rolling cap
// that keeps re-clipping every single subsequent line (that shape was
// tried and rejected -- it read as the feed being constantly, visibly
// wiped rather than a clean, one-time reset). Replaces the old manual
// "Clear oldest 50,000" button, which required the user to notice the
// log had grown huge and remember to click it.
const LOG_AUTOCLEAN_THRESHOLD = 10000;
// LOG_AUTOCLEAN_STORAGE_PREFIX persists the ON/OFF toggle itself, per
// scan, the same reasoning as LOG_TRIM_STORAGE_PREFIX -- a refresh
// should keep whatever the user last chose for THIS scan, not silently
// reset to the default.
const LOG_AUTOCLEAN_STORAGE_PREFIX = "bbtool:logsAutoClean:";

function getTrimmedLogCount(scanId: string): number {
  try {
    const raw = localStorage.getItem(LOG_TRIM_STORAGE_PREFIX + scanId);
    const n = raw ? parseInt(raw, 10) : 0;
    return Number.isFinite(n) && n > 0 ? n : 0;
  } catch {
    return 0; // private browsing / storage disabled -- trimming still works for this session, just doesn't survive a refresh
  }
}

function setTrimmedLogCount(scanId: string, n: number) {
  try {
    localStorage.setItem(LOG_TRIM_STORAGE_PREFIX + scanId, String(n));
  } catch {
    // ignore -- see getTrimmedLogCount
  }
}

// getAutoCleanEnabled defaults to true (on) when nothing is persisted
// yet -- matches this feature's whole point: a long scan's Activity log
// growing unbounded in the browser's memory is the failure mode being
// guarded against by default, not an opt-in a first-time user has to
// discover.
function getAutoCleanEnabled(scanId: string): boolean {
  try {
    const raw = localStorage.getItem(LOG_AUTOCLEAN_STORAGE_PREFIX + scanId);
    return raw === null ? true : raw === "1";
  } catch {
    return true;
  }
}

function setAutoCleanEnabledStorage(scanId: string, enabled: boolean) {
  try {
    localStorage.setItem(LOG_AUTOCLEAN_STORAGE_PREFIX + scanId, enabled ? "1" : "0");
  } catch {
    // ignore -- see getAutoCleanEnabled
  }
}

const PHASE_LABELS: Record<string, string> = {
  recon: "Subdomain discovery",
  probe: "Live-host probing",
  portscan: "Port scanning (nmap)",
  webenum: "Web enumeration",
  dorking: "Google dorking",
  wpscan: "WPScan",
  authcrawl: "Authenticated crawl",
  vuln: "Vulnerability scan",
  report: "Report generation",
  done: "Done",
};
export default function ScanDetail() {
  const { id } = useParams<{ id: string }>();
  const [scan, setScan] = useState<Scan | null>(null);
  // Width the Live Browser pane occupies on the right (0 when closed/absent).
  const [livePaneWidth, setLivePaneWidth] = useState(0);
  const onLivePaneWidth = useCallback((w: number) => setLivePaneWidth(w), []);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [logs, setLogs] = useState<LogEventData[]>([]);
  const [phaseInfo, setPhaseInfo] = useState<PhaseEventData | null>(null);
  const [onlyReachable, setOnlyReachable] = useState(true);
  const [progress, setProgress] = useState<ProgressEventData | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [severityFilter, setSeverityFilter] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [logFilter, setLogFilter] = useState("");
  // skippedUrls mirrors the backend's own page_skip table for this scan:
  // every page URL a person has clicked "Skip" on in the Activity feed
  // below, so its inline button can render as already-skipped without
  // waiting for a fresh SSE event. Hydrated once from listSkippedPages
  // on load, kept live afterward by the "page-skip" SSE event. Skipping
  // is one-way/permanent -- there is no "Start Again" -- and a
  // DIRECTORY URL (one ending in "/") in this set also covers every
  // page discovered under it, not just its own exact URL; see
  // isEffectivelySkipped, which every button render checks instead of
  // a bare skippedUrls.has(url).
  const [skippedUrls, setSkippedUrls] = useState<Set<string>>(new Set());
  // pageActionBusy prevents a double-click double-firing Skip for the
  // exact same URL while its own request is still in flight -- keyed
  // by url so every OTHER page's button stays responsive meanwhile.
  const [pageActionBusy, setPageActionBusy] = useState<Set<string>>(new Set());
  const [atBottom, setAtBottom] = useState(true);
  const [expandedFindingId, setExpandedFindingId] = useState<number | null>(null);
  const [expandedGroupKey, setExpandedGroupKey] = useState<string | null>(null);
  const [resuming, setResuming] = useState(false);
  const [repeaterStatus, setRepeaterStatus] = useState<Record<number, "sending" | "sent" | string>>({});
  // hohExploitStatus tracks the "Try Hand-to-Hand Exploit" button per
  // finding: "running" while a real background attempt is in flight
  // (the actual result arrives later as a brand-new finding over the
  // same SSE stream, not a response to this call); otherwise the
  // message text to show -- from a successful "already-exploited" /
  // "not-exploitable" / "poc-generated" response, or from a request
  // that failed outright (hohExploitError marks which of those it is,
  // for styling -- a real failure is shown as an error, an honest
  // "nothing further to do here" answer is not).
  const [hohExploitStatus, setHohExploitStatus] = useState<Record<number, "running" | string>>({});
  const [hohExploitError, setHohExploitError] = useState<Record<number, boolean>>({});
  const [hohPoc, setHohPoc] = useState<Record<number, string>>({});
  // hohGuide holds a finding-specific, step-by-step manual-exploitation
  // guide (see internal/api/exploitguide.go) once the backend returns
  // one -- only ever populated for a finding bbtool already cross-
  // verified is genuinely exploited, never a generic template.
  const [hohGuide, setHohGuide] = useState<Record<number, { summary: string; steps: string[] }>>({});
  // expiredSessionHosts is a queue: a scan testing several
  // authenticated hosts/roles at once could have more than one session
  // die around the same time, so each gets its own turn in the popup
  // rather than one dead session silently overwriting another's. Each
  // entry carries the role (BOLA/IDOR role name, or "" for the host's
  // main session) so the popup can ask for that specific role's cookie.
  const [expiredSessionHosts, setExpiredSessionHosts] = useState<{ host: string; role: string }[]>([]);
  // dbUnavailableMessage is non-null exactly while the server's own
  // MySQL/MariaDB connection is down -- set on a "dbUnavailable" SSE
  // event (broadcast to every open scan page, not just this one, since
  // an outage affects the whole server) and cleared on "dbRestored".
  // Purely informational: the backend (store.retryingDB) is the thing
  // actually pausing/retrying queries, this banner just makes that
  // visible instead of a scan appearing to silently hang.
  const [dbUnavailableMessage, setDbUnavailableMessage] = useState<string | null>(null);
  // deselectedFindingIds tracks which findings are EXCLUDED from the
  // downloadable report -- an opt-out model (empty set = everything
  // included, the default/prior behavior) so a finding that streams in
  // later while the scan is still running is automatically included
  // too, with no need to sync it into a "selected" set as it arrives.
  const [deselectedFindingIds, setDeselectedFindingIds] = useState<Set<number>>(new Set());
  const [sessionCookieInput, setSessionCookieInput] = useState("");
  const [sessionCookieSubmitting, setSessionCookieSubmitting] = useState(false);
  const [sessionCookieError, setSessionCookieError] = useState<string | null>(null);
  // clearedLogCount mirrors what's persisted under LOG_TRIM_STORAGE_PREFIX
  // for this scan -- kept in state (not just localStorage) purely so the
  // header can show "N line(s) cleared -- Restore" and react immediately,
  // instead of the trim being an invisible, easy-to-forget-about setting.
  const [clearedLogCount, setClearedLogCount] = useState(0);
  const [restoringLogs, setRestoringLogs] = useState(false);
  // autoCleanEnabled drives the ON/OFF toggle in the Activity header --
  // defaulted true here and re-synced from localStorage once the real
  // scanId is known (see loadInitialData), same two-step pattern
  // clearedLogCount/trimmed already uses.
  const [autoCleanEnabled, setAutoCleanEnabled] = useState(true);
  // autoCleanEnabledRef/logsRef mirror autoCleanEnabled/logs for the SSE
  // "log" handler below, which lives inside an effect scoped to `[id]`
  // only (it subscribes once per scan, not on every state change) --
  // reading either directly there would capture a stale value from
  // whenever the effect last ran. Kept in sync by their own effects and
  // read via .current instead, the standard fix for this stale-closure
  // shape.
  const autoCleanEnabledRef = useRef(true);
  useEffect(() => {
    autoCleanEnabledRef.current = autoCleanEnabled;
  }, [autoCleanEnabled]);
  const logsRef = useRef<LogEventData[]>([]);
  useEffect(() => {
    logsRef.current = logs;
  }, [logs]);
  const logBoxRef = useRef<HTMLDivElement>(null);

  // applyOneTimeAutoClean drops every currently-visible line (persisting
  // the trim so it survives a refresh -- see LOG_TRIM_STORAGE_PREFIX's own
  // doc comment) and returns what should remain visible afterward. This is
  // a ONE-TIME sweep at the moment the threshold is crossed, not a
  // steady-state ceiling that keeps re-clipping every subsequent line --
  // see LOG_AUTOCLEAN_THRESHOLD's own doc comment for why a continuous
  // rolling cap was the wrong shape for this feature.
  function applyOneTimeAutoClean(scanId: string, currentCount: number, keep: LogEventData[]): LogEventData[] {
    const total = getTrimmedLogCount(scanId) + currentCount;
    setTrimmedLogCount(scanId, total);
    setClearedLogCount(total);
    return keep;
  }

  // toggleAutoClean flips the ON/OFF switch and persists it. Turning it
  // ON while the view is ALREADY over the threshold applies the same
  // one-time sweep immediately, rather than silently waiting for the next
  // new line to trigger it -- "button on hai aur count already 10000 se
  // zyada hai" should clean right away, not on some later event.
  function toggleAutoClean() {
    if (!id) return;
    const next = !autoCleanEnabled;
    setAutoCleanEnabled(next);
    setAutoCleanEnabledStorage(id, next);
    if (next && logs.length > LOG_AUTOCLEAN_THRESHOLD) {
      setLogs(applyOneTimeAutoClean(id, logs.length, []));
    }
  }

  function handleLogScroll() {
    const el = logBoxRef.current;
    if (!el) return;
    setAtBottom(el.scrollHeight - el.scrollTop - el.clientHeight < 24);
  }

  function jumpToLatest() {
    const el = logBoxRef.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight; // explicit, user-initiated -- not an automatic scroll on new data
    setAtBottom(true);
  }

  // restoreClearedLogs undoes every auto-clean sweep so far for this scan
  // -- resets the persisted trim point to 0 and re-fetches the full
  // history from the DB (the in-memory `logs` array no longer has the
  // cleared lines to just splice back in, since they were dropped, not
  // hidden). Deliberately does NOT re-apply the auto-clean threshold check
  // even if it's still ON and the restored history is itself over
  // LOG_AUTOCLEAN_THRESHOLD lines -- auto-clean only ever fires from a
  // genuinely NEW line arriving (the SSE "log" handler) or the toggle
  // being switched on, never from Restore's own bulk load, so a click
  // here reliably brings everything back and it stays back until new
  // activity naturally crosses the threshold again.
  async function restoreClearedLogs() {
    if (!id) return;
    setRestoringLogs(true);
    try {
      const l = await api.listLogs(id);
      setLogs(l ?? []);
      setTrimmedLogCount(id, 0);
      setClearedLogCount(0);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRestoringLogs(false);
    }
  }

  // skipPageClick is the inline Skip button's own click handler --
  // one-way/permanent, there is no "Start Again". host is derived
  // straight from url (they're always the same origin the URL itself
  // names) rather than threaded through from wherever the log line
  // came from, since not every log line's format carries the host as
  // its own separate field. The optimistic local Set update happens on
  // success, not before the request -- a failed request (network blip,
  // scan already gone) leaves the button exactly as it was rather than
  // showing a state that never actually took effect; the "page-skip"
  // SSE handler above then confirms it for real once the backend
  // actually publishes it.
  async function skipPageClick(url: string) {
    if (!id) return;
    let host: string;
    try {
      host = new URL(url).host;
    } catch {
      return;
    }
    if (pageActionBusy.has(url) || isEffectivelySkipped(url, skippedUrls)) return;
    setPageActionBusy((prev) => new Set(prev).add(url));
    try {
      await api.skipPage(id, host, url);
      // Update this tab's own button immediately on success rather than
      // waiting for the "page-skip" SSE event to echo back -- found live
      // (2026-09-29): Hub.Publish (internal/sse/hub.go) drops an event
      // outright, non-blocking, if this tab's SSE channel buffer is full,
      // which a verbose scan (many log lines per page from domxss/
      // formchecks) hits often enough that the confirmation routinely
      // never arrived, leaving the button stuck on "Skip" forever even
      // though the backend had already skipped the page -- the person
      // then clicked "Skip" again and again, each one a real (if
      // redundant) round trip. The SSE handler below still applies its
      // own update on top of this for every OTHER open tab, and is
      // idempotent here too if it does arrive.
      setSkippedUrls((prev) => new Set(prev).add(url));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setPageActionBusy((prev) => {
        const next = new Set(prev);
        next.delete(url);
        return next;
      });
    }
  }

  async function sendToRepeater(findingId: number) {
    if (!id) return;
    setRepeaterStatus((prev) => ({ ...prev, [findingId]: "sending" }));
    try {
      await api.sendFindingToRepeater(id, findingId);
      setRepeaterStatus((prev) => ({ ...prev, [findingId]: "sent" }));
    } catch (e) {
      setRepeaterStatus((prev) => ({ ...prev, [findingId]: e instanceof Error ? e.message : String(e) }));
    }
  }

  async function hohExploit(findingId: number, source?: string) {
    if (!id) return;
    // For a CSRF finding, offer to ACTIVELY fire & confirm the exploit:
    // if the operator pastes a current session cookie for the target,
    // bbtool forges the cross-origin request in a real browser carrying
    // that session and confirms the state change. Blank = static PoC only.
    let sessionCookie: string | undefined;
    if (source === "webenum:csrf") {
      const c = window.prompt(
        "Active CSRF proof: paste a CURRENT session cookie for the target to fire & confirm the exploit for real " +
          "(this changes server state). Leave blank to just generate a static PoC.",
      );
      if (c && c.trim()) sessionCookie = c.trim();
    }
    setHohExploitStatus((prev) => ({ ...prev, [findingId]: "running" }));
    setHohExploitError((prev) => ({ ...prev, [findingId]: false }));
    try {
      const res = await api.hohExploit(id, findingId, sessionCookie);
      if (res.status === "started") {
        // Stays "running" -- the real result is a new finding that
        // arrives over the SSE stream once the background attempt
        // finishes, not a response to this call.
        return;
      }
      // "already-exploited" / "not-exploitable" / "poc-generated" /
      // "exploit-guide": an honest, informative answer, not a failure --
      // styled differently from a real error below.
      setHohExploitStatus((prev) => ({ ...prev, [findingId]: res.message ?? res.status }));
      if (res.status === "poc-generated" && res.poc) {
        setHohPoc((prev) => ({ ...prev, [findingId]: res.poc! }));
      }
      if (res.status === "exploit-guide" && res.steps && res.steps.length > 0) {
        setHohGuide((prev) => ({ ...prev, [findingId]: { summary: res.message ?? "", steps: res.steps! } }));
      }
    } catch (e) {
      setHohExploitStatus((prev) => ({ ...prev, [findingId]: e instanceof Error ? e.message : String(e) }));
      setHohExploitError((prev) => ({ ...prev, [findingId]: true }));
    }
  }

  function openHohPoc(findingId: number) {
    const poc = hohPoc[findingId];
    if (!poc) return;
    const blob = new Blob([poc], { type: "text/html" });
    const url = URL.createObjectURL(blob);
    window.open(url, "_blank");
    // Revoke well after the new tab has had time to load it, not
    // immediately -- an immediate revoke can race the new tab's own load.
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }

  // escapeHtml is needed before interpolating ANY dynamic text
  // (finding title, guide steps) into the guide page below -- several
  // real guide steps literally quote example payloads like
  // "<script>alert(document.cookie)</script>" as text to type
  // elsewhere, which must render as visible text on this page, not be
  // parsed as actual markup.
  function escapeHtml(s: string): string {
    return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  // openHohGuide builds a real, standalone, step-by-step exploitation
  // guide page for one finding and opens it in a new tab -- same
  // mechanism as openHohPoc above. Only ever called from a button shown
  // when the backend already returned real guide content (see
  // hohExploit doc comment), itself only ever returned for a finding
  // bbtool's own detection logic already cross-verified as exploited.
  function openHohGuide(f: Finding) {
    const guide = hohGuide[f.id];
    if (!guide) return;
    const stepsHtml = guide.steps.map((s, i) => `<li><strong>Step ${i + 1}.</strong> ${escapeHtml(s)}</li>`).join("\n");
    const html = `<!doctype html>
<html><head><meta charset="utf-8"><title>Exploit guide: ${escapeHtml(f.title)}</title>
<style>
  body { font-family: system-ui, sans-serif; max-width: 48rem; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; color: #222; }
  h1 { font-size: 1.3rem; }
  .summary { background: #f4f4f4; border-left: 4px solid #888; padding: 0.75rem 1rem; margin: 1rem 0; }
  .meta { color: #666; font-size: 0.85rem; margin-bottom: 1rem; }
  ol { padding-left: 1.5rem; }
  li { margin-bottom: 1rem; }
  code, pre { background: #f0f0f0; padding: 0.1rem 0.3rem; border-radius: 3px; }
</style></head>
<body>
  <h1>Hand-to-Hand Exploit Guide</h1>
  <div class="meta">${escapeHtml(f.title)}${f.url ? " &middot; " + escapeHtml(f.url) : ""}</div>
  <div class="summary">${escapeHtml(guide.summary)}</div>
  <ol>${stepsHtml}</ol>
  <p class="meta">Generated by bbtool from this finding's own confirmed evidence -- only offered because this specific finding was already independently verified as exploited.</p>
</body></html>`;
    const blob = new Blob([html], { type: "text/html" });
    const url = URL.createObjectURL(blob);
    window.open(url, "_blank");
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }

  useEffect(() => {
    if (!id) return;
    const scanId = id; // narrows to `string` for loadInitialData's closure below (a nested function declaration doesn't retain the outer `if (!id) return` narrowing on its own)
    let cancelled = false;
    let retryTimer: ReturnType<typeof setTimeout> | undefined;

    // Reset every piece of state that carries the PREVIOUS scan's own
    // identity/content before this scan's own data has even been
    // fetched yet -- found live: navigating client-side from one scan's
    // detail page straight to another's (a link/back-button, no full
    // page reload) left the old scan's target domain, findings, assets
    // and logs fully rendered on screen, under the NEW scan's URL, for
    // as long as this effect's own fetch below took to resolve -- a
    // real, not just cosmetic, mix-up (e.g. one scan's target domain
    // shown while the page is actually about a completely different
    // one). Resetting `scan` to null alone is enough to re-trigger the
    // existing "Loading..." guard immediately; the rest are reset
    // alongside it so nothing stale is left to flash once it resolves.
    setScan(null);
    setAssets([]);
    setFindings([]);
    setLogs([]);
    setPhaseInfo(null);
    setProgress(null);
    setError(null);

    // loadInitialData is retried on its own (never falls through to the
    // permanent error-box render) when the failure looks like the
    // backend's own store.ErrDatabaseUnavailable text -- a database
    // outage is transient by definition, so a page loaded or refreshed
    // DURING one should recover on its own the moment MySQL/MariaDB
    // comes back, the same way an already-open page already does via
    // the live "dbRestored" SSE event below. Any other failure (the
    // scan genuinely doesn't exist, ...) still shows the normal error
    // box -- this is deliberately narrow, not a general retry-on-any-
    // failure policy.
    function loadInitialData() {
      Promise.all([
        api.getScan(scanId),
        api.listAssets(scanId),
        api.listFindings(scanId),
        api.listLogs(scanId),
        api.listSkippedPages(scanId).catch(() => ({ urls: [] as string[] })),
      ])
        .then(([s, a, f, l, sk]) => {
          if (cancelled) return;
          setDbUnavailableMessage(null);
          setScan(s);
        setAssets(a ?? []);
        setFindings(f ?? []);
        setSkippedUrls(new Set(sk?.urls ?? []));
        // Repopulates the Activity view from persisted history -- without
        // this, opening/reloading the page (or resuming a cancelled/
        // failed scan) always started with an empty Activity log until
        // the next live SSE "log" event, losing the entire story of what
        // the scan already did.
        // Re-applies any previously persisted auto-clean trim so lines
        // already cleared don't come back just because this refetches the
        // full history from the DB, and re-syncs the ON/OFF toggle itself
        // from localStorage (declared with a hardcoded default since this
        // is the first point the real scanId is known -- see
        // autoCleanEnabled's own doc comment).
        const trimmed = getTrimmedLogCount(scanId);
        const afterTrim = (l ?? []).slice(trimmed);
        const autoClean = getAutoCleanEnabled(scanId);
        setAutoCleanEnabled(autoClean);
        // A scan whose history already exceeds the threshold the FIRST
        // time this page (with auto-clean already ON) ever loads it --
        // e.g. an old scan with hundreds of thousands of lines, opened
        // for the first time since this feature shipped -- gets the same
        // one-time sweep applied at load, not just on a later live line.
        // Without this, a huge existing history would still dump straight
        // into the browser on open, defeating the whole point.
        if (autoClean && afterTrim.length > LOG_AUTOCLEAN_THRESHOLD) {
          setLogs(applyOneTimeAutoClean(scanId, afterTrim.length, []));
        } else {
          setLogs(afterTrim);
          setClearedLogCount(trimmed);
        }
        // Seed phaseInfo from the REST response's own phaseStartedAt
        // instead of waiting for a live "phase" SSE event -- without
        // this, opening or refreshing the page while a scan sits
        // mid-phase (no phase CHANGE happening right now to trigger a
        // fresh event) showed 0s elapsed, or -- worse -- left a viewer
        // with nothing but createdAt to judge "how long has this been
        // running" from, which can be hours older than the current
        // phase across an earlier cancel/resume cycle and reads as a
        // false "stuck for hours" impression.
        if (s.phaseStartedAt) {
          setPhaseInfo({
            phase: s.phase,
            index: PHASES.indexOf(s.phase),
            total: PHASES.length,
            startedAt: new Date(s.phaseStartedAt).getTime(),
          });
        }
      })
      .catch((e) => {
        if (cancelled) return;
        const message = String(e);
        if (message.toLowerCase().includes("database is currently unavailable")) {
          setDbUnavailableMessage(message);
          retryTimer = setTimeout(loadInitialData, 3000);
        } else {
          setError(message);
        }
      });
    }
    loadInitialData();

    const unsubscribe = subscribeToScan(id, (ev) => {
      if (ev.type === "phase") {
        const data = ev.data as PhaseEventData;
        setPhaseInfo(data);
        setProgress(null);
        setScan((prev) => (prev ? { ...prev, phase: data.phase, status: "running" } : prev));
      } else if (ev.type === "progress") {
        setProgress(ev.data as ProgressEventData);
      } else if (ev.type === "asset") {
        const a = ev.data as {
          id: number; host: string; ips?: string[]; status?: number; title?: string; finalUrl?: string; portsJson?: string; tech?: string[] | null; techDetail?: TechDetail[] | null;
        };
        setAssets((prev) => {
          const others = prev.filter((x) => x.id !== a.id);
          const existing = prev.find((x) => x.id === a.id);
          return [
            ...others,
            {
              id: a.id,
              scanId: id,
              subdomain: a.host,
              resolvedIps: a.ips?.join(", ") ?? existing?.resolvedIps ?? "",
              httpStatus: a.status ?? existing?.httpStatus ?? 0,
              title: a.title ?? existing?.title ?? "",
              // The probe phase's asset event carries the detected tech list as
              // "tech" (a plain array) -- it used to be ignored here, so the Tech
              // column stayed empty on a live scan until a full page reload.
              techJson: Array.isArray(a.tech) && a.tech.length > 0 ? JSON.stringify(a.tech) : existing?.techJson ?? "[]",
              techDetailJson: Array.isArray(a.techDetail) && a.techDetail.length > 0 ? JSON.stringify(a.techDetail) : existing?.techDetailJson ?? "[]",
              finalUrl: a.finalUrl ?? existing?.finalUrl ?? "",
              portsJson: a.portsJson ?? existing?.portsJson ?? "[]",
              createdAt: existing?.createdAt ?? new Date().toISOString(),
            },
          ].sort((x, y) => x.subdomain.localeCompare(y.subdomain));
        });
      } else if (ev.type === "finding") {
        const f = ev.data as {
          id: number; title: string; severity: string; source: string; url?: string; assetId?: number; evidence?: string; exploited?: boolean; rawRequest?: string; hasScreenshot?: boolean;
        };
        setFindings((prev) =>
          prev.some((x) => x.id === f.id)
            ? prev
            : [
                ...prev,
                {
                  id: f.id,
                  scanId: id,
                  assetId: f.assetId,
                  source: f.source,
                  title: f.title,
                  severity: f.severity,
                  url: f.url,
                  evidence: f.evidence,
                  exploited: f.exploited,
                  rawRequest: f.rawRequest,
                  hasScreenshot: f.hasScreenshot,
                  createdAt: new Date().toISOString(),
                },
              ],
        );
      } else if (ev.type === "finding-update") {
        // Enriches an EXISTING row in place -- e.g. the automatic
        // sqlmap hand-to-hand exploit trigger embedding its real
        // current-db/current-user result directly into the SAME
        // blindsqli finding row a scan already produced, rather than
        // adding a second, disconnected row. Distinct from "finding"
        // above, which only ever appends.
        const u = ev.data as {
          id: number; severity?: string; description?: string; evidence?: string; exploited?: boolean; hasScreenshot?: boolean;
        };
        setFindings((prev) =>
          prev.map((x) =>
            x.id === u.id
              ? {
                  ...x,
                  severity: u.severity ?? x.severity,
                  description: u.description ?? x.description,
                  evidence: u.evidence ?? x.evidence,
                  exploited: u.exploited ?? x.exploited,
                  hasScreenshot: u.hasScreenshot ?? x.hasScreenshot,
                }
              : x,
          ),
        );
      } else if (ev.type === "log") {
        const data = ev.data as LogEventData;
        // One-time auto-clean sweep: fires only when THIS new line is the
        // one that would push the view over LOG_AUTOCLEAN_THRESHOLD, using
        // logsRef/autoCleanEnabledRef (not `logs`/`autoCleanEnabled`
        // directly, which would be stale here -- see their own doc
        // comments) to read the current values from inside this
        // effect-scoped-to-[id] handler. Everything already visible is
        // dropped and the view restarts from just this one line -- NOT a
        // steady rolling cap that re-clips every subsequent line, and
        // NEVER triggered by Restore's own bulk load (that only ever sets
        // `logs` directly, never goes through this branch).
        if (autoCleanEnabledRef.current && id && logsRef.current.length >= LOG_AUTOCLEAN_THRESHOLD) {
          setLogs(applyOneTimeAutoClean(id, logsRef.current.length, [data]));
        } else {
          setLogs((prev) => [...prev, data]);
        }
      } else if (ev.type === "done") {
        api.getScan(id).then(setScan).catch(() => {});
      } else if (ev.type === "sessionExpired") {
        const data = ev.data as SessionExpiredEventData;
        const role = data.role ?? "";
        setExpiredSessionHosts((prev) =>
          prev.some((e) => e.host === data.host && e.role === role) ? prev : [...prev, { host: data.host, role }],
        );
      } else if (ev.type === "dbUnavailable") {
        const data = ev.data as { message?: string };
        setDbUnavailableMessage(data.message ?? "Database connection lost -- scans are paused and will resume automatically.");
      } else if (ev.type === "dbRestored") {
        setDbUnavailableMessage(null);
      } else if (ev.type === "page-skip") {
        // Keeps every open tab's Skip buttons in sync -- not just the
        // tab that clicked one -- and is also this exact tab's own
        // confirmation that its own click actually took effect.
        // Skipping is one-way, so this event only ever adds a URL.
        const data = ev.data as { host: string; url: string };
        setSkippedUrls((prev) => {
          const next = new Set(prev);
          next.add(data.url);
          return next;
        });
      }
    });

    return () => {
      cancelled = true;
      if (retryTimer) clearTimeout(retryTimer);
      unsubscribe();
    };
  }, [id]);

  // Live-ticking clock so elapsed-time displays update every second while a scan runs.
  useEffect(() => {
    if (scan?.status !== "running") return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [scan?.status]);

  // Once the scan reaches a terminal state, every session watch it had is
  // cleared server-side, so a "session expired" popup left open can no
  // longer be answered (submitting just errors with "scan already
  // finished"). Auto-dismiss any queued popup so the user isn't stuck
  // pasting cookies into a dead scan -- a fresh cookie now means a new
  // scan, not resuming this one.
  useEffect(() => {
    if (scan && scan.status !== "running" && expiredSessionHosts.length > 0) {
      setExpiredSessionHosts([]);
      setSessionCookieInput("");
      setSessionCookieError(null);
    }
  }, [scan?.status, expiredSessionHosts.length]);

  const visibleFindings = severityFilter
    ? findings.filter((f) => f.severity.toLowerCase() === severityFilter)
    : findings;
  // Memoized: the 1-second ticking clock (`now`, for elapsed-time
  // displays) re-renders this whole component every second while a
  // scan runs. Without this, groupFindings -- an O(n) pass with a
  // linear sub-scan per group -- reran on every single tick regardless
  // of whether findings actually changed, getting slower the longer a
  // scan runs and the more findings it accumulates (visible
  // scrolling/typing jank deep into a long scan's vuln phase).
  //
  // MUST stay above the early returns below: a hook can never follow a
  // conditional return, since that changes how many hooks run between
  // renders (none before `scan` loads, one after) -- React detects the
  // mismatch and throws, unmounting the whole page. Found live: this
  // is exactly what made every new/freshly-created scan's detail page
  // render as a blank black screen -- the very page this fix was
  // supposed to speed up was instead crashing outright.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const findingGroups = useMemo(() => groupFindings(visibleFindings), [findings, severityFilter]);

  if (!id) return null;
  if (error) return <div className="error-box">{error}</div>;
  if (!scan) return <p className="muted">Loading...</p>;

  const currentPhaseIdx = phaseInfo ? phaseInfo.index : PHASES.indexOf(scan.phase);
  // Older scans created before these options existed have no
  // enablePortScan/enableWPScan key in their stored scope -- treat that
  // as "was enabled" so their phase track still shows what actually
  // ran (both defaulted to on before either became optional).
  const scopeOpts = parseScope(scan.scopeJson);
  const portScanEnabled = scopeOpts.enablePortScan !== false;
  // Opens a live URL for manual testing: in bbtool's own browser pane
  // when the scan has it, otherwise in a normal browser tab.
  const liveBrowserOn = Boolean(scopeOpts.enableLiveBrowser);
  const openInBrowser = (url: string) => {
    if (liveBrowserOn) {
      window.dispatchEvent(new CustomEvent("bbtool:open-url", { detail: { url } }));
    } else {
      window.open(url, "_blank", "noopener,noreferrer");
    }
  };
  const openLabel = liveBrowserOn ? "Open in Browser" : "Open in new tab";
  const showFinding = (id: number) => {
    setSeverityFilter("");
    const g = groupFindings(findings).find((x) => x.findings.some((f) => f.id === id));
    if (g && g.findings.length > 1) setExpandedGroupKey(g.key);
    setExpandedFindingId(id);
    setTimeout(() => document.getElementById(`finding-${id}`)?.scrollIntoView({ behavior: "smooth", block: "center" }), 80);
  };
  const wpScanEnabled = scopeOpts.enableWPScan !== false;
  const visiblePhases = PHASES.filter((p) => (p !== "portscan" || portScanEnabled) && (p !== "wpscan" || wpScanEnabled));
  const visibleAssets = onlyReachable ? assets.filter((a) => isOpenable(a.httpStatus)) : assets;
  const filteredLogs = logFilter.trim()
    ? logs.filter((l) => l.message.toLowerCase().includes(logFilter.trim().toLowerCase()))
    : logs;
  const severities = ["critical", "high", "medium", "low", "info"];
  const hostByAssetId = new Map(assets.map((a) => [a.id, a.subdomain]));
  const findingsBySeverity: Record<string, number> = {};
  for (const s of severities) findingsBySeverity[s] = findings.filter((f) => f.severity === s).length;
  const exploitedFindingCount = findings.filter((f) => f.exploited).length;

  const phaseElapsedSec = phaseInfo ? Math.max(0, Math.round((now - phaseInfo.startedAt) / 1000)) : 0;
  const showProgress = progress && progress.phase === scan.phase && progress.total > 0;
  let etaSec: number | null = null;
  if (showProgress && progress && progress.done > 0 && progress.done < progress.total && phaseElapsedSec > 0) {
    const rate = progress.done / phaseElapsedSec;
    etaSec = Math.round((progress.total - progress.done) / rate);
  }

  async function cancel() {
    if (!id) return;
    try {
      await api.cancelScan(id);
    } catch (e) {
      setError(String(e));
    }
  }

  async function resume() {
    if (!id) return;
    setResuming(true);
    try {
      await api.resumeScan(id);
      const s = await api.getScan(id);
      setScan(s);
    } catch (e) {
      setError(String(e));
    } finally {
      setResuming(false);
    }
  }

  // submitSessionCookie answers the popup for expiredSessionHosts[0] --
  // the host currently at the front of the queue. On success, that
  // host is popped off the queue (the next dead session, if any, gets
  // its own turn) and the paused testing on it resumes immediately.
  async function submitSessionCookie() {
    if (!id || expiredSessionHosts.length === 0) return;
    const entry = expiredSessionHosts[0];
    setSessionCookieSubmitting(true);
    setSessionCookieError(null);
    try {
      await api.submitSessionCookie(id, entry.host, entry.role, sessionCookieInput);
      setExpiredSessionHosts((prev) => prev.filter((e) => !(e.host === entry.host && e.role === entry.role)));
      setSessionCookieInput("");
    } catch (e) {
      setSessionCookieError(e instanceof Error ? e.message : String(e));
    } finally {
      setSessionCookieSubmitting(false);
    }
  }

  function dismissSessionCookiePopup() {
    setExpiredSessionHosts((prev) => prev.slice(1));
    setSessionCookieInput("");
    setSessionCookieError(null);
  }


  function isFindingSelected(findingId: number): boolean {
    return !deselectedFindingIds.has(findingId);
  }

  function toggleFindingSelected(findingId: number) {
    setDeselectedFindingIds((prev) => {
      const next = new Set(prev);
      if (next.has(findingId)) next.delete(findingId);
      else next.add(findingId);
      return next;
    });
  }

  // toggleGroupSelected treats a multi-endpoint group as one unit: if
  // every member is currently selected, deselect them all; otherwise
  // (none or only some selected) select them all -- so one click always
  // has an unambiguous, visible effect.
  function toggleGroupSelected(memberIds: number[]) {
    const allSelected = memberIds.every(isFindingSelected);
    setDeselectedFindingIds((prev) => {
      const next = new Set(prev);
      for (const id of memberIds) {
        if (allSelected) next.add(id);
        else next.delete(id);
      }
      return next;
    });
  }

  // selectedFindingIdsFor builds the id list api.reportUrl expects,
  // returning undefined (no filtering) when nothing was ever
  // deselected -- keeps the report links' URLs clean/unchanged for
  // anyone who never touches a selection checkbox.
  function selectedFindingIdsFor(allFindings: Finding[]): number[] | undefined {
    if (deselectedFindingIds.size === 0) return undefined;
    return allFindings.filter((f) => isFindingSelected(f.id)).map((f) => f.id);
  }

  // renderFindingRow is the same per-finding row (Send to Repeater,
  // Hand-to-Hand Exploit, expand-for-description/evidence) used both
  // for a group with only one member (rendered exactly as a standalone
  // finding always has been) and for each member row under an expanded
  // multi-endpoint group -- indented slightly so it visually reads as
  // "belonging to" the group header above it.
  function renderFindingRow(f: Finding, indented?: boolean) {
    const hasDetail = Boolean(f.description || f.evidence || f.hasScreenshot);
    const isExpanded = expandedFindingId === f.id;
    const status = repeaterStatus[f.id];
    const canSend = Boolean(f.rawRequest) && Boolean(scopeOpts.burpMCPAddr);
    let repeaterTitle = "Send this finding's exact request to a new Burp Repeater tab";
    if (!f.rawRequest) {
      repeaterTitle = "No raw request was captured for this finding (this check isn't wired up to capture one yet)";
    } else if (!scopeOpts.burpMCPAddr) {
      repeaterTitle = "Set a Burp MCP address for this scan first (Edit settings & Resume)";
    }
    // Every finding category gets a real, honest answer when clicked
    // (see internal/api's hohExploit doc comment): a real deeper
    // exploitation attempt runs (currently SQL injection via sqlmap, or
    // a CSRF PoC generated on the spot), it says the finding was
    // already confirmed exploited at detection, or it gives the
    // specific reason this category has nothing further to automate --
    // never a silent no-op or a blanket "not supported".
    const hohStatus = hohExploitStatus[f.id];
    const hohIsError = Boolean(hohExploitError[f.id]);
    const hohPocReady = hohPoc[f.id];
    const hohGuideReady = hohGuide[f.id];
    // User decision 2026-12-07: show it on EVERY finding again (any
    // severity, low included) -- this supersedes the earlier "only
    // exploited / blindsqli / csrf" rule.
    const hohShouldShowButton = true;
    const titleCellStyle = indented ? { cursor: hasDetail ? "pointer" : undefined, paddingLeft: "1.5rem" } : (hasDetail ? { cursor: "pointer" } : undefined);
    return (
      <Fragment key={f.id}>
        <tr id={`finding-${f.id}`} className={f.exploited ? "exploited-row" : undefined}>
          <td onClick={(e) => e.stopPropagation()}>
            <input
              type="checkbox"
              style={{ width: "auto" }}
              checked={isFindingSelected(f.id)}
              onChange={() => toggleFindingSelected(f.id)}
              title="Include this finding in the downloadable report"
            />
          </td>
          <td onClick={(e) => e.stopPropagation()}>
            <button
              type="button"
              onClick={() => sendToRepeater(f.id)}
              disabled={!canSend || status === "sending"}
              title={repeaterTitle}
              style={{ whiteSpace: "nowrap", fontSize: "0.75rem", padding: "0.2rem 0.5rem" }}
            >
              {status === "sending" ? "Sending…" : status === "sent" ? "Sent ✓" : "Send to Repeater"}
            </button>
            {status && status !== "sending" && status !== "sent" && (
              <div style={{ color: "var(--danger, #e55)", fontSize: "0.7rem", marginTop: "0.2rem", maxWidth: "12rem" }}>{status}</div>
            )}
            {/* The reason a disabled button is disabled must be visible
                without hovering -- a hover-only tooltip on a greyed-out
                button is very easy to miss entirely, which is exactly
                what made this confusing before. */}
            {!canSend && !status && (
              <div className="muted" style={{ fontSize: "0.68rem", marginTop: "0.2rem", maxWidth: "12rem" }}>
                {repeaterTitle}
              </div>
            )}
            {hohShouldShowButton && (
              <>
                <button
                  type="button"
                  onClick={() => hohExploit(f.id, f.source)}
                  disabled={hohStatus === "running"}
                  title="Try a real, deeper exploitation attempt for this finding"
                  style={{ whiteSpace: "nowrap", fontSize: "0.75rem", padding: "0.2rem 0.5rem", marginTop: "0.3rem", display: "block" }}
                >
                  {hohStatus === "running" ? "Exploiting…" : "Try Hand-to-Hand Exploit"}
                </button>
                {hohStatus && hohStatus !== "running" && (
                  <div
                    title={hohStatus}
                    style={{
                      color: hohIsError ? "var(--danger, #e55)" : "var(--muted)",
                      fontSize: "0.7rem",
                      marginTop: "0.2rem",
                      maxWidth: "14rem",
                    }}
                  >
                    {truncate(hohStatus, 90)}
                  </div>
                )}
                {hohPocReady && (
                  <button
                    type="button"
                    onClick={() => openHohPoc(f.id)}
                    style={{ whiteSpace: "nowrap", fontSize: "0.75rem", padding: "0.2rem 0.5rem", marginTop: "0.3rem", display: "block" }}
                  >
                    Open CSRF PoC
                  </button>
                )}
                {hohGuideReady && (
                  <button
                    type="button"
                    onClick={() => openHohGuide(f)}
                    title="Open a step-by-step guide for manually exploiting this confirmed finding"
                    style={{ whiteSpace: "nowrap", fontSize: "0.75rem", padding: "0.2rem 0.5rem", marginTop: "0.3rem", display: "block" }}
                  >
                    Open Exploit Guide
                  </button>
                )}
              </>
            )}
          </td>
          <td
            style={hasDetail ? { cursor: "pointer" } : undefined}
            onClick={hasDetail ? () => setExpandedFindingId(isExpanded ? null : f.id) : undefined}
          >
            <SeverityBadge severity={f.severity} />
          </td>
          <td
            style={titleCellStyle}
            onClick={hasDetail ? () => setExpandedFindingId(isExpanded ? null : f.id) : undefined}
            title={hasDetail ? "Click for full description and evidence" : undefined}
          >
            {f.exploited && <span className="badge exploited" title="Actively verified, not just pattern-matched">EXPLOITED</span>}
            {f.title}
            {hasDetail && <span className="muted" style={{ marginLeft: "0.4rem" }}>{isExpanded ? "▾" : "▸"}</span>}
          </td>
          <td className="muted">{f.assetId ? hostByAssetId.get(f.assetId) ?? "-" : "-"}</td>
          <td className="muted">{f.source}</td>
          <td className="muted finding-evidence-cell">{f.evidence || "-"}</td>
          <td className="muted">
            {f.url ? <a href={f.url} target="_blank" rel="noreferrer" onClick={(e) => e.stopPropagation()}>{f.url}</a> : ""}
          </td>
        </tr>
        {isExpanded && (
          <tr className={f.exploited ? "exploited-row" : undefined}>
            <td colSpan={8} className="finding-detail">
              {/^https?:\/\//i.test(f.url || "") && (
                <div style={{ marginBottom: "0.6rem" }}>
                  <button type="button" className="secondary small" onClick={(e) => { e.stopPropagation(); openInBrowser(f.url!); }} title={f.url}>
                    {openLabel}
                  </button>
                  <span className="muted" style={{ fontSize: "0.75rem", marginLeft: "0.5rem" }}>test it by hand at {f.url}</span>
                </div>
              )}
              {f.description && (
                <p style={{ margin: "0 0 0.6rem 0", whiteSpace: f.source.startsWith("nmap:") ? "pre-wrap" : undefined }}>{f.description}</p>
              )}
              {extractManualPoC(f.description) && (
                <>
                  <div className="muted" style={{ fontSize: "0.7rem", textTransform: "uppercase", letterSpacing: "0.04em", marginBottom: "0.3rem" }}>
                    Manual PoC (paste into your own browser -- a real alert() popup confirms it)
                  </div>
                  <pre className="finding-evidence-pre" style={{ borderLeft: "3px solid #e0a800", background: "rgba(224, 168, 0, 0.08)" }}>
                    {extractManualPoC(f.description)}
                  </pre>
                </>
              )}
              {f.evidence && (
                <>
                  <div className="muted" style={{ fontSize: "0.7rem", textTransform: "uppercase", letterSpacing: "0.04em", marginBottom: "0.3rem" }}>
                    {f.exploited ? "How this was confirmed / reproduce it" : "Evidence"}
                  </div>
                  <pre className="finding-evidence-pre">{f.evidence}</pre>
                </>
              )}
              {f.hasScreenshot && (
                <>
                  <div className="muted" style={{ fontSize: "0.7rem", textTransform: "uppercase", letterSpacing: "0.04em", marginTop: "0.6rem", marginBottom: "0.3rem" }}>
                    {f.exploited ? "Proof of exploitation (real browser execution)" : "Evidence screenshot (headless browser)"}
                  </div>
                  <a href={`/api/scans/${f.scanId}/findings/${f.id}/screenshot`} target="_blank" rel="noreferrer" onClick={(e) => e.stopPropagation()}>
                    <img
                      src={`/api/scans/${f.scanId}/findings/${f.id}/screenshot`}
                      alt="Evidence screenshot"
                      loading="lazy"
                      style={{ display: "block", maxWidth: "min(100%, 720px)", border: "1px solid var(--border)", borderRadius: 6, marginBottom: "0.3rem" }}
                    />
                  </a>
                  <a
                    href={`/api/scans/${f.scanId}/findings/${f.id}/screenshot`}
                    target="_blank"
                    rel="noreferrer"
                    onClick={(e) => e.stopPropagation()}
                  >
                    View screenshot
                  </a>
                  <span className="muted" style={{ fontSize: "0.75rem", marginLeft: "0.5rem" }}>
                    (opens in a new tab; also saved to the server's snapshots/ folder)
                  </span>
                </>
              )}
            </td>
          </tr>
        )}
      </Fragment>
    );
  }

  return (
    <div style={livePaneWidth ? { marginRight: livePaneWidth } : undefined}>
      {scopeOpts.enableLiveBrowser && id && (
        <LivePane scanId={id} running={scan.status === "running" || scan.status === "pending"} onWidthChange={onLivePaneWidth} />
      )}
      {dbUnavailableMessage && (
        <div
          style={{
            position: "sticky", top: 0, zIndex: 1001,
            background: "#7a1f1f", color: "#fff", padding: "0.6rem 1rem",
            display: "flex", alignItems: "center", gap: "0.6rem", fontSize: "0.9rem",
          }}
        >
          <strong>Database unavailable</strong>
          <span>{dbUnavailableMessage}</span>
        </div>
      )}

      {expiredSessionHosts.length > 0 && (
        <div
          style={{
            position: "fixed", inset: 0, background: "rgba(0, 0, 0, 0.6)",
            display: "flex", alignItems: "center", justifyContent: "center", zIndex: 1000,
          }}
        >
          <div className="panel" style={{ maxWidth: "480px", width: "90%" }}>
            <h3 style={{ marginTop: 0 }}>
              Session expired:{" "}
              {expiredSessionHosts[0].role
                ? `role "${expiredSessionHosts[0].role}" on ${expiredSessionHosts[0].host}`
                : expiredSessionHosts[0].host}
            </h3>
            <p className="muted">
              The authenticated session{" "}
              {expiredSessionHosts[0].role ? (
                <>
                  for the <strong>{expiredSessionHosts[0].role}</strong> role on{" "}
                  <strong>{expiredSessionHosts[0].host}</strong>
                </>
              ) : (
                <>on <strong>{expiredSessionHosts[0].host}</strong></>
              )}{" "}
              looks like it died (redirected to a login page) -- testing is paused. Log in again
              in your own browser{expiredSessionHosts[0].role ? ` as the "${expiredSessionHosts[0].role}" role` : ""},
              copy the fresh session cookie, and paste it below to resume.
            </p>
            {sessionCookieError && <div className="error-box">{sessionCookieError}</div>}
            <textarea
              rows={3}
              placeholder="session=abc123; auth_token=xyz"
              value={sessionCookieInput}
              onChange={(e) => setSessionCookieInput(e.target.value)}
              autoFocus
            />
            <div className="actions" style={{ marginTop: "0.75rem" }}>
              <button
                onClick={submitSessionCookie}
                disabled={sessionCookieSubmitting || !sessionCookieInput.trim()}
              >
                {sessionCookieSubmitting ? "Applying..." : "Resume with this cookie"}
              </button>
              <button className="secondary" onClick={dismissSessionCookiePopup} disabled={sessionCookieSubmitting}>
                Dismiss (keep testing paused/stale on this host)
              </button>
            </div>
            {expiredSessionHosts.length > 1 && (
              <p className="muted" style={{ marginTop: "0.5rem" }}>
                {expiredSessionHosts.length - 1} more session{expiredSessionHosts.length > 2 ? "s" : ""} also waiting.
              </p>
            )}
          </div>
        </div>
      )}


      <div className="panel">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <h2 style={{ margin: 0 }}>{scan.targetDomain}</h2>
            {scopeOpts.singlePageURL && (
              <p
                style={{
                  margin: "6px 0 0",
                  fontSize: "0.9em",
                  fontWeight: 600,
                  color: "#7a4b00",
                  background: "#fff3cd",
                  border: "1px solid #ffe69c",
                  borderRadius: "4px",
                  padding: "4px 8px",
                  display: "inline-block",
                }}
                title="This scan is restricted to exactly this one page -- no crawling/link-following, only this URL gets the full vulnerability battery. Leave the 'Scan only this exact page' field empty on a new scan to crawl the whole site instead."
              >
                Single-page mode is ON — only {scopeOpts.singlePageURL} is being tested, nothing else on this site will be crawled
              </p>
            )}
          </div>
          <div className="actions">
            <StatusBadge status={scan.status} />
            {scan.status === "running" && (
              <button className="secondary" onClick={cancel}>Stop</button>
            )}
            {(scan.status === "cancelled" || scan.status === "failed" || scan.status === "error") && (
              <button
                className="secondary"
                disabled={resuming}
                onClick={resume}
                title={scan.status === "error" ? "Re-run only the parts that failed (listed in the error report) -- everything that already finished is kept and skipped" : `Continue this scan from the "${scan.phase}" phase, where it stopped -- earlier phases are not re-run`}
              >
                {resuming ? "Resuming..." : "Resume"}
              </button>
            )}
            {(scan.status === "cancelled" || scan.status === "failed" || scan.status === "error") && (
              <Link
                className="secondary"
                to={`/scans/${id}/edit-resume`}
                title="Change settings (e.g. add BOLA credentials or an API docs URL) before continuing this scan"
              >
                Edit settings &amp; Resume
              </Link>
            )}
          </div>
        </div>
        {scan.error && (
          <div className="error-box" style={{ marginTop: "1rem", whiteSpace: "pre-wrap" }}>
            {scan.status === "error" && <strong>Scan finished with errors. </strong>}
            {scan.error}
          </div>
        )}

        <div className="phase-track" style={{ marginTop: "1rem" }}>
          {visiblePhases.map((p) => {
            const i = PHASES.indexOf(p); // canonical index -- backend's phase events number phases from this full list
            let stepClass = "";
            if (i < currentPhaseIdx || scan.status === "completed" || scan.status === "error") {
              stepClass = "done";
            } else if (i === currentPhaseIdx && scan.status === "running") {
              // Only pulse while the scan is actually running -- a phase
              // left "current" by a failed/cancelled scan should sit
              // still, not blink forever.
              stepClass = "active";
            }
            return (
              <span key={p} className={`phase-step ${stepClass}`}>
                {PHASE_LABELS[p] ?? p}
              </span>
            );
          })}
        </div>

        <div style={{ display: "flex", gap: "1.6rem", flexWrap: "wrap", alignItems: "stretch", marginTop: "1.1rem" }}>
          <div className="stat-tiles" style={{ flex: "1 1 320px" }}>
            <div className="stat-tile">
              <div className="stat-value">{assets.length}</div>
              <div className="stat-label">Assets</div>
            </div>
            <div className="stat-tile accent-warn">
              <div className="stat-value">{findingsBySeverity.critical + findingsBySeverity.high}</div>
              <div className="stat-label">Critical/High</div>
            </div>
            <div className="stat-tile accent-danger">
              <div className="stat-value">{exploitedFindingCount}</div>
              <div className="stat-label">Exploited</div>
            </div>
          </div>
          {findings.length > 0 && <SeverityDonut counts={findingsBySeverity} />}
        </div>

        {scan.status === "running" && (
          <div style={{ marginTop: "0.5rem" }}>
            <p className="muted" style={{ margin: "0 0 0.4rem" }}>
              Current phase: <strong>{PHASE_LABELS[scan.phase] ?? scan.phase}</strong> &middot; running for{" "}
              {formatDuration(phaseElapsedSec)}
              {showProgress && progress && (
                <>
                  {" "}&middot; {progress.done}/{progress.total} ({Math.round((progress.done / progress.total) * 100)}%)
                  {etaSec !== null && <> &middot; ~{formatDuration(etaSec)} remaining</>}
                </>
              )}
            </p>
            {showProgress && progress && (
              <div style={{ background: "var(--bg)", border: "1px solid var(--border)", borderRadius: 6, height: 8, overflow: "hidden" }}>
                <div
                  style={{
                    width: `${Math.min(100, Math.round((progress.done / progress.total) * 100))}%`,
                    height: "100%",
                    background: "var(--accent)",
                    boxShadow: "0 0 8px var(--accent)",
                    transition: "width 0.3s ease",
                  }}
                />
              </div>
            )}
          </div>
        )}

        {(scan.status === "completed" || scan.status === "error" || scan.status === "failed" || (scan.status === "running" && findings.length > 0)) && (
          <div className="actions" style={{ flexDirection: "column", alignItems: "flex-start" }}>
            {scan.status === "running" && (
              <p className="muted" style={{ margin: "0 0 0.4rem", fontSize: "0.8rem" }}>
                Scan is still running &mdash; report will be a snapshot of the {findings.length} finding
                {findings.length === 1 ? "" : "s"} found so far.
              </p>
            )}
            <div className="actions">
              <a href={api.reportUrl(id, "html", selectedFindingIdsFor(findings))} target="_blank" rel="noreferrer">
                <button className="secondary">
                  {scan.status === "running" ? "View HTML report (partial)" : "View HTML report"}
                </button>
              </a>
              <a href={api.reportUrl(id, "md", selectedFindingIdsFor(findings))}>
                <button className="secondary">
                  {scan.status === "running" ? "Download Markdown report (partial)" : "Download Markdown report"}
                </button>
              </a>
              <a href={api.reportUrl(id, "docx", selectedFindingIdsFor(findings))}>
                <button className="secondary">
                  {scan.status === "running" ? "Download DOCX report (partial)" : "Download DOCX report"}
                </button>
              </a>
            </div>
            {deselectedFindingIds.size > 0 && (
              <p className="muted" style={{ margin: "0.4rem 0 0", fontSize: "0.8rem" }}>
                {findings.length - deselectedFindingIds.size} of {findings.length} findings selected for the report
                (use the checkboxes in the Findings table below to change this).
              </p>
            )}
          </div>
        )}
      </div>

      <div className="panel">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <h3 style={{ margin: 0 }}>
            Assets ({visibleAssets.length}{onlyReachable ? ` of ${assets.length}` : ""})
          </h3>
          <label style={{ display: "flex", alignItems: "center", gap: "0.4rem", marginBottom: 0 }}>
            <input
              type="checkbox"
              style={{ width: "auto", marginBottom: 0 }}
              checked={onlyReachable}
              onChange={(e) => setOnlyReachable(e.target.checked)}
            />
            <span className="muted">Only show hosts confirmed reachable (no 403/404/timeouts)</span>
          </label>
        </div>
        {visibleAssets.length === 0 ? (
          <p className="muted">
            {assets.length === 0
              ? "No assets discovered yet."
              : "No confirmed-reachable hosts yet -- uncheck the box above to see everything discovered so far."}
          </p>
        ) : (
          <div className="scroll-box">
            <table>
              <thead>
                <tr><th>Host</th><th>IPs</th><th>Status</th><th>Title</th><th>Tech</th><th style={{ minWidth: "18rem" }}>Open ports</th></tr>
              </thead>
              <tbody>
                {visibleAssets.map((a) => (
                  <tr key={a.id}>
                    <td>
                      {isOpenable(a.httpStatus) && a.finalUrl ? (
                        <a href={a.finalUrl} target="_blank" rel="noreferrer">{a.subdomain}</a>
                      ) : (
                        a.subdomain
                      )}
                    </td>
                    <td className="muted">{a.resolvedIps}</td>
                    <td className="muted">{describeStatus(a.httpStatus)}</td>
                    <td className="muted">{a.title}</td>
                    <td className="muted">{formatTech(a)}</td>
                    <td>
                      <PortChips
                        portsJson={a.portsJson}
                        onShowAll={() => document.getElementById("open-ports")?.scrollIntoView({ behavior: "smooth", block: "start" })}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <PortsPanel assets={assets} findings={findings} onOpenUrl={openInBrowser} openLabel={openLabel} onShowFinding={showFinding} />

      <div className="panel">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <h3 style={{ margin: 0 }}>
            Findings ({findings.length})
            {findings.some((f) => f.exploited) && (
              <span className="badge exploited" style={{ marginLeft: "0.6rem" }}>
                {findings.filter((f) => f.exploited).length} EXPLOITED
              </span>
            )}
          </h3>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            style={{ background: "var(--bg)", color: "var(--text)", border: "1px solid var(--border)", borderRadius: 6, padding: "0.3rem 0.5rem", width: "auto", marginBottom: 0 }}
          >
            <option value="">All severities</option>
            {severities.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
        </div>
        {visibleFindings.length === 0 ? (
          <p className="muted">No findings yet.</p>
        ) : (
          <div className="scroll-box">
            <table>
              <thead>
                <tr>
                  <th>
                    <input
                      type="checkbox"
                      style={{ width: "auto" }}
                      checked={visibleFindings.every((f) => isFindingSelected(f.id))}
                      onChange={() => toggleGroupSelected(visibleFindings.map((f) => f.id))}
                      title="Select/deselect every finding below for the downloadable report"
                    />
                  </th>
                  <th>Severity</th><th>Title</th><th>Host</th><th>Source</th><th>Evidence</th><th>URL</th>
                </tr>
              </thead>
              <tbody>
                {findingGroups.map((g) => {
                  if (g.findings.length === 1) {
                    return renderFindingRow(g.findings[0]);
                  }
                  // 2+ distinct endpoints share this exact vulnerability
                  // (same source+title) -- club them under one group
                  // header showing which/how-many endpoints have it,
                  // expandable into the same per-endpoint rows (with
                  // their own Send to Repeater / Hand-to-Hand Exploit
                  // buttons) a single finding would show on its own.
                  const isGroupExpanded = expandedGroupKey === g.key;
                  const groupMemberIds = g.findings.map((f) => f.id);
                  return (
                    <Fragment key={g.key}>
                      <tr className={g.exploited ? "exploited-row" : undefined}>
                        <td onClick={(e) => e.stopPropagation()}>
                          <input
                            type="checkbox"
                            style={{ width: "auto" }}
                            checked={groupMemberIds.every(isFindingSelected)}
                            onChange={() => toggleGroupSelected(groupMemberIds)}
                            title="Include every endpoint in this group in the downloadable report"
                          />
                        </td>
                        <td style={{ cursor: "pointer" }} onClick={() => setExpandedGroupKey(isGroupExpanded ? null : g.key)}>
                          <SeverityBadge severity={g.severity} />
                        </td>
                        <td
                          style={{ cursor: "pointer" }}
                          onClick={() => setExpandedGroupKey(isGroupExpanded ? null : g.key)}
                          title="Click to see every affected endpoint"
                        >
                          {g.exploited && <span className="badge exploited" title="At least one endpoint was actively verified">EXPLOITED</span>}
                          {g.title}
                          <span className="muted" style={{ marginLeft: "0.4rem" }}>{isGroupExpanded ? "▾" : "▸"}</span>
                        </td>
                        <td className="muted">{g.findings.length} hosts/endpoints</td>
                        <td className="muted">{g.source}</td>
                        <td className="muted finding-evidence-cell">same vulnerability across {g.findings.length} endpoints</td>
                        <td className="muted">{g.findings.length} distinct URL(s)</td>
                      </tr>
                      {isGroupExpanded && g.findings.map((f) => renderFindingRow(f, true))}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="panel">
        <div className="terminal">
          <div className="terminal-header">
            <div className="terminal-dots"><span /><span /><span /></div>
            <strong style={{ color: "var(--accent-bright)" }}>Live activity</strong>
            {scan.status === "running" && <span className="live-dot" title="scan running" />}
            <span className="muted">
              {logFilter.trim() ? `${filteredLogs.length} / ${logs.length}` : `${logs.length}`} line(s)
            </span>
            <label
              style={{ display: "flex", alignItems: "center", gap: "0.4rem", marginBottom: 0, marginLeft: "0.75rem" }}
              title={
                autoCleanEnabled
                  ? `Auto-clean is ON: as soon as this view would hold more than ${LOG_AUTOCLEAN_THRESHOLD.toLocaleString()} lines, everything currently shown is cleared and the view restarts from that point. Nothing is deleted from the database -- this only affects what's displayed here, stays cleared across a refresh, and only comes back if "Restore" is clicked.`
                  : `Auto-clean is OFF: this view keeps growing with no limit.`
              }
            >
              <input type="checkbox" style={{ width: "auto", marginBottom: 0 }} checked={autoCleanEnabled} onChange={toggleAutoClean} />
              <span className="muted">Auto-clean over {LOG_AUTOCLEAN_THRESHOLD.toLocaleString()} lines</span>
            </label>
            {clearedLogCount > 0 && (
              <span className="muted" style={{ marginLeft: "0.5rem" }}>
                {clearedLogCount.toLocaleString()} line(s) cleared from view &middot;{" "}
                <button
                  className="secondary"
                  style={{ padding: "0.1rem 0.5rem" }}
                  disabled={restoringLogs}
                  onClick={restoreClearedLogs}
                  title="Brings back every line cleared from this view for this scan -- they were always still in the database. Stays fully restored (even with auto-clean still ON) until new activity naturally crosses the threshold again."
                >
                  {restoringLogs ? "Restoring…" : "Restore"}
                </button>
              </span>
            )}
            <input
              className="log-search"
              placeholder="filter (e.g. nuclei, jwtscan, host...)"
              value={logFilter}
              onChange={(e) => setLogFilter(e.target.value)}
              style={{ marginLeft: "auto" }}
            />
          </div>
          <div className="terminal-body scroll-box" ref={logBoxRef} onScroll={handleLogScroll}>
            {filteredLogs.length === 0 && (
              <p className="muted" style={{ margin: 0 }}>
                {logs.length === 0 ? "No activity yet." : "No log lines match that filter."}
              </p>
            )}
            {filteredLogs.map((l, i) => {
              const { tag, rest } = splitLogTag(l.message);
              const kind = classifyLogLine(l.message, rest);
              const pageURL = extractPageURL(rest);
              const skipped = pageURL ? isEffectivelySkipped(pageURL, skippedUrls) : false;
              return (
                <div key={i} className={`log-line log-line-${kind}`}>
                  <span className="log-time">{new Date(l.at).toLocaleTimeString()}</span>
                  {kind === "exploited" && <span className="log-kind-badge log-kind-exploited">EXPLOITED</span>}
                  {kind === "attempt" && <span className="log-kind-badge log-kind-attempt">ATTEMPT</span>}
                  {tag && <span className={`log-tag ${tagClass(tag)}`}>{tag}</span>}
                  <span>{rest}</span>
                  {pageURL && (
                    skipped ? (
                      <span
                        className="muted page-skip-label"
                        title={`No further vulnerability testing will run against ${pageURL}${isDirectoryURL(pageURL) ? " or anything under it" : ""} -- this can't be undone for this scan`}
                      >
                        Skipped
                      </span>
                    ) : (
                      <button
                        className="secondary page-skip-btn"
                        title={`Skip all further vulnerability testing on ${pageURL}${isDirectoryURL(pageURL) ? " and everything discovered under it" : ""} -- this can't be undone for this scan`}
                        disabled={pageActionBusy.has(pageURL)}
                        onClick={() => skipPageClick(pageURL)}
                      >
                        Skip
                      </button>
                    )
                  )}
                </div>
              );
            })}
            {scan.status === "running" && filteredLogs.length > 0 && <span className="log-cursor" />}
          </div>
          {!atBottom && logs.length > 0 && (
            <button className="secondary jump-to-latest" onClick={jumpToLatest}>
              ↓ jump to latest
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

// FindingGroup clubs every Finding sharing the same (source, title) --
// the same underlying vulnerability -- into one entry: identical
// occurrences on the SAME url collapse to a single member (a genuine
// re-detection of the same bug at the same place adds nothing new to
// show), while occurrences on DIFFERENT urls/endpoints stay as
// separate members underneath the same group, so a reader sees one
// vulnerability with a list of exactly which endpoints have it,
// instead of the same title repeated once per endpoint.
export interface FindingGroup {
  key: string;
  source: string;
  title: string;
  severity: string; // the single highest severity across every member
  exploited: boolean; // true if ANY member was confirmed exploited
  findings: Finding[];
}

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

function severityRank(severity: string): number {
  const i = SEVERITY_ORDER.indexOf(severity.toLowerCase());
  return i === -1 ? SEVERITY_ORDER.length : i; // an unrecognized severity never outranks a known one
}

// occurrenceKey identifies "the same occurrence" for intra-group dedup:
// a real URL is the strongest signal (same url = same occurrence,
// regardless of which asset row it got attached to), but a HOST-LEVEL
// finding (nmap port-scan vuln hits, and anything else with no url) has
// no url at all -- falling back to comparing empty strings there
// silently collapsed genuinely different findings on DIFFERENT hosts
// that happen to share an IP (so the same nmap vuln gets persisted once
// per co-hosted hostname) into a single displayed row, while the
// "N EXPLOITED" count above counts the raw, ungrouped list -- the two
// numbers disagreeing is exactly what this caused. Falling back to
// assetId keeps those distinct per host instead.
function occurrenceKey(f: Finding): string {
  if (f.url) return `url:${f.url}`;
  return `asset:${f.assetId ?? ""}`;
}

export function groupFindings(findings: Finding[]): FindingGroup[] {
  const groups = new Map<string, FindingGroup>();
  for (const f of findings) {
    const key = `${f.source}::${f.title}`;
    let g = groups.get(key);
    if (!g) {
      g = { key, source: f.source, title: f.title, severity: f.severity, exploited: false, findings: [] };
      groups.set(key, g);
    }
    const dupe = g.findings.find((existing) => occurrenceKey(existing) === occurrenceKey(f));
    if (!dupe) {
      g.findings.push(f);
    } else if (f.exploited && !dupe.exploited) {
      // A later duplicate at the identical url that DID get confirmed
      // exploited where the earlier one didn't -- keep the richer one.
      Object.assign(dupe, f);
    }
    if (f.exploited) g.exploited = true;
    if (severityRank(f.severity) < severityRank(g.severity)) {
      g.severity = f.severity;
    }
  }
  return Array.from(groups.values());
}

function describeStatus(httpStatus: number): string {
  if (httpStatus === 0) return "unreachable";
  if (httpStatus === 403) return "403 Forbidden";
  if (httpStatus === 404) return "404 Not Found";
  if (httpStatus >= 500) return `${httpStatus} Server Error`;
  return String(httpStatus);
}

type TechDetail = { name: string; version?: string; source?: string };

// Every detected product, with its version whenever any source revealed
// one ("Next.js 14.2.3"), never truncated. Falls back to the bare-name
// list for scans recorded before tech_detail_json existed.
function formatTech(a: { techJson: string; techDetailJson?: string }): string {
  let detail: TechDetail[] = [];
  try {
    const parsed = JSON.parse(a.techDetailJson || "[]");
    if (Array.isArray(parsed)) detail = parsed;
  } catch {
    detail = [];
  }
  if (detail.length > 0) {
    return detail.map((t) => (t.version ? `${t.name} ${t.version}` : t.name)).join(", ");
  }
  return safeTechList(a.techJson).join(", ");
}

function safeTechList(techJson: string): string[] {
  try {
    const parsed = JSON.parse(techJson);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function formatDuration(totalSeconds: number): string {
  if (totalSeconds < 60) return `${totalSeconds}s`;
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  if (minutes < 60) return `${minutes}m ${seconds}s`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ${minutes % 60}m`;
}
