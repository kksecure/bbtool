import { useEffect, useMemo, useRef, useState } from "react";
import { getLiveEntry, queryLive, subscribeLive, type LiveEntry, type LiveStats, type LiveSummary } from "../api/client";

// LivePane is the scan page's right-side "bbtool Browser" pane (Phase 1:
// the live request feed). Every request the scan sends shows up here,
// labelled by the check that sent it. "Watch" mode keeps the newest
// page-like response open in the preview, so a running scan visibly
// moves from payload to payload.

// The pane holds the newest live rows itself; EVERY request is stored
// server-side (live_requests) and older ones load on demand ("Load
// older"), so nothing is ever unreachable.
const MAX_ROWS_KEPT = 3000; // newest live rows held while following live
const PAGE_ROWS = 500; // rows rendered / fetched per "Load older"
const WATCH_INTERVAL_MS = 1200;
const WIDTH_KEY = "bbtool.livePane.width";
const OPEN_KEY = "bbtool.livePane.open";

const MIN_WIDTH = 360;
const DEFAULT_WIDTH = 560;

function clampWidth(w: number): number {
  const vw = window.innerWidth || 0;
  if (!Number.isFinite(w) || w < MIN_WIDTH) w = Math.max(MIN_WIDTH, Math.min(DEFAULT_WIDTH, Math.round(vw * 0.45)));
  // Leave room for the scan page itself; on a tiny/unsized window the
  // CSS media query makes the pane full-width anyway.
  if (vw > MIN_WIDTH + 240) w = Math.min(w, vw - 240);
  return Math.round(w);
}

function readStored<T>(key: string, fallback: T): T {
  try {
    const v = localStorage.getItem(key);
    return v === null ? fallback : (JSON.parse(v) as T);
  } catch {
    return fallback;
  }
}

function writeStored(key: string, value: unknown) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // storage unavailable -- preference just isn't remembered
  }
}

// Stable color per module name so a module's rows are recognizable at a glance.
function moduleHue(name: string): number {
  let h = 0;
  for (let i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) % 360;
  return h;
}

function statusColor(s: LiveSummary): string {
  if (s.error) return "var(--danger)";
  if (s.status >= 500) return "var(--sev-high)";
  if (s.status >= 400) return "var(--warn)";
  if (s.status >= 300) return "var(--accent2)";
  return "var(--success)";
}

function fmtSize(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

function pathOf(url: string): string {
  try {
    const u = new URL(url);
    return u.pathname + u.search;
  } catch {
    return url;
  }
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, " "));
  } catch {
    return s;
  }
}

function isPageLike(s: LiveSummary): boolean {
  return !s.tunnel && !s.error && (s.contentType ?? "").toLowerCase().includes("html");
}

// Static, inert preview of an HTML response: scripts disabled by the
// iframe sandbox, and a CSP blocks every network fetch (no requests to
// the target from the viewer's own browser).
function previewDoc(html: string): string {
  const csp = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:">`;
  return csp + html;
}

type Tab = "preview" | "response" | "request";

export default function LivePane({ scanId, running, onWidthChange }: { scanId: string; running: boolean; onWidthChange: (w: number) => void }) {
  const [open, setOpen] = useState<boolean>(() => readStored(OPEN_KEY, true));
  // Clamped on read AND on render: a page loaded while its window had no
  // size yet (hidden tab) once stored a width of 0, which made the pane
  // invisible from then on.
  const [width, setWidth] = useState<number>(() => clampWidth(readStored(WIDTH_KEY, 0)));
  const [rows, setRows] = useState<LiveSummary[]>([]); // newest first
  const [stats, setStats] = useState<LiveStats | null>(null);
  const [connected, setConnected] = useState(false);
  const [missing, setMissing] = useState(false);
  const [moduleFilter, setModuleFilter] = useState<string>("");
  const [search, setSearch] = useState("");
  const [watch, setWatch] = useState(true);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [entry, setEntry] = useState<LiveEntry | null>(null);
  const [entryError, setEntryError] = useState<string>("");
  const [tab, setTab] = useState<Tab>("preview");
  const [rate, setRate] = useState(0);
  // Rows fetched from the server for the active module/search filter
  // (null = no filter active, or not loaded yet).
  const [serverRows, setServerRows] = useState<LiveSummary[] | null>(null);
  const [filterLoading, setFilterLoading] = useState(false);
  const [filterError, setFilterError] = useState("");
  // History loaded with "Load older" (older than the live rows).
  const [older, setOlder] = useState<LiveSummary[]>([]);
  const [renderLimit, setRenderLimit] = useState(PAGE_ROWS);
  const [olderLoading, setOlderLoading] = useState(false);
  const [olderDone, setOlderDone] = useState(false);
  // While browsing history, live rows aren't trimmed, so no gap can
  // open between the newest rows and the loaded history.
  const browsingRef = useRef(false);
  browsingRef.current = older.length > 0;
  const runningRef = useRef(running);
  runningRef.current = running;
  const lastTotal = useRef<{ t: number; n: number } | null>(null);

  useEffect(() => writeStored(OPEN_KEY, open), [open]);
  useEffect(() => writeStored(WIDTH_KEY, width), [width]);
  // Re-clamp when the window itself is resized.
  useEffect(() => {
    const onResize = () => setWidth((w) => clampWidth(w));
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);
  useEffect(() => {
    const narrow = window.innerWidth < 900;
    onWidthChange(open && !narrow ? width : 0);
  }, [open, width, onWidthChange]);

  useEffect(() => {
    setRows([]);
    setStats(null);
    setMissing(false);
    let gotAny = false;
    const stop = subscribeLive(
      scanId,
      (ev) => {
        gotAny = true;
        setMissing(false);
        if (ev.type === "snapshot") {
          setStats(ev.data.stats);
          setRows([...ev.data.entries].reverse().slice(0, MAX_ROWS_KEPT));
        } else if (ev.type === "batch") {
          setRows((prev) => {
            const next = [...[...ev.data].reverse(), ...prev];
            return browsingRef.current ? next : next.slice(0, MAX_ROWS_KEPT);
          });
        } else {
          setStats(ev.data);
        }
      },
      (ok) => {
        setConnected(ok);
        if (!ok && !gotAny) setMissing(true);
      },
      () => runningRef.current,
    );
    return stop;
  }, [scanId]);

  // requests/second from the running total
  useEffect(() => {
    if (!stats) return;
    const now = Date.now();
    const prev = lastTotal.current;
    if (prev && now > prev.t) setRate(Math.max(0, ((stats.total - prev.n) * 1000) / (now - prev.t)));
    lastTotal.current = { t: now, n: stats.total };
  }, [stats]);

  // A filter is answered by the server (it keeps each module's recent
  // requests separately), then kept live by merging in matching rows
  // that stream in afterwards.
  useEffect(() => {
    setOlder([]);
    setOlderDone(false);
    setRenderLimit(PAGE_ROWS);
  }, [scanId, moduleFilter, search]);

  useEffect(() => {
    const q = search.trim();
    if (!moduleFilter && !q) {
      setServerRows(null);
      setFilterError("");
      return;
    }
    let cancelled = false;
    setFilterLoading(true);
    setFilterError("");
    const timer = setTimeout(() => {
      queryLive(scanId, moduleFilter, q)
        .then((r) => {
          if (!cancelled) setServerRows(r);
        })
        .catch((err: Error) => {
          if (!cancelled) setFilterError(err.message);
        })
        .finally(() => {
          if (!cancelled) setFilterLoading(false);
        });
    }, q ? 300 : 0);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [scanId, moduleFilter, search]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const match = (r: LiveSummary) =>
      (!moduleFilter || r.module === moduleFilter) && (!q || r.url.toLowerCase().includes(q) || safeDecode(r.url).toLowerCase().includes(q));
    const local = rows.filter(match);
    if (!serverRows && older.length === 0) return local;
    const seen = new Set<number>();
    const merged: LiveSummary[] = [];
    for (const r of [...local, ...(serverRows ?? []), ...older]) {
      if (!seen.has(r.id)) {
        seen.add(r.id);
        merged.push(r);
      }
    }
    merged.sort((a, b) => b.id - a.id);
    return merged;
  }, [rows, moduleFilter, search, serverRows, older]);

  // Show more of what's loaded, or fetch the next older page from the
  // server (the whole scan's traffic is stored there).
  const loadOlder = () => {
    if (filtered.length > renderLimit) {
      setRenderLimit((n) => n + PAGE_ROWS);
      return;
    }
    const last = filtered[filtered.length - 1];
    if (!last || olderLoading) return;
    setOlderLoading(true);
    queryLive(scanId, moduleFilter, search.trim(), PAGE_ROWS, last.id)
      .then((page) => {
        if (page.length === 0) setOlderDone(true);
        setOlder((prev) => [...prev, ...page]);
        setRenderLimit((n) => n + PAGE_ROWS);
      })
      .catch((err: Error) => setFilterError(err.message))
      .finally(() => setOlderLoading(false));
  };
  const backToNewest = () => {
    setOlder([]);
    setOlderDone(false);
    setRenderLimit(PAGE_ROWS);
  };

  // Watch mode: keep the newest page-like response selected. Reads the
  // list through a ref so the timer isn't reset by every incoming batch.
  const filteredRef = useRef(filtered);
  filteredRef.current = filtered;
  useEffect(() => {
    if (!watch) return;
    const pick = () => {
      const list = filteredRef.current;
      const newest = list.find(isPageLike) ?? list[0];
      if (newest) setSelectedId((cur) => (cur === newest.id ? cur : newest.id));
    };
    pick();
    const timer = setInterval(pick, WATCH_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [watch]);

  useEffect(() => {
    if (selectedId === null) return;
    let cancelled = false;
    setEntryError("");
    getLiveEntry(scanId, selectedId)
      .then((e) => {
        if (!cancelled) setEntry(e);
      })
      .catch((err: Error) => {
        if (!cancelled) setEntryError(err.message);
      });
    return () => {
      cancelled = true;
    };
  }, [scanId, selectedId]);

  // The scan's main host; any row going elsewhere shows its host so
  // off-target traffic (third-party services a check contacts) stands out.
  const mainHost = useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of rows) counts.set(r.host, (counts.get(r.host) ?? 0) + 1);
    let best = "";
    let n = 0;
    for (const [h, c] of counts) if (c > n) [best, n] = [h, c];
    return best;
  }, [rows]);

  const modules = useMemo(() => {
    const m = Object.entries(stats?.byModule ?? {});
    m.sort((a, b) => b[1] - a[1]);
    return m;
  }, [stats]);

  const startResize = (e: React.MouseEvent) => {
    e.preventDefault();
    const startX = e.clientX;
    const startW = width;
    const move = (ev: MouseEvent) => setWidth(clampWidth(startW + (startX - ev.clientX)));
    const up = () => {
      window.removeEventListener("mousemove", move);
      window.removeEventListener("mouseup", up);
    };
    window.addEventListener("mousemove", move);
    window.addEventListener("mouseup", up);
  };

  if (!open) {
    return (
      <button className="live-pane-tab" onClick={() => setOpen(true)} title="Open the live browser pane">
        <span className={`live-dot ${stats?.active ? "on" : ""}`} /> Live {stats ? `· ${stats.total}` : ""}
      </button>
    );
  }

  const shown = filtered.slice(0, renderLimit);
  // Known total for the current view (unfiltered, or one module); when
  // everything is already listed there is nothing older to load.
  const viewTotal = search.trim() ? undefined : moduleFilter ? stats?.byModule[moduleFilter] : stats?.total;
  const allShown = viewTotal !== undefined && shown.length >= viewTotal;
  const live = Boolean(stats?.active && connected);

  return (
    <aside className="live-pane" style={{ width }}>
      <div className="live-pane-resize" onMouseDown={startResize} />
      <header className="live-pane-head">
        <span className={`live-dot ${live ? "on" : ""}`} />
        <strong>bbtool Browser</strong>
        <span className="muted live-small">
          {stats ? `${stats.total.toLocaleString()} requests` : "waiting for traffic…"}
          {live && rate > 0 ? ` · ${rate.toFixed(1)}/s` : ""}
          {stats && !stats.active ? " · scan finished" : ""}
        </span>
        <span style={{ flex: 1 }} />
        <label className="live-small live-watch" title="Keep the newest page response open">
          <input type="checkbox" checked={watch} onChange={(e) => setWatch(e.target.checked)} /> Watch
        </label>
        <button className="secondary live-btn" onClick={() => setOpen(false)} title="Collapse">
          ✕
        </button>
      </header>

      {missing && !stats && (
        <div className="live-empty">
          {running
            ? "Connecting to the scan's live tap… (it starts when the scan does)"
            : "No captured traffic for this scan (Live Browser was off, or it sent nothing)."}
        </div>
      )}

      <div className="live-chips">
        <button className={`live-chip ${moduleFilter === "" ? "active" : ""}`} onClick={() => setModuleFilter("")}>
          all
        </button>
        {modules.map(([name, n]) => (
          <button
            key={name}
            className={`live-chip ${moduleFilter === name ? "active" : ""}`}
            style={{ borderColor: `hsl(${moduleHue(name)} 70% 45%)` }}
            onClick={() => setModuleFilter(moduleFilter === name ? "" : name)}
          >
            {name} <span className="muted">{n}</span>
          </button>
        ))}
      </div>
      <input className="live-search" placeholder="Filter URL / payload…" value={search} onChange={(e) => setSearch(e.target.value)} />

      <div className="live-list">
        {shown.map((r) => (
          <div
            key={r.id}
            className={`live-row ${r.id === selectedId ? "sel" : ""}`}
            onClick={() => {
              setWatch(false);
              if (r.id !== selectedId) setEntry(null);
              setSelectedId(r.id);
            }}
            title={safeDecode(r.url)}
          >
            <span className="live-mod" style={{ background: `hsl(${moduleHue(r.module)} 60% 28%)` }}>
              {r.module}
            </span>
            <span className="live-method">{r.method}</span>
            <span className="live-status" style={{ color: statusColor(r) }}>
              {r.error ? "ERR" : r.tunnel ? "TUN" : r.status}
            </span>
            <span className="live-url">
              {r.tunnel ? (
                <span className="muted">{r.url} (encrypted tunnel)</span>
              ) : (
                <>
                  {r.host !== mainHost && <span className="live-offhost">{r.host}</span>}
                  {safeDecode(pathOf(r.url))}
                </>
              )}
            </span>
            <span className="live-meta muted">
              {fmtSize(r.respSize)} · {r.durationMs}ms
            </span>
          </div>
        ))}
        {filterLoading && shown.length === 0 && <div className="live-empty muted">Loading…</div>}
        {filterError && <div className="live-empty muted">{filterError}</div>}
        {!filterLoading && !filterError && shown.length === 0 && (moduleFilter || search.trim()) && (
          <div className="live-empty muted">No captured requests match this filter.</div>
        )}
        {shown.length > 0 && (
          <div className="live-more">
            <span className="muted live-small">
              showing {shown.length.toLocaleString()}
              {!moduleFilter && !search.trim() && stats ? ` of ${stats.total.toLocaleString()}` : ""}
              {moduleFilter && stats?.byModule[moduleFilter] ? ` of ${stats.byModule[moduleFilter].toLocaleString()}` : ""}
            </span>
            {filtered.length > shown.length || (!olderDone && !allShown) ? (
              <button className="secondary live-btn" onClick={loadOlder} disabled={olderLoading}>
                {olderLoading ? "Loading…" : "Load older"}
              </button>
            ) : (
              <span className="muted live-small">beginning of scan</span>
            )}
            {older.length > 0 && (
              <button className="secondary live-btn" onClick={backToNewest}>
                Back to newest
              </button>
            )}
          </div>
        )}
      </div>

      <div className="live-detail">
        {selectedId === null && <div className="live-empty muted">Select a request (or turn on Watch) to see it here.</div>}
        {entryError && <div className="live-empty muted">{entryError}</div>}
        {entry && !entryError && (
          <>
            <div className="live-addr" title={entry.url}>
              <span style={{ color: statusColor(entry) }}>{entry.error ? "ERR" : entry.status}</span>{" "}
              <span className="live-method">{entry.method}</span> {safeDecode(entry.url)}
            </div>
            <div className="live-tabs">
              {(["preview", "response", "request"] as Tab[]).map((t) => (
                <button key={t} className={`live-tab ${tab === t ? "active" : ""}`} onClick={() => setTab(t)}>
                  {t}
                </button>
              ))}
              <span className="muted live-small" style={{ marginLeft: "auto" }}>
                {entry.module} · {entry.durationMs}ms
              </span>
            </div>
            {tab === "preview" &&
              (isPageLike(entry) && entry.respBody ? (
                <iframe className="live-frame" sandbox="" srcDoc={previewDoc(entry.respBody)} title="response preview" />
              ) : (
                <pre className="live-pre">{entry.error || (entry.respBinary ? "(binary response)" : prettyBody(entry.respBody, entry.contentType))}</pre>
              ))}
            {tab === "response" && (
              <pre className="live-pre">
                {entry.respHeaders}
                {"\n"}
                {entry.respBinary ? "(binary response)" : prettyBody(entry.respBody, entry.contentType)}
                {entry.respTruncated ? `\n\n… truncated (${fmtSize(entry.respSize)} total)` : ""}
              </pre>
            )}
            {tab === "request" && (
              <pre className="live-pre">
                {entry.reqHeaders}
                {"\n"}
                {entry.reqBody}
                {entry.reqTruncated ? `\n\n… truncated (${fmtSize(entry.reqSize)} total)` : ""}
              </pre>
            )}
          </>
        )}
      </div>
    </aside>
  );
}

function prettyBody(body: string, contentType?: string): string {
  if ((contentType ?? "").includes("json")) {
    try {
      return JSON.stringify(JSON.parse(body), null, 2);
    } catch {
      // not complete JSON (e.g. truncated) -- show as-is
    }
  }
  return body;
}
