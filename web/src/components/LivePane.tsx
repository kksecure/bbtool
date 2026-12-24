import { useEffect, useMemo, useRef, useState } from "react";
import { getLiveEntry, queryLive, subscribeLive, type LiveEntry, type LiveStats, type LiveSummary } from "../api/client";
import BrowserView, { type OpenRequest } from "./BrowserView";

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

type Tab = "browser" | "response" | "request";
const MAX_KEY = "bbtool.livePane.browserMax";

// A module counts as "running now" if it sent a request this recently.
const ACTIVE_WINDOW_MS = 5000;

type SortKey = "id" | "module" | "method" | "status" | "url" | "size" | "time";
const SORT_COLS: { key: SortKey; label: string }[] = [
  { key: "module", label: "module" },
  { key: "method", label: "method" },
  { key: "status", label: "status" },
  { key: "url", label: "url" },
  { key: "size", label: "size" },
  { key: "time", label: "time" },
];
// ERR sorts below every real status, a tunnel just above it.
const statusRank = (r: LiveSummary) => (r.error ? -2 : r.tunnel ? -1 : r.status);
const sortValue = (r: LiveSummary, k: SortKey): number | string =>
  k === "module" ? r.module : k === "method" ? r.method : k === "status" ? statusRank(r) : k === "url" ? r.url : k === "size" ? r.respSize : k === "time" ? r.durationMs : r.id;

// standalone: the pane is the whole page (opened in its own browser tab
// via "pane in new tab"); it then never collapses, resizes, or touches
// the docked pane's saved open/width settings.
export default function LivePane({
  scanId,
  running,
  onWidthChange,
  standalone = false,
}: {
  scanId: string;
  running: boolean;
  onWidthChange: (w: number) => void;
  standalone?: boolean;
}) {
  const [openState, setOpen] = useState<boolean>(() => readStored(OPEN_KEY, true));
  const open = standalone || openState;
  const [sortKey, setSortKey] = useState<SortKey>("id");
  const [sortDesc, setSortDesc] = useState(true);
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
  const [tab, setTab] = useState<Tab>("browser");
  // What the real browser should show next (a captured request).
  const [openReq, setOpenReq] = useState<OpenRequest | null>(null);
  const openNonce = useRef(0);
  const lastOpened = useRef<number | null>(null);
  const showInBrowser = (entryId: number, opts: { newTab?: boolean; activate?: boolean } = {}) => {
    lastOpened.current = entryId;
    setOpenReq({ entryId, newTab: Boolean(opts.newTab), activate: Boolean(opts.activate), nonce: ++openNonce.current });
  };
  // Pages elsewhere (an nmap web port, a finding's URL) ask for a live
  // URL to be opened here with a window "bbtool:open-url" event.
  useEffect(() => {
    const onOpenUrl = (e: Event) => {
      const url = (e as CustomEvent<{ url?: string }>).detail?.url;
      if (!url) return;
      setOpen(true);
      setTab("browser");
      setOpenReq({ url, newTab: true, activate: true, nonce: ++openNonce.current });
    };
    window.addEventListener("bbtool:open-url", onOpenUrl);
    return () => window.removeEventListener("bbtool:open-url", onOpenUrl);
  }, []);
  // Browser takes the whole pane (request list hidden).
  const [browserMax, setBrowserMax] = useState<boolean>(() => readStored(MAX_KEY, false));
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

  useEffect(() => {
    if (!standalone) writeStored(OPEN_KEY, openState);
  }, [openState, standalone]);
  useEffect(() => {
    if (!standalone) writeStored(WIDTH_KEY, width);
  }, [width, standalone]);
  useEffect(() => writeStored(MAX_KEY, browserMax), [browserMax]);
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

  // Which modules are sending requests RIGHT NOW: a module whose count
  // grew within the last ACTIVE_WINDOW_MS. The first snapshot only sets
  // the baseline (old traffic is not "now").
  const prevByModule = useRef<Record<string, number> | null>(null);
  const lastActiveAt = useRef<Record<string, number>>({});
  const [nowTick, setNowTick] = useState(0);
  useEffect(() => {
    prevByModule.current = null;
    lastActiveAt.current = {};
  }, [scanId]);
  useEffect(() => {
    if (!stats) return;
    const prev = prevByModule.current;
    if (prev) {
      const t = Date.now();
      for (const [name, n] of Object.entries(stats.byModule)) {
        if (n > (prev[name] ?? 0)) lastActiveAt.current[name] = t;
      }
    }
    prevByModule.current = { ...stats.byModule };
    setNowTick(Date.now());
  }, [stats]);
  useEffect(() => {
    if (!stats?.active) return;
    const id = window.setInterval(() => setNowTick(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [stats?.active]);
  const activeNow = useMemo(() => {
    if (!stats?.active) return [] as string[];
    return Object.entries(lastActiveAt.current)
      .filter(([, t]) => nowTick - t <= ACTIVE_WINDOW_MS)
      .sort((a, b) => b[1] - a[1])
      .map(([name]) => name);
  }, [nowTick, stats?.active]);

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
      // The browser's "scan" tab follows the newest page the scan got
      // back (without stealing focus from a tab the operator is using).
      const page = list.find(isPageLike);
      if (page && page.id !== lastOpened.current) showInBrowser(page.id);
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

  const sorted = useMemo(() => {
    if (sortKey === "id" && sortDesc) return filtered; // already newest first
    const out = [...filtered];
    out.sort((a, b) => {
      const x = sortValue(a, sortKey);
      const y = sortValue(b, sortKey);
      const c = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y));
      return (sortDesc ? -c : c) || b.id - a.id;
    });
    return out;
  }, [filtered, sortKey, sortDesc]);
  const clickSort = (k: SortKey) => {
    if (k !== sortKey) {
      setSortKey(k);
      setSortDesc(true);
    } else if (sortDesc) {
      setSortDesc(false);
    } else {
      setSortKey("id"); // third click: back to newest first
      setSortDesc(true);
    }
  };
  const shown = sorted.slice(0, renderLimit);
  // Known total for the current view (unfiltered, or one module); when
  // everything is already listed there is nothing older to load.
  const viewTotal = search.trim() ? undefined : moduleFilter ? stats?.byModule[moduleFilter] : stats?.total;
  const allShown = viewTotal !== undefined && shown.length >= viewTotal;
  const live = Boolean(stats?.active && connected);

  return (
    <aside className={`live-pane ${browserMax ? "browser-max" : ""} ${standalone ? "standalone" : ""}`} style={standalone ? undefined : { width }}>
      {!standalone && <div className="live-pane-resize" onMouseDown={startResize} />}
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
        {!standalone && (
          <button
            className="secondary live-btn"
            onClick={() => window.open(`/scans/${scanId}/live`, "_blank")}
            title="Open this whole pane in its own browser tab (this one keeps running too)"
          >
            ⧉ pane in new tab
          </button>
        )}
        {!standalone && (
          <button className="secondary live-btn" onClick={() => setOpen(false)} title="Collapse">
            ✕
          </button>
        )}
      </header>

      {missing && !stats && (
        <div className="live-empty">
          {running
            ? "Connecting to the scan's live tap… (it starts when the scan does)"
            : "No captured traffic for this scan (Live Browser was off, or it sent nothing)."}
        </div>
      )}

      {stats && (
        <div className="live-now">
          {stats.active ? (
            activeNow.length > 0 ? (
              <>
                <span className="live-now-label">Running now:</span>
                {activeNow.map((name) => (
                  <button
                    key={name}
                    className="live-now-mod"
                    style={{ color: `hsl(${moduleHue(name)} 80% 65%)` }}
                    onClick={() => setModuleFilter(name)}
                    title={`Show only ${name}'s requests`}
                  >
                    {name}
                  </button>
                ))}
              </>
            ) : (
              <span className="muted">Running now: no module is sending requests this moment (waiting / processing)</span>
            )
          ) : (
            <span className="muted">Scan finished — no module is running</span>
          )}
          <span style={{ flex: 1 }} />
          <span className="live-now-filter">
            Showing: <strong>{moduleFilter || "all modules"}</strong>
          </span>
        </div>
      )}

      <div className="live-chips">
        <button className={`live-chip ${moduleFilter === "" ? "active" : ""}`} onClick={() => setModuleFilter("")}>
          all
        </button>
        {modules.map(([name, n]) => (
          <button
            key={name}
            className={`live-chip ${moduleFilter === name ? "active" : ""} ${activeNow.includes(name) ? "busy" : ""}`}
            title={activeNow.includes(name) ? `${name} is sending requests right now` : undefined}
            style={{ borderColor: `hsl(${moduleHue(name)} 70% 45%)` }}
            onClick={() => setModuleFilter(moduleFilter === name ? "" : name)}
          >
            {activeNow.includes(name) && <span className="live-chip-dot" />}
            {name} <span className="muted">{n}</span>
          </button>
        ))}
      </div>
      <input className="live-search" placeholder="Filter URL / payload…" value={search} onChange={(e) => setSearch(e.target.value)} />

      <div className="live-sortbar">
        {SORT_COLS.map((c) => (
          <button
            key={c.key}
            className={`live-sort ${sortKey === c.key ? "on" : ""}`}
            onClick={() => clickSort(c.key)}
            title={`Sort by ${c.label} (click again to flip, third click = newest first)`}
          >
            {c.label} {sortKey === c.key ? (sortDesc ? "▼" : "▲") : "↕"}
          </button>
        ))}
        {sortKey !== "id" && (
          <button
            className="live-sort"
            onClick={() => {
              setSortKey("id");
              setSortDesc(true);
            }}
            title="Back to newest first"
          >
            reset
          </button>
        )}
      </div>
      <div className="live-list">
        {shown.map((r) => (
          <div
            key={r.id}
            className={`live-row ${r.id === selectedId ? "sel" : ""}`}
            onClick={() => {
              setWatch(false);
              if (r.id !== selectedId) setEntry(null);
              setSelectedId(r.id);
              if (!r.tunnel && !r.error) showInBrowser(r.id, { activate: true });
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
        <div className="live-tabs">
          {(["browser", "response", "request"] as Tab[]).map((t) => (
            <button key={t} className={`live-tab ${tab === t ? "active" : ""}`} onClick={() => setTab(t)}>
              {t}
            </button>
          ))}
          {entry && !entryError && (
            <span className="muted live-small live-tabs-meta" title={safeDecode(entry.url)}>
              <span style={{ color: statusColor(entry) }}>{entry.error ? "ERR" : entry.status}</span> {entry.method} #{entry.id} · {entry.module} ·{" "}
              {entry.durationMs}ms
            </span>
          )}
          <span style={{ flex: 1 }} />
          {entry && !entry.tunnel && !entry.error && (
            <button
              className="secondary live-btn"
              title="Open this captured request in a new browser tab"
              onClick={() => {
                setTab("browser");
                showInBrowser(entry.id, { newTab: true, activate: true });
              }}
            >
              ↗ new tab
            </button>
          )}
          <button
            className="secondary live-btn"
            title={browserMax ? "Show the request list again" : "Give the browser the whole pane"}
            onClick={() => setBrowserMax((v) => !v)}
          >
            {browserMax ? "⤡" : "⤢"}
          </button>
        </div>
        <BrowserView scanId={scanId} open={openReq} visible={tab === "browser"} />
        {tab !== "browser" && selectedId === null && <div className="live-empty muted">Select a request (or turn on Watch) to see it here.</div>}
        {tab !== "browser" && entryError && <div className="live-empty muted">{entryError}</div>}
        {tab !== "browser" && entry && !entryError && (
          <>
            <div className="live-addr" title={entry.url}>
              <span style={{ color: statusColor(entry) }}>{entry.error ? "ERR" : entry.status}</span>{" "}
              <span className="live-method">{entry.method}</span> {safeDecode(entry.url)}
            </div>
            {tab === "response" && (
              <pre className="live-pre">
                {entry.respHeaders}
                {"\n"}
                {entry.respBinary ? "(binary response)" : prettyBody(entry.respBody, entry.contentType)}
                {entry.respTruncated
                  ? entry.respBody || entry.respBinary
                    ? `\n\n… truncated (${fmtSize(entry.respSize)} total)`
                    : `(body not stored: this scan's body storage limit was reached, or the disk was low -- ${fmtSize(entry.respSize)} total)`
                  : ""}
              </pre>
            )}
            {tab === "request" && (
              <pre className="live-pre">
                {entry.reqHeaders}
                {"\n"}
                {entry.reqBody}
                {entry.reqTruncated
                  ? entry.reqBody
                    ? `\n\n… truncated (${fmtSize(entry.reqSize)} total)`
                    : `(body not stored: this scan's body storage limit was reached, or the disk was low -- ${fmtSize(entry.reqSize)} total)`
                  : ""}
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
