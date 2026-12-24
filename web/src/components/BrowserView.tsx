import { useCallback, useEffect, useRef, useState } from "react";

// BrowserView is the real browser inside the "bbtool Browser" pane: a
// server-side Chrome whose active tab streams here as frames, with tabs,
// an address bar, back/forward/reload, and mouse/keyboard/scroll going
// back to the page. Pages load exactly as in a normal browser (CSS, JS,
// cookies), and a JavaScript dialog -- an XSS payload's alert() -- pops
// up over the page.

export type BrowserTab = {
  id: string;
  kind: "scan" | "user";
  title: string;
  url: string;
  loading: boolean;
  canBack: boolean;
  canFwd: boolean;
  captured?: number;
};

type Dialog = { tab: string; kind: string; message: string; url: string; defaultPrompt?: string };

// A request the pane wants shown: nonce makes repeated opens of the same
// entry still fire.
// url (instead of entryId) opens a live URL in a new tab -- e.g. an
// nmap-found web service the tester wants to try by hand.
export type OpenRequest = { entryId?: number; url?: string; newTab: boolean; activate: boolean; nonce: number };

function openMessage(p: OpenRequest) {
  if (p.url) return { type: "newTab", url: p.url };
  return { type: "openEntry", entryId: p.entryId, newTab: p.newTab, activate: p.activate };
}

function modifiers(e: { altKey: boolean; ctrlKey: boolean; metaKey: boolean; shiftKey: boolean }): number {
  return (e.altKey ? 1 : 0) | (e.ctrlKey ? 2 : 0) | (e.metaKey ? 4 : 0) | (e.shiftKey ? 8 : 0);
}

const BUTTONS = ["left", "middle", "right"] as const;

// Editing shortcuts Chrome only performs through explicit commands when
// keys are injected.
function editCommands(e: KeyboardEvent): string[] | undefined {
  if (!(e.ctrlKey || e.metaKey) || e.altKey) return undefined;
  switch (e.key.toLowerCase()) {
    case "a":
      return ["selectAll"];
    case "c":
      return ["copy"];
    case "x":
      return ["cut"];
    case "z":
      return e.shiftKey ? ["redo"] : ["undo"];
    case "y":
      return ["redo"];
  }
  return undefined;
}

function tabLabel(t: BrowserTab): string {
  if (t.title && t.title !== t.url) return t.title;
  if (!t.url || t.url === "about:blank") return t.kind === "scan" ? "Scan" : "New tab";
  try {
    const u = new URL(t.url);
    return u.host + u.pathname;
  } catch {
    return t.url;
  }
}

export default function BrowserView({ scanId, open, visible }: { scanId: string; open: OpenRequest | null; visible: boolean }) {
  const wsRef = useRef<WebSocket | null>(null);
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState("");
  const [tabs, setTabs] = useState<BrowserTab[]>([]);
  const [active, setActive] = useState("");
  const [dialogs, setDialogs] = useState<Dialog[]>([]);
  const [notice, setNotice] = useState("");
  const [address, setAddress] = useState("");
  const [editing, setEditing] = useState(false);
  const [promptText, setPromptText] = useState("");
  const [frameSize, setFrameSize] = useState<[number, number]>([0, 0]);
  const imgRef = useRef<HTMLImageElement | null>(null);
  const viewRef = useRef<HTMLDivElement | null>(null);
  const lastUrl = useRef<string | null>(null);
  const pendingOpen = useRef<OpenRequest | null>(null);
  const viewport = useRef<[number, number]>([0, 0]);

  const send = useCallback((msg: Record<string, unknown>) => {
    const ws = wsRef.current;
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(msg));
      return true;
    }
    return false;
  }, []);

  // Connect (and reconnect) while mounted.
  useEffect(() => {
    let stopped = false;
    let retry: ReturnType<typeof setTimeout> | undefined;
    let delay = 1000;
    const connect = () => {
      const proto = location.protocol === "https:" ? "wss" : "ws";
      const ws = new WebSocket(`${proto}://${location.host}/api/scans/${scanId}/browser/ws`);
      ws.binaryType = "blob";
      wsRef.current = ws;
      ws.onopen = () => {
        delay = 1000;
        setConnected(true);
        setError("");
        const [w, h] = viewport.current;
        if (w && h) ws.send(JSON.stringify({ type: "viewport", w, h }));
        const p = pendingOpen.current;
        if (p) {
          pendingOpen.current = null;
          ws.send(JSON.stringify(openMessage(p)));
        }
      };
      ws.onmessage = (ev) => {
        if (typeof ev.data !== "string") {
          const url = URL.createObjectURL(ev.data as Blob);
          const img = imgRef.current;
          if (img) {
            img.onload = () => {
              setFrameSize((cur) => (cur[0] === img.naturalWidth && cur[1] === img.naturalHeight ? cur : [img.naturalWidth, img.naturalHeight]));
            };
            img.src = url;
          }
          if (lastUrl.current) URL.revokeObjectURL(lastUrl.current);
          lastUrl.current = url;
          return;
        }
        let msg: any;
        try {
          msg = JSON.parse(ev.data);
        } catch {
          return;
        }
        if (msg.type === "state") {
          setTabs(msg.tabs ?? []);
          setActive(msg.active ?? "");
          setDialogs(msg.dialogs ?? []);
        } else if (msg.type === "dialog") {
          setDialogs((d) => [...d.filter((x) => x.tab !== msg.dialog.tab), msg.dialog]);
          setPromptText(msg.dialog.defaultPrompt ?? "");
        } else if (msg.type === "dialogClosed") {
          setDialogs((d) => d.filter((x) => x.tab !== msg.tab));
        } else if (msg.type === "notice") {
          setNotice(msg.message);
        }
      };
      ws.onclose = () => {
        setConnected(false);
        if (wsRef.current === ws) wsRef.current = null;
        if (!stopped) {
          setError("Browser disconnected -- reconnecting…");
          retry = setTimeout(connect, delay);
          delay = Math.min(delay * 2, 10000);
        }
      };
    };
    connect();
    return () => {
      stopped = true;
      if (retry) clearTimeout(retry);
      wsRef.current?.close();
      wsRef.current = null;
      if (lastUrl.current) URL.revokeObjectURL(lastUrl.current);
      lastUrl.current = null;
    };
  }, [scanId]);

  // Open a captured request when the pane asks.
  useEffect(() => {
    if (!open) return;
    if (!send(openMessage(open))) pendingOpen.current = open;
  }, [open, send]);

  // Keep the remote viewport the size of the visible area.
  useEffect(() => {
    const el = viewRef.current;
    if (!el) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const ro = new ResizeObserver(() => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        const w = Math.floor(el.clientWidth);
        const h = Math.floor(el.clientHeight);
        if (w < 200 || h < 150) return;
        if (viewport.current[0] === w && viewport.current[1] === h) return;
        viewport.current = [w, h];
        send({ type: "viewport", w, h });
      }, 150);
    });
    ro.observe(el);
    return () => {
      ro.disconnect();
      if (timer) clearTimeout(timer);
    };
  }, [send, visible]);

  const activeTab = tabs.find((t) => t.id === active);
  useEffect(() => {
    if (!editing) setAddress(activeTab?.url === "about:blank" ? "" : activeTab?.url ?? "");
  }, [activeTab?.url, active, editing]);

  useEffect(() => {
    if (!notice) return;
    const t = setTimeout(() => setNotice(""), 6000);
    return () => clearTimeout(t);
  }, [notice]);

  // Map a point on the screen image to page coordinates.
  const toPage = (e: { clientX: number; clientY: number }) => {
    const img = imgRef.current;
    if (!img) return { x: 0, y: 0 };
    const r = img.getBoundingClientRect();
    const sx = (img.naturalWidth || r.width) / (r.width || 1);
    const sy = (img.naturalHeight || r.height) / (r.height || 1);
    return { x: Math.round((e.clientX - r.left) * sx), y: Math.round((e.clientY - r.top) * sy) };
  };

  const moveFrame = useRef<number | null>(null);
  const lastMove = useRef<Record<string, unknown> | null>(null);
  const onMouseMove = (e: React.MouseEvent) => {
    lastMove.current = { type: "mouse", event: "move", ...toPage(e), buttons: e.buttons, modifiers: modifiers(e), button: "none" };
    if (moveFrame.current === null) {
      moveFrame.current = requestAnimationFrame(() => {
        moveFrame.current = null;
        if (lastMove.current) send(lastMove.current);
      });
    }
  };
  const onMouseButton = (kind: "down" | "up") => (e: React.MouseEvent) => {
    e.preventDefault();
    if (kind === "down") viewRef.current?.focus();
    send({ type: "mouse", event: kind, ...toPage(e), button: BUTTONS[e.button] ?? "left", buttons: e.buttons, clickCount: e.detail || 1, modifiers: modifiers(e) });
  };

  // Wheel and keyboard need non-passive native listeners to stop the
  // dashboard itself from scrolling / reacting.
  useEffect(() => {
    const el = viewRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const scale = e.deltaMode === 1 ? 40 : e.deltaMode === 2 ? 800 : 1;
      send({ type: "wheel", ...toPage(e), dx: e.deltaX * scale, dy: e.deltaY * scale, modifiers: modifiers(e) });
    };
    const onKey = (kind: "down" | "up") => (e: KeyboardEvent) => {
      // Let the operator's own paste shortcut deliver clipboard text via the paste event.
      if (kind === "down" && (e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "v") return;
      e.preventDefault();
      const printable = e.key.length === 1 && !e.ctrlKey && !e.metaKey;
      const text = kind === "down" ? (printable ? e.key : e.key === "Enter" ? "\r" : "") : "";
      send({ type: "key", event: kind, key: e.key, code: e.code, keyCode: e.keyCode, text, modifiers: modifiers(e), commands: kind === "down" ? editCommands(e) : undefined });
    };
    const onPaste = (e: ClipboardEvent) => {
      const text = e.clipboardData?.getData("text/plain");
      if (text) {
        e.preventDefault();
        send({ type: "insertText", text });
      }
    };
    const down = onKey("down");
    const up = onKey("up");
    el.addEventListener("wheel", onWheel, { passive: false });
    el.addEventListener("keydown", down);
    el.addEventListener("keyup", up);
    el.addEventListener("paste", onPaste);
    return () => {
      el.removeEventListener("wheel", onWheel);
      el.removeEventListener("keydown", down);
      el.removeEventListener("keyup", up);
      el.removeEventListener("paste", onPaste);
    };
  }, [send]);

  const dialog = dialogs.find((d) => d.tab === active);
  const otherDialogs = dialogs.filter((d) => d.tab !== active);
  const answer = (accept: boolean) => {
    if (!dialog) return;
    send({ type: "dialog", tab: dialog.tab, accept, text: promptText });
    setDialogs((d) => d.filter((x) => x.tab !== dialog.tab));
  };

  return (
    <div className="bb-browser" style={{ display: visible ? "flex" : "none" }}>
      <div className="bb-tabs">
        {tabs.map((t) => (
          <div
            key={t.id}
            className={`bb-tab ${t.id === active ? "active" : ""} ${t.kind === "scan" ? "scan" : ""}`}
            onClick={() => send({ type: "activate", tab: t.id })}
            onMouseDown={(e) => {
              if (e.button === 1) {
                e.preventDefault();
                send({ type: "closeTab", tab: t.id });
              }
            }}
            title={t.url}
          >
            {t.loading ? <span className="bb-spin" /> : t.kind === "scan" ? <span className="bb-tab-badge">scan</span> : null}
            {dialogs.some((d) => d.tab === t.id) && <span className="bb-tab-alert" title="JavaScript dialog open">!</span>}
            <span className="bb-tab-title">{tabLabel(t)}</span>
            {t.kind !== "scan" && (
              <button
                className="bb-tab-x"
                onClick={(e) => {
                  e.stopPropagation();
                  send({ type: "closeTab", tab: t.id });
                }}
                title="Close tab"
              >
                ×
              </button>
            )}
          </div>
        ))}
        <button className="bb-newtab" onClick={() => send({ type: "newTab", url: "" })} title="New tab">
          +
        </button>
      </div>
      <div className="bb-toolbar">
        <button className="bb-nav" disabled={!activeTab?.canBack} onClick={() => send({ type: "back" })} title="Back">
          ←
        </button>
        <button className="bb-nav" disabled={!activeTab?.canFwd} onClick={() => send({ type: "forward" })} title="Forward">
          →
        </button>
        {activeTab?.loading ? (
          <button className="bb-nav" onClick={() => send({ type: "stop" })} title="Stop">
            ✕
          </button>
        ) : (
          <button className="bb-nav" onClick={() => send({ type: "reload" })} title="Reload (sends the request live)">
            ⟳
          </button>
        )}
        <form
          className="bb-addr-form"
          onSubmit={(e) => {
            e.preventDefault();
            send({ type: "navigate", url: address });
            setEditing(false);
            viewRef.current?.focus();
          }}
        >
          {activeTab?.captured ? (
            <span className="bb-captured" title="The page document is the captured scan response (not re-sent); its CSS/JS/images load live">
              captured #{activeTab.captured}
            </span>
          ) : null}
          <input
            className="bb-addr"
            value={address}
            placeholder="Search or enter address"
            spellCheck={false}
            onFocus={(e) => {
              setEditing(true);
              e.currentTarget.select();
            }}
            onBlur={() => setEditing(false)}
            onChange={(e) => setAddress(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                setEditing(false);
                setAddress(activeTab?.url ?? "");
                e.currentTarget.blur();
              }
            }}
          />
        </form>
      </div>
      {activeTab?.loading && <div className="bb-loadbar" />}
      <div
        ref={viewRef}
        className="bb-view"
        tabIndex={0}
        onMouseMove={onMouseMove}
        onMouseDown={onMouseButton("down")}
        onMouseUp={onMouseButton("up")}
        onContextMenu={(e) => e.preventDefault()}
      >
        <img ref={imgRef} className="bb-screen" alt="" draggable={false} style={frameSize[0] ? undefined : { visibility: "hidden" }} />
        {!connected && <div className="bb-overlay-msg">{error || "Starting browser…"}</div>}
        {notice && <div className="bb-notice" onClick={() => setNotice("")}>{notice}</div>}
        {otherDialogs.length > 0 && !dialog && (
          <div className="bb-notice warn" onClick={() => send({ type: "activate", tab: otherDialogs[0].tab })}>
            A JavaScript {otherDialogs[0].kind} is open in another tab -- click to view
          </div>
        )}
        {dialog && (
          <div className="bb-dialog-backdrop" onMouseDown={(e) => e.stopPropagation()} onMouseUp={(e) => e.stopPropagation()}>
            <div className="bb-dialog" onKeyDown={(e) => e.stopPropagation()} onKeyUp={(e) => e.stopPropagation()}>
              <div className="bb-dialog-head">
                JavaScript <strong>{dialog.kind}()</strong> executed
              </div>
              <div className="bb-dialog-origin">{dialog.url}</div>
              <pre className="bb-dialog-msg">{dialog.message || "(empty message)"}</pre>
              {dialog.kind === "prompt" && <input value={promptText} onChange={(e) => setPromptText(e.target.value)} autoFocus />}
              <div className="bb-dialog-actions">
                {dialog.kind !== "alert" && (
                  <button className="secondary" onClick={() => answer(false)}>
                    Cancel
                  </button>
                )}
                <button onClick={() => answer(true)} autoFocus={dialog.kind !== "prompt"}>
                  OK
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
