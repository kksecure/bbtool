import { Fragment, useMemo, useState } from "react";
import type { Asset, Finding, Port } from "../api/client";
import { SeverityBadge } from "./SeverityBadge";

// Port/service presentation for nmap results. Mirrors the Go side
// (internal/modules/portscan/present.go: WebURL, ExposureNote) so the
// UI, the reports and the findings agree on which ports are web services
// and why a port deserves a look.

export function parsePorts(portsJson?: string): Port[] {
  try {
    const parsed = JSON.parse(portsJson || "[]");
    if (!Array.isArray(parsed)) return [];
    return [...parsed].sort((a, b) => a.port - b.port);
  } catch {
    return [];
  }
}

const TLS_WEB_PORTS = new Set([443, 8443, 9443, 4443, 2078, 2083, 2087, 2091, 2096]);
const CPANEL_PORTS: Record<number, string> = {
  2082: "cPanel (HTTP)", 2083: "cPanel (HTTPS)", 2086: "WHM (HTTP)", 2087: "WHM (HTTPS)",
  2095: "Webmail (HTTP)", 2096: "Webmail (HTTPS)", 2077: "cPanel WebDAV (HTTP)", 2078: "cPanel WebDAV (HTTPS)",
  2079: "cPanel CalDAV/CardDAV (HTTP)", 2080: "cPanel CalDAV/CardDAV (HTTPS)", 2091: "cPanel CalDAV/CardDAV (HTTPS)",
};

export function webURL(host: string, p: Port): string {
  const svc = (p.service || "").toLowerCase();
  const isCpanel = p.port in CPANEL_PORTS;
  if (!svc.includes("http") && !(isCpanel && !p.product)) return "";
  let tls = p.tunnel === "ssl" || svc.includes("https") || svc.startsWith("ssl/");
  if (!p.tunnel && TLS_WEB_PORTS.has(p.port)) tls = true;
  const scheme = tls ? "https" : "http";
  const def = tls ? 443 : 80;
  return p.port === def ? `${scheme}://${host}/` : `${scheme}://${host}:${p.port}/`;
}

export function exposureNote(p: Port): string {
  const svc = (p.service || "").toLowerCase();
  const prod = (p.product || "").toLowerCase();
  if (p.port in CPANEL_PORTS && (!p.product || prod.includes("cpanel"))) return `${CPANEL_PORTS[p.port]} login reachable from the internet`;
  if (p.port === 3306 || svc.includes("mysql")) return "Database (MySQL) reachable from the internet";
  if (p.port === 5432 || svc.includes("postgres")) return "Database (PostgreSQL) reachable from the internet";
  if ((p.port >= 27017 && p.port <= 27019) || svc.includes("mongo")) return "Database (MongoDB) reachable from the internet";
  if (p.port === 6379 || svc.includes("redis")) return "Redis reachable from the internet";
  if (p.port === 9200 || svc.includes("elasticsearch")) return "Elasticsearch reachable from the internet";
  if (p.port === 11211 || svc.includes("memcache")) return "Memcached reachable from the internet";
  if (p.port === 1433 || svc.includes("ms-sql")) return "Database (MS SQL) reachable from the internet";
  if (svc === "ftp") return "FTP -- credentials travel in cleartext unless explicit TLS is enforced";
  if (svc === "telnet") return "Telnet -- cleartext remote administration";
  if (svc === "rpcbind") return "RPC portmapper exposed (service enumeration, reflection abuse)";
  if (svc === "pop3" || svc === "imap") return "Mail access over a plaintext port (STARTTLS should be enforced)";
  if (p.port === 3389 || svc.includes("ms-wbt")) return "RDP reachable from the internet";
  if (p.port === 5900 || svc.includes("vnc")) return "VNC reachable from the internet";
  if (p.port >= 9100 && p.port <= 9199 && (prod.includes("golang") || prod.includes("exporter") || svc === "jetdirect"))
    return "Likely a Prometheus exporter -- /metrics may disclose internal data";
  if (svc === "tcpwrapped") return "Port open, service hidden behind tcpwrappers";
  return "";
}

// findingPort reads the port an nmap finding was filed against from its
// "[21/tcp ftp ...]" title suffix (or the older "(port 21)" form).
export function findingPort(f: Finding): number {
  if (!f.source?.startsWith("nmap:")) return 0;
  const m = f.title.match(/\[(\d+)\/(?:tcp|udp)\b[^\]]*\]\s*$/) || f.title.match(/\(port (\d+)\)\s*$/);
  return m ? Number(m[1]) : 0;
}

export function stripPortSuffix(title: string): string {
  return title.replace(/\s*\[(\d+)\/(?:tcp|udp)\b[^\]]*\]\s*$/, "").replace(/\s*\(port \d+\)\s*$/, "");
}

const SEV_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

function serviceText(p: Port): string {
  const svc = p.service || "unknown";
  return p.tunnel === "ssl" && !svc.startsWith("ssl/") && svc !== "https" ? `ssl/${svc}` : svc;
}

// PortChips is the compact open-ports cell of the Assets table.
export function PortChips({ portsJson, onShowAll }: { portsJson?: string; onShowAll?: () => void }) {
  const ports = parsePorts(portsJson);
  if (ports.length === 0) return <span className="muted">-</span>;
  const shown = ports.slice(0, 8);
  return (
    <div className="port-chips">
      <span className="port-count">{ports.length} open</span>
      {shown.map((p) => (
        <span
          key={`${p.protocol}-${p.port}`}
          className={`port-chip${exposureNote(p) ? " risky" : ""}`}
          title={[`${p.port}/${p.protocol} ${serviceText(p)}`, [p.product, p.version].filter(Boolean).join(" "), exposureNote(p)].filter(Boolean).join("\n")}
        >
          {p.port}
          <span className="port-chip-svc">{serviceText(p)}</span>
        </span>
      ))}
      {ports.length > shown.length && (
        <button type="button" className="link-button" onClick={onShowAll}>
          +{ports.length - shown.length} more
        </button>
      )}
    </div>
  );
}

// PortsPanel lists every host's open ports with service/version, an
// exposure note, the nmap findings filed against each port, and -- for
// web services -- a button that opens the service in the browser.
export default function PortsPanel({
  assets,
  findings,
  onOpenUrl,
  openLabel,
  onShowFinding,
}: {
  assets: Asset[];
  findings: Finding[];
  onOpenUrl: (url: string) => void;
  openLabel: string;
  onShowFinding: (id: number) => void;
}) {
  const hosts = useMemo(
    () => assets.map((a) => ({ a, ports: parsePorts(a.portsJson) })).filter((h) => h.ports.length > 0),
    [assets],
  );
  const [collapsed, setCollapsed] = useState<Record<number, boolean>>({});
  if (hosts.length === 0) return null;

  return (
    <div className="panel" id="open-ports">
      <h3 style={{ marginTop: 0 }}>
        Open Ports &amp; Services ({hosts.reduce((n, h) => n + h.ports.length, 0)} across {hosts.length} host{hosts.length === 1 ? "" : "s"})
      </h3>
      {hosts.map(({ a, ports }) => {
        const byPort = new Map<number, Finding[]>();
        for (const f of findings) {
          if (f.assetId && f.assetId !== a.id) continue;
          const p = findingPort(f);
          if (!p) continue;
          byPort.set(p, [...(byPort.get(p) ?? []), f]);
        }
        for (const list of byPort.values()) list.sort((x, y) => (SEV_RANK[y.severity] ?? 0) - (SEV_RANK[x.severity] ?? 0));
        const vulnPorts = ports.filter((p) => (byPort.get(p.port)?.length ?? 0) > 0).length;
        const isCollapsed = collapsed[a.id];
        return (
          <div key={a.id} className="ports-host">
            <div className="ports-host-head" onClick={() => setCollapsed((c) => ({ ...c, [a.id]: !c[a.id] }))}>
              <span>{isCollapsed ? "▸" : "▾"}</span>
              <strong>{a.subdomain}</strong>
              <span className="muted">{a.resolvedIps}</span>
              <span className="port-count">{ports.length} open ports</span>
              {vulnPorts > 0 && <span className="port-count warn">{vulnPorts} with findings</span>}
            </div>
            {!isCollapsed && (
              <div className="scroll-box">
                <table className="ports-table">
                  <thead>
                    <tr>
                      <th style={{ width: "6.5rem" }}>Port</th>
                      <th style={{ width: "8rem" }}>Service</th>
                      <th>Product / Version</th>
                      <th>Observations &amp; findings</th>
                      <th style={{ width: "9rem" }}></th>
                    </tr>
                  </thead>
                  <tbody>
                    {ports.map((p) => {
                      const fs = byPort.get(p.port) ?? [];
                      const note = exposureNote(p);
                      const url = webURL(a.subdomain, p);
                      return (
                        <Fragment key={`${p.protocol}-${p.port}`}>
                          <tr className={fs.length ? "port-has-findings" : undefined}>
                            <td className="mono">{p.port}/{p.protocol}</td>
                            <td>{serviceText(p)}</td>
                            <td className="muted">
                              {[p.product, p.version].filter(Boolean).join(" ") || "-"}
                              {p.extraInfo && <span className="muted"> ({p.extraInfo})</span>}
                            </td>
                            <td>
                              {note && <div className="port-note">{note}</div>}
                              {fs.map((f) => (
                                <div key={f.id} className="port-finding">
                                  <SeverityBadge severity={f.severity} />
                                  <button type="button" className="link-button" onClick={() => onShowFinding(f.id)} title="Show this finding">
                                    {stripPortSuffix(f.title)}
                                  </button>
                                </div>
                              ))}
                              {!note && fs.length === 0 && <span className="muted">-</span>}
                            </td>
                            <td>
                              {url && (
                                <button type="button" className="secondary small" onClick={() => onOpenUrl(url)} title={url}>
                                  {openLabel}
                                </button>
                              )}
                            </td>
                          </tr>
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
