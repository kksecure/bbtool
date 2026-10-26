const KNOWN = new Set(["critical", "high", "medium", "low", "info"]);

export function SeverityBadge({ severity }: { severity: string }) {
  const sev = severity.toLowerCase();
  const cls = KNOWN.has(sev) ? sev : "unknown";
  return <span className={`badge ${cls}`}>{sev}</span>;
}

export function StatusBadge({ status }: { status: string }) {
  return <span className={`badge status-${status}`}>{status}</span>;
}
