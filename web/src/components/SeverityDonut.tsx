const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

const COLORS: Record<string, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  info: "var(--sev-info)",
  unknown: "var(--muted)",
};

// SeverityDonut renders a real conic-gradient wheel sized entirely by
// `counts` -- never placeholder/decorative data. Any key in `counts`
// outside the 5 known severities (e.g. a stray/legacy severity string)
// is folded into an "unknown" wedge instead of silently vanishing --
// the same thing SeverityBadge already does for a single badge, kept
// consistent here so the donut's own total always matches the real sum
// of every count it was given. An all-zero `counts` (no findings yet)
// renders as a plain neutral ring rather than a misleading colored wedge.
export function SeverityDonut({ counts }: { counts: Record<string, number> }) {
  const unknown = Object.entries(counts).reduce(
    (sum, [sev, n]) => (SEVERITIES.includes(sev as (typeof SEVERITIES)[number]) ? sum : sum + n),
    0,
  );
  const entries = unknown > 0 ? [...SEVERITIES, "unknown" as const] : SEVERITIES;
  const effectiveCounts: Record<string, number> = { ...counts, unknown };
  const total = entries.reduce((sum, s) => sum + (effectiveCounts[s] ?? 0), 0);

  const stops: string[] = [];
  let cumulative = 0;
  for (const s of entries) {
    const n = effectiveCounts[s] ?? 0;
    if (n === 0) continue;
    const start = (cumulative / total) * 360;
    cumulative += n;
    const end = (cumulative / total) * 360;
    stops.push(`${COLORS[s]} ${start}deg ${end}deg`);
  }
  const background = total > 0 ? `conic-gradient(${stops.join(", ")})` : "var(--border)";

  return (
    <div className="severity-donut-wrap">
      <div className="severity-donut" style={{ background }}>
        <div className="severity-donut-hole">
          <span className="severity-donut-total">{total}</span>
          <span className="severity-donut-label">findings</span>
        </div>
      </div>
      <ul className="severity-legend">
        {entries.map((s) => (
          <li key={s}>
            <span className="legend-dot" style={{ background: COLORS[s] }} />
            <span className="legend-name">{s}</span>
            <span className="legend-count">{effectiveCounts[s] ?? 0}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
