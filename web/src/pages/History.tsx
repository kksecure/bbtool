import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, GlobalStats, Scan, scopeToRescanInput } from "../api/client";
import { StatusBadge } from "../components/SeverityBadge";
import { SeverityDonut } from "../components/SeverityDonut";

export default function History() {
  const navigate = useNavigate();
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [stats, setStats] = useState<GlobalStats | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  // Scans whose delete request is being sent (until the server answers
  // and marks them "deleting"); see isDeleting.
  const [deletingIds, setDeletingIds] = useState<Set<string>>(new Set());
  const [bulkProgress, setBulkProgress] = useState<{ done: number; total: number } | null>(null);
  const markDeleting = (id: string, on: boolean) =>
    setDeletingIds((prev) => {
      const next = new Set(prev);
      if (on) next.add(id);
      else next.delete(id);
      return next;
    });
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [bulkDeleting, setBulkDeleting] = useState(false);

  useEffect(() => {
    api.listScans().then((s) => setScans(s ?? [])).catch((e) => setError(String(e)));
    // Stats are a purely additive dashboard summary -- a failure here
    // (e.g. a brand-new DB with no data yet) must never block the
    // scan-history table itself from rendering, so it's caught silently.
    api.getStats().then(setStats).catch(() => {});
  }, []);

  const active = (s: Scan) => s.status === "running" || s.status === "pending";
  // A scan being deleted: the server removes its data in the background
  // (a big scan takes minutes) and it disappears from the list when done.
  const isDeleting = (s: Scan) => s.status === "deleting" || deletingIds.has(s.id);
  const deletingCount = (scans ?? []).filter(isDeleting).length;

  // While anything is being deleted, refresh the list every 2s so a
  // finished delete drops out of it on its own.
  useEffect(() => {
    if (deletingCount === 0) return;
    const t = window.setInterval(() => {
      api
        .listScans()
        .then((s) => setScans(s ?? []))
        .catch(() => {});
    }, 2000);
    return () => window.clearInterval(t);
  }, [deletingCount]);

  const markDeletingOnServer = (id: string) =>
    setScans((prev) => (prev ?? []).map((x) => (x.id === id ? { ...x, status: "deleting" } : x)));
  // A running/pending scan can't be deleted at all (same rule the
  // single-row Delete button already enforces) -- excluded from
  // "select all" and from what bulk-delete actually sends, so ticking
  // the header checkbox never silently tries (and fails) to delete one.
  const deletableScans = (scans ?? []).filter((s) => !active(s) && !isDeleting(s));

  function toggleSelected(id: string) {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleSelectAll() {
    setSelectedIds((prev) =>
      prev.size === deletableScans.length ? new Set() : new Set(deletableScans.map((s) => s.id)),
    );
  }

  async function bulkDelete() {
    const targets = (scans ?? []).filter((s) => selectedIds.has(s.id));
    if (targets.length === 0) return;
    if (
      !window.confirm(
        `Permanently delete ${targets.length} scan(s)? This also deletes all of their assets and findings, and can't be undone.`,
      )
    ) {
      return;
    }
    setBulkDeleting(true);
    setBulkProgress({ done: 0, total: targets.length });
    setError(null);
    const failedMessages: string[] = [];
    for (const [i, s] of targets.entries()) {
      markDeleting(s.id, true);
      try {
        await api.deleteScan(s.id); // answers at once; the delete runs on the server
        markDeletingOnServer(s.id);
      } catch (e) {
        failedMessages.push(`${s.targetDomain}: ${e instanceof Error ? e.message : String(e)}`);
      } finally {
        markDeleting(s.id, false);
        setBulkProgress({ done: i + 1, total: targets.length });
      }
    }
    setSelectedIds(new Set());
    setBulkDeleting(false);
    setBulkProgress(null);
    if (failedMessages.length > 0) {
      setError(`${failedMessages.length} scan(s) could not be deleted:\n${failedMessages.join("\n")}`);
    }
  }

  async function rescan(s: Scan) {
    const input = scopeToRescanInput(s.scopeJson);
    if (!input) {
      setError(`Could not read ${s.targetDomain}'s original configuration to rescan.`);
      return;
    }
    setBusyId(s.id);
    setError(null);
    try {
      // A rescan always targets an existing scan's own real domain
      // (scopeToRescanInput reads it straight from that scan's own
      // scopeJson), never a bare IP -- so this can never actually hit
      // CreateScanResult's reverse-IP shape, but the type is still a
      // union, so it's narrowed here the same way NewScan.tsx does.
      const result = await api.createScan(input);
      if ("id" in result) {
        navigate(`/scans/${result.id}`);
      } else {
        setError(`Unexpected reverse-IP scan result for a rescan of ${s.targetDomain}.`);
      }
    } catch (e) {
      setError(String(e));
    } finally {
      setBusyId(null);
    }
  }

  async function resume(s: Scan) {
    setBusyId(s.id);
    setError(null);
    try {
      await api.resumeScan(s.id);
      navigate(`/scans/${s.id}`);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusyId(null);
    }
  }

  async function remove(s: Scan) {
    if (!window.confirm(`Permanently delete the scan of ${s.targetDomain} from ${new Date(s.createdAt).toLocaleString()}? This also deletes all of its assets and findings, and can't be undone.`)) {
      return;
    }
    setBusyId(s.id);
    markDeleting(s.id, true);
    setError(null);
    try {
      await api.deleteScan(s.id); // answers at once; the delete runs on the server
      markDeletingOnServer(s.id);
      setSelectedIds((prev) => {
        if (!prev.has(s.id)) return prev;
        const next = new Set(prev);
        next.delete(s.id);
        return next;
      });
    } catch (e) {
      setError(String(e));
    } finally {
      markDeleting(s.id, false);
      setBusyId(null);
    }
  }

  if (error && !scans) return <div className="error-box">{error}</div>;
  if (!scans) return <p className="muted">Loading...</p>;

  return (
    <>
      {stats && (
        <div className="panel">
          <h2 style={{ margin: "0 0 1rem" }}>Overview</h2>
          <div className="stat-tiles" style={{ marginBottom: "1.4rem" }}>
            <div className="stat-tile">
              <div className="stat-value">{stats.totalScans}</div>
              <div className="stat-label">Total scans</div>
            </div>
            <div className="stat-tile accent-cyan">
              <div className="stat-value">{stats.runningScans}</div>
              <div className="stat-label">Running now</div>
            </div>
            <div className="stat-tile accent-success">
              <div className="stat-value">{stats.completedScans}</div>
              <div className="stat-label">Completed</div>
            </div>
            <div className="stat-tile">
              <div className="stat-value">{stats.totalAssets}</div>
              <div className="stat-label">Assets discovered</div>
            </div>
            <div className="stat-tile accent-warn">
              <div className="stat-value">{stats.totalFindings}</div>
              <div className="stat-label">Findings</div>
            </div>
            <div className="stat-tile accent-danger">
              <div className="stat-value">{stats.exploitedCount}</div>
              <div className="stat-label">Exploited</div>
            </div>
          </div>
          <SeverityDonut counts={stats.findingsBySeverity} />
        </div>
      )}
      <div className="panel">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <h2 style={{ margin: 0 }}>Scan history</h2>
        {selectedIds.size > 0 && (
          <button className="secondary" disabled={bulkDeleting} onClick={bulkDelete}>
            {bulkDeleting ? (
              <>
                <span className="spinner" /> Starting delete {bulkProgress ? `${bulkProgress.done}/${bulkProgress.total}` : ""}…
              </>
            ) : (
              `Delete ${selectedIds.size} selected`
            )}
          </button>
        )}
      </div>
      {deletingCount > 0 && (
        <p className="muted" style={{ margin: "0.6rem 0 0" }}>
          <span className="spinner" /> Deleting {deletingCount} scan(s) in the background -- a big scan takes a few minutes. Each one
          disappears from this list when it's done; you can leave this page meanwhile.
        </p>
      )}
      {error && (
        <div className="error-box" style={{ marginTop: "1rem", whiteSpace: "pre-line" }}>
          {error}
        </div>
      )}
      {scans.length === 0 ? (
        <p className="muted">No scans yet.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>
                <input
                  type="checkbox"
                  style={{ width: "auto" }}
                  checked={deletableScans.length > 0 && selectedIds.size === deletableScans.length}
                  onChange={toggleSelectAll}
                  title="Select/deselect every deletable scan below"
                  disabled={deletableScans.length === 0}
                />
              </th>
              <th>Target</th>
              <th>Status</th>
              <th>Phase</th>
              <th>Started</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {scans.map((s) => (
              <tr key={s.id} className={isDeleting(s) ? "row-deleting" : undefined}>
                <td>
                  <input
                    type="checkbox"
                    style={{ width: "auto" }}
                    checked={selectedIds.has(s.id)}
                    onChange={() => toggleSelected(s.id)}
                    disabled={active(s) || isDeleting(s)}
                    title={
                      isDeleting(s) ? "Already being deleted" : active(s) ? "Cancel this scan before it can be deleted" : "Select for bulk delete"
                    }
                  />
                </td>
                <td>{s.targetDomain}</td>
                <td><StatusBadge status={s.status} /></td>
                <td className="muted">{s.phase}</td>
                <td className="muted">{new Date(s.createdAt).toLocaleString()}</td>
                <td>
                  <div className="actions">
                    <Link to={`/scans/${s.id}`}>View</Link>
                    {(s.status === "cancelled" || s.status === "failed" || s.status === "error") && (
                      <button
                        className="secondary"
                        disabled={busyId === s.id}
                        onClick={() => resume(s)}
                        title={s.status === "error" ? "Re-run only the parts that failed (listed in the error report) -- everything that already finished is kept and skipped" : `Continue this exact scan from the "${s.phase}" phase, where it stopped -- earlier phases are not re-run`}
                      >
                        Resume
                      </button>
                    )}
                    {(s.status === "cancelled" || s.status === "failed" || s.status === "error") && (
                      <Link
                        className="secondary"
                        to={`/scans/${s.id}/edit-resume`}
                        title="Change settings (e.g. add BOLA credentials or an API docs URL) before continuing this scan"
                      >
                        Edit settings &amp; Resume
                      </Link>
                    )}
                    <button
                      className="secondary"
                      disabled={busyId === s.id || isDeleting(s)}
                      onClick={() => rescan(s)}
                      title="Start a brand new scan with this scan's exact configuration, from scratch -- this scan is kept"
                    >
                      Rescan
                    </button>
                    <button
                      className="secondary"
                      disabled={busyId === s.id || active(s) || isDeleting(s)}
                      title={
                        isDeleting(s)
                          ? "Deleting this scan and everything it captured -- a big scan can take a while"
                          : active(s)
                            ? "Cancel this scan before deleting it"
                            : "Permanently delete this scan and its findings"
                      }
                      onClick={() => remove(s)}
                    >
                      {isDeleting(s) ? (
                        <>
                          <span className="spinner" /> Deleting…
                        </>
                      ) : (
                        "Delete"
                      )}
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      </div>
    </>
  );
}
