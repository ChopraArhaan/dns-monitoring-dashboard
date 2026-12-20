import { useEffect, useState } from "react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import {
  API_URL,
  bulkUpdateAlertStatus,
  fetchAlerts,
  fetchEventDetail,
  updateAlertStatus,
} from "../api";
import type { AlertItem, AlertStatus, DnsEventItem } from "../types";

interface Props {
  onSelectEvent: (ev: DnsEventItem) => void;
}

function severityBadgeClass(severity: number): string {
  if (severity >= 80) return "badge badge-error";
  if (severity >= 60) return "badge badge-warn";
  return "badge badge-ok";
}

export function AlertsPanel({ onSelectEvent }: Props) {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [total, setTotal] = useState<number>(0);
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [minSeverity, setMinSeverity] = useState<string>("");
  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [activeAlert, setActiveAlert] = useState<AlertItem | null>(null);
  const [allowlistOnFp, setAllowlistOnFp] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const loadAlerts = () => {
    setLoading(true);
    fetchAlerts({ status: statusFilter, min_severity: minSeverity })
      .then((res) => {
        setAlerts(res.items);
        setTotal(res.total);
        setError(null);
      })
      .catch((err: unknown) => {
        setError(err instanceof Error ? err.message : "Failed to load alerts");
      })
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadAlerts();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [statusFilter, minSeverity]);

  useEffect(() => {
    const es = new EventSource(`${API_URL}/api/v1/stream/events`);
    es.addEventListener("alert", () => {
      loadAlerts();
    });
    return () => es.close();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [statusFilter, minSeverity]);

  const toggleSelect = (id: number) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleStatusChange = async (alertId: number, nextStatus: AlertStatus) => {
    const updated = await updateAlertStatus(
      alertId,
      nextStatus,
      nextStatus === "false_positive" && allowlistOnFp,
    );
    setAlerts((prev) => prev.map((a) => (a.id === alertId ? updated : a)));
    if (activeAlert?.id === alertId) setActiveAlert(updated);
    setAllowlistOnFp(false);
  };

  const handleBulk = async (nextStatus: AlertStatus) => {
    if (selectedIds.length === 0) return;
    await bulkUpdateAlertStatus(selectedIds, nextStatus);
    setSelectedIds([]);
    loadAlerts();
  };

  const handleOpenEvidence = async (eventId: string) => {
    try {
      const ev = await fetchEventDetail(eventId);
      onSelectEvent(ev);
    } catch {
      // Event may have expired from retention
    }
  };

  return (
    <section aria-label="Security alerts">
      <div className="card">
        <div className="toolbar">
          <label htmlFor="alert-status-filter" className="muted">
            Status:
          </label>
          <select
            id="alert-status-filter"
            className="select"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="">All</option>
            <option value="new">New</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False Positive</option>
          </select>

          <label htmlFor="alert-sev-filter" className="muted">
            Min Severity:
          </label>
          <input
            id="alert-sev-filter"
            className="input"
            type="number"
            min={0}
            max={100}
            placeholder="0-100"
            style={{ width: 90 }}
            value={minSeverity}
            onChange={(e) => setMinSeverity(e.target.value)}
          />

          <button type="button" className="btn" onClick={loadAlerts}>
            Refresh ({total})
          </button>

          {selectedIds.length > 0 && (
            <>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => handleBulk("resolved")}
              >
                Resolve Selected ({selectedIds.length})
              </button>
              <button type="button" className="btn" onClick={() => handleBulk("false_positive")}>
                Mark FP Selected
              </button>
            </>
          )}
        </div>

        {loading && (
          <p className="muted" role="status">
            Loading alerts...
          </p>
        )}
        {error && (
          <p role="alert" style={{ color: "var(--err-text)" }}>
            {error}
          </p>
        )}

        {!loading && !error && alerts.length === 0 ? (
          <p className="muted">No alerts match the current filters.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>
                  <span className="muted">Sel</span>
                </th>
                <th>Severity</th>
                <th>Title</th>
                <th>Detector</th>
                <th>Client / Domain</th>
                <th>Count</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((a) => (
                <tr key={a.id} className="clickable" onClick={() => setActiveAlert(a)}>
                  <td onClick={(e) => e.stopPropagation()}>
                    <input
                      type="checkbox"
                      aria-label={`Select alert ${a.id}`}
                      checked={selectedIds.includes(a.id)}
                      onChange={() => toggleSelect(a.id)}
                    />
                  </td>
                  <td>
                    <span className={severityBadgeClass(a.severity)}>{a.severity}</span>
                  </td>
                  <td>{a.title}</td>
                  <td>{a.detector_id}</td>
                  <td>
                    {a.client_ip ?? "—"} / {a.domain ?? "—"}
                  </td>
                  <td>{a.occurrence_count}</td>
                  <td>{a.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {activeAlert && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="alert-detail-title"
          onClick={() => setActiveAlert(null)}
        >
          <div className="modal-drawer" onClick={(e) => e.stopPropagation()}>
            <div className="header">
              <div>
                <h2 id="alert-detail-title" style={{ margin: 0 }}>
                  Alert #{activeAlert.id}
                </h2>
                <p className="muted" style={{ margin: "0.25rem 0 0" }}>
                  {activeAlert.detector_id} · MITRE {activeAlert.mitre_technique ?? "—"}
                </p>
              </div>
              <button
                type="button"
                className="btn"
                onClick={() => setActiveAlert(null)}
                aria-label="Close alert detail"
              >
                Close
              </button>
            </div>

            <p style={{ fontWeight: 600 }}>{activeAlert.title}</p>

            <div className="toolbar">
              <button
                type="button"
                className="btn"
                onClick={() => handleStatusChange(activeAlert.id, "investigating")}
              >
                Investigating
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => handleStatusChange(activeAlert.id, "resolved")}
              >
                Resolve
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => handleStatusChange(activeAlert.id, "false_positive")}
              >
                Mark False Positive
              </button>
            </div>

            {activeAlert.domain && (
              <label
                style={{
                  display: "flex",
                  gap: "0.4rem",
                  alignItems: "center",
                  marginBottom: "1rem",
                }}
                className="muted"
              >
                <input
                  type="checkbox"
                  checked={allowlistOnFp}
                  onChange={(e) => setAllowlistOnFp(e.target.checked)}
                />
                Add <code>{activeAlert.domain}</code> to allowlist when marking False Positive
              </label>
            )}

            <h3>Why This Fired (Explainability)</h3>
            <ul>
              {activeAlert.reasons.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>

            <h3>Measured Features vs. Thresholds</h3>
            <pre className="code-block">{JSON.stringify(activeAlert.features, null, 2)}</pre>

            {Boolean(activeAlert.features.top_contributors) && (
              <>
                <h3>ML Feature Contributions (SHAP-lite)</h3>
                <ResponsiveContainer width="100%" height={180}>
                  <BarChart
                    data={Object.entries(
                      activeAlert.features.top_contributors as Record<string, number>,
                    ).map(([name, value]) => ({ name, value }))}
                  >
                    <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                    <YAxis stroke="#94a3b8" fontSize={11} />
                    <Tooltip />
                    <Bar dataKey="value" fill="#38bdf8" isAnimationActive={false} />
                  </BarChart>
                </ResponsiveContainer>
              </>
            )}

            {Array.isArray(activeAlert.features.interval_histogram) &&
              activeAlert.features.interval_histogram.length > 0 && (
                <>
                  <h3>Beaconing Interval Histogram</h3>
                  <ResponsiveContainer width="100%" height={180}>
                    <BarChart
                      data={
                        activeAlert.features.interval_histogram as Array<{
                          bin_start: number;
                          bin_end: number;
                          count: number;
                        }>
                      }
                    >
                      <XAxis dataKey="bin_start" stroke="#94a3b8" fontSize={11} />
                      <YAxis stroke="#94a3b8" fontSize={11} />
                      <Tooltip />
                      <Bar dataKey="count" fill="#f59e0b" isAnimationActive={false} />
                    </BarChart>
                  </ResponsiveContainer>
                </>
              )}

            <h3>Evidence Events ({activeAlert.evidence_event_ids.length})</h3>
            <div className="toolbar">
              {activeAlert.evidence_event_ids.map((eid) => (
                <button
                  key={eid}
                  type="button"
                  className="btn"
                  onClick={() => handleOpenEvidence(eid)}
                >
                  {eid.slice(0, 12)}...
                </button>
              ))}
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
