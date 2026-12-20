import { useEffect, useState } from "react";
import {
  backfillDevices,
  deleteDevice,
  fetchDeviceDiff,
  fetchDevices,
  resetDevice,
  updateDevice,
} from "../api";
import type { DeviceDiff, DeviceItem } from "../types";

const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

export function DevicesPanel() {
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [selected, setSelected] = useState<DeviceItem | null>(null);
  const [diff, setDiff] = useState<DeviceDiff | null>(null);
  const [nameDraft, setNameDraft] = useState<string>("");
  const [groupDraft, setGroupDraft] = useState<string>("default");
  const [loading, setLoading] = useState<boolean>(true);

  const load = () => {
    setLoading(true);
    fetchDevices()
      .then(setDevices)
      .catch(() => setDevices([]))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  const openDevice = (d: DeviceItem) => {
    setSelected(d);
    setNameDraft(d.display_name ?? "");
    setGroupDraft(d.peer_group);
    fetchDeviceDiff(d.device_key)
      .then(setDiff)
      .catch(() => setDiff(null));
  };

  const handleBackfill = async () => {
    await backfillDevices();
    load();
  };

  const handleSaveMeta = async () => {
    if (!selected) return;
    const updated = await updateDevice(selected.device_key, {
      display_name: nameDraft,
      peer_group: groupDraft,
    });
    setSelected(updated);
    load();
  };

  const handleReset = async () => {
    if (!selected) return;
    const updated = await resetDevice(selected.device_key);
    setSelected(updated);
    load();
  };

  const handleDelete = async () => {
    if (!selected) return;
    await deleteDevice(selected.device_key);
    setSelected(null);
    load();
  };

  return (
    <section aria-label="Device behavioral profiles">
      <div className="card">
        <div className="toolbar">
          <button type="button" className="btn btn-primary" onClick={handleBackfill}>
            Backfill Profiles from Events
          </button>
          <button type="button" className="btn" onClick={load}>
            Refresh ({devices.length})
          </button>
        </div>

        {loading ? (
          <p className="muted">Loading devices...</p>
        ) : devices.length === 0 ? (
          <p className="muted">
            No device profiles yet. Click &ldquo;Backfill Profiles from Events&rdquo; after
            ingesting traffic.
          </p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Device</th>
                <th>Peer Group</th>
                <th>Profile</th>
                <th>Events</th>
                <th>Alerts</th>
                <th>Last Seen</th>
              </tr>
            </thead>
            <tbody>
              {devices.map((d) => (
                <tr key={d.device_key} className="clickable" onClick={() => openDevice(d)}>
                  <td>
                    {d.display_name || d.device_key}{" "}
                    {d.is_forwarder && <span className="badge badge-warn">Forwarder</span>}
                  </td>
                  <td>{d.peer_group}</td>
                  <td>
                    <span
                      className={`badge ${d.profile_status === "ready" ? "badge-ok" : "badge-warn"}`}
                    >
                      {d.profile_status}
                    </span>
                  </td>
                  <td>{d.event_count}</td>
                  <td>{d.alert_count}</td>
                  <td>{new Date(d.last_seen).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {selected && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="device-detail-title"
          onClick={() => setSelected(null)}
        >
          <div className="modal-drawer" onClick={(e) => e.stopPropagation()}>
            <div className="header">
              <div>
                <h2 id="device-detail-title" style={{ margin: 0 }}>
                  {selected.display_name || selected.device_key}
                </h2>
                <p className="muted" style={{ margin: "0.2rem 0 0" }}>
                  Source: {selected.identity_source} · Status: {selected.profile_status}
                </p>
              </div>
              <button type="button" className="btn" onClick={() => setSelected(null)}>
                Close
              </button>
            </div>

            <div className="toolbar">
              <input
                aria-label="Device display name"
                className="input"
                placeholder="Display name"
                value={nameDraft}
                onChange={(e) => setNameDraft(e.target.value)}
              />
              <select
                aria-label="Peer group"
                className="select"
                value={groupDraft}
                onChange={(e) => setGroupDraft(e.target.value)}
              >
                <option value="default">default</option>
                <option value="workstation">workstation</option>
                <option value="server">server</option>
                <option value="iot">iot</option>
              </select>
              <button type="button" className="btn btn-primary" onClick={handleSaveMeta}>
                Save
              </button>
              <button type="button" className="btn" onClick={handleReset}>
                Reset / Re-learn
              </button>
              <button type="button" className="btn" onClick={handleDelete}>
                Delete Profile
              </button>
            </div>

            <h3>24×7 Activity Heatmap</h3>
            <div
              style={{ display: "grid", gridTemplateColumns: "36px repeat(24, 1fr)", gap: 2 }}
              aria-label="24 by 7 activity heatmap"
            >
              {DAYS.map((day, dIdx) => (
                <>
                  <span key={`lbl-${day}`} className="muted" style={{ fontSize: "0.7rem" }}>
                    {day}
                  </span>
                  {Array.from({ length: 24 }, (_, hr) => {
                    const cnt = selected.active_hours[`${dIdx}:${hr}`] ?? 0;
                    const opacity = cnt === 0 ? 0.12 : Math.min(1, 0.25 + cnt / 20);
                    return (
                      <div
                        key={`${dIdx}:${hr}`}
                        title={`${day} ${hr}:00 — ${cnt} queries`}
                        style={{
                          height: 12,
                          borderRadius: 2,
                          backgroundColor: "var(--accent)",
                          opacity,
                        }}
                      />
                    );
                  })}
                </>
              ))}
            </div>

            {diff && (
              <>
                <h3>What Changed (Last 24h)</h3>
                <p className="muted">
                  New domains: {diff.new_domains.join(", ") || "none"}
                  <br />
                  New TLDs: {diff.new_tlds.join(", ") || "none"}
                  <br />
                  New qtypes: {diff.new_qtypes.join(", ") || "none"}
                </p>
              </>
            )}

            <h3>Top Domains</h3>
            <pre className="code-block">{JSON.stringify(selected.domain_counts, null, 2)}</pre>
          </div>
        </div>
      )}
    </section>
  );
}
