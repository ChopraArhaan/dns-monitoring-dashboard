import { useEffect } from "react";
import type { DnsEventItem } from "../types";

interface Props {
  event: DnsEventItem | null;
  onClose: () => void;
}

export function QueryDetailModal({ event, onClose }: Props) {
  useEffect(() => {
    if (!event) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [event, onClose]);

  if (!event) return null;

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="query-detail-title"
      onClick={onClose}
    >
      <div className="modal-drawer" onClick={(e) => e.stopPropagation()}>
        <div className="header">
          <div>
            <h2 id="query-detail-title" style={{ margin: 0 }}>
              Query Detail
            </h2>
            <p className="muted" style={{ margin: "0.25rem 0 0" }}>
              {event.event_id}
            </p>
          </div>
          <button type="button" className="btn" onClick={onClose} aria-label="Close query detail">
            Close
          </button>
        </div>

        <table className="table">
          <tbody>
            <tr>
              <th>Timestamp</th>
              <td>{event.timestamp}</td>
            </tr>
            <tr>
              <th>Client</th>
              <td>
                {event.client_ip}
                {event.client_port ? `:${event.client_port}` : ""}
              </td>
            </tr>
            <tr>
              <th>Normalized Domain</th>
              <td>{event.qname_norm || event.qname}</td>
            </tr>
            <tr>
              <th>Raw Domain</th>
              <td>{event.qname_raw || event.qname}</td>
            </tr>
            <tr>
              <th>Type / RCODE</th>
              <td>
                {event.qtype} / {event.rcode}
              </td>
            </tr>
            <tr>
              <th>Protocol / Status</th>
              <td>
                {event.protocol} / {event.status}
              </td>
            </tr>
            <tr>
              <th>Latency</th>
              <td>{event.latency_ms !== null ? `${event.latency_ms} ms` : "—"}</td>
            </tr>
            <tr>
              <th>Sensor</th>
              <td>{event.sensor_id}</td>
            </tr>
          </tbody>
        </table>

        <h3>Answers</h3>
        <pre className="code-block">{JSON.stringify(event.answers ?? [], null, 2)}</pre>

        <h3>Flags &amp; EDNS0</h3>
        <pre className="code-block">
          {JSON.stringify({ flags: event.flags ?? {}, edns0: event.edns0 ?? null }, null, 2)}
        </pre>
      </div>
    </div>
  );
}
