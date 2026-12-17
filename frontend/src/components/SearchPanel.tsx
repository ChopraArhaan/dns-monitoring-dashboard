import { useEffect, useState } from "react";
import {
  buildExportUrl,
  createSavedView,
  deleteSavedView,
  listSavedViews,
  searchEvents,
} from "../api";
import type { DnsEventItem, SavedViewItem, SearchFilters } from "../types";

interface Props {
  filters: SearchFilters;
  onChangeFilters: (next: SearchFilters) => void;
  onSelectEvent: (ev: DnsEventItem) => void;
}

export function SearchPanel({ filters, onChangeFilters, onSelectEvent }: Props) {
  const [items, setItems] = useState<DnsEventItem[]>([]);
  const [total, setTotal] = useState<number>(0);
  const [offset, setOffset] = useState<number>(0);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const [views, setViews] = useState<SavedViewItem[]>([]);
  const [viewName, setViewName] = useState<string>("");

  const limit = 25;

  const runSearch = (nextOffset = 0) => {
    setLoading(true);
    searchEvents(filters, limit, nextOffset)
      .then((res) => {
        setItems(res.items);
        setTotal(res.total);
        setOffset(res.offset);
        setError(null);
      })
      .catch((err: unknown) => {
        setError(err instanceof Error ? err.message : "Search failed");
      })
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    runSearch(0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filters]);

  useEffect(() => {
    listSavedViews()
      .then(setViews)
      .catch(() => {
        // Non-fatal if views fail to load
      });
  }, []);

  const handleSaveView = async () => {
    if (!viewName.trim()) return;
    try {
      const created = await createSavedView(viewName.trim(), filters);
      setViews((prev) => [created, ...prev]);
      setViewName("");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to save view");
    }
  };

  const handleDeleteView = async (id: number) => {
    await deleteSavedView(id);
    setViews((prev) => prev.filter((v) => v.id !== id));
  };

  return (
    <section aria-label="Search and export">
      <div className="card">
        <div className="toolbar">
          <input
            aria-label="Client IP filter"
            className="input"
            placeholder="Client IP"
            value={filters.client_ip}
            onChange={(e) => onChangeFilters({ ...filters, client_ip: e.target.value })}
          />
          <input
            aria-label="Domain filter"
            className="input"
            placeholder="Domain"
            value={filters.domain}
            onChange={(e) => onChangeFilters({ ...filters, domain: e.target.value })}
          />
          <select
            aria-label="Domain match mode"
            className="select"
            value={filters.domain_match}
            onChange={(e) =>
              onChangeFilters({
                ...filters,
                domain_match: e.target.value as SearchFilters["domain_match"],
              })
            }
          >
            <option value="prefix">Prefix</option>
            <option value="exact">Exact</option>
            <option value="regex">Regex</option>
          </select>
          <input
            aria-label="Query type filter"
            className="input"
            placeholder="QType"
            style={{ width: 90 }}
            value={filters.qtype}
            onChange={(e) => onChangeFilters({ ...filters, qtype: e.target.value })}
          />
          <input
            aria-label="RCODE filter"
            className="input"
            placeholder="RCODE"
            style={{ width: 110 }}
            value={filters.rcode}
            onChange={(e) => onChangeFilters({ ...filters, rcode: e.target.value })}
          />
          <input
            aria-label="Minimum latency ms"
            className="input"
            placeholder="Min ms"
            type="number"
            style={{ width: 90 }}
            value={filters.min_latency_ms}
            onChange={(e) => onChangeFilters({ ...filters, min_latency_ms: e.target.value })}
          />
          <input
            aria-label="Maximum latency ms"
            className="input"
            placeholder="Max ms"
            type="number"
            style={{ width: 90 }}
            value={filters.max_latency_ms}
            onChange={(e) => onChangeFilters({ ...filters, max_latency_ms: e.target.value })}
          />

          <a className="btn" href={buildExportUrl(filters, "csv")} download="dns_events.csv">
            Export CSV
          </a>
          <a className="btn" href={buildExportUrl(filters, "json")} download="dns_events.json">
            Export JSON
          </a>
        </div>

        <div className="toolbar">
          <input
            aria-label="New saved view name"
            className="input"
            placeholder="Save current filters as..."
            value={viewName}
            onChange={(e) => setViewName(e.target.value)}
          />
          <button type="button" className="btn btn-primary" onClick={handleSaveView}>
            Save View
          </button>
          {views.map((v) => (
            <span
              key={v.id}
              style={{ display: "inline-flex", gap: "0.25rem", alignItems: "center" }}
            >
              <button
                type="button"
                className="btn"
                onClick={() =>
                  onChangeFilters({
                    client_ip: v.filters.client_ip ?? "",
                    domain: v.filters.domain ?? "",
                    domain_match: v.filters.domain_match ?? "prefix",
                    qtype: v.filters.qtype ?? "",
                    rcode: v.filters.rcode ?? "",
                    min_latency_ms: v.filters.min_latency_ms ?? "",
                    max_latency_ms: v.filters.max_latency_ms ?? "",
                  })
                }
              >
                {v.name}
              </button>
              <button
                type="button"
                className="btn"
                aria-label={`Delete saved view ${v.name}`}
                onClick={() => handleDeleteView(v.id)}
              >
                ×
              </button>
            </span>
          ))}
        </div>

        {loading && (
          <p className="muted" role="status">
            Searching...
          </p>
        )}
        {error && (
          <p role="alert" style={{ color: "var(--err-text)" }}>
            {error}
          </p>
        )}

        {!loading && !error && items.length === 0 ? (
          <p className="muted">No matching DNS events found.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Client</th>
                <th>Domain</th>
                <th>Type</th>
                <th>RCODE</th>
                <th>Latency</th>
              </tr>
            </thead>
            <tbody>
              {items.map((ev) => (
                <tr
                  key={ev.event_id}
                  className="clickable"
                  tabIndex={0}
                  onClick={() => onSelectEvent(ev)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") onSelectEvent(ev);
                  }}
                >
                  <td>{new Date(ev.timestamp).toLocaleString()}</td>
                  <td>{ev.client_ip}</td>
                  <td>{ev.qname_norm || ev.qname}</td>
                  <td>{ev.qtype}</td>
                  <td>{ev.rcode}</td>
                  <td>{ev.latency_ms !== null ? `${ev.latency_ms} ms` : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        <div className="toolbar" style={{ marginTop: "1rem", marginBottom: 0 }}>
          <span className="muted">
            Showing {items.length} of {total} results (export capped at 10,000 rows)
          </span>
          <button
            type="button"
            className="btn"
            disabled={offset === 0}
            onClick={() => runSearch(Math.max(0, offset - limit))}
          >
            Previous
          </button>
          <button
            type="button"
            className="btn"
            disabled={offset + limit >= total}
            onClick={() => runSearch(offset + limit)}
          >
            Next
          </button>
        </div>
      </div>
    </section>
  );
}
