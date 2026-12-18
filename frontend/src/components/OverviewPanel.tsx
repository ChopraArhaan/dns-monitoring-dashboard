import { useEffect, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { fetchAlertSummary, fetchOverview, fetchPipelineStatus } from "../api";
import type { AlertSummary, OverviewData, PipelineStatus, SearchFilters } from "../types";

interface Props {
  onDrillDown: (partial: Partial<SearchFilters>) => void;
  onOpenAlerts?: () => void;
}

export function OverviewPanel({ onDrillDown, onOpenAlerts }: Props) {
  const [range, setRange] = useState<string>("1h");
  const [interval, setInterval] = useState<string>("1m");
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [pipeline, setPipeline] = useState<PipelineStatus | null>(null);
  const [alertSummary, setAlertSummary] = useState<AlertSummary | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    Promise.all([
      fetchOverview(range, interval),
      fetchPipelineStatus(),
      fetchAlertSummary().catch(() => null),
    ])
      .then(([ov, pip, al]) => {
        if (!active) return;
        setOverview(ov);
        setPipeline(pip);
        setAlertSummary(al);
        setError(null);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : "Failed to load analytics");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [range, interval]);

  return (
    <section aria-label="Overview analytics">
      <div className="toolbar">
        <label htmlFor="overview-range" className="muted">
          Range:
        </label>
        <select
          id="overview-range"
          className="select"
          value={range}
          onChange={(e) => setRange(e.target.value)}
        >
          <option value="15m">Last 15m</option>
          <option value="1h">Last 1h</option>
          <option value="6h">Last 6h</option>
          <option value="24h">Last 24h</option>
          <option value="7d">Last 7d</option>
        </select>

        <label htmlFor="overview-interval" className="muted">
          Rollup Interval:
        </label>
        <select
          id="overview-interval"
          className="select"
          value={interval}
          onChange={(e) => setInterval(e.target.value)}
        >
          <option value="1m">1 minute</option>
          <option value="1h">1 hour</option>
        </select>
      </div>

      {loading && (
        <div className="card" role="status">
          Loading overview metrics...
        </div>
      )}
      {error && (
        <div className="card" role="alert">
          Failed to load overview: {error}
        </div>
      )}

      {!loading && !error && overview && (
        <>
          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="muted">Total Queries</div>
              <div className="kpi-value">{overview.total_queries.toLocaleString()}</div>
            </div>
            <div className="kpi-card">
              <div className="muted">Unique Clients</div>
              <div className="kpi-value">{overview.unique_clients.toLocaleString()}</div>
            </div>
            <div className="kpi-card">
              <div className="muted">Unique Domains</div>
              <div className="kpi-value">{overview.unique_domains.toLocaleString()}</div>
            </div>
            <div className="kpi-card">
              <div className="muted">NXDOMAIN Rate</div>
              <div className="kpi-value">{overview.nxdomain_rate}%</div>
            </div>
            <div className="kpi-card">
              <div className="muted">Latency (p50 / p95 / p99)</div>
              <div className="kpi-value" style={{ fontSize: "1.1rem" }}>
                {overview.p50_latency_ms ?? "—"} / {overview.p95_latency_ms ?? "—"} /{" "}
                {overview.p99_latency_ms ?? "—"} ms
              </div>
            </div>
            {pipeline && (
              <div className="kpi-card">
                <div className="muted">Pipeline Health</div>
                <div className="kpi-value" style={{ fontSize: "1.05rem" }}>
                  Q: {pipeline.queue_depth} · Drops: {pipeline.dropped} · Lag:{" "}
                  {pipeline.lag_seconds}s
                </div>
              </div>
            )}
            {alertSummary && (
              <div className="kpi-card">
                <div className="muted">Open Alerts</div>
                <div className="kpi-value" style={{ fontSize: "1.05rem" }}>
                  <button type="button" className="link-btn" onClick={() => onOpenAlerts?.()}>
                    {alertSummary.total_open} open (max sev {alertSummary.highest_severity})
                  </button>
                </div>
              </div>
            )}
          </div>

          <div className="charts-grid">
            <div className="card">
              <h2 style={{ marginTop: 0, fontSize: "1rem" }}>Query &amp; NXDOMAIN Volume</h2>
              {overview.series.length === 0 ? (
                <p className="muted">No rollup buckets recorded in this time window.</p>
              ) : (
                <ResponsiveContainer width="100%" height={240}>
                  <AreaChart data={overview.series}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                    <XAxis
                      dataKey="bucket_start"
                      tickFormatter={(v: string) => new Date(v).toLocaleTimeString()}
                      stroke="#94a3b8"
                      fontSize={11}
                    />
                    <YAxis stroke="#94a3b8" fontSize={11} />
                    <Tooltip />
                    <Area
                      type="monotone"
                      dataKey="event_count"
                      name="Queries"
                      stroke="#38bdf8"
                      fill="#0284c7"
                      fillOpacity={0.35}
                      isAnimationActive={false}
                    />
                    <Area
                      type="monotone"
                      dataKey="nxdomain_count"
                      name="NXDOMAIN"
                      stroke="#f87171"
                      fill="#dc2626"
                      fillOpacity={0.3}
                      isAnimationActive={false}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              )}
            </div>

            <div className="card">
              <h2 style={{ marginTop: 0, fontSize: "1rem" }}>Query Type Distribution</h2>
              {overview.qtype_distribution.length === 0 ? (
                <p className="muted">No query types in this window.</p>
              ) : (
                <ResponsiveContainer width="100%" height={240}>
                  <BarChart data={overview.qtype_distribution}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                    <XAxis dataKey="key" stroke="#94a3b8" fontSize={11} />
                    <YAxis stroke="#94a3b8" fontSize={11} />
                    <Tooltip />
                    <Bar
                      dataKey="count"
                      name="Queries"
                      fill="#38bdf8"
                      radius={[4, 4, 0, 0]}
                      isAnimationActive={false}
                    />
                  </BarChart>
                </ResponsiveContainer>
              )}
            </div>
          </div>

          <div className="charts-grid">
            <div className="card">
              <h2 style={{ marginTop: 0, fontSize: "1rem" }}>Top Domains (click to inspect)</h2>
              {overview.top_domains.length === 0 ? (
                <p className="muted">No domains recorded.</p>
              ) : (
                <table className="table">
                  <thead>
                    <tr>
                      <th>Domain</th>
                      <th>Queries</th>
                    </tr>
                  </thead>
                  <tbody>
                    {overview.top_domains.map((item) => (
                      <tr key={item.key}>
                        <td>
                          <button
                            type="button"
                            className="link-btn"
                            onClick={() => onDrillDown({ domain: item.key, domain_match: "exact" })}
                          >
                            {item.key}
                          </button>
                        </td>
                        <td>{item.count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            <div className="card">
              <h2 style={{ marginTop: 0, fontSize: "1rem" }}>Top Clients (click to inspect)</h2>
              {overview.top_clients.length === 0 ? (
                <p className="muted">No clients recorded.</p>
              ) : (
                <table className="table">
                  <thead>
                    <tr>
                      <th>Client IP</th>
                      <th>Queries</th>
                    </tr>
                  </thead>
                  <tbody>
                    {overview.top_clients.map((item) => (
                      <tr key={item.key}>
                        <td>
                          <button
                            type="button"
                            className="link-btn"
                            onClick={() => onDrillDown({ client_ip: item.key })}
                          >
                            {item.key}
                          </button>
                        </td>
                        <td>{item.count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            <div className="card">
              <h2 style={{ marginTop: 0, fontSize: "1rem" }}>Top TLDs &amp; RCODEs</h2>
              <p className="muted" style={{ marginTop: 0 }}>
                TLDs: {overview.top_tlds.map((t) => `.${t.key} (${t.count})`).join(", ") || "none"}
              </p>
              <p className="muted">
                RCODEs:{" "}
                {overview.rcode_distribution.map((r) => `${r.key} (${r.count})`).join(", ") ||
                  "none"}
              </p>
              <hr style={{ borderColor: "var(--border)", borderStyle: "solid" }} />
              <h3 style={{ fontSize: "0.95rem", marginBottom: "0.25rem" }}>Geo / ASN Breakdown</h3>
              <p className="muted" style={{ margin: 0 }}>
                {overview.geo_available
                  ? `${overview.geo_asn.length} ASNs enriched`
                  : "No GeoIP/ASN enrichment data yet — Geo/ASN providers arrive in Phase 7."}
              </p>
            </div>
          </div>
        </>
      )}
    </section>
  );
}
