import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import {
  fetchGraphNeighbors,
  fetchIncidents,
  fetchMitreCoverage,
  fetchPassiveDnsDomain,
  fetchPassiveDnsIp,
  fetchTimeTravel,
  runCorrelation,
} from "../api";
import { GraphErrorBoundary } from "./GraphErrorBoundary";
import type {
  GraphResponse,
  IncidentItem,
  MitreCoverage,
  PassiveDnsRow,
  TimeTravelSnapshot,
} from "../types";

const RelationshipGraph = lazy(() =>
  import("./RelationshipGraph").then((m) => ({ default: m.RelationshipGraph })),
);

export function InvestigationPanel() {
  const [graph, setGraph] = useState<GraphResponse | null>(null);
  const [hideHubs, setHideHubs] = useState(true);
  const [groupEtld1, setGroupEtld1] = useState(true);
  const [viewMode, setViewMode] = useState<"graph" | "table">("graph");
  const [seedNode, setSeedNode] = useState("");
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [mitre, setMitre] = useState<MitreCoverage | null>(null);
  const [pdnsQuery, setPdnsQuery] = useState("");
  const [pdnsMode, setPdnsMode] = useState<"domain" | "ip">("domain");
  const [pdnsRows, setPdnsRows] = useState<PassiveDnsRow[]>([]);
  const [travelAt, setTravelAt] = useState(() => new Date().toISOString().slice(0, 16));
  const [snapshot, setSnapshot] = useState<TimeTravelSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadBase = useCallback(async () => {
    try {
      setError(null);
      const [g, inc, m] = await Promise.all([
        fetchGraphNeighbors({ node: seedNode || undefined, hideHubs, groupEtld1 }),
        fetchIncidents(),
        fetchMitreCoverage(),
      ]);
      setGraph(g);
      setIncidents(inc);
      setMitre(m);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load investigation data");
    }
  }, [seedNode, hideHubs, groupEtld1]);

  useEffect(() => {
    void loadBase();
  }, [loadBase]);

  const handlePdnsLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pdnsQuery.trim()) return;
    try {
      setError(null);
      const rows =
        pdnsMode === "domain"
          ? await fetchPassiveDnsDomain(pdnsQuery.trim())
          : await fetchPassiveDnsIp(pdnsQuery.trim());
      setPdnsRows(rows);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Passive-DNS lookup failed");
    }
  };

  const handleTimeTravel = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      setError(null);
      const iso = travelAt.endsWith("Z") ? travelAt : `${travelAt}:00Z`;
      setSnapshot(await fetchTimeTravel(iso));
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Time-travel snapshot failed");
    }
  };

  const handleCorrelate = async () => {
    try {
      setError(null);
      await runCorrelation();
      setIncidents(await fetchIncidents());
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Correlation run failed");
    }
  };

  return (
    <section aria-label="Investigation tooling" className="grid">
      {error && (
        <div className="card" role="alert">
          <span className="badge badge-error">{error}</span>
        </div>
      )}

      <div className="card">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: "0.5rem",
          }}
        >
          <h2 style={{ margin: 0 }}>Relationship Graph</h2>
          <div style={{ display: "flex", gap: "0.75rem", alignItems: "center", flexWrap: "wrap" }}>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setViewMode((m) => (m === "graph" ? "table" : "graph"))}
            >
              {viewMode === "graph" ? "Accessible Table View" : "Interactive Graph View"}
            </button>
            <label>
              <input
                type="checkbox"
                checked={hideHubs}
                onChange={(e) => setHideHubs(e.target.checked)}
              />{" "}
              Hide hubs
            </label>
            <label>
              <input
                type="checkbox"
                checked={groupEtld1}
                onChange={(e) => setGroupEtld1(e.target.checked)}
              />{" "}
              Group eTLD+1
            </label>
            {seedNode && (
              <button type="button" className="btn btn-secondary" onClick={() => setSeedNode("")}>
                Reset Pivot
              </button>
            )}
          </div>
        </div>
        {graph?.truncated && (
          <p className="badge badge-warn" role="status">
            Graph truncated at server limit ({graph.limits.max_nodes} nodes /{" "}
            {graph.limits.max_edges} edges).
          </p>
        )}
        {viewMode === "graph" && graph && graph.nodes.length > 0 && (
          <GraphErrorBoundary>
            <Suspense fallback={<p className="muted">Loading interactive graph…</p>}>
              <RelationshipGraph
                graph={graph}
                onExpandNode={(id) => setSeedNode(id)}
                onCollapseReset={() => setSeedNode("")}
              />
            </Suspense>
          </GraphErrorBoundary>
        )}
        {(viewMode === "table" || !graph || graph.nodes.length === 0) && (
          <div className="table-wrap" style={{ marginTop: "0.75rem" }}>
            <table>
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Relation</th>
                  <th>Target</th>
                  <th>Count</th>
                  <th>Types</th>
                  <th>Pivot</th>
                </tr>
              </thead>
              <tbody>
                {!graph || graph.edges.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="muted">
                      No graph edges in the selected window.
                    </td>
                  </tr>
                ) : (
                  graph.edges.slice(0, 50).map((edge, idx) => (
                    <tr key={`${edge.source}-${edge.target}-${idx}`}>
                      <td>
                        <code>{edge.source}</code>
                      </td>
                      <td>{edge.relation}</td>
                      <td>
                        <code>{edge.target}</code>
                      </td>
                      <td>{edge.count}</td>
                      <td className="muted">{edge.rtypes.join(", ") || "—"}</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-secondary"
                          onClick={() => setSeedNode(edge.target)}
                        >
                          Pivot
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card">
        <h2 style={{ marginTop: 0 }}>Passive-DNS History &amp; Reverse IP</h2>
        <form
          onSubmit={handlePdnsLookup}
          style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}
        >
          <select
            className="select"
            aria-label="Lookup mode"
            value={pdnsMode}
            onChange={(e) => setPdnsMode(e.target.value as "domain" | "ip")}
          >
            <option value="domain">Domain → IPs</option>
            <option value="ip">IP → Domains</option>
          </select>
          <input
            className="input"
            aria-label="Passive DNS query"
            placeholder={pdnsMode === "domain" ? "example.com" : "93.184.216.34"}
            value={pdnsQuery}
            onChange={(e) => setPdnsQuery(e.target.value)}
            style={{ minWidth: "240px" }}
          />
          <button type="submit" className="btn">
            Lookup
          </button>
        </form>
        {pdnsRows.length > 0 && (
          <div className="table-wrap" style={{ marginTop: "0.75rem" }}>
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Type</th>
                  <th>Rdata</th>
                  <th>Count</th>
                  <th>Last Seen</th>
                </tr>
              </thead>
              <tbody>
                {pdnsRows.map((r, i) => (
                  <tr key={`${r.rrname}-${r.rrtype}-${r.rdata}-${i}`}>
                    <td>
                      <code>{r.rrname}</code>
                    </td>
                    <td>{r.rrtype}</td>
                    <td>
                      <code>{r.rdata}</code>
                    </td>
                    <td>{r.count}</td>
                    <td className="muted">{r.last_seen}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card">
        <h2 style={{ marginTop: 0 }}>Time-Travel Snapshot</h2>
        <form
          onSubmit={handleTimeTravel}
          style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}
        >
          <input
            className="input"
            type="datetime-local"
            aria-label="Snapshot timestamp"
            value={travelAt}
            onChange={(e) => setTravelAt(e.target.value)}
          />
          <button type="submit" className="btn">
            Inspect Window
          </button>
        </form>
        {snapshot && (
          <div style={{ marginTop: "0.75rem" }}>
            {snapshot.outside_retention && (
              <p className="badge badge-warn" role="alert">
                Selected timestamp is outside raw-event retention ({snapshot.retention_cutoff}).
              </p>
            )}
            <p className="muted">
              Events in ±15m window: <strong>{snapshot.event_count}</strong> | Open alerts:{" "}
              <strong>{snapshot.open_alerts.length}</strong>
            </p>
          </div>
        )}
      </div>

      <div className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <h2 style={{ margin: 0 }}>Attack-Chain Incidents</h2>
          <button type="button" className="btn" onClick={() => void handleCorrelate()}>
            Run Correlator
          </button>
        </div>
        <div className="table-wrap" style={{ marginTop: "0.75rem" }}>
          <table>
            <thead>
              <tr>
                <th>Incident</th>
                <th>Severity</th>
                <th>Findings</th>
                <th>MITRE ATT&amp;CK</th>
                <th>Rationale</th>
              </tr>
            </thead>
            <tbody>
              {incidents.length === 0 ? (
                <tr>
                  <td colSpan={5} className="muted">
                    No correlated incidents yet.
                  </td>
                </tr>
              ) : (
                incidents.map((inc) => (
                  <tr key={inc.id}>
                    <td>
                      <strong>{inc.title}</strong>
                    </td>
                    <td>
                      <span
                        className={`badge ${inc.severity >= 75 ? "badge-error" : "badge-warn"}`}
                      >
                        {inc.severity}
                      </span>
                    </td>
                    <td>{inc.finding_ids.length}</td>
                    <td>{inc.mitre_techniques.join(", ") || "—"}</td>
                    <td className="muted">{inc.reasons.join("; ")}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {mitre && (
        <div className="card">
          <h2 style={{ marginTop: 0 }}>MITRE ATT&amp;CK Coverage</h2>
          <p className="muted" style={{ marginTop: 0 }}>
            {mitre.metadata.source} v{mitre.metadata.version} (pinned {mitre.metadata.pinned_date})
            — {mitre.metadata.license}
          </p>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Technique</th>
                  <th>Tactic</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(mitre.techniques).map(([tid, info]) => (
                  <tr key={tid}>
                    <td>
                      <code>{tid}</code>
                    </td>
                    <td>{info.name}</td>
                    <td className="muted">{info.tactic}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
