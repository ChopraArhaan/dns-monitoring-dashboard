import { useCallback, useEffect, useState } from "react";
import {
  addWatchlistIoc,
  deleteWatchlistIoc,
  fetchDomainReputation,
  fetchHunts,
  fetchIntelProviders,
  fetchThreatFeeds,
  fetchWatchlist,
} from "../api";
import type {
  HuntJobItem,
  IntelProviderItem,
  ReputationResult,
  ThreatFeedItem,
  WatchlistIocItem,
} from "../types";

export function ThreatIntelPanel() {
  const [providers, setProviders] = useState<IntelProviderItem[]>([]);
  const [feeds, setFeeds] = useState<ThreatFeedItem[]>([]);
  const [watchlist, setWatchlist] = useState<WatchlistIocItem[]>([]);
  const [hunts, setHunts] = useState<HuntJobItem[]>([]);
  const [error, setError] = useState<string | null>(null);

  const [lookupDomain, setLookupDomain] = useState("");
  const [reputation, setReputation] = useState<ReputationResult | null>(null);

  const [iocType, setIocType] = useState("domain");
  const [iocValue, setIocValue] = useState("");
  const [iocNotes, setIocNotes] = useState("");
  const [huntMsg, setHuntMsg] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    try {
      setError(null);
      const [p, f, w, h] = await Promise.all([
        fetchIntelProviders(),
        fetchThreatFeeds(),
        fetchWatchlist(),
        fetchHunts(),
      ]);
      setProviders(p);
      setFeeds(f);
      setWatchlist(w);
      setHunts(h);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load threat intel data");
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!lookupDomain.trim()) return;
    try {
      setError(null);
      const rep = await fetchDomainReputation(lookupDomain.trim());
      setReputation(rep);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Reputation lookup failed");
    }
  };

  const handleAddIoc = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!iocValue.trim()) return;
    try {
      setError(null);
      setHuntMsg(null);
      const res = await addWatchlistIoc({
        ioc_type: iocType,
        value: iocValue.trim(),
        notes: iocNotes.trim() || undefined,
        run_hunt: true,
      });
      setIocValue("");
      setIocNotes("");
      if (res.hunt) {
        setHuntMsg(
          `Hunt completed: scanned ${res.hunt.scanned_events} event(s), ${res.hunt.hit_count} hit(s).`,
        );
      }
      await loadAll();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to add IOC");
    }
  };

  const handleDeleteIoc = async (id: number) => {
    try {
      await deleteWatchlistIoc(id);
      await loadAll();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to delete IOC");
    }
  };

  return (
    <section aria-label="Threat intelligence and enrichment" className="grid">
      {error && (
        <div className="card" role="alert">
          <span className="badge badge-error">{error}</span>
        </div>
      )}

      <div className="card">
        <h2 style={{ marginTop: 0 }}>Domain Reputation Lookup</h2>
        <p className="muted" style={{ marginTop: 0 }}>
          Unified 0-100 risk score (non-probabilistic). Unknown signals are explicitly marked
          <code> unknown</code> rather than treated as safe.
        </p>
        <form onSubmit={handleLookup} style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
          <input
            className="input"
            aria-label="Domain to score"
            placeholder="e.g. suspicious.xyz"
            value={lookupDomain}
            onChange={(e) => setLookupDomain(e.target.value)}
            style={{ minWidth: "260px" }}
          />
          <button type="submit" className="btn">
            Score Domain
          </button>
        </form>

        {reputation && (
          <div style={{ marginTop: "1rem" }}>
            <div
              style={{ display: "flex", gap: "0.75rem", alignItems: "center", flexWrap: "wrap" }}
            >
              <strong>{reputation.domain}</strong>
              <span
                className={`badge ${
                  reputation.score >= 60
                    ? "badge-error"
                    : reputation.score >= 30
                      ? "badge-warn"
                      : "badge-ok"
                }`}
              >
                Score: {reputation.score}/100
              </span>
              <span className="muted">
                Coverage confidence: {Math.round(reputation.confidence * 100)}% (
                {reputation.freshness})
              </span>
            </div>
            <div className="table-wrap" style={{ marginTop: "0.75rem" }}>
              <table>
                <thead>
                  <tr>
                    <th>Signal</th>
                    <th>Status</th>
                    <th>Value</th>
                    <th>Weight</th>
                    <th>Contribution</th>
                    <th>Note</th>
                  </tr>
                </thead>
                <tbody>
                  {reputation.breakdown.map((s) => (
                    <tr key={s.signal}>
                      <td>{s.signal}</td>
                      <td>
                        <span
                          className={`badge ${s.status === "known" ? "badge-ok" : "badge-warn"}`}
                        >
                          {s.status}
                        </span>
                      </td>
                      <td>{s.value === null || s.value === undefined ? "—" : String(s.value)}</td>
                      <td>{s.weight}</td>
                      <td>{s.contribution.toFixed(1)}</td>
                      <td className="muted">{s.note}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      <div className="card">
        <h2 style={{ marginTop: 0 }}>IOC Watchlist &amp; Retroactive Hunting</h2>
        <form onSubmit={handleAddIoc} style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
          <select
            className="select"
            aria-label="IOC type"
            value={iocType}
            onChange={(e) => setIocType(e.target.value)}
          >
            <option value="domain">Domain</option>
            <option value="wildcard">Wildcard</option>
            <option value="glob">Glob (ReDoS-safe)</option>
            <option value="ip">IP</option>
            <option value="cidr">CIDR</option>
          </select>
          <input
            className="input"
            aria-label="IOC value"
            placeholder="bad.example.com or 203.0.113.0/24"
            value={iocValue}
            onChange={(e) => setIocValue(e.target.value)}
            style={{ minWidth: "240px" }}
          />
          <input
            className="input"
            aria-label="IOC notes"
            placeholder="Optional note"
            value={iocNotes}
            onChange={(e) => setIocNotes(e.target.value)}
          />
          <button type="submit" className="btn">
            Add &amp; Hunt
          </button>
        </form>
        {huntMsg && (
          <p className="muted" role="status" style={{ marginBottom: 0 }}>
            {huntMsg}
          </p>
        )}

        <div className="table-wrap" style={{ marginTop: "0.75rem" }}>
          <table>
            <thead>
              <tr>
                <th>Type</th>
                <th>Value</th>
                <th>Source</th>
                <th>Notes</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {watchlist.length === 0 ? (
                <tr>
                  <td colSpan={5} className="muted">
                    No watchlist IOCs configured yet.
                  </td>
                </tr>
              ) : (
                watchlist.map((item) => (
                  <tr key={item.id}>
                    <td>{item.ioc_type}</td>
                    <td>
                      <code>{item.value}</code>
                    </td>
                    <td>{item.source}</td>
                    <td className="muted">{item.notes || "—"}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-secondary"
                        onClick={() => void handleDeleteIoc(item.id)}
                      >
                        Remove
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <h2 style={{ marginTop: 0 }}>Recent Retroactive Hunts</h2>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>IOC</th>
                <th>Status</th>
                <th>Scanned</th>
                <th>Hits</th>
                <th>Matched Clients</th>
              </tr>
            </thead>
            <tbody>
              {hunts.length === 0 ? (
                <tr>
                  <td colSpan={5} className="muted">
                    No hunt jobs have run yet.
                  </td>
                </tr>
              ) : (
                hunts.map((h) => (
                  <tr key={h.id}>
                    <td>
                      {h.ioc_type}: <code>{h.ioc_value}</code>
                    </td>
                    <td>
                      <span
                        className={`badge ${h.status === "completed" ? "badge-ok" : "badge-warn"}`}
                      >
                        {h.status}
                      </span>
                    </td>
                    <td>{h.scanned_events}</td>
                    <td>{h.hit_count}</td>
                    <td className="muted">{h.matched_clients.join(", ") || "—"}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <h2 style={{ marginTop: 0 }}>Enrichment Providers (Privacy Matrix)</h2>
        <p className="muted" style={{ marginTop: 0 }}>
          Third-party lookups are OFF by default and never fire for unflagged traffic or private
          IPs.
        </p>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Provider</th>
                <th>Privacy Level</th>
                <th>Status</th>
                <th>Rate/min</th>
                <th>Data Shared</th>
              </tr>
            </thead>
            <tbody>
              {providers.map((p) => (
                <tr key={p.name}>
                  <td>
                    <strong>{p.name}</strong>
                  </td>
                  <td>
                    <code>{p.privacy_level}</code>
                  </td>
                  <td>
                    <span className={`badge ${p.configured ? "badge-ok" : "badge-warn"}`}>
                      {p.configured ? "configured" : "off / unconfigured"}
                    </span>
                  </td>
                  <td>{p.rate_per_minute}</td>
                  <td className="muted">{p.data_sent}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <h2 style={{ marginTop: 0 }}>Abuse Feeds &amp; Licensing</h2>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Feed</th>
                <th>Entries</th>
                <th>Attribution</th>
                <th>License Note</th>
                <th>Last Error</th>
              </tr>
            </thead>
            <tbody>
              {feeds.map((f) => (
                <tr key={f.id}>
                  <td>
                    <strong>{f.name}</strong>
                  </td>
                  <td>{f.entry_count}</td>
                  <td>{f.attribution}</td>
                  <td className="muted">{f.license_note}</td>
                  <td className="muted">{f.last_error || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
