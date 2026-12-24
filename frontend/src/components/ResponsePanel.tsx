import { useCallback, useEffect, useState } from "react";
import { API_URL } from "../api";

interface ChannelRow {
  id: number;
  name: string;
  channel_type: string;
  secret_last4: string;
  enabled: boolean;
  quiet_timezone: string;
}

interface DeliveryRow {
  id: number;
  channel_id: number;
  severity: number;
  title: string;
  status: string;
  attempts: number;
}

interface BlockRow {
  id: number;
  domain: string;
  status: string;
  collateral_clients: number;
  collateral_queries: number;
  approved_by: string | null;
}

interface HoneyRow {
  id: number;
  hostname: string;
  label: string;
  planted_location: string;
  status: string;
  hit_count: number;
}

export function ResponsePanel() {
  const [adminToken, setAdminToken] = useState(
    () => sessionStorage.getItem("dns_admin_token") ?? "",
  );
  const [channels, setChannels] = useState<ChannelRow[]>([]);
  const [deliveries, setDeliveries] = useState<DeliveryRow[]>([]);
  const [blocks, setBlocks] = useState<BlockRow[]>([]);
  const [honeytokens, setHoneytokens] = useState<HoneyRow[]>([]);
  const [error, setError] = useState<string | null>(null);

  const [blockDomain, setBlockDomain] = useState("");
  const [honeyLabel, setHoneyLabel] = useState("");

  const authHeaders = useCallback((): Record<string, string> => {
    const h: Record<string, string> = { "Content-Type": "application/json" };
    if (adminToken.trim()) h.Authorization = `Bearer ${adminToken.trim()}`;
    return h;
  }, [adminToken]);

  const loadAll = useCallback(async () => {
    try {
      setError(null);
      const [c, d, b, ht] = await Promise.all([
        fetch(`${API_URL}/api/v1/response/channels`).then((r) => r.json()),
        fetch(`${API_URL}/api/v1/response/deliveries`).then((r) => r.json()),
        fetch(`${API_URL}/api/v1/response/blocks`).then((r) => r.json()),
        fetch(`${API_URL}/api/v1/response/honeytokens`).then((r) => r.json()),
      ]);
      setChannels(c as ChannelRow[]);
      setDeliveries(d as DeliveryRow[]);
      setBlocks(b as BlockRow[]);
      setHoneytokens(ht as HoneyRow[]);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load response settings");
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleProposeBlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!blockDomain.trim()) return;
    try {
      setError(null);
      const res = await fetch(`${API_URL}/api/v1/response/blocks/propose`, {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ domain: blockDomain.trim(), reason: "Manual proposal" }),
      });
      if (!res.ok) throw new Error(await res.text());
      setBlockDomain("");
      await loadAll();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Block proposal failed");
    }
  };

  const handleBlockDecision = async (id: number, decision: "approve" | "reject" | "rollback") => {
    try {
      setError(null);
      const res = await fetch(`${API_URL}/api/v1/response/blocks/${id}/decision`, {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ decision, actor: "admin" }),
      });
      if (!res.ok) throw new Error(await res.text());
      await loadAll();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Block decision failed");
    }
  };

  const handleCreateHoney = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!honeyLabel.trim()) return;
    try {
      setError(null);
      const res = await fetch(`${API_URL}/api/v1/response/honeytokens`, {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ label: honeyLabel.trim(), zone: "corp.internal" }),
      });
      if (!res.ok) throw new Error(await res.text());
      setHoneyLabel("");
      await loadAll();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to create canary");
    }
  };

  return (
    <section aria-label="Response, alerting and integrations" className="grid">
      {error && (
        <div className="card" role="alert">
          <span className="badge badge-error">{error}</span>
        </div>
      )}

      <div className="card">
        <h2 style={{ marginTop: 0 }}>Admin Token (Session Only)</h2>
        <p className="muted" style={{ marginTop: 0 }}>
          Required for mutating actions when <code>ADMIN_TOKEN</code> is configured on the API.
          Stored in sessionStorage only.
        </p>
        <input
          className="input"
          type="password"
          aria-label="Admin bearer token"
          placeholder="Bearer ADMIN_TOKEN"
          value={adminToken}
          onChange={(e) => {
            setAdminToken(e.target.value);
            sessionStorage.setItem("dns_admin_token", e.target.value);
          }}
          style={{ minWidth: "280px" }}
        />
      </div>

      <div className="card">
        <h2 style={{ marginTop: 0 }}>Blocklist Approvals &amp; Exports</h2>
        <form
          onSubmit={handleProposeBlock}
          style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}
        >
          <input
            className="input"
            aria-label="Domain to propose blocking"
            placeholder="evil-c2.example.invalid"
            value={blockDomain}
            onChange={(e) => setBlockDomain(e.target.value)}
            style={{ minWidth: "240px" }}
          />
          <button type="submit" className="btn">
            Propose Block
          </button>
          {(["hosts", "plain", "rpz", "pihole", "unbound", "bind"] as const).map((fmt) => (
            <a
              key={fmt}
              className="btn btn-secondary"
              href={`${API_URL}/api/v1/response/blocks/export/${fmt}`}
              target="_blank"
              rel="noreferrer"
            >
              {fmt.toUpperCase()}
            </a>
          ))}
        </form>
        <div className="table-wrap" style={{ marginTop: "0.75rem" }}>
          <table>
            <thead>
              <tr>
                <th>Domain</th>
                <th>Status</th>
                <th>Collateral</th>
                <th>Approved By</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {blocks.length === 0 ? (
                <tr>
                  <td colSpan={5} className="muted">
                    No block proposals yet. Auto-block is OFF by default.
                  </td>
                </tr>
              ) : (
                blocks.map((b) => (
                  <tr key={b.id}>
                    <td>
                      <code>{b.domain}</code>
                    </td>
                    <td>{b.status}</td>
                    <td>
                      {b.collateral_clients} client(s) / {b.collateral_queries} query(s)
                    </td>
                    <td className="muted">{b.approved_by || "—"}</td>
                    <td style={{ display: "flex", gap: "0.35rem" }}>
                      {b.status === "proposed" && (
                        <>
                          <button
                            type="button"
                            className="btn"
                            onClick={() => void handleBlockDecision(b.id, "approve")}
                          >
                            Approve
                          </button>
                          <button
                            type="button"
                            className="btn btn-secondary"
                            onClick={() => void handleBlockDecision(b.id, "reject")}
                          >
                            Reject
                          </button>
                        </>
                      )}
                      {b.status === "active" && (
                        <button
                          type="button"
                          className="btn btn-secondary"
                          onClick={() => void handleBlockDecision(b.id, "rollback")}
                        >
                          Rollback
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <h2 style={{ marginTop: 0 }}>Honeytoken Canary Domains</h2>
        <form
          onSubmit={handleCreateHoney}
          style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}
        >
          <input
            className="input"
            aria-label="Honeytoken label"
            placeholder="e.g. vpn-backup"
            value={honeyLabel}
            onChange={(e) => setHoneyLabel(e.target.value)}
          />
          <button type="submit" className="btn">
            Generate Canary
          </button>
        </form>
        <div className="table-wrap" style={{ marginTop: "0.75rem" }}>
          <table>
            <thead>
              <tr>
                <th>Hostname</th>
                <th>Label</th>
                <th>Status</th>
                <th>Hits</th>
              </tr>
            </thead>
            <tbody>
              {honeytokens.length === 0 ? (
                <tr>
                  <td colSpan={4} className="muted">
                    No honeytokens configured.
                  </td>
                </tr>
              ) : (
                honeytokens.map((h) => (
                  <tr key={h.id}>
                    <td>
                      <code>{h.hostname}</code>
                    </td>
                    <td>{h.label}</td>
                    <td>{h.status}</td>
                    <td>{h.hit_count}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <h2 style={{ marginTop: 0 }}>Notification Channels &amp; Delivery Log</h2>
        <p className="muted" style={{ marginTop: 0 }}>
          {channels.length} channel(s) configured (secrets write-only). Recent deliveries:{" "}
          {deliveries.length}.
        </p>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Title</th>
                <th>Channel ID</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Attempts</th>
              </tr>
            </thead>
            <tbody>
              {deliveries.length === 0 ? (
                <tr>
                  <td colSpan={5} className="muted">
                    No notification deliveries logged yet.
                  </td>
                </tr>
              ) : (
                deliveries.map((d) => (
                  <tr key={d.id}>
                    <td>{d.title}</td>
                    <td>{d.channel_id}</td>
                    <td>{d.severity}</td>
                    <td>{d.status}</td>
                    <td>{d.attempts}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
