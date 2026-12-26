import { useState } from "react";

interface SessionItem {
  id: number;
  ip_address: string;
  user_agent: string;
  revoked: boolean;
  revoked_reason: string;
  created_at: string;
}

interface AuditEntry {
  seq: number;
  actor_username: string;
  actor_role: string;
  action: string;
  resource: string;
  outcome: string;
  entry_hash: string;
  created_at: string;
}

export function AuthPanel() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [csrfToken, setCsrfToken] = useState("");
  const [user, setUser] = useState<{ username: string; role: string } | null>(null);
  const [sessions, setSessions] = useState<SessionItem[]>([]);
  const [auditRows, setAuditRows] = useState<AuditEntry[]>([]);
  const [chainStatus, setChainStatus] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setMessage(null);
    try {
      const r = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password, totp_code: totpCode }),
      });
      if (!r.ok) {
        const b = await r.json().catch(() => ({}));
        throw new Error(b.detail ?? `Login failed (${r.status})`);
      }
      const data = await r.json();
      setUser(data.user);
      setCsrfToken(data.csrf_token ?? "");
      setPassword("");
      setMessage(`Signed in as ${data.user.username} (${data.user.role}).`);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Login failed");
    }
  }

  async function handleLoadSessions() {
    const r = await fetch("/api/v1/auth/sessions");
    if (r.ok) setSessions(await r.json());
    else setError(`Could not load sessions (${r.status})`);
  }

  async function handleLogoutAll() {
    const r = await fetch("/api/v1/auth/logout-all", {
      method: "POST",
      headers: csrfToken ? { "X-CSRF-Token": csrfToken } : {},
    });
    if (r.ok) {
      setUser(null);
      setSessions([]);
      setMessage("Logged out from all active sessions.");
    }
  }

  async function handleVerifyAudit() {
    const r = await fetch("/api/v1/auth/audit/verify");
    if (r.ok) {
      const res = await r.json();
      setChainStatus(
        res.valid
          ? `Chain valid (${res.checked} entries verified)`
          : `TAMPER DETECTED at seq #${res.broken_at_seq}`,
      );
    }
    const rl = await fetch("/api/v1/auth/audit");
    if (rl.ok) setAuditRows(await rl.json());
  }

  return (
    <section aria-label="Authentication and RBAC Panel">
      <div className="card" style={{ marginBottom: "1rem" }}>
        <h2 style={{ marginTop: 0 }}>Account, Sessions &amp; Security Audit</h2>
        {error && (
          <p role="alert" style={{ color: "#f87171" }}>
            {error}
          </p>
        )}
        {message && (
          <p role="status" style={{ color: "#4ade80" }}>
            {message}
          </p>
        )}
        {!user ? (
          <form
            onSubmit={handleLogin}
            style={{ display: "grid", gap: "0.5rem", maxWidth: "360px" }}
          >
            <input
              aria-label="Username"
              className="input"
              placeholder="Username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
            <input
              aria-label="Password"
              className="input"
              type="password"
              placeholder="Password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            <input
              aria-label="2FA code (optional)"
              className="input"
              placeholder="TOTP 2FA / recovery code (if enabled)"
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
            />
            <button type="submit" className="btn">
              Sign In
            </button>
          </form>
        ) : (
          <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "center" }}>
            <span className="badge badge-ok">
              {user.username} ({user.role})
            </span>
            <button type="button" className="btn" onClick={handleLoadSessions}>
              My Sessions
            </button>
            <button type="button" className="btn" onClick={handleLogoutAll}>
              Logout Everywhere
            </button>
            {user.role === "admin" && (
              <button type="button" className="btn" onClick={handleVerifyAudit}>
                Verify Audit Chain
              </button>
            )}
          </div>
        )}
      </div>

      {sessions.length > 0 && (
        <div className="card" style={{ marginBottom: "1rem" }}>
          <h3 style={{ marginTop: 0 }}>Active Sessions</h3>
          <table className="table">
            <thead>
              <tr>
                <th>ID</th>
                <th>IP</th>
                <th>Revoked</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((s) => (
                <tr key={s.id}>
                  <td>{s.id}</td>
                  <td>{s.ip_address}</td>
                  <td>{s.revoked ? s.revoked_reason || "yes" : "no"}</td>
                  <td>{s.created_at}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {chainStatus && (
        <div className="card">
          <h3 style={{ marginTop: 0 }}>Hash-Chained Audit Log</h3>
          <p>
            <strong>Status:</strong> {chainStatus}
          </p>
          {auditRows.length > 0 && (
            <table className="table">
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Outcome</th>
                  <th>Hash</th>
                </tr>
              </thead>
              <tbody>
                {auditRows.slice(0, 20).map((row) => (
                  <tr key={row.seq}>
                    <td>{row.seq}</td>
                    <td>
                      {row.actor_username} ({row.actor_role})
                    </td>
                    <td>{row.action}</td>
                    <td>{row.outcome}</td>
                    <td>
                      <code>{row.entry_hash.slice(0, 12)}…</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </section>
  );
}
