import { useEffect, useState } from "react";

interface AiStatus {
  enabled: boolean;
  kill_switch: boolean;
  configured: boolean;
  provider: string;
  model: string;
  api_key_last4: string;
  remaining_daily_tokens: number;
  hosted_disclosed_fields: string[];
}

interface EvidenceItem {
  id: string;
  kind: string;
  label: string;
  value: string;
  untrusted: boolean;
}

interface SummaryResponse {
  preview_only: boolean;
  cache_hit?: boolean;
  ai_generated?: boolean;
  grounded?: boolean;
  fallback_used?: boolean;
  fallback_reason?: string;
  prompt_preview?: string;
  evidence_packet?: {
    entity_type: string;
    entity_id: number;
    data_hash: string;
    truncated: boolean;
    redacted_fields: string[];
    items: EvidenceItem[];
  };
  summary?: {
    summary: string;
    likely_explanation: string;
    confidence: string;
    benign_alternatives: string[];
    recommended_next_steps: Array<{ action_code: string; detail: string }>;
    citations: string[];
  };
}

interface DigestItem {
  id: number;
  period: string;
  markdown: string;
  narrative_text: string;
  grounded: boolean;
  fallback_used: boolean;
}

interface AuditRow {
  id: number;
  purpose: string;
  provider: string;
  model: string;
  prompt_tokens: number;
  completion_tokens: number;
  cache_hit: boolean;
  grounded: boolean;
  fallback_used: boolean;
  fallback_reason: string;
  created_at: string;
}

export function AiAssistantPanel() {
  const [status, setStatus] = useState<AiStatus | null>(null);
  const [adminToken, setAdminToken] = useState("");
  const [entityType, setEntityType] = useState<"alert" | "incident">("alert");
  const [entityId, setEntityId] = useState("1");
  const [explainRes, setExplainRes] = useState<SummaryResponse | null>(null);
  const [showPacket, setShowPacket] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  // Settings form
  const [provider, setProvider] = useState("none");
  const [endpoint, setEndpoint] = useState("http://localhost:11434/v1");
  const [model, setModel] = useState("llama3.2");
  const [apiKey, setApiKey] = useState("");
  const [enabled, setEnabled] = useState(false);
  const [pseudoIps, setPseudoIps] = useState(true);
  const [hashInternal, setHashInternal] = useState(true);
  const [dailyBudget, setDailyBudget] = useState("100000");

  // Digests & audit
  const [digests, setDigests] = useState<DigestItem[]>([]);
  const [digestPeriod, setDigestPeriod] = useState<"daily" | "weekly">("daily");
  const [auditRows, setAuditRows] = useState<AuditRow[]>([]);

  async function refreshStatus() {
    try {
      const r = await fetch("/api/v1/ai/status");
      if (r.ok) {
        const st: AiStatus = await r.json();
        setStatus(st);
        setEnabled(st.enabled);
        setProvider(st.provider);
        setModel(st.model || "llama3.2");
      }
    } catch {
      // Keep UI functional when API is unreachable
    }
  }

  async function refreshDigests() {
    try {
      const r = await fetch("/api/v1/ai/digests");
      if (r.ok) setDigests(await r.json());
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    refreshStatus();
    refreshDigests();
  }, []);

  async function handleExplain(opts: { preview_only?: boolean; regenerate?: boolean }) {
    setError(null);
    setMessage(null);
    const idNum = Number(entityId);
    if (!Number.isFinite(idNum) || idNum <= 0) {
      setError("Enter a valid numeric Alert or Incident ID.");
      return;
    }
    try {
      const r = await fetch(`/api/v1/ai/explain/${entityType}/${idNum}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          preview_only: Boolean(opts.preview_only),
          regenerate: Boolean(opts.regenerate),
        }),
      });
      if (!r.ok) {
        const b = await r.json().catch(() => ({}));
        throw new Error(b.detail ?? `HTTP ${r.status}`);
      }
      const data: SummaryResponse = await r.json();
      setExplainRes(data);
      if (opts.preview_only) setShowPacket(true);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Explain failed");
    }
  }

  async function handleSaveConfig(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setMessage(null);
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (adminToken.trim()) headers.Authorization = `Bearer ${adminToken.trim()}`;
    try {
      const payload: Record<string, unknown> = {
        enabled,
        provider,
        endpoint: endpoint.trim(),
        model: model.trim(),
        pseudonymize_ips: pseudoIps,
        hash_internal_domains: hashInternal,
        daily_budget_tokens: Number(dailyBudget) || 100000,
      };
      if (apiKey.trim()) payload.api_key = apiKey.trim();
      const r = await fetch("/api/v1/ai/config", {
        method: "PUT",
        headers,
        body: JSON.stringify(payload),
      });
      if (!r.ok) {
        const b = await r.json().catch(() => ({}));
        throw new Error(b.detail ?? `HTTP ${r.status}`);
      }
      setApiKey("");
      setMessage("AI configuration saved (API key write-only).");
      refreshStatus();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to save config");
    }
  }

  async function handleKillSwitch(active: boolean) {
    setError(null);
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (adminToken.trim()) headers.Authorization = `Bearer ${adminToken.trim()}`;
    const r = await fetch("/api/v1/ai/config/kill-switch", {
      method: "POST",
      headers,
      body: JSON.stringify({ active }),
    });
    if (r.ok) {
      setMessage(active ? "AI kill switch activated." : "AI kill switch deactivated.");
      refreshStatus();
    } else {
      setError(`Kill switch update failed (HTTP ${r.status}).`);
    }
  }

  async function handleLoadAudit() {
    setError(null);
    const headers: Record<string, string> = {};
    if (adminToken.trim()) headers.Authorization = `Bearer ${adminToken.trim()}`;
    const r = await fetch("/api/v1/ai/audit", { headers });
    if (r.ok) setAuditRows(await r.json());
    else setError(`Audit fetch failed (HTTP ${r.status}). Check Admin Token.`);
  }

  async function handleGenerateDigest() {
    setError(null);
    const r = await fetch("/api/v1/ai/digests/generate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ period: digestPeriod, include_ai_narrative: true }),
    });
    if (r.ok) {
      setMessage(`Generated ${digestPeriod} digest.`);
      refreshDigests();
    } else {
      setError(`Digest generation failed (HTTP ${r.status}).`);
    }
  }

  return (
    <section aria-label="AI Analyst Panel">
      <div className="card" style={{ marginBottom: "1rem" }}>
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: "0.5rem",
          }}
        >
          <div>
            <h2 style={{ margin: 0 }}>AI Analyst Assistant</h2>
            <p className="muted" style={{ margin: "0.25rem 0 0" }}>
              Optional, evidence-grounded explanations &amp; digests. App works 100% with AI off.
            </p>
          </div>
          <div>
            {status?.configured ? (
              <span className="badge badge-warn">
                AI Enabled: {status.provider} ({status.model || "default"})
              </span>
            ) : (
              <span className="badge badge-ok">
                AI Not Configured — Deterministic Fallback Active
              </span>
            )}
          </div>
        </div>
        {error && (
          <p role="alert" style={{ color: "#f87171", margin: "0.5rem 0 0" }}>
            {error}
          </p>
        )}
        {message && (
          <p role="status" style={{ color: "#4ade80", margin: "0.5rem 0 0" }}>
            {message}
          </p>
        )}
      </div>

      {/* Explainer Card */}
      <div className="card" style={{ marginBottom: "1rem" }}>
        <h3 style={{ marginTop: 0 }}>Explain Alert / Incident</h3>
        <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "center" }}>
          <select
            aria-label="Entity type"
            className="select"
            value={entityType}
            onChange={(e) => setEntityType(e.target.value as "alert" | "incident")}
          >
            <option value="alert">Alert</option>
            <option value="incident">Incident</option>
          </select>
          <input
            aria-label="Entity ID"
            className="input"
            style={{ width: "120px" }}
            value={entityId}
            onChange={(e) => setEntityId(e.target.value)}
            placeholder="ID"
          />
          <button type="button" className="btn" onClick={() => handleExplain({})}>
            Explain
          </button>
          <button type="button" className="btn" onClick={() => handleExplain({ regenerate: true })}>
            Regenerate
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => handleExplain({ preview_only: true })}
          >
            Preview Data Sent
          </button>
        </div>

        {explainRes?.summary && (
          <div
            style={{
              marginTop: "0.85rem",
              padding: "0.75rem",
              borderRadius: "6px",
              border: "1px solid var(--border, #334155)",
            }}
          >
            <div
              style={{ display: "flex", gap: "0.4rem", flexWrap: "wrap", marginBottom: "0.5rem" }}
            >
              <span className={`badge ${explainRes.ai_generated ? "badge-warn" : "badge-ok"}`}>
                {explainRes.ai_generated ? "AI-generated" : "Deterministic template"}
              </span>
              <span className="badge">Confidence: {explainRes.summary.confidence}</span>
              <span className="badge">
                {explainRes.grounded ? "Grounded" : "Unverified fallback"}
              </span>
              {explainRes.cache_hit && <span className="badge">Cache hit</span>}
            </div>
            <p style={{ margin: "0.35rem 0" }}>
              <strong>Summary:</strong> {explainRes.summary.summary}
            </p>
            <p style={{ margin: "0.35rem 0" }}>
              <strong>Likely explanation:</strong> {explainRes.summary.likely_explanation}
            </p>
            <p style={{ margin: "0.35rem 0" }}>
              <strong>Citations:</strong>{" "}
              {explainRes.summary.citations.map((cid) => (
                <span key={cid} className="badge" style={{ marginRight: "0.3rem" }}>
                  {cid}
                </span>
              ))}
            </p>
            {explainRes.summary.benign_alternatives.length > 0 && (
              <div style={{ marginTop: "0.4rem" }}>
                <strong>Benign alternatives:</strong>
                <ul>
                  {explainRes.summary.benign_alternatives.map((b, i) => (
                    <li key={i}>{b}</li>
                  ))}
                </ul>
              </div>
            )}
            {explainRes.summary.recommended_next_steps.length > 0 && (
              <div style={{ marginTop: "0.4rem" }}>
                <strong>Recommended next steps (advisory only):</strong>
                <ul>
                  {explainRes.summary.recommended_next_steps.map((s, i) => (
                    <li key={i}>
                      <code>{s.action_code}</code>: {s.detail}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}

        {explainRes?.evidence_packet && (
          <div style={{ marginTop: "0.6rem" }}>
            <button type="button" className="btn" onClick={() => setShowPacket((v) => !v)}>
              {showPacket ? "Hide" : "Show"} evidence packet sent to model
            </button>
            {showPacket && (
              <div style={{ marginTop: "0.5rem" }}>
                <p className="muted">
                  Redacted fields: {explainRes.evidence_packet.redacted_fields.join(", ") || "none"}
                </p>
                <table className="table">
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Kind</th>
                      <th>Label</th>
                      <th>Value</th>
                    </tr>
                  </thead>
                  <tbody>
                    {explainRes.evidence_packet.items.map((item) => (
                      <tr key={item.id}>
                        <td>
                          <code>{item.id}</code>
                        </td>
                        <td>{item.kind}</td>
                        <td>{item.label}</td>
                        <td>{item.value}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Digests Card */}
      <div className="card" style={{ marginBottom: "1rem" }}>
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: "0.5rem",
          }}
        >
          <h3 style={{ margin: 0 }}>Activity Digests (Code-Computed Stats)</h3>
          <div style={{ display: "flex", gap: "0.5rem" }}>
            <select
              aria-label="Digest period"
              className="select"
              value={digestPeriod}
              onChange={(e) => setDigestPeriod(e.target.value as "daily" | "weekly")}
            >
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
            </select>
            <button type="button" className="btn" onClick={handleGenerateDigest}>
              Generate Digest
            </button>
          </div>
        </div>
        {digests.length > 0 ? (
          <pre
            style={{
              marginTop: "0.75rem",
              padding: "0.75rem",
              overflowX: "auto",
              whiteSpace: "pre-wrap",
              borderRadius: "6px",
              border: "1px solid var(--border, #334155)",
            }}
          >
            {digests[0].markdown}
          </pre>
        ) : (
          <p className="muted" style={{ marginTop: "0.5rem" }}>
            No digests generated yet.
          </p>
        )}
      </div>

      {/* Settings -> AI */}
      <div className="card">
        <h3 style={{ marginTop: 0 }}>Settings → AI Provider &amp; Privacy</h3>
        {provider === "hosted_openai" && status?.hosted_disclosed_fields && (
          <div
            role="note"
            style={{
              padding: "0.65rem",
              marginBottom: "0.75rem",
              borderRadius: "6px",
              border: "1px solid #f59e0b",
            }}
          >
            <strong>Privacy Disclosure (Hosted Provider):</strong> The following fields leave your
            network when enabled:
            <ul>
              {status.hosted_disclosed_fields.map((f, i) => (
                <li key={i}>{f}</li>
              ))}
            </ul>
          </div>
        )}
        <form
          onSubmit={handleSaveConfig}
          style={{ display: "grid", gap: "0.6rem", maxWidth: "600px" }}
        >
          <input
            aria-label="Admin token"
            className="input"
            type="password"
            placeholder="Admin Bearer Token (required in prod)"
            value={adminToken}
            onChange={(e) => setAdminToken(e.target.value)}
          />
          <label style={{ display: "flex", gap: "0.5rem", alignItems: "center" }}>
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
            />
            Enable AI features
          </label>
          <select
            aria-label="AI provider"
            className="select"
            value={provider}
            onChange={(e) => setProvider(e.target.value)}
          >
            <option value="none">None (disabled)</option>
            <option value="ollama">Local Ollama</option>
            <option value="openai_compatible">Local OpenAI-compatible (llama.cpp / vLLM)</option>
            <option value="hosted_openai">Hosted OpenAI (own API key)</option>
          </select>
          <input
            aria-label="Endpoint URL"
            className="input"
            placeholder="http://localhost:11434/v1"
            value={endpoint}
            onChange={(e) => setEndpoint(e.target.value)}
          />
          <input
            aria-label="Model name"
            className="input"
            placeholder="llama3.2"
            value={model}
            onChange={(e) => setModel(e.target.value)}
          />
          <input
            aria-label="API key (write-only)"
            className="input"
            type="password"
            placeholder={`API key (write-only; current: ${status?.api_key_last4 || "none"})`}
            value={apiKey}
            onChange={(e) => setApiKey(e.target.value)}
          />
          <label style={{ display: "flex", gap: "0.5rem", alignItems: "center" }}>
            <input
              type="checkbox"
              checked={pseudoIps}
              onChange={(e) => setPseudoIps(e.target.checked)}
            />
            Pseudonymize client IPs before sending
          </label>
          <label style={{ display: "flex", gap: "0.5rem", alignItems: "center" }}>
            <input
              type="checkbox"
              checked={hashInternal}
              onChange={(e) => setHashInternal(e.target.checked)}
            />
            Hash internal domains (.local / .internal / .corp)
          </label>
          <input
            aria-label="Daily token budget"
            className="input"
            type="number"
            min={0}
            value={dailyBudget}
            onChange={(e) => setDailyBudget(e.target.value)}
          />
          <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
            <button type="submit" className="btn">
              Save AI Settings
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => handleKillSwitch(!(status?.kill_switch ?? false))}
            >
              {status?.kill_switch ? "Deactivate Kill Switch" : "Activate Kill Switch"}
            </button>
            <button type="button" className="btn" onClick={handleLoadAudit}>
              Load Audit Log
            </button>
          </div>
        </form>

        {auditRows.length > 0 && (
          <div style={{ marginTop: "0.75rem", overflowX: "auto" }}>
            <table className="table">
              <thead>
                <tr>
                  <th>Purpose</th>
                  <th>Provider</th>
                  <th>Tokens</th>
                  <th>Grounded</th>
                  <th>Fallback</th>
                  <th>Cache</th>
                </tr>
              </thead>
              <tbody>
                {auditRows.map((row) => (
                  <tr key={row.id}>
                    <td>{row.purpose}</td>
                    <td>{row.provider}</td>
                    <td>{row.prompt_tokens + row.completion_tokens}</td>
                    <td>{row.grounded ? "yes" : "no"}</td>
                    <td>{row.fallback_used ? row.fallback_reason || "yes" : "no"}</td>
                    <td>{row.cache_hit ? "hit" : "miss"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
