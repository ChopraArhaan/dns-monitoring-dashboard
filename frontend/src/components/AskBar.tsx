import { useState } from "react";

interface QueryFilter {
  field: string;
  operator: string;
  value: string | number | string[];
}

interface StructuredQuery {
  schema_version: string;
  entity: string;
  filters: QueryFilter[];
  time_range_hours: number;
  order_dir: "asc" | "desc";
  aggregation?: string | null;
  limit: number;
  clarification?: string | null;
  refused: boolean;
  refusal_reason?: string | null;
}

interface TranslateResult {
  query: StructuredQuery;
  restatement: string;
  ai_generated: boolean;
  fallback_used: boolean;
  fallback_reason: string;
}

interface ExecuteResult {
  entity: string;
  restatement: string;
  count: number;
  rows: Array<Record<string, unknown>>;
  refused: boolean;
}

export function AskBar() {
  const [question, setQuestion] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [translated, setTranslated] = useState<TranslateResult | null>(null);
  const [draftQuery, setDraftQuery] = useState<StructuredQuery | null>(null);
  const [results, setResults] = useState<ExecuteResult | null>(null);

  async function handleTranslate(e: React.FormEvent) {
    e.preventDefault();
    if (!question.trim()) return;
    setLoading(true);
    setError(null);
    setResults(null);
    try {
      const resp = await fetch("/api/v1/ai/query/translate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question: question.trim() }),
      });
      if (!resp.ok) {
        const body = await resp.json().catch(() => ({}));
        throw new Error(body.detail ?? `HTTP ${resp.status}`);
      }
      const data: TranslateResult = await resp.json();
      setTranslated(data);
      setDraftQuery(data.query);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Translation failed");
    } finally {
      setLoading(false);
    }
  }

  async function handleExecute() {
    if (!draftQuery || draftQuery.refused) return;
    setLoading(true);
    setError(null);
    try {
      const resp = await fetch("/api/v1/ai/query/execute", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(draftQuery),
      });
      if (!resp.ok) {
        const body = await resp.json().catch(() => ({}));
        throw new Error(body.detail ?? `HTTP ${resp.status}`);
      }
      setResults(await resp.json());
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Query execution failed");
    } finally {
      setLoading(false);
    }
  }

  function removeFilter(index: number) {
    if (!draftQuery) return;
    setDraftQuery({
      ...draftQuery,
      filters: draftQuery.filters.filter((_, i) => i !== index),
    });
  }

  return (
    <section className="card" style={{ marginBottom: "1rem", padding: "0.75rem 1rem" }}>
      <form
        onSubmit={handleTranslate}
        style={{ display: "flex", gap: "0.5rem", alignItems: "center", flexWrap: "wrap" }}
      >
        <label htmlFor="ask-nl-input" className="muted" style={{ fontWeight: 600 }}>
          Ask:
        </label>
        <input
          id="ask-nl-input"
          className="input"
          style={{ flex: "1 1 280px" }}
          placeholder='e.g. "TXT events last 12 hours" or "high severity alerts"'
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
        />
        <button type="submit" className="btn" disabled={loading || !question.trim()}>
          {loading ? "Translating..." : "Translate"}
        </button>
      </form>

      {error && (
        <p role="alert" style={{ color: "#f87171", margin: "0.5rem 0 0" }}>
          {error}
        </p>
      )}

      {translated && draftQuery && (
        <div
          style={{
            marginTop: "0.75rem",
            padding: "0.65rem",
            borderRadius: "6px",
            border: "1px solid var(--border, #334155)",
          }}
        >
          <div style={{ display: "flex", gap: "0.5rem", alignItems: "center", flexWrap: "wrap" }}>
            <span className={`badge ${translated.ai_generated ? "badge-warn" : "badge-ok"}`}>
              {translated.ai_generated ? "AI-generated query" : "Deterministic query"}
            </span>
            <span>{translated.restatement}</span>
          </div>

          {!draftQuery.refused && (
            <div
              style={{
                display: "flex",
                gap: "0.4rem",
                flexWrap: "wrap",
                marginTop: "0.5rem",
                alignItems: "center",
              }}
            >
              <span className="badge">entity: {draftQuery.entity}</span>
              <span className="badge">window: {draftQuery.time_range_hours}h</span>
              <span className="badge">limit: {draftQuery.limit}</span>
              {draftQuery.filters.map((f, idx) => (
                <span key={`${f.field}-${idx}`} className="badge">
                  {f.field} {f.operator}{" "}
                  {Array.isArray(f.value) ? f.value.join(",") : String(f.value)}{" "}
                  <button
                    type="button"
                    aria-label={`Remove filter ${f.field}`}
                    onClick={() => removeFilter(idx)}
                    style={{
                      background: "transparent",
                      border: "none",
                      color: "inherit",
                      cursor: "pointer",
                      padding: 0,
                    }}
                  >
                    ×
                  </button>
                </span>
              ))}
              <button type="button" className="btn" onClick={handleExecute} disabled={loading}>
                Confirm &amp; Run
              </button>
            </div>
          )}
        </div>
      )}

      {results && (
        <div style={{ marginTop: "0.75rem", overflowX: "auto" }}>
          <p className="muted" style={{ margin: "0 0 0.4rem" }}>
            Returned {results.count} {results.entity} row(s).
          </p>
          {results.rows.length > 0 && (
            <table className="table">
              <thead>
                <tr>
                  {Object.keys(results.rows[0]).map((k) => (
                    <th key={k}>{k}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {results.rows.slice(0, 20).map((row, idx) => (
                  <tr key={idx}>
                    {Object.values(row).map((val, cIdx) => (
                      <td key={cIdx}>
                        {typeof val === "object" ? JSON.stringify(val) : String(val ?? "")}
                      </td>
                    ))}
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
