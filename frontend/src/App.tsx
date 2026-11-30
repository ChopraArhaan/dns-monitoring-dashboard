import { useEffect, useState } from "react";

interface HealthData {
  status: "ok" | "degraded";
  database: "connected" | "error";
  service: string;
  version: string;
}

const API_URL = import.meta.env.VITE_API_URL ?? "http://localhost:8000";

export default function App() {
  const [health, setHealth] = useState<HealthData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(true);

  useEffect(() => {
    let active = true;
    fetch(`${API_URL}/health`)
      .then(async (res) => {
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        return (await res.json()) as HealthData;
      })
      .then((data) => {
        if (active) {
          setHealth(data);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (active) {
          setError(err instanceof Error ? err.message : "Failed to reach API");
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, []);

  return (
    <main className="container">
      <header className="header">
        <div>
          <h1 style={{ margin: 0 }}>DNS Monitoring Dashboard</h1>
          <p className="muted" style={{ margin: "0.25rem 0 0" }}>
            Explainable DNS Threat-Detection Platform
          </p>
        </div>
        {loading ? (
          <span className="badge badge-loading">Checking API...</span>
        ) : error ? (
          <span className="badge badge-error">API Unreachable</span>
        ) : (
          <span className={`badge ${health?.status === "ok" ? "badge-ok" : "badge-error"}`}>
            API: {health?.status.toUpperCase()}
          </span>
        )}
      </header>

      <section className="card">
        <h2 style={{ marginTop: 0 }}>Platform Health</h2>
        {loading && <p className="muted">Connecting to {API_URL}/health...</p>}
        {error && (
          <p role="alert" style={{ color: "#fca5a5" }}>
            Could not reach backend API ({API_URL}/health): {error}
          </p>
        )}
        {health && (
          <div className="grid">
            <div>
              <div className="muted">Service</div>
              <strong>{health.service}</strong>
            </div>
            <div>
              <div className="muted">Version</div>
              <strong>{health.version}</strong>
            </div>
            <div>
              <div className="muted">Database</div>
              <strong>{health.database}</strong>
            </div>
            <div>
              <div className="muted">Overall Status</div>
              <strong>{health.status}</strong>
            </div>
          </div>
        )}
      </section>

      <section className="card">
        <h2 style={{ marginTop: 0 }}>Phase 1 Foundation</h2>
        <p className="muted">
          Monorepo scaffold active. Live DNS ingestion, real-time query streams, and threat
          detectors will roll out in Phases 2–12.
        </p>
      </section>
    </main>
  );
}
