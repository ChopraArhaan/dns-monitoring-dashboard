import { lazy, Suspense, useEffect, useState } from "react";
import { fetchHealth } from "./api";
import { AskBar } from "./components/AskBar";
import { QueryDetailModal } from "./components/QueryDetailModal";
import type { ActiveTab, DnsEventItem, HealthData, SearchFilters, ThemeMode } from "./types";

const AiAssistantPanel = lazy(() =>
  import("./components/AiAssistantPanel").then((m) => ({ default: m.AiAssistantPanel })),
);
const AlertsPanel = lazy(() =>
  import("./components/AlertsPanel").then((m) => ({ default: m.AlertsPanel })),
);
const DetectorsPanel = lazy(() =>
  import("./components/DetectorsPanel").then((m) => ({ default: m.DetectorsPanel })),
);
const DevicesPanel = lazy(() =>
  import("./components/DevicesPanel").then((m) => ({ default: m.DevicesPanel })),
);
const InvestigationPanel = lazy(() =>
  import("./components/InvestigationPanel").then((m) => ({ default: m.InvestigationPanel })),
);
const LiveStreamPanel = lazy(() =>
  import("./components/LiveStreamPanel").then((m) => ({ default: m.LiveStreamPanel })),
);
const OverviewPanel = lazy(() =>
  import("./components/OverviewPanel").then((m) => ({ default: m.OverviewPanel })),
);
const ResponsePanel = lazy(() =>
  import("./components/ResponsePanel").then((m) => ({ default: m.ResponsePanel })),
);
const SearchPanel = lazy(() =>
  import("./components/SearchPanel").then((m) => ({ default: m.SearchPanel })),
);
const ThreatIntelPanel = lazy(() =>
  import("./components/ThreatIntelPanel").then((m) => ({ default: m.ThreatIntelPanel })),
);

function readInitialFilters(): SearchFilters {
  const p = new URLSearchParams(window.location.search);
  return {
    client_ip: p.get("client_ip") ?? "",
    domain: p.get("domain") ?? "",
    domain_match: (p.get("domain_match") as SearchFilters["domain_match"]) ?? "prefix",
    qtype: p.get("qtype") ?? "",
    rcode: p.get("rcode") ?? "",
    min_latency_ms: p.get("min_latency_ms") ?? "",
    max_latency_ms: p.get("max_latency_ms") ?? "",
  };
}

function readInitialTab(): ActiveTab {
  const t = new URLSearchParams(window.location.search).get("tab");
  if (
    t === "live" ||
    t === "search" ||
    t === "alerts" ||
    t === "devices" ||
    t === "intel" ||
    t === "investigation" ||
    t === "response" ||
    t === "ai" ||
    t === "detectors"
  ) {
    return t;
  }
  return "overview";
}

export default function App() {
  const [health, setHealth] = useState<HealthData | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [tab, setTab] = useState<ActiveTab>(readInitialTab);
  const [filters, setFilters] = useState<SearchFilters>(readInitialFilters);
  const [selectedEvent, setSelectedEvent] = useState<DnsEventItem | null>(null);
  const [theme, setTheme] = useState<ThemeMode>(
    () => (localStorage.getItem("dns_theme") as ThemeMode) || "dark",
  );

  useEffect(() => {
    fetchHealth()
      .then(setHealth)
      .catch((err: unknown) =>
        setHealthError(err instanceof Error ? err.message : "API unreachable"),
      );
  }, []);

  useEffect(() => {
    localStorage.setItem("dns_theme", theme);
    const resolved =
      theme === "system"
        ? window.matchMedia("(prefers-color-scheme: light)").matches
          ? "light"
          : "dark"
        : theme;
    document.documentElement.setAttribute("data-theme", resolved);
  }, [theme]);

  useEffect(() => {
    const params = new URLSearchParams();
    params.set("tab", tab);
    if (filters.client_ip) params.set("client_ip", filters.client_ip);
    if (filters.domain) {
      params.set("domain", filters.domain);
      params.set("domain_match", filters.domain_match);
    }
    if (filters.qtype) params.set("qtype", filters.qtype);
    if (filters.rcode) params.set("rcode", filters.rcode);
    if (filters.min_latency_ms) params.set("min_latency_ms", filters.min_latency_ms);
    if (filters.max_latency_ms) params.set("max_latency_ms", filters.max_latency_ms);
    window.history.replaceState(null, "", `?${params.toString()}`);
  }, [tab, filters]);

  const handleDrillDown = (partial: Partial<SearchFilters>) => {
    setFilters({
      client_ip: partial.client_ip ?? "",
      domain: partial.domain ?? "",
      domain_match: partial.domain_match ?? "prefix",
      qtype: partial.qtype ?? "",
      rcode: partial.rcode ?? "",
      min_latency_ms: partial.min_latency_ms ?? "",
      max_latency_ms: partial.max_latency_ms ?? "",
    });
    setTab("search");
  };

  return (
    <main className="container">
      <header className="header">
        <div>
          <h1 style={{ margin: 0, fontSize: "1.45rem" }}>DNS Monitoring Dashboard</h1>
          <p className="muted" style={{ margin: "0.2rem 0 0" }}>
            Explainable DNS Threat-Detection Platform
          </p>
        </div>

        <div className="header-controls">
          <label htmlFor="theme-select" className="muted">
            Theme:
          </label>
          <select
            id="theme-select"
            className="select"
            value={theme}
            onChange={(e) => setTheme(e.target.value as ThemeMode)}
          >
            <option value="dark">Dark</option>
            <option value="light">Light</option>
            <option value="system">System</option>
          </select>

          {healthError ? (
            <span className="badge badge-error" role="alert">
              API Unreachable
            </span>
          ) : health ? (
            <span
              className={`badge ${health.status === "ok" ? "badge-ok" : "badge-error"}`}
              role="status"
            >
              API: {health.status.toUpperCase()} ({health.database})
            </span>
          ) : (
            <span className="badge badge-warn">Checking API...</span>
          )}
        </div>
      </header>

      <nav className="tabs" role="tablist" aria-label="Dashboard sections">
        <button
          type="button"
          role="tab"
          aria-selected={tab === "overview"}
          className="tab-btn"
          onClick={() => setTab("overview")}
        >
          Overview
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "alerts"}
          className="tab-btn"
          onClick={() => setTab("alerts")}
        >
          Alerts
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "devices"}
          className="tab-btn"
          onClick={() => setTab("devices")}
        >
          Devices
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "intel"}
          className="tab-btn"
          onClick={() => setTab("intel")}
        >
          Threat Intel
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "investigation"}
          className="tab-btn"
          onClick={() => setTab("investigation")}
        >
          Investigation
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "response"}
          className="tab-btn"
          onClick={() => setTab("response")}
        >
          Response
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "ai"}
          className="tab-btn"
          onClick={() => setTab("ai")}
        >
          AI Analyst
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "detectors"}
          className="tab-btn"
          onClick={() => setTab("detectors")}
        >
          Detectors
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "live"}
          className="tab-btn"
          onClick={() => setTab("live")}
        >
          Live Stream
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "search"}
          className="tab-btn"
          onClick={() => setTab("search")}
        >
          Search &amp; Export
        </button>
      </nav>

      <AskBar />

      <Suspense fallback={<div className="card muted">Loading panel…</div>}>
        {tab === "overview" && (
          <OverviewPanel onDrillDown={handleDrillDown} onOpenAlerts={() => setTab("alerts")} />
        )}
        {tab === "alerts" && <AlertsPanel onSelectEvent={setSelectedEvent} />}
        {tab === "devices" && <DevicesPanel />}
        {tab === "intel" && <ThreatIntelPanel />}
        {tab === "investigation" && <InvestigationPanel />}
        {tab === "response" && <ResponsePanel />}
        {tab === "ai" && <AiAssistantPanel />}
        {tab === "detectors" && <DetectorsPanel />}
        {tab === "live" && <LiveStreamPanel onSelectEvent={setSelectedEvent} />}
        {tab === "search" && (
          <SearchPanel
            filters={filters}
            onChangeFilters={setFilters}
            onSelectEvent={setSelectedEvent}
          />
        )}
      </Suspense>

      <QueryDetailModal event={selectedEvent} onClose={() => setSelectedEvent(null)} />
    </main>
  );
}
