import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "./App";

const mockOverview = {
  range: "1h",
  interval: "1m",
  total_queries: 42,
  unique_clients: 3,
  unique_domains: 10,
  nxdomain_count: 2,
  nxdomain_rate: 4.76,
  p50_latency_ms: 11.2,
  p95_latency_ms: 29.8,
  p99_latency_ms: 41.0,
  top_domains: [{ key: "github.com", count: 15 }],
  top_clients: [{ key: "192.168.1.10", count: 25 }],
  top_tlds: [{ key: "com", count: 40 }],
  qtype_distribution: [{ key: "A", count: 35 }],
  rcode_distribution: [{ key: "NOERROR", count: 40 }],
  series: [],
  geo_available: false,
  geo_asn: [],
};

const mockPipeline = {
  queue_depth: 0,
  queue_maxsize: 10000,
  received: 42,
  parsed: 42,
  dropped: 0,
  inserted: 42,
  deduplicated: 0,
  errors: 0,
  lag_seconds: 0.1,
};

describe("App", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders overview KPIs, honest Geo empty state, and theme switcher", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/health")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              status: "ok",
              database: "connected",
              service: "dns-monitoring-dashboard",
              version: "0.1.0",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.includes("/api/v1/analytics/overview")) {
        return Promise.resolve(new Response(JSON.stringify(mockOverview), { status: 200 }));
      }
      if (url.includes("/api/pipeline/status")) {
        return Promise.resolve(new Response(JSON.stringify(mockPipeline), { status: 200 }));
      }
      if (url.includes("/api/v1/views")) {
        return Promise.resolve(new Response(JSON.stringify([]), { status: 200 }));
      }
      return Promise.resolve(
        new Response(JSON.stringify({ items: [], total: 0, limit: 25, offset: 0 }), {
          status: 200,
        }),
      );
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("API: OK (connected)")).toBeInTheDocument();
    });
    expect(await screen.findByText("42")).toBeInTheDocument();
    expect(screen.getByText(/Geo\/ASN providers arrive in Phase 7/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Theme:"), { target: { value: "light" } });
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
  });

  it("drills down from top domain to Search & Export tab", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/health")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              status: "ok",
              database: "connected",
              service: "dns-monitoring-dashboard",
              version: "0.1.0",
            }),
            { status: 200 },
          ),
        );
      }
      if (url.includes("/api/v1/analytics/overview")) {
        return Promise.resolve(new Response(JSON.stringify(mockOverview), { status: 200 }));
      }
      if (url.includes("/api/pipeline/status")) {
        return Promise.resolve(new Response(JSON.stringify(mockPipeline), { status: 200 }));
      }
      if (url.includes("/api/v1/views")) {
        return Promise.resolve(new Response(JSON.stringify([]), { status: 200 }));
      }
      if (url.includes("/api/v1/views")) {
        return Promise.resolve(new Response(JSON.stringify([]), { status: 200 }));
      }
      return Promise.resolve(
        new Response(JSON.stringify({ items: [], total: 0, limit: 25, offset: 0 }), {
          status: 200,
        }),
      );
    });

    render(<App />);
    const domainBtn = await screen.findByText("github.com", {}, { timeout: 3000 });
    fireEvent.click(domainBtn);

    await waitFor(
      () => {
        expect(screen.getByLabelText("Domain filter")).toHaveValue("github.com");
      },
      { timeout: 3000 },
    );
  });

  it("syncs filters from URL search params and handles SSE reconnect/backoff", async () => {
    window.history.replaceState(null, "", "?tab=search&domain=evil.example&rcode=NXDOMAIN");
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/health")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              status: "ok",
              database: "connected",
              service: "dns-monitoring-dashboard",
              version: "0.1.0",
            }),
            { status: 200 },
          ),
        );
      }
      if (url.includes("/api/v1/views")) {
        return Promise.resolve(new Response(JSON.stringify([]), { status: 200 }));
      }
      return Promise.resolve(
        new Response(JSON.stringify({ items: [], total: 0, limit: 25, offset: 0 }), {
          status: 200,
        }),
      );
    });

    class MockEventSource {
      static instances: MockEventSource[] = [];
      onopen: (() => void) | null = null;
      onerror: (() => void) | null = null;
      close = vi.fn();
      addEventListener = vi.fn();
      constructor(public url: string) {
        MockEventSource.instances.push(this);
      }
    }
    vi.stubGlobal("EventSource", MockEventSource);

    render(<App />);
    await waitFor(() => {
      expect(screen.getByLabelText("Domain filter")).toHaveValue("evil.example");
      expect(screen.getByLabelText("RCODE filter")).toHaveValue("NXDOMAIN");
    });

    fireEvent.click(screen.getByRole("tab", { name: "Live Stream" }));
    await waitFor(() => {
      expect(MockEventSource.instances.length).toBeGreaterThanOrEqual(1);
    });
    const es = MockEventSource.instances[0];
    es.onerror?.();
    await waitFor(() => {
      expect(screen.getByText("Reconnecting...")).toBeInTheDocument();
    });
    vi.unstubAllGlobals();
  });
});
