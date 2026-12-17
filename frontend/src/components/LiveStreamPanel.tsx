import { useEffect, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { API_URL } from "../api";
import type { DnsEventItem } from "../types";

interface Props {
  onSelectEvent: (ev: DnsEventItem) => void;
}

const MAX_BUFFER = 10_000;

export function LiveStreamPanel({ onSelectEvent }: Props) {
  const [events, setEvents] = useState<DnsEventItem[]>([]);
  const [paused, setPaused] = useState<boolean>(false);
  const [status, setStatus] = useState<"connecting" | "connected" | "reconnecting">("connecting");
  const [overflowDropped, setOverflowDropped] = useState<number>(0);

  const [clientFilter, setClientFilter] = useState<string>("");
  const [domainFilter, setDomainFilter] = useState<string>("");
  const [qtypeFilter, setQtypeFilter] = useState<string>("");
  const [rcodeFilter, setRcodeFilter] = useState<string>("");

  const pausedRef = useRef(paused);
  pausedRef.current = paused;

  const parentRef = useRef<HTMLDivElement | null>(null);
  const virtualizer = useVirtualizer({
    count: events.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 36,
    overscan: 12,
  });

  useEffect(() => {
    let es: EventSource | null = null;
    let retryTimer: number | null = null;
    let retryAttempt = 0;
    let disposed = false;

    const connect = () => {
      if (disposed) return;
      const params = new URLSearchParams();
      if (clientFilter.trim()) params.set("client_ip", clientFilter.trim());
      if (domainFilter.trim()) params.set("domain", domainFilter.trim());
      if (qtypeFilter.trim()) params.set("qtype", qtypeFilter.trim());
      if (rcodeFilter.trim()) params.set("rcode", rcodeFilter.trim());

      const url = `${API_URL}/api/v1/stream/events?${params.toString()}`;
      setStatus(retryAttempt === 0 ? "connecting" : "reconnecting");
      es = new EventSource(url);

      es.onopen = () => {
        retryAttempt = 0;
        setStatus("connected");
      };

      es.addEventListener("dns_event", (msg) => {
        if (pausedRef.current) return;
        try {
          const parsed = JSON.parse((msg as MessageEvent<string>).data) as DnsEventItem;
          setEvents((prev) => {
            const next = [parsed, ...prev];
            return next.length > MAX_BUFFER ? next.slice(0, MAX_BUFFER) : next;
          });
        } catch {
          // Ignore malformed SSE payload
        }
      });

      es.addEventListener("buffer_overflow", (msg) => {
        try {
          const data = JSON.parse((msg as MessageEvent<string>).data) as { dropped: number };
          setOverflowDropped(data.dropped);
        } catch {
          // Ignore
        }
      });

      es.onerror = () => {
        es?.close();
        if (disposed) return;
        retryAttempt += 1;
        setStatus("reconnecting");
        const delayMs = Math.min(1000 * 2 ** (retryAttempt - 1), 15000);
        retryTimer = window.setTimeout(connect, delayMs);
      };
    };

    connect();
    return () => {
      disposed = true;
      es?.close();
      if (retryTimer !== null) window.clearTimeout(retryTimer);
    };
  }, [clientFilter, domainFilter, qtypeFilter, rcodeFilter]);

  return (
    <section aria-label="Live DNS stream">
      <div className="card">
        <div className="toolbar">
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => setPaused((p) => !p)}
            aria-pressed={paused}
          >
            {paused ? "Resume Stream" : "Pause Stream"}
          </button>
          <button type="button" className="btn" onClick={() => setEvents([])}>
            Clear ({events.length})
          </button>

          <span
            className={`badge ${status === "connected" ? "badge-ok" : "badge-warn"}`}
            role="status"
          >
            {status === "connected"
              ? "SSE Connected"
              : status === "connecting"
                ? "Connecting..."
                : "Reconnecting..."}
          </span>

          {overflowDropped > 0 && (
            <span className="badge badge-error" role="alert">
              Buffer overflow: {overflowDropped} dropped
            </span>
          )}
        </div>

        <div className="toolbar">
          <input
            aria-label="Filter stream by client IP"
            className="input"
            placeholder="Client IP"
            value={clientFilter}
            onChange={(e) => setClientFilter(e.target.value)}
          />
          <input
            aria-label="Filter stream by domain"
            className="input"
            placeholder="Domain substring"
            value={domainFilter}
            onChange={(e) => setDomainFilter(e.target.value)}
          />
          <input
            aria-label="Filter stream by query type"
            className="input"
            placeholder="QType (e.g. A, TXT)"
            value={qtypeFilter}
            onChange={(e) => setQtypeFilter(e.target.value)}
          />
          <input
            aria-label="Filter stream by RCODE"
            className="input"
            placeholder="RCODE (e.g. NXDOMAIN)"
            value={rcodeFilter}
            onChange={(e) => setRcodeFilter(e.target.value)}
          />
        </div>

        <div
          className="virtual-row"
          style={{ fontWeight: 700, background: "var(--surface-alt)", height: 34 }}
        >
          <span>Timestamp</span>
          <span>Client</span>
          <span>Domain</span>
          <span>Type</span>
          <span>RCODE</span>
          <span className="hide-tablet">Latency</span>
          <span className="hide-tablet">Status</span>
        </div>

        <div ref={parentRef} className="virtual-scroll" aria-label="Live query rows">
          {events.length === 0 ? (
            <p className="muted" style={{ padding: "1rem" }}>
              Waiting for live DNS events... (run <code>sensor simulate --profile demo</code>)
            </p>
          ) : (
            <div style={{ height: `${virtualizer.getTotalSize()}px`, position: "relative" }}>
              {virtualizer.getVirtualItems().map((vRow) => {
                const ev = events[vRow.index];
                return (
                  <div
                    key={`${ev.event_id}-${vRow.index}`}
                    className="virtual-row"
                    role="button"
                    tabIndex={0}
                    onClick={() => onSelectEvent(ev)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") onSelectEvent(ev);
                    }}
                    style={{
                      position: "absolute",
                      top: 0,
                      left: 0,
                      width: "100%",
                      height: `${vRow.size}px`,
                      transform: `translateY(${vRow.start}px)`,
                    }}
                  >
                    <span>{new Date(ev.timestamp).toLocaleTimeString()}</span>
                    <span>{ev.client_ip}</span>
                    <span
                      style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                    >
                      {ev.qname_norm || ev.qname}
                    </span>
                    <span>{ev.qtype}</span>
                    <span>{ev.rcode}</span>
                    <span className="hide-tablet">
                      {ev.latency_ms !== null ? `${ev.latency_ms}ms` : "—"}
                    </span>
                    <span className="hide-tablet">{ev.status}</span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
