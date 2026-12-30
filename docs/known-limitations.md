# Known Limitations

This document states honestly what `dns-monitoring-dashboard` v1.0.0-rc.1 does **not** do well,
what has **not** been tested at scale, and which architectural assumptions still apply.

## Detection Limitations
- **Encrypted DNS blindness:** DoH (DNS-over-HTTPS) and DoT (DNS-over-TLS) payloads bypass UDP/TCP port 53 capture unless terminated by an internal resolver.
- **Synthetic evaluation:** ML DGA, beaconing, and correlation evaluations rely on seeded synthetic scenarios; real enterprise traffic (NATed clients, shared SaaS CNAMEs, clock skew) will reduce precision and increase false positives.
- **Timing-only beaconing:** Low-and-slow beacons without corroborating signals are capped at low severity (`<= 39`) by design.

## Scale & Environment Gaps (Not Measured Locally)
- **10M/100M-row PostgreSQL `EXPLAIN (ANALYZE, BUFFERS)`:** **Not measured** in this environment; partition pruning and indexes are verified on CI PostgreSQL integration scale only.
- **k6/Locust API load tests:** **Not measured** on production-sized hardware.
- **Live Ollama / third-party LLM evaluation:** **Not measured** (mock/grammar numbers verify schema & grounding code paths only).
- **Live 2-replica Docker Compose failover & mTLS test:** Unit-tested via `InMemoryLeaseLock`; multi-container Compose test pending Linux CI / staging.
- **ZAP baseline scan:** Not executed locally (no Docker daemon).

## Architectural Assumptions
- **In-process rate limiter:** `InProcessRateLimiter` does not share state across API replicas; deploy Redis or ingress rate limiting for HA.
- **Site scoping vs. hard multi-tenancy:** Per ADR 0003, full PostgreSQL RLS multi-tenancy is deferred.
- **Python plugins are trusted code:** Plugins installed under `examples/plugins/` or entry points are **not sandboxed**.
- **Interactive relationship graph UI (`#29`, reopened):** Only the server-side bounded neighbor API and accessible table/HTML fallback exist in `InvestigationPanel.tsx`; an interactive canvas/WebGL graph (Cytoscape.js or Sigma.js, React 19 compatible, ~2,000 nodes) is planned post-RC.
