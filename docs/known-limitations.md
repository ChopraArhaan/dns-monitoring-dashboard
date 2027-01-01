# Known Limitations

This document states honestly what `dns-monitoring-dashboard` does **not** do well, what has
**not** been tested at scale, and which architectural assumptions still apply.
Measured Linux CI numbers are recorded in [`docs/phase13b-measurements.md`](phase13b-measurements.md).

## Detection Limitations
- **Encrypted DNS blindness:** DoH (DNS-over-HTTPS) and DoT (DNS-over-TLS) payloads bypass UDP/TCP port 53 capture unless terminated by an internal resolver.
- **Synthetic evaluation:** ML DGA, beaconing, and correlation evaluations rely on seeded synthetic scenarios; real enterprise/home network traffic (NATed clients, shared SaaS CNAMEs, clock skew) is **not measured** and will increase false positives.
- **Timing-only beaconing:** Low-and-slow beacons without corroborating signals are capped at low severity (`<= 39`) by design.

## Scale & Model Gaps (Not Measured)
- **Real-traffic & public PCAP evaluation:** **Not measured** (no authorized captures supplied yet).
- **100M-row PostgreSQL & TimescaleDB compression profile:** **Not measured** (`10M` rows measured on `postgres:16-alpine` `AMD EPYC 7763`, `4 vCPU`, `15 GiB RAM`; Q5 overview query still spills `3,000 kB` external merge sort on default `work_mem`).
- **Larger LLM models (`7B+` / hosted):** **Not measured**. Only tiny `qwen2.5:0.5b` (`Q4_K_M`, CPU-only) was measured in CI (`46.30%` NL exact match — failed on `alerts`/`incidents`/`devices` — and `0/30` summaries passed grounding verification, triggering `100%` safe fallback).
- **PostgreSQL NL-query read-only role negative isolation (`#84`):** Pending open PR **#93**.

## Measured Caveats
- **In-process rate limiter:** `InProcessRateLimiter` does not share state across API replicas; deploy Redis or ingress rate limiting for HA. `docker-compose.yml` now exposes `API_RATE_LIMIT_PER_MINUTE` (default `240`).
- **Overview 5s TTL cache:** PostgreSQL `/analytics/overview` caches responses in-process for `5s` (cold refreshes hit `3.02s` max under `25` VUs in k6).
- **CSP `style-src 'unsafe-inline'`:** Retained in `frontend/nginx.conf` for React JSX inline `style={{...}}` attributes (`script-src 'self'` strictly forbids `unsafe-inline` and `unsafe-eval`).
- **mTLS client cert rejection body:** nginx returns standard HTML `400 Bad Request` (non-JSON) when a client certificate is missing.

## Architectural Assumptions
- **Site scoping vs. hard multi-tenancy:** Per ADR 0003, full PostgreSQL RLS multi-tenancy is deferred.
- **Python plugins are trusted code:** Plugins installed under `examples/plugins/` or entry points are **not sandboxed**.
