# DNS Monitoring & Threat Detection Dashboard

An open-source, explainable DNS monitoring, threat-detection, and investigation platform with
role-based access control, multi-sensor ingest, safe AI-assisted analysis, and declarative YAML rules.

> **Split Licensing:** `api/`, `frontend/`, and `docs/` are licensed under **Apache-2.0**.
> `sensor/` is licensed under **GPL-2.0-only** because it uses Scapy (`GPL-2.0-only`).
> See `LICENSE.md` (PR #75).

## Feature Status (Honest Overview)
| Feature | Status | Notes |
|---------|--------|-------|
| DNS capture sensor (Scapy UDP/TCP 53 + PCAP replay) | **Implemented** | `sensor/` (`GPL-2.0-only`) |
| Async batched ingestion, retention & hourly/minute rollups | **Implemented** | PostgreSQL 16 + Alembic migrations `0001`–`0014` |
| Statistical & advanced detectors (NXDOMAIN, tunneling, ML DGA, fast-flux, typosquat/IDN, beaconing) | **Implemented** | Explainable finding schema; **synthetic evals only** (real traffic **not measured**) |
| Threat intel (RDAP/feeds/watchlist/hunting/STIX-TAXII) & reputation score | **Implemented** | SSRF-guarded outbound HTTP |
| Interactive relationship graph, passive DNS, time-travel & attack-chain correlator | **Implemented** | Lazy Cytoscape.js clustered layout (`55.06 FPS` @ 2k nodes, `0` axe violations) + accessible table view |
| Response: notifications, blocklist exports (6 formats), honeytokens, SIEM/CEF & reports | **Implemented** | `NEVER_BLOCK_DOMAINS` + approval lifecycle |
| Safe AI Analyst (NL-to-DSL translator, grounded summaries, digests, 68-test safety suite) | **Implemented** | Off by default; `qwen2.5:0.5b` CI eval measured (`46.3%` NL, `0/30` summaries grounded, `100%` safe fallback); `7B+` models **not measured** |
| Auth (Argon2id, JWT/refresh reuse detection, TOTP 2FA, OIDC/PKCE, RBAC, hash-chained audit) | **Implemented** | `>=96%` coverage on `app.auth`; 111-route inventory |
| Multi-sensor registry (hashed keys, spoof/revocation/mTLS) & worker leader election | **Implemented** | Verified in 2-replica Compose CI (`298.6 ms` failover, spoof `403`, revoked `401`, mTLS `202`/`400`) |
| Plugin SDK + 15 community YAML detection rules | **Experimental** | Python plugins are trusted (not sandboxed) |
| TimescaleDB compression profile | **Experimental** | Compose profile provided; **not measured** |
| ClickHouse backend / hard multi-tenancy (RLS) | **Planned** | Design-only (see `docs/scaling-guide.md` & ADR 0003) |

## Quickstart
```bash
cp .env.example .env
# Generate strong secrets:
python -m app.cli init-secrets
docker compose up -d --build
```
See `docs/deployment-hardening.md` for first-run admin bootstrap, TLS, and multi-sensor enrollment,
and [`docs/known-limitations.md`](docs/known-limitations.md) for honest caveats.

## Measured Linux CI Benchmarks (2027-01-01)
Full hardware, software versions, run IDs, and caveats: [`docs/phase13b-measurements.md`](docs/phase13b-measurements.md).

- **10M-row PostgreSQL 16.16 `EXPLAIN` (`AMD EPYC 7763`, 4 vCPU, 15 GiB RAM, before/after `0014`):**
  - 7d `client_ip` drill-down `GROUP BY qname_norm`: `365.62 ms` → **`19.47 ms`** (**`18.8×` faster**, Index-Only Scan)
  - 1h overview aggregates: `201.35 ms` → **`117.49 ms`** (**`1.71×` faster**)
- **k6 mixed API load (`Intel Xeon 8573C`, 100k rows, 25 VUs, `0.00%` error rate, before/after fixes):**
  - Throughput: `36.58 req/s` → **`103.32 req/s`** (**`2.82×`**)
  - Latency avg / p95: `268.95 / 1,100 ms` → **`29.80 / 35.43 ms`** (**`9.0× / 31.0×` faster**)
- **2-replica Compose leader failover & multi-sensor mTLS:** **`298.6 ms`** failover, `1` alert (zero dupes), spoof `403`, revoked `401`, mTLS valid `202` / missing `400`.
- **ZAP Baseline (`API` + hardened `Frontend`):** API `0 FAIL / 1 WARN / 67 PASS`; Frontend `0 FAIL / 10 → 4 WARN / 58 → 64 PASS`.
- **2,000-node clustered graph (Chromium):** `971 ms` render, **`55.06 FPS`**, `0` axe violations (`40` passes).
- **Vite 6 vs. Vite 8 (Linux, `Node v22.24.0`, cleared caches, 3-run median):** `5.761 s` → **`2.847 s`** (**`2.02×` faster**).
- **Ollama `qwen2.5:0.5b` (CPU-only, `Q4_K_M`):** NL exact match `25/54` (`46.30%`), refusal precision `100.00%`; summaries `0/30` accepted (`29/30` rejected by verifier, `1/30` JSON error; `100%` safe fallback).

Real-traffic/public PCAP accuracy, `100M`-row PostgreSQL plans, and `7B+` LLM evaluations remain **not measured**.

## Measured CPU Microbenchmarks
Reproducible local suite (`bench/run_benchmarks.py`, Python 3.11.0, Windows 10, Intel64):
- Rotating Bloom Filter: **157,012.1 ops/s**
- Alert Correlator: **2,961.7 alerts/s**
- NL Grammar Fallback: **79,049.8 q/s**
- AI Grounding Verifier: **61,468.4 checks/s**

## Security
See [SECURITY.md](SECURITY.md) for supported versions, reporting channel, and response timeline.
