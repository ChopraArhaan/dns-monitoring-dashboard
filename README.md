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
| Async batched ingestion, retention & hourly/minute rollups | **Implemented** | PostgreSQL 16 + Alembic migrations `0001`–`0013` |
| Statistical & advanced detectors (NXDOMAIN, tunneling, ML DGA, fast-flux, typosquat/IDN, beaconing) | **Implemented** | Explainable finding schema + synthetic evals |
| Threat intel (RDAP/feeds/watchlist/hunting/STIX-TAXII) & reputation score | **Implemented** | SSRF-guarded outbound HTTP |
| Investigation graph, passive DNS, time-travel & attack-chain correlator | **Implemented** | Pinned MITRE ATT&CK v16.1 |
| Response: notifications, blocklist exports (6 formats), honeytokens, SIEM/CEF & reports | **Implemented** | `NEVER_BLOCK_DOMAINS` + approval lifecycle |
| Safe AI Analyst (NL-to-DSL translator, grounded summaries, digests, 68-test safety suite) | **Implemented** | Off by default; live Ollama eval **not measured** |
| Auth (Argon2id, JWT/refresh reuse detection, TOTP 2FA, OIDC/PKCE, RBAC, hash-chained audit) | **Implemented** | `>=96%` coverage on `app.auth`; 111-route inventory |
| Multi-sensor registry (hashed keys, spoof/replay/skew guards) & worker leader election | **Implemented** | Postgres advisory lock + fencing token |
| Plugin SDK + 15 community YAML detection rules | **Experimental** | PR #73; Python plugins are trusted (not sandboxed) |
| TimescaleDB compression profile | **Experimental** | Compose profile provided; untested in CI |
| ClickHouse backend / hard multi-tenancy (RLS) | **Planned** | Design-only (see `docs/scaling-guide.md` & ADR 0003) |

## Quickstart
```bash
cp .env.example .env
# Generate strong secrets:
python -m app.cli init-secrets
docker compose up -d --build
```
See `docs/deployment-hardening.md` for first-run admin bootstrap, TLS, and multi-sensor enrollment,
and `docs/known-limitations.md` for honest caveats.

## Measured CPU Microbenchmarks
Reproducible local suite (`bench/run_benchmarks.py`, Python 3.11.0, Windows 10, Intel64):
- Rotating Bloom Filter: **157,012.1 ops/s**
- Alert Correlator: **2,961.7 alerts/s**
- NL Grammar Fallback: **79,049.8 q/s**
- AI Grounding Verifier: **61,468.4 checks/s**

PostgreSQL 10M/100M-row `EXPLAIN` and k6 load tests are **not measured** locally.

## Security
See [SECURITY.md](SECURITY.md) for supported versions, reporting channel, and response timeline.
