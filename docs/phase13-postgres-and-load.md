# Phase 13 PostgreSQL, Load & Security Scan Status

| Item | Artifact | Status |
|------|----------|--------|
| `#81` k6 API load test | `bench/load_k6.js` | Script ready; live load-test numbers **not measured** locally (no Docker/k6) |
| `#82` OWASP ZAP baseline scan | `.github/workflows/zap-baseline.yml` | Scheduled/manual workflow ready; live scan findings **not measured** until triggered in GitHub Actions |
| `#83` PostgreSQL leader election & failover | `api/tests/test_phase13_leader_pg.py` | **Runs automatically in CI** (`API (PostgreSQL Integration)`) against PostgreSQL 16 |
| `#84` PostgreSQL read-only NL role test | Open PR **#93** | Left to PR **#93** (not duplicated here) |
| 10M-row `EXPLAIN (ANALYZE, BUFFERS)` | `api/scripts/explain_10m.sql` | Script ready; **not measured** locally (no Postgres daemon) |
| Live Ollama model evaluation | `.github/workflows/ai-live-smoke.yml` | **Not measured** (Ollama daemon unavailable in this environment) |
