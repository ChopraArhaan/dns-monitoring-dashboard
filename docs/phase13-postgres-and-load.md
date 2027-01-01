# Phase 13 PostgreSQL, Load & Security Scan Status

Full results, hardware specs, software versions, run IDs, and caveats are published in
[`docs/phase13b-measurements.md`](phase13b-measurements.md).

| Item | Artifact / Workflow | Status |
|------|---------------------|--------|
| `#81` k6 API load test | `bench/load_k6_realistic.js`, run `53158316448` | **Measured (before/after)** — `36.58 → 103.32 req/s`, p95 `1.10s → 35.43ms`, `0.00%` error rate (`100k` rows, `25` VUs) |
| `#82` OWASP ZAP baseline scan | `.github/workflows/zap-baseline.yml`, run `53135037889` | **Measured & triaged** — API `0 FAIL / 1 WARN / 67 PASS`; Frontend `0 FAIL / 10 → 4 WARN / 58 → 64 PASS` |
| `#83` PostgreSQL leader election & failover | `api/tests/test_phase13_leader_pg.py`, run `53171957925` | **Measured in Compose CI** — `1` alert (no dupes), **`298.6 ms`** failover on `docker kill` |
| `#84` PostgreSQL read-only NL role test | Open PR **#93** | Pending PR **#93** (not duplicated here) |
| 10M-row `EXPLAIN (ANALYZE, BUFFERS)` | `api/scripts/seed_10m.sql` + `0014`, run `53158316448` | **Measured (before/after)** — Q4 `365.62 → 19.47 ms` (`18.8×`), Q5 `201.35 → 117.49 ms` (`1.71×`) |
| 2-sensor revocation, spoof & mTLS | Run `53171957925` (`ha-and-multisensor-results`) | **Measured** — dual `202`, spoof `403`, revoked `401`, mTLS valid `202` / missing `400` |
| 2,000-node clustered graph FPS & axe | Run `53183279989` (`graph-2000-bench`) | **Measured** — `971 ms` render, **`55.06 FPS`**, `0` axe violations (`40` passes) |
| Live Ollama model evaluation (`qwen2.5:0.5b`) | `api/scripts/eval_ollama_real.py`, run `53130042721` | **Measured** — NL `46.30%` exact match (`100%` refusal precision); summaries `0/30` accepted (`29/30` rejected by verifier, `1/30` JSON error; `100%` safe fallback) |
| Real-traffic / public PCAP eval | `dnsdash validate`, `eval_public_pcaps.py` | **Not measured** (no authorized captures provided) |
