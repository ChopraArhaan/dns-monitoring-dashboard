# Benchmark Report (Reproducible Local Suite)

- **Date:** `2026-12-28T05:53:12.383134+00:00`
- **Python:** `3.11.0`
- **Platform:** `Windows-10-10.0.26300-SP0`
- **CPU:** `Intel64 Family 6 Model 183 Stepping 1, GenuineIntel`

> **Caveat:** These are single-process Python CPU microbenchmarks (fixed seed).
> PostgreSQL 10M/100M row `EXPLAIN (ANALYZE, BUFFERS)` and k6 load tests are **not measured**
> in this environment (no Docker/PostgreSQL daemon running on this Windows host).

| Benchmark | Workload | Elapsed (s) | Throughput |
|-----------|----------|-------------|------------|
| Rotating Bloom Filter | 50,000 inserts | 0.3184 | **157,012.1 ops/s** |
| Alert Correlator | 400 alerts -> 1 incidents | 0.1351 | **2,961.7 alerts/s** |
| NL Grammar Fallback | 5,000 queries | 0.0633 | **79,049.8 q/s** |
| AI Grounding Verifier | 5,000 checks | 0.0813 | **61,468.4 checks/s** |
