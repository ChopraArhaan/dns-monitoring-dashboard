# Scaling Guide & Storage Roadmap

> **Honesty note:** Theoretical sizing figures below are engineering estimates, not load-test
> measurements on 10M/100M-row PostgreSQL datasets. See [benchmarks-v1.md](benchmarks-v1.md) for
> measured single-process Python CPU numbers.

## Sizing Estimates (Theoretical)
| Profile | Sustained QPS | CPU (API + DB) | RAM | Disk (30d raw + 180d rollups) |
|---------|---------------|----------------|-----|-------------------------------|
| Home lab / Small office | ≤ 50 QPS | 2 vCPU | 4 GB | ~20–40 GB SSD |
| Medium org | 50–500 QPS | 4–8 vCPU | 16 GB | ~150–300 GB NVMe |
| Large enterprise | 500–5,000 QPS | 16+ vCPU | 64 GB | 1–3 TB NVMe (TimescaleDB/ClickHouse) |

## When to Move Beyond Vanilla PostgreSQL
1. **Stay on PostgreSQL 16 (Tested):** Up to ~500 QPS with daily time partitions and retention pruning.
2. **TimescaleDB Compose Profile (`deploy/docker-compose.timescale.yml`, Untested in CI):** Consider at >500 QPS or >100M raw events for columnar compression (typically 8–15×) and continuous aggregates.
3. **ClickHouse (Design-Only — Not Implemented):** Consider for multi-tenant SaaS or >5,000 QPS sustained analytics workloads.
