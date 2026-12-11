# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added (Phase 2)
- Hardened UDP/TCP port 53 DNS parser with bounds checking, compression pointer loop protection, TCP stream reassembly, EDNS0/flags extraction, IDNA domain normalization, and TTL-bounded query/response pairing (`#9`).
- Hypothesis fuzz tests and malformed DNS packet corpus (`#9`).
- `dns-sensor` CLI (`replay`, `simulate`, `scenario`, `live`), deterministic traffic profiles (`normal`, `noisy`, `demo`), safe lab scenario generators (`tunneling`, `dga`, `nxdomain`, `beaconing`), and committed sample PCAP fixtures (`#10`).
- Authenticated, gzipped NDJSON ingestion endpoint (`POST /api/v1/ingest/events`), bounded `asyncio.Queue` with backpressure, sensor-side exponential backoff + local disk spool recovery, `/metrics` (Prometheus), and `/api/pipeline/status` (`#11`).
- Native PostgreSQL range-partitioned `dns_events` migration (`0002`), composite dashboard indexes, `dns_rollups_1m` / `dns_rollups_1h` rollup tables, and partition/retention maintenance jobs (`#12`).
- ADRs and docs: `docs/adr/0001-ingestion-queue-architecture.md`, `docs/sensor-capabilities.md`, `docs/indexes-explain.md`, `docs/benchmarks.md`, and CI Docker Compose smoke test.

### Added (Phase 1)
- Monorepo layout (`sensor/`, `api/`, `frontend/`, `docs/`, `deploy/`) preserving git history (`#4`).
- `.gitignore` and `.env.example` documenting all environment variables (`#4`).
- `sensor/` Python package skeleton with `SensorSettings` (`#4`).
- `api/` FastAPI application with `/health`, `/version`, and `pydantic-settings` (`#4`).
- `frontend/` Vite + React + TypeScript dashboard calling `/health` (`#4`).
- Multi-stage, non-root Dockerfiles and `docker-compose.yml` + `docker-compose.dev.yml` (`#5`).
- SQLAlchemy 2.x models (`clients`, `dns_events`, `alerts`), initial Alembic migration, and `pytest` suite (`#6`).
- GitHub Actions CI (`ruff`, `black`, `mypy`, `pytest`, `eslint`, `prettier`, Vite build, Docker build), CodeQL, Dependabot, and `.pre-commit-config.yaml` (`#7`).
- Rewritten `README.md` with Mermaid architecture diagram, quickstart, and authorized-use notice (`#8`).
