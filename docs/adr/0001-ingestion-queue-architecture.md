# ADR 0001: Async Ingestion Queue Architecture (`asyncio.Queue` vs. Redis Streams)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Issue:** `#11`

## Context

The DNS sensor (`sensor/`) produces parsed query/response events in bursts (live capture, high-speed PCAP replay, or synthetic simulation). Writing one database transaction per DNS packet would saturate PostgreSQL connections and drop packets under load. We need a decoupled, backpressure-aware ingestion pipeline between `sensor/` and PostgreSQL.

## Options Considered

### Option A: Redis Streams (`sensor -> api -> Redis Streams -> worker -> PostgreSQL`)
- **Pros:** Durable across `api` restarts, supports multi-consumer groups and horizontal scaling across multiple `api` replicas.
- **Cons:** Adds an extra stateful service (Redis) to Docker Compose, memory/persistence tuning, and network hops even for single-node homelab/lab deployments.

### Option B: Bounded `asyncio.Queue` in `api/` + Local Disk Spool in `sensor/`
- **Pros:** Zero external broker dependency; ultra-low latency in-process handoff; bounded memory (`INGEST_QUEUE_MAXSIZE`); combined with a sensor-side disk spool (`SENSOR_SPOOL_DIR`), no events are lost if the `api` container restarts or goes down mid-run.
- **Cons:** Single-process queue per `api` instance; horizontal scaling of `api` workers later would require adding Redis Streams or Kafka.

## Decision

Choose **Option B (`asyncio.Queue` + batch worker in `api/` + compressed NDJSON & disk spool in `sensor/`)** for Phase 2.

- `sensor/` batches events, sends gzip-compressed NDJSON over HTTP (`POST /api/v1/ingest/events`) with `X-API-Key` authentication and deterministic `event_id` idempotency keys, and falls back to a local disk spool with exponential backoff when the API is unreachable.
- `api/` enqueues validated events into a bounded `asyncio.Queue`, exposes drop/lag/depth metrics at `/metrics` and `/api/pipeline/status`, and flushes batches to PostgreSQL using bulk `INSERT ... ON CONFLICT DO NOTHING`.

## Consequences

- Keeps `docker-compose.yml` lean (4 services: `postgres`, `api`, `sensor`, `frontend`).
- Guarantees zero event loss during API downtime via sensor disk spooling + idempotent bulk inserts.
- Can be swapped to Redis Streams in a future multi-node phase without changing the sensor HTTP contract.
