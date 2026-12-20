# Ingestion & Parsing Benchmarks (`docs/benchmarks.md`)

Measured on **2026-12-11** on the development machine.

## Environment & Hardware

- **OS:** Windows 10
- **CPU:** Intel64 Family 6 Model 183 Stepping 1 (GenuineIntel)
- **Python:** 3.11.0
- **Storage (End-to-End):** In-memory SQLite (`sqlite+aiosqlite:///:memory:`) via FastAPI `ASGITransport` (no Docker/PostgreSQL daemon running on host during benchmark).

## Results

| Benchmark | DB / Backend | Hardware | Workload | Elapsed Time | Sustained Throughput |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **Parse + Pair (Wire DNS)** | In-memory (no DB) | Windows 10, Intel64 Family 6 Model 183 Stepping 1, Python 3.11.0 | 5,000 query/response pairs (10,000 packets) | `0.119s` | **41,987.1 events/sec** (`83,974.1 packets/sec`) |
| **End-to-End Ingestion** | In-memory SQLite (`sqlite+aiosqlite:///:memory:`) via FastAPI `ASGITransport` | Windows 10, Intel64 Family 6 Model 183 Stepping 1, Python 3.11.0 | 2,000 events (4×500 gzipped NDJSON batches → FastAPI → `asyncio.Queue` → bulk insert + client upsert) | `0.533s` | **3,753.1 events/sec** |
| **Detection Engine v1 (All 7 Detectors)** | In-memory (no DB) | Windows 10, Intel64 Family 6 Model 183 Stepping 1, Python 3.11.0 | 5,000 events evaluated through `DetectorRegistry.evaluate_event` (`detection_rules.yaml`) | `0.075s` | **66,685.8 events/sec** (`15.00 µs/event`) |
| **DetectionWorker End-to-End (with DB dedup)** | In-memory SQLite (`sqlite+aiosqlite:///:memory:`) | Windows 10, Intel64 Family 6 Model 183 Stepping 1, Python 3.11.0 | 500 events through `DetectionWorker.process_one()` including async DB dedup queries (`created=2`, `dedup=98`) | `0.257s` | **1,945.3 events/sec** |
| **Device Profile Update** | In-memory SQLite (`sqlite+aiosqlite:///:memory:`) | Windows 10, Intel64 Family 6 Model 183 Stepping 1, Python 3.11.0 | 500 events through `update_device_profile()` (`CompactBloomFilter`: 512 B raw / 684 B b64 per device ≈ **500 KB per 1,000 devices**) | `1.375s` | **363.7 updates/sec** (`2.75 ms/event`) |

## Methodology

1. **Parse + Pair:** `parse_dns_payload` + `DnsPairer.process()` in `sensor/` over pre-serialized DNS query and response frames.
2. **End-to-End:** `AsyncClient` posting `Content-Encoding: gzip` NDJSON batches to `POST /api/v1/ingest/events`, drained by `IngestionService.flush_once()` in batches of 500 with `ON CONFLICT DO NOTHING` deduplication.
