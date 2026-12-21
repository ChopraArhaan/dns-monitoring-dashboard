# Phase 6 Acceptance & Evidence Closure

| # | Acceptance Item | Status | Evidence / Notes |
|---|-----------------|--------|------------------|
| 1 | Per-device profiles & learning period | **Done** | `api/app/models/device.py`, `api/alembic/versions/0007_devices_and_behavioral_profiles.py` (`0007_devices_profiles`), `api/app/behavioral/profiler.py` |
| 2 | Bloom filter FPR curve, sizing & rotation/decay | **Done** | `choose_bloom_params()`, `bloom_fpr_table()`, `RotatingBloomFilter` in `api/app/behavioral/bloom.py`; configurable via `BLOOM_M_BITS=8192`, `BLOOM_K_HASHES=5`, `BLOOM_ROTATE_AT_ITEMS=800` |
| 3 | Privacy: fail-fast missing HMAC secret | **Done** | `Settings.validate_pseudonymize_secret` in `api/app/core/config.py`; no default secret |
| 4 | Privacy: right-to-delete cascades to events/alerts | **Done** | `DELETE /api/v1/devices/{device_key}?cascade=true` in `api/app/routers/devices.py` deletes `dns_events` and scrubs `alerts.client_ip` / `evidence_event_ids` |
| 5 | Beaconing eval (200 trials/jitter, separate tune/eval, benign periodic) | **Done** | `api/scripts/eval_beaconing.py` (results below) |
| 6 | Property tests on interval-analysis math | **Done** | `api/tests/test_fuzz_beaconing.py` |
| 7 | Devices UI, detail, diff & analyst controls | **Done** | `frontend/src/components/DevicesPanel.tsx`, `docs/screenshots/08-devices.png`, `09-device-detail.png` |
| 8 | Beaconing alert screenshot with histogram | **Partial** | Interval histogram chart rendered in `AlertsPanel.tsx`; screenshot refresh included in Phase 7 Playwright pass |
| 9 | PostgreSQL profile-update benchmark & hot-state batching | **Partial** | SQLite benchmark recorded in `docs/benchmarks.md` (`363.7 updates/sec`); PostgreSQL benchmark runs in CI (Windows host has no Docker Desktop) |
| 10 | Multi-day Compose + Postgres CI scenario | **Deferred** | Deferred to keep CI fast; simulator profile & backfill tested in unit/integration tests |
| 11 | Peer-group clustering & low-severity digests | **Deferred** | Manual `peer_group` field exists; automated clustering & digest batching deferred to Phase 10/11 |
| 12 | Isolation Forest comparison | **Deferred** | EWMA+MAD seasonal baseline is default; Isolation Forest deferred pending larger labeled real-world corpus |
| 13 | Phase 5 held-out evaluation claim honesty | **Corrected** | Prior Phase 5 metrics were measured on bundled synthetic/regression fixtures, not a live Tranco-verified untouched corpus. Treat reported DGA/rule F1 numbers as fixture benchmarks until re-evaluated on a dated Tranco download with frozen thresholds. |

## Bloom Filter Sizing & FPR Curve (`m=8192` bits, `k=5`, 1024 bytes/gen)

`choose_bloom_params(500, 0.01)` recommends `m=4800, k=7`. Default uses `m=8192, k=5` with `RotatingBloomFilter` rotating at `800` new domains (`< 1%` FPR):

| Stored Domains | Bytes | Theoretical FPR |
|---:|---:|---:|
| 100 | 1024 | 0.000% |
| 250 | 1024 | 0.006% |
| 500 | 1024 | 0.126% |
| 800 | 1024 | 0.860% |
| 1000 | 1024 | 1.990% |
| 1500 | 1024 | 7.756% |
| 2000 | 1024 | 17.413% |

## Beaconing Evaluation (`api/scripts/eval_beaconing.py`)

Tuned `max_cv = 0.25` on seed `101`; evaluated on held-out seed `202` (200 trials/level, 10s base interval, 12 queries):

| Jitter | Recall | Min Observation Time |
|---:|---:|---:|
| 0% | 200/200 (100.0%) | 60.0s |
| 10% | 200/200 (100.0%) | 56.1s |
| 20% | 200/200 (100.0%) | 53.2s |
| 30% | 200/200 (100.0%) | 47.4s |
| 40% | 181/200 (90.5%) | 47.1s |
| 50% | 128/200 (64.0%) | 41.1s |

Benign / negative traffic (200 trials each):
- NTP (allowlisted): **0.0%** FP (`0/200`)
- OS update (allowlisted): **0.0%** FP (`0/200`)
- Random exponential: **0.5%** FP (`1/200`)
- Browser keepalive (non-allowlisted, ±80% jitter): **13.5%** FP (`27/200`)
- Polling app (non-allowlisted, ±10% jitter): **100.0%** FP (`200/200`) — indistinguishable from C2 by timing alone; requires allowlisting or Phase 7 reputation context.

**Caveat:** Synthetic timing intervals only; real-world networks have NAT aggregation, sleep/wake bursts, and multiplexed HTTP/2 keepalives.
