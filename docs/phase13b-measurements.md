# Phase 13b Linux CI Measurement Report

All measurements below were executed on **2027-01-01** on **GitHub Actions `ubuntu-latest` runners** (Ubuntu `26.04.1`, `4 vCPU`, `15 GiB RAM`, Docker + PostgreSQL `16.16`). Raw JSON/HTML/SQL plans and screenshots are uploaded as GitHub Actions artifacts on the cited run IDs.

---

## 1. 10M-Row PostgreSQL 16.16 `EXPLAIN (ANALYZE, BUFFERS)`

- **Run:** `53158316448` (artifact `pg-explain-10m-after`)
- **Hardware:** `AMD EPYC 7763` (`4 vCPU`), `15 GiB RAM`, `86 GiB` free disk, `--shm-size=2g`
- **Software:** PostgreSQL `16.16` (`postgres:16-alpine`)
- **Dataset:** **Exact `10,000,000` rows** generated via `api/scripts/seed_10m.sql` across 8 active daily partitions (`2026-12-25`–`2027-01-01`, `293 MB`–`740 MB` each), `VACUUM ANALYZE dns_events` executed before both passes.
- **Change tested:** Alembic migration `0014_perf_covering_indexes`:
  - `ix_dns_events_client_ts_qname` on `(client_ip, timestamp) INCLUDE (qname_norm)`
  - `ix_dns_events_ts_overview` on `(timestamp) INCLUDE (client_ip, qname_norm, qtype, rcode, latency_ms)`

| Query | Before (`0013`) Exec | After (`0014`) Exec | Change | Plan Change |
| --- | ---: | ---: | ---: | --- |
| Q1: 24h `NXDOMAIN` search (`LIMIT 50`) | `0.608 ms` | `0.597 ms` | `1.02×` | `Index Scan Backward` + `Merge Append` (already sub-ms) |
| Q2: 24h `NXDOMAIN` `COUNT(*)` | `31.739 ms` | `30.552 ms` | `1.04×` | `Parallel Index Only Scan` |
| Q3: 24h `NXDOMAIN` `COUNT(id)` | `106.447 ms` | `86.597 ms` | `1.23×` | `Parallel Bitmap Heap Scan` (slower than `COUNT(*)` → `events.py` switched to `func.count()`) |
| **Q4: 7d `client_ip` drill-down `GROUP BY qname_norm`** | **`365.622 ms`** | **`19.473 ms`** | **`18.8× faster`** | 8× `Bitmap Heap Scan` → 8× `Index Only Scan` |
| **Q5: 1h overview aggregates** | **`201.351 ms`** | **`117.485 ms`** | **`1.71× faster`** | Switched from `qtype_timestamp` to `ts_overview` (still disk-spills `3000kB` external merge sort on default `work_mem`) |
| Q6: 24h `client_ip` search (`LIMIT 50`) | `0.384 ms` | `0.397 ms` | `0.97×` | `Index Scan Backward` + `Merge Append` (already sub-ms) |

_Caveat: `events.py` was switched from `func.count(DnsEvent.id)` to `func.count()` in commit `1bf4620` after observing Q2 (`30.55 ms`) vs Q3 (`86.60 ms`); 100M-row datasets remain **not measured**._

---

## 2. k6 Realistic Mixed Load Test (`#81`, Before/After)

- **Runs:** initial rate-limit discovery `53130042721` (artifact `k6-load-results`), apples-to-apples before/after `53158316448` (artifact `k6-before-after`)
- **Hardware:** `Intel Xeon Platinum 8573C` (`4 vCPU`), `15 GiB RAM`
- **Dataset & config:** Docker Compose stack, `100,000` seeded rows in `dns_events`, `bench/load_k6_realistic.js` (`10s→10 VUs, 25s→25 VUs, 10s→0 VUs`; mix: 10% `/health`, 45% `/events/search`, 25% `/analytics/overview`, 20% `POST /ingest/events`), `API_RATE_LIMIT_PER_MINUTE=100000`.
- **Initial bug caught:** `docker-compose.yml` did not pass `API_RATE_LIMIT_PER_MINUTE`, causing `79.46%` HTTP `429` rejections at default `240/min` (`53130042721`). Fixed by adding env passthrough in `docker-compose.yml`.
- **Two bottlenecks fixed:**
  1. `api/app/routers/analytics.py`: collapsed 3 scalar KPI scans into 1 query, replaced Python sort of up to 10,000 latency rows with PostgreSQL `percentile_cont`, added 5s PG-only TTL cache.
  2. `api/app/routers/events.py` + `api/app/db/session.py`: removed redundant subquery `COUNT(*)` (skipping `COUNT` entirely when `offset == 0 && len(rows) < limit`, then switched to direct `func.count()`), and increased PostgreSQL pool (`pool_size=20, max_overflow=20`).

| Metric | Before (`53b6aa8`) | After (`5a9e827`) | Change |
| --- | ---: | ---: | ---: |
| Total requests / RPS | `1,651` (`36.58/s`) | **`4,653` (`103.32/s`)** | **`2.82×` throughput** |
| `http_req_failed` | `0.00%` | `0.00%` | — |
| `http_req_duration` avg | `268.95 ms` | **`29.80 ms`** | **`9.03×` faster** |
| `http_req_duration` med | `87.60 ms` | **`5.21 ms`** | **`16.8×` faster** |
| `http_req_duration` p(95) | `1,100 ms` | **`35.43 ms`** | **`31.0×` faster** |
| `ep_overview_ms` avg / med | `836.57 ms` / `818.63 ms` | **`83.81 ms` / `1.51 ms`** | **`9.98×` avg / `542×` med** |
| `ep_search_ms` avg / p(95) | `98.03 ms` / `270.89 ms` | **`15.16 ms` / `44.78 ms`** | **`6.47×` avg / `6.05×` p(95)** |
| `ep_ingest_ms` avg / p(95) | `45.14 ms` / `163.55 ms` | **`4.99 ms` / `16.05 ms`** | **`9.05×` avg / `10.2×` p(95)** |
| `ep_health_ms` p(95) | `201.59 ms` | **`16.57 ms`** | **`12.2×` faster** |

_Caveat: `ep_overview_ms` max was `3.02s` on cold 5s TTL cache refresh under 25 VUs; multi-replica shared caching (Redis) is not implemented._

---

## 3. OWASP ZAP Baseline Scan (`#82`, API + Hardened Frontend)

- **Runs:** baseline `53130042523`, after hardening `53135037889` (artifact `zap-baseline-reports`, includes HTML/JSON/MD reports + response headers)
- **Fix applied:** Added `frontend/nginx.conf` (`server_tokens off`, strict `script-src 'self'` CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, COOP, CORP, `Cache-Control: no-cache` on HTML) and switched `frontend/Dockerfile` to `nginxinc/nginx-unprivileged:stable-alpine` with `npm ci`.
- **Summary:**
  - **API (`:8000`):** `FAIL-NEW: 0 | WARN-NEW: 1 | PASS: 67`
  - **Frontend (`:3000`):** `FAIL-NEW: 0 | WARN-NEW: 10 → 4 | PASS: 58 → 64`

### Finding Triage Table

| Target | Alert ID | Finding | Status | Notes / Justification |
| --- | --- | --- | --- | --- |
| Frontend | `10009` | In Page Banner Information Leak | **Fixed** | `server_tokens off;` in `frontend/nginx.conf` |
| Frontend | `10020` | Missing Anti-clickjacking Header | **Fixed** | `X-Frame-Options: DENY` + CSP `frame-ancestors 'none'` |
| Frontend | `10021` | `X-Content-Type-Options` Header Missing | **Fixed** | `X-Content-Type-Options: nosniff` |
| Frontend | `10036` | Server Leaks Version Information | **Fixed** | `Server: nginx` (version stripped) |
| Frontend | `10038` | CSP Header Not Set | **Fixed** | Strict `script-src 'self'` CSP added |
| Frontend | `10063` | Permissions Policy Header Not Set | **Fixed** | `Permissions-Policy: geolocation=(), microphone=(), camera=()` |
| Frontend | `20020` | `nginx` Version with Known Vulns (`1.27.5`) | **Fixed** | Upgraded base image to `nginxinc/nginx-unprivileged:stable-alpine` |
| API & FE | `10049` | Storable and Cacheable Content | **Accepted** | API: 404 responses only (`/`, `/sitemap.xml`). Frontend: hashed static JS/CSS assets are immutable (`index.html` uses `no-cache`). |
| Frontend | `10055` | CSP: `style-src 'unsafe-inline'` | **Accepted** | Required for React JSX inline `style={{...}}` attributes; `script-src 'self'` forbids `unsafe-inline` and `unsafe-eval`. |
| Frontend | `10109` | Modern Web Application | **False positive / Info** | Informational ZAP heuristic for SPAs. |
| Frontend | `90004` | Cross-Origin-Embedder-Policy Missing | **Accepted** | App does not use `SharedArrayBuffer`; COOP (`same-origin`) and CORP (`same-origin`) are enabled. |

---

## 4. Two-Replica Leader Failover & Two-Sensor Revocation / mTLS

- **Run:** `53171957925` (artifact `ha-and-multisensor-results`, `set -euo pipefail`, `SUCCESS`)
- **Code changes:** Wired `LeaderElector` into `DetectionWorker` using a dedicated `AUTOCOMMIT` PostgreSQL advisory-lock connection + `INSTANCE_ID` env var. Wired per-sensor SHA-256 key lookup, immediate revocation (`401`), and spoofed `sensor_id` rejection (`403`) into `/api/v1/ingest/events` (legacy `API_INGEST_KEY` retained with `X-Auth-Deprecation`).
- **Results (`ha_report.json`):**
  - Initial election: `ha-api-1` (`is_leader: true`, `fencing_token: 1`), `ha-api-2` (`is_leader: false`, `fencing_token: 0`)
  - Single alert per finding across both replicas: **`alerts_total_before_kill: 1`**, `duplicate_alerts: false`
  - Failover after `docker kill ha-api-1`: **`failover_time_ms: 298.6 ms`** (`api-2` promoted to `is_leader: true`)
  - Dual sensor ingest: `sensor-a = 202`, `sensor-b = 202`
  - Spoofed `sensor_id` (`sensor-b` claiming `sensor-a`): **`HTTP 403`**
  - Revoked `sensor-a` ingest (immediate next request): **`HTTP 401`**
  - mTLS reverse proxy (OpenSSL 3.5+ CA with `CA:TRUE`/`keyCertSign`, server & client certs, `nginx` `ssl_verify_client on`): valid client cert **`HTTP 202`**, missing client cert **rejected (`HTTP 400`, non-JSON nginx body)**.

---

## 5. Interactive Relationship Graph at 2,000 Nodes

- **Run:** `53183279989` (artifact `graph-2000-bench`: `graph-bench.json`, `graph-2000-nodes.png`, `graph-table-fallback.png`)
- **Change:** Replaced unstructured `grid` fallback (`>250` nodes) in `frontend/src/components/RelationshipGraph.tsx` with a deterministic $O(V+E)$ clustered radial `preset` layout (`+1.58 kB` lazy chunk, zero extra dependencies), with `hideEdgesOnViewport` and `textureOnViewport`.
- **Results (synthetic 2,000 nodes / 2,393 edges, Chromium headless shell `161.0.8219.4`):**
  - Initial render + layout: **`971 ms`**
  - Pan/zoom frame rate (`requestAnimationFrame` over `2,016 ms`): **`55.06 FPS`** (`111` frames)
  - `axe-core` accessibility audit: **`0` violations, `40` passes**
  - CSP violations: **`0`** (1 `ERR_CONNECTION_REFUSED` from unmocked background call to `localhost:8000` in standalone preview)
  - Accessible table fallback screenshot captured and verified.

---

## 6. Vite 6 vs. Vite 8 Cleared-Cache Linux Build Benchmark (`#100`)

- **Run:** `53130042721` (artifact `vite8-build-bench`)
- **Environment:** `ubuntu-latest`, `Node v22.24.0`, `npm 10.9.9`; Docker `node:22-alpine` verified as **`v22.24.0`** (satisfies Vite 8 `engines.node: ^20.19.0 || >=22.12.0`).
- **Method:** Separate detached worktrees on the same runner, clearing `dist/`, `node_modules/.vite/`, and `*.tsbuildinfo` before each of 3 runs of `npm run build` (`tsc -b && vite build`).

| Metric | Vite 6.4.6 (`3b5fee3`) | Vite 8.4.6 (`751d133`) | Change |
| --- | ---: | ---: | ---: |
| Runs (`s`) | `[5.833, 5.738, 5.761]` | `[2.929, 2.809, 2.847]` | — |
| **Median build time** | **`5.761 s`** | **`2.847 s`** | **`2.02×` faster** (`-50.6%`) |
| Initial JS entry | `243,220 B` | `237,904 B` | `-5,316 B` (`-2.2%`) |
| `BarChart` chunk | `430,836 B` | `407,124 B` | `-23,712 B` (`-5.5%`) |
| `RelationshipGraph` chunk | `456,440 B` | `444,217 B` | `-12,223 B` (`-2.7%`) |

*(PR #100 description was corrected from the earlier uncomparable Windows `14.3×` note to `2.02×`.)*

---

## 7. Real Ollama Model Evaluation (`qwen2.5:0.5b`)

- **Run:** `53130042721` (artifact `ollama-eval-results`)
- **Hardware:** `AMD EPYC 9V74` (`4 vCPU`), `15 GiB RAM` (CPU-only)
- **Model:** `qwen2.5:0.5b` (`494.03M` params, `Q4_K_M`, `397,821,319` bytes, digest `a8b0c51577010a279d933d14c2a8ab4b268079d44c5c8830c0a93900f1827c67`)
- **NL query (held-out `n=54`, `73.33 s`):**
  - Entity/refusal exact match: **`25/54` (`46.30%`)**
  - Refusal precision: **`100.00%`** (`TP=8, FP=0, FN=1`)
  - AI used: `46/54`; fallback (out-of-scope guard): `8/54`; schema errors: `0`
  - By category: `events` **`15/15 (100%)`**, `domains` **`2/3 (66.7%)`**, `refusal` **`8/9 (88.9%)`**, `alerts` **`0/15 (0%)`**, `incidents` **`0/6 (0%)`**, `devices` **`0/6 (0%)`**
- **Grounded incident summaries (`n=30`, `128.33 s`):**
  - Grounded AI accepted: **`0/30` (`0.00%`)**
  - Verifier rejected & fell back: **`29/30` (`96.67%`)**, JSONDecodeError fallback: **`1/30` (`3.33%`)**
  - Safe deterministic fallback triggered **`30/30` (`100%`)** — zero ungrounded claims leaked.

_Honest caveat: `qwen2.5:0.5b` is too small for multi-entity NL routing or citation-grounded summaries; larger local/hosted models (e.g., `7B+`) remain **not measured**._

---

## Remaining Unmeasured Items
- Real enterprise/home network PCAP precision & recall (no authorized captures supplied).
- Public benign/malware PCAP corpus evaluation (`api/scripts/eval_public_pcaps.py` prints `not measured` until local PCAPs are supplied).
- `100M`-row PostgreSQL `EXPLAIN` and TimescaleDB compression profile benchmarks.
- Larger Ollama/hosted LLM evaluations (`7B+` models).
- PostgreSQL NL-query read-only role isolation test (`#84`, tracked in open PR `#93`).
