# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **PostgreSQL NL-role negative isolation test in CI (`#84`):** the `api-postgres` job now applies `deploy/postgres/init-readonly-role.sql` after migrations and runs `api/tests/test_postgres_readonly_role.py`, asserting the `dns_readonly` role can read only the whitelisted analytics tables, is denied `SELECT` on `users`, `auth_sessions`, `ai_config`, and `sensor_registrations`, and cannot `INSERT`/`UPDATE`/`DELETE`.

### Added (Phase 12 — Release Preparation, `v1.0.0-rc.1` candidate; NO tag published)
- **PR 1 (`#72`) Benchmarks & Scaling (`#41`):** Reproducible CPU benchmark suite (`bench/run_benchmarks.py`, `bench/results.json`, `docs/benchmarks-v1.md`), scheduled CI benchmark workflow, `docs/known-limitations.md`, `docs/scaling-guide.md` (TimescaleDB compose profile, ClickHouse design-only), `docs/runbooks/backup-restore-upgrade.md`, and `docs/third-party-attribution.md` (no `LICENSE` file yet — awaiting maintainer choice).
- **PR 2 (`#73`) Plugin SDK & YAML Rules (`#42`):** ADR 0004 (trusted, non-sandboxed Python plugins), versioned Plugin SDK with exception isolation and circuit breaker, 2 example plugins (`examples/plugins/`), declarative YAML rule engine (no code exec, ReDoS guard), and 15 shipped community YAML rules with 30 passing inline tests.
- **PR 3 Docs, Demo & Release Engineering (`#43`):** `mkdocs.yml` + `docs/index.md`, demo-mode safety guard & `init-secrets` helper (`api/app/core/demo.py`), `deploy/docker-compose.demo.yml`, multi-arch dry-run release workflow (`.github/workflows/release.yml`), `.github/CODEOWNERS`, and `RELEASING.md`.

### Added (Phase 11 & Phase 10 Evidence Closure)
- **PR 1 (`#65`) Phase 10 closure:** `docs/phase10-acceptance.md`, fail-fast HMAC secret in `DataMinimizer`, `deploy/postgres/init-readonly-role.sql`, DB-level read-only NL execution, `nl_query.py` coverage raised to **96%**, and live Ollama eval marked honestly as **not measured**.
- **PR 2 (`#66`) Auth, RBAC & audit (`#38`):** Migration `0012_auth_rbac_audit`, Argon2id password hashing + offline breached-password list, JWT access tokens (PyJWT, pinned `HS256`), rotating refresh tokens with **family-wide reuse revocation**, httpOnly cookies + double-submit CSRF, one-time admin bootstrap, TOTP 2FA + single-use recovery codes, OIDC/PKCE `S256` helpers (pinned `RS256`), single-use SSE tickets, RBAC permission matrix + route inventory test, append-only SHA-256 hash-chained audit log, and `AuthPanel.tsx`.
- **PR 3 (`#67`) Hardening, multi-sensor & leader election (`#39`, `#58`):** Strict CSP (no `unsafe-inline`), HSTS, `nosniff`, body-size cap (`413`), sliding-window rate limiter (`429`), migration `0013_multisensor_leader`, remote sensor enrollment/heartbeat with spoofed `sensor_id` (`403`), replay nonce (`409`), and clock-skew (`400`) guards, PostgreSQL advisory-lock leader election with fencing tokens, and `docs/adr/0003-sites-vs-multitenancy.md`.
- **PR 4 Privacy, threat model & supply chain (`#40`):** Per-data-class retention dry-run, GDPR subject export & cascading delete, envelope encryption key rotation (`/api/v1/privacy/*`), `docs/threat-model.md` (STRIDE + Mermaid), `docs/deployment-hardening.md`, updated `SECURITY.md`, and `.github/workflows/supply-chain.yml` (`pip-audit`, `npm audit`, Trivy, CycloneDX SBOM).

### Added (Phase 10 & Phase 9 Evidence Closure)
- Phase 9 acceptance doc (`docs/phase9-acceptance.md`), webhook SSRF guard (`validate_outbound_url(..., allow_http=False)`), and DST transition tests (`America/New_York` spring-forward/fall-back).
- AI analyst schema & Alembic migration `0011_ai_analyst` (`ai_config`, `ai_audit_logs`, `ai_summary_cache`, `ai_digests`).
- Privacy & hostile-input defense layer (`api/app/ai/privacy.py`): control/bidi/zero-width stripping, delimiter-breakout escaping, IP pseudonymization, internal domain hashing, secret scrubbing, and sanitized defanged Markdown output.
- Optional LLM provider abstraction (`api/app/ai/provider.py`): disabled by default (`none`), supports local Ollama / OpenAI-compatible endpoints and hosted OpenAI with admin write-only key, circuit breaker, byte caps, and `MockLLMProvider`.
- Safe natural-language to structured query DSL translator (`api/app/ai/nl_query.py`) (`#36`): versioned `StructuredQuery` Pydantic whitelist, clamped windows/limits, parameterized SQLAlchemy ORM execution with PostgreSQL statement timeout, bounded retry, and offline deterministic grammar fallback.
- Evidence-grounded alert/incident summaries, pure-code grounding verifier, and code-computed daily/weekly digests delivered via Phase 9 channels (`api/app/ai/summaries.py`) (`#37`).
- `/api/v1/ai/*` API router with admin gate, write-only encrypted API keys, kill switch, audit log, daily token budgets, rate limits, and evidence-hash cache.
- Prompt-injection & AI safety test suite (`api/tests/ai_safety/`, 68 passing tests), evaluation scripts (`eval_nl_query.py`, `eval_ai_summaries.py`), manual/nightly live smoke workflow (`.github/workflows/ai-live-smoke.yml`), and docs (`docs/ai-evaluation.md`, `docs/ai-privacy-and-threat-model.md`).
- Frontend `AskBar` (global NL query chips & confirm-before-run) and `AiAssistantPanel` (grounded summary, evidence packet toggle, digests, Settings → AI & kill switch).

### Added (Phase 9 & Phase 8 Evidence Closure)
- Phase 8 acceptance doc (`docs/phase8-acceptance.md`) and 200-scenario randomized correlation evaluation (`api/scripts/eval_correlation.py`: `100.00%` correct grouping, `0.00%` false-merge rate, `2.33×` alerts/incident reduction).
- Step 0.5 minimal admin gate (`api/app/core/security.py`): constant-time `ADMIN_TOKEN` Bearer check, fail-fast in production/staging, write-only encrypted secret storage with last-4 masking.
- Response schema & Alembic migration `0010_response` (`notification_channels`, `notification_deliveries`, `block_actions`, `honeytokens`).
- Notification safety formatting (defanging, control/bidi stripping, per-channel escaping), DST-aware quiet hours, HMAC-signed webhooks, and idempotent delivery log (`api/app/response/notifications.py`) (`#32`).
- Strict hostname validation, hard-coded NEVER-BLOCK safety list, collateral dry-run estimates, approval/rollback lifecycle, and injection-safe exporters (`hosts`, `plain`, `rpz`, `pihole`, `unbound`, `bind` with `ETag`) (`api/app/response/blocklists.py`) (`#33`).
- Passive honeytoken canary generator & matcher with scanner ignore list (`api/app/response/honeytokens.py`) (`#34`).
- RFC 5424 syslog CEF exporter, OpenSearch bulk NDJSON exporter, and SHA-256-hashed Markdown/PDF incident reports with redacted variant (`api/app/response/siem_reports.py`) (`#35`).
- `/api/v1/response/*` API router, `ResponsePanel` UI tab (sessionStorage token bar), and safety documentation (`docs/response-safety.md`).

### Added (Phase 8 & Phase 7 Evidence Closure)
- Phase 7 acceptance doc (`docs/phase7-acceptance.md`) and timing-only beaconing severity cap (`<= 39`, escalates to `82` when corroborated by independent signals in correlation).
- Investigation schema & Alembic migration `0009_investigation` (`passive_dns`, `incidents`, `analyst_notes`).
- Pinned MITRE ATT&CK Enterprise DNS subset (`api/app/investigation/mitre_attack_pinned.json`, v16.1), `api/mitre_map.yaml`, `api/correlation_rules.yaml`, and `api/scripts/update_mitre.py`.
- Bounded server-side relationship graph (`api/app/investigation/graph.py`) with hub hiding, eTLD+1 grouping, hard node/edge caps, and `truncated` flag (`#29`).
- Idempotent batched passive-DNS upsert, domain/reverse-IP history, and time-travel snapshots with retention-boundary flags (`api/app/investigation/passive_dns.py`) (`#30`).
- Attack-chain correlation engine with hub/popularity penalty, kill-chain ordering, corroboration severity escalation, and XSS-safe note sanitizer (`api/app/investigation/correlator.py`, `api/scripts/eval_correlation.py`) (`#31`).
- `/api/v1/investigation/*` API router and `InvestigationPanel` UI tab (accessible graph table fallback, passive-DNS, time-travel, incidents, MITRE coverage).

### Added (Phase 7 & Phase 6 Evidence Closure)
- Phase 6 acceptance & evidence closure doc (`docs/phase6-acceptance.md`) with Bloom filter FPR curve, `RotatingBloomFilter`, `choose_bloom_params()`, fail-fast missing `pseudonymize_secret` validation, right-to-delete cascade to events/alerts, and 200-trial/level beaconing evaluation with separate tuning/evaluation sets and benign periodic traffic.
- Threat intelligence schema & Alembic migration `0008_threat_intel` (`enrichment_cache`, `threat_feeds`, `watchlist_iocs`, `hunt_jobs`, `reputation_records`).
- SSRF guard (`api/app/threat_intel/ssrf.py`) blocking non-http(s) schemes, private/loopback/link-local/metadata IPs, DNS rebinding, and unsafe redirects, with size/time caps.
- Pluggable enrichment providers (`api/app/threat_intel/providers.py`): `RdapEnricher`, offline-first `GeoIpAsnEnricher`, opt-in `VirusTotalEnricher` & `AbuseIpDbEnricher` with persistent positive/negative caching, rate limits, circuit breakers, and strict privacy gates (`#26`).
- Abuse feed parser & catalog (`api/app/threat_intel/feeds.py`) for URLhaus, OpenPhish Community, and offline hosts/domain-list imports (`#26`).
- Unified explainable 0–100 domain reputation scorer (`api/app/threat_intel/reputation.py`, `api/reputation_weights.yaml`) marking unknown signals explicitly as `unknown` (`#27`).
- ReDoS-safe IOC watchlist, retroactive historical hunt runner, STIX 2.1 bundle importer, and SSRF-guarded TAXII 2.1 polling client (`api/app/threat_intel/hunting.py`) + `/api/v1/intel/*` API (`#28`).
- `ThreatIntelPanel` UI tab for domain reputation lookup, watchlist CRUD & hunt status, provider privacy matrix, and feed licensing table (`docs/threat-intel-privacy.md`).

### Added (Phase 6 & Phase 5 Gap Closure)
- Phase 5 acceptance audit (`docs/phase5-acceptance.md`) and honest evaluation docs (`docs/detection-v2.md`).
- Upgraded `typosquat_homograph` with Damerau-Levenshtein, keyboard-adjacency, TLD swap, combosquatting, mixed-script detection, UTS #39 confusables fetch script (`api/scripts/update_confusables.py`), and Hypothesis IDN/PSL fuzz tests (`test_fuzz_idn_psl.py`).
- Added `fast_flux`, `rebinding`, and `typosquat` simulator scenarios in `sensor/`.
- Cross-platform LF-normalized SHA-256 verification in `MlDgaDetector`.
- Per-device behavioral profiling (`Device` model + migration `0007`), `CompactBloomFilter` (512 B/device), HMAC-SHA256 pseudonymization & pluggable identity, forwarder heuristic, baseline poisoning mitigation, backfill job, and `/api/v1/devices` API (`#23`).
- Jitter-tolerant `BeaconingDetector` (CV, MAD, Bowley skewness, interval histogram, benign periodic allowlist), Hypothesis property tests (`test_fuzz_beaconing.py`), and evaluation script (`api/scripts/eval_beaconing.py`) (`#24`).
- `DevicesPanel` (24×7 activity heatmap, "what changed" diff, rename/group/reset/delete), `DetectorsPanel` (14 detectors + Protected Brands CRUD), and Recharts ML feature-contribution & beaconing interval-histogram charts in `AlertsPanel` (`#25`).

### Added (Phase 5)
- Bundled Public Suffix List (`api/app/detection/psl.py`, `update_psl.py`) for eTLD+1 registered-domain extraction.
- DNS tunneling / exfiltration detector (`dns_tunneling`) tracking per-`(client, eTLD+1)` unique-subdomain ratio, bytes/min, entropy, TXT/NULL/CNAME share, and query periodicity (`#19`).
- Reproducible, family-split ML DGA classifier (`ml_dga`, `api/scripts/train_dga.py`) exporting SHA-256-verified JSON weights (no pickle) with SHAP-lite feature contributions, graceful `model_missing` fallback, and model card (`docs/model-cards/dga-classifier.md`) (`#20`).
- Fast-flux (`fast_flux`), DNS spoofing / cache-poisoning (`dns_spoofing`), and DNS rebinding (`dns_rebinding`) detectors (`#21`).
- Typosquatting & IDN/punycode homograph detector (`typosquat_homograph`), `protected_brands` table/migration (`0006`), and `/api/v1/brands` CRUD API (`#22`).
- Carry-over fixes: renamed Phase 4 corpus to regression fixtures, added held-out evaluation set + Tranco fetch script, documented single-instance `DetectionWorker` constraint (issue `#58`), benchmarked `DetectionWorker` end-to-end with DB lookups.

### Added (Phase 4)
- Pluggable `Detector` interface, `Finding` schema, `BoundedDetectionState` (LRU/TTL), YAML config (`api/detection_rules.yaml`) with hot-reload, and `DetectionWorker` with cooldown deduplication (`#16`).
- Reusable lexical scoring (`shannon_entropy`, `char_ngram_score`), 7 rule-based/statistical detectors (`nxdomain_burst`, `query_rate_spike`, `suspicious_tld`, `long_label_depth`, `record_abuse`, `blocklist_match`, `entropy_ngram`), and labeled evaluation corpus (`#17`).
- Alerts CRUD/triage API (`/api/v1/alerts`), allowlist & hosts/text blocklist import APIs, `AlertsPanel` UI with explainability drawer, evidence drill-down, false-positive allowlisting, and Overview open-alerts widget (`#18`).
- Carry-over fixes: SQL `LIKE` + `pg_trgm` migration (`0004`), CSV formula injection sanitization, PostgreSQL CI service job, and Vitest SSE/URL-sync tests.

### Added (Phase 3)
- SSE live DNS query stream (`/api/v1/stream/events`) with server-side filters, `Last-Event-ID` resume, heartbeat, and bounded per-client buffer overflow reporting (`#13`).
- Virtualized live query table (`@tanstack/react-virtual`), pause/resume, overflow badge, and exponential-backoff auto-reconnect (`#13`).
- Rollup-backed overview analytics endpoint (`/api/v1/analytics/overview`) and Recharts visualizations (volume/NXDOMAIN area chart, qtype bar chart, KPI cards, pipeline health, top domains/clients/TLDs, and honest Geo/ASN empty state) (`#14`).
- Parameterized search (`/api/v1/events/search`), single-query detail (`/api/v1/events/{event_id}`), streamed CSV/JSON export with 10k row cap + truncation notice (`/api/v1/events/export`), URL-synced filters, server-side `SavedView` CRUD (`/api/v1/views` + migration `0003`), dark/light/system themes, and Playwright e2e smoke tests (`#15`).
- Carry-over fixes: scheduled `MaintenanceScheduler`, cross-day idempotency test, and clarified `docs/benchmarks.md` / `docs/indexes-explain.md`.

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
