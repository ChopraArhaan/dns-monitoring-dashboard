# Phase 9 Acceptance & Evidence Closure

| # | Acceptance Item | Status | Evidence / Notes |
|---|-----------------|--------|------------------|
| 1 | Correlator evaluation (200+ seeded scenarios, tune vs. held-out) | **Done** | `api/scripts/eval_correlation.py` (seed `202`, `n=200`): `200/200` (`100.00%`, 95% CI `[98.12%, 100.00%]`), false-merge `0/200` (`0.00%`), beaconing escalated `200/200` (`100.00%`), `2.33×` alerts→incidents reduction (`1400 -> 600`). |
| 2 | Step 0.5 minimal admin gate (`ADMIN_TOKEN`, prod fail-closed) | **Done** | `api/app/core/config.py`, `api/app/core/security.py`, `test_admin_token_required_in_prod_and_secret_masking` (`401` on missing Bearer token). Full RBAC/OIDC tracked in open issue #38 (Phase 11). |
| 3 | Write-only secret storage & last-4 masking | **Done** | `encrypt_secret()`, `mask_last4()` in `api/app/core/security.py`; verified in `test_phase9_api_admin_gate_blocks_honeytokens_and_reports`. |
| 4 | SSRF guard on outbound webhook URLs | **Done** | `validate_outbound_url(..., allow_http=False)` enforced in `api/app/routers/response.py` on `webhook` channel creation; rejects metadata/loopback/private targets with `400`. |
| 5 | DST-safe quiet hours (`ZoneInfo`) with critical override | **Done** | `is_in_quiet_hours()` tested across `America/New_York` spring-forward (2026-03-08) and fall-back (2026-11-01) in `api/tests/test_phase9_response.py`. |
| 6 | Notification deduplication & formatting safety | **Done** | Unique `dedupe_key` index on `notification_deliveries` (`0010_response`), defanging (`hxxp://`, `[.]`), bidi/control stripping, per-channel escaping. |
| 7 | Blocklist lifecycle, NEVER-BLOCK guard & all 6 export formats | **Done** | `proposed -> active -> rolled_back/expired`; `NEVER_BLOCK_DOMAINS` + Phase 4 allowlist return `409`; `hosts`, `plain`, `rpz`, `pihole`, `unbound`, `bind` validated with `ETag`/`304` and hostile-hostname rejection (`api/tests/test_phase9_response.py`). |
| 8 | Honeytoken canary generation, ignore list & alert trigger | **Done** | `api/app/response/honeytokens.py`; scanner IP ignored, non-ignored hit raises severity-92 `honeytoken_canary` alert (`T1046`). |
| 9 | SIEM exports (CEF syslog, OpenSearch bulk) & Markdown/PDF reports | **Done** | `api/app/response/siem_reports.py`; CEF escaping, SHA-256 evidence digest, redaction toggle, minimal valid PDF output verified. |
| 10 | Live Compose + PostgreSQL E2E (forced retry, honeytoken -> notification, screenshots/axe) | **Partial** | Migrations + pytest PostgreSQL job green on PR #63 CI (`API (PostgreSQL Integration)`); Docker Compose smoke test green on PR #63. Phase 10 adds mock-LLM Compose E2E; full multi-panel screenshot/axe expansion tracked under Phase 12 polish (#43). |

## Open Linked Issues for Deferred Scope
- **#38** — Full authentication (JWT/Argon2/OIDC/2FA) and RBAC (supersedes Step 0.5 `ADMIN_TOKEN`).
- **#43** — Full docs site, demo mode, and expanded UI visual polish / release verification.
- **#58** — Leader election for multi-instance `DetectionWorker`.

## Honest Caveats
- Correlator evaluation uses synthetic scenarios with crisp separation; real enterprise traffic (NATed clients, shared SaaS CNAMEs, clock skew) will reduce precision.
- `api/app/core/security.py`'s `encrypt_secret()` uses HMAC-SHA256 keystream XOR; production key management / envelope encryption upgrades are planned for Phase 11 (#38 / #40).
