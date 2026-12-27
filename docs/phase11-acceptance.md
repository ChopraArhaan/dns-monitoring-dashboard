# Phase 11 Acceptance & Hardening Evidence

| # | Acceptance Criterion | Status | Evidence / Notes |
|---|----------------------|--------|------------------|
| 1 | Fresh-install bootstrap disables itself after first admin | **Done** | `POST /api/v1/auth/bootstrap`, `test_totp_recovery_code_is_single_use_and_lifecycle` (`409` on replay) |
| 2 | Argon2id (`64MiB`), password policy, lockout without enumeration | **Done** | `app/auth/passwords.py` (**96%**), `test_login_lockout_without_username_enumeration` (identical `Invalid credentials`) |
| 3 | Rotating refresh tokens + family-wide reuse revocation | **Done** | `app/auth/tokens.py` (**100%**), `test_bootstrap_login_2fa_refresh_reuse_idor_csrf_and_audit_tamper` |
| 4 | TOTP 2FA + single-use hashed recovery codes + re-auth disable | **Done** | `test_totp_recovery_code_is_single_use_and_lifecycle` (`401` on recovery replay) |
| 5 | OIDC/PKCE `S256`, exact redirect allowlist, pinned `RS256` (no `none`), bad `iss`/`aud`/`exp`/`nonce` | **Done** | `app/auth/oidc.py` (**100%**), `test_oidc_rejects_bad_iss_aud_exp_nonce_and_alg_none` |
| 6 | CSRF double-submit check + IDOR session isolation | **Done** | `test_bootstrap_login_2fa_refresh_reuse_idor_csrf_and_audit_tamper` (`403` bad CSRF, `404` other user's session) |
| 7 | Global route-inventory test across ALL **111** routes (including `_IncludedRouter` wrappers) | **Done** | `app/auth/inventory.py` (**96%**), `test_every_registered_route_has_explicit_auth_policy`, `test_table_driven_authz_matrix_covers_every_route_and_role` |
| 8 | Proxy-aware client IP (`TRUSTED_PROXIES`), ignoring spoofed `X-Forwarded-For` | **Done** | `get_real_client_ip()` in `app/core/hardening.py`, `test_trusted_proxy_ignores_spoofed_xff_from_untrusted_peer` |
| 9 | Fail-fast prod startup validation for weak/missing secrets | **Done** | `Settings.validate_prod_secrets_strength()`, `test_startup_refuses_short_or_missing_secrets_in_prod` |
| 10 | Security headers (CSP without `unsafe-inline`, HSTS, `nosniff`), body limit `413`, rate limit `429` | **Done** | `app/core/hardening.py` (**91%**), `test_security_headers_oversize_body_and_rate_limiter` |
| 11 | Multi-sensor enrollment, spoofed `sensor_id` (`403`), replay nonce (`409`), clock skew (`400`), revoke (`401`) | **Done** | `app/routers/sensors.py`, `test_multi_sensor_enroll_spoof_replay_clock_skew_and_revoke` |
| 12 | Worker leader election with fencing tokens & failover (`#58`) | **Done** | `app/detection/leader.py`, `test_leader_election_single_active_and_failover` (2-container Compose test pending Docker daemon) |
| 13 | Append-only SHA-256 hash-chained audit log + tamper detection | **Done** | `app/auth/audit.py` (**98%**), `test_totp_recovery_code_is_single_use_and_lifecycle` |
| 14 | GDPR subject export, cascading delete & envelope key rotation | **Done** | `app/routers/privacy.py`, `test_retention_dry_run_subject_export_delete_and_key_rotation` |
| 15 | Blocking supply-chain CI (`pip-audit`, `npm audit`, Trivy, CycloneDX SBOM) | **Done** | `.github/workflows/supply-chain.yml`, `.github/supply-chain-exceptions.yaml` |
| 16 | Auth core coverage gate (`>=90%`) in CI | **Done** | `.github/workflows/ci.yml`: `app.auth` measured **97%** locally |
| 17 | Live Ollama real-model AI evaluation | **Not measured** | Ollama daemon unavailable in this environment (`docs/ai-evaluation.md`) |
| 18 | Live 2-replica Compose + mTLS + ZAP baseline scan | **Partial** | Docker daemon unavailable on this Windows host; run in Linux CI / staging |

## Justified Public Routes
| Method | Path | Justification |
|--------|------|---------------|
| `GET` | `/health` | Kubernetes/Compose liveness & DB connectivity probe |
| `GET` | `/version` | Non-sensitive service name & semantic version banner |
| `GET` | `/metrics` | Prometheus scrape endpoint (restrict at ingress in prod) |
| `POST` | `/api/v1/auth/bootstrap` | One-time initial admin creation guarded by `AUTH_BOOTSTRAP_TOKEN` (disables itself) |
| `POST` | `/api/v1/auth/login` | Credential/2FA authentication entrypoint |
| `POST` | `/api/v1/auth/refresh` | Rotating refresh-token exchange |
| `POST` | `/api/v1/auth/logout` | Clears cookies and revokes current session |
| `POST` | `/api/v1/sensors/enroll` | One-time `SENSOR_ENROLLMENT_TOKEN` onboarding |
| `POST` | `/api/v1/sensors/heartbeat` | Authenticated by per-sensor `X-Sensor-Key` header (bound to `sensor_id`) |
| `GET` | `/api/v1/sensors/leader-status` | Non-sensitive replica leader/fencing status |

## Major Finding Fixed in This Hardening PR
FastAPI 0.12x+ wraps `app.include_router(...)` inside `_IncludedRouter` objects. Iterating `isinstance(route, APIRoute)` on `app.routes` silently skipped all 16 included routers. Fixing recursive traversal uncovered **85 previously undeclared endpoints** across all routers; all **111 routes** now have explicit policies in `api/app/auth/inventory.py` and are verified by `test_every_registered_route_has_explicit_auth_policy` and `test_table_driven_authz_matrix_covers_every_route_and_role`.

## Mutation-Style Verification (Auth Core)
| Control | Verification Result |
|---------|---------------------|
| `verify_csrf_double_submit` bypassed (always `True`) | `test_password_policy_argon2id_and_jwt_pinning` (`assert verify_csrf_double_submit("abc123", "xyz") is False`) & `test_bootstrap_login_2fa_refresh_reuse_idor_csrf_and_audit_tamper` (`403` assertion) fail |
| Refresh-token reuse family revocation skipped | `test_bootstrap_login_2fa_refresh_reuse_idor_csrf_and_audit_tamper` (`assert r_after_reuse.status_code == 401`) fails |
| Audit hash verification skipped | `test_totp_recovery_code_is_single_use_and_lifecycle` (`assert verify_audit_chain(s)["valid"] is False`) fails |
| `TRUSTED_PROXIES` check skipped | `test_trusted_proxy_ignores_spoofed_xff_from_untrusted_peer` fails |
