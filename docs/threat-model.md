# STRIDE Threat Model — `dns-monitoring-dashboard`

## Data-Flow Diagram & Trust Boundaries

```mermaid
flowchart LR
    subgraph TB1["Untrusted Network"]
        DNS["DNS Traffic (UDP/TCP 53)"]
        EXT["External Feeds / OIDC IdP / LLM"]
    end
    subgraph TB2["Edge / Sensor Zone"]
        SENS["DNS Sensor (ingest-only key / mTLS)"]
    end
    subgraph TB3["Control Plane"]
        API["FastAPI (RBAC, CSP, Rate Limit, CSRF)"]
        WRK["Detection & Correlation Worker (Leader Lock)"]
        AI["AI Layer (Minimizer, Verifier, No Tools)"]
    end
    subgraph TB4["Data Plane"]
        DB["PostgreSQL (RO role for NL queries)"]
    end
    UI["React Dashboard (httpOnly Cookies)"]

    DNS --> SENS
    SENS -->|"HTTPS + X-Sensor-Key + Nonce"| API
    UI -->|"HTTPS + Cookie + CSRF"| API
    API --> WRK
    API --> AI
    API --> DB
    AI -->|"Minimized Evidence Only"| EXT
    API -->|"SSRF-Guarded HTTPS"| EXT
```

## STRIDE Matrix per Component

| Component | Threat (S/T/R/I/D/E) | Mitigation | Verification / Tracking |
|-----------|----------------------|------------|-------------------------|
| Sensor / Ingest | Spoofing `sensor_id`, replay | Per-sensor hashed API key bound to `sensor_id` (`403` on mismatch), replay nonce table (`409`), clock-skew limit (`400`) | `test_phase11_hardening_sensors_leader.py` |
| API & Auth | Credential stuffing, session theft, CSRF, IDOR | Argon2id (`64MiB`), progressive lockout, rotating refresh tokens with **family-wide reuse revocation**, httpOnly/SameSite cookies, double-submit CSRF, IDOR-scoped session queries | `test_phase11_auth_rbac.py` |
| Workers | Split-brain duplicate alerts | PostgreSQL advisory-lock leader election with fencing token (`#58`) | `test_leader_election_single_active_and_failover` |
| Database / NL Query | SQL injection, privilege escalation | Strict Pydantic DSL whitelist, parameterized ORM, read-only DB role (`deploy/postgres/init-readonly-role.sql`), `statement_timeout` | `test_phase10_ai_closure.py`, `tests/ai_safety/` |
| Frontend | XSS, clickjacking, token theft | Strict CSP (no `unsafe-inline`), `frame-ancestors 'none'`, React text escaping, sanitized defanged Markdown, httpOnly cookies | `test_security_headers_oversize_body_and_rate_limiter` |
| AI Layer | Prompt injection, secret exfil, hallucinated IOCs | Data-only delimiters, control/bidi strip, HMAC IP pseudonymization (fail-fast secret), pure-code grounding verifier, no tool calls | `api/tests/ai_safety/` (68 tests) |
| Notifications / Exports | SSRF, CSV formula injection, blocklist injection | SSRF guard (`validate_outbound_url`), CSV formula prefix neutralization, strict hostname regex, `NEVER_BLOCK_DOMAINS` | `test_phase9_response.py` |
| Audit Log | Repudiation / log tampering | Append-only SHA-256 hash chain + `/api/v1/auth/audit/verify` tamper detector | `test_bootstrap_login_2fa_refresh_reuse_idor_csrf_and_audit_tamper` |
| OIDC / SSO | Forged tokens, open redirect | Pinned `RS256` (rejects `none`), PKCE `S256`, exact `redirect_uri` allowlist, nonce check | `test_oidc_pkce_redirect_allowlist_and_rs256_id_token` |

## Residual Risks
- In-process rate limiter does not share state across multiple API replicas (use Redis/ingress rate limiting for HA).
- Full hard multi-tenancy (PostgreSQL RLS per tenant) is deferred per ADR 0003.
- Live LLM accuracy is unmeasured until evaluated against a local Ollama or hosted model.
