# Phase 10 Acceptance & Evidence Closure

| # | Acceptance Item | Status | Evidence / Notes |
|---|-----------------|--------|------------------|
| 1 | Safe NL-to-DSL translator (`#36`), strict Pydantic whitelist, no raw SQL | **Done** | `api/app/ai/nl_query.py`, `api/tests/ai_safety/test_prompt_injection_and_safety.py` |
| 2 | HMAC pseudonymization with fail-fast secret (never bare hash) | **Done** | `DataMinimizer` in `api/app/ai/privacy.py` requires `secret_key`; verified in `test_data_minimizer_requires_hmac_secret_and_is_unreproducible_without_it` |
| 3 | Read-only DB role & DB-level write rejection for NL queries | **Done** | `deploy/postgres/init-readonly-role.sql`, `SET LOCAL TRANSACTION READ ONLY` + `statement_timeout` on Postgres, `PRAGMA query_only = ON` on SQLite verified in `test_nl_query_executes_read_only_and_rejects_db_writes`; CI `api-postgres` job applies the role script and `api/tests/test_postgres_readonly_role.py` asserts `dns_readonly` cannot read `users`/`auth_sessions`/`ai_config`/`sensor_registrations` or write |
| 4 | `nl_query.py` coverage >=90% | **Done** | Expanded boundary, operator, retry, grammar & executor tests in `api/tests/test_phase10_ai_closure.py` |
| 5 | Grounded alert/incident summaries & code-computed digests (`#37`) | **Done** | `api/app/ai/summaries.py`, pure-code `verify_grounding()`, Phase 9 channel delivery |
| 6 | Prompt-injection safety suite (60+ hostile cases) | **Done** | 68 automated tests in `api/tests/ai_safety/` passing |
| 7 | Real-model evaluation via local Ollama | **Not measured** | Ollama daemon is not running in this environment (`timed out waiting for server to start`). `docs/ai-evaluation.md` explicitly states mock/grammar numbers do not measure live LLM behavior. |
| 8 | AI UI component tests (`AskBar`, `AiAssistantPanel`) | **Done** | `frontend/src/components/AiAssistantPanel.test.tsx` (Vitest) |
| 9 | Compose + PostgreSQL mock-LLM E2E, CI screenshots & axe | **Partial** | Docker daemon not available on this Windows host; PostgreSQL migrations & integration green in GitHub Actions PR #64. Expanded axe/screenshot suite tracked in Phase 12 (`#43`). |
