# Phase 8 Acceptance & Evidence Closure

| # | Acceptance Item | Status | Evidence / Notes |
|---|-----------------|--------|------------------|
| 1 | Bounded relationship graph (`hops=1..2`, hubs hidden, eTLD+1 toggle, truncation flag) | **Partial** | Server-side graph API (`api/app/investigation/graph.py`) is done; UI (`InvestigationPanel.tsx`) renders only the accessible table/HTML fallback — no interactive canvas/WebGL graph yet (reopened `#29`). |
| 2 | Passive-DNS batched idempotent upsert, domain & reverse-IP history | **Done** | `api/app/investigation/passive_dns.py`, migration `0009_investigation` |
| 3 | Time-travel snapshot with explicit retention-boundary warning | **Done** | `get_time_travel_snapshot()`, `/api/v1/investigation/time-travel` |
| 4 | Attack-chain correlator with hub/popularity penalty & corroboration escalation | **Done** | `api/app/investigation/correlator.py`, `api/correlation_rules.yaml`, 200-scenario eval below |
| 5 | Pinned MITRE ATT&CK v16.1 mapping validated against JSON | **Done** | `api/app/investigation/mitre_attack_pinned.json`, `api/mitre_map.yaml`, `validate_mitre_map()` |
| 6 | XSS-safe analyst notes & tags (no unsanitized `dangerouslySetInnerHTML`) | **Done** | `sanitize_note_text()` + React JSX text rendering in `InvestigationPanel.tsx` |
| 7 | Beaconing timing-only severity cap (`<= 39`, escalates to `82` when corroborated) | **Done** | `api/app/behavioral/beaconing.py`, `test_beaconing_timing_only_severity_capped_low` |
| 8 | PostgreSQL graph/passive-DNS benchmark in CI | **Partial** | Verified migrations/integration in CI (`API (PostgreSQL Integration)`); Windows host has no Docker Desktop |
| 9 | Vitest component tests for panels & Playwright axe/screenshot artifacts | **Tracked** | Baseline Vitest tests passing (3/3); full panel/axe suite tracked alongside Phase 9/12 polish |

## Correlator Evaluation (`api/scripts/eval_correlation.py`, seed `202`, `n=200` scenarios)

- **Correct grouping rate:** `200/200` (`100.00%`, 95% Wilson CI `[98.12%, 100.00%]`)
- **False-merge rate:** `0/200` (`0.00%`, 95% Wilson CI `[0.00%, 1.88%]`)
- **Beaconing escalated (corroborated):** `200/200` (`100.00%`)
- **Alerts-per-incident reduction:** `2.33×` (`1,400` alerts → `600` incidents)

**Caveat:** Synthetic scenarios have crisp 1h/3h separation and known hub allowlists; real enterprise traffic includes NATed clients, shared SaaS CNAMEs, and clock skew that will lower grouping precision.
