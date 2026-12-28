# Phase 12 Acceptance & Gap Closure Matrix

| # | Requirement | Status | Evidence / Tracking |
|---|-------------|--------|---------------------|
| 1 | Split licensing (`Apache-2.0` for `api/frontend/docs`, `GPL-2.0-only` for `sensor/`) | **Done** | PR **#75** (`LICENSE.md`, component `LICENSE` files, manifest `license` fields, zero cross-license imports verified) |
| 2 | Branch protection on `main` verified against real check names | **Done** | All 10 required checks verified on PR **#72** (`mergeStateStatus: CLEAN`, including `Analyze (python)`, `Analyze (javascript-typescript)`, and `CodeQL`) |
| 3 | Global 111-route inventory & table-driven 5-role authz matrix | **Done** | `api/app/auth/inventory.py`, `api/tests/test_phase11_route_inventory.py` |
| 4 | Real-HTTP role matrix (`anonymous`/`viewer`/`analyst`/`admin` asserting 401/403/200) | **Done** | `api/tests/test_phase12b_cli_and_matrix.py` |
| 5 | `dnsdash` CLI (`init-secrets`, `rules lint`, `rules test`) | **Done** | `api/app/cli.py`, tested in `api/tests/test_phase12b_cli_and_matrix.py` |
| 6 | Reproducible CPU benchmarks + scaling guide + runbooks | **Done** | PR **#72** (`bench/run_benchmarks.py`, `docs/benchmarks-v1.md`, `docs/scaling-guide.md`, `docs/runbooks/backup-restore-upgrade.md`) |
| 7 | Versioned Plugin SDK + 2 examples + 15 YAML community rules | **Done** | PR **#73** (`docs/adr/0004-plugin-trust-model.md`, `api/app/plugins/`, `examples/plugins/`, `api/rules/community/`) |
| 8 | MkDocs Material site + Demo guard + Dry-run release workflow | **Done** | PR **#74** (`mkdocs.yml`, `api/app/core/demo.py`, `.github/workflows/release.yml`, `RELEASING.md`) |
| 9 | Honest README overhaul (implemented / experimental / planned) | **Done** | `README.md` in PR 12b |
| 10 | 10 real `good first issue` issues created | **Done** | Created on GitHub (plugins, YAML rules, docs, Helm, k6, ZAP) |
| 11 | 2-replica Postgres failover, mTLS sensor, ZAP baseline, k6/10M-row `EXPLAIN` | **Not measured** | Requires live Docker/Postgres/k6/ZAP runner — tracked in open GitHub issues & `docs/known-limitations.md` |
| 12 | Live Ollama real-model AI evaluation | **Not measured** | Ollama daemon unavailable in this environment (`docs/ai-evaluation.md`) |
| 13 | Tag `v1.0.0-rc.1` / `v1.0.0` | **Held** | Intentionally **not** tagged; awaiting maintainer fresh-install walkthrough |
