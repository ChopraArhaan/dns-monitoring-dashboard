# ADR 0004: Plugin Trust Model (Trusted Code, Not Sandboxed)

## Status
Accepted (Phase 12)

## Context
Issue `#42` introduces a Python Plugin SDK (`DetectorPlugin`, `EnricherPlugin`, `NotifierPlugin`,
`ExporterPlugin`) alongside a declarative YAML detection rule format.

## Decision
1. **Python plugins are trusted code installed by an administrator.** They run with the API/worker
   process permissions and are **NOT sandboxed**. We do not claim isolation we cannot prove.
2. Plugins are **disabled by default** and must be explicitly enabled by an admin via allowlist.
3. Every plugin declares `name`, `version`, `sdk_api_version`, and `permissions`, and runs behind
   exception isolation and a failure-threshold circuit breaker so a crashing plugin never takes
   down the detection worker.
4. For untrusted/community detection logic, operators should use the **declarative YAML rule
   format** (`api/app/detection/yaml_rules.py`), which executes **no Python code**, forbids
   arbitrary expressions, and strictly bounds regex patterns, fields, and windows.
