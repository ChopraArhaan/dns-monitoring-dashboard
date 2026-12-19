# Detection Engine v1 (`docs/detection-v1.md`)

## Architecture

- **Async Worker Isolation:** Detectors run in `DetectionWorker` (a background `asyncio` task consuming from a bounded queue), never inside HTTP ingestion request handlers.
- **Single-Instance Deployment Constraint:** Because `DetectionWorker` keeps per-client/per-domain sliding-window state in process memory, it **must currently run as a single instance** to avoid duplicate alerts and split windows. Leader election / sharding is tracked for Phase 11.
- **Bounded State:** `BoundedDetectionState` uses an LRU `OrderedDict` (`max_state_keys=10000`) and TTL pruning (`state_ttl_seconds=3600`) to keep per-client/per-domain memory bounded.
- **Configuration & Allowlist:** Thresholds live in [`api/detection_rules.yaml`](../api/detection_rules.yaml) and are hot-reloadable via `POST /api/v1/detectors/reload`. Domains, client IPs, and CIDRs can be allowlisted in YAML or via `/api/v1/allowlist` (and one-click on false-positive triage).
- **Deduplication & Cooldown:** Findings with the same `dedup_key` within `cooldown_seconds` (`300s` default) update `occurrence_count`, `last_seen`, and `evidence_event_ids` on the active alert instead of creating duplicates.

## Detectors & False-Positive Notes

| Detector ID | Signal / Thresholds | False-Positive Notes |
| :--- | :--- | :--- |
| `nxdomain_burst` | `>= 8` NXDOMAINs per client in `60s` | Misconfigured local apps or stale browser tabs; allowlist noisy internal hosts. |
| `query_rate_spike` | `>= 25` queries in `60s` and `>= 3.0x` EWMA baseline | Software updates or CI runners; tune `min_queries` / `spike_multiplier`. |
| `suspicious_tld` | TLD in configurable list (`.top`, `.xyz`, `.tk`, etc.) | Legitimate services on cheap TLDs; allowlist known business domains. |
| `long_label_depth` | Label length `>= 35` or depth `>= 5` | Cloud CDN/DKIM/verification subdomains; allowlist trusted parent domains. |
| `record_abuse` | `>= 6` `TXT`/`NULL`/`ANY` queries per client in `60s` | SPF/DKIM/DMARC mail servers or service discovery; allowlist mail gateways. |
| `blocklist_match` | Exact or parent domain match in `blocklist_entries` | Over-broad community feeds; verify feed source and allowlist false hits. |
| `entropy_ngram` | Label len `>= 12`, Shannon entropy `>= 3.6`, n-gram `>= 0.60` | UUID/hash-prefixed CDN or S3/CloudFront endpoints; allowlist CDN domains. |

## Evaluation Sets

1. **Regression Fixtures (`api/tests/fixtures/domain_corpus.json`):** 40 benign / 40 suspicious synthetic domains used solely to prevent rule regressions in CI.
2. **Held-Out Evaluation Set (`api/tests/fixtures/heldout_eval.json`):** Independent 30 benign (Tranco-styled; live refresh via `api/scripts/fetch_tranco_heldout.py`) / 30 suspicious synthetic domains.

## What Simulator "0% False Positives" Does and Does NOT Prove

- **What it proves:** The default `normal` simulator profile (popular short domains, low `TXT` rate, zero `NXDOMAIN` bursts) does not spuriously trip the configured thresholds.
- **What it does NOT prove:** It does **not** prove 0% false positives on real enterprise/home networks, which routinely generate legitimate weird DNS traffic (DKIM/DMARC `TXT` records, AV/EDR cloud telemetry subdomains, CDN UUIDs, Kubernetes service discovery, and reverse DNS `in-addr.arpa`). Real-world tuning requires observing traffic and populating the allowlist.
