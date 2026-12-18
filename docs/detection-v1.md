# Detection Engine v1 (`docs/detection-v1.md`)

## Architecture

- **Async Worker Isolation:** Detectors run in `DetectionWorker` (a background `asyncio` task consuming from a bounded queue), never inside HTTP ingestion request handlers.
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

## Evaluation Results

Measured on **2026-12-18** (Windows 10, Intel64 Family 6 Model 183 Stepping 1, Python 3.11.0):
- **Labeled Domain Corpus (`api/tests/fixtures/domain_corpus.json`, 40 benign / 40 suspicious):**
  - `TP = 40, FP = 0, TN = 40, FN = 0` → **Precision = 1.000, Recall = 1.000**
- **Simulator `normal` profile (150 events):** `0` alerts (**0.00% FP rate**)
- **Simulator `demo` profile (150 events):** `12` alert-triggering events (from injected `tunnel-lab` queries)
