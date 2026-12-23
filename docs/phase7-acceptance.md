# Phase 7 Acceptance & Evidence Closure

| # | Acceptance Item | Status | Evidence / Notes |
|---|-----------------|--------|------------------|
| 1 | Enrichment providers (`RdapEnricher`, `GeoIpAsnEnricher`, `VirusTotalEnricher`, `AbuseIpDbEnricher`) | **Done** | `api/app/threat_intel/providers.py` — persistent positive/negative cache, rate limiting, circuit breaker, stale-while-revalidate |
| 2 | Privacy gates (no 3rd-party call for unflagged domains or private IPs; keys never in logs/responses) | **Done** | Verified in `api/tests/test_phase7_threat_intel.py` (`test_enrichment_privacy_gates_cache_and_fixtures`, `test_phase7_api_watchlist_hunt_stix_and_cascade_delete`) |
| 3 | SSRF guard (private IP, redirect to private, DNS rebinding, IPv4-mapped IPv6, metadata host, TAXII allowlist) | **Done** | `api/app/threat_intel/ssrf.py`, `TAXII_ALLOWED_HOSTS` in `api/app/routers/threat_intel.py`; CodeQL 0 alerts on PR #61 |
| 4 | Unified explainable domain reputation score (0–100, non-probabilistic, unknowns honest) | **Done** | `api/app/threat_intel/reputation.py`, `api/reputation_weights.yaml`, `/api/v1/intel/reputation/{domain}` |
| 5 | Abuse feeds (URLhaus, OpenPhish Community, offline hosts/domain importer) + licensing | **Done** | `api/app/threat_intel/feeds.py`, `docs/threat-intel-privacy.md` |
| 6 | IOC watchlist CRUD, ReDoS-safe matcher, retroactive hunting, STIX 2.1 import, TAXII 2.1 poll | **Done** | `api/app/threat_intel/hunting.py`, `/api/v1/intel/*` |
| 7 | Beaconing timing-only severity policy | **Done (Phase 8 Step 0)** | `BeaconingDetector` default timing-only severity capped at `35` (low); escalates to high severity only in Phase 8 correlation when corroborated by independent signals |
| 8 | Threat Intel UI tab (reputation lookup, watchlist, hunts, provider privacy matrix, feeds) | **Done** | `frontend/src/components/ThreatIntelPanel.tsx` |
| 9 | Real screenshots of Threat Intel tab / Overview ASN breakdown | **Deferred** | Docker Desktop is not installed/running on this Windows host; Playwright capture requires a live stack |
| 10 | Live Tranco-verified untouched Phase 5 corpus | **Deferred** | No live internet/dataset fetch in sandboxed CI; synthetic/fixture benchmarks remain labeled explicitly as such |
| 11 | Compose + PostgreSQL end-to-end hunt test | **Partial** | Migration `0008_threat_intel` and Compose stack verified in GitHub Actions CI (`API (PostgreSQL Integration)` + `Docker Build & Compose Smoke Test`) |

## TLS & SSRF Closure Notes
- Connecting to a pinned public IP uses `Host: <original_host>` for HTTP requests and re-validates every redirect hop (`301`/`302`/`303`/`307`/`308`).
- Mixed public+private DNS resolution is rejected (`all(is_public_ip(ip) for ip in resolved_ips)`).
- TLS certificate verification remains enabled (`httpx` default `verify=True`).
