# Roadmap — `dns-monitoring-dashboard`

This roadmap tracks the evolution of `ChopraArhaan/dns-monitoring-dashboard` from an early scaffold into an open-source, explainable DNS threat-detection platform.

- **Repository Audit:** [Docs/00-audit.md](Docs/00-audit.md)
- **Branching Model:** `main` is protected; work happens on `phase-N/<topic>` branches with Conventional Commits and one PR per phase/task.

---

## Phase 1 – Foundation, architecture & DevOps
**Done when:** `docker compose up` brings the whole stack up and CI is green.
- [ ] #4 Restructure repository into clean monorepo layout
- [ ] #5 Set up Docker Compose stack for postgres, api, sensor, and frontend
- [ ] #6 Configure SQLAlchemy models, Alembic migrations, Pydantic schemas, and pytest
- [ ] #7 Add GitHub Actions CI, pre-commit hooks, Dependabot, CodeQL, and secret scanning
- [ ] #8 Rewrite README with Mermaid architecture diagram, quickstart, and authorized-use notice

## Phase 2 – Robust DNS capture & ingestion pipeline
**Done when:** sustains a documented queries/sec benchmark with tests.
- [ ] #9 Implement Scapy DNS sensor for UDP/TCP 53 parsing and query-response pairing
- [ ] #10 Add PCAP replay mode and synthetic DNS traffic generator
- [ ] #11 Build async batched ingestion pipeline with backpressure and drop counters
- [ ] #12 Implement time-partitioned DNS query tables, indexes, retention policy, and rollups

## Phase 3 – Core dashboard & real-time UX
**Done when:** a user can investigate any query within 3 clicks.
- [ ] #13 Add WebSocket/SSE live DNS query stream with pause/resume and filters
- [ ] #14 Build core overview KPIs and analytics charts
- [ ] #15 Implement search, multi-criteria filters, saved views, themes, and CSV/JSON export

## Phase 4 – Detection engine v1, rule-based & statistical
- [ ] #16 Design pluggable Detector interface and explainable Finding schema
- [ ] #17 Implement statistical and rule-based detectors (NXDOMAIN bursts, spikes, TLDs, TXT/ANY, blocklists)
- [ ] #18 Build Alerts table and UI with triage workflow and explainability drawer

## Phase 5 – Advanced threat detection
- [ ] #19 Implement DNS tunneling / exfiltration detector (iodine/dnscat2-style)
- [ ] #20 Build ML-based DGA detector with training script, evaluation metrics, and model card
- [ ] #21 Implement fast-flux, DNS spoofing/cache-poisoning, and DNS rebinding detectors
- [ ] #22 Implement typosquatting and IDN homograph detector against protected-brand list

## Phase 6 – Behavioral baselining & anomaly detection
- [ ] #23 Build per-client and per-device behavioral profiles with learning period
- [ ] #24 Implement anomaly detection, new-behavior alerts, and C2 beaconing detector
- [ ] #25 Build per-device profile UI with timeline and 'what changed' diff

## Phase 7 – Threat intelligence & enrichment
- [ ] #26 Add pluggable enrichment providers (WHOIS/RDAP, GeoIP/ASN, abuse feeds, optional VT/AbuseIPDB)
- [ ] #27 Implement unified explainable domain reputation score
- [ ] #28 Build IOC watchlist, retroactive historical hunting, and optional STIX/TAXII import

## Phase 8 – Investigation tooling
- [ ] #29 Build interactive relationship graph (client <-> domain <-> IP <-> ASN)
- [ ] #30 Implement time-travel replay and passive-DNS resolution history
- [ ] #31 Add attack-chain correlation into incidents, MITRE ATT&CK mapping, and analyst notes

## Phase 9 – Response, alerting & integrations
- [ ] #32 Implement notification channels (email, Slack, Discord, Telegram, webhook) with routing & quiet hours
- [ ] #33 Add blocklist exports (hosts, RPZ, Pi-hole, Unbound/BIND) and approval-gated auto-block workflow
- [ ] #34 Implement honeytoken canary domains
- [ ] #35 Add SIEM/Prometheus exports and auto-generated PDF/Markdown incident reports

## Phase 10 – AI-assisted analyst features
- [ ] #36 Build safe natural-language to validated DSL query translator
- [ ] #37 Add 'Explain this alert' AI summaries and daily/weekly activity digests

## Phase 11 – Security hardening, auth & multi-tenancy
- [ ] #38 Implement authentication (JWT + refresh, Argon2, optional OIDC/SSO, TOTP 2FA) and RBAC
- [ ] #39 Harden API (rate limiting, CORS, security headers, CSRF) and add distributed multi-sensor mode
- [ ] #40 Implement privacy controls (IP pseudonymization, retention per class, GDPR delete/export) and STRIDE threat model

## Phase 12 – Performance, extensibility, docs & release
- [ ] #41 Run load/benchmark tests, optimize queries, and document TimescaleDB/ClickHouse scaling path
- [ ] #42 Create Plugin SDK (2 example plugins) and YAML community detection rule format + test harness
- [ ] #43 Build MkDocs Material docs site, demo mode with seeded data, and publish v1.0.0 release
