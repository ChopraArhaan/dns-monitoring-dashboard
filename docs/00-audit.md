# Repository Audit (`Docs/00-audit.md`)

**Repository:** `ChopraArhaan/dns-monitoring-dashboard`  
**Audit Date:** 2026-11-30  
**Audited Commit:** `e83224c` (`main`)

---

## 1. Executive Summary

`dns-monitoring-dashboard` is currently an early-stage scaffold ("Under Development"). It contains introductory documentation, a high-level project plan, a 1-line Python stub (`Backend/dns_sniffer.py`), and a 9-line static HTML page (`Frontend/index.html`). No application logic, database layer, API endpoints, packet capture, detection rules, tests, or CI/CD pipelines exist yet.

Because the codebase is minimal, there is virtually no legacy code to untangle—we can evolve it cleanly and incrementally into a modular, privilege-separated monorepo.

---

## 2. Current Architecture & Inventory

| Path | Lines | Purpose / State |
| :--- | :---: | :--- |
| [README.md](file:///c:/Users/ASUS/OneDrive/Desktop/dns-monitoring-dashboard/README.md) | 24 | Minimal project overview, objective, learning goals, and "Under Development" status. |
| [Backend/dns_sniffer.py](file:///c:/Users/ASUS/OneDrive/Desktop/dns-monitoring-dashboard/Backend/dns_sniffer.py) | 1 | Stub printing `"DNS Monitoring Dashboard"`. No Scapy, FastAPI, or DB code. |
| [Frontend/index.html](file:///c:/Users/ASUS/OneDrive/Desktop/dns-monitoring-dashboard/Frontend/index.html) | 9 | Static HTML5 page with an `<h1>` heading. No React, TypeScript, Tailwind, or build tooling. |
| [Docs/project-plan.md](file:///c:/Users/ASUS/OneDrive/Desktop/dns-monitoring-dashboard/Docs/project-plan.md) | 55 | Target stack (React + Tailwind, FastAPI, PostgreSQL) and planned features/deployment (Vercel, Render, Neon). |
| [Docs/dns-basics.md](file:///c:/Users/ASUS/OneDrive/Desktop/dns-monitoring-dashboard/Docs/dns-basics.md) | 33 | Educational notes on DNS resolution and common record types (`A`, `AAAA`, `MX`, `CNAME`, `TXT`, `NS`). |
| [Docs/networking-basics.md](file:///c:/Users/ASUS/OneDrive/Desktop/dns-monitoring-dashboard/Docs/networking-basics.md) | 89 | Educational notes on TCP/IP, UDP vs TCP, and port 53. |

### Git History Summary
- 11 commits on `main` (`43ee81a` through `e83224c`), including two merged PRs (`#1`, `#2`) updating `README.md`.
- No branches, tags, releases, GitHub Actions workflows, or issue/PR templates exist.

---

## 3. What Works vs. What Is Stubbed

### What Works
- **Repository structure & docs foundation:** Clean git history, clear initial objective, and beginner-friendly networking/DNS reference docs (`Docs/dns-basics.md`, `Docs/networking-basics.md`).
- **Stub entrypoints:** `Backend/dns_sniffer.py` executes cleanly with Python; `Frontend/index.html` is valid static HTML.

### What Is Stubbed / Missing
- **DNS Sensor (`Backend/dns_sniffer.py`):** No Scapy packet capture, UDP/TCP 53 parsing, query/response pairing, PCAP replay, or synthetic traffic generator.
- **API & Ingestion (`Backend/`):** No FastAPI application, endpoints, WebSocket/SSE stream, async queue, or batch ingestion.
- **Database:** No PostgreSQL schema, SQLAlchemy models, Alembic migrations, time-partitioning, or retention policies.
- **Detection Engine:** No rule-based detectors, statistical/entropy scoring, ML/DGA classifier, behavioral baselining, or threat-intel enrichment.
- **Frontend (`Frontend/`):** No React/TypeScript project, Vite/bundler config, component library, charts, or real-time views.
- **DevOps & Packaging:** No `pyproject.toml`, `requirements.txt`, `package.json`, `Dockerfile`, `docker-compose.yml`, or `.env.example`.

---

## 4. Tech Debt & Structural Gaps

1. **Non-standard directory casing & layout:** `Backend/`, `Frontend/`, `Docs/` use PascalCase and mix the packet sniffer with the future web API inside `Backend/`. Moving to lowercase monorepo directories (`sensor/`, `api/`, `frontend/`, `docs/`, `deploy/`) will prevent import/path issues across Linux/Windows and cleanly separate the privileged sensor from the unprivileged API.
2. **Missing `.gitignore`:** Without `.gitignore`, Python virtual environments, `__pycache__`, `node_modules`, `.env` files, and local PCAP/DB artifacts could easily be committed.
3. **Missing dependency & tooling manifests:** No pinned dependencies (`pyproject.toml`, `package.json`), no linters/formatters (`ruff`, `black`, `mypy`, `eslint`, `prettier`), and no pre-commit hooks.
4. **No licensing or governance files:** No `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, or `CHANGELOG.md`.
5. **Architecture drift vs. `Docs/project-plan.md`:** `project-plan.md` lists cloud-only PaaS targets (Vercel/Render/Neon), which cannot run raw packet capture (`CAP_NET_RAW`). The architecture needs a local/on-prem sensor + Docker Compose stack alongside optional cloud deployment for the central API/UI.

---

## 5. Missing Tests

- **0% test coverage:** No `tests/` directory, no `pytest` or frontend test runner (`vitest` / `playwright`), and no sample PCAP fixtures or synthetic traffic generators for safe, malware-free testing.
- **No CI verification:** No automated lint, type-check, unit test, or container build checks on pull requests.

---

## 6. Security Issues & Risks

Even in its stubbed state, several security and operational risks must be addressed before writing feature code:

1. **Privilege Separation (Critical):** `Backend/dns_sniffer.py` is currently placed inside `Backend/`. Running Scapy packet capture in the same process as the FastAPI web server would require running the entire web API as `root` / `Administrator`. **Remediation:** Isolate packet capture into a minimal `sensor/` process granted only `CAP_NET_RAW` (or reading PCAPs/synthetic streams), communicating with `api/` over an authenticated internal queue or HTTP/gRPC channel.
2. **Secret Management:** No `.gitignore` or `.env.example` exists, creating a high risk of committing `.env` files, database credentials, or third-party threat-intel API keys. **Remediation:** Add `.gitignore`, `.env.example`, and GitHub secret scanning / pre-commit checks.
3. **Network & Privacy Compliance:** A DNS monitor logs sensitive client browsing metadata (source IP, queried domains, timestamps). Without an explicit authorization notice and IP pseudonymization/hashing options, deploying the tool risks privacy violations. **Remediation:** Document authorized-use scope in `README.md` and `SECURITY.md`, and build configurable client-IP hashing/anonymization and retention controls.
4. **Untrusted Input & Parser Hardening:** Future DNS packet parsing (malformed packets, oversized labels, compression pointer loops) and web/AI query interfaces (SQL injection from NL queries) pose DoS and injection risks. **Remediation:** Strict bounds checking in the parser, parameterized queries/DSL allowlists for NL queries, and CodeQL/Dependabot in CI.
5. **Missing Authentication & Transport Security:** No auth, RBAC, rate limiting, CORS policy, or security headers are defined yet.
