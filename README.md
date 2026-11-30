# dns-monitoring-dashboard

[![CI](https://github.com/ChopraArhaan/dns-monitoring-dashboard/actions/workflows/ci.yml/badge.svg)](https://github.com/ChopraArhaan/dns-monitoring-dashboard/actions/workflows/ci.yml)

An open-source, **explainable DNS threat-detection platform** built with Scapy, FastAPI, PostgreSQL, and React.

Unlike basic DNS blockers or log viewers, `dns-monitoring-dashboard` is designed to detect **DNS tunneling, DGA domains, fast-flux, cache-poisoning heuristics, DNS rebinding, and C2 beaconing**—and show the exact features, reasons, and score behind every alert.

---

## Architecture

```mermaid
flowchart LR
    S["sensor/ (Scapy, CAP_NET_RAW only)<br/>Live / PCAP / Traffic Simulator"] -->|Batched Events| I["Ingestion Pipeline"]
    I --> DB[("PostgreSQL<br/>(dns_events, clients, alerts)")]
    DB --> API["api/ (FastAPI, non-root)"]
    API -->|REST / WS| FE["frontend/ (React + TypeScript)"]
```

- **`sensor/`** — Isolated packet capture & traffic simulation process running with `CAP_NET_RAW` only (never runs the web API as `root`).
- **`api/`** — Unprivileged FastAPI service, SQLAlchemy 2.x async models, Alembic migrations, and detection engine.
- **`frontend/`** — Vite + React + TypeScript dashboard.
- **`docs/`** — Architecture, audit, and networking/DNS reference guides.
- **`deploy/`** — Deployment references and port/environment documentation.

---

## Roadmap

We are building the platform incrementally across 12 phases—from core capture and real-time UX to behavioral baselining, threat-intel enrichment, attack-chain correlation, and a Plugin SDK.

See **[ROADMAP.md](ROADMAP.md)** for the full 12-phase plan and linked GitHub issues.

---

## Quickstart (Docker Compose)

1. Copy the environment template:
   ```bash
   cp .env.example .env
   ```
2. Start the full stack (`postgres`, `api`, `sensor`, `frontend`):
   ```bash
   docker compose up --build
   ```
3. Open the dashboard at **http://localhost:3000** (API docs at **http://localhost:8000/docs**).

For hot-reload development:
```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

---

## Local Development Setup

### API (`api/`)
```bash
cd api
python -m venv .venv && source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

### Sensor (`sensor/`)
```bash
cd sensor
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

### Frontend (`frontend/`)
```bash
cd frontend
npm install
npm run dev
```

---

## Screenshots

> _Placeholder — UI screenshots and demo GIFs will be added as dashboard views land in Phase 3+._

---

## Authorized Use & Privacy Notice

`dns-monitoring-dashboard` is intended **solely for monitoring networks that you own or are explicitly authorized to monitor**. DNS logs contain sensitive browsing metadata; configurable client-IP pseudonymization/hashing and retention controls are built into the roadmap. See [SECURITY.md](SECURITY.md) for details.

---

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening a pull request.
