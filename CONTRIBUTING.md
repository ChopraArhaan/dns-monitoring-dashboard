# Contributing to `dns-monitoring-dashboard`

Thank you for your interest in contributing! This project is evolving into an open-source, explainable DNS threat-detection platform.

## Code of Conduct

All contributors are expected to uphold our [Code of Conduct](CODE_OF_CONDUCT.md).

## Development Workflow

1. **Pick an issue:** Browse open issues (look for `good-first-issue` if you are new) and check the [ROADMAP.md](ROADMAP.md) and active Milestone.
2. **Branching:** `main` is protected. Create a feature branch following the convention:
   - `phase-N/<short-topic>` (e.g., `phase-1/monorepo-setup`, `phase-4/entropy-detector`)
3. **Commits:** Use [Conventional Commits](https://www.conventionalcommits.org/):
   - `feat:` new feature
   - `fix:` bug fix
   - `docs:` documentation updates
   - `test:` adding or updating tests
   - `chore:` maintenance, dependencies, CI
4. **Code Quality:**
   - **Python (`sensor/`, `api/`):** Type hints required; format and lint with `ruff`, `black`, and `mypy`.
   - **Frontend (`frontend/`):** TypeScript required; lint and format with `eslint` and `prettier`.
   - **Privilege separation:** Never run the web API as `root`. Packet-capture code belongs strictly in `sensor/` (`CAP_NET_RAW`).
   - **Safe testing:** Never include real malware or live malicious C2 traffic in tests. Use the traffic simulator or sanitized PCAP fixtures.
   - **Explainability:** Every detection rule or model must record the reasons, features, and score that triggered an alert.
5. **Pull Requests:**
   - Every PR must include **tests**, **documentation updates** (when applicable), and a **CHANGELOG.md** entry.
   - Fill out the [Pull Request Template](.github/PULL_REQUEST_TEMPLATE.md) and link the closing issue (`Closes #<number>`).

## Setting Up Locally

See `README.md` for Docker Compose quickstart and local environment setup (`.env.example`).
