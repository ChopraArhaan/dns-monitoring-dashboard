# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Monorepo layout (`sensor/`, `api/`, `frontend/`, `docs/`, `deploy/`) preserving git history (`#4`).
- `.gitignore` and `.env.example` documenting all environment variables (`#4`).
- `sensor/` Python package skeleton with `SensorSettings` (`#4`).
- `api/` FastAPI application with `/health`, `/version`, and `pydantic-settings` (`#4`).
- `frontend/` Vite + React + TypeScript dashboard calling `/health` (`#4`).
- Multi-stage, non-root Dockerfiles and `docker-compose.yml` + `docker-compose.dev.yml` (`#5`).
- SQLAlchemy 2.x models (`clients`, `dns_events`, `alerts`), initial Alembic migration, and `pytest` suite (`#6`).
- GitHub Actions CI (`ruff`, `black`, `mypy`, `pytest`, `eslint`, `prettier`, Vite build, Docker build), CodeQL, Dependabot, and `.pre-commit-config.yaml` (`#7`).
- Rewritten `README.md` with Mermaid architecture diagram, quickstart, and authorized-use notice (`#8`).
