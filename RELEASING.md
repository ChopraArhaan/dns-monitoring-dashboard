# Releasing `dns-monitoring-dashboard`

> Do **not** tag `v1.0.0` until maintainer review is complete, `LICENSE` is selected, and
> `v1.0.0-rc.1` has passed the full release checklist.

## Pre-Release Checklist (`v1.0.0-rc.1`)
1. Confirm `LICENSE` file has been added (see `docs/third-party-attribution.md` for dependency flags).
2. Confirm `CI`, `CodeQL`, and `Supply Chain Security` are green on `main`.
3. Trigger **Release (Multi-Arch Dry-Run)** workflow via `workflow_dispatch` with `dry_run=true` and inspect SBOM + checksum artifacts.
4. Review `docs/known-limitations.md` and `CHANGELOG.md`.
5. Run clean-volume smoke test: `docker compose up -d --build` → bootstrap admin → enable 2FA → enroll sensor → verify events.
6. Only after maintainer sign-off: tag `v1.0.0-rc.1` and soak in staging before tagging `v1.0.0`.

## Versioning Policy
Semantic Versioning (`MAJOR.MINOR.PATCH`):
- `MAJOR`: breaking API/schema/config changes
- `MINOR`: backward-compatible features & detectors
- `PATCH`: bug fixes & security patches
