# Third-Party Licenses & Attribution

> **Note:** Repository `LICENSE` selection is intentionally pending maintainer decision.
> See dependency audit below for GPL/LGPL/MPL flags.

## Data & Framework Attribution
- **MITRE ATT&CK®:** Enterprise DNS technique subset pinned at `v16.1` (`api/app/investigation/mitre_attack_pinned.json`). © The MITRE Corporation.
- **Public Suffix List (PSL):** Mozilla Foundation (MPL-2.0).
- **Unicode Confusables / IDN:** Unicode Consortium.
- **Threat Intelligence Feeds:** Subject to each configured feed's individual license/terms recorded in `threat_feeds.license_note`.

## Dependency License Audit Summary (2026-12-28)
| Component | Total Scanned | Copyleft / Flagged Packages |
|-----------|---------------|-----------------------------|
| `frontend/` (`npm`) | 312 | **None** (0 GPL/AGPL/LGPL/MPL/UNKNOWN; all MIT/ISC/BSD/Apache-2.0) |
| `api/` (`Python`) | 64 | `psycopg`/`psycopg-binary` (`LGPL-3.0-only`), `certifi`/`hypothesis`/`pathspec` (`MPL-2.0`) |
| `sensor/` (`Python`) | — | **`scapy>=2.5.0` (`GPL-2.0-only`)** — ships **only** in the `sensor` image/package, communicates with `api/` over HTTP JSON |
