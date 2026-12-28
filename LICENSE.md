# Split Licensing Notice

This repository uses **split licensing** by component so that the dashboard, API, and
documentation remain permissively licensed while complying strictly with Scapy's copyleft license:

| Directory / Component | License (SPDX) | Rationale |
|-----------------------|----------------|-----------|
| `api/`, `frontend/`, `docs/`, and other root/config files | **`Apache-2.0`** | No GPL dependencies; communicates with the sensor strictly over HTTP JSON. |
| `sensor/` | **`GPL-2.0-only`** | Links/ships `scapy>=2.5.0`, which is licensed under `GPL-2.0-only`. |

## License Separation Verification
- `api/` and `frontend/` do **not** import, link, or ship `scapy` or `dns_sensor`.
- `sensor/` does **not** import `api/app`.
- Note on GPL compatibility (correction to earlier option summary): **`GPL-3.0-only` cannot be combined with `GPL-2.0-only`** (Scapy is `GPL-2.0-only`, not `GPL-2.0-or-later`). Using split licensing (`Apache-2.0` + `GPL-2.0-only`) avoids that incompatibility cleanly.

Full license texts are located in:
- [`api/LICENSE`](api/LICENSE) (`Apache-2.0`)
- [`frontend/LICENSE`](frontend/LICENSE) (`Apache-2.0`)
- [`docs/LICENSE`](docs/LICENSE) (`Apache-2.0`)
- [`sensor/LICENSE`](sensor/LICENSE) (`GPL-2.0-only`)
