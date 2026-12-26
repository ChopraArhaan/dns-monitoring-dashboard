# Security Policy

## Supported Versions
| Version | Supported |
|---------|-----------|
| `main` (Phase 11 pre-1.0) | Yes |
| Older branch snapshots | No |

## Reporting a Vulnerability
Please report security issues privately via **GitHub Security Advisories** (`Security -> Report a vulnerability`) rather than opening a public issue.

## Response Timeline
- **Acknowledgement:** within 48 hours
- **Triage & severity assessment:** within 5 business days
- **Fix / advisory target:** Critical (7 days), High (14 days), Medium (30 days)

## Threat Model & Hardening Docs
- [docs/threat-model.md](docs/threat-model.md) — STRIDE threat model & trust boundaries
- [docs/deployment-hardening.md](docs/deployment-hardening.md) — TLS, mTLS, bootstrap & key rotation
- [docs/ai-privacy-and-threat-model.md](docs/ai-privacy-and-threat-model.md) — Prompt-injection threat model
