# Threat Intelligence Privacy Matrix, Feeds & Licensing

## Privacy-by-Default Design
- All external/third-party lookups are **OFF by default** and opt-in per provider.
- Outbound lookups only fire for domains/IPs that already raised a finding or hit the watchlist — never for all passive DNS traffic and never for internal/RFC1918/loopback/link-local IPs.
- API keys are loaded strictly from environment variables (`VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`), never persisted in the DB, never logged, and never returned by `/api/v1/intel/providers`.
- Every user-supplied URL (feeds, TAXII 2.1) passes SSRF validation (`api/app/threat_intel/ssrf.py`): `http`/`https` only, DNS resolution blocking private/loopback/link-local/metadata IPs, redirect re-validation, size caps, and timeouts.

## Provider Privacy Matrix

| Provider | Default | Privacy Level | Data Shared | Key Required |
|----------|---------|---------------|-------------|--------------|
| `geoip_asn` | On (if local DB set) | `offline_local` | None (100% local DB lookup) | No (DB-IP Lite) / Yes (MaxMind EULA) |
| `rdap` | Off | `public_lookup_opt_in` | Registered domain only (flagged/watchlist) | No |
| `virustotal` | Off | `third_party_keyed_opt_in` | Flagged domain or public IP | Yes (`VIRUSTOTAL_API_KEY`) |
| `abuseipdb` | Off | `third_party_keyed_opt_in` | Flagged public IP only | Yes (`ABUSEIPDB_API_KEY`) |

## Feeds & Licensing Table

| Feed | Attribution | License / Terms Note | Redistribution |
|------|-------------|----------------------|----------------|
| URLhaus (`urlhaus.abuse.ch`) | abuse.ch URLhaus | CC0 / abuse.ch Terms (attribution recommended) | Do not commit bulk snapshots to repo |
| OpenPhish Community | OpenPhish Community | Free for research/non-commercial use | Do not commit bulk snapshots to repo |
| DB-IP Lite (optional local JSON) | DB-IP | CC BY 4.0 (attribution required) | User-downloaded; not committed |
| MaxMind GeoLite2 (optional) | MaxMind | Account + GeoLite2 EULA required | User-downloaded; not committed |

## Domain Reputation Score (`reputation_weights.yaml`)
- Range `0–100` (higher = higher risk). **Not a calibrated probability.**
- Signals that are unavailable (`domain_age_nrd`, `virustotal`, `nxdomain_ratio`) are reported as `status: "unknown"` and excluded from coverage confidence rather than treated as safe (`0`).
