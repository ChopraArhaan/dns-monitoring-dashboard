# Response Safety Model, Admin Gate & Export Formats

## Step 0.5 Minimal Admin Gate
- Set `ADMIN_TOKEN` via environment variable. In `production` or `staging`, the API refuses to start if `ADMIN_TOKEN` is missing.
- Every mutating/secret-bearing endpoint under `/api/v1/response/*` enforces constant-time `Authorization: Bearer <ADMIN_TOKEN>` verification (`hmac.compare_digest`).
- Do **not** expose the dashboard beyond a trusted network until full RBAC/OIDC auth lands in Phase 11.

## Notification Secrets & Message Safety
- Secrets (webhook URLs, bot tokens, SMTP passwords) are encrypted at rest using `NOTIFICATION_ENCRYPTION_KEY`, write-only in the API, never logged, and masked to the last 4 characters (`****1234`).
- Outbound message content is defanged (`hxxp://`, `evil[.]com`), control/bidi characters are stripped, lengths are capped, and content is escaped per channel.
- Quiet hours use timezone-aware `ZoneInfo` (DST-safe) with optional critical-severity override (`>= 90`).

## Blocklists & Exports (Exports Only — No Direct Resolver Push)
- Auto-block is **OFF** by default; every block requires human approval (`proposed -> active -> rolled_back/expired`).
- Hard-coded `NEVER_BLOCK_DOMAINS` (localhost, `.local`/`.internal`/`.lan`/`.corp`/`.home.arpa`, major infrastructure/top domains) and the Phase 4 allowlist refuse accidental outages with `409 Conflict`.
- Every export hostname is strictly validated (rejects whitespace, newlines, quotes, semicolons, `$`, `#`, slashes).
- Supported export formats: `hosts`, `plain`, `rpz`, `pihole`, `unbound`, `bind` (read-only with `ETag` / `If-None-Match`).

## Honeytokens
- Honeytokens are passive detection canaries (no active interaction with clients). A hit is an internal reconnaissance indicator, not sole proof of compromise.
