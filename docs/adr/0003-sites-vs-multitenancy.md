# ADR 0003: Site Scoping vs. Full Multi-Tenancy

## Status
Accepted (Phase 11)

## Decision
Phase 11 implements **site/network label scoping** (`site_label` on `sensor_registrations` and optional `site_scope` on `users`) rather than full hard multi-tenant database isolation.

## Rationale
- The primary deployment model is a single organization monitoring multiple networks/sites (HQ, branch, home lab).
- Full multi-tenancy (per-tenant encryption keys, PostgreSQL RLS across every table, cross-tenant quota isolation) adds substantial operational complexity and is deferred to a future major release.

## Current Isolation Guarantees
- Each remote sensor holds a unique, revocable, **ingest-only** API key bound to its `sensor_id`; spoofed `sensor_id` payloads are rejected with `403`.
- A compromised sensor key cannot read events, alerts, configs, or affect other sensors' registrations.
- User sessions and revocation actions are strictly scoped to `actor.user_id` (IDOR-tested).
