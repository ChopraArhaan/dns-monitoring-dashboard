"""Global route-inventory policy covering every registered FastAPI route (111 routes).

Enforces deny-by-default authorization: any route not explicitly decorated with
`@mark_public` or `require_permission(...)` MUST be declared here with either:
- a permission name from `ROLE_PERMISSIONS`, or
- `"PUBLIC:<justification>"` explaining why unauthenticated access is intentional.
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from fastapi.routing import APIRoute

from app.auth.rbac import ROLE_ADMIN, ROLE_ANALYST, ROLE_SENSOR, ROLE_VIEWER, has_permission

# Complete explicit policy for routes not already decorated directly with
# require_permission() / @mark_public.
ROUTE_AUTH_POLICY: dict[tuple[str, str], str] = {
    # Health, version, metrics (public / scrape)
    ("GET", "/health"): "PUBLIC:Kubernetes/Compose liveness & DB connectivity probe",
    ("GET", "/version"): "PUBLIC:Non-sensitive service name & version banner",
    ("GET", "/metrics"): "PUBLIC:Prometheus scrape endpoint (restrict at ingress in prod)",
    ("GET", "/api/pipeline/status"): "events:read",
    # Ingestion (sensor API key / service role)
    ("POST", "/api/v1/ingest/events"): "ingest:write",
    # Live SSE stream (cookie or single-use stream ticket)
    ("GET", "/api/v1/stream/events"): "events:read",
    # Analytics & events
    ("GET", "/api/v1/analytics/overview"): "events:read",
    ("GET", "/api/v1/events/export"): "events:read",
    ("GET", "/api/v1/events/search"): "events:read",
    ("GET", "/api/v1/events/{event_id}"): "events:read",
    # Saved views
    ("GET", "/api/v1/views"): "events:read",
    ("POST", "/api/v1/views"): "alerts:triage",
    ("DELETE", "/api/v1/views/{view_id}"): "alerts:triage",
    # Alerts
    ("GET", "/api/v1/alerts"): "alerts:read",
    ("GET", "/api/v1/alerts/summary"): "alerts:read",
    ("GET", "/api/v1/alerts/{alert_id}"): "alerts:read",
    ("PATCH", "/api/v1/alerts/{alert_id}/status"): "alerts:triage",
    ("POST", "/api/v1/alerts/bulk-status"): "alerts:triage",
    # Detectors, allowlist, blocklist import, protected brands
    ("GET", "/api/v1/detectors"): "config:read",
    ("POST", "/api/v1/detectors/reload"): "config:write",
    ("PATCH", "/api/v1/detectors/{detector_id}"): "config:write",
    ("GET", "/api/v1/allowlist"): "config:read",
    ("POST", "/api/v1/allowlist"): "config:write",
    ("DELETE", "/api/v1/allowlist/{entry_id}"): "config:write",
    ("POST", "/api/v1/blocklist/import"): "config:write",
    ("GET", "/api/v1/brands"): "config:read",
    ("POST", "/api/v1/brands"): "config:write",
    ("DELETE", "/api/v1/brands/{brand_id}"): "config:write",
    # Devices
    ("GET", "/api/v1/devices"): "events:read",
    ("POST", "/api/v1/devices/backfill"): "config:write",
    ("GET", "/api/v1/devices/{device_key}"): "events:read",
    ("PATCH", "/api/v1/devices/{device_key}"): "alerts:triage",
    ("DELETE", "/api/v1/devices/{device_key}"): "privacy:manage",
    ("GET", "/api/v1/devices/{device_key}/diff"): "events:read",
    ("POST", "/api/v1/devices/{device_key}/expected"): "alerts:triage",
    ("POST", "/api/v1/devices/{device_key}/reset"): "config:write",
    # Threat intelligence
    ("GET", "/api/v1/intel/domain/{domain}"): "events:read",
    ("GET", "/api/v1/intel/feeds"): "config:read",
    ("POST", "/api/v1/intel/feeds/{name}/import-text"): "intel:write",
    ("POST", "/api/v1/intel/feeds/{name}/refresh"): "intel:write",
    ("GET", "/api/v1/intel/hunts"): "events:read",
    ("POST", "/api/v1/intel/hunts"): "intel:write",
    ("GET", "/api/v1/intel/providers"): "config:read",
    ("GET", "/api/v1/intel/reputation/{domain}"): "events:read",
    ("POST", "/api/v1/intel/stix/import"): "intel:write",
    ("POST", "/api/v1/intel/taxii/poll"): "intel:write",
    ("GET", "/api/v1/intel/watchlist"): "events:read",
    ("POST", "/api/v1/intel/watchlist"): "intel:write",
    ("DELETE", "/api/v1/intel/watchlist/{ioc_id}"): "intel:write",
    # Investigation
    ("GET", "/api/v1/investigation/graph/neighbors"): "events:read",
    ("GET", "/api/v1/investigation/incidents"): "alerts:read",
    ("POST", "/api/v1/investigation/incidents/correlate"): "investigation:write",
    ("PATCH", "/api/v1/investigation/incidents/{incident_id}"): "investigation:write",
    ("GET", "/api/v1/investigation/mitre"): "events:read",
    ("GET", "/api/v1/investigation/notes"): "alerts:read",
    ("POST", "/api/v1/investigation/notes"): "investigation:write",
    ("GET", "/api/v1/investigation/passive-dns/domain/{domain}"): "events:read",
    ("GET", "/api/v1/investigation/passive-dns/ip/{ip_addr}"): "events:read",
    ("GET", "/api/v1/investigation/time-travel"): "events:read",
    # Response, blocklists, honeytokens, SIEM & reports
    ("GET", "/api/v1/response/blocks"): "response:read",
    ("GET", "/api/v1/response/blocks/export/{fmt}"): "response:read",
    ("POST", "/api/v1/response/blocks/propose"): "blocks:propose",
    ("POST", "/api/v1/response/blocks/{block_id}/decision"): "blocks:approve",
    ("GET", "/api/v1/response/channels"): "response:read",
    ("POST", "/api/v1/response/channels"): "config:write",
    ("POST", "/api/v1/response/channels/{channel_id}/test"): "config:write",
    ("GET", "/api/v1/response/deliveries"): "response:read",
    ("GET", "/api/v1/response/honeytokens"): "response:read",
    ("POST", "/api/v1/response/honeytokens"): "config:write",
    ("POST", "/api/v1/response/honeytokens/check"): "ingest:write",
    ("POST", "/api/v1/response/honeytokens/{token_id}/retire"): "config:write",
    ("GET", "/api/v1/response/reports/{incident_id}"): "response:read",
    ("GET", "/api/v1/response/siem/cef"): "response:read",
    ("GET", "/api/v1/response/siem/opensearch"): "response:read",
    # AI Analyst
    ("GET", "/api/v1/ai/status"): "events:read",
    ("GET", "/api/v1/ai/config"): "ai:admin",
    ("PUT", "/api/v1/ai/config"): "ai:admin",
    ("POST", "/api/v1/ai/config/kill-switch"): "ai:admin",
    ("GET", "/api/v1/ai/audit"): "ai:admin",
    ("GET", "/api/v1/ai/digests"): "ai:use",
    ("POST", "/api/v1/ai/digests/generate"): "ai:use",
    ("POST", "/api/v1/ai/explain/alert/{alert_id}"): "ai:use",
    ("POST", "/api/v1/ai/explain/incident/{incident_id}"): "ai:use",
    ("POST", "/api/v1/ai/query/execute"): "ai:use",
    ("POST", "/api/v1/ai/query/translate"): "ai:use",
}


def collect_all_api_routes(app: FastAPI) -> list[dict[str, Any]]:
    """Recursively collect every APIRoute including FastAPI 0.12x _IncludedRouter wrappers."""
    results: list[dict[str, Any]] = []

    def _walk(routes: list[Any], prefix: str = "") -> None:
        for r in routes:
            orig = getattr(r, "original_router", None)
            if orig is not None:
                _walk(list(orig.routes), prefix + str(getattr(orig, "prefix", "")))
            elif isinstance(r, APIRoute):
                pub = bool(getattr(r.endpoint, "__auth_public__", False))
                perms = [
                    str(getattr(d.call, "__auth_permission__", ""))
                    for d in r.dependant.dependencies
                    if getattr(d.call, "__auth_permission__", None)
                ]
                full_path = r.path if r.path.startswith(prefix) else prefix + r.path
                for method in sorted(r.methods or []):
                    if method in ("HEAD", "OPTIONS"):
                        continue
                    policy = ROUTE_AUTH_POLICY.get((method, full_path))
                    results.append(
                        {
                            "method": method,
                            "path": full_path,
                            "decorator_public": pub,
                            "decorator_perms": perms,
                            "registry_policy": policy,
                        }
                    )

    _walk(list(app.routes))
    return sorted(results, key=lambda x: (str(x["path"]), str(x["method"])))


def role_matrix_for_permission(permission: str) -> dict[str, bool]:
    """Return expected allow/deny map across all 5 roles (incl. anonymous)."""
    if permission.startswith("PUBLIC"):
        return {
            "anonymous": True,
            ROLE_VIEWER: True,
            ROLE_ANALYST: True,
            ROLE_ADMIN: True,
            ROLE_SENSOR: True,
        }
    return {
        "anonymous": False,
        ROLE_VIEWER: has_permission(ROLE_VIEWER, permission),
        ROLE_ANALYST: has_permission(ROLE_ANALYST, permission),
        ROLE_ADMIN: has_permission(ROLE_ADMIN, permission),
        ROLE_SENSOR: has_permission(ROLE_SENSOR, permission),
    }
