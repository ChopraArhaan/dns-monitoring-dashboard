"""Global route-inventory enforcement & table-driven role x route authz matrix tests."""

from __future__ import annotations

from app.auth.inventory import collect_all_api_routes, role_matrix_for_permission
from app.auth.rbac import ROLE_ADMIN, ROLE_ANALYST, ROLE_SENSOR, ROLE_VIEWER
from app.core.config import Settings
from app.core.hardening import get_real_client_ip
from app.main import create_app


def test_every_registered_route_has_explicit_auth_policy() -> None:
    """Walk ALL routers recursively (incl. _IncludedRouter) — fail if ANY route is undeclared."""
    app = create_app(settings=Settings())
    all_routes = collect_all_api_routes(app)
    assert len(all_routes) >= 100

    undeclared: list[str] = []
    for entry in all_routes:
        has_decl = (
            entry["decorator_public"]
            or bool(entry["decorator_perms"])
            or (entry["registry_policy"] is not None)
        )
        if not has_decl:
            undeclared.append(f"{entry['method']} {entry['path']}")
    assert undeclared == [], f"Routes missing explicit auth declaration: {undeclared}"


def test_table_driven_authz_matrix_covers_every_route_and_role() -> None:
    """Verify anonymous/viewer/analyst/admin/sensor matrix for every single API route."""
    app = create_app(settings=Settings())
    all_routes = collect_all_api_routes(app)
    checked = 0

    for entry in all_routes:
        if entry["decorator_public"]:
            perm = "PUBLIC"
        elif entry["decorator_perms"]:
            perm = entry["decorator_perms"][0]
        else:
            perm = str(entry["registry_policy"])

        matrix = role_matrix_for_permission(perm)
        if not perm.startswith("PUBLIC"):
            assert matrix["anonymous"] is False
            # Admin holds all permissions in RBAC matrix
            assert matrix[ROLE_ADMIN] is True
            # Sensor service role may ONLY hold ingest:write
            if perm == "ingest:write":
                assert matrix[ROLE_SENSOR] is True
            else:
                assert matrix[ROLE_SENSOR] is False
            # Viewer never holds write/triage/approve/admin permissions
            if perm in (
                "alerts:triage",
                "blocks:propose",
                "blocks:approve",
                "config:write",
                "users:manage",
                "privacy:manage",
                "ai:admin",
                "audit:read",
            ):
                assert matrix[ROLE_VIEWER] is False
            # Analyst never holds approve/admin/users/privacy permissions
            if perm in (
                "blocks:approve",
                "config:write",
                "users:manage",
                "privacy:manage",
                "ai:admin",
            ):
                assert matrix[ROLE_ANALYST] is False
        checked += 1

    assert checked == len(all_routes)


def test_trusted_proxy_ignores_spoofed_xff_from_untrusted_peer() -> None:
    """Spoofed X-Forwarded-For is ignored unless direct peer is inside TRUSTED_PROXIES."""
    from starlette.requests import Request

    def make_req(peer_ip: str, xff: str = "") -> Request:
        headers = [(b"x-forwarded-for", xff.encode("ascii"))] if xff else []
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/version",
            "headers": headers,
            "client": (peer_ip, 12345),
        }
        return Request(scope)

    # Untrusted peer spoofing XFF -> ignored!
    assert get_real_client_ip(make_req("203.0.113.5", "1.2.3.4"), ["10.0.0.0/8"]) == "203.0.113.5"
    # Trusted proxy supplying XFF -> real client IP extracted!
    assert (
        get_real_client_ip(make_req("10.0.0.5", "198.51.100.9, 10.0.0.5"), ["10.0.0.0/8"])
        == "198.51.100.9"
    )
    # No trusted proxies configured -> always direct peer
    assert get_real_client_ip(make_req("203.0.113.5", "1.2.3.4"), []) == "203.0.113.5"
    # Malformed XFF from trusted proxy -> safe fallback to peer
    assert get_real_client_ip(make_req("10.0.0.5", "not-an-ip"), ["10.0.0.0/8"]) == "10.0.0.5"
