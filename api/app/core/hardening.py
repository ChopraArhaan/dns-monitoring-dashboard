"""API hardening middleware: security headers (strict CSP), body limit, and rate limiting."""

from __future__ import annotations

import ipaddress
import time
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware


def get_real_client_ip(request: Request, trusted_proxies: list[str] | None = None) -> str:
    """Return real client IP, honoring X-Forwarded-For ONLY when peer is a trusted proxy."""
    peer_ip = request.client.host if request.client else "unknown"
    if not trusted_proxies or peer_ip == "unknown":
        return peer_ip
    try:
        peer_addr = ipaddress.ip_address(peer_ip)
    except ValueError:
        return peer_ip
    is_trusted = False
    for raw in trusted_proxies:
        try:
            net = ipaddress.ip_network(raw.strip(), strict=False)
            if peer_addr in net:
                is_trusted = True
                break
        except ValueError:
            continue
    if not is_trusted:
        return peer_ip
    xff = request.headers.get("x-forwarded-for", "")
    if not xff:
        return peer_ip
    # Left-most valid IP supplied by the trusted proxy chain
    candidate = xff.split(",")[0].strip()
    try:
        ipaddress.ip_address(candidate)
        return candidate
    except ValueError:
        return peer_ip


SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
    ),
    "X-Frame-Options": "DENY",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}


class InProcessRateLimiter:
    """Sliding-window in-process rate limiter (swap for Redis in multi-replica deploys)."""

    def __init__(self, limit_per_minute: int = 240) -> None:
        self.limit_per_minute = max(1, limit_per_minute)
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        q = self._hits[key]
        while q and (now - q[0]) > 60.0:
            q.popleft()
        if len(q) >= self.limit_per_minute:
            retry_after = max(1, int(60.0 - (now - q[0])))
            return False, retry_after
        q.append(now)
        return True, 0


class SecurityHardeningMiddleware(BaseHTTPMiddleware):
    """Enforce security headers, body size cap, and per-client rate limiting."""

    def __init__(
        self,
        app: Callable[..., Awaitable[None]],
        *,
        max_request_bytes: int = 2_000_000,
        rate_limit_per_minute: int = 240,
    ) -> None:
        super().__init__(app)
        self.max_request_bytes = max_request_bytes
        self.limiter = InProcessRateLimiter(rate_limit_per_minute)

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        # 1. Body size limit check via Content-Length
        cl_header = request.headers.get("content-length")
        if cl_header:
            try:
                if int(cl_header) > self.max_request_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": "Request payload exceeds maximum allowed size"},
                        headers=SECURITY_HEADERS,
                    )
            except ValueError:
                pass

        # 2. Per-client rate limiting (skip health/metrics probes)
        if request.url.path not in ("/health", "/version", "/metrics"):
            settings = getattr(request.app.state, "settings", None)
            proxies = getattr(settings, "trusted_proxies_list", []) if settings else []
            client_key = get_real_client_ip(request, proxies)
            allowed, retry_after = self.limiter.allow(client_key)
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded"},
                    headers={**SECURITY_HEADERS, "Retry-After": str(retry_after)},
                )

        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        dep = getattr(request.state, "auth_deprecation", None)
        if dep:
            response.headers["X-Auth-Deprecation"] = str(dep)
        return response
