"""Tests for /health and /version endpoints."""

from collections.abc import AsyncGenerator

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.db.session import get_db
from app.main import create_app


@pytest.mark.asyncio
async def test_health_endpoint_ok(api_client: AsyncClient) -> None:
    """GET /health returns status=ok and database=connected when DB is healthy."""
    response = await api_client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["database"] == "connected"
    assert payload["service"] == "dns-monitoring-dashboard"
    assert payload["version"] == "0.1.0"


@pytest.mark.asyncio
async def test_health_endpoint_degraded_on_db_error() -> None:
    """GET /health reports degraded when the database query fails."""
    app = create_app(Settings(api_env="test"))

    class BrokenSession:
        async def execute(self, *_args: object, **_kwargs: object) -> None:
            raise RuntimeError("db unreachable")

    async def _broken_db() -> AsyncGenerator[AsyncSession, None]:
        yield BrokenSession()  # type: ignore[misc]

    app.dependency_overrides[get_db] = _broken_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "degraded"
    assert payload["database"] == "error"


@pytest.mark.asyncio
async def test_version_endpoint(api_client: AsyncClient) -> None:
    """GET /version returns service name, version, and environment."""
    response = await api_client.get("/version")
    assert response.status_code == 200
    payload = response.json()
    assert payload == {
        "name": "dns-monitoring-dashboard",
        "version": "0.1.0",
        "environment": "test",
    }
