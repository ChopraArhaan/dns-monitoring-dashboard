"""End-to-end tests for Phase 10 AI API: disabled mode, admin gate, NL query & digests."""

from __future__ import annotations

import json
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.provider import MockLLMProvider
from app.core.config import Settings
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker, get_db
from app.main import create_app
from app.models import Alert, Device, DnsEvent, Incident, NotificationChannel


@pytest.mark.asyncio
async def test_phase10_ai_disabled_and_admin_config_and_mock_e2e(tmp_path: Path) -> None:
    """Verify AI off-by-default, write-only secrets, NL query, grounded explain, cache & digest."""
    db_path = tmp_path / "p10.db"
    settings = Settings(
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        admin_token="admin-secret-p10",  # noqa: S106
        notification_encryption_key="enc-key-p10",  # noqa: S106
    )
    engine, sessionmaker = create_engine_and_sessionmaker(settings.database_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with sessionmaker() as s:
        s.add(
            DnsEvent(
                event_id="ev-p10-1",
                client_ip="10.0.0.12",
                qname="bad-dga.invalid",
                qname_norm="bad-dga.invalid",
                qtype="TXT",
                rcode="NXDOMAIN",
                protocol="UDP",
                latency_ms=12.5,
                status="ok",
                sensor_id="s1",
            )
        )
        s.add(
            Device(
                device_key="10.0.0.12",
                display_name="laptop-01",
                peer_group="eng",
            )
        )
        s.add(
            Alert(
                detector="ml_dga",
                detector_id="ml_dga",
                severity=85,
                confidence=0.92,
                status="new",
                title="DGA detected on bad-dga.invalid",
                client_ip="10.0.0.12",
                domain="bad-dga.invalid",
                reasons=["Entropy above threshold"],
                evidence_event_ids=["ev-p10-1"],
                mitre_technique="T1568.002",
            )
        )
        s.add(
            Incident(
                title="DGA Chain",
                status="open",
                severity=85,
                confidence=0.90,
                primary_client="10.0.0.12",
                entities=["10.0.0.12", "bad-dga.invalid"],
                finding_ids=[1],
                mitre_techniques=["T1568.002"],
                reasons=["Corroborated alert"],
                timeline=[{"detector": "ml_dga", "severity": 85, "title": "DGA"}],
            )
        )
        s.add(
            NotificationChannel(
                name="digest-ops",
                channel_type="webhook",
                secret_encrypted="",
                secret_last4="",
                enabled=True,
            )
        )
        await s.commit()

    app = create_app(settings=settings)

    async def override_db() -> AsyncGenerator[AsyncSession, None]:
        async with sessionmaker() as sess:
            yield sess

    app.dependency_overrides[get_db] = override_db
    auth = {"Authorization": "Bearer admin-secret-p10"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Off by default
        st = await client.get("/api/v1/ai/status")
        assert st.status_code == 200
        assert st.json()["enabled"] is False
        assert st.json()["configured"] is False

        # 2. NL query works deterministically with AI off
        r_nl_off = await client.post(
            "/api/v1/ai/query/translate",
            json={"question": "show TXT events in the last 24 hours"},
        )
        assert r_nl_off.status_code == 200
        assert r_nl_off.json()["ai_generated"] is False
        assert r_nl_off.json()["fallback_used"] is True
        r_exec = await client.post("/api/v1/ai/query/execute", json=r_nl_off.json()["query"])
        assert r_exec.status_code == 200
        assert r_exec.json()["count"] >= 1

        # 3. Deterministic explain works with AI off + preview_only works
        r_prev = await client.post("/api/v1/ai/explain/alert/1", json={"preview_only": True})
        assert r_prev.status_code == 200
        assert r_prev.json()["preview_only"] is True
        assert "10.0.0.12" not in r_prev.json()["prompt_preview"]

        r_det_exp = await client.post("/api/v1/ai/explain/alert/1", json={})
        assert r_det_exp.status_code == 200
        assert r_det_exp.json()["ai_generated"] is False
        assert "Deterministic summary" in r_det_exp.json()["summary"]["summary"]

        # 4. Admin gate enforced on config & audit
        assert (await client.get("/api/v1/ai/config")).status_code == 401
        assert (await client.get("/api/v1/ai/audit")).status_code == 401

        # 5. Configure provider with write-only API key
        r_cfg = await client.put(
            "/api/v1/ai/config",
            headers=auth,
            json={
                "enabled": True,
                "provider": "openai_compatible",
                "endpoint": "http://localhost:11434/v1",
                "model": "llama3.2",
                "api_key": "sk-test-secret-key-9999",
            },
        )
        assert r_cfg.status_code == 200
        assert "sk-test-secret-key-9999" not in r_cfg.text
        assert r_cfg.json()["api_key_last4"] == "****9999"  # noqa: S105

        # 6. Attach deterministic mock provider for grounded E2E
        def mock_responder(sys_p: str, user_p: str, schema: dict[str, Any] | None) -> str:
            if "StructuredQuery" in user_p:
                return json.dumps(
                    {
                        "schema_version": "1.0",
                        "entity": "alerts",
                        "filters": [{"field": "severity", "operator": "gte", "value": 80}],
                        "time_range_hours": 24,
                        "limit": 25,
                    }
                )
            return json.dumps(
                {
                    "summary": "Alert from ml_dga with severity 85 involving bad-dga.invalid.",
                    "likely_explanation": "Entropy above threshold suggests possible DGA.",
                    "confidence": "high",
                    "benign_alternatives": ["CDN random subdomain"],
                    "recommended_next_steps": [
                        {"action_code": "check_passive_dns", "detail": "Check history."}
                    ],
                    "citations": ["E-DET", "E-SEV", "E-DOM"],
                }
            )

        app.state.ai_provider_override = MockLLMProvider(mock_responder)

        # Grounded AI alert explanation (regenerate bypasses deterministic cache)
        r_ai_exp = await client.post("/api/v1/ai/explain/alert/1", json={"regenerate": True})
        assert r_ai_exp.status_code == 200
        assert r_ai_exp.json()["ai_generated"] is True
        assert r_ai_exp.json()["grounded"] is True

        # Second call hits cache
        r_cache = await client.post("/api/v1/ai/explain/alert/1", json={})
        assert r_cache.json()["cache_hit"] is True

        # Grounded AI NL query
        r_nl_ai = await client.post(
            "/api/v1/ai/query/translate", json={"question": "high severity alerts"}
        )
        assert r_nl_ai.json()["ai_generated"] is True
        r_exec2 = await client.post("/api/v1/ai/query/execute", json=r_nl_ai.json()["query"])
        assert r_exec2.json()["count"] == 1

        # Digest generated & delivered through Phase 9 channel
        r_dig = await client.post(
            "/api/v1/ai/digests/generate",
            json={"period": "daily", "channel_id": 1, "include_ai_narrative": True},
        )
        assert r_dig.status_code == 200
        assert r_dig.json()["data"]["total_events"] == 1
        assert r_dig.json()["delivery_id"] is not None

        # Kill switch disables outbound AI immediately
        r_ks = await client.post(
            "/api/v1/ai/config/kill-switch", headers=auth, json={"active": True}
        )
        assert r_ks.status_code == 200 and r_ks.json()["kill_switch"] is True
        r_after_ks = await client.post(
            "/api/v1/ai/query/translate", json={"question": "show alerts"}
        )
        assert r_after_ks.json()["ai_generated"] is False

        # Audit log recorded without secrets
        r_aud = await client.get("/api/v1/ai/audit", headers=auth)
        assert r_aud.status_code == 200
        assert len(r_aud.json()) >= 4
        assert "sk-test-secret-key-9999" not in r_aud.text

        # Additional endpoints: config GET, digests GET, explain incident, entity queries
        r_get_cfg = await client.get("/api/v1/ai/config", headers=auth)
        assert r_get_cfg.status_code == 200
        assert "sk-test-secret-key-9999" not in r_get_cfg.text

        r_dig_list = await client.get("/api/v1/ai/digests")
        assert r_dig_list.status_code == 200 and len(r_dig_list.json()) >= 1

        r_inc_exp = await client.post("/api/v1/ai/explain/incident/1", json={})
        assert r_inc_exp.status_code == 200
        assert r_inc_exp.json()["evidence_packet"]["entity_type"] == "incident"

        for ent in ("incidents", "devices", "domains"):
            r_ent = await client.post(
                "/api/v1/ai/query/execute",
                json={"schema_version": "1.0", "entity": ent, "filters": [], "limit": 10},
            )
            assert r_ent.status_code == 200 and r_ent.json()["entity"] == ent

        r_cnt = await client.post(
            "/api/v1/ai/query/execute",
            json={
                "schema_version": "1.0",
                "entity": "events",
                "filters": [],
                "aggregation": "count",
                "limit": 10,
            },
        )
        assert r_cnt.status_code == 200 and r_cnt.json()["count"] >= 1

    await engine.dispose()


@pytest.mark.asyncio
async def test_provider_circuit_breaker_http_transport_and_decrypt() -> None:
    """Test OpenAICompatibleProvider via MockTransport, CircuitBreaker, and secret roundtrip."""
    import httpx

    from app.ai.provider import (
        CircuitBreaker,
        DisabledProvider,
        OpenAICompatibleProvider,
        ProviderError,
        create_provider_from_config,
        decrypt_secret,
    )
    from app.core.security import encrypt_secret

    enc = encrypt_secret("my-api-key-1234", "k1")
    assert decrypt_secret(enc, "k1") == "my-api-key-1234"
    assert decrypt_secret("", "k1") == ""

    disabled = create_provider_from_config(
        enabled=False,
        kill_switch=False,
        provider="ollama",
        endpoint="",
        model="",
        api_key_encrypted="",
        encryption_key="",
    )
    assert isinstance(disabled, DisabledProvider)
    with pytest.raises(ProviderError):
        await disabled.complete(system_prompt="s", user_prompt="u")

    active = create_provider_from_config(
        enabled=True,
        kill_switch=False,
        provider="ollama",
        endpoint="http://localhost:11434/v1",
        model="llama3.2",
        api_key_encrypted=enc,
        encryption_key="k1",
    )
    assert isinstance(active, OpenAICompatibleProvider)

    breaker = CircuitBreaker(threshold=2, reset_seconds=60.0)
    assert not breaker.is_open()
    breaker.record_failure()
    breaker.record_failure()
    assert breaker.is_open()
    breaker.record_success()
    assert not breaker.is_open()

    def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": '{"ok": true}'}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            },
        )

    prov_ok = OpenAICompatibleProvider(
        name="ollama",
        endpoint="http://localhost:11434/v1",
        model="llama3.2",
        api_key="test",  # noqa: S106
        breaker=breaker,
        transport=httpx.MockTransport(ok_handler),
    )
    resp = await prov_ok.complete(
        system_prompt="sys", user_prompt="usr", json_schema={"type": "object"}
    )
    assert resp.text == '{"ok": true}'
    assert resp.prompt_tokens == 10

    def fail_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="boom")

    prov_fail = OpenAICompatibleProvider(
        name="ollama",
        endpoint="http://localhost:11434/v1",
        model="llama3.2",
        breaker=CircuitBreaker(threshold=1, reset_seconds=60.0),
        transport=httpx.MockTransport(fail_handler),
    )
    with pytest.raises(ProviderError):
        await prov_fail.complete(system_prompt="s", user_prompt="u")
    with pytest.raises(ProviderError, match="circuit breaker"):
        await prov_fail.complete(system_prompt="s", user_prompt="u")

    def empty_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": []})

    prov_empty = OpenAICompatibleProvider(
        name="ollama",
        endpoint="http://localhost:11434/v1",
        model="llama3.2",
        transport=httpx.MockTransport(empty_handler),
    )
    with pytest.raises(ProviderError, match="empty choices"):
        await prov_empty.complete(system_prompt="s", user_prompt="u")
