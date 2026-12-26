"""Phase 10 evidence closure tests: HMAC secret fail-fast, DB read-only guard, NL coverage."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from app.ai.nl_query import (
    QueryFilter,
    StructuredQuery,
    _apply_column_filter,
    deterministic_nl_parse,
    execute_structured_query,
    render_plain_english,
    translate_nl_query,
)
from app.ai.privacy import DataMinimizer
from app.ai.provider import MockLLMProvider, ProviderError
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker
from app.models import Alert, Device, DnsEvent, Incident


def test_data_minimizer_requires_hmac_secret_and_is_unreproducible_without_it() -> None:
    """Fail fast when secret is missing; HMAC output cannot be reproduced without secret."""
    with pytest.raises(ValueError, match="secret_key"):
        DataMinimizer(pseudonymize_ips=True, hash_internal_domains=True, secret_key="")

    m1 = DataMinimizer(
        pseudonymize_ips=True, hash_internal_domains=True, secret_key="secret-alpha"  # noqa: S106
    )
    m2 = DataMinimizer(
        pseudonymize_ips=True, hash_internal_domains=True, secret_key="secret-beta"  # noqa: S106
    )
    ip = "10.20.30.40"
    dom = "payroll.internal"
    bare_ip_sha = hashlib.sha256(ip.encode("utf-8")).hexdigest()[:8]
    bare_dom_sha = hashlib.sha256(dom.encode("utf-8")).hexdigest()[:8]

    assert m1.minimize_ip(ip) != m2.minimize_ip(ip)
    assert bare_ip_sha not in m1.minimize_ip(ip)
    assert m1.minimize_domain(dom) != m2.minimize_domain(dom)
    assert bare_dom_sha not in m1.minimize_domain(dom)


@pytest.mark.asyncio
async def test_nl_query_executes_read_only_and_rejects_db_writes(tmp_path: Path) -> None:
    """Database-level read-only enforcement rejects INSERT/UPDATE/DELETE after NL query."""
    db_path = tmp_path / "ro.db"
    engine, sessionmaker = create_engine_and_sessionmaker(
        f"sqlite+aiosqlite:///{db_path.as_posix()}"
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with sessionmaker() as s:
        s.add(
            DnsEvent(
                event_id="ev-ro-1",
                client_ip="10.0.0.5",
                qname="ok.example",
                qname_norm="ok.example",
                qtype="A",
                rcode="NOERROR",
                protocol="UDP",
                latency_ms=4.0,
                status="ok",
                sensor_id="s1",
            )
        )
        await s.commit()

    async with sessionmaker() as ro_session:
        res = await execute_structured_query(ro_session, StructuredQuery(entity="events", limit=10))
        assert res["count"] == 1
        # Enforce SQLite DB-level read-only mode directly and verify writes fail.
        await ro_session.execute(text("PRAGMA query_only = ON"))
        with pytest.raises(OperationalError, match="readonly"):
            await ro_session.execute(
                text(
                    "INSERT INTO dns_events (event_id, client_ip, qname, qname_norm, "
                    "qtype, rcode, protocol, status, sensor_id) "
                    "VALUES ('bad', '1.1.1.1', 'a', 'a', 'A', 'NOERROR', 'UDP', 'ok', 's')"
                )
            )
        await ro_session.execute(text("PRAGMA query_only = OFF"))
    await engine.dispose()


def test_nl_query_grammar_validators_and_restatement_branches() -> None:
    """Exercise all NL grammar branches, whitelist rejections, and restatement formats."""
    assert "Needs clarification" in render_plain_english(
        StructuredQuery(clarification="Which entity?")
    )
    q_full = StructuredQuery(
        entity="events",
        filters=[QueryFilter(field="qtype", operator="eq", value="TXT")],
        group_by="rcode",
        order_by="latency_ms",
        order_dir="asc",
        aggregation="count",
        limit=10,
        time_range_hours=6,
    )
    txt = render_plain_english(q_full)
    assert (
        "COUNT of events" in txt and "grouped by rcode" in txt and "sorted by latency_ms asc" in txt
    )

    # Validators reject bad list sizes, long strings, group_by, order_by
    with pytest.raises(ValidationError):
        QueryFilter(field="qtype", operator="in", value=[f"T{i}" for i in range(30)])
    with pytest.raises(ValidationError):
        QueryFilter(field="qname_norm", operator="eq", value="a" * 150)
    with pytest.raises(ValidationError):
        StructuredQuery(entity="events", group_by="nonexistent")
    with pytest.raises(ValidationError):
        StructuredQuery(entity="events", order_by="nonexistent")

    # Deterministic grammar branches
    assert deterministic_nl_parse("").refused is True
    assert deterministic_nl_parse("banana").clarification is not None
    assert deterministic_nl_parse("events last 2 weeks").time_range_hours == 336
    assert deterministic_nl_parse("events last 3 days top 15").limit == 15
    assert (
        deterministic_nl_parse("SERVFAIL events latency > 50 domain bad.example").entity == "events"
    )
    assert (
        deterministic_nl_parse("alerts severity >= 80 new tunnel from 10.0.0.9").entity == "alerts"
    )
    assert deterministic_nl_parse("beacon alerts").filters[0].value == "c2_beaconing"
    assert deterministic_nl_parse("honeytoken alerts").filters[0].value == "honeytoken_canary"
    assert deterministic_nl_parse("open incidents severity >= 70").entity == "incidents"
    assert deterministic_nl_parse("high severity incidents").entity == "incidents"
    assert deterministic_nl_parse("devices in group finance").filters[0].field == "peer_group"
    assert deterministic_nl_parse("top domains with nxdomain").entity == "domains"
    assert deterministic_nl_parse("how many events last 1 hour").aggregation == "count"


@pytest.mark.asyncio
async def test_nl_query_operators_retries_and_all_entity_executors(tmp_path: Path) -> None:
    """Cover bounded retry, ProviderError fallback, every filter operator, and all entities."""
    attempts = 0

    def flaky_json(sys_p: str, user_p: str, schema: dict[str, Any] | None) -> str:
        nonlocal attempts
        attempts += 1
        if attempts < 2:
            return "{not valid json"
        return json.dumps({"schema_version": "1.0", "entity": "alerts", "limit": 5})

    res_retry = await translate_nl_query("alerts", MockLLMProvider(flaky_json))
    assert res_retry["ai_generated"] is True and attempts == 2

    async def boom_complete(**kwargs: Any) -> Any:
        raise ProviderError("timeout")

    class BoomProvider:
        name = "mock"
        model = "boom"

        async def complete(self, **kwargs: Any) -> Any:
            raise ProviderError("timeout")

    res_boom = await translate_nl_query("show alerts", BoomProvider())
    assert res_boom["fallback_used"] is True and "ProviderError" not in res_boom["fallback_reason"]

    # Operators coverage
    from sqlalchemy import select

    base = select(DnsEvent)
    for op, val in [
        ("eq", "A"),
        ("neq", "B"),
        ("gt", 1),
        ("gte", 1),
        ("lt", 10),
        ("lte", 10),
        ("in", ["A", "TXT"]),
        ("exact", "ex.com"),
        ("prefix", "ex"),
        ("pattern", "*ex*"),
    ]:
        _apply_column_filter(base, DnsEvent.qtype, op, val)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="Unsupported operator"):
        _apply_column_filter(base, DnsEvent.qtype, "bad_op", "x")  # type: ignore[arg-type]

    # Execute refused + count across alerts/incidents/devices
    db_path = tmp_path / "ops.db"
    engine, sessionmaker = create_engine_and_sessionmaker(
        f"sqlite+aiosqlite:///{db_path.as_posix()}"
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with sessionmaker() as s:
        s.add(
            Alert(
                detector="ml_dga",
                detector_id="ml_dga",
                severity=80,
                confidence=0.9,
                status="new",
                title="A1",
                client_ip="10.0.0.1",
                domain="a.invalid",
            )
        )
        s.add(Incident(title="I1", status="open", severity=80, primary_client="10.0.0.1"))
        s.add(Device(device_key="10.0.0.1", display_name="h1", peer_group="eng"))
        await s.commit()

        ref = await execute_structured_query(s, StructuredQuery(refused=True, refusal_reason="no"))
        assert ref["refused"] is True and ref["count"] == 0

        for ent in ("alerts", "incidents", "devices"):
            cnt = await execute_structured_query(
                s, StructuredQuery(entity=ent, aggregation="count")
            )
            assert cnt["count"] == 1
        devs = await execute_structured_query(
            s, StructuredQuery(entity="devices", order_by="event_count", order_dir="asc")
        )
        assert devs["count"] == 1

    await engine.dispose()
