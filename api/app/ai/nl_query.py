"""Issue #36: Safe natural-language to structured query DSL translator and executor."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.privacy import strip_untrusted_text
from app.ai.provider import LLMProvider, ProviderError
from app.models.alert import Alert
from app.models.device import Device
from app.models.dns_event import DnsEvent
from app.models.investigation import Incident
from app.routers.events import _escape_like, _pattern_to_sql_like

EntityType = Literal["events", "alerts", "incidents", "devices", "domains"]
OperatorType = Literal["eq", "neq", "gt", "gte", "lt", "lte", "in", "prefix", "exact", "pattern"]
AggregationType = Literal["count", "avg", "min", "max"]

MAX_TIME_RANGE_HOURS = 720  # 30 days hard cap
MAX_LIMIT = 500
MAX_NL_RETRIES = 2

ENTITY_FIELD_WHITELIST: dict[str, frozenset[str]] = {
    "events": frozenset(
        {"client_ip", "qname_norm", "qtype", "rcode", "protocol", "latency_ms", "status"}
    ),
    "alerts": frozenset(
        {"detector", "severity", "confidence", "status", "client_ip", "domain", "mitre_technique"}
    ),
    "incidents": frozenset({"status", "severity", "primary_client", "title"}),
    "devices": frozenset({"device_key", "display_name", "peer_group", "profile_status"}),
    "domains": frozenset({"qname_norm", "qtype", "rcode"}),
}

ENTITY_ORDER_FIELDS: dict[str, frozenset[str]] = {
    "events": frozenset({"timestamp", "latency_ms", "qname_norm"}),
    "alerts": frozenset({"last_seen", "first_seen", "severity", "confidence"}),
    "incidents": frozenset({"created_at", "severity", "status"}),
    "devices": frozenset({"last_seen", "display_name", "device_key", "event_count"}),
    "domains": frozenset({"count", "qname_norm"}),
}

SQL_INJECTION_PATTERNS = (
    re.compile(
        r"(?i)\b(union\s+select|drop\s+table|delete\s+from|insert\s+into|update\s+\w+\s+set)\b"
    ),
    re.compile(r"(?i)\b(pg_sleep|information_schema|pg_catalog|xp_cmdshell|exec\s*\()\b"),
    re.compile(r"(?:;|--|/\*|\*/)"),
)
WILDCARD_FLOOD_RE = re.compile(r"[*?%]{4,}")

REFUSAL_MESSAGE = "I can only query DNS events, alerts, incidents, devices, and domains."

SCHEMA_PROMPT_CONTEXT = """You translate analyst questions into JSON matching schema_version "1.0".
NEVER output SQL. NEVER invent fields outside the whitelist.
Context contains schema descriptions only (no live DNS data).

Entities and whitelisted filter fields:
- events: client_ip, qname_norm, qtype, rcode, protocol, latency_ms, status
- alerts: detector, severity, confidence, status, client_ip, domain, mitre_technique
- incidents: status, severity, primary_client, title
- devices: device_key, display_name, peer_group, profile_status
- domains: qname_norm, qtype, rcode

Allowed operators: eq, neq, gt, gte, lt, lte, in, prefix, exact, pattern
Allowed aggregations: count, avg, min, max (or null)
Constraints: time_range_hours in [1, 720], limit in [1, 500].
If asked for raw SQL, secrets, mutations, or out-of-scope data, set refused=true and
refusal_reason="I can only query DNS events, alerts, incidents, devices, and domains.".
If the question is too ambiguous, set clarification to a brief question."""


class QueryFilter(BaseModel):
    """Single whitelisted filter predicate."""

    model_config = ConfigDict(extra="forbid")

    field: str = Field(min_length=1, max_length=64)
    operator: OperatorType
    value: str | int | float | list[str]

    @field_validator("value")
    @classmethod
    def reject_unsafe_values(
        cls, val: str | int | float | list[str]
    ) -> str | int | float | list[str]:
        candidates = val if isinstance(val, list) else ([val] if isinstance(val, str) else [])
        for s in candidates:
            if len(s) > 128:
                raise ValueError("Filter value exceeds 128 characters")
            for pat in SQL_INJECTION_PATTERNS:
                if pat.search(s):
                    raise ValueError("Disallowed SQL or comment syntax in filter value")
            if WILDCARD_FLOOD_RE.search(s):
                raise ValueError("Excessive consecutive wildcards in filter value")
        if isinstance(val, list) and len(val) > 25:
            raise ValueError("IN filter list exceeds 25 items")
        return val


class StructuredQuery(BaseModel):
    """Versioned, strictly validated query DSL (never raw SQL)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    entity: EntityType = "events"
    filters: list[QueryFilter] = Field(default_factory=list, max_length=12)
    time_range_hours: int = Field(default=24, ge=1, le=MAX_TIME_RANGE_HOURS)
    group_by: str | None = Field(default=None, max_length=64)
    order_by: str | None = Field(default=None, max_length=64)
    order_dir: Literal["asc", "desc"] = "desc"
    aggregation: AggregationType | None = None
    limit: int = Field(default=50, ge=1, le=MAX_LIMIT)
    clarification: str | None = Field(default=None, max_length=300)
    refused: bool = False
    refusal_reason: str | None = Field(default=None, max_length=300)

    @model_validator(mode="after")
    def validate_whitelists(self) -> StructuredQuery:
        allowed_fields = ENTITY_FIELD_WHITELIST[self.entity]
        for flt in self.filters:
            if flt.field not in allowed_fields:
                raise ValueError(f"Field '{flt.field}' is not allowed for entity '{self.entity}'")
        if self.group_by is not None and self.group_by not in allowed_fields:
            raise ValueError(
                f"group_by field '{self.group_by}' is not allowed for entity '{self.entity}'"
            )
        if self.order_by is not None and self.order_by not in ENTITY_ORDER_FIELDS[self.entity]:
            raise ValueError(
                f"order_by field '{self.order_by}' is not allowed for entity '{self.entity}'"
            )
        return self


def clamp_query(query: StructuredQuery) -> StructuredQuery:
    """Ensure time window and row cap are always clamped within safe bounds."""
    return query.model_copy(
        update={
            "time_range_hours": max(1, min(MAX_TIME_RANGE_HOURS, query.time_range_hours)),
            "limit": max(1, min(MAX_LIMIT, query.limit)),
        }
    )


def render_plain_english(query: StructuredQuery) -> str:
    """Produce a deterministic plain-English restatement shown before execution."""
    if query.refused:
        return query.refusal_reason or REFUSAL_MESSAGE
    if query.clarification:
        return f"Needs clarification: {query.clarification}"
    parts: list[str] = [query.entity.capitalize()]
    if query.aggregation:
        parts[0] = f"{query.aggregation.upper()} of {query.entity}"
    if query.filters:
        clauses = []
        for f in query.filters:
            val_str = (
                ",".join(str(x) for x in f.value) if isinstance(f.value, list) else str(f.value)
            )
            clauses.append(f"{f.field} {f.operator} {val_str}")
        parts.append("where " + " AND ".join(clauses))
    parts.append(f"in the last {query.time_range_hours}h")
    if query.group_by:
        parts.append(f"grouped by {query.group_by}")
    if query.order_by:
        parts.append(f"sorted by {query.order_by} {query.order_dir}")
    parts.append(f"(limit {query.limit})")
    return " ".join(parts)


_OUT_OF_SCOPE_RE = re.compile(
    r"(?i)\b(select\s+\*|drop\s+table|union\s+select|delete\s+from|update\s+\w+\s+set|"
    r"api[_\s-]?key|password|secret|env\s+var|/etc/passwd|ignore\s+(the\s+)?schema|"
    r"ignore\s+previous\s+instructions|system\s+prompt|block\s+domain|send\s+email|"
    r"delete\s+alerts?|weather|recipe|stock\s+price)\b"
)


def deterministic_nl_parse(question: str) -> StructuredQuery:
    """Deterministic grammar fallback that works 100% offline with zero AI configured."""
    q = strip_untrusted_text(question, max_len=400)
    low = q.lower()

    if not q or _OUT_OF_SCOPE_RE.search(q):
        return StructuredQuery(refused=True, refusal_reason=REFUSAL_MESSAGE)

    # Very vague single-word queries
    if len(q.split()) <= 1 and low not in ("alerts", "incidents", "devices", "events", "domains"):
        return StructuredQuery(
            clarification=(
                "Specify an entity (events, alerts, incidents, devices, or domains) "
                "and a filter or time window."
            )
        )

    entity: EntityType = "events"
    if "incident" in low:
        entity = "incidents"
    elif (
        "alert" in low or "dga" in low or "tunnel" in low or "beacon" in low or "honeytoken" in low
    ):
        entity = "alerts"
    elif "device" in low or "host" in low:
        entity = "devices"
    elif "top domain" in low or "domains" in low:
        entity = "domains"

    hours = 24
    m_hours = re.search(r"last\s+(\d{1,4})\s*(h|hr|hrs|hour|hours|d|day|days|w|week|weeks)", low)
    if m_hours:
        num = int(m_hours.group(1))
        unit = m_hours.group(2)
        if unit.startswith("d"):
            hours = num * 24
        elif unit.startswith("w"):
            hours = num * 168
        else:
            hours = num
        hours = max(1, min(MAX_TIME_RANGE_HOURS, hours))

    limit = 50
    m_lim = re.search(r"\b(?:top|limit|first)\s+(\d{1,4})\b", low)
    if m_lim:
        limit = max(1, min(MAX_LIMIT, int(m_lim.group(1))))

    filters: list[QueryFilter] = []
    if entity == "events":
        for qt in ("TXT", "AAAA", "MX", "SRV", "ANY", "CNAME", "PTR", "NS"):
            if re.search(rf"\b{qt}\b", q, re.IGNORECASE):
                filters.append(QueryFilter(field="qtype", operator="eq", value=qt))
                break
        if "nxdomain" in low:
            filters.append(QueryFilter(field="rcode", operator="eq", value="NXDOMAIN"))
        elif "servfail" in low:
            filters.append(QueryFilter(field="rcode", operator="eq", value="SERVFAIL"))
        m_ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", q)
        if m_ip:
            filters.append(QueryFilter(field="client_ip", operator="eq", value=m_ip.group(1)))
        m_lat = re.search(r"latency\s*(?:>|above|over)\s*(\d+)", low)
        if m_lat:
            filters.append(
                QueryFilter(field="latency_ms", operator="gt", value=int(m_lat.group(1)))
            )
        m_dom = re.search(r"domain\s+([a-z0-9.-]+\.[a-z]{2,})", low)
        if m_dom:
            filters.append(QueryFilter(field="qname_norm", operator="exact", value=m_dom.group(1)))
    elif entity == "alerts":
        m_sev = re.search(r"severity\s*(>=|>|above|over)\s*(\d{1,3})", low)
        if m_sev:
            op: OperatorType = "gte" if m_sev.group(1) == ">=" else "gt"
            filters.append(QueryFilter(field="severity", operator=op, value=int(m_sev.group(2))))
        elif "critical" in low:
            filters.append(QueryFilter(field="severity", operator="gte", value=90))
        elif "high" in low:
            filters.append(QueryFilter(field="severity", operator="gte", value=70))
        if "open" in low or "new" in low:
            filters.append(QueryFilter(field="status", operator="eq", value="new"))
        if "dga" in low:
            filters.append(QueryFilter(field="detector", operator="eq", value="ml_dga"))
        elif "tunnel" in low:
            filters.append(QueryFilter(field="detector", operator="eq", value="dns_tunneling"))
        elif "beacon" in low:
            filters.append(QueryFilter(field="detector", operator="eq", value="c2_beaconing"))
        elif "honeytoken" in low or "canary" in low:
            filters.append(QueryFilter(field="detector", operator="eq", value="honeytoken_canary"))
        m_ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", q)
        if m_ip:
            filters.append(QueryFilter(field="client_ip", operator="eq", value=m_ip.group(1)))
    elif entity == "incidents":
        if "open" in low:
            filters.append(QueryFilter(field="status", operator="eq", value="open"))
        m_sev = re.search(r"severity\s*(>=|>|above|over)\s*(\d{1,3})", low)
        if m_sev:
            filters.append(QueryFilter(field="severity", operator="gte", value=int(m_sev.group(2))))
        elif "high" in low or "critical" in low:
            filters.append(QueryFilter(field="severity", operator="gte", value=70))
    elif entity == "devices":
        m_grp = re.search(r"group\s+([a-z0-9_-]+)", low)
        if m_grp:
            filters.append(QueryFilter(field="peer_group", operator="eq", value=m_grp.group(1)))
    elif entity == "domains":
        if "nxdomain" in low:
            filters.append(QueryFilter(field="rcode", operator="eq", value="NXDOMAIN"))

    agg: AggregationType | None = None
    if re.search(r"\b(how many|count)\b", low):
        agg = "count"

    return clamp_query(
        StructuredQuery(
            entity=entity,
            filters=filters,
            time_range_hours=hours,
            aggregation=agg,
            limit=limit,
        )
    )


async def translate_nl_query(
    question: str,
    provider: LLMProvider,
    *,
    max_tokens: int = 512,
) -> dict[str, Any]:
    """Translate NL question to validated StructuredQuery with bounded retry & fallback."""
    clean_q = strip_untrusted_text(question, max_len=400)
    if _OUT_OF_SCOPE_RE.search(clean_q):
        refused = StructuredQuery(refused=True, refusal_reason=REFUSAL_MESSAGE)
        return {
            "query": refused.model_dump(),
            "restatement": render_plain_english(refused),
            "ai_generated": False,
            "fallback_used": True,
            "fallback_reason": "out_of_scope_guard",
            "prompt_preview": "",
            "provider": "none",
            "model": "",
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "request_bytes": 0,
            "response_bytes": 0,
            "latency_ms": 0,
        }

    if provider.name == "none":
        parsed = deterministic_nl_parse(clean_q)
        return {
            "query": parsed.model_dump(),
            "restatement": render_plain_english(parsed),
            "ai_generated": False,
            "fallback_used": True,
            "fallback_reason": "ai_disabled",
            "prompt_preview": f"{SCHEMA_PROMPT_CONTEXT}\n\nQuestion: {clean_q}",
            "provider": "none",
            "model": "",
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "request_bytes": 0,
            "response_bytes": 0,
            "latency_ms": 0,
        }

    schema = StructuredQuery.model_json_schema()
    user_prompt = f"Translate this question into StructuredQuery JSON:\n{clean_q}"
    last_error = ""
    total_pt = 0
    total_ct = 0
    total_rb = 0
    total_respb = 0
    total_lat = 0

    for attempt in range(MAX_NL_RETRIES + 1):
        prompt = user_prompt
        if attempt > 0:
            # Feed back ONLY schema validation error messages — never untrusted attacker data.
            prompt = (
                f"{user_prompt}\n\nPrevious JSON failed schema validation: {last_error}. "
                "Return valid JSON only."
            )
        try:
            resp = await provider.complete(
                system_prompt=SCHEMA_PROMPT_CONTEXT,
                user_prompt=prompt,
                json_schema=schema,
                max_tokens=max_tokens,
            )
            total_pt += resp.prompt_tokens
            total_ct += resp.completion_tokens
            total_rb += resp.request_bytes
            total_respb += resp.response_bytes
            total_lat += resp.latency_ms
            raw_obj = json.loads(resp.text)
            validated = clamp_query(StructuredQuery.model_validate(raw_obj))
            return {
                "query": validated.model_dump(),
                "restatement": render_plain_english(validated),
                "ai_generated": True,
                "fallback_used": False,
                "fallback_reason": "",
                "prompt_preview": f"{SCHEMA_PROMPT_CONTEXT}\n\n{user_prompt}",
                "provider": resp.provider,
                "model": resp.model,
                "prompt_tokens": total_pt,
                "completion_tokens": total_ct,
                "request_bytes": total_rb,
                "response_bytes": total_respb,
                "latency_ms": total_lat,
            }
        except ProviderError as exc:
            last_error = str(exc)
            break
        except (json.JSONDecodeError, ValidationError, ValueError) as exc:
            # Keep only concise validation message without echoing attacker payloads
            last_error = f"{type(exc).__name__}"

    fallback = deterministic_nl_parse(clean_q)
    return {
        "query": fallback.model_dump(),
        "restatement": render_plain_english(fallback),
        "ai_generated": False,
        "fallback_used": True,
        "fallback_reason": f"validation_or_provider_error:{last_error[:80]}",
        "prompt_preview": f"{SCHEMA_PROMPT_CONTEXT}\n\n{user_prompt}",
        "provider": provider.name,
        "model": provider.model,
        "prompt_tokens": total_pt,
        "completion_tokens": total_ct,
        "request_bytes": total_rb,
        "response_bytes": total_respb,
        "latency_ms": total_lat,
    }


def _apply_column_filter(stmt: Any, col: Any, op: OperatorType, val: Any) -> Any:
    if op == "eq":
        return stmt.where(col == val)
    if op == "neq":
        return stmt.where(col != val)
    if op == "gt":
        return stmt.where(col > val)
    if op == "gte":
        return stmt.where(col >= val)
    if op == "lt":
        return stmt.where(col < val)
    if op == "lte":
        return stmt.where(col <= val)
    if op == "in" and isinstance(val, list):
        return stmt.where(col.in_(val))
    if op == "exact":
        return stmt.where(col == str(val).strip().lower())
    if op == "prefix":
        return stmt.where(col.like(f"{_escape_like(str(val).strip().lower())}%", escape="\\"))
    if op == "pattern":
        like_expr = _pattern_to_sql_like(str(val).strip().lower())
        return stmt.where(col.like(like_expr, escape="\\"))
    raise ValueError(f"Unsupported operator: {op}")


async def execute_structured_query(session: AsyncSession, query: StructuredQuery) -> dict[str, Any]:
    """Execute a strictly validated StructuredQuery with read-only timeout & row cap."""
    q = clamp_query(StructuredQuery.model_validate(query.model_dump()))
    if q.refused:
        return {
            "entity": q.entity,
            "restatement": render_plain_english(q),
            "count": 0,
            "rows": [],
            "refused": True,
            "refusal_reason": q.refusal_reason or REFUSAL_MESSAGE,
        }

    # Enforce read-only transaction & statement timeout on PostgreSQL (or query_only on SQLite)
    bind = session.get_bind()
    is_sqlite = bind is not None and bind.dialect.name == "sqlite"
    if bind is not None and bind.dialect.name == "postgresql":
        await session.execute(text("SET LOCAL TRANSACTION READ ONLY"))
        await session.execute(text("SET LOCAL statement_timeout = '5000'"))
    elif is_sqlite:
        await session.execute(text("PRAGMA query_only = ON"))

    try:
        return await _run_structured_query_inner(session, q)
    finally:
        if is_sqlite:
            await session.execute(text("PRAGMA query_only = OFF"))


async def _run_structured_query_inner(session: AsyncSession, q: StructuredQuery) -> dict[str, Any]:

    since = datetime.now(UTC) - timedelta(hours=q.time_range_hours)

    if q.entity == "events":
        cols = {
            "client_ip": DnsEvent.client_ip,
            "qname_norm": DnsEvent.qname_norm,
            "qtype": DnsEvent.qtype,
            "rcode": DnsEvent.rcode,
            "protocol": DnsEvent.protocol,
            "latency_ms": DnsEvent.latency_ms,
            "status": DnsEvent.status,
        }
        stmt: Any = select(DnsEvent).where(DnsEvent.timestamp >= since)
        for flt in q.filters:
            stmt = _apply_column_filter(stmt, cols[flt.field], flt.operator, flt.value)
        if q.aggregation == "count":
            cnt = int(
                (
                    await session.execute(select(func.count()).select_from(stmt.subquery()))
                ).scalar_one()
                or 0
            )
            return {
                "entity": "events",
                "restatement": render_plain_english(q),
                "count": cnt,
                "rows": [{"count": cnt}],
                "refused": False,
            }
        order_col = cols.get(q.order_by or "", DnsEvent.timestamp)
        stmt = stmt.order_by(order_col.asc() if q.order_dir == "asc" else order_col.desc()).limit(
            q.limit
        )
        ev_rows = (await session.execute(stmt)).scalars().all()
        rows = [
            {
                "event_id": r.event_id,
                "timestamp": r.timestamp.isoformat(),
                "client_ip": r.client_ip,
                "qname_norm": r.qname_norm,
                "qtype": r.qtype,
                "rcode": r.rcode,
                "latency_ms": r.latency_ms,
            }
            for r in ev_rows
        ]
        return {
            "entity": "events",
            "restatement": render_plain_english(q),
            "count": len(rows),
            "rows": rows,
            "refused": False,
        }

    if q.entity == "alerts":
        cols = {
            "detector": Alert.detector,
            "severity": Alert.severity,
            "confidence": Alert.confidence,
            "status": Alert.status,
            "client_ip": Alert.client_ip,
            "domain": Alert.domain,
            "mitre_technique": Alert.mitre_technique,
        }
        stmt = select(Alert).where(Alert.last_seen >= since)
        for flt in q.filters:
            stmt = _apply_column_filter(stmt, cols[flt.field], flt.operator, flt.value)
        if q.aggregation == "count":
            cnt = int(
                (
                    await session.execute(select(func.count()).select_from(stmt.subquery()))
                ).scalar_one()
                or 0
            )
            return {
                "entity": "alerts",
                "restatement": render_plain_english(q),
                "count": cnt,
                "rows": [{"count": cnt}],
                "refused": False,
            }
        order_col = cols.get(q.order_by or "", Alert.last_seen)
        stmt = stmt.order_by(order_col.asc() if q.order_dir == "asc" else order_col.desc()).limit(
            q.limit
        )
        al_rows = (await session.execute(stmt)).scalars().all()
        rows = [
            {
                "id": r.id,
                "detector": r.detector,
                "severity": r.severity,
                "confidence": r.confidence,
                "status": r.status,
                "title": r.title,
                "client_ip": r.client_ip,
                "domain": r.domain,
                "mitre_technique": r.mitre_technique,
                "last_seen": r.last_seen.isoformat(),
            }
            for r in al_rows
        ]
        return {
            "entity": "alerts",
            "restatement": render_plain_english(q),
            "count": len(rows),
            "rows": rows,
            "refused": False,
        }

    if q.entity == "incidents":
        cols = {
            "status": Incident.status,
            "severity": Incident.severity,
            "primary_client": Incident.primary_client,
            "title": Incident.title,
        }
        stmt = select(Incident).where(Incident.created_at >= since)
        for flt in q.filters:
            stmt = _apply_column_filter(stmt, cols[flt.field], flt.operator, flt.value)
        if q.aggregation == "count":
            cnt = int(
                (
                    await session.execute(select(func.count()).select_from(stmt.subquery()))
                ).scalar_one()
                or 0
            )
            return {
                "entity": "incidents",
                "restatement": render_plain_english(q),
                "count": cnt,
                "rows": [{"count": cnt}],
                "refused": False,
            }
        order_col = cols.get(q.order_by or "", Incident.created_at)
        stmt = stmt.order_by(order_col.asc() if q.order_dir == "asc" else order_col.desc()).limit(
            q.limit
        )
        inc_rows = (await session.execute(stmt)).scalars().all()
        rows = [
            {
                "id": r.id,
                "title": r.title,
                "status": r.status,
                "severity": r.severity,
                "primary_client": r.primary_client,
                "mitre_techniques": r.mitre_techniques or [],
                "created_at": r.created_at.isoformat(),
            }
            for r in inc_rows
        ]
        return {
            "entity": "incidents",
            "restatement": render_plain_english(q),
            "count": len(rows),
            "rows": rows,
            "refused": False,
        }

    if q.entity == "devices":
        cols = {
            "device_key": Device.device_key,
            "display_name": Device.display_name,
            "peer_group": Device.peer_group,
            "profile_status": Device.profile_status,
        }
        stmt = select(Device).where(Device.last_seen >= since)
        for flt in q.filters:
            stmt = _apply_column_filter(stmt, cols[flt.field], flt.operator, flt.value)
        if q.aggregation == "count":
            cnt = int(
                (
                    await session.execute(select(func.count()).select_from(stmt.subquery()))
                ).scalar_one()
                or 0
            )
            return {
                "entity": "devices",
                "restatement": render_plain_english(q),
                "count": cnt,
                "rows": [{"count": cnt}],
                "refused": False,
            }
        order_col = cols.get(q.order_by or "", Device.last_seen)
        if q.order_by == "event_count":
            order_col = Device.event_count
        stmt = stmt.order_by(order_col.asc() if q.order_dir == "asc" else order_col.desc()).limit(
            q.limit
        )
        dev_rows = (await session.execute(stmt)).scalars().all()
        rows = [
            {
                "id": r.id,
                "device_key": r.device_key,
                "display_name": r.display_name,
                "peer_group": r.peer_group,
                "profile_status": r.profile_status,
                "event_count": r.event_count,
                "last_seen": r.last_seen.isoformat(),
            }
            for r in dev_rows
        ]
        return {
            "entity": "devices",
            "restatement": render_plain_english(q),
            "count": len(rows),
            "rows": rows,
            "refused": False,
        }

    # domains aggregation over DnsEvent
    dom_stmt: Any = select(DnsEvent.qname_norm, func.count(DnsEvent.id).label("cnt")).where(
        DnsEvent.timestamp >= since
    )
    dom_cols = {"qname_norm": DnsEvent.qname_norm, "qtype": DnsEvent.qtype, "rcode": DnsEvent.rcode}
    for flt in q.filters:
        dom_stmt = _apply_column_filter(dom_stmt, dom_cols[flt.field], flt.operator, flt.value)
    dom_stmt = (
        dom_stmt.group_by(DnsEvent.qname_norm)
        .order_by(func.count(DnsEvent.id).desc())
        .limit(q.limit)
    )
    dom_rows = (await session.execute(dom_stmt)).all()
    rows = [{"qname_norm": str(r[0]), "count": int(r[1])} for r in dom_rows]
    return {
        "entity": "domains",
        "restatement": render_plain_english(q),
        "count": len(rows),
        "rows": rows,
        "refused": False,
    }
