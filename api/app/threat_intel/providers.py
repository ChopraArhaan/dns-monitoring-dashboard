"""Pluggable enrichment providers with persistent cache, rate limiting & circuit breaker."""

from __future__ import annotations

import json
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.models.threat_intel import EnrichmentCache
from app.threat_intel.ssrf import is_public_ip, safe_fetch_bytes

PrivacyLevel = Literal["offline_local", "public_lookup_opt_in", "third_party_keyed_opt_in"]


@dataclass
class ProviderMetadata:
    """Declared metadata, cost, rate limit, TTL, and privacy level for an enricher."""

    name: str
    subject_types: tuple[str, ...]
    privacy_level: PrivacyLevel
    data_sent: str
    cost_tier: str = "free"
    ttl_seconds: int = 86400
    neg_ttl_seconds: int = 3600
    rate_per_minute: int = 60
    enabled_by_default: bool = False


@dataclass
class EnrichmentResult:
    """Normalized enrichment output stored in persistent cache."""

    provider: str
    subject_type: str
    subject: str
    is_hit: bool
    is_negative: bool = False
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    cached: bool = False
    freshness: str = "fresh"


class CircuitBreaker:
    """Simple failure-count circuit breaker per provider."""

    def __init__(self, failure_threshold: int = 5, reset_seconds: float = 60.0) -> None:
        self.failure_threshold = failure_threshold
        self.reset_seconds = reset_seconds
        self.failures = 0
        self.opened_at: float | None = None

    def allow(self) -> bool:
        if self.opened_at is None:
            return True
        if (time.monotonic() - self.opened_at) >= self.reset_seconds:
            self.opened_at = None
            self.failures = 0
            return True
        return False

    def record_success(self) -> None:
        self.failures = 0
        self.opened_at = None

    def record_failure(self) -> None:
        self.failures += 1
        if self.failures >= self.failure_threshold:
            self.opened_at = time.monotonic()


class Enricher(ABC):
    """Base interface for pluggable threat-intelligence enrichment providers."""

    metadata: ProviderMetadata

    def __init__(self) -> None:
        self.breaker = CircuitBreaker()
        self._last_calls: list[float] = []

    def _within_rate_limit(self) -> bool:
        now = time.monotonic()
        self._last_calls = [t for t in self._last_calls if (now - t) < 60.0]
        if len(self._last_calls) >= self.metadata.rate_per_minute:
            return False
        self._last_calls.append(now)
        return True

    @abstractmethod
    def is_configured(self) -> bool:
        """Return True if this provider is enabled and has required local DB / keys."""

    @abstractmethod
    async def _fetch(self, subject: str, subject_type: str) -> EnrichmentResult:
        """Execute provider lookup (never call directly; use enrich_with_cache)."""

    async def enrich_with_cache(
        self,
        session: AsyncSession,
        subject: str,
        subject_type: str,
        *,
        is_flagged: bool = False,
    ) -> EnrichmentResult:
        """Lookup subject with persistent cache, privacy gates, rate limit & breaker."""
        norm = subject.strip().lower().rstrip(".")
        now = datetime.now(UTC)

        # Privacy gate: third-party lookups NEVER fire for unflagged items or private IPs
        if self.metadata.privacy_level != "offline_local":
            if not is_flagged:
                return EnrichmentResult(
                    provider=self.metadata.name,
                    subject_type=subject_type,
                    subject=norm,
                    is_hit=False,
                    error="skipped_unflagged_privacy_policy",
                    freshness="skipped",
                )
            if subject_type == "ip" and not is_public_ip(norm):
                return EnrichmentResult(
                    provider=self.metadata.name,
                    subject_type=subject_type,
                    subject=norm,
                    is_hit=False,
                    error="skipped_private_ip_privacy_policy",
                    freshness="skipped",
                )

        if not self.is_configured():
            return EnrichmentResult(
                provider=self.metadata.name,
                subject_type=subject_type,
                subject=norm,
                is_hit=False,
                error="not_configured",
                freshness="unavailable",
            )

        cached = (
            await session.execute(
                select(EnrichmentCache).where(
                    EnrichmentCache.provider == self.metadata.name,
                    EnrichmentCache.subject_type == subject_type,
                    EnrichmentCache.subject == norm,
                )
            )
        ).scalar_one_or_none()

        if cached is not None:
            exp = cached.expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=UTC)
            if exp > now:
                return EnrichmentResult(
                    provider=cached.provider,
                    subject_type=cached.subject_type,
                    subject=cached.subject,
                    is_hit=cached.is_hit,
                    is_negative=cached.is_negative,
                    data=dict(cached.data or {}),
                    error=cached.error,
                    cached=True,
                    freshness="cached",
                )

        if not self.breaker.allow():
            if cached is not None:
                # Stale-while-revalidate fallback
                return EnrichmentResult(
                    provider=cached.provider,
                    subject_type=cached.subject_type,
                    subject=cached.subject,
                    is_hit=cached.is_hit,
                    is_negative=cached.is_negative,
                    data=dict(cached.data or {}),
                    error="circuit_open_serving_stale",
                    cached=True,
                    freshness="stale",
                )
            return EnrichmentResult(
                provider=self.metadata.name,
                subject_type=subject_type,
                subject=norm,
                is_hit=False,
                error="circuit_open",
                freshness="unavailable",
            )

        if not self._within_rate_limit():
            return EnrichmentResult(
                provider=self.metadata.name,
                subject_type=subject_type,
                subject=norm,
                is_hit=False,
                error="rate_limited",
                freshness="unavailable",
            )

        try:
            result = await self._fetch(norm, subject_type)
            self.breaker.record_success()
        except Exception as exc:
            self.breaker.record_failure()
            result = EnrichmentResult(
                provider=self.metadata.name,
                subject_type=subject_type,
                subject=norm,
                is_hit=False,
                is_negative=True,
                error=type(exc).__name__,
                freshness="error",
            )

        ttl = self.metadata.neg_ttl_seconds if result.is_negative else self.metadata.ttl_seconds
        expires = now + timedelta(seconds=ttl)
        if cached is None:
            cached = EnrichmentCache(
                provider=self.metadata.name,
                subject_type=subject_type,
                subject=norm,
                is_hit=result.is_hit,
                is_negative=result.is_negative,
                data=result.data,
                error=result.error,
                fetched_at=now,
                expires_at=expires,
            )
            session.add(cached)
        else:
            cached.is_hit = result.is_hit
            cached.is_negative = result.is_negative
            cached.data = result.data
            cached.error = result.error
            cached.fetched_at = now
            cached.expires_at = expires
        await session.commit()
        return result


class RdapEnricher(Enricher):
    """RDAP domain age/registrar/nameserver lookup (opt-in, off by default)."""

    metadata = ProviderMetadata(
        name="rdap",
        subject_types=("domain",),
        privacy_level="public_lookup_opt_in",
        data_sent="Registered domain name only (flagged/watchlist domains only)",
        cost_tier="free",
        ttl_seconds=86400,
        neg_ttl_seconds=3600,
        rate_per_minute=30,
        enabled_by_default=False,
    )

    def __init__(
        self,
        *,
        enabled: bool = False,
        nrd_days: int = 30,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__()
        self.enabled = enabled
        self.nrd_days = nrd_days
        self.transport = transport

    def is_configured(self) -> bool:
        return self.enabled

    async def _fetch(self, subject: str, subject_type: str) -> EnrichmentResult:
        raw = await safe_fetch_bytes(
            f"https://rdap.org/domain/{subject}",
            timeout_s=5.0,
            max_bytes=512_000,
            transport=self.transport,
        )
        payload = json.loads(raw.decode("utf-8"))
        created_at: str | None = None
        age_days: int | None = None
        for ev in payload.get("events") or []:
            if isinstance(ev, dict) and ev.get("eventAction") == "registration":
                created_at = str(ev.get("eventDate", ""))
                try:
                    dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                    age_days = max(0, (datetime.now(UTC) - dt).days)
                except ValueError:
                    age_days = None
                break

        nameservers = [
            str(ns.get("ldhName", "")).lower()
            for ns in (payload.get("nameservers") or [])
            if isinstance(ns, dict) and ns.get("ldhName")
        ]
        registrar = None
        for ent in payload.get("entities") or []:
            if isinstance(ent, dict) and "registrar" in (ent.get("roles") or []):
                registrar = str(ent.get("handle") or "") or None
                break

        data = {
            "registered_at": created_at,
            "domain_age_days": age_days,
            "newly_registered": (age_days is not None and age_days <= self.nrd_days),
            "registrar": registrar,
            "nameservers": nameservers[:10],
            "status": list(payload.get("status") or [])[:10],
        }
        return EnrichmentResult(
            provider=self.metadata.name,
            subject_type=subject_type,
            subject=subject,
            is_hit=True,
            data=data,
        )


class GeoIpAsnEnricher(Enricher):
    """Offline-first local GeoIP/ASN enricher (supports DB-IP Lite / GeoLite2 JSON)."""

    metadata = ProviderMetadata(
        name="geoip_asn",
        subject_types=("ip",),
        privacy_level="offline_local",
        data_sent="None (100% local database lookup)",
        cost_tier="free",
        ttl_seconds=604800,
        neg_ttl_seconds=86400,
        rate_per_minute=10000,
        enabled_by_default=True,
    )

    def __init__(self, db_path: str = "") -> None:
        super().__init__()
        self.db_path = db_path
        self._mapping: dict[str, dict[str, Any]] = {}
        if db_path and Path(db_path).exists():
            try:
                loaded = json.loads(Path(db_path).read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    self._mapping = loaded
            except (OSError, json.JSONDecodeError):
                self._mapping = {}

    def is_configured(self) -> bool:
        return bool(self._mapping)

    async def _fetch(self, subject: str, subject_type: str) -> EnrichmentResult:
        hit = self._mapping.get(subject)
        if not hit:
            return EnrichmentResult(
                provider=self.metadata.name,
                subject_type=subject_type,
                subject=subject,
                is_hit=False,
                is_negative=True,
            )
        return EnrichmentResult(
            provider=self.metadata.name,
            subject_type=subject_type,
            subject=subject,
            is_hit=True,
            data={
                "country": hit.get("country", "ZZ"),
                "asn": hit.get("asn", "UNKNOWN"),
                "org": hit.get("org", ""),
            },
        )


class VirusTotalEnricher(Enricher):
    """Optional VirusTotal v3 enricher (OFF by default, requires user key)."""

    metadata = ProviderMetadata(
        name="virustotal",
        subject_types=("domain", "ip"),
        privacy_level="third_party_keyed_opt_in",
        data_sent="Flagged domain or public IP sent to virustotal.com (user key required)",
        cost_tier="freemium",
        ttl_seconds=86400,
        neg_ttl_seconds=3600,
        rate_per_minute=4,
        enabled_by_default=False,
    )

    def __init__(
        self,
        *,
        enabled: bool = False,
        api_key: str = "",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__()
        self.enabled = enabled
        self._api_key = api_key
        self.transport = transport

    def is_configured(self) -> bool:
        return bool(self.enabled and self._api_key.strip())

    async def _fetch(self, subject: str, subject_type: str) -> EnrichmentResult:
        kind = "domains" if subject_type == "domain" else "ip_addresses"
        raw = await safe_fetch_bytes(
            f"https://www.virustotal.com/api/v3/{kind}/{subject}",
            headers={"x-apikey": self._api_key},
            timeout_s=5.0,
            max_bytes=512_000,
            transport=self.transport,
        )
        stats = (
            json.loads(raw.decode("utf-8"))
            .get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        return EnrichmentResult(
            provider=self.metadata.name,
            subject_type=subject_type,
            subject=subject,
            is_hit=(malicious + suspicious) > 0,
            data={"malicious": malicious, "suspicious": suspicious, "stats": stats},
        )


class AbuseIpDbEnricher(Enricher):
    """Optional AbuseIPDB enricher (OFF by default, public IPs only)."""

    metadata = ProviderMetadata(
        name="abuseipdb",
        subject_types=("ip",),
        privacy_level="third_party_keyed_opt_in",
        data_sent="Flagged public IP sent to api.abuseipdb.com (user key required)",
        cost_tier="freemium",
        ttl_seconds=86400,
        neg_ttl_seconds=3600,
        rate_per_minute=10,
        enabled_by_default=False,
    )

    def __init__(
        self,
        *,
        enabled: bool = False,
        api_key: str = "",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__()
        self.enabled = enabled
        self._api_key = api_key
        self.transport = transport

    def is_configured(self) -> bool:
        return bool(self.enabled and self._api_key.strip())

    async def _fetch(self, subject: str, subject_type: str) -> EnrichmentResult:
        raw = await safe_fetch_bytes(
            f"https://api.abuseipdb.com/api/v2/check?ipAddress={subject}",
            headers={"Key": self._api_key, "Accept": "application/json"},
            timeout_s=5.0,
            max_bytes=256_000,
            transport=self.transport,
        )
        data_obj = json.loads(raw.decode("utf-8")).get("data", {})
        conf = int(data_obj.get("abuseConfidenceScore", 0))
        return EnrichmentResult(
            provider=self.metadata.name,
            subject_type=subject_type,
            subject=subject,
            is_hit=conf >= 25,
            data={
                "abuse_confidence_score": conf,
                "total_reports": int(data_obj.get("totalReports", 0)),
                "country_code": data_obj.get("countryCode"),
            },
        )


class EnrichmentRegistry:
    """Registry holding configured enrichment providers and exposing safe status."""

    def __init__(self, settings: Settings) -> None:
        self.providers: dict[str, Enricher] = {
            "geoip_asn": GeoIpAsnEnricher(db_path=settings.geoip_db_path or settings.asn_db_path),
            "rdap": RdapEnricher(enabled=settings.rdap_enabled, nrd_days=settings.rdap_nrd_days),
            "virustotal": VirusTotalEnricher(
                enabled=settings.virustotal_enabled, api_key=settings.virustotal_api_key
            ),
            "abuseipdb": AbuseIpDbEnricher(
                enabled=settings.abuseipdb_enabled, api_key=settings.abuseipdb_api_key
            ),
        }

    def list_status(self) -> list[dict[str, Any]]:
        """Return safe provider health/privacy metadata (never returns API keys)."""
        return [
            {
                "name": p.metadata.name,
                "subject_types": list(p.metadata.subject_types),
                "privacy_level": p.metadata.privacy_level,
                "data_sent": p.metadata.data_sent,
                "cost_tier": p.metadata.cost_tier,
                "rate_per_minute": p.metadata.rate_per_minute,
                "ttl_seconds": p.metadata.ttl_seconds,
                "configured": p.is_configured(),
                "circuit_open": p.breaker.opened_at is not None,
            }
            for p in self.providers.values()
        ]
