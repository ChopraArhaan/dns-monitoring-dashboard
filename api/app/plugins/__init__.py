"""Issue #42: Versioned Plugin SDK with exception isolation and circuit breaker.

NOTE: Python plugins are TRUSTED code (NOT sandboxed). See ADR 0004.
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

PLUGIN_SDK_API_VERSION = "1.0"


@dataclass(frozen=True)
class PluginMeta:
    """Declared plugin metadata checked on registration."""

    name: str
    version: str
    kind: str  # detector | enricher | notifier | exporter
    sdk_api_version: str = PLUGIN_SDK_API_VERSION
    permissions: tuple[str, ...] = ()
    description: str = ""


class BasePlugin(ABC):
    """Base lifecycle interface for all trusted plugins."""

    meta: PluginMeta

    def on_load(self, config: dict[str, Any]) -> None:  # noqa: B027
        """Called once when plugin is enabled by an admin."""

    def on_unload(self) -> None:  # noqa: B027
        """Called cleanly on shutdown or disable."""


class DetectorPlugin(BasePlugin):
    """Evaluates a single normalized DNS event dict and optionally returns a finding dict."""

    @abstractmethod
    def evaluate(self, event: dict[str, Any]) -> dict[str, Any] | None: ...


class EnricherPlugin(BasePlugin):
    """Returns enrichment metadata for a domain or IP."""

    @abstractmethod
    def enrich(self, indicator: str) -> dict[str, Any]: ...


class NotifierPlugin(BasePlugin):
    """Delivers a formatted alert payload to an external destination."""

    @abstractmethod
    def notify(self, alert: dict[str, Any]) -> bool: ...


class ExporterPlugin(BasePlugin):
    """Exports normalized records into a custom external format."""

    @abstractmethod
    def export(self, records: list[dict[str, Any]]) -> str: ...


@dataclass
class PluginState:
    """Runtime health & circuit-breaker tracking for a registered plugin."""

    plugin: BasePlugin
    enabled: bool = False
    failures: int = 0
    opened_at: float | None = None
    last_error: str = ""
    invocations: int = 0
    extra: dict[str, Any] = field(default_factory=dict)

    def is_circuit_open(self, cooldown_s: float = 60.0) -> bool:
        if self.opened_at is None:
            return False
        if (time.monotonic() - self.opened_at) >= cooldown_s:
            self.opened_at = None
            self.failures = 0
            return False
        return True


class PluginRegistry:
    """Admin-gated registry (plugins disabled by default) with exception isolation."""

    def __init__(self, *, breaker_threshold: int = 3) -> None:
        self._threshold = breaker_threshold
        self._plugins: dict[str, PluginState] = {}

    def register(self, plugin: BasePlugin, *, enabled: bool = False) -> None:
        if plugin.meta.sdk_api_version != PLUGIN_SDK_API_VERSION:
            raise ValueError(
                f"Incompatible sdk_api_version '{plugin.meta.sdk_api_version}' "
                f"(expected '{PLUGIN_SDK_API_VERSION}')"
            )
        self._plugins[plugin.meta.name] = PluginState(plugin=plugin, enabled=enabled)

    def enable(self, name: str, config: dict[str, Any] | None = None) -> None:
        st = self._plugins[name]
        st.plugin.on_load(config or {})
        st.enabled = True

    def disable(self, name: str) -> None:
        st = self._plugins[name]
        st.enabled = False
        st.plugin.on_unload()

    def run_detector(self, name: str, event: dict[str, Any]) -> dict[str, Any] | None:
        st = self._plugins.get(name)
        if st is None or not st.enabled or st.is_circuit_open():
            return None
        if not isinstance(st.plugin, DetectorPlugin):
            return None
        st.invocations += 1
        try:
            res = st.plugin.evaluate(event)
            st.failures = 0
            return res
        except Exception as exc:
            st.failures += 1
            st.last_error = f"{type(exc).__name__}: {exc}"
            if st.failures >= self._threshold:
                st.opened_at = time.monotonic()
            return None

    def run_notifier(self, name: str, alert: dict[str, Any]) -> bool:
        st = self._plugins.get(name)
        if st is None or not st.enabled or st.is_circuit_open():
            return False
        if not isinstance(st.plugin, NotifierPlugin):
            return False
        st.invocations += 1
        try:
            ok = bool(st.plugin.notify(alert))
            st.failures = 0
            return ok
        except Exception as exc:
            st.failures += 1
            st.last_error = f"{type(exc).__name__}: {exc}"
            if st.failures >= self._threshold:
                st.opened_at = time.monotonic()
            return False

    def status(self) -> list[dict[str, Any]]:
        return [
            {
                "name": st.plugin.meta.name,
                "version": st.plugin.meta.version,
                "kind": st.plugin.meta.kind,
                "sdk_api_version": st.plugin.meta.sdk_api_version,
                "enabled": st.enabled,
                "circuit_open": st.is_circuit_open(),
                "failures": st.failures,
                "invocations": st.invocations,
                "last_error": st.last_error,
            }
            for st in self._plugins.values()
        ]
