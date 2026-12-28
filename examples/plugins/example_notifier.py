"""Example trusted notifier plugin storing delivered alerts in memory."""

from __future__ import annotations

from typing import Any

from app.plugins import NotifierPlugin, PluginMeta


class RecordingNotifierPlugin(NotifierPlugin):
    """Records outbound alerts in-memory for testing or local integrations."""

    meta = PluginMeta(
        name="example_recording_notifier",
        version="1.0.0",
        kind="notifier",
        permissions=("notifications:send",),
        description="Example notifier plugin capturing alert payloads.",
    )

    def __init__(self) -> None:
        self.delivered: list[dict[str, Any]] = []

    def notify(self, alert: dict[str, Any]) -> bool:
        self.delivered.append(dict(alert))
        return True
