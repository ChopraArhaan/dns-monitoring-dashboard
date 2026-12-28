"""Example trusted detector plugin flagging abnormally long DNS query labels."""

from __future__ import annotations

from typing import Any

from app.plugins import DetectorPlugin, PluginMeta


class LongLabelDetectorPlugin(DetectorPlugin):
    """Flags DNS queries whose left-most label exceeds a configurable length."""

    meta = PluginMeta(
        name="example_long_label_detector",
        version="1.0.0",
        kind="detector",
        permissions=("events:read",),
        description="Example detector plugin for suspiciously long DNS labels.",
    )

    def __init__(self, max_label_len: int = 50) -> None:
        self.max_label_len = max_label_len

    def on_load(self, config: dict[str, Any]) -> None:
        if "max_label_len" in config:
            self.max_label_len = int(config["max_label_len"])

    def evaluate(self, event: dict[str, Any]) -> dict[str, Any] | None:
        qname = str(event.get("qname", "")).strip().lower()
        if not qname:
            return None
        left = qname.split(".")[0]
        if len(left) >= self.max_label_len:
            return {
                "detector": self.meta.name,
                "severity": 60,
                "reason": f"Left-most label length {len(left)} >= {self.max_label_len}",
            }
        return None
