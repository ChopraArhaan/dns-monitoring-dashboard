"""Notification safety formatting (defang, control-strip), quiet hours & delivery helpers."""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import re
from datetime import UTC, datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

CONTROL_AND_BIDI_RE = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")


def strip_control_chars(text: str, *, max_len: int = 1024) -> str:
    """Strip ASCII control and Unicode bidi-override characters and cap length."""
    cleaned = CONTROL_AND_BIDI_RE.sub("", text)
    return cleaned[:max_len]


def defang_indicator(text: str) -> str:
    """Defang URLs and domain dots so outbound alerts are never accidentally clickable."""
    s = strip_control_chars(text)
    s = s.replace("https://", "hxxps://").replace("http://", "hxxp://")
    s = s.replace(".", "[.]")
    return s


def format_channel_message(channel_type: str, title: str, body: str) -> str:
    """Format an untrusted alert message safely per destination channel."""
    safe_title = defang_indicator(title)
    safe_body = defang_indicator(body)
    ctype = channel_type.lower()
    if ctype in ("email", "telegram"):
        return f"<b>{html.escape(safe_title)}</b>\n{html.escape(safe_body)}"
    if ctype == "slack":

        def esc(t: str) -> str:
            return t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

        return f"*{esc(safe_title)}*\n{esc(safe_body)}"
    return f"{safe_title}\n{safe_body}"


def is_in_quiet_hours(
    *,
    now_utc: datetime | None,
    start_hour: int | None,
    end_hour: int | None,
    tz_name: str = "UTC",
    severity: int = 50,
    critical_override: bool = True,
) -> bool:
    """Return True if delivery should be suppressed by quiet hours (DST-aware via ZoneInfo)."""
    if start_hour is None or end_hour is None:
        return False
    if critical_override and severity >= 90:
        return False
    ts = now_utc or datetime.now(UTC)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    try:
        tz = ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        tz = ZoneInfo("UTC")
    local_hour = ts.astimezone(tz).hour
    if start_hour == end_hour:
        return False
    if start_hour < end_hour:
        return start_hour <= local_hour < end_hour
    # Overnight window (e.g. 22:00 -> 07:00)
    return local_hour >= start_hour or local_hour < end_hour


def sign_webhook_payload(
    payload: dict[str, object], secret: str, timestamp: int
) -> tuple[str, str]:
    """Serialize and HMAC-SHA256 sign a webhook JSON body with timestamp."""
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    msg = f"{timestamp}.{body}".encode()
    sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return body, f"t={timestamp},v1={sig}"
