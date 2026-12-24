"""SIEM exports (RFC 5424 syslog CEF, JSONL, OpenSearch bulk) & Markdown/PDF incident reports."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from app.response.notifications import strip_control_chars


def escape_cef_value(val: str) -> str:
    """Escape CEF extension values per ArcSight CEF specification."""
    s = strip_control_chars(val, max_len=512)
    return s.replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ").replace("\r", " ")


def format_syslog_cef(alert_dict: dict[str, Any], *, hostname: str = "dns-monitor") -> str:
    """Format an alert or incident as an RFC 5424 syslog message carrying a CEF payload."""
    sev_num = max(0, min(100, int(alert_dict.get("severity", 50))))
    cef_sev = max(0, min(10, sev_num // 10))
    sig_id = escape_cef_value(str(alert_dict.get("detector", "dns_alert"))).replace("|", "\\|")
    name = escape_cef_value(str(alert_dict.get("title", "DNS Alert"))).replace("|", "\\|")
    client = escape_cef_value(str(alert_dict.get("client_ip") or "unknown"))
    domain = escape_cef_value(str(alert_dict.get("domain") or ""))
    ts = datetime.now(UTC).isoformat()
    ext = f"src={client} dhost={domain} msg={escape_cef_value(str(alert_dict.get('title', '')))}"
    cef = f"CEF:0|DNSMonitor|Platform|1.0|{sig_id}|{name}|{cef_sev}|{ext}"
    return f"<134>1 {ts} {hostname} dns-monitor - - - {cef}"


def format_opensearch_bulk(records: list[dict[str, Any]], *, index: str = "dns-alerts") -> str:
    """Format records as OpenSearch/Elasticsearch bulk NDJSON."""
    lines: list[str] = []
    for rec in records:
        lines.append(json.dumps({"index": {"_index": index}}))
        lines.append(json.dumps(rec, default=str))
    return "\n".join(lines) + ("\n" if lines else "")


def render_incident_markdown(
    incident: dict[str, Any], *, redacted: bool = False
) -> tuple[str, str]:
    """Render an explainable incident report in Markdown with SHA-256 evidence bundle hash."""
    client_display = "[redacted]" if redacted else str(incident.get("primary_client") or "unknown")
    entities = (
        ["[redacted]" for _ in (incident.get("entities") or [])]
        if redacted
        else [str(e) for e in (incident.get("entities") or [])]
    )
    bundle_bytes = json.dumps(
        {
            "id": incident.get("id"),
            "finding_ids": incident.get("finding_ids"),
            "mitre_techniques": incident.get("mitre_techniques"),
            "timeline": incident.get("timeline"),
        },
        sort_keys=True,
        default=str,
    ).encode("utf-8")
    digest = hashlib.sha256(bundle_bytes).hexdigest()
    now_iso = datetime.now(UTC).isoformat()

    title_safe = strip_control_chars(str(incident.get("title", "")))
    sev = incident.get("severity")
    conf = incident.get("confidence")
    lines = [
        f"# Incident Report #{incident.get('id')}: {title_safe}",
        "",
        f"- **Status:** {incident.get('status')}",
        f"- **Severity:** {sev}/100 (Confidence: {conf})",
        f"- **Primary Client:** `{client_display}`",
        f"- **MITRE ATT&CK:** {', '.join(incident.get('mitre_techniques') or []) or 'none'}",
        f"- **Entities:** {', '.join(entities) or 'none'}",
        f"- **Evidence Bundle SHA-256:** `{digest}`",
        "",
        "## Correlation Rationale",
    ]
    for r in incident.get("reasons") or []:
        lines.append(f"- {strip_control_chars(str(r))}")
    lines.extend(["", "## Timeline"])
    for t in incident.get("timeline") or []:
        lines.append(
            f"- `{t.get('timestamp')}` — **{t.get('detector')}** (sev {t.get('severity')}): "
            f"{strip_control_chars(str(t.get('title', '')))}"
        )
    lines.extend(
        ["", "---", f"*Generated at {now_iso}. Subject to configured retention policies.*"]
    )
    return "\n".join(lines) + "\n", digest


def render_minimal_pdf(text: str) -> bytes:
    """Render sanitized plain text into a standards-compliant minimal single-page PDF."""
    safe_lines = [
        strip_control_chars(line, max_len=95)
        .encode("ascii", errors="replace")
        .decode("ascii")
        .replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
        for line in text.splitlines()[:48]
    ]
    stream_parts = ["BT", "/F1 10 Tf", "40 760 Td", "14 TL"]
    for line in safe_lines:
        stream_parts.append(f"({line}) Tj T*")
    stream_parts.append("ET")
    stream_bytes = "\n".join(stream_parts).encode("ascii")

    objs: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
        + stream_bytes
        + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(out)
