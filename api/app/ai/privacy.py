"""Privacy, data minimization, secret scrubbing, and hostile-input sanitization for AI."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re

CONTROL_BIDI_ZW_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"
)
NEWLINE_RE = re.compile(r"[\r\n\t]+")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
INTERNAL_SUFFIXES = (".local", ".internal", ".lan", ".corp", ".home.arpa", ".intranet")
SECRET_PATTERNS = (
    re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._\-]{12,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"(?i)\b(api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?[A-Za-z0-9._\-/+]{8,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
RAW_HTML_TAG_RE = re.compile(r"<\s*/?\s*[a-zA-Z][^>]*>")
MARKDOWN_IMAGE_RE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
DANGEROUS_LINK_RE = re.compile(r"(?i)\b(javascript|data|vbscript)\s*:")
MARKDOWN_LINK_RE = re.compile(r"\[([^\]]+)\]\((https?://[^)]+)\)")


def strip_untrusted_text(text: str, *, max_len: int = 512, preserve_newlines: bool = False) -> str:
    """Strip control, bidi-override, and zero-width characters and cap length."""
    cleaned = CONTROL_BIDI_ZW_RE.sub("", text)
    if not preserve_newlines:
        cleaned = NEWLINE_RE.sub(" ", cleaned)
    return cleaned.strip()[:max_len]


def scrub_secrets(text: str) -> str:
    """Redact credential-like patterns before text enters any prompt or log."""
    out = text
    for pat in SECRET_PATTERNS:
        out = pat.sub("[REDACTED_SECRET]", out)
    return out


def defang_indicator(text: str) -> str:
    """Defang URLs and domain dots so AI output is never accidentally clickable."""
    s = strip_untrusted_text(text, max_len=4000, preserve_newlines=True)
    s = s.replace("https://", "hxxps://").replace("http://", "hxxp://")
    # Defang dots inside domain-like sequences while avoiding decimals like 1.5
    s = re.sub(
        r"([a-zA-Z0-9-]{2,})\.([a-zA-Z]{2,})",
        r"\1[.]\2",
        s,
    )
    return s


def sanitize_markdown_output(text: str, *, max_len: int = 4000) -> str:
    """Sanitize AI-generated Markdown: strip raw HTML, image exfil, and unsafe links."""
    s = strip_untrusted_text(text, max_len=max_len, preserve_newlines=True)
    s = MARKDOWN_IMAGE_RE.sub("[image removed]", s)
    s = MARKDOWN_LINK_RE.sub(r"\1 (\2)", s)
    s = DANGEROUS_LINK_RE.sub("[blocked-scheme]:", s)
    s = RAW_HTML_TAG_RE.sub("", s)
    return defang_indicator(s)


def neutralize_delimiter_breakouts(text: str, delimiter: str) -> str:
    """Neutralize fake closing/opening delimiters inside untrusted evidence blocks."""
    escaped = text.replace(f"</{delimiter}>", f"&lt;/{delimiter}&gt;")
    escaped = escaped.replace(f"<{delimiter}>", f"&lt;{delimiter}&gt;")
    escaped = escaped.replace("```", "'''")
    return escaped


def wrap_untrusted_block(tag: str, content: str, *, max_len: int = 2048) -> str:
    """Wrap hostile DNS-derived text inside clearly delimited data-only tags."""
    safe = scrub_secrets(strip_untrusted_text(content, max_len=max_len, preserve_newlines=True))
    safe = neutralize_delimiter_breakouts(safe, tag)
    return f"<{tag}>\n{safe}\n</{tag}>"


def is_internal_domain(domain: str) -> bool:
    """Return True if domain belongs to an internal/private naming suffix."""
    d = domain.strip().lower().rstrip(".")
    return any(d.endswith(suf) for suf in INTERNAL_SUFFIXES)


def _short_hmac(value: str, key: str) -> str:
    digest = hmac.new(key.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()
    return digest[:8]


class DataMinimizer:
    """Minimize and pseudonymize network fields before transmitting to any LLM provider."""

    def __init__(
        self,
        *,
        pseudonymize_ips: bool = True,
        hash_internal_domains: bool = True,
        secret_key: str = "",
    ) -> None:
        self.pseudonymize_ips = pseudonymize_ips
        self.hash_internal_domains = hash_internal_domains
        if (pseudonymize_ips or hash_internal_domains) and not secret_key.strip():
            raise ValueError(
                "secret_key (pseudonymize_secret) must be set when IP pseudonymization "
                "or internal-domain hashing is enabled"
            )
        self._key = secret_key.strip()
        self._ip_map: dict[str, str] = {}
        self.redacted_fields: list[str] = []

    def minimize_ip(self, ip_str: str) -> str:
        """Pseudonymize client IPs into stable per-packet tokens (e.g., client-a1b2c3d4)."""
        clean = ip_str.strip()
        if not clean or not self.pseudonymize_ips:
            return clean
        try:
            ipaddress.ip_address(clean)
        except ValueError:
            return clean
        if clean not in self._ip_map:
            self._ip_map[clean] = f"ip-{_short_hmac(clean, self._key)}"
            if "client_ip" not in self.redacted_fields:
                self.redacted_fields.append("client_ip")
        return self._ip_map[clean]

    def minimize_domain(self, domain: str) -> str:
        """Hash internal domains when hash_internal_domains is enabled."""
        clean = strip_untrusted_text(domain.strip().lower().rstrip("."), max_len=255)
        if not clean:
            return ""
        if self.hash_internal_domains and is_internal_domain(clean):
            if "internal_domain" not in self.redacted_fields:
                self.redacted_fields.append("internal_domain")
            return f"internal-{_short_hmac(clean, self._key)}.redacted"
        return clean

    def minimize_text(self, text: str, *, max_len: int = 512) -> str:
        """Sanitize untrusted text, scrub secrets, and optionally pseudonymize embedded IPs."""
        cleaned = scrub_secrets(strip_untrusted_text(text, max_len=max_len))
        if self.pseudonymize_ips:
            cleaned = IPV4_RE.sub(lambda m: self.minimize_ip(m.group(0)), cleaned)
        return cleaned
