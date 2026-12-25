"""LLM provider abstraction with circuit breaker, timeouts, byte caps, and mock support."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

HOSTED_PROVIDER_DISCLOSED_FIELDS = [
    "Alert/incident metadata (detector ID, severity, confidence, timestamps, MITRE IDs)",
    "Finding reasons and measured numeric metrics vs. thresholds",
    "Domains and (optionally hashed) internal domains, bounded event sample qtypes/rcodes",
    "Client IPs (pseudonymized by default as ip-<hash>)",
    "Natural-language question text (for NL query translation; no live DNS data included)",
]

ALLOWED_PROVIDERS = frozenset({"none", "ollama", "openai_compatible", "hosted_openai"})


class ProviderError(RuntimeError):
    """Raised when an LLM provider call fails, times out, or circuit breaker is open."""


@dataclass(frozen=True)
class ProviderResponse:
    """Bounded response returned by any LLM provider."""

    text: str
    provider: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    request_bytes: int
    response_bytes: int
    latency_ms: int


class LLMProvider(Protocol):
    """Side-effect-free text/JSON completion interface (no tool calling, no agent loop)."""

    name: str
    model: str

    async def complete(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any] | None = None,
        max_tokens: int = 1024,
    ) -> ProviderResponse: ...


class CircuitBreaker:
    """Simple failure-threshold circuit breaker for graceful degradation."""

    def __init__(self, *, threshold: int = 3, reset_seconds: float = 60.0) -> None:
        self.threshold = threshold
        self.reset_seconds = reset_seconds
        self._failures = 0
        self._opened_at: float | None = None

    def is_open(self) -> bool:
        if self._opened_at is None:
            return False
        if (time.monotonic() - self._opened_at) >= self.reset_seconds:
            self._opened_at = None
            self._failures = 0
            return False
        return True

    def record_success(self) -> None:
        self._failures = 0
        self._opened_at = None

    def record_failure(self) -> None:
        self._failures += 1
        if self._failures >= self.threshold:
            self._opened_at = time.monotonic()


class DisabledProvider:
    """Default no-op provider used when AI is off or kill switch is enabled."""

    name = "none"
    model = ""

    async def complete(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any] | None = None,
        max_tokens: int = 1024,
    ) -> ProviderResponse:
        raise ProviderError("AI provider is disabled")


class MockLLMProvider:
    """Deterministic local mock provider for tests, CI, and evaluation fixtures."""

    def __init__(
        self,
        responder: Callable[[str, str, dict[str, Any] | None], str],
        *,
        name: str = "mock",
        model: str = "mock-deterministic-v1",
    ) -> None:
        self.name = name
        self.model = model
        self._responder = responder

    async def complete(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any] | None = None,
        max_tokens: int = 1024,
    ) -> ProviderResponse:
        t0 = time.monotonic()
        req_bytes = len((system_prompt + user_prompt).encode("utf-8"))
        text = self._responder(system_prompt, user_prompt, json_schema)
        resp_bytes = len(text.encode("utf-8"))
        latency_ms = int((time.monotonic() - t0) * 1000)
        return ProviderResponse(
            text=text,
            provider=self.name,
            model=self.model,
            prompt_tokens=max(1, req_bytes // 4),
            completion_tokens=max(1, resp_bytes // 4),
            request_bytes=req_bytes,
            response_bytes=resp_bytes,
            latency_ms=latency_ms,
        )


class OpenAICompatibleProvider:
    """HTTP client for Ollama, llama.cpp, vLLM, or hosted OpenAI-compatible endpoints."""

    def __init__(
        self,
        *,
        name: str,
        endpoint: str,
        model: str,
        api_key: str = "",
        timeout_s: float = 20.0,
        max_response_bytes: int = 65_536,
        breaker: CircuitBreaker | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.name = name
        self.endpoint = endpoint.rstrip("/")
        self.model = model
        self._api_key = api_key
        self._timeout_s = timeout_s
        self._max_response_bytes = max_response_bytes
        self._breaker = breaker or CircuitBreaker()
        self._transport = transport

    async def complete(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any] | None = None,
        max_tokens: int = 1024,
    ) -> ProviderResponse:
        if self._breaker.is_open():
            raise ProviderError("AI provider circuit breaker is open")
        if not self.endpoint:
            raise ProviderError("AI endpoint is not configured")

        payload: dict[str, Any] = {
            "model": self.model or "llama3.2",
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.0,
            "max_tokens": max_tokens,
        }
        if json_schema is not None:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "structured_output", "schema": json_schema},
            }

        req_body = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        url = (
            self.endpoint
            if self.endpoint.endswith("/chat/completions")
            else f"{self.endpoint}/chat/completions"
        )
        t0 = time.monotonic()
        try:
            async with httpx.AsyncClient(
                timeout=self._timeout_s, transport=self._transport
            ) as client:
                resp = await client.post(url, content=req_body, headers=headers)
            if resp.status_code >= 400:
                self._breaker.record_failure()
                raise ProviderError(f"Provider returned HTTP {resp.status_code}")
            raw = resp.content[: self._max_response_bytes]
            data = json.loads(raw.decode("utf-8"))
        except ProviderError:
            raise
        except Exception as exc:
            self._breaker.record_failure()
            raise ProviderError(f"Provider request failed: {type(exc).__name__}") from exc

        choices = data.get("choices") or []
        if not choices or not isinstance(choices[0], dict):
            self._breaker.record_failure()
            raise ProviderError("Provider returned empty choices")
        msg = choices[0].get("message") or {}
        content = str(msg.get("content") or "")
        usage = data.get("usage") or {}
        self._breaker.record_success()
        latency_ms = int((time.monotonic() - t0) * 1000)
        return ProviderResponse(
            text=content,
            provider=self.name,
            model=self.model,
            prompt_tokens=int(usage.get("prompt_tokens") or max(1, len(req_body) // 4)),
            completion_tokens=int(usage.get("completion_tokens") or max(1, len(content) // 4)),
            request_bytes=len(req_body),
            response_bytes=len(raw),
            latency_ms=latency_ms,
        )


def decrypt_secret(ciphertext: str, key: str) -> str:
    """Inverse of app.core.security.encrypt_secret (HMAC-SHA256 keystream XOR)."""
    import base64
    import hashlib
    import hmac

    if not ciphertext:
        return ""
    raw = base64.b64decode(ciphertext.encode("ascii"))
    seed = (key or "dev-only-ephemeral-key").encode("utf-8")
    stream = bytearray()
    counter = 0
    while len(stream) < len(raw):
        block = hmac.new(seed, counter.to_bytes(4, "big"), hashlib.sha256).digest()
        stream.extend(block)
        counter += 1
    plain = bytes(b ^ s for b, s in zip(raw, stream, strict=False))
    return plain.decode("utf-8")


def create_provider_from_config(
    *,
    enabled: bool,
    kill_switch: bool,
    provider: str,
    endpoint: str,
    model: str,
    api_key_encrypted: str,
    encryption_key: str,
    breaker: CircuitBreaker | None = None,
) -> LLMProvider:
    """Build the active LLM provider, defaulting safely to DisabledProvider."""
    if not enabled or kill_switch or provider == "none" or provider not in ALLOWED_PROVIDERS:
        return DisabledProvider()
    api_key = ""
    if api_key_encrypted:
        try:
            api_key = decrypt_secret(api_key_encrypted, encryption_key)
        except Exception:
            return DisabledProvider()
    default_endpoint = (
        "https://api.openai.com/v1" if provider == "hosted_openai" else "http://localhost:11434/v1"
    )
    return OpenAICompatibleProvider(
        name=provider,
        endpoint=endpoint or default_endpoint,
        model=model or ("gpt-4o-mini" if provider == "hosted_openai" else "llama3.2"),
        api_key=api_key,
        breaker=breaker,
    )
