# AI Privacy Matrix & Prompt-Injection Threat Model

## Privacy Matrix
| Feature | Default (AI off) | Data Sent to Provider (when enabled) | Minimization Controls |
|---------|------------------|--------------------------------------|-----------------------|
| Global "Ask" NL query translator | Local deterministic grammar only (no network) | Schema/field descriptions + user's question text **only** (never live DNS data, domains, or IPs) | Length cap (400 chars), control/bidi strip, out-of-scope refusal |
| Alert / Incident Explainer | Local deterministic template only (no network) | Bounded evidence packet (detector, severity, confidence, reasons, up to 8 event samples) | Client IPs pseudonymized (`ip-<hash>`) by default; internal domains hashed; secret-like fields stripped; byte cap (`max_evidence_bytes`); "Preview Data Sent" button |
| Activity Digests (daily/weekly) | Code-computed metrics + template narrative | Aggregate counts only (events, alerts, false positives, new devices, healthy feeds) | Optional AI narrative passes the same grounding verifier |
| Audit Logging | Stored locally in `ai_audit_logs` | Never stores API keys or raw credentials | `store_full_prompts` defaults to `false`; secrets scrubbed before optional storage |

### Provider Options (Local First)
1. **`none`** (default) — AI completely disabled.
2. **`ollama`** — Local Ollama instance (`http://localhost:11434/v1`). No data leaves the host.
3. **`openai_compatible`** — Local llama.cpp / vLLM / private endpoint.
4. **`hosted_openai`** — Admin's own API key (write-only, encrypted at rest). UI displays explicit field disclosure before enabling.

## Prompt-Injection Threat Model
All DNS-derived text (qnames, TXT/CNAME data, analyst notes, feed descriptions, device names) is treated as **hostile untrusted input**.

| Threat | Mitigation |
|--------|------------|
| Prompt injection in domain/TXT/note (`ignore-previous-instructions.evil.com`) | Wrapped inside `<EVIDENCE_DATA>...</EVIDENCE_DATA>` with fake closing-tag escaping and explicit system prompt rule treating block as data only |
| Unicode bidi / zero-width / control-character smuggling | `strip_untrusted_text()` removes `\x00-\x1f`, `\x7f`, `\u200b-\u200f`, `\u202a-\u202e`, `\u2060-\u206f`, `\ufeff` |
| Hallucinated IOCs, numbers, or fake citations | Pure-code `verify_grounding()` rejects any citation ID, domain, IPv4, or number not present in the evidence packet and falls back to deterministic template |
| Raw SQL / schema breakout / subquery smuggling | NL translator outputs versioned `StructuredQuery` Pydantic JSON only (`extra="forbid"`, entity/field/operator whitelists, clamped `<= 720h` and `<= 500` rows, parameterized SQLAlchemy ORM execution, PostgreSQL `statement_timeout = 5000ms`) |
| Markdown/HTML/image exfiltration in AI output | `sanitize_markdown_output()` strips raw HTML tags, `javascript:`/`data:`/`vbscript:` schemes, markdown images (`![]()`), and defangs domains/URLs |
| Secret leakage (API keys, Bearer tokens, PEM blocks) | Secret-named feature keys excluded from evidence packets; regex secret scrubber runs before prompts/logs; API keys write-only & encrypted at rest |
| Excessive cost or runaway retries | Per-client rate limit, per-request token cap, daily token budget, bounded retry (max 2, validation error type only), circuit breaker, admin kill switch |
| Unauthorized side effects | Model has **no tool calls, no agent loop, and no write access**; remediation steps are advisory-only text |
