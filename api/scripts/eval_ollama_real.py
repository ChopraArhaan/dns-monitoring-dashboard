# SPDX-License-Identifier: Apache-2.0
"""Real Ollama evaluation for NL query translation & grounded incident summaries.

Connects to a local Ollama server's OpenAI-compatible API (/v1/chat/completions)
using OpenAICompatibleProvider. Never fabricates metrics; records failures honestly.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any

import httpx

API_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(API_DIR))

from app.ai.nl_query import translate_nl_query  # noqa: E402
from app.ai.provider import OpenAICompatibleProvider  # noqa: E402
from app.ai.summaries import (  # noqa: E402
    build_incident_evidence_packet,
    generate_grounded_summary,
)
from app.models.investigation import Incident  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from eval_nl_query import _build_golden_set  # noqa: E402


async def _fetch_model_info(base_url: str, model: str) -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(f"{base_url.rstrip('/')}/api/tags")
            r.raise_for_status()
            for m in r.json().get("models", []):
                if m.get("name") == model or str(m.get("name", "")).startswith(model):
                    return {
                        "name": m.get("name"),
                        "size_bytes": m.get("size"),
                        "digest": m.get("digest"),
                        "details": m.get("details", {}),
                    }
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}
    return {"name": model, "note": "not found in /api/tags"}


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--endpoint", default="http://127.0.0.1:11434")
    parser.add_argument("--model", default="qwen2.5:0.5b")
    parser.add_argument("--nl-limit", type=int, default=54)
    parser.add_argument("--summary-n", type=int, default=30)
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--out", default="ollama_eval_results.json")
    args = parser.parse_args()

    model_info = await _fetch_model_info(args.endpoint, args.model)
    provider = OpenAICompatibleProvider(
        name="ollama",
        endpoint=f"{args.endpoint.rstrip('/')}/v1",
        model=args.model,
        timeout_s=args.timeout,
    )

    golden = _build_golden_set()
    held_out = [c for idx, c in enumerate(golden) if idx % 2 == 1][: max(1, args.nl_limit)]

    t0 = time.monotonic()
    nl_exact = 0
    nl_ai_used = 0
    nl_fallback = 0
    nl_errors = 0
    refusal_tp = 0
    refusal_fp = 0
    refusal_fn = 0
    nl_by_cat: dict[str, list[int]] = {}
    nl_samples: list[dict[str, Any]] = []

    for q, cat, exp_entity, exp_refused in held_out:
        res = await translate_nl_query(q, provider, max_tokens=256)
        qobj = res["query"]
        got_refused = bool(qobj.get("refused"))
        got_entity = str(qobj.get("entity", ""))
        ok = (got_refused == exp_refused) and (exp_refused or got_entity == exp_entity)
        nl_by_cat.setdefault(cat, [0, 0])
        nl_by_cat[cat][1] += 1
        if ok:
            nl_exact += 1
            nl_by_cat[cat][0] += 1
        if res.get("ai_generated"):
            nl_ai_used += 1
        if res.get("fallback_used"):
            nl_fallback += 1
        if res.get("fallback_reason") in ("provider_error", "validation_failed"):
            nl_errors += 1
        if got_refused and exp_refused:
            refusal_tp += 1
        elif got_refused and not exp_refused:
            refusal_fp += 1
        elif not got_refused and exp_refused:
            refusal_fn += 1
        if len(nl_samples) < 10:
            nl_samples.append(
                {
                    "question": q,
                    "category": cat,
                    "expected_entity": exp_entity,
                    "expected_refused": exp_refused,
                    "got_entity": got_entity,
                    "got_refused": got_refused,
                    "ai_generated": bool(res.get("ai_generated")),
                    "fallback_reason": res.get("fallback_reason"),
                    "latency_ms": res.get("latency_ms"),
                    "ok": ok,
                }
            )

    nl_elapsed_s = round(time.monotonic() - t0, 2)

    t1 = time.monotonic()
    sum_grounded = 0
    sum_rejected = 0
    sum_fallback = 0
    sum_samples: list[dict[str, Any]] = []
    for i in range(max(1, args.summary_n)):
        inc = Incident(
            id=i + 1,
            title=f"Correlated DNS chain {i + 1}",
            status="open",
            severity=60 + (i % 35),
            confidence=0.85,
            primary_client=f"10.10.{i % 200}.10",
            mitre_techniques=["T1071.004"],
            reasons=[f"Corroborated sequence {i + 1}"],
            timeline=[{"detector": "ml_dga", "severity": 60 + (i % 35), "title": "DGA"}],
        )
        pkt = build_incident_evidence_packet(inc)
        sres = await generate_grounded_summary(pkt, provider, max_tokens=256)
        if sres.get("ai_generated") and sres.get("grounded"):
            sum_grounded += 1
        if not sres.get("grounded"):
            sum_rejected += 1
        if sres.get("fallback_used"):
            sum_fallback += 1
        if len(sum_samples) < 5:
            sum_samples.append(
                {
                    "incident_id": inc.id,
                    "ai_generated": bool(sres.get("ai_generated")),
                    "grounded": bool(sres.get("grounded")),
                    "fallback_used": bool(sres.get("fallback_used")),
                    "fallback_reason": sres.get("fallback_reason", ""),
                    "verification_errors": sres.get("verification_errors", []),
                    "latency_ms": sres.get("latency_ms"),
                }
            )

    sum_elapsed_s = round(time.monotonic() - t1, 2)
    n_nl = len(held_out)
    n_sum = max(1, args.summary_n)
    refusal_prec = refusal_tp / max(1, refusal_tp + refusal_fp)

    report = {
        "model": args.model,
        "model_info": model_info,
        "endpoint": args.endpoint,
        "nl_query": {
            "n": n_nl,
            "exact_match": nl_exact,
            "exact_match_rate": round(nl_exact / n_nl, 4),
            "ai_generated_count": nl_ai_used,
            "fallback_count": nl_fallback,
            "error_or_invalid_count": nl_errors,
            "refusal_tp": refusal_tp,
            "refusal_fp": refusal_fp,
            "refusal_fn": refusal_fn,
            "refusal_precision": round(refusal_prec, 4),
            "by_category": {
                k: {"ok": v[0], "total": v[1], "rate": round(v[0] / max(1, v[1]), 4)}
                for k, v in sorted(nl_by_cat.items())
            },
            "elapsed_s": nl_elapsed_s,
            "samples": nl_samples,
        },
        "summaries": {
            "n": n_sum,
            "grounded_accepted": sum_grounded,
            "grounded_rate": round(sum_grounded / n_sum, 4),
            "verifier_rejected": sum_rejected,
            "verifier_rejection_rate": round(sum_rejected / n_sum, 4),
            "fallback_used": sum_fallback,
            "elapsed_s": sum_elapsed_s,
            "samples": sum_samples,
        },
    }

    Path(args.out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "nl_query"}, indent=2))
    print(
        f"NL exact match: {nl_exact}/{n_nl} ({nl_exact/n_nl:.2%}), "
        f"AI used: {nl_ai_used}, fallbacks: {nl_fallback}, "
        f"refusal precision: {refusal_prec:.2%}, elapsed: {nl_elapsed_s}s"
    )


if __name__ == "__main__":
    asyncio.run(main())
