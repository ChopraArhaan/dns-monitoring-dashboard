"""Evaluate AI summary grounding verifier across 120 generated incidents.

Usage:
    python api/scripts/eval_ai_summaries.py
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

API_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(API_DIR))

from app.ai.provider import MockLLMProvider  # noqa: E402
from app.ai.summaries import (  # noqa: E402
    build_incident_evidence_packet,
    generate_grounded_summary,
)
from app.models.investigation import Incident  # noqa: E402


async def main() -> None:
    n = 120
    grounded_ok = 0
    rejected = 0

    for i in range(n):
        inc = Incident(
            id=i + 1,
            title=f"Correlated chain {i + 1}",
            status="open",
            severity=60 + (i % 35),
            confidence=0.85,
            primary_client=f"10.10.{i % 200}.10",
            mitre_techniques=["T1071.004"],
            reasons=[f"Corroborated sequence {i + 1}"],
            timeline=[{"detector": "ml_dga", "severity": 60 + (i % 35), "title": "DGA"}],
        )
        pkt = build_incident_evidence_packet(inc)
        hallucinate = (i % 10 == 0)  # 10% simulated hallucination rate

        def make_resp(sev: int, hal: bool) -> Any:
            def _r(sys_p: str, user_p: str, schema: dict[str, Any] | None) -> str:
                if hal:
                    return json.dumps(
                        {
                            "summary": "Hallucinated fake-c2.evil.com with IP 203.0.113.99.",
                            "likely_explanation": "Unverified claim.",
                            "confidence": "high",
                            "benign_alternatives": [],
                            "recommended_next_steps": [],
                            "citations": ["E-MISSING"],
                        }
                    )
                return json.dumps(
                    {
                        "summary": f"Incident severity {sev} corroborated by stored timeline.",
                        "likely_explanation": "Matches correlated DNS detector evidence.",
                        "confidence": "high" if sev >= 80 else "medium",
                        "benign_alternatives": ["Software update traffic"],
                        "recommended_next_steps": [
                            {"action_code": "investigate_device", "detail": "Check host."}
                        ],
                        "citations": ["E-SEV", "E-TITLE"],
                    }
                )

            return _r

        provider = MockLLMProvider(make_resp(inc.severity, hallucinate))
        res = await generate_grounded_summary(pkt, provider)
        if res["ai_generated"] and res["grounded"]:
            grounded_ok += 1
        elif not res["grounded"] and res["fallback_used"]:
            rejected += 1

    print(f"Summary Grounding Eval (n={n} generated incidents, 10% injected hallucinations):")
    print(f"  Grounded AI summaries accepted:  {grounded_ok}/{n} ({grounded_ok/n:.2%})")
    print(f"  Hallucinations caught & fell back: {rejected}/{n} ({rejected/n:.2%})")


if __name__ == "__main__":
    asyncio.run(main())
