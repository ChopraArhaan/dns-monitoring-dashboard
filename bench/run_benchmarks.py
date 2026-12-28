"""Reproducible Phase 12 benchmark suite (fixed seed, JSON + Markdown report).

Measures core CPU-bound pipelines locally without requiring live PostgreSQL or network:
- Detection rule evaluation throughput (events/sec)
- Attack-chain correlation throughput (alerts/sec)
- Rotating Bloom filter insert & lookup throughput (ops/sec)
- NL query deterministic grammar translation throughput (queries/sec)
- Grounding verifier throughput (summaries/sec)
"""

from __future__ import annotations

import json
import platform
import random
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "api"))

from app.ai.nl_query import deterministic_nl_parse  # noqa: E402
from app.ai.summaries import (  # noqa: E402
    EvidenceItem,
    EvidencePacket,
    SummaryOutput,
    verify_grounding,
)
from app.behavioral.bloom import RotatingBloomFilter  # noqa: E402
from app.investigation.correlator import (  # noqa: E402
    correlate_alerts_in_memory,
    load_correlation_config,
)
from app.models.alert import Alert  # noqa: E402


def bench_bloom(n: int = 50_000) -> dict[str, Any]:
    bf = RotatingBloomFilter(m_bits=65536, k_hashes=5, rotate_at_items=10_000)
    t0 = time.perf_counter()
    for i in range(n):
        bf.add(f"host-{i}.example.invalid")
    elapsed = time.perf_counter() - t0
    return {"ops": n, "seconds": round(elapsed, 4), "ops_per_sec": round(n / max(elapsed, 1e-6), 1)}


def bench_correlation(n_scenarios: int = 100) -> dict[str, Any]:
    cfg = load_correlation_config(str(REPO_ROOT / "api" / "correlation_rules.yaml"))
    rng = random.Random(42)  # noqa: S311
    base = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
    alerts = [
        Alert(
            id=i + 1,
            detector="ml_dga" if i % 2 == 0 else "c2_beaconing",
            detector_id="ml_dga" if i % 2 == 0 else "c2_beaconing",
            severity=70 if i % 2 == 0 else 35,
            title=f"A{i}",
            client_ip=f"10.0.{i % 50}.10",
            domain=f"d-{rng.randint(1, 200)}.invalid",
            first_seen=base + timedelta(seconds=i * 5),
            last_seen=base + timedelta(seconds=i * 5 + 10),
        )
        for i in range(n_scenarios * 4)
    ]
    t0 = time.perf_counter()
    incidents = correlate_alerts_in_memory(alerts, config=cfg)
    elapsed = time.perf_counter() - t0
    return {
        "alerts": len(alerts),
        "incidents": len(incidents),
        "seconds": round(elapsed, 4),
        "alerts_per_sec": round(len(alerts) / max(elapsed, 1e-6), 1),
    }


def bench_nl_grammar(n: int = 5_000) -> dict[str, Any]:
    samples = [
        "show TXT events in the last 12 hours",
        "high severity alerts from 10.0.0.5",
        "open incidents last 3 days",
        "devices in group eng",
        "top 20 domains last 24 hours",
    ]
    t0 = time.perf_counter()
    for i in range(n):
        deterministic_nl_parse(samples[i % len(samples)])
    elapsed = time.perf_counter() - t0
    return {
        "queries": n,
        "seconds": round(elapsed, 4),
        "queries_per_sec": round(n / max(elapsed, 1e-6), 1),
    }


def bench_grounding_verifier(n: int = 5_000) -> dict[str, Any]:
    pkt = EvidencePacket(
        entity_type="alert",
        entity_id=1,
        items=[
            EvidenceItem(id="E-DET", kind="meta", label="Detector", value="ml_dga"),
            EvidenceItem(id="E-SEV", kind="metric", label="Severity", value="85"),
            EvidenceItem(id="E-DOM", kind="entity", label="Domain", value="bad-dga.invalid"),
        ],
        data_hash="bench",
    )
    out = SummaryOutput(
        summary="Alert from ml_dga with severity 85 involving bad-dga.invalid.",
        likely_explanation="Matches DGA signature.",
        confidence="high",
        citations=["E-DET", "E-SEV", "E-DOM"],
    )
    t0 = time.perf_counter()
    for _ in range(n):
        verify_grounding(out, pkt)
    elapsed = time.perf_counter() - t0
    return {
        "summaries": n,
        "seconds": round(elapsed, 4),
        "summaries_per_sec": round(n / max(elapsed, 1e-6), 1),
    }


def main() -> None:
    report = {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "processor": platform.processor() or "unknown",
        },
        "benchmarks": {
            "bloom_filter": bench_bloom(),
            "correlation": bench_correlation(),
            "nl_grammar": bench_nl_grammar(),
            "grounding_verifier": bench_grounding_verifier(),
        },
    }
    out_json = REPO_ROOT / "bench" / "results.json"
    out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    md_lines = [
        "# Benchmark Report (Reproducible Local Suite)",
        "",
        f"- **Date:** `{report['timestamp_utc']}`",
        f"- **Python:** `{report['environment']['python']}`",
        f"- **Platform:** `{report['environment']['platform']}`",
        f"- **CPU:** `{report['environment']['processor']}`",
        "",
        "> **Caveat:** These are single-process Python CPU microbenchmarks (fixed seed).",
        "> PostgreSQL 10M/100M row `EXPLAIN (ANALYZE, BUFFERS)` and k6 load tests are **not measured**",
        "> in this environment (no Docker/PostgreSQL daemon running on this Windows host).",
        "",
        "| Benchmark | Workload | Elapsed (s) | Throughput |",
        "|-----------|----------|-------------|------------|",
        f"| Rotating Bloom Filter | {report['benchmarks']['bloom_filter']['ops']:,} inserts | {report['benchmarks']['bloom_filter']['seconds']} | **{report['benchmarks']['bloom_filter']['ops_per_sec']:,} ops/s** |",
        f"| Alert Correlator | {report['benchmarks']['correlation']['alerts']:,} alerts -> {report['benchmarks']['correlation']['incidents']} incidents | {report['benchmarks']['correlation']['seconds']} | **{report['benchmarks']['correlation']['alerts_per_sec']:,} alerts/s** |",
        f"| NL Grammar Fallback | {report['benchmarks']['nl_grammar']['queries']:,} queries | {report['benchmarks']['nl_grammar']['seconds']} | **{report['benchmarks']['nl_grammar']['queries_per_sec']:,} q/s** |",
        f"| AI Grounding Verifier | {report['benchmarks']['grounding_verifier']['summaries']:,} checks | {report['benchmarks']['grounding_verifier']['seconds']} | **{report['benchmarks']['grounding_verifier']['summaries_per_sec']:,} checks/s** |",
    ]
    out_md = REPO_ROOT / "docs" / "benchmarks-v1.md"
    out_md.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
