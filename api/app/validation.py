# SPDX-License-Identifier: Apache-2.0
"""Phase 13 real-traffic validation report generator & day-split FP tuning loop."""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_csv_cell(value: Any) -> str:
    s = str(value if value is not None else "")
    if s.startswith(FORMULA_PREFIXES):
        return "'" + s
    return s


def hmac_pseudonymize(value: str, secret: str, *, prefix: str = "id") -> str:
    """HMAC-SHA256 pseudonymize a domain or client IP (fail-fast if secret missing)."""
    clean_secret = secret.strip()
    if not clean_secret:
        raise ValueError("PSEUDONYMIZE_SECRET is required when anonymize=True")
    digest = hmac.new(
        clean_secret.encode("utf-8"),
        value.strip().lower().encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:12]
    return f"{prefix}-{digest}"


def generate_validation_report(
    alerts: list[dict[str, Any]],
    *,
    anonymize: bool = True,
    hmac_secret: str = "",
) -> tuple[dict[str, Any], str]:
    """Build aggregate per-detector/per-day report JSON and formula-safe triage CSV.

    Input alerts require keys: id, timestamp (ISO string), detector, severity, domain, client_ip.
    """
    if anonymize and not hmac_secret.strip():
        raise ValueError("hmac_secret must be set when anonymize=True")

    by_detector_day: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    top_domains: Counter[str] = Counter()
    top_devices: Counter[str] = Counter()

    csv_buf = io.StringIO()
    writer = csv.writer(csv_buf)
    writer.writerow(["alert_id", "day", "detector", "severity", "domain", "client", "label"])

    for alert in alerts:
        aid = str(alert.get("id", ""))
        ts = str(alert.get("timestamp", ""))
        day = ts[:10] if len(ts) >= 10 else "unknown"
        det = str(alert.get("detector") or alert.get("detector_id") or "unknown")
        sev = int(alert.get("severity") or 0)
        raw_dom = str(alert.get("domain") or "")
        raw_cli = str(alert.get("client_ip") or "")

        dom_out = (
            hmac_pseudonymize(raw_dom, hmac_secret, prefix="dom")
            if (anonymize and raw_dom)
            else raw_dom
        )
        cli_out = (
            hmac_pseudonymize(raw_cli, hmac_secret, prefix="dev")
            if (anonymize and raw_cli)
            else raw_cli
        )

        by_detector_day[det][day] += 1
        if dom_out:
            top_domains[dom_out] += 1
        if cli_out:
            top_devices[cli_out] += 1

        writer.writerow(
            [
                _safe_csv_cell(aid),
                _safe_csv_cell(day),
                _safe_csv_cell(det),
                sev,
                _safe_csv_cell(dom_out),
                _safe_csv_cell(cli_out),
                "",
            ]
        )

    report: dict[str, Any] = {
        "total_alerts": len(alerts),
        "anonymized": anonymize,
        "alerts_per_detector_per_day": {
            det: dict(sorted(days.items())) for det, days in sorted(by_detector_day.items())
        },
        "top_alerting_domains": [
            {"domain": dom, "count": cnt} for dom, cnt in top_domains.most_common(15)
        ],
        "top_alerting_devices": [
            {"client": cli, "count": cnt} for cli, cnt in top_devices.most_common(15)
        ],
    }
    return report, csv_buf.getvalue()


def _precision(rows: list[dict[str, Any]], threshold: int) -> tuple[float | None, int, int]:
    kept = [r for r in rows if int(r["severity"]) >= threshold]
    tp = sum(1 for r in kept if r["label"] == "tp")
    fp = sum(1 for r in kept if r["label"] == "fp")
    if (tp + fp) == 0:
        return None, tp, fp
    return round(tp / (tp + fp), 4), tp, fp


def analyze_triage_csv(
    csv_text: str,
    *,
    train_days: set[str],
    eval_days: set[str],
    default_threshold: int = 0,
    min_fp_for_allowlist: int = 2,
) -> dict[str, Any]:
    """Tune thresholds & allowlists on train_days ONLY; report precision on held-out eval_days."""
    overlap = sorted(train_days & eval_days)
    if overlap:
        raise ValueError(f"train_days and eval_days must be disjoint (overlapping days: {overlap})")
    if not train_days or not eval_days:
        raise ValueError("Both train_days and eval_days must be non-empty")

    reader = csv.DictReader(io.StringIO(csv_text))
    train_by_det: dict[str, list[dict[str, Any]]] = defaultdict(list)
    eval_by_det: dict[str, list[dict[str, Any]]] = defaultdict(list)
    domain_labels_train: dict[str, Counter[str]] = defaultdict(Counter)

    for row in reader:
        label = (row.get("label") or "").strip().lower()
        if label not in ("tp", "fp"):
            continue
        day = (row.get("day") or "").strip()
        det = (row.get("detector") or "unknown").strip()
        sev = int(row.get("severity") or 0)
        dom = (row.get("domain") or "").strip()
        entry = {"day": day, "detector": det, "severity": sev, "domain": dom, "label": label}
        if day in train_days:
            train_by_det[det].append(entry)
            if dom:
                domain_labels_train[dom][label] += 1
        elif day in eval_days:
            eval_by_det[det].append(entry)

    per_detector: dict[str, Any] = {}
    all_dets = sorted(set(train_by_det) | set(eval_by_det))
    for det in all_dets:
        tr = train_by_det.get(det, [])
        ev = eval_by_det.get(det, [])

        # Pick severity threshold maximizing precision (ties favor lower threshold / higher recall)
        candidates = sorted({default_threshold} | {int(r["severity"]) for r in tr})
        best_thr = default_threshold
        best_prec = -1.0
        for thr in candidates:
            p, tp, fp = _precision(tr, thr)
            if p is not None and (p > best_prec or (p == best_prec and thr < best_thr)):
                best_prec = p
                best_thr = thr

        before_p, before_tp, before_fp = _precision(ev, default_threshold)
        after_p, after_tp, after_fp = _precision(ev, best_thr)
        per_detector[det] = {
            "train_count": len(tr),
            "eval_count": len(ev),
            "recommended_threshold": best_thr,
            "eval_before": {"precision": before_p, "tp": before_tp, "fp": before_fp},
            "eval_after": {"precision": after_p, "tp": after_tp, "fp": after_fp},
        }

    allowlist_candidates = sorted(
        dom
        for dom, cnt in domain_labels_train.items()
        if cnt["fp"] >= min_fp_for_allowlist and cnt["tp"] == 0
    )

    return {
        "train_days": sorted(train_days),
        "eval_days": sorted(eval_days),
        "per_detector": per_detector,
        "allowlist_candidates": allowlist_candidates,
    }


def write_validation_outputs(
    alerts_path: Path,
    out_dir: Path,
    *,
    anonymize: bool = True,
    hmac_secret: str = "",
) -> dict[str, Any]:
    """Read alerts JSON file and write report.json + triage.csv."""
    alerts = json.loads(alerts_path.read_text(encoding="utf-8"))
    if not isinstance(alerts, list):
        raise ValueError("alerts JSON input must be a list of alert objects")
    report, csv_text = generate_validation_report(
        alerts, anonymize=anonymize, hmac_secret=hmac_secret
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out_dir / "triage.csv").write_text(csv_text, encoding="utf-8")
    return report
