# SPDX-License-Identifier: Apache-2.0
"""Phase 13 tests: real-traffic validation report, HMAC pseudonymization & day-split tuning."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from app.cli import main as cli_main
from app.validation import (
    analyze_triage_csv,
    generate_validation_report,
    hmac_pseudonymize,
    write_validation_outputs,
)


def test_hmac_pseudonymize_requires_secret_and_never_uses_bare_hash() -> None:
    """Missing secret fails fast; output differs from bare SHA-256."""
    with pytest.raises(ValueError, match="PSEUDONYMIZE_SECRET"):
        hmac_pseudonymize("corp.internal", "")

    raw = "10.20.30.40"
    bare = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    p1 = hmac_pseudonymize(raw, "secret-one", prefix="dev")
    p2 = hmac_pseudonymize(raw, "secret-two", prefix="dev")
    assert p1 != p2
    assert bare not in p1
    assert p1.startswith("dev-")


def test_generate_validation_report_anonymizes_and_neutralizes_csv_formulas() -> None:
    """Report aggregates per detector/day, pseudonymizes IPs/domains, and neutralizes formulas."""
    alerts = [
        {
            "id": 1,
            "timestamp": "2026-12-01T10:00:00Z",
            "detector": "ml_dga",
            "severity": 80,
            "domain": "bad.example",
            "client_ip": "10.0.0.5",
        },
        {
            "id": 2,
            "timestamp": "2026-12-01T11:00:00Z",
            "detector": "=CMD|' /C calc'!A0",
            "severity": 60,
            "domain": "bad.example",
            "client_ip": "10.0.0.5",
        },
    ]
    with pytest.raises(ValueError, match="hmac_secret"):
        generate_validation_report(alerts, anonymize=True, hmac_secret="")

    report, csv_text = generate_validation_report(
        alerts, anonymize=True, hmac_secret="val-hmac-secret-123"  # noqa: S106
    )
    assert report["total_alerts"] == 2
    assert report["alerts_per_detector_per_day"]["ml_dga"]["2026-12-01"] == 1
    assert "10.0.0.5" not in csv_text
    assert "bad.example" not in csv_text
    assert "'=CMD" in csv_text


def test_analyze_triage_csv_enforces_day_split_and_improves_precision() -> None:
    """Tuning strictly uses train_days, rejects overlap, and evaluates on held-out eval_days."""
    csv_text = "\n".join(
        [
            "alert_id,day,detector,severity,domain,client,label",
            "1,2026-12-01,ml_dga,40,noisy.cdn.example,dev-1,fp",
            "2,2026-12-02,ml_dga,45,noisy.cdn.example,dev-1,fp",
            "3,2026-12-02,ml_dga,85,evil1.invalid,dev-2,tp",
            "4,2026-12-03,ml_dga,42,noisy.cdn.example,dev-1,fp",
            "5,2026-12-03,ml_dga,88,evil2.invalid,dev-2,tp",
        ]
    )

    with pytest.raises(ValueError, match="disjoint"):
        analyze_triage_csv(
            csv_text, train_days={"2026-12-01", "2026-12-02"}, eval_days={"2026-12-02"}
        )

    res = analyze_triage_csv(
        csv_text, train_days={"2026-12-01", "2026-12-02"}, eval_days={"2026-12-03"}
    )
    dga = res["per_detector"]["ml_dga"]
    assert dga["recommended_threshold"] == 85
    assert dga["eval_before"]["precision"] == 0.5
    assert dga["eval_after"]["precision"] == 1.0
    assert res["allowlist_candidates"] == ["noisy.cdn.example"]


def test_dnsdash_validate_cli_report_and_tune(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`dnsdash validate report` and `tune` execute cleanly end-to-end."""
    alerts_file = tmp_path / "alerts.json"
    alerts_file.write_text(
        json.dumps(
            [
                {
                    "id": 10,
                    "timestamp": "2026-12-01T08:00:00Z",
                    "detector": "c2_beaconing",
                    "severity": 40,
                    "domain": "beacon.example",
                    "client_ip": "10.1.1.1",
                },
                {
                    "id": 11,
                    "timestamp": "2026-12-02T08:00:00Z",
                    "detector": "c2_beaconing",
                    "severity": 80,
                    "domain": "evil.invalid",
                    "client_ip": "10.1.1.2",
                },
            ]
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    monkeypatch.setenv("PSEUDONYMIZE_SECRET", "cli-test-secret-key")
    assert (
        cli_main(["validate", "report", "--input", str(alerts_file), "--out-dir", str(out_dir)])
        == 0
    )
    assert (out_dir / "report.json").is_file()
    assert (out_dir / "triage.csv").is_file()

    # Populate labels and run tune
    labeled = tmp_path / "labeled.csv"
    lines = (out_dir / "triage.csv").read_text(encoding="utf-8").splitlines()
    labeled.write_text(
        "\n".join([lines[0], lines[1] + "fp", lines[2] + "tp"]) + "\n", encoding="utf-8"
    )
    assert (
        cli_main(
            [
                "validate",
                "tune",
                "--triage",
                str(labeled),
                "--train-days",
                "2026-12-01",
                "--eval-days",
                "2026-12-02",
            ]
        )
        == 0
    )
    # Direct helper smoke
    rep = write_validation_outputs(alerts_file, tmp_path / "out2", anonymize=False)
    assert rep["total_alerts"] == 2
