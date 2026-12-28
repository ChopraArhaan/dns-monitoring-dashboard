"""Phase 12 tests: Plugin SDK isolation/circuit breaker, 2 example plugins & 15 YAML rules."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from app.detection.yaml_rules import (
    RuleCondition,
    YamlRule,
    evaluate_yaml_rule,
    lint_and_test_rule_dir,
)
from app.plugins import DetectorPlugin, PluginMeta, PluginRegistry

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))


def test_example_plugins_and_exception_isolation() -> None:
    """Plugins default disabled, isolate exceptions, trip circuit breaker & enforce API version."""
    from examples.plugins.example_detector import LongLabelDetectorPlugin
    from examples.plugins.example_notifier import RecordingNotifierPlugin

    reg = PluginRegistry(breaker_threshold=2)
    det = LongLabelDetectorPlugin(max_label_len=20)
    notif = RecordingNotifierPlugin()

    reg.register(det)
    reg.register(notif)
    # Disabled by default
    assert reg.run_detector(det.meta.name, {"qname": "a" * 30 + ".invalid"}) is None

    reg.enable(det.meta.name, {"max_label_len": 15})
    reg.enable(notif.meta.name)

    hit = reg.run_detector(det.meta.name, {"qname": "x" * 20 + ".invalid"})
    assert hit is not None and hit["severity"] == 60
    assert reg.run_notifier(notif.meta.name, hit) is True
    assert len(notif.delivered) == 1

    # Crashing plugin never crashes worker & trips circuit breaker after threshold
    class CrashPlugin(DetectorPlugin):
        meta = PluginMeta(name="crasher", version="1.0.0", kind="detector")

        def evaluate(self, event: dict[str, Any]) -> dict[str, Any] | None:
            raise RuntimeError("boom")

    reg.register(CrashPlugin(), enabled=True)
    assert reg.run_detector("crasher", {}) is None
    assert reg.run_detector("crasher", {}) is None
    status = {s["name"]: s for s in reg.status()}
    assert status["crasher"]["circuit_open"] is True

    # Incompatible SDK API version rejected
    class OldPlugin(DetectorPlugin):
        meta = PluginMeta(
            name="old", version="0.1", kind="detector", sdk_api_version="0.9"
        )

        def evaluate(self, event: dict[str, Any]) -> dict[str, Any] | None:
            return None

    with pytest.raises(ValueError, match="Incompatible sdk_api_version"):
        reg.register(OldPlugin())


def test_shipped_15_community_yaml_rules_lint_and_pass_inline_tests() -> None:
    """All 15 shipped community YAML rules validate schema, have unique IDs & pass tests."""
    rule_dir = REPO_ROOT / "api" / "rules" / "community"
    report = lint_and_test_rule_dir(rule_dir)
    assert report["ok"] is True, f"Rule failures: {report['failures']}"
    assert report["rules"] == 15
    assert report["tests_passed"] == 30


def test_hostile_yaml_rules_rejected() -> None:
    """ReDoS nested quantifiers, unknown fields, huge windows & extra keys are rejected."""
    with pytest.raises(ValidationError):
        RuleCondition(field="sql_inject", operator="eq", value="1")
    with pytest.raises(ValidationError):
        RuleCondition(field="qname_norm", operator="regex", value="(a+)+$")
    with pytest.raises(ValidationError):
        RuleCondition(field="qname_norm", operator="regex", value="a" * 200)
    with pytest.raises(ValidationError):
        YamlRule(
            id="huge_win",
            title="Huge window rule",
            severity=50,
            window_seconds=999_999,
            match=[RuleCondition(field="qtype", operator="eq", value="A")],
        )

    safe_rule = YamlRule(
        id="safe_regex",
        title="Safe regex check",
        severity=40,
        match=[
            RuleCondition(
                field="qname_norm", operator="regex", value="^c2-[0-9]+\\.invalid$"
            )
        ],
    )
    assert evaluate_yaml_rule(safe_rule, {"qname_norm": "c2-42.invalid"}) is True
    assert evaluate_yaml_rule(safe_rule, {"qname_norm": "ok.example"}) is False
