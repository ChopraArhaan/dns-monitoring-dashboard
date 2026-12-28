"""Issue #42: Declarative YAML detection rule format (NO code execution), lint & test harness."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

ALLOWED_FIELDS = frozenset(
    {
        "qname_norm",
        "qtype",
        "rcode",
        "protocol",
        "latency_ms",
        "client_ip",
        "packet_size",
        "ttl_min",
    }
)
ALLOWED_OPERATORS = frozenset(
    {
        "eq",
        "neq",
        "gt",
        "gte",
        "lt",
        "lte",
        "contains",
        "endswith",
        "startswith",
        "regex",
    }
)
# Guard against obvious ReDoS nested quantifiers like (a+)+, (.*)*, (a|aa)+
REDOS_PATTERN_RE = re.compile(r"\([^)]*[+*][^)]*\)[+*]")


class RuleCondition(BaseModel):
    """Single declarative match predicate."""

    model_config = ConfigDict(extra="forbid")

    field: str
    operator: Literal[
        "eq",
        "neq",
        "gt",
        "gte",
        "lt",
        "lte",
        "contains",
        "endswith",
        "startswith",
        "regex",
    ]
    value: str | int | float

    @field_validator("field")
    @classmethod
    def check_field(cls, v: str) -> str:
        if v not in ALLOWED_FIELDS:
            raise ValueError(f"Disallowed rule field '{v}'")
        return v

    @field_validator("value")
    @classmethod
    def check_regex_safety(cls, v: str | int | float, info: Any) -> str | int | float:
        if info.data.get("operator") == "regex":
            s = str(v)
            if len(s) > 120:
                raise ValueError("Regex pattern exceeds 120 character safety limit")
            if REDOS_PATTERN_RE.search(s):
                raise ValueError(
                    "Potentially unsafe nested quantifier in regex (ReDoS risk)"
                )
            re.compile(s)
        return v


class RuleTestCase(BaseModel):
    """Inline positive/negative event fixture shipped inside a YAML rule."""

    model_config = ConfigDict(extra="forbid")

    name: str
    event: dict[str, Any]
    expect_match: bool


class YamlRule(BaseModel):
    """Declarative YAML detection rule schema (zero code execution)."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=2, max_length=64, pattern="^[a-z0-9_-]+$")
    title: str = Field(min_length=3, max_length=160)
    severity: int = Field(ge=0, le=100)
    mitre_technique: str = Field(default="", max_length=32)
    provenance: str = Field(default="community", max_length=160)
    false_positive_notes: str = Field(default="", max_length=300)
    tags: list[str] = Field(default_factory=list, max_length=10)
    match: list[RuleCondition] = Field(min_length=1, max_length=10)
    window_seconds: int = Field(default=300, ge=1, le=86_400)
    tests: list[RuleTestCase] = Field(default_factory=list)


def _match_condition(cond: RuleCondition, event: dict[str, Any]) -> bool:
    if cond.field not in event or event[cond.field] is None:
        return False
    actual = event[cond.field]
    op = cond.operator
    if op == "eq":
        return str(actual).lower() == str(cond.value).lower()
    if op == "neq":
        return str(actual).lower() != str(cond.value).lower()
    if op == "contains":
        return str(cond.value).lower() in str(actual).lower()
    if op == "startswith":
        return str(actual).lower().startswith(str(cond.value).lower())
    if op == "endswith":
        return str(actual).lower().endswith(str(cond.value).lower())
    if op == "regex":
        return re.search(str(cond.value), str(actual)) is not None
    try:
        a_num = float(actual)
        v_num = float(cond.value)
    except (TypeError, ValueError):
        return False
    if op == "gt":
        return a_num > v_num
    if op == "gte":
        return a_num >= v_num
    if op == "lt":
        return a_num < v_num
    if op == "lte":
        return a_num <= v_num
    return False


def evaluate_yaml_rule(rule: YamlRule, event: dict[str, Any]) -> bool:
    """Return True iff every declarative condition matches the event."""
    return all(_match_condition(cond, event) for cond in rule.match)


def load_yaml_rule_file(path: Path) -> YamlRule:
    """Load and strictly validate a YAML rule using yaml.safe_load (no code exec)."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Rule file {path} must contain a YAML mapping")
    return YamlRule.model_validate(raw)


def lint_and_test_rule_dir(directory: Path) -> dict[str, Any]:
    """Lint all YAML rules (schema + duplicates) and execute their inline test blocks."""
    files = sorted(directory.glob("*.yaml"))
    seen_ids: set[str] = set()
    passed = 0
    failed: list[str] = []

    for f in files:
        rule = load_yaml_rule_file(f)
        if rule.id in seen_ids:
            failed.append(f"{f.name}: duplicate rule id '{rule.id}'")
            continue
        seen_ids.add(rule.id)
        for tc in rule.tests:
            got = evaluate_yaml_rule(rule, tc.event)
            if got == tc.expect_match:
                passed += 1
            else:
                failed.append(
                    f"{rule.id}:{tc.name} expected={tc.expect_match} got={got}"
                )
    return {
        "rules": len(seen_ids),
        "tests_passed": passed,
        "failures": failed,
        "ok": len(failed) == 0,
    }
