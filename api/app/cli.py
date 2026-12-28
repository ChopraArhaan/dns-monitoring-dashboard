# SPDX-License-Identifier: Apache-2.0
"""`dnsdash` operator CLI: init-secrets, rules lint/test."""

from __future__ import annotations

import argparse
import secrets
import sys
from pathlib import Path


def _generate_secrets() -> dict[str, str]:
    return {
        "AUTH_JWT_SECRET": secrets.token_urlsafe(36),
        "AUTH_BOOTSTRAP_TOKEN": secrets.token_urlsafe(24),
        "NOTIFICATION_ENCRYPTION_KEY": secrets.token_urlsafe(24),
        "PSEUDONYMIZE_SECRET": secrets.token_urlsafe(24),
        "SENSOR_ENROLLMENT_TOKEN": secrets.token_urlsafe(24),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dnsdash", description="DNS Monitoring Dashboard CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-secrets", help="Print fresh cryptographically strong .env secrets")

    p_rules = sub.add_parser("rules", help="Validate and test declarative YAML detection rules")
    r_sub = p_rules.add_subparsers(dest="rules_cmd", required=True)
    for name in ("lint", "test"):
        sp = r_sub.add_parser(name)
        sp.add_argument(
            "directory",
            nargs="?",
            default="rules/community",
            help="Path to directory containing *.yaml rules",
        )

    args = parser.parse_args(argv)

    if args.command == "init-secrets":
        for k, v in _generate_secrets().items():
            print(f"{k}={v}")
        return 0

    if args.command == "rules":
        target = Path(args.directory)
        if not target.is_dir():
            print(f"Error: rules directory not found: {target}", file=sys.stderr)
            return 2
        try:
            from app.detection.yaml_rules import lint_and_test_rule_dir
        except ImportError:
            print("Error: YAML rules engine requires PR #73 to be merged.", file=sys.stderr)
            return 2
        report = lint_and_test_rule_dir(target)
        print(
            f"Rules: {report['rules']} | Inline tests passed: {report['tests_passed']} "
            f"| Failures: {len(report['failures'])}"
        )
        for fail in report["failures"]:
            print(f"  FAIL: {fail}", file=sys.stderr)
        return 0 if report["ok"] else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
