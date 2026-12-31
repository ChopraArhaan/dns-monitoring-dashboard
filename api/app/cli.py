# SPDX-License-Identifier: Apache-2.0
"""`dnsdash` operator CLI: init-secrets, rules lint/test."""

from __future__ import annotations

import argparse
import os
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


def _write_env_file(path: Path, values: dict[str, str]) -> None:
    """Write generated secrets to a file with owner-only permissions (no stdout logging)."""
    lines = [f"{k}={v}" for k, v in values.items()]
    content = "\n".join(lines) + "\n"
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
    except Exception:
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dnsdash", description="DNS Monitoring Dashboard CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser(
        "init-secrets",
        help="Write fresh cryptographically strong .env secrets to a 0600 file (never logs values)",
    )
    p_init.add_argument(
        "--output",
        default=".env.secrets",
        help="Destination file path (created with mode 0600)",
    )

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

    p_val = sub.add_parser("validate", help="Real-traffic validation report & day-split FP tuning")
    v_sub = p_val.add_subparsers(dest="validate_cmd", required=True)
    pv_rep = v_sub.add_parser("report", help="Generate aggregate report.json & triage.csv")
    pv_rep.add_argument("--input", required=True, help="Input alerts JSON file")
    pv_rep.add_argument("--out-dir", default="validation_out", help="Output directory")
    pv_rep.add_argument(
        "--no-anonymize",
        action="store_true",
        help="Disable HMAC pseudonymization (local private use only)",
    )
    pv_tune = v_sub.add_parser("tune", help="Day-split false-positive threshold & allowlist tuning")
    pv_tune.add_argument("--triage", required=True, help="Labeled triage.csv file (label=tp|fp)")
    pv_tune.add_argument("--train-days", required=True, help="Comma-separated ISO dates for tuning")
    pv_tune.add_argument(
        "--eval-days", required=True, help="Comma-separated ISO dates for held-out eval"
    )

    args = parser.parse_args(argv)

    if args.command == "init-secrets":
        values = _generate_secrets()
        dest = Path(args.output)
        _write_env_file(dest, values)
        print(f"Wrote {len(values)} generated secret keys to {dest} (mode 0600).")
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

    if args.command == "validate":
        import json

        from app.validation import analyze_triage_csv, write_validation_outputs

        if args.validate_cmd == "report":
            anonymize = not args.no_anonymize
            hmac_secret = os.environ.get("PSEUDONYMIZE_SECRET", "")
            rep = write_validation_outputs(
                Path(args.input),
                Path(args.out_dir),
                anonymize=anonymize,
                hmac_secret=hmac_secret,
            )
            print(
                f"Wrote validation report ({rep['total_alerts']} alerts, "
                f"anonymized={rep['anonymized']}) to {args.out_dir}."
            )
            return 0
        if args.validate_cmd == "tune":
            train_days = {d.strip() for d in args.train_days.split(",") if d.strip()}
            eval_days = {d.strip() for d in args.eval_days.split(",") if d.strip()}
            res = analyze_triage_csv(
                Path(args.triage).read_text(encoding="utf-8"),
                train_days=train_days,
                eval_days=eval_days,
            )
            print(json.dumps(res, indent=2))
            return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
