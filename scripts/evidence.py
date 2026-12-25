#!/usr/bin/env python3
"""Writes the evidence record for one pipeline run: what was checked, by which version
of the rules, on which commit, started by whom, and how each check ended.

The record holds the SHA-256 of every report, so a report cannot be swapped later. The
workflow then has the record signed (see verify.yml). A run that failed is recorded too:
a trail that shows only successes is not evidence.

    evidence.py --reports DIR --out evidence.json --check tests=success --check policy=skipped
"""

import argparse
import hashlib
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

OUTCOMES = {"success", "failure", "cancelled", "skipped"}


def build(checks: dict[str, str], reports: Path, env: dict[str, str], now: datetime) -> dict:
    for name, outcome in checks.items():
        if outcome not in OUTCOMES:
            raise ValueError(f"check {name}: unknown outcome {outcome!r}")
    if not checks:
        raise ValueError("a run with no checks is not evidence of anything")
    ran = {name: outcome for name, outcome in checks.items() if outcome != "skipped"}
    return {
        "schema": "pipeline-evidence/v1",
        "created_at": now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repository": env["GITHUB_REPOSITORY"],
        "commit": env["GITHUB_SHA"],
        "ref": env["GITHUB_REF"],
        "event": env["GITHUB_EVENT_NAME"],
        "started_by": env["GITHUB_ACTOR"],
        "run": f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}/actions/runs/{env['GITHUB_RUN_ID']}",
        "attempt": int(env["GITHUB_RUN_ATTEMPT"]),
        "pipeline": {"repository": env["PIPELINE_REPOSITORY"], "commit": env["PIPELINE_SHA"]},
        "checks": checks,
        # skipped is not passed: it is listed, and a run where nothing ran is not a pass
        "passed": bool(ran) and all(outcome == "success" for outcome in ran.values()),
        "not_run": sorted(name for name, outcome in checks.items() if outcome == "skipped"),
        "reports": {
            str(path.relative_to(reports)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(reports.rglob("*"))
            if path.is_file()
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reports", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--check", action="append", default=[], metavar="NAME=OUTCOME")
    args = parser.parse_args()
    checks = dict(item.split("=", 1) for item in args.check)
    record = build(checks, args.reports, dict(os.environ), datetime.now(UTC))
    args.out.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(args.out.read_text())
    return 0 if record["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
