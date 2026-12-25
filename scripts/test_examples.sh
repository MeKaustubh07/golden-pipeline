#!/usr/bin/env bash
# The policies against two real plans: the good one must pass, and the bad one must fail
# for exactly the expected reasons. "It failed" alone would also be true of a typo.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p evidence
scripts/check_plan.sh examples/compliant evidence/compliant.json
echo "compliant example: passed"
status=0
scripts/check_plan.sh examples/violating evidence/violating.json || status=$?
[ "$status" = 1 ] || { echo "expected the violating example to fail its checks, got exit $status" >&2; exit 1; }
python3 - <<'PY'
import json
found = {f["msg"].split()[0] for r in json.load(open("evidence/violating.json")) for f in r.get("failures") or []}
expected = {"STORAGE-1", "STORAGE-2", "ENCRYPT-1", "ENCRYPT-2", "NETWORK-1", "NETWORK-2", "ACCESS-1"}
assert found == expected, f"missing {expected - found}, unexpected {found - expected}"
print(f"violating example: caught by all {len(expected)} rules")
PY
