#!/usr/bin/env bash
# Plans a Terraform directory and holds the plan against the policies.
#   scripts/check_plan.sh DIRECTORY REPORT.json      exit 0: compliant, 1: not, other: could not tell
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
tools="${TOOLS_DIR:-$root/.tools}"
report="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
"$tools/terraform" -chdir="$1" init -input=false -no-color > "$work/init.log" || { cat "$work/init.log" >&2; exit 3; }
"$tools/terraform" -chdir="$1" plan -input=false -no-color -lock=false -out="$work/plan" > "$work/plan.log" || { cat "$work/plan.log" >&2; exit 3; }
"$tools/terraform" -chdir="$1" show -json "$work/plan" > "$work/plan.json"
status=0
"$tools/conftest" test --policy "$root/policy" --output json "$work/plan.json" > "$report" || status=$?
python3 - "$report" <<'PY'
import json, sys
for result in json.load(open(sys.argv[1])):
    for kind in ("failures", "warnings"):
        for item in result.get(kind) or []:
            print(f"{kind[:-1].upper()}  {item['msg']}")
PY
exit "$status"
