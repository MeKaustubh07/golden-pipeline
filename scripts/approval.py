#!/usr/bin/env python3
"""Nobody deploys their own change: at least one approval must come from a person who
neither started this run nor wrote the commit being deployed.

GitHub can enforce part of this itself (an environment with required reviewers and
"prevent self-review"). That is a setting someone can switch off. This check reads who
actually approved this run and fails if the rule was not kept, whatever the settings say.
"""

import json
import os
import sys
import urllib.request


def second_approvers(
    approvals: list[dict], environment: str, actors: set[str | None]
) -> list[str]:
    """The people who approved this environment, minus everyone involved in the change."""
    involved = {name.lower() for name in actors if name}
    return sorted(
        {
            approval["user"]["login"]
            for approval in approvals
            if approval["state"] == "approved"
            and environment in {e["name"] for e in approval["environments"]}
            and approval["user"]["type"] == "User"
            and approval["user"]["login"].lower() not in involved
        }
    )


def fetch(path: str):
    request = urllib.request.Request(
        f"{os.environ['GITHUB_API_URL']}/repos/{os.environ['GITHUB_REPOSITORY']}/{path}",
        headers={
            "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def main() -> int:
    environment = os.environ["DEPLOY_ENVIRONMENT"]
    commit = fetch(f"commits/{os.environ['GITHUB_SHA']}")
    author = (commit.get("author") or {}).get("login")
    if author is None:
        print("REFUSED: the commit's author is not a known account, so independence cannot be shown")
        return 1
    actors = {
        author,
        (commit.get("committer") or {}).get("login"),
        os.environ["GITHUB_ACTOR"],
        os.environ["GITHUB_TRIGGERING_ACTOR"],
    }
    approvals = fetch(f"actions/runs/{os.environ['GITHUB_RUN_ID']}/approvals")
    found = second_approvers(approvals, environment, actors)
    if not found:
        print(f"REFUSED: no approval of {environment!r} by anyone other than {sorted(a for a in actors if a)}")
        return 1
    print(f"approved for {environment!r} by {', '.join(found)}; change by {author}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
