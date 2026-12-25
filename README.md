# Golden pipeline

One CI/CD pipeline that other repositories call instead of writing their own. It tests a change, scans it, holds its infrastructure against written rules, requires a second person before it is deployed, and leaves a signed record of what was checked.

> A portfolio project that follows the ideas behind regulated software delivery (separation of duties, traceable evidence). It is not a validated system and does not by itself make anything compliant.

**Status: first version. Checked locally; not yet run on GitHub.**

## Use it

```yaml
jobs:
  verify:
    permissions:
      contents: read
      id-token: write       # lets the run prove its identity when signing
      attestations: write
    uses: MeKaustubh07/golden-pipeline/.github/workflows/verify.yml@COMMIT_SHA
    with:
      setup-command: uv sync --frozen
      test-command: uv run pytest -q
      terraform-dir: infra  # leave out if there is none
```

Refer to it by commit, not by branch: a branch can change under you after you reviewed it.

## What it does

| Check | How | A failure means |
|---|---|---|
| Tests | The caller's own command, with an optional database next to it | The build stops |
| Secrets | gitleaks over the whole history | A key was committed at some point, even if later removed |
| Dependencies | trivy | A high or critical vulnerability that already has a fix |
| Infrastructure policy | conftest (Open Policy Agent) on the real Terraform plan | One of the rules below is broken |
| Second approver | `deploy.yml` reads who approved the run | Nobody independent of the change approved it |
| Evidence | A record of every check and the SHA-256 of every report, signed | |

### Infrastructure rules

| Rule | Requires |
|---|---|
| STORAGE-1, 2 | Every bucket blocks all public access; no public ACLs |
| ENCRYPT-1, 2 | Buckets, databases, disks and file systems are encrypted at rest |
| NETWORK-1, 2 | Databases are not public; only ports 80 and 443 may be open to the internet |
| ACCESS-1 | No access policy allows every action |

A value the plan does not know counts as not compliant. The rules have unit tests, and are also run on two real plans in `examples/`: one that must pass, and one that must be caught by every rule.

### Why the evidence can be trusted

Each record is signed with a certificate issued for that one run and entered in a public, append-only transparency log (Sigstore). There is no signing key to steal, and the repository's owner cannot alter or remove an entry. Failed runs are recorded too, and a check that did not run is listed as not run. Anyone can check a downloaded record:

```bash
gh attestation verify evidence.json --repo OWNER/REPO --signer-repo MeKaustubh07/golden-pipeline
```

## Limits

- **AWS only, and a small set of rules.** Resource types not listed are not checked.
- **The record file itself expires.** GitHub deletes run artifacts after 90 days by default. The signature stays in the public log, but it holds the record's hash, not its contents. Copying records to write-once storage (S3 Object Lock) is the next step.
- **Pull requests are checked but not signed.**
- **The second-approver rule needs a second person** with access to the repository. It looks at the author and committer of the deployed commit, not of every commit since the last deployment.
- **An access policy that names a resource created in the same plan** is not readable until it is applied; that is a warning, not a failure.
- **Tools and actions are pinned** by checksum or commit, so they do not update themselves. Someone has to do it.

## Work on it

```bash
scripts/install_tools.sh conftest terraform actionlint gitleaks trivy
.tools/conftest verify --policy policy
python3 -m unittest discover -s tests
scripts/test_examples.sh     # downloads the AWS provider (about 750 MB each); creates nothing
.tools/actionlint
```

## Licence

Apache-2.0.
