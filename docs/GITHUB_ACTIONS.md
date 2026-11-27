# GitHub Actions and pre-commit integration

## Upload SARIF to GitHub code scanning

The SARIF exporter is designed for GitHub's SARIF 2.1.0 ingestion. A ready-to-use, SHA-pinned workflow is included at `.github/workflows/security-scan.yml`. It preserves the distinction between findings (exit 1) and operational errors (exit 2) while uploading the report:

```yaml
name: Repository security scan

on:
  push:
    branches: [main]
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
  actions: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5.6.0
        with:
          python-version: "3.12"
      - name: Install scanner
        run: python -m pip install .
      - name: Scan and write SARIF
        shell: bash
        run: |
          set +e
          noxwarden scan --profile balanced --format sarif . > results.sarif
          status=$?
          if [ "$status" -gt 1 ]; then
            exit "$status"
          fi
          exit 0
      - name: Upload SARIF
        if: hashFiles('results.sarif') != '' && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)
        uses: github/codeql-action/upload-sarif@3599b3baa15b485a2e49ef411a7a4bb2452e7f93 # v3.30.5
        with:
          sarif_file: results.sarif
```

For forked pull requests, GitHub may withhold the write permission required to upload code-scanning results. Gate the upload step for fork PRs or use a trusted workflow design. Do not grant `security-events: write` to unrelated jobs. For production workflows, pin third-party actions to reviewed full commit SHAs rather than floating version tags.

## Pre-commit

Run the staged-index scan before creating a commit:

```yaml
repos:
  - repo: local
    hooks:
      - id: noxwarden-staged
        name: Repository secret and hygiene scan
        entry: python -m noxwarden scan --staged --fail-on high --quiet
        language: system
        pass_filenames: false
        always_run: true
```

Staged mode inspects Git index blobs, not the current working copies. This avoids a common mistake where the scanner checks unstaged content while the commit contains an older staged version.
