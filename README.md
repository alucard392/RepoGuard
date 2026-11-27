# Noxwarden

**A local, offline repository hygiene scanner for Python 3.10+.** Find likely leaked credentials, sensitive files, oversized files and missing repository basics before you commit or push.

Noxwarden provides a desktop GUI (Tkinter) and a command-line interface. It is read-only: it does not rewrite files, upload content, or contact a service.

## Highlights

- Detects common GitHub, AWS, OpenAI, Google API, Stripe, Slack, Azure, GCP, DigitalOcean, Heroku secret token formats, PEM/OpenSSH/EC private-key headers, database connection strings, and suspicious generic/high-entropy secret assignments.
- Flags sensitive files such as environment files, private-key files, credential stores, Docker/Kubernetes/AWS/Terraform configs, and backup files.
- Checks file sizes and basic repository metadata (README, LICENSE, .gitignore).
- Scans either the working tree or the exact staged Git blobs.
- Redacts detected secret values in findings (never printed).
- Supports a root-level .noxwardenignore with glob patterns.
- Native Tkinter GUI and CLI; no third-party runtime dependencies.
- GUI uses a dark slate/indigo interface, sortable findings, severity/search filters, policy selection, live per-file progress, cancellation, SARIF/JSON export, and baseline load/save.
- Exports standards-based SARIF 2.1.0 with repository-relative paths and stable finding fingerprints for GitHub code scanning.
- Baselines store SHA-256 identity hashes only; no secret values or source snippets are written to baseline files. Comparisons report existing, new, and resolved findings.
- Built-in `balanced`, `strict`, and `permissive` policy profiles, plus validated custom JSON profiles.
- Offline operation; no telemetry, analytics, credential verification, or automatic remediation.
- CLI: `--verbose`, `--quiet`, `--summary-only`, `--baseline`, `--write-baseline`, `--profile`, and `--config` modes for local and CI workflows.

## Requirements and installation

- Python 3.10 or newer.
- Tkinter is required for the desktop GUI (usually included with standard Windows Python; Linux distributions may package it separately).
- Git is required only for staged scans.

From a clone or downloaded source directory:

    python -m pip install .
    noxwarden --version

The former `repoguard` command and `python -m repoguard` remain as temporary compatibility aliases for existing scripts. New projects should use `noxwarden`.

Run without installing:

    python -m noxwarden --version

## Desktop GUI

Launch:

    noxwarden gui
    python -m noxwarden gui

Optionally pass a repository path:

    noxwarden gui ./my-project

Choose a folder, select a policy profile, then scan the Working Tree or Git Staged snapshot. Select a finding to inspect its redacted evidence and suggested fix. Adjust the large-file threshold (0.1–1024 MB), click table headings to sort, and use Clear to reset filters. Export JSON/SARIF or load/save a baseline from the results panel. Progress updates show the current file without freezing the window. The How to use button contains the in-app guide.

Keyboard shortcuts: `Ctrl+O` browse for a folder, `Ctrl+R` scan the working tree, `Ctrl+F` focus search, `Ctrl+E` export JSON, `Esc` cancel a scan, and `F1` open the guide.

## Command-line usage

    noxwarden scan .
    noxwarden scan --staged .
    noxwarden scan --format json .
    noxwarden scan --format sarif . > results.sarif
    noxwarden scan --profile strict .
    noxwarden scan --config policy.json .
    noxwarden scan --write-baseline .noxwarden-baseline.json .
    noxwarden scan --baseline .noxwarden-baseline.json .
    noxwarden scan --max-size-mb 10 .
    noxwarden scan --fail-on medium .
    noxwarden scan --verbose .
    noxwarden scan --quiet .
    noxwarden scan --summary-only --format json .

| Exit code | Meaning |
|---|---|
| 0 | No findings at or above the selected --fail-on threshold |
| 1 | One or more findings at or above the threshold |
| 2 | Usage or scan error |
| 130 | Interrupted from the terminal |

The default threshold is --fail-on high. JSON and SARIF modes write one machine-readable document to stdout; progress and operational diagnostics go to stderr. See [SARIF and baselines](docs/SARIF_AND_BASELINES.md), [policy profiles](docs/POLICY_PROFILES.md), and [GitHub Actions/pre-commit integration](docs/GITHUB_ACTIONS.md).

## What is checked

| Severity | Examples |
|---|---|
| High | GitHub (classic, PAT), AWS (access key, secret), OpenAI (sk, sk-proj), Google API, Stripe (sk_test/live), Slack webhooks, Azure Storage, GCP Service Account, DigitalOcean, Heroku tokens; PEM/OpenSSH/EC private keys; database connection strings (PostgreSQL, MySQL, MongoDB, Redis, MSSQL, Oracle); sensitive files (.env, .aws/credentials, .kube/config, docker/config.json, terraform.tfstate, backup files) |
| Medium | Heuristic generic secret assignments (password, api_key, token, secret keys); high-entropy base64/hex strings without known keys; oversized files; missing .gitignore |
| Low | Missing README or license |

The exact detector patterns are heuristic and may change between versions. A finding is a prompt to investigate, not proof that a value is active.

## Working tree vs staged scan

- Working tree reads current files on disk.
- Staged reads Git index blobs. If a file was staged and then edited again, the staged scan inspects the earlier staged content.
- Staged mode requires Git and a repository. Deleted staged files are not scanned.

## Ignore rules

Create `.noxwardenignore` in the scan root. Existing `.repoguardignore` files are still read when `.noxwardenignore` is absent. If both exist, `.noxwardenignore` takes precedence. Supported examples:

    *.log
    build/
    /config/dev-settings.json
    **/secrets.json

Blank lines and lines beginning with # are ignored. Basename globs match at any depth; trailing slash ignores a directory and its contents; leading slash anchors a path at the scan root; leading **/ matches at any depth. Negation (!) and full Git ignore syntax are not supported.

## Privacy, security and limitations

Noxwarden operates locally and does not make network requests, send telemetry, upload files, or modify the scanned repository. Secret values are redacted in findings. Review all findings before acting.

No scanner can guarantee detection. Obfuscated, split, encoded, dynamically assembled, or unusual secrets may be missed. Generic-secret heuristics can produce false positives. Large files may be skipped for content scanning while still receiving filename/size checks.

**If a real credential may have been exposed, revoke or rotate it immediately.** Removing it from the latest file does not invalidate a leaked credential; review Git history and follow the provider's incident-response guidance. Never post actual secrets in public issues.

## Development

    python -m pytest -q
    python -m unittest discover -s tests -v
    ruff check noxwarden repoguard tests
    python -m compileall -q noxwarden repoguard tests
    python -m build

See [migration notes](docs/MIGRATION.md), [SARIF and baselines](docs/SARIF_AND_BASELINES.md), [policy profiles](docs/POLICY_PROFILES.md), [GitHub Actions and pre-commit](docs/GITHUB_ACTIONS.md), [detection rules](docs/DETECTION_RULES.md), and the [launch plan](docs/LAUNCH_PLAN.md). Also see CONTRIBUTING.md, SECURITY.md, SUPPORT.md, GUI_TESTING.md and RELEASE_CHECKLIST.md.

## Project governance

This project uses the MIT License, a Contributor Covenant Code of Conduct, and documented security reporting guidance. Repository owners should enable branch protection, required CI checks, Dependabot and private vulnerability reporting where available. These settings must be configured in GitHub; files in this repository do not enable them automatically.

## License

MIT. See LICENSE.
