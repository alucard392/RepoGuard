# Noxwarden Test Report

**Verification snapshot: 2026-11-27**

## Latest local results

| Check | Result |
| --- | --- |
| pytest suite | 133 passed, 38 subtests passed, 0 failures (21.68s) |
| unittest discovery | 133 tests passed, 0 failures (21.25s) |
| Ruff | Passed with E4/E7/E9/F/W rules |
| compileall | Passed for `noxwarden`, compatibility package, and tests |
| Working-tree self-scan | Clean; no findings in the project repository |
| Staged-index self-scan | Clean at `--fail-on low`; full-index metadata regression fixed |
| SARIF 2.1.0 | Passed: schema envelope, relative paths, severity, fingerprints, evidence redaction |
| Baselines | Passed: hash-only storage, suppression, changed-secret identity, malformed file handling |
| Policy profiles | Passed: built-ins, custom overrides, invalid configuration, default profile |
| Progress | Passed: working-tree and staged progress events |
| Staged repository metadata | Passed: unchanged README/LICENSE/.gitignore are checked against the full Git index |
| CLI integration | Passed: SARIF, baseline, strict profile, stderr-only verbose progress |
| Compatibility | Passed: old `repoguard` command, `python -m repoguard`, and import alias |
| GUI controller | Passed: queue delivery, cancellation/error handling and progress callback |
| GUI widget construction | Passed: Tk widget tree builds; compact-screen sizing and maximize behavior checked |
| GUI visual acceptance | Pending: complete a hands-on visual/interaction review on the target desktop |
| Cross-platform CI | Pending GitHub Actions run on Ubuntu, Windows and macOS / Python 3.10–3.13 |

## Commands

```powershell
ruff check noxwarden repoguard tests
python -m compileall -q noxwarden repoguard tests
python -m pytest -q
python -m unittest discover -s tests -q
python -m noxwarden scan --quiet .
python -m build
```

## Packaging verification

- Built `noxwarden-0.2.0-py3-none-any.whl` and `noxwarden-0.2.0.tar.gz`.
- `twine check dist/*` passed for both distributions.
- Installed the wheel into a fresh virtual environment with `--no-deps`.
- Verified `noxwarden`, `repoguard`, `python -m noxwarden`, and `python -m repoguard` entry points report `noxwarden 0.2.0`.
- Ran an installed-package scan, parsed SARIF 2.1.0, checked secret redaction, created a hash-only baseline, and verified that the baseline suppresses unchanged findings.
- The source archive contains 52 files and excludes internal planning notes.
- Runtime dependencies remain standard-library only.

## Release gates

1. Complete manual GUI visual and interaction acceptance; the screenshot capture from the remote desktop was not reliable enough to publish as a product screenshot.
2. Push the branch and open a pull request; verify the full GitHub Actions matrix and SARIF upload workflow.
3. Complete the GitHub repository rename from `RepoGuard` to `Noxwarden`; the connected browser requires the account owner to sign in before this can be performed.
4. Configure branch protection, private vulnerability reporting, Dependabot alerts, and code-scanning settings where available.
5. Complete a trademark search before commercial use; a similarly named `NX Warden` technology brand exists.
6. Only then create the v0.2.0 release. PyPI publication remains a separate decision.
