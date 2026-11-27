# Noxwarden 0.2.0 — Local Release Candidate Summary

**Status:** The Noxwarden 0.2.0 candidate is built and locally verified. It is on the local branch `rename/noxwarden` and has not yet been committed or pushed. The existing public GitHub repository is still named RepoGuard.

- Current local branch: `rename/noxwarden`
- Existing public repository: https://github.com/alucard392/RepoGuard
- Local package version: `0.2.0`
- License: MIT
- Runtime dependencies: Python standard library only
- Primary distribution/import/CLI: `noxwarden`
- Temporary compatibility package and command: `repoguard`

## Verification evidence

| Check | Result |
|---|---|
| pytest | 133 passed, 38 subtests, 0 failures |
| unittest discovery | 133 tests passed, 0 failures |
| Ruff | Passed (E4/E7/E9/F/W) |
| Python compilation | Passed |
| Repository self-scan | 0 findings |
| Wheel and source distribution | Built successfully |
| Twine metadata validation | Both distributions passed |
| Fresh virtual-environment installation | Passed with `--no-deps` |
| Installed CLI compatibility | `noxwarden` and `repoguard` commands passed |
| Installed SARIF/baseline smoke test | SARIF 2.1.0 parsed; evidence redaction and hash-only baseline round-trip passed |
| Source archive | 52 files; internal planning notes excluded |

These are local checks on the current working tree. They do not replace the GitHub Actions matrix.

## What is implemented

- SARIF 2.1.0 export with repository-relative paths, rule metadata, severity mapping and stable fingerprints.
- Hash-only baselines with new/matched/resolved finding comparison.
- Balanced, strict and permissive profiles, plus validated custom JSON policy.
- Real per-file progress for working-tree and staged scans, cancellation and stderr-safe CLI progress.
- Updated Tkinter GUI with a dark slate/indigo interface, live progress, filtering, policy selection, baseline actions and SARIF export.
- Noxwarden package and CLI identity, with a temporary RepoGuard compatibility shim and legacy ignore-file fallback.
- SHA-pinned GitHub Actions CI and a SARIF upload workflow for GitHub code scanning.

## Remaining release gates

1. Complete hands-on GUI visual/interaction acceptance. The remote desktop screenshot capture was not reliable enough to publish as a product screenshot.
2. Push the local branch and open a pull request; verify CI on Ubuntu, Windows and macOS with Python 3.10–3.13.
3. Rename the GitHub repository from RepoGuard to Noxwarden. The browser session requires the account owner to sign in before this action can proceed.
4. Configure branch protection, private vulnerability reporting, Dependabot alerts and code-scanning settings where available.
5. Complete trademark checks before commercial use. A similar `NX Warden` technology brand exists; Noxwarden is not trademark-cleared.
6. Create the v0.2.0 GitHub Release only after the gates above. PyPI publication remains a separate decision.

## Limitations

Secret detection remains heuristic. Obfuscated or split secrets can be missed, and generic rules can produce false positives. A clean scan is not a security certification. If a real credential may have leaked, revoke or rotate it immediately.
