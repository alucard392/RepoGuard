# Noxwarden 0.2.0 Release Checklist

## Source and verification

- [x] Restore the truncated GUI from the last known-good commit before applying UI changes.
- [x] Add regression coverage for SARIF, baselines, policy validation, progress, redaction and CLI behavior.
- [x] Run pytest: 133 passed, 38 subtests passed.
- [x] Run unittest discovery: 133 tests passed.
- [x] Run Ruff with E4/E7/E9/F/W rules.
- [x] Run compileall and a clean local self-scan.
- [x] Build the 0.2.0 wheel and source distribution.
- [x] Pass twine metadata validation for both distributions.
- [x] Install the wheel in a fresh virtual environment with no runtime dependencies.
- [x] Smoke-test new and legacy CLI entry points, SARIF redaction and baseline round-trip.
- [x] Verify source archive excludes internal planning notes.
- [x] Verify the Tk widget tree and compact-screen layout construct without runtime errors.
- [ ] Complete hands-on GUI visual/interaction acceptance on the target desktop.
- [ ] Run the GitHub CI matrix on Python 3.10–3.13 and Ubuntu, Windows, and macOS.
- [x] Preliminary name check: no exact GitHub repository result and PyPI `noxwarden` returned 404; similar `NX Warden` technology brand exists, so trademark clearance remains unverified.
- [x] Keep runtime dependencies to the Python standard library.

## GitHub repository setup

- [x] Existing public repository: https://github.com/alucard392/RepoGuard (default branch: main).
- [ ] Rename the GitHub repository to `Noxwarden`; the browser session currently requires account-owner sign-in.
- [ ] Update the local `origin` URL after the remote rename.
- [ ] Push the tested branch and open a pull request.
- [ ] Verify the CI matrix and the SARIF code-scanning workflow on GitHub.
- [ ] Protect the default branch: require pull requests and passing CI checks.
- [ ] Enable private vulnerability reporting and security advisories where available.
- [ ] Verify Dependabot alerts/security updates are enabled.
- [ ] Enable GitHub secret scanning and push protection where available for the plan.
- [ ] Configure labels used by issue templates.
- [ ] Enable Discussions only if maintainers will monitor them.
- [ ] Enable GitHub Pages only after reviewing the landing page and selecting the publishing source.

## Release

- [x] Version 0.2.0 and changelog are present in the local working tree.
- [x] Local wheel/sdist, metadata, fresh-install and CLI smoke checks pass.
- [ ] Rebuild from the final branded commit after GitHub rename.
- [ ] Complete manual GUI review and cross-platform CI.
- [ ] Create and push a v0.2.0 tag and GitHub Release after all gates pass.
- [ ] Publish to PyPI only after final package/trademark checks and a separate publication decision.
- [x] Document known limitations; never claim perfect secret detection.
