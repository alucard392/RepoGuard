# Open-source launch plan

## Positioning

**An offline-first repository secret and hygiene scanner with a desktop GUI, staged-index scanning, SARIF reporting, and privacy-preserving baselines.**

Lead with the concrete differentiators:
- No third-party runtime dependencies.
- Scans the Git index as well as the working tree.
- SARIF 2.1.0 output for code-scanning workflows.
- Baselines store identity hashes, not source snippets or credentials.
- Desktop GUI and CLI share the same scanner.
- No credential verification, telemetry, or network upload.

Do not claim that it finds every secret or replaces provider secret scanning. Explain false-positive and false-negative limits clearly.

## Release assets to prepare

1. A 60–90 second terminal demo: scan a sample repository, export SARIF, create a baseline, then show a new finding.
2. A real GUI screenshot or short GIF after a manual visual review.
3. A README with installation, quick start, supported rules, limitations, and contribution instructions.
4. A small synthetic benchmark repository with known positive and negative cases.
5. CI badges for the supported OS/Python matrix.
6. A tagged GitHub release with wheel/source distribution and changelog.
7. A short security note explaining redaction, offline behavior, and baseline privacy.

## Distribution and discovery

| Channel | What to publish | When |
| --- | --- | --- |
| GitHub Releases and Discussions | Release notes, demo, roadmap, contribution requests | First |
| Hacker News — Show HN | A concise engineering story about staged Git scanning and privacy-preserving baselines | After the release is reproducible |
| Reddit: r/Python, r/opensource, r/cybersecurity | A technical post with screenshots, trade-offs, and a request for detector feedback; follow each community's rules | After demo assets exist |
| DEV Community | A tutorial: build an offline secret scanner with SARIF and baseline support | One week after launch |
| Product Hunt | A polished product page, demo, screenshots, and clear audience | Only after a usable landing page and demo exist |
| Python packaging indexes | Publish a tested package and maintain release notes | Only after name and package availability checks |

Useful maintainer guidance:
- GitHub's [open-source project startup guide](https://github.com/github/opensource.guide/blob/main/_articles/starting-a-project.md) covers project setup and contributor readiness.
- GitHub's [open-source promotion tips](https://github.blog/open-source/maintainers/5-tips-for-promoting-your-open-source-project/) recommends making the project easy to understand, try, and contribute to.

## First two weeks

**Before launch**
- Finish name and package-availability checks.
- Run the full OS/Python CI matrix.
- Review the GUI on a real desktop and replace the legacy screenshot.
- Verify the install path in a clean virtual environment.
- Create a 60–90 second demo with synthetic secrets only.

**Launch day**
- Publish a GitHub release and a short announcement.
- Post one Show HN submission and one technically detailed community post; do not cross-post identical spam.
- Explain what is different, what is not supported, and where users can report false positives.

**After launch**
- Respond to issues promptly.
- Label good first issues and publish a short roadmap.
- Ask users for synthetic test cases and detector feedback, never for real credentials.
- Publish a technical article about SARIF fingerprints and hash-only baselines.
- Track stars, forks, issues, release downloads, package downloads, and CI usage. Prioritize meaningful feedback over star counts.

## Launch copy

> Noxwarden is an offline-first repository secret and hygiene scanner. It checks working-tree files or the exact staged Git blobs, produces redacted findings, exports SARIF 2.1.0, and supports hash-only baselines to separate new findings from existing and resolved ones. It ships with a native desktop GUI and has no third-party runtime dependencies.

The preliminary name check found no exact GitHub repository match and the normalized PyPI name `noxwarden` returned 404 at the time of checking. A separate technology studio brands itself `NX Warden` (`nxwarden.com`), which is a similar-looking name in an adjacent software/operations space. Noxwarden is not trademark-cleared. Before commercial use, search EUIPO/TMview, WIPO Global Brand Database, and the relevant national registers for identical and confusingly similar marks in the software/security classes.
