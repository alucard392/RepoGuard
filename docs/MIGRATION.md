# Migrating from RepoGuard to Noxwarden

Noxwarden is the renamed continuation of RepoGuard. The scanner's findings, SARIF rule identifiers, baseline fingerprint format, and policy behavior are intended to remain compatible across the 0.2.0 rename.

## CLI

New installations should use:

```powershell
python -m pip install .
noxwarden --version
noxwarden scan .
```

For one compatibility cycle, the distribution also provides the old `repoguard` console command and `python -m repoguard` entry point. Both delegate to Noxwarden. New automation should migrate to `noxwarden`.

## Python imports

Use `noxwarden` for new code:

```python
from noxwarden.scanner import scan_repository
```

The legacy `repoguard` package remains as a compatibility shim for the former public modules. It will be removed in a future major release.

## Ignore file

The preferred ignore file is now `.noxwardenignore`. Existing `.repoguardignore` files continue to work if the new file is absent. If both exist, `.noxwardenignore` takes precedence. Move the rules to the new filename when convenient.

## Baselines and SARIF

Existing version-1 baseline files remain readable because their schema and fingerprint algorithm are unchanged. New baseline files identify the tool as `noxwarden`. SARIF fingerprints remain stable for unchanged findings.

## Package name

The PyPI distribution is `noxwarden`; the import package is `noxwarden`; the primary console command is `noxwarden`. Python package names are normalized case-insensitively, with runs of hyphens, underscores, and periods treated as equivalent. See the [Python Packaging name-normalization specification](https://packaging.python.org/en/latest/specifications/name-normalization/).
