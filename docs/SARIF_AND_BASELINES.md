# SARIF reports and baselines

## SARIF 2.1.0

Generate a SARIF report for GitHub code scanning or another SARIF consumer:

```powershell
python -m noxwarden scan --format sarif . > results.sarif
```

SARIF is written to stdout; progress and operational messages go to stderr. The report uses repository-relative POSIX artifact URIs, rule metadata, severity levels, source regions when available, and stable partial fingerprints. It deliberately omits the absolute scan root.

Severity mapping:

| Scanner severity | SARIF level |
| --- | --- |
| high | error |
| medium | warning |
| low | note |

Finding messages contain only redacted evidence. Remediation is included as a result property. The scanner does not upload reports or contact a remote service.

## Baselines

A baseline suppresses findings that already existed when it was created:

```powershell
python -m noxwarden scan --write-baseline .noxwarden-baseline.json .
python -m noxwarden scan --baseline .noxwarden-baseline.json .
```

The baseline stores only versioned SHA-256 finding identity hashes. It does not store source snippets, secret values, or absolute paths. Identity is derived from the rule, repository-relative path, and raw source line before it is discarded; only the digest is persisted. Line-number changes do not invalidate a match. Changing the secret on that line creates a different identity. The scan reports matched, new, and resolved finding counts; JSON includes both matched and resolved counts.

Baseline files are still security metadata. Keep them in version control only if your team's policy allows it, and do not hand-edit fingerprints. Invalid or unsupported baselines fail closed with an error.

Use `--write-baseline` after reviewing findings, not as a way to silence newly introduced issues. A normal scan without a baseline always reports all findings.
