"""Output formatting: colorized text on TTY and stable JSON."""

from __future__ import annotations

import json
import os
import re
import sys

from . import __version__
from .baseline import finding_fingerprint
from .detectors import Finding
from .scanner import ScanResult

SEVERITY_COLOR = {
    "high": "\033[1;31m",    # bold red
    "medium": "\033[1;33m",  # bold yellow
    "low": "\033[1;32m",     # bold green
}
RESET = "\033[0m"

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    try:
        return sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


def _color(text: str, severity: str) -> str:
    if not _supports_color():
        return text
    return f"{SEVERITY_COLOR.get(severity, '')}{text}{RESET}"


def format_text(findings: list[Finding], root: str, summary_only: bool = False) -> str:
    if not findings:
        return f"Noxwarden: no findings in {root}."
    if summary_only:
        # Count by severity
        high = sum(1 for f in findings if f.severity == "high")
        medium = sum(1 for f in findings if f.severity == "medium")
        low = sum(1 for f in findings if f.severity == "low")
        return f"Noxwarden: {len(findings)} finding(s) in {root} (high: {high}, medium: {medium}, low: {low})"
    lines = [f"Noxwarden: {len(findings)} finding(s) in {root}:"]
    for f in findings:
        sev = _color(f.severity.upper(), f.severity)
        where = f"{f.path}" + (f":{f.line}" if f.line is not None else "")
        lines.append(f"  [{sev}] {f.rule_id} :: {where}")
        lines.append(f"      {f.snippet}")
        lines.append(f"      fix: {f.fix}")
    return "\n".join(lines)


def format_result(result: ScanResult, summary_only: bool = False) -> str:
    return format_text(result.findings, result.root, summary_only=summary_only)


def format_json(findings: list[Finding], root: str, summary_only: bool = False) -> str:
    # Use a relative path for privacy - only the project directory name
    # unless the root is the current working directory
    try:
        cwd = os.getcwd()
        if os.path.commonpath([root, cwd]) == cwd:
            # root is inside cwd - use relative path
            display_root = os.path.relpath(root, cwd)
            if display_root == ".":
                display_root = os.path.basename(root) or "."
        else:
            # root is outside cwd - use just the basename
            display_root = os.path.basename(root) or "."
    except (ValueError, OSError):
        # Fallback to basename on any error
        display_root = os.path.basename(root) or "."

    data = {
        "tool": "noxwarden",
        "root": display_root,
        "summary": {
            "total": len(findings),
            "high": sum(1 for f in findings if f.severity == "high"),
            "medium": sum(1 for f in findings if f.severity == "medium"),
            "low": sum(1 for f in findings if f.severity == "low"),
        },
    }
    if not summary_only:
        data["findings"] = [
            {
                "rule_id": f.rule_id,
                "severity": f.severity,
                "path": f.path,
                "line": f.line,
                "snippet": f.snippet,
                "fix": f.fix,
            }
            for f in findings
        ]
    return json.dumps(data, indent=2, sort_keys=True)


def _safe_root_label(root: str) -> str:
    """Return a non-identifying label for a scan root."""
    try:
        absolute = os.path.abspath(os.path.expanduser(root))
    except (OSError, TypeError, ValueError):
        absolute = root
    return os.path.basename(os.path.normpath(absolute)) or "."


def _sanitize_local_path_text(value: str, root: str) -> str:
    """Replace absolute scan-root references in diagnostics with a safe label."""
    try:
        absolute = os.path.abspath(os.path.expanduser(root))
    except (OSError, TypeError, ValueError):
        absolute = root
    result = value
    for candidate in sorted((item for item in {root, absolute} if item), key=len, reverse=True):
        normalized = os.path.normpath(candidate)
        if normalized:
            result = re.sub(
                re.escape(normalized), lambda _match: "<repo>", result,
                flags=re.IGNORECASE if os.name == "nt" else 0,
            )
    return result


def _sanitize_absolute_paths(value: str) -> str:
    """Redact common Windows and Unix absolute paths from exported evidence."""
    value = re.sub(r"(?i)\b[A-Z]:[\\/][^\s\"'<>]+", "<absolute-path>", value)
    value = re.sub(
        r"(?<![\w:])/(?:Users|home|root|tmp|private|var|etc|mnt)/[^\s\"'<>]+",
        "<absolute-path>", value,
    )
    return value


def format_result_json(result: ScanResult, summary_only: bool = False) -> str:
    """Serialize a full ScanResult, including mode, warnings and duration."""

    data = json.loads(format_json(result.findings, result.root, summary_only=summary_only))
    data["mode"] = result.mode
    data["duration_seconds"] = round(result.duration_s, 6)
    data["warnings"] = [
        _sanitize_local_path_text(warning, result.root)
        for warning in result.warnings
    ]
    data["incomplete"] = result.incomplete
    data["baseline_matched"] = result.baseline_matched
    data["baseline_resolved"] = result.baseline_resolved
    if result.skipped_files:
        data["skipped_files"] = result.skipped_files
    return json.dumps(data, indent=2, sort_keys=True)


def format_error_json(message: str, root: str) -> str:
    """Return a valid JSON document describing a scan error (exit 2)."""

    return json.dumps(
        {
            "tool": "noxwarden",
            "root": _safe_root_label(root),
            "error": _sanitize_local_path_text(message, root),
        },
        indent=2,
        sort_keys=True,
    )


def _sarif_uri(path: str) -> str:
    """Return a safe repository-relative POSIX URI for a finding path."""
    from pathlib import PurePosixPath

    normalized = path.replace("\\", "/")
    candidate = PurePosixPath(normalized)
    windows_absolute = bool(re.match(r"^[A-Za-z]:/", normalized))
    if candidate.is_absolute() or windows_absolute or ".." in candidate.parts:
        return candidate.name or "unknown"
    return candidate.as_posix().lstrip("/") or "unknown"


def format_result_sarif(result: ScanResult) -> str:
    """Serialize results as SARIF 2.1.0 without leaking local paths or secrets."""
    severity_levels = {"high": "error", "medium": "warning", "low": "note"}
    descriptions = {
        "github-token": "GitHub classic personal access token detected",
        "github-pat": "GitHub fine-grained personal access token detected",
        "aws-access-key": "AWS access key ID detected",
        "aws-secret-access-key": "AWS secret access key detected",
        "openai-key": "OpenAI API key detected",
        "private-key": "Private key material detected",
        "google-api-key": "Google API key detected",
        "stripe-secret-key": "Stripe secret API key detected",
        "slack-webhook": "Slack webhook URL detected",
        "db-connection-string": "Database connection string with credentials detected",
        "azure-storage-key": "Azure storage account key detected",
        "digitalocean-token": "DigitalOcean access token detected",
        "heroku-api-key": "Heroku API key detected",
        "generic-secret": "Credential-like assignment detected",
        "high-entropy-secret": "High-entropy value may be a secret",
        "sensitive-filename": "Sensitive configuration or credential file detected",
        "oversized-file": "File exceeds the configured size threshold",
        "missing-readme": "Repository README is missing",
        "missing-license": "Repository license file is missing",
        "missing-gitignore": "Repository .gitignore file is missing",
    }
    rule_ids = sorted({finding.rule_id for finding in result.findings})
    rules = []
    for rule_id in rule_ids:
        level = max(
            (severity_levels.get(f.severity, "warning") for f in result.findings if f.rule_id == rule_id),
            key=lambda value: {"note": 0, "warning": 1, "error": 2}.get(value, 1),
        )
        description = descriptions.get(
            rule_id, rule_id.replace("-", " ").capitalize()
        )
        rules.append({
            "id": rule_id,
            "shortDescription": {"text": description},
            "defaultConfiguration": {"level": level},
            "properties": {"tags": ["security", "secrets"] if "secret" in rule_id or "token" in rule_id or "key" in rule_id else ["hygiene"]},
        })

    results = []
    for finding in result.findings:
        uri = _sarif_uri(finding.path)
        physical_location = {
            "artifactLocation": {"uri": uri},
        }
        if finding.line is not None and finding.line > 0:
            physical_location["region"] = {"startLine": finding.line}
        message = finding.snippet.strip() or descriptions.get(
            finding.rule_id, finding.rule_id.replace("-", " ")
        )
        message = _sanitize_absolute_paths(_sanitize_local_path_text(message, result.root))
        remediation = _sanitize_absolute_paths(
            _sanitize_local_path_text(finding.fix, result.root)
        )
        result_object = {
            "ruleId": finding.rule_id,
            "level": severity_levels.get(finding.severity, "warning"),
            "message": {"text": message},
            "locations": [{"physicalLocation": physical_location}],
            "partialFingerprints": {
                "primaryLocationLineHash": finding.line_hash or finding_fingerprint(finding),
                "noxwardenFindingFingerprint/v1": finding_fingerprint(finding),
            },
            "properties": {"remediation": remediation},
        }
        results.append(result_object)

    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Noxwarden",
                    "semanticVersion": __version__,
                    "rules": rules,
                }
            },
            "invocations": [{"executionSuccessful": not result.incomplete}],
            "results": results,
        }],
    }
    return json.dumps(document, indent=2, sort_keys=True)
