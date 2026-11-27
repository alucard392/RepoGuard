"""Privacy-preserving finding baselines for Noxwarden.

Baseline files contain only versioned SHA-256 identity hashes. They never
store source lines, snippets, credentials, or absolute scan roots.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Iterable

from .detectors import Finding

BASELINE_VERSION = 1
BASELINE_TOOL = "noxwarden"


class BaselineError(ValueError):
    """Raised when a baseline cannot be safely read or written."""


def finding_fingerprint(finding: Finding) -> str:
    """Return a stable, line-number-independent identity hash."""
    if finding.fingerprint:
        return finding.fingerprint
    identity = "\0".join((finding.rule_id, finding.path, finding.snippet))
    return hashlib.sha256(identity.encode("utf-8", errors="replace")).hexdigest()


def load_baseline(path: str | os.PathLike[str]) -> set[str]:
    """Load and validate a baseline, rejecting malformed or unsafe structures."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except OSError as exc:
        raise BaselineError(f"cannot read baseline: {exc}") from exc
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise BaselineError(f"baseline is not valid UTF-8 JSON: {exc}") from exc

    if not isinstance(data, dict) or data.get("version") != BASELINE_VERSION:
        raise BaselineError("unsupported baseline format or version")
    values = data.get("fingerprints")
    if not isinstance(values, list) or any(
        not isinstance(value, str)
        or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
        for value in values
    ):
        raise BaselineError("baseline fingerprints must be 64-character SHA-256 hex strings")
    return set(values)


def write_baseline(findings: Iterable[Finding], path: str | os.PathLike[str]) -> int:
    """Atomically write a baseline containing hashes only; return entry count."""
    destination = Path(path)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        fingerprints = sorted({finding_fingerprint(item) for item in findings})
        payload = {
            "tool": BASELINE_TOOL,
            "version": BASELINE_VERSION,
            "fingerprints": fingerprints,
        }
        fd, temporary = tempfile.mkstemp(
            prefix=f".{destination.name}.", suffix=".tmp", dir=str(destination.parent)
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                json.dump(payload, handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, destination)
        except Exception:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
        return len(fingerprints)
    except OSError as exc:
        raise BaselineError(f"cannot write baseline: {exc}") from exc


def compare_baseline(
    findings: Iterable[Finding], baseline: set[str]
) -> tuple[list[Finding], int, int]:
    """Return new findings, matched count, and resolved baseline count."""
    current = list(findings)
    current_fingerprints = {finding_fingerprint(item) for item in current}
    new_findings: list[Finding] = []
    matched = 0
    for finding in current:
        if finding_fingerprint(finding) in baseline:
            matched += 1
        else:
            new_findings.append(finding)
    resolved = len(baseline - current_fingerprints)
    return new_findings, matched, resolved


def apply_baseline(
    findings: Iterable[Finding], baseline: set[str]
) -> tuple[list[Finding], int]:
    """Backward-compatible filter returning only new findings and matches."""
    new_findings, matched, _resolved = compare_baseline(findings, baseline)
    return new_findings, matched
