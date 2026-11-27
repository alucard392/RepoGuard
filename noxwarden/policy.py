"""Validated, dependency-free policy profiles for Noxwarden."""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from .config import DEFAULT_FAIL_ON, DEFAULT_MAX_SIZE_MB, SEVERITY_ORDER, validate_max_size_mb


class PolicyError(ValueError):
    """Raised for an invalid policy file or profile."""


@dataclass(frozen=True)
class PolicyProfile:
    name: str
    max_size_mb: float = DEFAULT_MAX_SIZE_MB
    fail_on: str = DEFAULT_FAIL_ON
    enabled_rules: frozenset[str] | None = None
    ignore_paths: tuple[str, ...] = ()
    severity_overrides: dict[str, str] | None = None


BUILTIN_PROFILES = {
    "balanced": PolicyProfile("balanced", 5.0, "high"),
    "strict": PolicyProfile(
        "strict", 2.0, "low",
        severity_overrides={"generic-secret": "high", "high-entropy-secret": "high"},
    ),
    "permissive": PolicyProfile(
        "permissive", 20.0, "high",
        severity_overrides={"generic-secret": "low", "high-entropy-secret": "low"},
    ),
}
_ALLOWED_FIELDS = {
    "max_size_mb", "fail_on", "enabled_rules", "ignore_paths", "severity_overrides"
}


def _validate_profile(name: str, raw: Any) -> PolicyProfile:
    if not isinstance(raw, dict):
        raise PolicyError(f"profile {name!r} must be a JSON object")
    unknown = set(raw) - _ALLOWED_FIELDS
    if unknown:
        raise PolicyError(f"profile {name!r} has unknown field(s): {', '.join(sorted(unknown))}")

    defaults = BUILTIN_PROFILES[name]
    raw_size = raw.get("max_size_mb", defaults.max_size_mb)
    if isinstance(raw_size, bool) or not isinstance(raw_size, (int, float)):
        raise PolicyError(f"profile {name!r}: max_size_mb must be a number")
    try:
        max_size = validate_max_size_mb(raw_size)
    except ValueError as exc:
        raise PolicyError(f"profile {name!r}: {exc}") from exc

    fail_on = raw.get("fail_on", defaults.fail_on)
    if not isinstance(fail_on, str) or fail_on not in SEVERITY_ORDER:
        raise PolicyError(f"profile {name!r}: fail_on must be low, medium, or high")

    enabled_raw = raw.get("enabled_rules")
    if enabled_raw is not None and (
        not isinstance(enabled_raw, list)
        or any(not isinstance(item, str) or not item.strip() for item in enabled_raw)
    ):
        raise PolicyError(f"profile {name!r}: enabled_rules must be a list of non-empty rule IDs or null")

    ignores = raw.get("ignore_paths", [])
    if not isinstance(ignores, list) or any(
        not isinstance(item, str) or not item.strip() or item.lstrip().startswith("!")
        for item in ignores
    ):
        raise PolicyError(f"profile {name!r}: ignore_paths must be a list of non-empty, non-negated patterns")

    overrides = raw.get("severity_overrides", defaults.severity_overrides or {})
    if not isinstance(overrides, dict) or any(
        not isinstance(rule, str) or not rule.strip() or not isinstance(severity, str) or severity not in SEVERITY_ORDER
        for rule, severity in overrides.items()
    ):
        raise PolicyError(f"profile {name!r}: severity_overrides must map rule IDs to low, medium, or high")

    return PolicyProfile(
        name=name,
        max_size_mb=max_size,
        fail_on=fail_on,
        enabled_rules=None if enabled_raw is None else frozenset(enabled_raw),
        ignore_paths=tuple(ignores),
        severity_overrides=dict(overrides),
    )


def load_policy(profile: str | None = None, config_path: str | None = None) -> PolicyProfile:
    """Load a built-in profile, optionally overridden by a validated JSON file.

    JSON format:
      {"default_profile":"balanced","profiles":{"balanced":{"fail_on":"medium"}}}
    """
    document: dict[str, Any] = {}
    if config_path:
        try:
            with open(config_path, "r", encoding="utf-8") as handle:
                loaded = json.load(handle)
        except OSError as exc:
            raise PolicyError(f"cannot read policy config: {exc}") from exc
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise PolicyError(f"policy config is not valid UTF-8 JSON: {exc}") from exc
        if not isinstance(loaded, dict) or set(loaded) - {"default_profile", "profiles"}:
            raise PolicyError("policy config must contain only default_profile and profiles")
        document = loaded

    selected_name = profile or document.get("default_profile", "balanced")
    if not isinstance(selected_name, str) or selected_name not in BUILTIN_PROFILES:
        raise PolicyError("default_profile must be balanced, strict, or permissive")
    selected = BUILTIN_PROFILES[selected_name]
    if not config_path:
        return selected

    profiles = document.get("profiles", {})
    if not isinstance(profiles, dict):
        raise PolicyError("policy config 'profiles' must be an object")
    raw = profiles.get(selected_name)
    if raw is None:
        return selected
    return _validate_profile(selected_name, raw)
