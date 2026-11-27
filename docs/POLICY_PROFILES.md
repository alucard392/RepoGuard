# Policy profiles

The scanner has three built-in profiles:

| Profile | Large-file threshold | Fail threshold | Intended use |
| --- | ---: | --- | --- |
| balanced | 5 MiB | high | Normal local development and CI |
| strict | 2 MiB | low | Promotes generic/entropy findings to high; use for release gates and sensitive repositories |
| permissive | 20 MiB | high | Lowers generic/entropy findings to low; use when reviewing large repositories separately |

Examples:

```powershell
python -m noxwarden scan --profile balanced .
python -m noxwarden scan --profile strict .
python -m noxwarden scan --profile permissive .
python -m noxwarden scan --profile strict --fail-on medium .
```

Command-line `--max-size-mb` and `--fail-on` values override profile defaults.

## Custom JSON policy

Pass a JSON file with `--config`. It can define a default profile and override individual built-in profiles:

```json
{
  "default_profile": "balanced",
  "profiles": {
    "balanced": {
      "max_size_mb": 8,
      "fail_on": "medium",
      "enabled_rules": null,
      "ignore_paths": ["build/**", "generated/**"],
      "severity_overrides": {
        "generic-secret": "high"
      }
    }
  }
}
```

Fields:

- `max_size_mb`: positive size threshold in MiB.
- `fail_on`: one of `low`, `medium`, or `high`.
- `enabled_rules`: null means all rules; otherwise an explicit list of rule IDs.
- `ignore_paths`: additional repository-relative glob patterns. Negation patterns are rejected.
- `severity_overrides`: map of rule IDs to `low`, `medium`, or `high`.

The config is parsed as data only; it cannot execute code. Unknown keys, invalid types, malformed JSON, and invalid severity values are errors. Ignore patterns should be narrow and reviewed because they reduce scan coverage.
