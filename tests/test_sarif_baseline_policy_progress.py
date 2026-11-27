from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from noxwarden.baseline import BaselineError, apply_baseline, compare_baseline, load_baseline, write_baseline
from noxwarden.detectors import detect_secrets
from noxwarden.output import format_result_sarif
from noxwarden.policy import PolicyError, load_policy
from noxwarden.scanner import ScanResult, scan_repository

FAKE_TOKEN = "gh" + "p_" + "1234567890abcdef" + "1234567890abcdef" + "1234abcd"


class SarifTests(unittest.TestCase):
    def test_sarif_uses_relative_paths_and_redacted_messages(self):
        finding = detect_secrets(".env", f"GITHUB_TOKEN={FAKE_TOKEN}")[0]
        result = ScanResult(root="C:/Users/private/project", mode="working-tree", findings=[finding])
        data = json.loads(format_result_sarif(result))
        self.assertEqual(data["version"], "2.1.0")
        item = data["runs"][0]["results"][0]
        self.assertEqual(item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], ".env")
        self.assertNotIn(FAKE_TOKEN, json.dumps(data))
        self.assertNotIn("C:/Users/private", json.dumps(data))
        self.assertIn("primaryLocationLineHash", item["partialFingerprints"])
        self.assertEqual(item["level"], "error")
        self.assertEqual(data["runs"][0]["tool"]["driver"]["name"], "Noxwarden")


    def test_sarif_redacts_absolute_paths_from_evidence_and_fixes(self):
        finding = detect_secrets(".env", f"GITHUB_TOKEN={FAKE_TOKEN}")[0]
        finding = replace(
            finding,
            snippet=r"redacted value in C:\Users\Alice\private.txt",
            fix=r"Rotate it using /home/alice/private.txt",
        )
        result = ScanResult(root="C:/Users/private/project", mode="working-tree", findings=[finding])
        document = format_result_sarif(result)
        self.assertNotIn("C:\\Users\\Alice", document)
        self.assertNotIn("/home/alice", document)
        self.assertIn("<absolute-path>", document)

    def test_fingerprint_survives_line_movement_but_changes_with_secret(self):
        first = detect_secrets("config.env", f"TOKEN={FAKE_TOKEN}")[0]
        moved = detect_secrets("config.env", f"# comment\nTOKEN={FAKE_TOKEN}")[0]
        changed = detect_secrets("config.env", "TOKEN=ghp_abcdef0123456789abcdef0123456789abcdef")[0]
        self.assertEqual(first.fingerprint, moved.fingerprint)
        self.assertNotEqual(first.fingerprint, changed.fingerprint)


class BaselineTests(unittest.TestCase):
    def test_baseline_stores_only_hashes_and_suppresses_matches(self):
        finding = detect_secrets("config.env", f"TOKEN={FAKE_TOKEN}")[0]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"
            self.assertEqual(write_baseline([finding], path), 1)
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn(FAKE_TOKEN, raw)
            self.assertNotIn(finding.snippet, raw)
            hashes = load_baseline(path)
            remaining, matched = apply_baseline([finding], hashes)
            self.assertEqual(matched, 1)
            self.assertEqual(remaining, [])
            _new, matched_empty, resolved = compare_baseline([], hashes)
            self.assertEqual(matched_empty, 0)
            self.assertEqual(resolved, 1)

    def test_invalid_baseline_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"
            path.write_text('{"version":1,"fingerprints":["not-a-hash"]}', encoding="utf-8")
            with self.assertRaises(BaselineError):
                load_baseline(path)


class PolicyTests(unittest.TestCase):
    def test_builtin_profiles(self):
        self.assertEqual(load_policy("balanced").fail_on, "high")
        self.assertEqual(load_policy("strict").fail_on, "low")
        self.assertGreater(load_policy("permissive").max_size_mb, load_policy("balanced").max_size_mb)
        self.assertEqual(load_policy("strict").severity_overrides["generic-secret"], "high")
        self.assertEqual(load_policy("permissive").severity_overrides["generic-secret"], "low")

    def test_custom_profile_is_validated_and_applied(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps({
                "profiles": {
                    "balanced": {
                        "fail_on": "medium",
                        "max_size_mb": 8,
                        "ignore_paths": ["private/**"],
                        "enabled_rules": ["generic-secret"],
                        "severity_overrides": {"generic-secret": "high"}
                    }
                }
            }), encoding="utf-8")
            policy = load_policy("balanced", str(path))
            self.assertEqual(policy.fail_on, "medium")
            self.assertEqual(policy.max_size_mb, 8)
            self.assertIn("private/**", policy.ignore_paths)
            self.assertEqual(policy.severity_overrides["generic-secret"], "high")

    def test_invalid_profile_field_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text('{"profiles":{"balanced":{"allow_everything":true}}}', encoding="utf-8")
            with self.assertRaises(PolicyError):
                load_policy("balanced", str(path))



    def test_invalid_policy_value_types_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps({
                "profiles": {"balanced": {"max_size_mb": True, "fail_on": ["high"]}}
            }), encoding="utf-8")
            with self.assertRaises(PolicyError):
                load_policy("balanced", str(path))

    def test_profiles_override_generic_secret_severity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "README.md").write_text("# test\n", encoding="utf-8")
            (root / "LICENSE").write_text("MIT\n", encoding="utf-8")
            (root / ".gitignore").write_text("*.pyc\n", encoding="utf-8")
            (root / "config.env").write_text("API_SECRET=VioletMantis!42_Arctic\n", encoding="utf-8")
            strict = load_policy("strict")
            permissive = load_policy("permissive")
            strict_result = scan_repository(str(root), severity_overrides=strict.severity_overrides)
            permissive_result = scan_repository(str(root), severity_overrides=permissive.severity_overrides)
            strict_finding = next(item for item in strict_result.findings if item.rule_id == "generic-secret")
            permissive_finding = next(item for item in permissive_result.findings if item.rule_id == "generic-secret")
            self.assertEqual(strict_finding.severity, "high")
            self.assertEqual(permissive_finding.severity, "low")


class ProgressTests(unittest.TestCase):
    def test_working_tree_progress_has_honest_totals(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.py").write_text("print('a')\n", encoding="utf-8")
            (root / "b.txt").write_text("hello\n", encoding="utf-8")
            events = []
            scan_repository(str(root), progress_callback=events.append)
            self.assertEqual(len(events), 2)
            self.assertEqual([event["current"] for event in events], [1, 2])
            self.assertEqual({event["total"] for event in events}, {2})




class CLIFeatureTests(unittest.TestCase):
    def test_cli_sarif_output_is_valid_json(self):
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "config.env").write_text(f"TOKEN={FAKE_TOKEN}\n", encoding="utf-8")
            process = subprocess.run(
                [sys.executable, "-m", "noxwarden", "scan", "--format", "sarif", str(root)],
                capture_output=True, text=True,
            )
            self.assertEqual(process.returncode, 1)
            document = json.loads(process.stdout)
            self.assertEqual(document["version"], "2.1.0")
            self.assertTrue(document["runs"][0]["results"])
            self.assertNotIn(FAKE_TOKEN, process.stdout)

    def test_cli_baseline_suppresses_existing_finding(self):
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "config.env").write_text(f"TOKEN={FAKE_TOKEN}\n", encoding="utf-8")
            (root / "README.md").write_text("# Test\n", encoding="utf-8")
            (root / "LICENSE").write_text("MIT\n", encoding="utf-8")
            (root / ".gitignore").write_text("*.pyc\n", encoding="utf-8")
            baseline = root / "baseline.json"
            created = subprocess.run(
                [sys.executable, "-m", "noxwarden", "scan", "--write-baseline", str(baseline), str(root)],
                capture_output=True, text=True,
            )
            self.assertEqual(created.returncode, 1)
            applied = subprocess.run(
                [sys.executable, "-m", "noxwarden", "scan", "--format", "json", "--baseline", str(baseline), str(root)],
                capture_output=True, text=True,
            )
            self.assertEqual(applied.returncode, 0)
            report = json.loads(applied.stdout)
            self.assertEqual(report["baseline_matched"], 1)
            self.assertEqual(report["baseline_resolved"], 0)
            self.assertEqual(report["summary"]["total"], 0)

    def test_cli_verbose_progress_is_written_to_stderr(self):
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "plain.txt").write_text("hello\n", encoding="utf-8")
            process = subprocess.run(
                [sys.executable, "-m", "noxwarden", "scan", "--verbose", str(root)],
                capture_output=True, text=True,
            )
            self.assertEqual(process.returncode, 0)
            self.assertIn("working-tree 1/1", process.stderr)
            self.assertNotIn("working-tree", process.stdout)
            json_process = subprocess.run(
                [sys.executable, "-m", "noxwarden", "scan", "--verbose", "--format", "json", str(root)],
                capture_output=True, text=True,
            )
            self.assertEqual(json_process.returncode, 0)
            json.loads(json_process.stdout)
            self.assertIn("working-tree 1/1", json_process.stderr)

    def test_strict_profile_uses_low_fail_threshold(self):
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as directory:
            process = subprocess.run(
                [sys.executable, "-m", "noxwarden", "scan", "--profile", "strict", directory],
                capture_output=True, text=True,
            )
            self.assertEqual(process.returncode, 1)


    def test_custom_default_profile_is_honored(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps({
                "default_profile": "strict",
                "profiles": {"strict": {"fail_on": "medium"}}
            }), encoding="utf-8")
            policy = load_policy(None, str(path))
            self.assertEqual(policy.name, "strict")
            self.assertEqual(policy.fail_on, "medium")


class StagedProgressTests(unittest.TestCase):
    def test_staged_scan_reports_progress(self):
        import subprocess

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "README.md").write_text("# staged test\n", encoding="utf-8")
            subprocess.run(["git", "add", "README.md"], cwd=root, check=True)
            events = []
            scan_repository(str(root), staged=True, progress_callback=events.append)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["phase"], "staged")
            self.assertEqual(events[0]["current"], 1)
            self.assertEqual(events[0]["total"], 1)


if __name__ == "__main__":
    unittest.main()
