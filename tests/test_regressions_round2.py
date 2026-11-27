"""Regression tests for prefixed secret names, --quiet, ignore warnings and binary extensions."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from noxwarden.detectors import detect_secrets
from noxwarden.scanner import scan_repository

REPO_ROOT = Path(__file__).resolve().parents[1]
SECRET = "q8Zx2LmW9vBn4TyR7kP3"  # synthetic, not a real credential


class PrefixedSecretNameTests(unittest.TestCase):
    def test_underscore_prefixed_names_are_detected(self) -> None:
        lines = [
            f'OPENAI_API_KEY = "{SECRET}"',
            f'DB_PASSWORD="{SECRET}"',
            f"export OPENAI_API_KEY={SECRET}",
        ]
        for line in lines:
            with self.subTest(line=line):
                finds = detect_secrets("env.sh", line + "\n")
                self.assertTrue(any(f.rule_id == "generic-secret" for f in finds))

    def test_longer_identifiers_are_not_matched(self) -> None:
        finds = detect_secrets("config.py", f'token_type = "{SECRET}"\n')
        self.assertFalse(any(f.rule_id == "generic-secret" for f in finds))


class QuietFlagTests(unittest.TestCase):
    def test_quiet_still_prints_findings(self) -> None:
        tmp = tempfile.mkdtemp()
        try:
            Path(tmp, ".env").write_text("A=1\n")
            proc = subprocess.run(
                [sys.executable, "-m", "noxwarden", "scan", "--quiet", tmp],
                cwd=str(REPO_ROOT), capture_output=True, text=True,
            )
            self.assertIn("sensitive-filename", proc.stdout)
            self.assertEqual(proc.returncode, 1)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class ScanBehaviourTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_text_inside_dat_file_is_scanned(self) -> None:
        Path(self.tmp, "settings.dat").write_text(f'password = "{SECRET}"\n')
        result = scan_repository(self.tmp)
        self.assertTrue(any(
            f.path == "settings.dat" and f.rule_id == "generic-secret"
            for f in result.findings
        ))

    def test_ignore_file_in_scanned_folder_is_reported(self) -> None:
        Path(self.tmp, ".noxwardenignore").write_text("*.log\n")
        result = scan_repository(self.tmp)
        self.assertTrue(any(".noxwardenignore" in w for w in result.warnings))


if __name__ == "__main__":
    unittest.main()
