"""Compatibility tests for the RepoGuard to Noxwarden rename."""
from __future__ import annotations

import subprocess
import sys
import unittest


class CompatibilityTests(unittest.TestCase):
    def test_legacy_module_command_still_runs(self) -> None:
        completed = subprocess.run(
            [sys.executable, "-m", "repoguard", "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.strip(), "noxwarden 0.2.0")

    def test_legacy_imports_resolve_to_noxwarden_modules(self) -> None:
        import noxwarden.detectors
        import repoguard.detectors

        self.assertIs(repoguard.detectors, noxwarden.detectors)


if __name__ == "__main__":
    unittest.main()
