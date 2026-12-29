#!/usr/bin/env python3
"""Regression tests for a verifier run that finds no fixture to verify.

The README has a user point a verifier at a directory or at fixture files. If
the path is mistyped, or the directory holds no *.json file, nothing is
verified, and such a run must not read as a conformant one. Both verifiers
are given an empty directory and a path that does not exist. Each must exit
nonzero and print no summary line that reports zero failures.

"go run" also exits nonzero when the verifier does not build, so each test
requires the verifier's own message about the path as well.

Each verifier runs as the README runs it from a clone, in its own directory.
The paths are in a temporary directory that is removed when the test ends.

Run from the repository root:
    python3 scripts/test_verifiers_no_fixtures.py -v
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

# A summary line that counts no failure, as a conformant run ends with.
ZERO_FAILURES = r"(?im)^\s*summary:.*\b0 fail"


class NoFixtureTests:
    """The cases, run once for each verifier by the classes below."""

    folder: str
    command: list[str]

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.empty = pathlib.Path(tmp.name)

    def assert_refused(self, target: pathlib.Path, message: str) -> None:
        """The run on target exits nonzero, says why on stderr and prints no
        summary that reports zero failures."""
        result = subprocess.run(
            [*self.command, str(target)],
            cwd=ROOT / "verifiers" / self.folder,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"},
            capture_output=True,
            encoding="utf-8",
        )
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertNotRegex(result.stdout, ZERO_FAILURES)
        self.assertNotRegex(result.stderr, ZERO_FAILURES)
        self.assertIn(message, result.stderr)

    def test_empty_directory_is_refused(self):
        self.assertEqual(list(self.empty.iterdir()), [])
        self.assert_refused(self.empty, "no fixture *.json files found")

    def test_missing_path_is_refused(self):
        missing = self.empty / "missing"
        self.assertFalse(missing.exists())
        self.assert_refused(missing, str(missing))


class GoVerifierNoFixture(NoFixtureTests, unittest.TestCase):
    folder = "go"
    command = ["go", "run", "."]


class PythonVerifierNoFixture(NoFixtureTests, unittest.TestCase):
    folder = "python"
    command = [sys.executable, "verify.py"]


if __name__ == "__main__":
    unittest.main()
