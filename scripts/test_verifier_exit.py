#!/usr/bin/env python3
"""Regression tests for the result the two reference verifiers report.

The README promises that a verifier exits 0 only if every fixture's observed
result and reject category match what the fixture expects. The shipped
fixtures show the passing half of that. The tests here also show the failing
half: they change what one fixture expects, and require a FAIL line for that
fixture, a summary that counts it and a nonzero exit code.

Each verifier runs as the README runs it from a clone, in its own directory,
on a copy of fixtures/ in a temporary directory that is removed when the test
ends. The repository's own files are only read. The Go verifier is built
through the Go module and build caches.

No test states how many fixtures there are; each reads them from the copy.

Run from the repository root:
    python3 scripts/test_verifier_exit.py -v
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

# The reject categories the README documents.
CATEGORIES = (
    "EXPIRED",
    "UNTRUSTED_ISSUER",
    "SIGNATURE_INVALID",
    "SEMANTIC_INVALID",
    "PROOF_INVALID",
    "PARSE_ERROR",
)

# The first line a verifier prints for a fixture: status, path, and then the
# fixture type in brackets or an error in parentheses.
STATUS_LINE = re.compile(r"^(PASS|FAIL)  (.+?)  [\[(]", re.MULTILINE)


class VerifierExitTests:
    """The cases, run once for each verifier by the classes below."""

    folder: str
    command: list[str]

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.fixtures = pathlib.Path(tmp.name) / "fixtures"
        shutil.copytree(ROOT / "fixtures", self.fixtures)
        self.names = sorted(path.name for path in self.fixtures.glob("*.json"))
        self.assertTrue(self.names, "no fixture to verify")

    def run_verifier(self, target: pathlib.Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [*self.command, str(target)],
            cwd=ROOT / "verifiers" / self.folder,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"},
            capture_output=True,
            encoding="utf-8",
        )

    def fixture_expecting(self, verdict: str) -> tuple[str, dict]:
        """The name and content of the first fixture that expects verdict."""
        for name in self.names:
            fixture = json.loads((self.fixtures / name).read_text(encoding="utf-8"))
            if fixture["expected"]["verifyResult"] == verdict:
                return name, fixture
        self.fail(f"no fixture expects {verdict}")

    def write_fixture(self, name: str, fixture: dict) -> None:
        text = json.dumps(fixture, indent=2, ensure_ascii=False) + "\n"
        (self.fixtures / name).write_text(text, encoding="utf-8")

    def assert_report(
        self, result: subprocess.CompletedProcess, names: list[str], failed: list[str]
    ) -> None:
        """The run reports each of names once, FAIL for those in failed and
        PASS for the others, and its last line counts them."""
        output = result.stdout + result.stderr
        reported = [
            (pathlib.PurePath(path).name, status)
            for status, path in STATUS_LINE.findall(result.stdout)
        ]
        wanted = [(name, "FAIL" if name in failed else "PASS") for name in names]
        self.assertEqual(sorted(reported), wanted, output)
        self.assertEqual(
            result.stdout.splitlines()[-1],
            f"summary: {len(names) - len(failed)} pass, {len(failed)} fail"
            f" ({len(names)} fixtures)",
            output,
        )

    def assert_only_failure(self, name: str, observed: str) -> None:
        """The run over the copy exits nonzero and fails the named fixture
        alone. The result it observed for that fixture starts with observed:
        what the fixture expects was changed, not what the verifier finds."""
        result = self.run_verifier(self.fixtures)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_report(result, self.names, [name])
        self.assertRegex(
            result.stdout,
            rf"(?m)^FAIL  .*{re.escape(name)}  .*\n +expected: .*\n"
            rf" +observed: {re.escape(observed)}",
        )

    def test_unchanged_copy_passes(self):
        result = self.run_verifier(self.fixtures)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_report(result, self.names, [])

    def test_accept_fixture_that_expects_reject_fails(self):
        name, fixture = self.fixture_expecting("ACCEPT")
        fixture["expected"]["verifyResult"] = "REJECT"
        self.write_fixture(name, fixture)
        self.assert_only_failure(name, "ACCEPT\n")

    def test_reject_fixture_that_expects_another_category_fails(self):
        name, fixture = self.fixture_expecting("REJECT")
        declared = fixture["expected"]["rejectCategory"]
        self.assertIn(declared, CATEGORIES)
        fixture["expected"]["rejectCategory"] = next(
            category for category in CATEGORIES if category != declared
        )
        self.write_fixture(name, fixture)
        self.assert_only_failure(name, f"REJECT[{declared}: ")

    def test_single_fixture_file_passes(self):
        name = self.names[0]
        result = self.run_verifier(self.fixtures / name)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_report(result, [name], [])


class GoVerifierExit(VerifierExitTests, unittest.TestCase):
    folder = "go"
    command = ["go", "run", "."]


class PythonVerifierExit(VerifierExitTests, unittest.TestCase):
    folder = "python"
    command = [sys.executable, "verify.py"]


if __name__ == "__main__":
    unittest.main()
