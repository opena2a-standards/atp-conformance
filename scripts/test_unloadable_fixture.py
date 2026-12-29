#!/usr/bin/env python3
"""Regression tests for a *.json file the reference verifiers cannot read as JSON.

The README says that both verifiers walk every *.json file in the directory
they are pointed at, and that the exit code is 0 if every fixture's observed
result matches the expected one. A fixture cut short by a broken download, or
an empty file, has no result that could match. A verifier that skipped such a
file would report a clean run over a damaged fixture set. The tests here hold,
for each verifier:

- a directory that holds a byte copy of one shipped fixture that expects
  ACCEPT gives exit code 0 (the control);
- the same directory with a shipped fixture cut off part-way beside it, or
  with a zero-byte *.json file beside it, gives a nonzero exit code, and no
  PASS line names the damaged file;
- the cut file given alone as a file argument gives a nonzero exit code and
  no PASS line.

A nonzero exit code alone would also come from a verifier that did not start.
Each case therefore also requires the FAIL line for the damaged file, the PASS
line for the intact one beside it, and the summary line that counts them.

Each verifier runs as test_verifier_exit.py runs it, in its own directory.
The repository's own files are only read; the copies go to a temporary
directory that is removed when the test ends. No test names a shipped fixture.

Run from any directory:
    python3 scripts/test_unloadable_fixture.py -v
"""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest

import test_verifier_arguments
import test_verifier_exit

FIXTURES = test_verifier_arguments.FIXTURES
VERIFIERS = test_verifier_arguments.VERIFIERS

# The intact fixture, and the shipped fixture the cut file is made from.
INTACT = test_verifier_arguments.ACCEPTED
CUT = test_verifier_arguments.REJECTED
EMPTY = "empty.json"


class UnloadableFixtureTests:
    """The cases, run once for each verifier by the classes below."""

    label: str

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = pathlib.Path(tmp.name)
        shutil.copyfile(FIXTURES / INTACT, self.folder / INTACT)

    def add_unloadable(self, name: str, content: bytes) -> pathlib.Path:
        """Adds a file beside the intact fixture, once it is certain that its
        content is not valid JSON."""
        with self.assertRaises(ValueError):
            json.loads(content)
        path = self.folder / name
        path.write_bytes(content)
        return path

    def add_cut_file(self) -> pathlib.Path:
        """Adds the first half of a shipped fixture."""
        content = (FIXTURES / CUT).read_bytes()
        half = content[: len(content) // 2]
        self.assertTrue(half, "nothing left of the cut fixture")
        return self.add_unloadable(CUT, half)

    def run_on(self, target: pathlib.Path) -> subprocess.CompletedProcess:
        verifier = VERIFIERS[self.label]
        return verifier.run_verifier(verifier, target)

    def assert_report(
        self, result: subprocess.CompletedProcess, names: list[str], failed: list[str]
    ) -> None:
        test_verifier_exit.VerifierExitTests.assert_report(self, result, sorted(names), failed)

    def pass_lines(self, result: subprocess.CompletedProcess) -> list[str]:
        """Every line of the output that starts with PASS, whatever follows."""
        lines = (result.stdout + "\n" + result.stderr).splitlines()
        return [line for line in lines if line.lstrip().startswith("PASS")]

    def assert_refused_beside_intact(self, name: str) -> None:
        """The run over the directory exits nonzero, and passes the intact
        fixture but not the named file."""
        result = self.run_on(self.folder)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        for line in self.pass_lines(result):
            self.assertNotIn(name, line)
        self.assert_report(result, [INTACT, name], [name])

    def test_intact_fixture_alone_passes(self):
        result = self.run_on(self.folder)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_report(result, [INTACT], [])

    def test_cut_file_in_a_directory_is_not_passed(self):
        self.add_cut_file()
        self.assert_refused_beside_intact(CUT)

    def test_empty_file_in_a_directory_is_not_passed(self):
        self.add_unloadable(EMPTY, b"")
        self.assert_refused_beside_intact(EMPTY)

    def test_cut_file_as_the_only_argument_is_not_passed(self):
        result = self.run_on(self.add_cut_file())
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.pass_lines(result), [])
        self.assert_report(result, [CUT], [CUT])


class GoVerifierUnloadableFixture(UnloadableFixtureTests, unittest.TestCase):
    label = "go"


class PythonVerifierUnloadableFixture(UnloadableFixtureTests, unittest.TestCase):
    label = "python"


if __name__ == "__main__":
    unittest.main()
