#!/usr/bin/env python3
"""Regression tests for the files the two reference verifiers read in a directory.

The README says that both verifiers walk every *.json file in the directory
they are pointed at. A directory may hold other files beside its fixtures:
notes, a checksum list, a backup copy. The tests here hold that such files,
whose names do not end in .json, are neither verified nor counted:

- in a copy of fixtures/ with such files added, each verifier exits 0,
  reports every fixture of fixtures/ once with PASS, counts exactly those,
  and names no added file;
- in a directory that holds only such files, each verifier gives the same
  exit code and prints the same as it does for that directory while empty;
- the two verifiers agree on the number of fixtures in both cases, and on
  the exit code in the first.

The exit codes of the two commands are not compared where no fixture is
found: "go run" exits 1 whenever the program it ran exits nonzero, so its
exit code is not the verifier's own there.

test_verifiers_no_fixtures.py holds what each verifier does for an empty
directory. The tests here state nothing about it and only compare with it.

Each verifier runs as test_verifier_exit.py runs it, in its own directory.
The repository's own files are only read; every directory a verifier is
pointed at is a temporary one that is removed when the test ends. No test
names a fixture or states how many there are.

Run from any directory:
    python3 scripts/test_verifier_directory_walk.py -v
"""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

import test_verifier_arguments
import test_verifier_exit

FIXTURES = test_verifier_exit.ROOT / "fixtures"
VERIFIERS = test_verifier_arguments.VERIFIERS

SUMMARY = re.compile(r"^summary: \d+ pass, \d+ fail \((\d+) fixtures\)$", re.MULTILINE)


def shipped() -> list[str]:
    """The names of the *.json files in fixtures/."""
    return sorted(path.name for path in FIXTURES.glob("*.json"))


def add_other_files(folder: pathlib.Path) -> list[str]:
    """Adds files whose names do not end in .json, and returns their names:
    a plain text file, a file that is not JSON at all, and a byte copy of a
    shipped fixture, which would pass if a verifier read it."""
    fixture = shipped()[0]
    contents = {
        "notes.txt": b"Notes kept beside the fixtures.\n",
        "archive.bin": b"\x00\xff\xfe{[",
        f"{fixture}.bak": (FIXTURES / fixture).read_bytes(),
    }
    for name, content in contents.items():
        (folder / name).write_bytes(content)
    return sorted(contents)


def run(label: str, folder: pathlib.Path) -> subprocess.CompletedProcess:
    """One run of a verifier on folder."""
    verifier = VERIFIERS[label]
    return verifier.run_verifier(verifier, folder)


def fixture_count(result: subprocess.CompletedProcess) -> int:
    """The number of fixtures the summary line counts, 0 if a run that
    reports no fixture prints no such line."""
    counts = [int(count) for count in SUMMARY.findall(result.stdout)]
    if not counts and not test_verifier_exit.STATUS_LINE.search(result.stdout):
        return 0
    if len(counts) != 1:
        raise AssertionError(f"not one summary line:\n{result.stdout}{result.stderr}")
    return counts[0]


def printed(result: subprocess.CompletedProcess) -> tuple[str, list[str]]:
    """What a run printed, without the lines in which the go command itself
    reports a module it downloads, as it may on the first run only."""
    lines = result.stderr.splitlines()
    return result.stdout, [line for line in lines if not line.startswith("go: ")]


class DirectoryCase(unittest.TestCase):
    """The temporary directories the cases below use."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        self.names = shipped()
        self.assertTrue(self.names, "no fixture to verify")

    def mixed_directory(self) -> tuple[pathlib.Path, list[str]]:
        """A byte copy of fixtures/ with other files added, and their names."""
        folder = self.tmp / "mixed"
        shutil.copytree(FIXTURES, folder)
        return folder, add_other_files(folder)

    def empty_directory(self) -> pathlib.Path:
        folder = self.tmp / "other"
        folder.mkdir()
        return folder


class DirectoryWalkTests:
    """The cases, run once for each verifier by the classes below."""

    label: str

    def assert_all_pass(self, result: subprocess.CompletedProcess, names: list[str]) -> None:
        """The run exits 0, reports names and nothing else, each once with
        PASS, and its summary line counts them."""
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        test_verifier_exit.VerifierExitTests.assert_report(self, result, names, [])

    def test_other_files_beside_the_fixtures_are_not_verified(self):
        folder, added = self.mixed_directory()
        result = run(self.label, folder)
        self.assert_all_pass(result, self.names)
        for name in added:
            self.assertNotIn(name, result.stdout + result.stderr)

    def test_only_other_files_are_as_an_empty_directory(self):
        # One directory throughout, so that a path in the output is no
        # difference.
        folder = self.empty_directory()
        empty = run(self.label, folder)
        add_other_files(folder)
        other = run(self.label, folder)
        self.assertEqual(other.returncode, empty.returncode, other.stdout + other.stderr)
        self.assertEqual(printed(other), printed(empty))

        # With one fixture added, that one is verified: the two runs above
        # were not equal only because the verifier could not run.
        name = self.names[0]
        shutil.copyfile(FIXTURES / name, folder / name)
        self.assert_all_pass(run(self.label, folder), [name])


class GoVerifierDirectoryWalk(DirectoryWalkTests, DirectoryCase):
    label = "go"


class PythonVerifierDirectoryWalk(DirectoryWalkTests, DirectoryCase):
    label = "python"


class DirectoryWalkAgreementTest(DirectoryCase):
    def test_both_verifiers_agree_on_fixtures_beside_other_files(self):
        folder, _ = self.mixed_directory()
        found = {}
        for label in VERIFIERS:
            result = run(label, folder)
            found[label] = (result.returncode, fixture_count(result))
        self.assertEqual(found["go"], found["python"])

    def test_both_verifiers_count_the_same_where_only_other_files_are(self):
        folder = self.empty_directory()
        add_other_files(folder)
        found = {label: fixture_count(run(label, folder)) for label in VERIFIERS}
        self.assertEqual(found["go"], found["python"])


if __name__ == "__main__":
    unittest.main()
