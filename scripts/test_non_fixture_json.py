#!/usr/bin/env python3
"""Regression tests for a *.json file that is well-formed JSON but not a fixture.

The README says that both verifiers walk every *.json file in the directory
they are pointed at, and that the exit code is 0 if every fixture's observed
result matches the expected one. A directory may hold other JSON beside its
fixtures: the repository root holds conformance.json. Such a file states no
expected outcome, so no observed result can match it. A verifier that counted
it as a pass would report a conformance result nothing was checked for.
test_unloadable_fixture.py holds the files that are not JSON at all; the
tests here hold, for each verifier, the files that are:

- a top-level value that is not an object: an array, null, a string and a
  number;
- an empty object;
- a byte copy of the repository's conformance.json;
- a copy of one shipped fixture that expects ACCEPT, with only its expected
  member removed.

Each file is the only *.json file of its directory, and is run two ways: the
directory as the argument, and the file as the argument. Each run must exit
nonzero and print no PASS line. A nonzero exit code alone would also come
from a verifier that did not start, so each run must also print the FAIL
line for the file and the summary line that counts it. For the fixture
without its expected member the run must show that the verifier observed
ACCEPT: the fixture still verifies, and only what it expects is missing.

The control is an untouched copy of the same shipped fixture, run the same
two ways: exit code 0 and a PASS line.

Each verifier runs as test_verifier_exit.py runs it, in its own directory.
The repository's own files are only read; each file goes to a temporary
directory of its own that is removed when the test ends. No test names a
shipped fixture: the one used is the first that expects ACCEPT.

Run from any directory:
    python3 scripts/test_non_fixture_json.py -v
"""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import tempfile
import unittest

import test_unloadable_fixture
import test_verifier_arguments
import test_verifier_exit

ROOT = test_verifier_exit.ROOT
FIXTURES = test_verifier_arguments.FIXTURES
VERIFIERS = test_verifier_arguments.VERIFIERS

# The shipped fixture the control and the copy without its expected member
# are made from.
ACCEPTED = test_verifier_arguments.ACCEPTED
PROFILE = ROOT / "conformance.json"


def without_expected() -> bytes:
    """The shipped fixture with its expected member removed and every other
    member as it was."""
    fixture = json.loads((FIXTURES / ACCEPTED).read_text(encoding="utf-8"))
    changed = {name: value for name, value in fixture.items() if name != "expected"}
    if {**changed, "expected": fixture["expected"]} != fixture:
        raise AssertionError(f"more than the expected member of {ACCEPTED} changed")
    return (json.dumps(changed, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


class NonFixtureJsonCase(unittest.TestCase):
    """What the cases of both verifiers share. The classes below name the
    verifier and hold the tests."""

    label: str

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = pathlib.Path(tmp.name)

    def write(self, name: str, content: bytes) -> pathlib.Path:
        """Writes the only *.json file of the temporary directory, once it is
        certain that its content is valid JSON."""
        json.loads(content)
        path = self.folder / name
        path.write_bytes(content)
        self.assertEqual([found.name for found in self.folder.glob("*.json")], [name])
        return path

    def runs(self, path: pathlib.Path) -> list[tuple[str, subprocess.CompletedProcess]]:
        """The two runs of a case, each with its name: the directory of the
        file as the argument, and the file as the argument."""
        verifier = VERIFIERS[self.label]
        return [
            (way, verifier.run_verifier(verifier, target))
            for way, target in (("directory", path.parent), ("file", path))
        ]

    def assert_report(
        self, result: subprocess.CompletedProcess, names: list[str], failed: list[str]
    ) -> None:
        test_verifier_exit.VerifierExitTests.assert_report(self, result, names, failed)

    def pass_lines(self, result: subprocess.CompletedProcess) -> list[str]:
        return test_unloadable_fixture.UnloadableFixtureTests.pass_lines(self, result)

    def assert_not_passed(self, name: str, content: bytes) -> list[subprocess.CompletedProcess]:
        """Both runs on the file exit nonzero, print no PASS line, and
        report the file as the one failure. Returns the runs."""
        runs = self.runs(self.write(name, content))
        for way, result in runs:
            with self.subTest(way=way):
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.pass_lines(result), [])
                self.assert_report(result, [name], [name])
        return [result for _, result in runs]

    def assert_value_not_passed(self, name: str, content: bytes) -> None:
        """A file whose top-level JSON value is not an object is not passed."""
        self.assertNotIsInstance(json.loads(content), dict)
        self.assert_not_passed(name, content)

    def assert_empty_object_not_passed(self) -> None:
        self.assertEqual(json.loads(b"{}\n"), {})
        self.assert_not_passed("object.json", b"{}\n")

    def assert_profile_copy_not_passed(self) -> None:
        """A byte copy of conformance.json, an object that states no expected
        outcome, is not passed."""
        content = PROFILE.read_bytes()
        profile = json.loads(content)
        self.assertIsInstance(profile, dict)
        self.assertNotIn("expected", profile)
        self.assert_not_passed(PROFILE.name, content)

    def assert_fixture_without_expected_not_passed(self) -> None:
        """The fixture still verifies, and is not passed: nothing states
        that ACCEPT was expected."""
        for result in self.assert_not_passed(ACCEPTED, without_expected()):
            self.assertRegex(
                result.stdout,
                rf"(?m)^FAIL  .*{re.escape(ACCEPTED)}  .*\n +expected: .*\n +observed: ACCEPT$",
            )

    def assert_untouched_fixture_passes(self) -> None:
        """The control: both runs on a byte copy of the fixture exit 0 and
        print its PASS line."""
        content = (FIXTURES / ACCEPTED).read_bytes()
        for way, result in self.runs(self.write(ACCEPTED, content)):
            with self.subTest(way=way):
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(len(self.pass_lines(result)), 1, result.stdout + result.stderr)
                self.assertIn(ACCEPTED, self.pass_lines(result)[0])
                self.assert_report(result, [ACCEPTED], [])


class GoVerifierNonFixtureJson(NonFixtureJsonCase):
    label = "go"

    def test_go_untouched_fixture_passes(self):
        self.assert_untouched_fixture_passes()

    def test_go_array_is_not_passed(self):
        self.assert_value_not_passed("array.json", b"[]\n")

    def test_go_null_is_not_passed(self):
        self.assert_value_not_passed("null.json", b"null\n")

    def test_go_string_is_not_passed(self):
        self.assert_value_not_passed("string.json", b'"ACCEPT"\n')

    def test_go_number_is_not_passed(self):
        self.assert_value_not_passed("number.json", b"1\n")

    def test_go_empty_object_is_not_passed(self):
        self.assert_empty_object_not_passed()

    def test_go_copy_of_conformance_json_is_not_passed(self):
        self.assert_profile_copy_not_passed()

    def test_go_fixture_without_expected_is_not_passed(self):
        self.assert_fixture_without_expected_not_passed()


class PythonVerifierNonFixtureJson(NonFixtureJsonCase):
    label = "python"

    def test_python_untouched_fixture_passes(self):
        self.assert_untouched_fixture_passes()

    def test_python_array_is_not_passed(self):
        self.assert_value_not_passed("array.json", b"[]\n")

    def test_python_null_is_not_passed(self):
        self.assert_value_not_passed("null.json", b"null\n")

    def test_python_string_is_not_passed(self):
        self.assert_value_not_passed("string.json", b'"ACCEPT"\n')

    def test_python_number_is_not_passed(self):
        self.assert_value_not_passed("number.json", b"1\n")

    def test_python_empty_object_is_not_passed(self):
        self.assert_empty_object_not_passed()

    def test_python_copy_of_conformance_json_is_not_passed(self):
        self.assert_profile_copy_not_passed()

    def test_python_fixture_without_expected_is_not_passed(self):
        self.assert_fixture_without_expected_not_passed()


if __name__ == "__main__":
    unittest.main()
