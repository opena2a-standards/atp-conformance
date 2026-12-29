#!/usr/bin/env python3
"""Regression tests for the arguments the two reference verifiers take.

The README says that both verifiers walk every *.json file in the directory
they are pointed at, "or you may pass individual fixture files", and that the
exit code is 0 if every fixture's observed result matches the expected one.
The repository's check runs the verifiers on the whole fixtures/ directory.
The tests here hold the other form, for each verifier:

- two fixture files given as separate arguments, one that expects ACCEPT and
  one that expects REJECT, in either order: exit code 0, one PASS block for
  each of the two, no line for any other fixture, and a summary line that
  counts two fixtures;
- one fixture file: the same, with a summary line that counts one;
- two copies outside the clone, given by absolute path, in a directory that
  holds a copy of every other fixture as well: the two are verified and the
  files beside them are not.

A last class holds the two verifiers to the same verdicts for the same
arguments.

test_verifier_exit.py already runs each verifier on one file: a copy of the
first fixture, given by absolute path. The single-file runs here differ in
that the file is a shipped one, named relative to the verifier's directory as
the README's commands name fixtures/, and in that a fixture that expects
REJECT is run alone too.

Each verifier runs as test_verifier_exit.py runs it, in its own directory.
The repository's own files are only read; the copies go to a temporary
directory that is removed when the test ends. No test names a fixture or
states how many there are: the two files are the first that expect ACCEPT
and the first that expect REJECT.

Run from the repository root:
    python3 scripts/test_verifier_arguments.py -v
"""

from __future__ import annotations

import functools
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

import test_verifier_exit

ROOT = test_verifier_exit.ROOT
FIXTURES = ROOT / "fixtures"

# The classes that hold each verifier's folder and command. They are reached
# through their module, so their own tests are not collected here again.
VERIFIERS = {
    "go": test_verifier_exit.GoVerifierExit,
    "python": test_verifier_exit.PythonVerifierExit,
}

# The block a verifier prints for a fixture it verified: status, path and
# fixture type, then what the fixture expects, then the result the verifier
# observed and, for a REJECT, its category.
BLOCK = re.compile(
    r"^(PASS|FAIL)  (.+?)  \[[^\]\n]*\]\n"
    r" +expected: (.*)\n"
    r" +observed: (ACCEPT|REJECT)(?:\[([A-Z0-9_]+): .*\])?$",
    re.MULTILINE,
)


def expectations() -> dict[str, tuple[str, str]]:
    """What each shipped fixture expects: its result and reject category."""
    found = {}
    for path in sorted(FIXTURES.glob("*.json")):
        expected = json.loads(path.read_text(encoding="utf-8"))["expected"]
        found[path.name] = (expected["verifyResult"], expected.get("rejectCategory", ""))
    return found


EXPECTED = expectations()


def first_expecting(verdict: str) -> str:
    """The name of the first shipped fixture that expects verdict."""
    for name, (result, _) in EXPECTED.items():
        if result == verdict:
            return name
    raise AssertionError(f"no fixture expects {verdict}")


ACCEPTED = first_expecting("ACCEPT")
REJECTED = first_expecting("REJECT")

# The argument lists every case runs, as lists of fixture names.
PAIRS = ((ACCEPTED, REJECTED), (REJECTED, ACCEPTED))
SINGLES = ((ACCEPTED,), (REJECTED,))


def shipped(name: str) -> str:
    """A shipped fixture as the README's commands name fixtures/: relative
    to the directory of a verifier."""
    return os.path.join("..", "..", "fixtures", name)


@functools.lru_cache(maxsize=None)
def run(label: str, arguments: tuple[str, ...]) -> subprocess.CompletedProcess:
    """One run of a verifier in its own directory with the given arguments.
    A run is kept, so the cases that read the same run start it once."""
    verifier = VERIFIERS[label]
    return subprocess.run(
        [*verifier.command, *arguments],
        cwd=ROOT / "verifiers" / verifier.folder,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"},
        capture_output=True,
        encoding="utf-8",
    )


def verdicts(result: subprocess.CompletedProcess) -> list[tuple[str, str, str, str, str]]:
    """Each block of a run: the fixture's name, the status, the text of the
    expected line, the observed result and the observed category."""
    return sorted(
        (pathlib.PurePath(path).name, status, expected, observed, category)
        for status, path, expected, observed, category in BLOCK.findall(result.stdout)
    )


class VerifierArgumentTests:
    """The cases, run once for each verifier by the classes below."""

    label: str

    def test_fixtures_to_pass_differ(self):
        self.assertEqual(EXPECTED[ACCEPTED][0], "ACCEPT")
        self.assertEqual(EXPECTED[REJECTED][0], "REJECT")
        self.assertTrue(EXPECTED[REJECTED][1], f"{REJECTED} declares no reject category")
        self.assertGreater(len(EXPECTED), 2, "no other fixture a run could report")

    def assert_verified(self, result: subprocess.CompletedProcess, names: tuple[str, ...]) -> None:
        """The run exits 0, reports each of names once with PASS and no other
        fixture, shows for each the verdict the fixture expects, and its last
        line counts them."""
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)

        # Every status line, also one that is no whole block (a load error).
        reported = [
            (pathlib.PurePath(path).name, status)
            for status, path in test_verifier_exit.STATUS_LINE.findall(result.stdout)
        ]
        self.assertEqual(sorted(reported), sorted((name, "PASS") for name in names), output)
        for other in set(EXPECTED) - set(names):
            self.assertNotIn(other, output)

        wanted = []
        for name in names:
            verdict, category = EXPECTED[name]
            expected = f"{verdict} [{category}]" if category else verdict
            wanted.append((name, "PASS", expected, verdict, category))
        self.assertEqual(verdicts(result), sorted(wanted), output)

        self.assertEqual(
            result.stdout.splitlines()[-1],
            f"summary: {len(names)} pass, 0 fail ({len(names)} fixtures)",
            output,
        )

    def test_two_files_are_verified_and_counted(self):
        for names in PAIRS:
            with self.subTest(arguments=names):
                result = run(self.label, tuple(shipped(name) for name in names))
                self.assert_verified(result, names)

    def test_one_file_is_counted_as_one(self):
        for names in SINGLES:
            with self.subTest(arguments=names):
                result = run(self.label, tuple(shipped(name) for name in names))
                self.assert_verified(result, names)

    def test_files_outside_the_clone_are_verified_alone(self):
        # The directory holds every fixture, so a verifier that walked the
        # directory of a file it was given would report the others.
        with tempfile.TemporaryDirectory() as tmp:
            folder = pathlib.Path(tmp) / "own"
            shutil.copytree(FIXTURES, folder)
            self.assertEqual(
                sorted(path.name for path in folder.glob("*.json")), sorted(EXPECTED)
            )
            names = (ACCEPTED, REJECTED)
            result = run(self.label, tuple(str(folder / name) for name in names))
        self.assert_verified(result, names)


class GoVerifierArguments(VerifierArgumentTests, unittest.TestCase):
    label = "go"


class PythonVerifierArguments(VerifierArgumentTests, unittest.TestCase):
    label = "python"


class VerdictAgreementTest(unittest.TestCase):
    def test_both_verifiers_give_the_same_verdicts_for_the_same_files(self):
        for names in (*PAIRS, *SINGLES):
            with self.subTest(arguments=names):
                arguments = tuple(shipped(name) for name in names)
                found = {label: verdicts(run(label, arguments)) for label in VERIFIERS}
                # One verdict for each file, so that two empty lists are not
                # an agreement.
                self.assertEqual(
                    [verdict[0] for verdict in found["go"]], sorted(names), run("go", arguments).stdout
                )
                self.assertEqual(found["go"], found["python"])


if __name__ == "__main__":
    unittest.main()
