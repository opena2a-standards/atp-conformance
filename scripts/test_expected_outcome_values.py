#!/usr/bin/env python3
"""Regression tests for the values a fixture's expected outcome may take.

The README says that each fixture carries an expected outcome that is ACCEPT
or REJECT. Those two strings, exactly as written, are the only outcomes a
verifier knows. A verifier that read accept as ACCEPT would pass a fixture
set whose outcomes no other reader of the same files is bound to read the
same way. The tests here hold, for each verifier and for each of these
values of expected.verifyResult:

- accept and reject, the two outcomes in lower case;
- ACCPT and REJCT, each one letter short of an outcome;
- the empty string;
- null;
- a number.

Each value is written into a copy of one shipped fixture that expects ACCEPT
and into a copy of one that expects REJECT. Nothing else of the copy is
changed, and each copy is the only file of its directory. The run on a copy
must exit nonzero and print no PASS line. A nonzero exit code alone would
also come from a verifier that did not start, so each run must also print the
FAIL line for the file and the summary line that counts it. What follows the
FAIL line is what the verifier prints for an outcome it does not know:

- for a string and for null, the block of a verified fixture, with the
  result the verifier observed for the shipped fixture: the copy still
  verifies as it did, and only what it expects is refused. A string is shown
  on the expected line as it was written;
- for a number, a load error: the member is not of the JSON type a fixture
  gives it.

test_non_fixture_json.py holds the fixture with no expected member at all,
and test_verifier_exit.py the fixture whose expected outcome is the other of
the two. The control here is a byte copy of each of the two shipped
fixtures: exit code 0 and a PASS line.

Each verifier runs as test_verifier_exit.py runs it, in its own directory,
with the copy as its argument. The repository's own files are only read; the
copies go to a temporary directory that is removed when the test ends. No
test names a shipped fixture: the two used are the first that expects ACCEPT
and the first that expects REJECT.

Run from any directory:
    python3 scripts/test_expected_outcome_values.py -v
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

FIXTURES = test_verifier_arguments.FIXTURES
VERIFIERS = test_verifier_arguments.VERIFIERS
EXPECTED = test_verifier_arguments.EXPECTED

# The outcomes a verifier knows, and the shipped fixture each copy is made
# from.
SHIPPED = {
    "ACCEPT": test_verifier_arguments.ACCEPTED,
    "REJECT": test_verifier_arguments.REJECTED,
}

# The JSON literals written in place of the outcome.
LOWER_ACCEPT = '"accept"'
LOWER_REJECT = '"reject"'
SHORT_ACCEPT = '"ACCPT"'
SHORT_REJECT = '"REJCT"'
EMPTY = '""'
NULL = "null"
NUMBER = "1"


def observed(outcome: str) -> str:
    """The start of the observed line of the shipped fixture that expects
    outcome, as a pattern."""
    category = EXPECTED[SHIPPED[outcome]][1]
    if outcome == "ACCEPT":
        return "ACCEPT$"
    return rf"REJECT\[{re.escape(category)}: "


def with_outcome(outcome: str, literal: str) -> bytes:
    """The shipped fixture that expects outcome, with the JSON literal in
    place of that outcome and every other byte as it was."""
    text = (FIXTURES / SHIPPED[outcome]).read_text(encoding="utf-8")
    wanted = json.loads(text)
    value = json.loads(literal)
    if value in ("ACCEPT", "REJECT") and isinstance(value, str):
        raise AssertionError(f"{literal} is an outcome a verifier knows")
    wanted["expected"]["verifyResult"] = value
    old = f'"verifyResult": {json.dumps(outcome)}'
    if text.count(old) != 1:
        raise AssertionError(f"{SHIPPED[outcome]} does not hold {old} once")
    text = text.replace(old, f'"verifyResult": {literal}')
    if json.loads(text) != wanted:
        raise AssertionError(f"more than the outcome of {SHIPPED[outcome]} changed")
    return text.encode("utf-8")


class ExpectedOutcomeCase(unittest.TestCase):
    """What the cases of both verifiers share. The classes below name the
    verifier and hold the tests."""

    label: str

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = pathlib.Path(tmp.name)

    def run_on_copy(self, outcome: str, content: bytes) -> subprocess.CompletedProcess:
        """One run of the verifier on the content, written as the only file
        of a directory of its own under the name of the shipped fixture."""
        path = self.folder / outcome / SHIPPED[outcome]
        path.parent.mkdir()
        path.write_bytes(content)
        verifier = VERIFIERS[self.label]
        return verifier.run_verifier(verifier, path)

    def assert_report(
        self, result: subprocess.CompletedProcess, names: list[str], failed: list[str]
    ) -> None:
        test_verifier_exit.VerifierExitTests.assert_report(self, result, names, failed)

    def pass_lines(self, result: subprocess.CompletedProcess) -> list[str]:
        return test_unloadable_fixture.UnloadableFixtureTests.pass_lines(self, result)

    def assert_refused(self, literal: str) -> None:
        """The copy of each of the two shipped fixtures with the literal as
        its outcome is not passed: a nonzero exit code, no PASS line, and
        the FAIL line and summary line for the file."""
        for outcome, name in SHIPPED.items():
            with self.subTest(shipped=outcome, value=literal):
                result = self.run_on_copy(outcome, with_outcome(outcome, literal))
                output = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, output)
                self.assertEqual(self.pass_lines(result), [])
                self.assert_report(result, [name], [name])
                self.assert_form(result, outcome, literal)

    def assert_form(self, result: subprocess.CompletedProcess, outcome: str, literal: str) -> None:
        """What follows FAIL is what the verifier prints for an outcome it
        does not know: a load error for a value that is not a string or
        null, and otherwise the block of a verified fixture."""
        name = re.escape(SHIPPED[outcome])
        value = json.loads(literal)
        if value is not None and not isinstance(value, str):
            self.assertRegex(result.stdout, rf"(?m)^FAIL  .*{name}  \(load error: ")
            return
        # A string is shown as written, before the reject category the
        # shipped fixture declares; what is shown for null is left open.
        shown = ".*" if value is None else rf"{re.escape(value)}(?: \[[A-Z0-9_]+\])?"
        self.assertRegex(
            result.stdout,
            rf"(?m)^FAIL  .*{name}  \[.*\]\n +expected: {shown}\n +observed: {observed(outcome)}",
        )

    def assert_unchanged_copies_pass(self) -> None:
        """The control: the run on a byte copy of each of the two shipped
        fixtures exits 0 and prints its PASS line."""
        for outcome, name in SHIPPED.items():
            with self.subTest(shipped=outcome):
                result = self.run_on_copy(outcome, (FIXTURES / name).read_bytes())
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 0, output)
                self.assertEqual(len(self.pass_lines(result)), 1, output)
                self.assertIn(name, self.pass_lines(result)[0])
                self.assert_report(result, [name], [])


class ShippedOutcomes(unittest.TestCase):
    """The two shipped fixtures the copies are made from."""

    def test_the_two_shipped_fixtures_hold_the_two_outcomes(self):
        for outcome, name in SHIPPED.items():
            with self.subTest(shipped=outcome):
                fixture = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
                self.assertEqual(fixture["expected"]["verifyResult"], outcome)

    def test_a_copy_differs_from_its_fixture_in_the_outcome_alone(self):
        for outcome, name in SHIPPED.items():
            for literal in (LOWER_ACCEPT, LOWER_REJECT, SHORT_ACCEPT, SHORT_REJECT, EMPTY, NULL, NUMBER):
                with self.subTest(shipped=outcome, value=literal):
                    shipped = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
                    copy = json.loads(with_outcome(outcome, literal))
                    self.assertNotEqual(copy, shipped)
                    self.assertNotIn(copy["expected"]["verifyResult"], ("ACCEPT", "REJECT"))
                    copy["expected"]["verifyResult"] = outcome
                    self.assertEqual(copy, shipped)

    def test_an_outcome_a_verifier_knows_is_not_a_case(self):
        for outcome in SHIPPED:
            for known in SHIPPED:
                with self.subTest(shipped=outcome, value=known):
                    with self.assertRaises(AssertionError):
                        with_outcome(outcome, json.dumps(known))


class GoVerifierExpectedOutcome(ExpectedOutcomeCase):
    label = "go"

    def test_go_unchanged_copies_pass(self):
        self.assert_unchanged_copies_pass()

    def test_go_lower_case_accept_is_refused(self):
        self.assert_refused(LOWER_ACCEPT)

    def test_go_lower_case_reject_is_refused(self):
        self.assert_refused(LOWER_REJECT)

    def test_go_accept_one_letter_short_is_refused(self):
        self.assert_refused(SHORT_ACCEPT)

    def test_go_reject_one_letter_short_is_refused(self):
        self.assert_refused(SHORT_REJECT)

    def test_go_empty_string_is_refused(self):
        self.assert_refused(EMPTY)

    def test_go_null_is_refused(self):
        self.assert_refused(NULL)

    def test_go_number_is_refused(self):
        self.assert_refused(NUMBER)


class PythonVerifierExpectedOutcome(ExpectedOutcomeCase):
    label = "python"

    def test_python_unchanged_copies_pass(self):
        self.assert_unchanged_copies_pass()

    def test_python_lower_case_accept_is_refused(self):
        self.assert_refused(LOWER_ACCEPT)

    def test_python_lower_case_reject_is_refused(self):
        self.assert_refused(LOWER_REJECT)

    def test_python_accept_one_letter_short_is_refused(self):
        self.assert_refused(SHORT_ACCEPT)

    def test_python_reject_one_letter_short_is_refused(self):
        self.assert_refused(SHORT_REJECT)

    def test_python_empty_string_is_refused(self):
        self.assert_refused(EMPTY)

    def test_python_null_is_refused(self):
        self.assert_refused(NULL)

    def test_python_number_is_refused(self):
        self.assert_refused(NUMBER)


if __name__ == "__main__":
    unittest.main()
