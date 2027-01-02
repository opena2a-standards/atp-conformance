#!/usr/bin/env python3
"""Regression tests for a reject category that is misplaced or mistyped.

The README says a verifier run exits 0 when "the rejection category matches
(when declared)". A fixture declares the category in expected.rejectCategory,
beside the expected outcome. test_expected_outcome_values.py holds both
verifiers to the same answer for an outcome a fixture author got wrong. The
tests here do the same for the category beside it: each case is a copy of a
shipped fixture in which that one member is added, replaced or removed, and
both verifiers must give the copy the same kind of result and the same exit
code. The kind is PASS, FAIL, or LOAD ERROR for a FAIL line that reports the
file as not loaded.

The cases, and what both verifiers do with each:

1. a fixture that expects ACCEPT and also declares a category: PASS. The
   category is compared only for an expected REJECT, so the copy passes as
   the shipped fixture does, and the expected line shows the category;
2. a fixture that expects REJECT whose category is a number, true, an array
   or an object: LOAD ERROR, naming the member. No verifier prints PASS for
   such a copy;
3. a fixture that expects REJECT whose category is null or the empty string:
   PASS. Both read either as no category declared;
4. a fixture that expects REJECT with the member removed: PASS, the "when
   declared" of the README.

Elsewhere: test_reject_category_enforced.py and test_verifier_exit.py hold
the category that is a string but the wrong one, which is FAIL. The
verifiers' own unit tests hold the number in place of the category to a load
error of the function that parses a fixture, in a fixture that expects
ACCEPT; here it is a run of each verifier on a fixture that expects REJECT,
with its exit code. test_reject_category_declared.py reads the shipped
fixtures and runs no verifier: it keeps cases 1, 3 and 4 out of fixtures/,
which is why a verifier need not refuse them.

The control is a byte copy of each of the two shipped fixtures: PASS and
exit code 0 on both verifiers.

Each verifier runs as test_verifier_exit.py runs it, in its own directory,
with the copy as its argument. The repository's own files are only read; the
copies go to a temporary directory that is removed when the test ends. No
test names a shipped fixture: the two used are the first that expects ACCEPT
and the first that expects REJECT.

Run from any directory:
    python3 scripts/test_expected_category.py -v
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

# The shipped fixtures the copies are made from, and the category the second
# declares.
ACCEPTED = test_verifier_arguments.ACCEPTED
REJECTED = test_verifier_arguments.REJECTED
CATEGORY = EXPECTED[REJECTED][1]

# The kinds of result a verifier prints for one file.
PASS = "PASS"
FAIL = "FAIL"
LOAD_ERROR = "LOAD ERROR"

# The JSON literals written in place of the category: those that are not a
# JSON string, and those both verifiers read as no category.
NOT_STRINGS = ("1", "true", f"[{json.dumps(CATEGORY)}]", f'{{"category": {json.dumps(CATEGORY)}}}')
NULL = "null"
EMPTY = '""'


def shipped(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def changed(name: str, old: str, new: str, wanted: dict) -> bytes:
    """The text of a shipped fixture with old, which it must hold once,
    replaced by new. The result must be the document wanted: the shipped one
    but for the category."""
    text = shipped(name)
    if text.count(old) != 1:
        raise AssertionError(f"{name} does not hold {old} once")
    text = text.replace(old, new)
    if json.loads(text) != wanted:
        raise AssertionError(f"more than the category of {name} changed")
    return text.encode("utf-8")


def accept_with_category() -> bytes:
    """The shipped fixture that expects ACCEPT, with the category of the one
    that expects REJECT declared beside the outcome."""
    wanted = json.loads(shipped(ACCEPTED))
    if "rejectCategory" in wanted["expected"]:
        raise AssertionError(f"{ACCEPTED} declares a category")
    wanted["expected"]["rejectCategory"] = CATEGORY
    outcome = '"verifyResult": "ACCEPT"'
    return changed(
        ACCEPTED, outcome, f'{outcome},\n    "rejectCategory": {json.dumps(CATEGORY)}', wanted
    )


def reject_with_category(literal: str) -> bytes:
    """The shipped fixture that expects REJECT, with the JSON literal in
    place of the category it declares."""
    value = json.loads(literal)
    if isinstance(value, str) and value:
        raise AssertionError(f"{literal} is a category a verifier compares")
    wanted = json.loads(shipped(REJECTED))
    wanted["expected"]["rejectCategory"] = value
    member = f'"rejectCategory": {json.dumps(CATEGORY)}'
    return changed(REJECTED, member, f'"rejectCategory": {literal}', wanted)


def reject_without_category() -> bytes:
    """The shipped fixture that expects REJECT, with the member that declares
    its category taken out."""
    text = shipped(REJECTED)
    wanted = json.loads(text)
    del wanted["expected"]["rejectCategory"]
    member = f'"rejectCategory": {json.dumps(CATEGORY)}'
    # The member goes with the comma after it or, where it is the last of
    # its object, with the comma before it.
    found = re.findall(rf"{re.escape(member)},\s*|,\s*{re.escape(member)}", text)
    if len(found) != 1:
        raise AssertionError(f"{REJECTED} does not hold {member} once among other members")
    return changed(REJECTED, found[0], "", wanted)


class CopyTests(unittest.TestCase):
    """The copies themselves: each differs from its shipped fixture in the
    category alone."""

    def test_the_two_shipped_fixtures_hold_the_two_outcomes(self):
        accept = json.loads(shipped(ACCEPTED))["expected"]
        reject = json.loads(shipped(REJECTED))["expected"]
        self.assertEqual(accept["verifyResult"], "ACCEPT")
        self.assertNotIn("rejectCategory", accept)
        self.assertEqual(reject["verifyResult"], "REJECT")
        self.assertEqual(reject["rejectCategory"], CATEGORY)
        self.assertTrue(CATEGORY)

    def test_the_accept_copy_adds_the_category_alone(self):
        copy = json.loads(accept_with_category())
        self.assertEqual(copy["expected"].pop("rejectCategory"), CATEGORY)
        self.assertEqual(copy, json.loads(shipped(ACCEPTED)))

    def test_a_reject_copy_replaces_the_category_alone(self):
        for literal in (*NOT_STRINGS, NULL, EMPTY):
            with self.subTest(category=literal):
                copy = json.loads(reject_with_category(literal))
                self.assertEqual(copy["expected"]["rejectCategory"], json.loads(literal))
                self.assertNotEqual(copy, json.loads(shipped(REJECTED)))
                copy["expected"]["rejectCategory"] = CATEGORY
                self.assertEqual(copy, json.loads(shipped(REJECTED)))

    def test_the_literals_that_are_not_strings_are_of_four_json_types(self):
        types = [type(json.loads(literal)) for literal in NOT_STRINGS]
        self.assertEqual(types, [int, bool, list, dict])

    def test_the_reject_copy_without_a_category_lacks_the_member_alone(self):
        copy = json.loads(reject_without_category())
        self.assertNotIn("rejectCategory", copy["expected"])
        self.assertNotIn(b"rejectCategory", reject_without_category())
        copy["expected"]["rejectCategory"] = CATEGORY
        self.assertEqual(copy, json.loads(shipped(REJECTED)))

    def test_a_category_a_verifier_compares_is_not_a_case(self):
        for category in (CATEGORY, "NOT_A_CATEGORY"):
            with self.subTest(category=category):
                with self.assertRaises(AssertionError):
                    reject_with_category(json.dumps(category))


class ExpectedCategoryTests(unittest.TestCase):
    """Both verifiers on each copy."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = pathlib.Path(tmp.name)
        self.copies = 0

    def run_both(self, name: str, content: bytes) -> dict[str, subprocess.CompletedProcess]:
        """One run of each verifier on the content, written as the only file
        of a directory of its own under the name of the shipped fixture."""
        self.copies += 1
        path = self.folder / str(self.copies) / name
        path.parent.mkdir()
        path.write_bytes(content)
        return {
            label: verifier.run_verifier(verifier, path)
            for label, verifier in sorted(VERIFIERS.items())
        }

    def pass_lines(self, result: subprocess.CompletedProcess) -> list[str]:
        return test_unloadable_fixture.UnloadableFixtureTests.pass_lines(self, result)

    def kind(self, result: subprocess.CompletedProcess, name: str) -> str:
        """The kind of result the run printed for the one file it was given.
        The run must have reported that file once and counted it, so a
        verifier that did not start has no kind."""
        output = result.stdout + result.stderr
        reported = test_verifier_exit.STATUS_LINE.findall(result.stdout)
        self.assertEqual(len(reported), 1, output)
        status, path = reported[0]
        self.assertEqual(pathlib.PurePath(path).name, name, output)
        test_verifier_exit.VerifierExitTests.assert_report(
            self, result, [name], [name] if status == FAIL else []
        )
        if status == PASS:
            self.assertEqual(len(self.pass_lines(result)), 1, output)
            return PASS
        self.assertEqual(self.pass_lines(result), [], output)
        if re.search(rf"(?m)^FAIL  .*{re.escape(name)}  \(load error: ", result.stdout):
            return LOAD_ERROR
        return FAIL

    def assert_both(self, name: str, content: bytes, kind: str, code: int) -> dict:
        """Both verifiers give the copy the same kind of result and the same
        exit code, and they are the ones given. The runs are returned."""
        results = self.run_both(name, content)
        self.assertEqual(sorted(results), ["go", "python"])
        kinds = {label: self.kind(result, name) for label, result in results.items()}
        codes = {label: result.returncode for label, result in results.items()}
        self.assertEqual(kinds["go"], kinds["python"], kinds)
        self.assertEqual(codes["go"], codes["python"], codes)
        self.assertEqual(kinds, {"go": kind, "python": kind})
        self.assertEqual(codes, {"go": code, "python": code})
        return results

    def assert_verdict(self, results: dict, name: str, expected: str) -> None:
        """Each run printed the block of a verified fixture: PASS, the given
        text on the expected line, and the result the verifier observes for
        the shipped fixture."""
        observed, category = EXPECTED[name]
        for label, result in results.items():
            with self.subTest(verifier=label):
                self.assertEqual(
                    test_verifier_arguments.verdicts(result),
                    [(name, PASS, expected, observed, category)],
                    result.stdout + result.stderr,
                )

    def test_unchanged_copies_pass_on_both(self):
        for name in (ACCEPTED, REJECTED):
            with self.subTest(shipped=name):
                outcome, category = EXPECTED[name]
                results = self.assert_both(name, (FIXTURES / name).read_bytes(), PASS, 0)
                expected = f"{outcome} [{category}]" if category else outcome
                self.assert_verdict(results, name, expected)

    def test_accept_fixture_that_declares_a_category_passes_on_both(self):
        results = self.assert_both(ACCEPTED, accept_with_category(), PASS, 0)
        self.assert_verdict(results, ACCEPTED, f"ACCEPT [{CATEGORY}]")

    def test_category_that_is_not_a_string_is_a_load_error_on_both(self):
        for literal in NOT_STRINGS:
            with self.subTest(category=literal):
                results = self.assert_both(REJECTED, reject_with_category(literal), LOAD_ERROR, 1)
                for label, result in results.items():
                    output = result.stdout + result.stderr
                    # No PASS line of any form, and the error names the
                    # member that is of the wrong JSON type.
                    self.assertEqual(self.pass_lines(result), [], output)
                    self.assertNotEqual(result.returncode, 0, output)
                    self.assertRegex(
                        result.stdout,
                        rf"(?m)^FAIL  .*{re.escape(REJECTED)}  "
                        r"\(load error: .*expected\.rejectCategory",
                        label,
                    )

    def test_null_category_passes_on_both(self):
        results = self.assert_both(REJECTED, reject_with_category(NULL), PASS, 0)
        self.assert_verdict(results, REJECTED, "REJECT")

    def test_empty_category_passes_on_both(self):
        results = self.assert_both(REJECTED, reject_with_category(EMPTY), PASS, 0)
        self.assert_verdict(results, REJECTED, "REJECT")

    def test_reject_fixture_without_a_category_passes_on_both(self):
        results = self.assert_both(REJECTED, reject_without_category(), PASS, 0)
        self.assert_verdict(results, REJECTED, "REJECT")

    def test_a_kind_is_read_from_the_line_of_the_file(self):
        """The three kinds, on outputs written here: a verifier's line for
        another file, or no line, gives no kind."""
        summary = {PASS: "summary: 1 pass, 0 fail (1 fixtures)"}
        for kind, first in (
            (PASS, "PASS  a/f.json  [discovery]\n       expected: ACCEPT\n       observed: ACCEPT"),
            (FAIL, "FAIL  a/f.json  [discovery]\n       expected: REJECT\n       observed: ACCEPT"),
            (LOAD_ERROR, "FAIL  a/f.json  (load error: expected.rejectCategory: no string)"),
        ):
            with self.subTest(kind=kind):
                last = summary.get(kind, "summary: 0 pass, 1 fail (1 fixtures)")
                result = subprocess.CompletedProcess([], 0, f"{first}\n\n{last}\n", "")
                self.assertEqual(self.kind(result, "f.json"), kind)
                with self.assertRaises(AssertionError):
                    self.kind(result, "g.json")
        with self.assertRaises(AssertionError):
            self.kind(subprocess.CompletedProcess([], 2, "", "error: no such file\n"), "f.json")


if __name__ == "__main__":
    unittest.main()
