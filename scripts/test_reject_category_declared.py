#!/usr/bin/env python3
"""Regression tests for the reject category each fixture declares.

The README says a verifier run exits 0 when "the rejection category matches
(when declared)", and that the expected outcomes pin the reject category,
"so rejecting for the wrong reason also fails". The two hold together only
if every negative fixture declares a category: both verifiers compare the
category only when the fixture gives one, so a REJECT fixture without one
would pass a verifier that rejects it for any reason at all.

A fixture states its expected outcome in its `expected` member, an object:
`expected.verifyResult` is "ACCEPT" or "REJECT", and a REJECT fixture gives
its category beside it, in `expected.rejectCategory`. The tests here hold
every fixture to that:

- a fixture that expects REJECT declares a category, a string that is not
  empty and not only white space;
- a fixture that expects ACCEPT has no `rejectCategory` member at all, since
  a category beside an ACCEPT verdict is never compared and says nothing;
- a fixture whose expected outcome is neither is reported, since neither
  rule can be applied to it.

test_readme_reject_categories.py holds the README's list of categories to
the categories the REJECT fixtures declare, and reports a REJECT fixture
without one on the way. It does not read the ACCEPT fixtures. This file
holds the rule itself, for both outcomes and for every shipped fixture.

The tests of a changed fixture run the same check on altered copies of the
shipped fixtures, written to a temporary directory that is removed when the
test ends. The repository's own files are only read.

Run from any directory:
    python3 scripts/test_reject_category_declared.py -v
"""

from __future__ import annotations

import json
import pathlib
import shutil
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURES = "fixtures"

EXPECTED = "expected"
RESULT = "verifyResult"
CATEGORY = "rejectCategory"
ACCEPT = "ACCEPT"
REJECT = "REJECT"


def outcome(fixture: object) -> object:
    """The expected outcome a fixture document states, or None if it has no
    `expected` object or the object has no `verifyResult`."""
    if not isinstance(fixture, dict) or not isinstance(fixture.get(EXPECTED), dict):
        return None
    return fixture[EXPECTED].get(RESULT)


def problem(fixture: object) -> str | None:
    """What is wrong with the reject category of one fixture document, or
    None if it follows the rule of its expected outcome."""
    if not isinstance(fixture, dict):
        return "is not a JSON object"
    expected = fixture.get(EXPECTED)
    if not isinstance(expected, dict):
        return f"has no {EXPECTED} object"
    result = expected.get(RESULT)
    if result == REJECT:
        if CATEGORY not in expected:
            return f"expects {REJECT} and declares no {CATEGORY}"
        category = expected[CATEGORY]
        if not isinstance(category, str):
            return f"expects {REJECT} and its {CATEGORY} is not a string: {category!r}"
        if not category.strip():
            return f"expects {REJECT} and its {CATEGORY} is empty"
        return None
    if result == ACCEPT:
        if CATEGORY in expected:
            return f"expects {ACCEPT} and declares a {CATEGORY}: {expected[CATEGORY]!r}"
        return None
    return f"has an {EXPECTED}.{RESULT} that is neither {ACCEPT} nor {REJECT}: {result!r}"


def load(path: pathlib.Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


def problems(directory: pathlib.Path) -> list[str]:
    """One message for each fixture in `directory` that does not follow the
    rule, beginning with the fixture's file name, in the order of the
    names. A directory with no fixture is a problem as well: the check does
    not pass for want of fixtures to read."""
    paths = sorted(directory.glob("*.json"))
    if not paths:
        return [f"{directory.name}/ holds no fixture"]
    found = []
    for path in paths:
        try:
            fixture = load(path)
        except ValueError as exc:
            found.append(f"{path.name} is not JSON: {exc}")
            continue
        message = problem(fixture)
        if message:
            found.append(f"{path.name} {message}")
    return found


def shipped(result: str) -> list[pathlib.Path]:
    """The shipped fixtures whose expected outcome is `result`."""
    return [
        path
        for path in sorted((ROOT / FIXTURES).glob("*.json"))
        if outcome(load(path)) == result
    ]


class ShippedFixturesTest(unittest.TestCase):
    def test_no_shipped_fixture_has_a_problem(self):
        self.assertEqual(problems(ROOT / FIXTURES), [])

    def test_every_shipped_fixture_expects_accept_or_reject(self):
        paths = sorted((ROOT / FIXTURES).glob("*.json"))
        self.assertTrue(paths, f"no fixture in {FIXTURES}/")
        placed = shipped(ACCEPT) + shipped(REJECT)
        self.assertEqual(sorted(placed), paths)
        # Both rules have fixtures to hold.
        self.assertTrue(shipped(ACCEPT), f"no {ACCEPT} fixture in {FIXTURES}/")
        self.assertTrue(shipped(REJECT), f"no {REJECT} fixture in {FIXTURES}/")

    # The two tests below read the members themselves, without `problem`, so
    # a fault in that function does not hide a fixture.

    def test_every_reject_fixture_declares_a_category(self):
        for path in shipped(REJECT):
            with self.subTest(fixture=path.name):
                expected = load(path)[EXPECTED]
                self.assertIn(CATEGORY, expected)
                self.assertIsInstance(expected[CATEGORY], str)
                self.assertTrue(expected[CATEGORY].strip())

    def test_no_accept_fixture_declares_a_category(self):
        for path in shipped(ACCEPT):
            with self.subTest(fixture=path.name):
                self.assertNotIn(CATEGORY, load(path)[EXPECTED])


class RuleTest(unittest.TestCase):
    """The rule on fixture documents written for the test."""

    def test_fixtures_that_follow_the_rule_have_no_problem(self):
        for expected in (
            {RESULT: ACCEPT},
            {RESULT: ACCEPT, "reasonContains": "anything"},
            {RESULT: REJECT, CATEGORY: "ONE"},
            {RESULT: REJECT, CATEGORY: "ONE", "reasonContains": "anything"},
        ):
            with self.subTest(expected=expected):
                self.assertIsNone(problem({"name": "n", EXPECTED: expected}))

    def test_reject_without_a_category_is_a_problem(self):
        for expected, message in (
            ({RESULT: REJECT}, "expects REJECT and declares no rejectCategory"),
            ({RESULT: REJECT, CATEGORY: ""}, "expects REJECT and its rejectCategory is empty"),
            ({RESULT: REJECT, CATEGORY: " \t"}, "expects REJECT and its rejectCategory is empty"),
            (
                {RESULT: REJECT, CATEGORY: None},
                "expects REJECT and its rejectCategory is not a string: None",
            ),
            (
                {RESULT: REJECT, CATEGORY: ["ONE"]},
                "expects REJECT and its rejectCategory is not a string: ['ONE']",
            ),
            # A category under another name, or outside `expected`, is not
            # the one a verifier compares.
            ({RESULT: REJECT, "category": "ONE"}, "expects REJECT and declares no rejectCategory"),
        ):
            with self.subTest(expected=expected):
                self.assertEqual(problem({EXPECTED: expected}), message)
        self.assertEqual(
            problem({EXPECTED: {RESULT: REJECT}, CATEGORY: "ONE"}),
            "expects REJECT and declares no rejectCategory",
        )

    def test_accept_with_a_category_is_a_problem(self):
        for category in ("ONE", "", None):
            with self.subTest(category=category):
                self.assertEqual(
                    problem({EXPECTED: {RESULT: ACCEPT, CATEGORY: category}}),
                    f"expects ACCEPT and declares a rejectCategory: {category!r}",
                )

    def test_outcome_that_is_neither_is_a_problem(self):
        for expected in ({}, {RESULT: "accept"}, {RESULT: ""}, {RESULT: None}, {CATEGORY: "ONE"}):
            with self.subTest(expected=expected):
                self.assertEqual(
                    problem({EXPECTED: expected}),
                    "has an expected.verifyResult that is neither ACCEPT nor REJECT: "
                    f"{expected.get(RESULT)!r}",
                )

    def test_document_without_an_expected_object_is_a_problem(self):
        for fixture in ({}, {EXPECTED: None}, {EXPECTED: REJECT}, {RESULT: REJECT, CATEGORY: "ONE"}):
            with self.subTest(fixture=fixture):
                self.assertEqual(problem(fixture), "has no expected object")
        self.assertEqual(problem([]), "is not a JSON object")


class TemporaryDirectoryTest(unittest.TestCase):
    """Tests that write fixtures to a temporary directory, removed when the
    test ends."""

    def directory(self) -> pathlib.Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        directory = pathlib.Path(tmp.name) / FIXTURES
        directory.mkdir()
        return directory

    def copy_with(self, path: pathlib.Path, change) -> pathlib.Path:
        """A new temporary directory that holds a copy of the fixture at
        `path` alone, under the same name, after `change` has altered its
        `expected` member."""
        fixture = load(path)
        change(fixture[EXPECTED])
        directory = self.directory()
        (directory / path.name).write_text(json.dumps(fixture, indent=2), encoding="utf-8")
        return directory


class DirectoryTest(TemporaryDirectoryTest):
    def test_each_problem_is_reported_by_file_name_in_order(self):
        directory = self.directory()
        for name, text in (
            ("a.json", json.dumps({EXPECTED: {RESULT: REJECT, CATEGORY: "ONE"}})),
            ("b.json", json.dumps({EXPECTED: {RESULT: REJECT}})),
            ("c.json", json.dumps({EXPECTED: {RESULT: ACCEPT}})),
            ("d.json", json.dumps({EXPECTED: {RESULT: ACCEPT, CATEGORY: "ONE"}})),
            ("e.json", "{"),
            ("f.json", json.dumps({EXPECTED: {RESULT: "MAYBE"}})),
            ("notes.txt", "not a fixture"),
        ):
            (directory / name).write_text(text, encoding="utf-8")
        found = problems(directory)
        self.assertEqual(len(found), 4, found)
        self.assertEqual(found[0], "b.json expects REJECT and declares no rejectCategory")
        self.assertEqual(found[1], "d.json expects ACCEPT and declares a rejectCategory: 'ONE'")
        self.assertTrue(found[2].startswith("e.json is not JSON: "), found[2])
        self.assertEqual(
            found[3],
            "f.json has an expected.verifyResult that is neither ACCEPT nor REJECT: 'MAYBE'",
        )

    def test_directory_without_a_fixture_is_reported(self):
        directory = self.directory()
        self.assertEqual(problems(directory), [f"{FIXTURES}/ holds no fixture"])
        (directory / "notes.txt").write_text("not a fixture", encoding="utf-8")
        self.assertEqual(problems(directory), [f"{FIXTURES}/ holds no fixture"])


class ChangedCopyTest(TemporaryDirectoryTest):
    """The check on altered copies of the shipped fixtures: each test takes
    every shipped fixture of one outcome in turn."""

    def test_unaltered_copy_of_each_fixture_passes(self):
        paths = shipped(ACCEPT) + shipped(REJECT)
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(fixture=path.name):
                self.assertEqual(problems(self.copy_with(path, lambda expected: None)), [])

    def test_reject_fixture_with_its_category_removed_is_reported(self):
        paths = shipped(REJECT)
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(fixture=path.name):
                directory = self.copy_with(path, lambda expected: expected.pop(CATEGORY))
                self.assertEqual(
                    problems(directory),
                    [f"{path.name} expects REJECT and declares no rejectCategory"],
                )

    def test_reject_fixture_with_its_category_emptied_is_reported(self):
        paths = shipped(REJECT)
        self.assertTrue(paths)
        for path in paths:
            for empty in ("", "  "):
                with self.subTest(fixture=path.name, category=empty):
                    directory = self.copy_with(
                        path, lambda expected: expected.update({CATEGORY: empty})
                    )
                    self.assertEqual(
                        problems(directory),
                        [f"{path.name} expects REJECT and its rejectCategory is empty"],
                    )
            with self.subTest(fixture=path.name, category=None):
                directory = self.copy_with(path, lambda expected: expected.update({CATEGORY: None}))
                self.assertEqual(
                    problems(directory),
                    [f"{path.name} expects REJECT and its rejectCategory is not a string: None"],
                )

    def test_accept_fixture_given_a_category_is_reported(self):
        paths = shipped(ACCEPT)
        self.assertTrue(paths)
        # A category the REJECT fixtures declare, and one none declares.
        declared = load(shipped(REJECT)[0])[EXPECTED][CATEGORY]
        for path in paths:
            for category in (declared, "NOT_A_CATEGORY", ""):
                with self.subTest(fixture=path.name, category=category):
                    directory = self.copy_with(
                        path, lambda expected: expected.update({CATEGORY: category})
                    )
                    self.assertEqual(
                        problems(directory),
                        [f"{path.name} expects ACCEPT and declares a rejectCategory: {category!r}"],
                    )

    def test_only_the_changed_fixtures_of_a_whole_copy_are_reported(self):
        directory = self.directory()
        for path in sorted((ROOT / FIXTURES).glob("*.json")):
            shutil.copy(path, directory / path.name)
        self.assertEqual(problems(directory), [])

        reject, accept = shipped(REJECT)[-1], shipped(ACCEPT)[0]
        for path, change in (
            (reject, lambda expected: expected.pop(CATEGORY)),
            (accept, lambda expected: expected.update({CATEGORY: "NOT_A_CATEGORY"})),
        ):
            fixture = load(directory / path.name)
            change(fixture[EXPECTED])
            (directory / path.name).write_text(json.dumps(fixture, indent=2), encoding="utf-8")
        self.assertEqual(
            sorted(problems(directory)),
            sorted(
                [
                    f"{reject.name} expects REJECT and declares no rejectCategory",
                    f"{accept.name} expects ACCEPT and declares a rejectCategory: 'NOT_A_CATEGORY'",
                ]
            ),
        )

    def test_a_test_leaves_no_temporary_directory(self):
        made = []

        class Probe(TemporaryDirectoryTest):
            def runTest(self):
                made.append(self.copy_with(shipped(REJECT)[0], lambda expected: None))
                self.assertTrue(made[0].is_dir())

        result = unittest.TestResult()
        Probe().run(result)
        self.assertTrue(result.wasSuccessful(), result.failures + result.errors)
        self.assertEqual(len(made), 1)
        self.assertFalse(made[0].exists())
        self.assertFalse(made[0].parent.exists())


if __name__ == "__main__":
    unittest.main()
