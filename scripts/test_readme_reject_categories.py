#!/usr/bin/env python3
"""Regression tests for the reject categories README.md lists.

The Scope section of the README has the sentence "Expected outcomes pin the
reject category (`A`, `B`, ...), so rejecting for the wrong reason also
fails." A reader takes that list as the rejections a verifier has to tell
apart. What decides it is fixtures/: a fixture whose `expected` member has
`"verifyResult": "REJECT"` declares its category beside it, in
`expected.rejectCategory`. The tests here hold the sentence to the fixtures
in both directions:

- every category a REJECT fixture declares is in the sentence's list;
- every category in the sentence's list is declared by a REJECT fixture.

A README with no such sentence, or with a sentence that has no list, is a
failure, and so is a fixtures/ directory with no REJECT fixture or a REJECT
fixture with no category: the comparison does not pass for want of things
to compare.

The tests of a drifted list run the same comparison on an altered copy of
the README text held in memory, and the tests of a changed fixture on a
copy of fixtures/ in a temporary directory. The repository's own files are
only read.

Run from any directory:
    python3 scripts/test_readme_reject_categories.py -v
"""

from __future__ import annotations

import json
import pathlib
import re
import shutil
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
README = "README.md"
FIXTURES = "fixtures"

OPENING = "Expected outcomes pin the reject category"

# The sentence from its opening words to the end of the parentheses after
# them. The words may be broken over lines; group 1 is what the parentheses
# hold.
SENTENCE = re.compile(r"\s+".join(map(re.escape, OPENING.split())) + r"\s*\(([^()]*)\)")
QUOTED = re.compile(r"`([^`]+)`")


def declared(root: pathlib.Path) -> tuple[dict[str, list[str]], list[str]]:
    """The reject categories of the fixtures under `root`, each with the
    names of the fixtures that declare it, and the names of the REJECT
    fixtures that declare none."""
    categories: dict[str, list[str]] = {}
    without = []
    for path in sorted((root / FIXTURES).glob("*.json")):
        expected = json.loads(path.read_text(encoding="utf-8")).get("expected")
        if not isinstance(expected, dict) or expected.get("verifyResult") != "REJECT":
            continue
        category = expected.get("rejectCategory")
        if isinstance(category, str) and category:
            categories.setdefault(category, []).append(path.name)
        else:
            without.append(path.name)
    return categories, without


def stated(text: str) -> list[set[str]]:
    """The back-quoted names in the parentheses of each sentence of the
    README `text` that begins with OPENING: one set for each such sentence,
    so no set at all if the text has none."""
    return [set(QUOTED.findall(match[1])) for match in SENTENCE.finditer(text)]


def problems(text: str, categories: dict[str, list[str]]) -> list[str]:
    """One message for each way the list in the README `text` and the
    `categories` the fixtures declare differ, or cannot be compared."""
    lists = stated(text)
    if not lists:
        return [f"{README} has no sentence {OPENING!r} followed by a list in parentheses"]
    found = []
    for listed in lists:
        if not listed:
            found.append(f"{README} lists no back-quoted category after {OPENING!r}")
        extra = sorted(listed - set(categories))
        if extra:
            found.append(
                f"{README} lists {', '.join(extra)}, declared by no fixture "
                f"in {FIXTURES}/"
            )
        missing = sorted(set(categories) - listed)
        if missing:
            found.append(
                f"{README} does not list "
                + ", ".join(f"{c} (declared by {', '.join(categories[c])})" for c in missing)
            )
    return found


def tree_problems(root: pathlib.Path) -> list[str]:
    """`problems` for the README and the fixtures of the tree at `root`,
    with a message for each thing that leaves fixtures/ with nothing to
    compare."""
    categories, without = declared(root)
    found = [
        f"{FIXTURES}/{name} expects REJECT and declares no rejectCategory"
        for name in without
    ]
    if not categories:
        found.append(f"no fixture in {FIXTURES}/ declares a reject category")
    text = (root / README).read_text(encoding="utf-8")
    return found + problems(text, categories)


def with_list(text: str, categories: list[str]) -> str:
    """The README `text` with the list of its one sentence put as
    `categories`."""
    matches = list(SENTENCE.finditer(text))
    assert len(matches) == 1, matches
    start, end = matches[0].span(1)
    return text[:start] + ", ".join(f"`{c}`" for c in categories) + text[end:]


class ShippedTreeTest(unittest.TestCase):
    def test_readme_lists_the_categories_the_fixtures_declare(self):
        categories, without = declared(ROOT)
        self.assertEqual(without, [])
        self.assertTrue(categories, f"no fixture in {FIXTURES}/ declares a reject category")
        text = (ROOT / README).read_text(encoding="utf-8")
        lists = stated(text)
        self.assertEqual(len(lists), 1, f"sentences {OPENING!r} in {README}")
        listed, fixtures = lists[0], set(categories)
        self.assertEqual(
            listed,
            fixtures,
            f"{README} lists and no fixture declares: {sorted(listed - fixtures)}; "
            f"fixtures declare and {README} does not list: {sorted(fixtures - listed)}",
        )

    def test_whole_tree_has_no_problem(self):
        self.assertEqual(tree_problems(ROOT), [])

    def test_sentence_is_in_the_scope_section(self):
        text = (ROOT / README).read_text(encoding="utf-8")
        match = SENTENCE.search(text)
        self.assertIsNotNone(match)
        headings = re.findall(r"(?m)^#{1,6}\s+(.*)$", text[: match.start()])
        self.assertTrue(headings)
        self.assertEqual(headings[-1].strip(), "Scope")


class ReadingTest(unittest.TestCase):
    def test_sentence_is_read_over_a_line_break(self):
        text = "Before. Expected outcomes pin\nthe reject  category\n(`A`,\n`B_C`), so on.\n"
        self.assertEqual(stated(text), [{"A", "B_C"}])

    def test_only_the_parentheses_of_the_sentence_are_read(self):
        text = (
            "A `NOT_ONE` before (`NOR_THIS`). Expected outcomes pin the reject "
            "category (`A`), so `NOR_THAT` (`NOR_THIS_ONE`).\n"
        )
        self.assertEqual(stated(text), [{"A"}])

    def test_fixture_members_are_read(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        (root / FIXTURES).mkdir()
        for name, expected in (
            ("a.json", {"verifyResult": "REJECT", "rejectCategory": "ONE"}),
            ("b.json", {"verifyResult": "REJECT", "rejectCategory": "ONE"}),
            ("c.json", {"verifyResult": "REJECT", "rejectCategory": "TWO"}),
            # A category beside an ACCEPT verdict is not a reject category.
            ("d.json", {"verifyResult": "ACCEPT", "rejectCategory": "THREE"}),
            ("e.json", {"verifyResult": "ACCEPT"}),
            ("f.json", {"verifyResult": "REJECT"}),
            ("g.json", {"verifyResult": "REJECT", "rejectCategory": ""}),
        ):
            (root / FIXTURES / name).write_text(
                json.dumps({"name": name, "expected": expected}), encoding="utf-8"
            )
        (root / FIXTURES / "notes.txt").write_text("not a fixture", encoding="utf-8")
        self.assertEqual(
            declared(root),
            ({"ONE": ["a.json", "b.json"], "TWO": ["c.json"]}, ["f.json", "g.json"]),
        )


class DriftedReadmeTest(unittest.TestCase):
    """The comparison on an altered copy of the README text, against the
    categories the shipped fixtures declare."""

    def setUp(self):
        self.text = (ROOT / README).read_text(encoding="utf-8")
        self.categories, _ = declared(ROOT)
        self.listed = sorted(self.categories)

    def test_unaltered_text_and_rewritten_list_pass(self):
        self.assertEqual(problems(self.text, self.categories), [])
        self.assertEqual(problems(with_list(self.text, self.listed), self.categories), [])

    def test_each_removed_category_is_reported(self):
        self.assertTrue(self.listed)
        for removed in self.listed:
            with self.subTest(removed=removed):
                kept = [c for c in self.listed if c != removed]
                found = problems(with_list(self.text, kept), self.categories)
                self.assertEqual(len(found), 1, found)
                self.assertIn(f"does not list {removed} (declared by ", found[0])
                for name in self.categories[removed]:
                    self.assertIn(name, found[0])
                for other in kept:
                    self.assertNotIn(other, found[0])

    def test_invented_category_is_reported(self):
        invented = "NOT_A_CATEGORY"
        self.assertNotIn(invented, self.categories)
        found = problems(with_list(self.text, self.listed + [invented]), self.categories)
        self.assertEqual(
            found, [f"{README} lists {invented}, declared by no fixture in {FIXTURES}/"]
        )

    def test_renamed_category_is_reported_on_both_sides(self):
        renamed = self.listed[0] + "_X"
        found = problems(with_list(self.text, [renamed] + self.listed[1:]), self.categories)
        self.assertEqual(len(found), 2, found)
        self.assertIn(f"lists {renamed}, declared by no fixture", found[0])
        self.assertIn(f"does not list {self.listed[0]} (declared by ", found[1])

    def test_text_without_the_sentence_is_reported(self):
        match = SENTENCE.search(self.text)
        self.assertIsNotNone(match)
        without = self.text[: match.start()] + self.text[match.end() :]
        for text in (without, "", "# Title\n\nNo such sentence, only `EXPIRED`.\n"):
            with self.subTest(length=len(text)):
                self.assertEqual(stated(text), [])
                found = problems(text, self.categories)
                self.assertEqual(len(found), 1, found)
                self.assertIn("has no sentence", found[0])
                self.assertIn(OPENING, found[0])

    def test_sentence_without_a_list_is_reported(self):
        match = SENTENCE.search(self.text)
        no_parentheses = self.text[: match.start(1) - 1] + self.text[match.end() :]
        found = problems(no_parentheses, self.categories)
        self.assertEqual(len(found), 1, found)
        self.assertIn("has no sentence", found[0])

        # Names without back quotes are not a list of categories.
        bare = self.text[: match.start(1)] + ", ".join(self.listed) + self.text[match.end(1) :]
        found = problems(bare, self.categories)
        self.assertEqual(len(found), 2, found)
        self.assertIn("lists no back-quoted category", found[0])
        self.assertIn("does not list", found[1])


class ChangedFixturesTest(unittest.TestCase):
    """The comparison on a copy of the README and of fixtures/ in a
    temporary directory, with one fixture changed."""

    def copy_tree(self) -> pathlib.Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        shutil.copy(ROOT / README, root / README)
        shutil.copytree(ROOT / FIXTURES, root / FIXTURES)
        return root

    def reject_fixture(self, root: pathlib.Path) -> tuple[pathlib.Path, dict]:
        """The first REJECT fixture under `root` whose category no other
        fixture declares, and its content."""
        categories, _ = declared(root)
        name = min(names[0] for names in categories.values() if len(names) == 1)
        path = root / FIXTURES / name
        return path, json.loads(path.read_text(encoding="utf-8"))

    def test_unaltered_copy_passes(self):
        self.assertEqual(tree_problems(self.copy_tree()), [])

    def test_fixture_with_a_new_category_is_reported(self):
        root = self.copy_tree()
        path, fixture = self.reject_fixture(root)
        fixture["expected"]["rejectCategory"] = "NOT_A_CATEGORY"
        added = path.with_name("added-for-the-test.json")
        added.write_text(json.dumps(fixture), encoding="utf-8")
        self.assertEqual(
            tree_problems(root),
            [f"{README} does not list NOT_A_CATEGORY (declared by {added.name})"],
        )

    def test_removed_fixture_leaves_its_category_reported(self):
        root = self.copy_tree()
        path, fixture = self.reject_fixture(root)
        path.unlink()
        category = fixture["expected"]["rejectCategory"]
        self.assertEqual(
            tree_problems(root),
            [f"{README} lists {category}, declared by no fixture in {FIXTURES}/"],
        )

    def test_reject_fixture_without_a_category_is_reported(self):
        root = self.copy_tree()
        path, fixture = self.reject_fixture(root)
        category = fixture["expected"].pop("rejectCategory")
        path.write_text(json.dumps(fixture), encoding="utf-8")
        self.assertEqual(
            tree_problems(root),
            [
                f"{FIXTURES}/{path.name} expects REJECT and declares no rejectCategory",
                f"{README} lists {category}, declared by no fixture in {FIXTURES}/",
            ],
        )

    def test_tree_without_reject_fixtures_is_reported(self):
        root = self.copy_tree()
        categories, _ = declared(root)
        for names in categories.values():
            for name in names:
                (root / FIXTURES / name).unlink()
        found = tree_problems(root)
        self.assertEqual(found[0], f"no fixture in {FIXTURES}/ declares a reject category")
        self.assertEqual(len(found), 2, found)
        self.assertIn("declared by no fixture", found[1])


if __name__ == "__main__":
    unittest.main()
